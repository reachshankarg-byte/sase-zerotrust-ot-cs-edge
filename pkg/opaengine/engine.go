// Package opaengine wraps Open Policy Agent for OT policy evaluation.
//
// Policies are loaded from .rego files on disk and evaluated in-process
// (no OPA daemon needed). This keeps decision latency under 100μs.
package opaengine

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/open-policy-agent/opa/v1/rego"
)

// Result represents an OPA evaluation result.
type Result struct {
	Allowed bool
	Reason  string
	Rule    string
}

// Engine wraps OPA for in-process policy evaluation.
type Engine struct {
	policyDir string
	queries   map[string]rego.PreparedEvalQuery
	mu        sync.RWMutex
	logger    *slog.Logger
}

// NewEngine creates a new OPA engine and loads policies from the given directory.
func NewEngine(policyDir string, logger *slog.Logger) (*Engine, error) {
	e := &Engine{
		policyDir: policyDir,
		queries:   make(map[string]rego.PreparedEvalQuery),
		logger:    logger,
	}
	if err := e.LoadPolicies(); err != nil {
		return nil, err
	}
	return e, nil
}

// LoadPolicies reads all .rego files from the policy directory and prepares queries.
func (e *Engine) LoadPolicies() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	modules := make(map[string]string)

	err := filepath.Walk(e.policyDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if filepath.Ext(path) != ".rego" {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read policy %s: %w", path, err)
		}
		relPath, _ := filepath.Rel(e.policyDir, path)
		modules[relPath] = string(content)
		e.logger.Info("Loaded policy", "file", relPath)
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk policy dir: %w", err)
	}

	// Prepare common queries
	queryPaths := map[string]string{
		"modbus/allow": "data.modbus.allow",
		"modbus/alert": "data.modbus.alert",
		"network/allow": "data.network.allow",
	}

	for name, queryStr := range queryPaths {
		opts := []func(*rego.Rego){
			rego.Query(queryStr),
		}
		for modName, modContent := range modules {
			opts = append(opts, rego.Module(modName, modContent))
		}

		r := rego.New(opts...)
		prepared, err := r.PrepareForEval(context.Background())
		if err != nil {
			e.logger.Warn("Failed to prepare query (may not exist yet)",
				"query", name, "err", err)
			continue
		}
		e.queries[name] = prepared
		e.logger.Info("Prepared OPA query", "name", name)
	}

	return nil
}

// Evaluate runs a named query against the provided input.
func (e *Engine) Evaluate(ctx context.Context, queryName string, input map[string]interface{}) (*Result, error) {
	e.mu.RLock()
	prepared, ok := e.queries[queryName]
	e.mu.RUnlock()

	if !ok {
		return &Result{
			Allowed: false,
			Reason:  fmt.Sprintf("no policy loaded for %s", queryName),
			Rule:    "missing",
		}, nil
	}

	results, err := prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("OPA eval: %w", err)
	}

	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return &Result{
			Allowed: false,
			Reason:  "no matching policy rule",
			Rule:    "default_deny",
		}, nil
	}

	// Extract the boolean result
	val := results[0].Expressions[0].Value
	allowed, ok := val.(bool)
	if !ok {
		return &Result{
			Allowed: false,
			Reason:  fmt.Sprintf("policy returned non-boolean: %T", val),
			Rule:    "type_error",
		}, nil
	}

	reason := "policy"
	rule := queryName
	if allowed {
		reason = "allowed by policy"
	} else {
		reason = "denied by policy"
	}

	return &Result{
		Allowed: allowed,
		Reason:  reason,
		Rule:    rule,
	}, nil
}

// ReloadPolicies hot-reloads policies from disk.
func (e *Engine) ReloadPolicies() error {
	e.logger.Info("Reloading OPA policies")
	return e.LoadPolicies()
}
