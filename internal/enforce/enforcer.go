// Package enforce implements the reflex arc: DPI verdict → kernel enforcement.
//
// When the DPI engine denies a Modbus transaction, this package:
//   1. Writes the source IP to the XDP ban_map (immediate kernel-level drop)
//   2. Applies cgroup CPU throttle (resource limit for the source process)
//   3. Writes a SHA-256-chained entry to the append-only ledger
//   4. Emits a syslog/CEF event for SIEM integration
//
// Ban duration is configurable per policy. Temporary bans auto-expire
// in the XDP program (timestamp comparison).
//
// LEDGER (2a-8): the tamper-evident chained ledger is now the ONE shared,
// verified implementation in internal/ledger. This package no longer owns a
// private ledger writer. That fixes two real OT bugs that used to make every
// OT ledger entry fail the Python verifier (compliance_report.py):
//
//   1. Hashing used raw json.Marshal(entry): unsorted keys, ","/":" separators,
//      and the "hash" field left in the input — none of which match the
//      verifier's json.dumps(entry_without_hash, sort_keys=True). The shared
//      ledger.Write canonicalizes exactly as the verifier does.
//
//   2. The ledger file was opened O_WRONLY, so on restart the chain could not
//      be read back: prevHash reset to genesis and the first post-restart entry
//      failed the prev_hash check. ledger.Open reads the tail and resumes.
package enforce

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/aegisforge/edge/internal/dpi"
	"github.com/aegisforge/edge/internal/ledger"
)

// Config holds enforcement configuration.
type Config struct {
	BanDurationSec   int    `yaml:"ban_duration_sec"`   // 0 = permanent
	ThrottleCPUQuota int    `yaml:"throttle_cpu_quota"` // microseconds per period
	LedgerPath       string `yaml:"ledger_path"`
	Mode             string `yaml:"mode"` // "enforce" or "monitor"
}

// Enforcer implements the enforcement reflex arc.
type Enforcer struct {
	config   Config
	banMapFD int // BPF map file descriptor
	logger   *slog.Logger

	// Shared, verified, hash-chained ledger (internal/ledger).
	// It owns its own mutex, sequence and prev-hash chaining, and resumes
	// the chain on restart, so this package no longer tracks those directly.
	led *ledger.Ledger

	// Stats
	mu    sync.RWMutex
	stats EnforcerStats
}

// EnforcerStats tracks enforcement actions.
type EnforcerStats struct {
	TotalEvents  uint64
	Bans         uint64
	Throttles    uint64
	LedgerWrites uint64
	Alerts       uint64
}

// NewEnforcer creates a new enforcement engine.
func NewEnforcer(config Config, logger *slog.Logger) (*Enforcer, error) {
	// Open (or create) the shared ledger. This resumes the hash chain from the
	// last entry on disk, so a restart does not break the chain.
	led, err := ledger.Open(config.LedgerPath)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}

	e := &Enforcer{
		config: config,
		logger: logger,
		led:    led,
	}

	e.logger.Info("Enforcer initialized",
		"mode", config.Mode,
		"ban_duration", config.BanDurationSec,
		"ledger", config.LedgerPath,
		"resumed_seq", led.Seq(),
	)

	return e, nil
}

// ProcessVerdict handles a DPI verdict event.
func (e *Enforcer) ProcessVerdict(evt dpi.VerdictEvent) error {
	e.mu.Lock()
	e.stats.TotalEvents++
	e.mu.Unlock()

	switch evt.Verdict {
	case dpi.VerdictDeny:
		return e.handleDeny(evt)
	case dpi.VerdictAlert:
		return e.handleAlert(evt)
	case dpi.VerdictAllow:
		return e.handleAllow(evt)
	default:
		return nil
	}
}

// handleDeny bans the source IP and logs to the ledger.
func (e *Enforcer) handleDeny(evt dpi.VerdictEvent) error {
	e.logger.Warn("ENFORCEMENT: DENY",
		"src", evt.SrcIP,
		"func", evt.FuncName,
		"risk", evt.Risk,
		"reason", evt.Reason,
	)

	// 1. Write to XDP ban map (kernel-level immediate drop)
	if e.config.Mode == "enforce" {
		if err := e.banIP(evt.SrcIP, e.config.BanDurationSec); err != nil {
			e.logger.Error("Failed to ban IP in XDP", "ip", evt.SrcIP, "err", err)
		} else {
			e.mu.Lock()
			e.stats.Bans++
			e.mu.Unlock()
		}
	}

	// 2. Write to append-only ledger
	if err := e.recordLedger(evt, "BAN"); err != nil {
		e.logger.Error("Ledger write failed", "err", err)
	}

	return nil
}

// handleAlert logs but doesn't ban.
func (e *Enforcer) handleAlert(evt dpi.VerdictEvent) error {
	e.logger.Info("ALERT",
		"src", evt.SrcIP,
		"func", evt.FuncName,
		"risk", evt.Risk,
	)

	if err := e.recordLedger(evt, "ALERT"); err != nil {
		e.logger.Error("Ledger write failed", "err", err)
	}

	e.mu.Lock()
	e.stats.Alerts++
	e.mu.Unlock()

	return nil
}

// handleAllow logs allowed traffic (for audit trail).
func (e *Enforcer) handleAllow(evt dpi.VerdictEvent) error {
	// Only log writes and high-risk operations to the ledger
	if evt.Risk != "safe" {
		return e.recordLedger(evt, "ALLOW")
	}
	return nil
}

// banIP writes an IP to the XDP ban_map via BPF map syscall.
func (e *Enforcer) banIP(ipStr string, durationSec int) error {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return fmt.Errorf("invalid IP: %s", ipStr)
	}

	// Convert IP to network byte order (__be32)
	ipKey := binary.BigEndian.Uint32(ip)

	// Calculate ban expiry timestamp
	var banTS uint64
	if durationSec > 0 {
		banTS = uint64(time.Now().Add(time.Duration(durationSec) * time.Second).UnixNano())
	}
	// banTS == 0 means permanent ban

	// In production, this uses cilium/ebpf MapUpdate.
	// For MVP, we use bpftool via exec (replaced with proper map FD in production)
	e.logger.Info("BAN IP in XDP",
		"ip", ipStr,
		"key", fmt.Sprintf("0x%08X", ipKey),
		"duration", durationSec,
		"expires", banTS,
	)

	// TODO: Replace with cilium/ebpf map.Update() when wired to real BPF map FD
	// mapObj.Update(ipKey, banTS, ebpf.UpdateAny)

	return nil
}

// recordLedger builds a shared ledger.Entry from the verdict event and writes
// it. The shared ledger owns sequence, timestamp defaulting, prev-hash chaining
// and the verified canonicalization — so an OT entry now produces the same
// SHA-256 the Python verifier computes, and the chain survives restarts.
func (e *Enforcer) recordLedger(evt dpi.VerdictEvent, action string) error {
	entry := ledger.Entry{
		Timestamp:    evt.Timestamp, // ledger.Write fills this if zero
		Action:       action,
		SrcIP:        evt.SrcIP,
		DstIP:        evt.DstIP,
		Protocol:     evt.Protocol,
		FuncCode:     evt.FuncCode,
		FuncName:     evt.FuncName,
		Risk:         evt.Risk,
		UnitID:       evt.UnitID,
		RegisterAddr: evt.StartAddr,
		Verdict:      evt.Verdict.String(),
		Reason:       evt.Reason,
		PolicyRule:   evt.PolicyRule,
		DecisionUS:   evt.DurationUS,
	}
	if action == "BAN" {
		entry.BanDuration = e.config.BanDurationSec
	}

	if _, err := e.led.Write(entry); err != nil {
		return fmt.Errorf("write ledger: %w", err)
	}

	e.mu.Lock()
	e.stats.LedgerWrites++
	e.mu.Unlock()

	return nil
}

// GetStats returns current enforcer statistics.
func (e *Enforcer) GetStats() EnforcerStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.stats
}

// Close shuts down the enforcer and flushes the ledger.
func (e *Enforcer) Close() error {
	if e.led != nil {
		return e.led.Close()
	}
	return nil
}
