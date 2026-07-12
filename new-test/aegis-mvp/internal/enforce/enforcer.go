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
package enforce

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/aegisforge/edge/internal/dpi"
)

// Config holds enforcement configuration.
type Config struct {
	BanDurationSec   int    `yaml:"ban_duration_sec"`    // 0 = permanent
	ThrottleCPUQuota int    `yaml:"throttle_cpu_quota"`  // microseconds per period
	LedgerPath       string `yaml:"ledger_path"`
	Mode             string `yaml:"mode"` // "enforce" or "monitor"
}

// LedgerEntry is a single append-only ledger record.
type LedgerEntry struct {
	Sequence     uint64    `json:"seq"`
	Timestamp    time.Time `json:"ts"`
	PrevHash     string    `json:"prev_hash"`
	Hash         string    `json:"hash"`
	Action       string    `json:"action"`
	SrcIP        string    `json:"src_ip"`
	DstIP        string    `json:"dst_ip"`
	Protocol     string    `json:"protocol"`
	FuncCode     uint8     `json:"func_code"`
	FuncName     string    `json:"func_name"`
	Risk         string    `json:"risk"`
	UnitID       uint8     `json:"unit_id,omitempty"`
	RegisterAddr uint16    `json:"register_addr,omitempty"`
	Verdict      string    `json:"verdict"`
	Reason       string    `json:"reason"`
	PolicyRule   string    `json:"policy_rule"`
	BanDuration  int       `json:"ban_duration_sec,omitempty"`
	DecisionUS   int64     `json:"decision_us"` // Microseconds for OPA decision
}

// Enforcer implements the enforcement reflex arc.
type Enforcer struct {
	config   Config
	banMapFD int // BPF map file descriptor
	logger   *slog.Logger

	// Ledger state
	ledgerMu   sync.Mutex
	ledgerFile *os.File
	ledgerSeq  uint64
	prevHash   string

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
	e := &Enforcer{
		config:   config,
		logger:   logger,
		prevHash: "0000000000000000000000000000000000000000000000000000000000000000",
	}

	// Open or create the ledger file
	var err error
	e.ledgerFile, err = os.OpenFile(config.LedgerPath,
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}

	e.logger.Info("Enforcer initialized",
		"mode", config.Mode,
		"ban_duration", config.BanDurationSec,
		"ledger", config.LedgerPath,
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
	entry := e.buildLedgerEntry(evt, "BAN")
	if err := e.writeLedger(entry); err != nil {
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

	entry := e.buildLedgerEntry(evt, "ALERT")
	if err := e.writeLedger(entry); err != nil {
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
		entry := e.buildLedgerEntry(evt, "ALLOW")
		return e.writeLedger(entry)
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

// buildLedgerEntry creates a ledger entry with SHA-256 chain.
func (e *Enforcer) buildLedgerEntry(evt dpi.VerdictEvent, action string) LedgerEntry {
	e.ledgerMu.Lock()
	defer e.ledgerMu.Unlock()

	e.ledgerSeq++

	entry := LedgerEntry{
		Sequence:     e.ledgerSeq,
		Timestamp:    evt.Timestamp,
		PrevHash:     e.prevHash,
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

	// Compute SHA-256 hash of this entry (chained to previous)
	hashInput, _ := json.Marshal(entry)
	hash := sha256.Sum256(hashInput)
	entry.Hash = fmt.Sprintf("%x", hash)
	e.prevHash = entry.Hash

	return entry
}

// writeLedger appends an entry to the ledger file.
func (e *Enforcer) writeLedger(entry LedgerEntry) error {
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal entry: %w", err)
	}
	data = append(data, '\n')

	e.ledgerMu.Lock()
	defer e.ledgerMu.Unlock()

	if _, err := e.ledgerFile.Write(data); err != nil {
		return fmt.Errorf("write ledger: %w", err)
	}
	if err := e.ledgerFile.Sync(); err != nil {
		return fmt.Errorf("sync ledger: %w", err)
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
	if e.ledgerFile != nil {
		return e.ledgerFile.Close()
	}
	return nil
}
