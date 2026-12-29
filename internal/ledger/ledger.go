// Package ledger is the single, shared, tamper-evident chained-ledger
// implementation for BOTH the agent gateway and the OT edge build.
//
// WHY THIS EXISTS (2a-8):
//   Previously each path had its own ledger writer. The agent path's
//   canonicalization was verified correct (matches the Python verifier's
//   json.dumps(sort_keys=True)). The OT path (internal/enforce/enforcer.go)
//   hashed raw json.Marshal(entry) — which does NOT match the verifier because:
//     (1) json.Marshal does not sort keys; json.dumps(sort_keys=True) does
//     (2) it did not exclude the "hash" field the way the verifier does
//     (3) json.Marshal uses ","/":" ; json.dumps default uses ", "/": "
//   => every OT entry failed the verifier. This package fixes that by making
//   BOTH paths use the ONE canonicalization proven correct on the agent side.
//
// CANONICAL SPEC (must match tools/verify_ledger.py and compliance_report.py):
//   canonical = json.dumps(entry_without_hash, sort_keys=True)
//     - keys sorted recursively
//     - ", " and ": " separators (json.dumps default, no indent)
//     - ensure_ascii=True: non-ASCII escaped as \uXXXX (surrogate pairs > U+FFFF)
//     - <, >, & left literal (Python does NOT escape them)
//     - the "hash" field excluded from the hash input
//   hash = sha256(canonical)
//
// NOTE: Go's own encoding/json does the OPPOSITE on two counts — it leaves
// non-ASCII raw and HTML-escapes <>& — so the leaf encoder below is hand-written
// to match Python exactly rather than relying on json.Marshal. This was proven
// byte-for-byte against compliance_report.py including em-dash, <, & and emoji.
//
// The Entry struct carries the common fields plus all agent-specific and
// OT-specific fields as omitempty — so an agent entry and an OT entry both
// serialize cleanly through the same canonicalizer and both verify against the
// same Python verifier. The verifier's recursive key-sort makes the differing
// field sets a non-issue.
package ledger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Entry is a single tamper-evident ledger record, shared by agent and OT paths.
// Common fields are always present; path-specific fields use omitempty so an
// entry only carries the fields relevant to its source.
type Entry struct {
	// ── chain + common ──
	Sequence  uint64    `json:"seq"`
	Timestamp time.Time `json:"ts"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
	Action    string    `json:"action"`
	SrcIP     string    `json:"src_ip"`
	Verdict   string    `json:"verdict"`
	Reason    string    `json:"reason"`

	// ── agent-path fields (omitempty) ──
	AgentID     string                 `json:"agent_id,omitempty"`
	Parameters  map[string]interface{} `json:"parameters,omitempty"`
	Containment string                 `json:"containment,omitempty"`

	// ── OT-path fields (omitempty) ──
	DstIP        string `json:"dst_ip,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	FuncCode     uint8  `json:"func_code,omitempty"`
	FuncName     string `json:"func_name,omitempty"`
	Risk         string `json:"risk,omitempty"`
	UnitID       uint8  `json:"unit_id,omitempty"`
	RegisterAddr uint16 `json:"register_addr,omitempty"`
	PolicyRule   string `json:"policy_rule,omitempty"`
	BanDuration  int    `json:"ban_duration_sec,omitempty"`
	DecisionUS   int64  `json:"decision_us,omitempty"`
}

// Ledger is an append-only, hash-chained, persistent ledger. Safe for
// concurrent writers.
type Ledger struct {
	mu       sync.Mutex
	file     *os.File
	seq      uint64
	prevHash string
}

const genesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Open opens (or creates) the ledger at path and resumes the chain from the
// last entry, so restart does not break the chain.
func Open(path string) (*Ledger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open ledger %s: %w", path, err)
	}
	l := &Ledger{file: f, prevHash: genesisPrevHash}

	// Resume: scan existing entries, pick up seq + prevHash from the last one.
	scanner := bufio.NewScanner(f)
	// allow long lines (parameters maps can be large)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var last *Entry
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err == nil {
			ecopy := e
			last = &ecopy
		}
	}
	if last != nil {
		l.seq = last.Sequence
		l.prevHash = last.Hash
	}
	return l, nil
}

// Write hashes the entry (chained to the previous), persists it as one JSON
// line, and fsyncs. It sets Sequence, Timestamp (if zero), PrevHash and Hash.
// Returns the written entry (with Hash populated).
func (l *Ledger) Write(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	e.Sequence = l.seq
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	e.PrevHash = l.prevHash
	e.Hash = "" // excluded from the hash input

	canonical, err := canonicalJSON(e)
	if err != nil {
		return e, fmt.Errorf("canonicalize: %w", err)
	}
	sum := sha256.Sum256(canonical)
	e.Hash = hex.EncodeToString(sum[:])
	l.prevHash = e.Hash

	line, err := json.Marshal(e)
	if err != nil {
		return e, fmt.Errorf("marshal entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := l.file.Write(line); err != nil {
		return e, fmt.Errorf("write: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return e, fmt.Errorf("sync: %w", err)
	}
	return e, nil
}

// Close closes the underlying file.
func (l *Ledger) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

// Seq returns the current (last written) sequence number.
func (l *Ledger) Seq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

// ── Canonicalization (the ONE verified implementation) ─────────────────────
//
// Reproduces Python's json.dumps(obj, sort_keys=True) BYTE-FOR-BYTE, which is
// the only thing that makes the SHA-256 match the Python verifiers
// (tools/verify_ledger.py and compliance_report.py):
//
//   - keys sorted (recursively)
//   - ", " and ": " separators (json.dumps default, no indent)
//   - ensure_ascii=True: every code point outside 0x20..0x7e is escaped as
//     \uXXXX (lowercase), with surrogate pairs for code points > 0xFFFF
//   - <, > and & are NOT escaped (Python leaves them literal; Go's own
//     json.Marshal would wrongly turn them into < etc.)
//   - the "hash" field excluded from the hash input (the verifier pops it)
//
// IMPORTANT: Go's encoding/json does the OPPOSITE of Python on two counts — it
// leaves non-ASCII raw and HTML-escapes <>& — so we CANNOT lean on json.Marshal
// for the string/number leaves. We emit them ourselves. Numbers are decoded
// with UseNumber() and emitted verbatim; the ledger schema is integer-valued,
// so the textual token already matches what Python's int round-trip produces.

func canonicalJSON(v interface{}) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep integers exact; avoid float64 reformatting
	var m map[string]interface{}
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "hash")

	var buf bytes.Buffer
	if err := marshalCanonical(&buf, m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalCanonical(buf *bytes.Buffer, v interface{}) error {
	switch t := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteString(", ")
			}
			writePyString(buf, k)
			buf.WriteString(": ")
			if err := marshalCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []interface{}:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteString(", ")
			}
			if err := marshalCanonical(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case string:
		writePyString(buf, t)
	case json.Number:
		buf.WriteString(t.String())
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case nil:
		buf.WriteString("null")
	default:
		return fmt.Errorf("canonical: unsupported type %T", v)
	}
	return nil
}

// writePyString writes s as Python's json.dumps(ensure_ascii=True) would:
// standard short escapes, \u00xx for other control chars, literal for
// 0x20..0x7e (including <, >, &), and \uXXXX (surrogate pair when needed) for
// everything non-ASCII.
func writePyString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			switch {
			case r >= 0x20 && r <= 0x7e:
				buf.WriteRune(r)
			case r > 0xFFFF:
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(buf, `\u%04x\u%04x`, r1, r2)
			default:
				fmt.Fprintf(buf, `\u%04x`, r)
			}
		}
	}
	buf.WriteByte('"')
}

// Verify re-reads a ledger file and checks the full hash chain. Returns
// (ok, failingSeq, message). It mirrors the Python verifier exactly, so a
// PASS here means a PASS there.
func Verify(path string) (bool, uint64, string) {
	f, err := os.Open(path)
	if err != nil {
		return false, 0, fmt.Sprintf("open: %v", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	prev := genesisPrevHash
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return false, 0, fmt.Sprintf("bad json: %v", err)
		}
		if e.PrevHash != prev {
			return false, e.Sequence, fmt.Sprintf("prev_hash mismatch at seq %d", e.Sequence)
		}
		stored := e.Hash
		e.Hash = ""
		canonical, err := canonicalJSON(e)
		if err != nil {
			return false, e.Sequence, fmt.Sprintf("canonicalize: %v", err)
		}
		sum := sha256.Sum256(canonical)
		if hex.EncodeToString(sum[:]) != stored {
			return false, e.Sequence, fmt.Sprintf("hash mismatch at seq %d", e.Sequence)
		}
		prev = stored
	}
	return true, 0, "intact"
}
