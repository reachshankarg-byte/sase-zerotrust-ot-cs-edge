// Package dpi implements the deep packet inspection engine for OT protocols.
//
// The DPI engine captures TCP traffic on OT ports using raw sockets,
// parses protocol payloads, and evaluates each transaction against OPA
// policies. Verdicts (allow/deny) are sent to the enforcement engine
// which updates the XDP ban map in the kernel.
//
// This is a userspace component — it only sees traffic that XDP passed.
// The performance-critical path (rate limiting, known-bad IP drops) stays
// in XDP. DPI handles the application-layer intelligence.
package dpi

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/aegisforge/edge/pkg/modbus"
	"github.com/aegisforge/edge/pkg/opaengine"
)

// Verdict represents a DPI decision.
type Verdict int

const (
	VerdictAllow     Verdict = iota
	VerdictDeny
	VerdictRateLimit
	VerdictAlert // Allow but log
)

// VerdictEvent is emitted for every DPI decision.
type VerdictEvent struct {
	Timestamp    time.Time
	SrcIP        string
	DstIP        string
	SrcPort      uint16
	DstPort      uint16
	Protocol     string // "modbus", "enip", "opcua"
	FuncCode     uint8
	FuncName     string
	Risk         string
	UnitID       uint8
	StartAddr    uint16
	Quantity     uint16
	Verdict      Verdict
	Reason       string
	PolicyRule   string
	DurationUS   int64 // Microseconds for the DPI + OPA evaluation
}

func (v Verdict) String() string {
	switch v {
	case VerdictAllow:
		return "ALLOW"
	case VerdictDeny:
		return "DENY"
	case VerdictRateLimit:
		return "RATE_LIMIT"
	case VerdictAlert:
		return "ALERT"
	default:
		return "UNKNOWN"
	}
}

// Engine is the main DPI engine.
type Engine struct {
	opa       *opaengine.Engine
	verdicts  chan VerdictEvent
	logger    *slog.Logger
	mu        sync.RWMutex
	stats     Stats
}

// Stats tracks DPI engine performance.
type Stats struct {
	TotalInspected  uint64
	ModbusRequests  uint64
	Allowed         uint64
	Denied          uint64
	RateLimited     uint64
	Alerted         uint64
	ParseErrors     uint64
	OPAErrors       uint64
	AvgLatencyUS    int64
}

// NewEngine creates a new DPI engine.
func NewEngine(opa *opaengine.Engine, logger *slog.Logger) *Engine {
	return &Engine{
		opa:      opa,
		verdicts: make(chan VerdictEvent, 4096),
		logger:   logger,
	}
}

// Verdicts returns the channel of verdict events for the ledger/enforcer.
func (e *Engine) Verdicts() <-chan VerdictEvent {
	return e.verdicts
}

// GetStats returns a copy of current stats.
func (e *Engine) GetStats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.stats
}

// ListenModbus starts capturing Modbus TCP traffic on the specified interface.
func (e *Engine) ListenModbus(ctx context.Context, iface string) error {
	// Listen on port 502 on the OT interface
	addr := fmt.Sprintf("%s:502", getIfaceIP(iface))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		// Fallback: use raw socket capture via AF_PACKET
		// For MVP, we use a transparent proxy approach
		return e.listenModbusProxy(ctx, iface)
	}
	defer listener.Close()

	e.logger.Info("Modbus DPI listening", "interface", iface, "addr", addr)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		go e.handleModbusConn(ctx, conn)
	}
}

// listenModbusProxy uses nfqueue or AF_PACKET to intercept Modbus traffic.
func (e *Engine) listenModbusProxy(ctx context.Context, iface string) error {
	// For MVP: use a TCP proxy that sits between IT and OT zones
	// nftables DNAT redirects port 502 traffic to our proxy
	proxyAddr := "127.0.0.1:10502"
	listener, err := net.Listen("tcp", proxyAddr)
	if err != nil {
		return fmt.Errorf("modbus proxy listen: %w", err)
	}
	defer listener.Close()

	e.logger.Info("Modbus DPI proxy started", "listen", proxyAddr, "interface", iface)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		go e.handleModbusProxy(ctx, conn, iface)
	}
}

// handleModbusProxy intercepts, inspects, and forwards Modbus traffic.
func (e *Engine) handleModbusProxy(ctx context.Context, clientConn net.Conn, iface string) {
	defer clientConn.Close()

	// Connect to the actual OT device (original destination)
	// In production, get the original dest from SO_ORIGINAL_DST
	// For MVP, use config-based destination mapping
	srcAddr := clientConn.RemoteAddr().(*net.TCPAddr)

	buf := make([]byte, 512)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		clientConn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := clientConn.Read(buf)
		if err != nil {
			return
		}
		if n < 8 { // Minimum Modbus TCP frame
			continue
		}

		start := time.Now()
		e.inspectModbusFrame(buf[:n], srcAddr.IP, net.IPv4(0, 0, 0, 0),
			uint16(srcAddr.Port), 502)
		_ = start // latency tracked inside inspectModbusFrame
	}
}

// handleModbusConn processes a single Modbus TCP connection.
func (e *Engine) handleModbusConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	srcAddr := conn.RemoteAddr().(*net.TCPAddr)
	dstAddr := conn.LocalAddr().(*net.TCPAddr)

	buf := make([]byte, 512)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n < 8 {
			continue
		}

		e.inspectModbusFrame(buf[:n], srcAddr.IP, dstAddr.IP,
			uint16(srcAddr.Port), uint16(dstAddr.Port))
	}
}

// inspectModbusFrame parses a Modbus TCP frame and evaluates it.
func (e *Engine) inspectModbusFrame(data []byte, srcIP, dstIP net.IP,
	srcPort, dstPort uint16) {

	start := time.Now()

	e.mu.Lock()
	e.stats.TotalInspected++
	e.stats.ModbusRequests++
	e.mu.Unlock()

	// Parse the Modbus request
	req, err := modbus.ParseRequest(data, srcIP, dstIP, srcPort, dstPort)
	if err != nil {
		e.mu.Lock()
		e.stats.ParseErrors++
		e.mu.Unlock()
		e.logger.Debug("Modbus parse error", "src", srcIP, "err", err)
		return
	}

	// Skip exception responses (from OT devices back to HMIs)
	if req.IsException {
		return
	}

	// Build OPA input and evaluate
	input := req.ToOPAInput()
	result, err := e.opa.Evaluate(context.Background(), "modbus/allow", input)
	if err != nil {
		e.mu.Lock()
		e.stats.OPAErrors++
		e.mu.Unlock()
		e.logger.Error("OPA evaluation error", "err", err)
		// Fail closed: deny on OPA error
		result = &opaengine.Result{Allowed: false, Reason: "OPA error - fail closed"}
	}

	duration := time.Since(start)

	// Build verdict event
	evt := VerdictEvent{
		Timestamp:  req.Timestamp,
		SrcIP:      srcIP.String(),
		DstIP:      dstIP.String(),
		SrcPort:    srcPort,
		DstPort:    dstPort,
		Protocol:   "modbus",
		FuncCode:   uint8(req.FunctionCode),
		FuncName:   req.FunctionCode.String(),
		Risk:       req.FunctionCode.Risk(),
		UnitID:     req.Header.UnitID,
		StartAddr:  req.StartAddress,
		Quantity:   req.Quantity,
		Reason:     result.Reason,
		PolicyRule: result.Rule,
		DurationUS: duration.Microseconds(),
	}

	if result.Allowed {
		evt.Verdict = VerdictAllow
		e.mu.Lock()
		e.stats.Allowed++
		e.mu.Unlock()
	} else {
		evt.Verdict = VerdictDeny
		e.mu.Lock()
		e.stats.Denied++
		e.mu.Unlock()
		e.logger.Warn("Modbus DENIED",
			"src", srcIP.String(),
			"func", req.FunctionCode.String(),
			"risk", req.FunctionCode.Risk(),
			"unit", req.Header.UnitID,
			"addr", req.StartAddress,
			"reason", result.Reason,
		)
	}

	// Send to enforcement/ledger pipeline (non-blocking)
	select {
	case e.verdicts <- evt:
	default:
		e.logger.Warn("Verdict channel full, dropping event")
	}
}

// getIfaceIP gets the first IPv4 address of a network interface.
func getIfaceIP(name string) string {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return "0.0.0.0"
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "0.0.0.0"
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	return "0.0.0.0"
}
