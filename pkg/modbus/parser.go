// Package modbus implements a Modbus TCP deep packet inspection engine.
//
// This is the core differentiator of Aegis Forge. No SASE vendor and no
// OT visibility vendor performs function-code-level enforcement at the
// network edge with policy-as-code (OPA/Rego) driving the decisions.
//
// Modbus TCP frame structure:
//   [MBAP Header (7 bytes)] [PDU]
//   MBAP: TransactionID(2) | ProtocolID(2) | Length(2) | UnitID(1)
//   PDU:  FunctionCode(1) | Data(variable)
//
// We parse just enough to extract the function code, unit ID, and for
// read/write functions, the register address and quantity. This feeds
// into OPA for policy decisions.
package modbus

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// FunctionCode represents a Modbus function code.
type FunctionCode uint8

const (
	// Read functions (typically safe)
	ReadCoils          FunctionCode = 0x01
	ReadDiscreteInputs FunctionCode = 0x02
	ReadHoldingRegs    FunctionCode = 0x03
	ReadInputRegs      FunctionCode = 0x04

	// Single write functions (potentially dangerous)
	WriteSingleCoil FunctionCode = 0x05
	WriteSingleReg  FunctionCode = 0x06

	// Multiple write functions (most dangerous)
	WriteMultipleCoils FunctionCode = 0x0F
	WriteMultipleRegs  FunctionCode = 0x10

	// Diagnostic / other
	ReadExceptionStatus FunctionCode = 0x07
	Diagnostics         FunctionCode = 0x08
	GetCommEventCounter FunctionCode = 0x0B
	GetCommEventLog     FunctionCode = 0x0C
	ReportSlaveID       FunctionCode = 0x11
	ReadFileRecord      FunctionCode = 0x14
	WriteFileRecord     FunctionCode = 0x15
	MaskWriteReg        FunctionCode = 0x16
	ReadWriteMultiRegs  FunctionCode = 0x17
	ReadFIFOQueue       FunctionCode = 0x18

	// Encapsulated interface transport
	MEI FunctionCode = 0x2B
)

// String returns a human-readable name for the function code.
func (fc FunctionCode) String() string {
	names := map[FunctionCode]string{
		ReadCoils: "ReadCoils", ReadDiscreteInputs: "ReadDiscreteInputs",
		ReadHoldingRegs: "ReadHoldingRegisters", ReadInputRegs: "ReadInputRegisters",
		WriteSingleCoil: "WriteSingleCoil", WriteSingleReg: "WriteSingleRegister",
		WriteMultipleCoils: "WriteMultipleCoils", WriteMultipleRegs: "WriteMultipleRegisters",
		Diagnostics: "Diagnostics", ReadWriteMultiRegs: "ReadWriteMultipleRegisters",
		MEI: "MEI",
	}
	if name, ok := names[fc]; ok {
		return name
	}
	return fmt.Sprintf("Unknown(0x%02X)", uint8(fc))
}

// IsWrite returns true if this function code modifies PLC state.
func (fc FunctionCode) IsWrite() bool {
	switch fc {
	case WriteSingleCoil, WriteSingleReg, WriteMultipleCoils,
		WriteMultipleRegs, WriteFileRecord, MaskWriteReg,
		ReadWriteMultiRegs:
		return true
	}
	return false
}

// Risk returns a risk level: "safe", "caution", "dangerous".
func (fc FunctionCode) Risk() string {
	switch {
	case fc == ReadCoils || fc == ReadDiscreteInputs ||
		fc == ReadHoldingRegs || fc == ReadInputRegs:
		return "safe"
	case fc == WriteSingleCoil || fc == WriteSingleReg:
		return "caution"
	case fc.IsWrite():
		return "dangerous"
	default:
		return "unknown"
	}
}

// MBAPHeader is the Modbus Application Protocol header (7 bytes).
type MBAPHeader struct {
	TransactionID uint16
	ProtocolID    uint16 // Always 0x0000 for Modbus TCP
	Length        uint16 // Remaining bytes (UnitID + PDU)
	UnitID        uint8
}

// ParsedRequest represents a fully parsed Modbus TCP request.
type ParsedRequest struct {
	Timestamp     time.Time
	SrcIP         net.IP
	DstIP         net.IP
	SrcPort       uint16
	DstPort       uint16
	Header        MBAPHeader
	FunctionCode  FunctionCode
	StartAddress  uint16 // For read/write: starting register/coil address
	Quantity      uint16 // For read/write: number of registers/coils
	WriteData     []byte // For write: the data being written
	RawPDU        []byte // Full PDU for logging
	IsException   bool   // True if response is an exception
	ExceptionCode uint8  // Exception code if IsException
}

// ParseMBAPHeader parses the 7-byte MBAP header from a byte slice.
func ParseMBAPHeader(data []byte) (*MBAPHeader, error) {
	if len(data) < 7 {
		return nil, fmt.Errorf("MBAP header too short: %d bytes", len(data))
	}
	h := &MBAPHeader{
		TransactionID: binary.BigEndian.Uint16(data[0:2]),
		ProtocolID:    binary.BigEndian.Uint16(data[2:4]),
		Length:        binary.BigEndian.Uint16(data[4:6]),
		UnitID:        data[6],
	}
	if h.ProtocolID != 0x0000 {
		return nil, fmt.Errorf("not Modbus TCP: protocol ID 0x%04X", h.ProtocolID)
	}
	if h.Length < 2 || h.Length > 256 {
		return nil, fmt.Errorf("invalid MBAP length: %d", h.Length)
	}
	return h, nil
}

// ParseRequest parses a complete Modbus TCP request from raw TCP payload.
func ParseRequest(payload []byte, srcIP, dstIP net.IP, srcPort, dstPort uint16) (*ParsedRequest, error) {
	header, err := ParseMBAPHeader(payload)
	if err != nil {
		return nil, fmt.Errorf("MBAP parse: %w", err)
	}

	// PDU starts at byte 7
	pduStart := 7
	pduLen := int(header.Length) - 1 // Length includes UnitID
	if pduStart+pduLen > len(payload) {
		return nil, fmt.Errorf("PDU truncated: need %d, have %d", pduLen, len(payload)-pduStart)
	}

	pdu := payload[pduStart : pduStart+pduLen]
	if len(pdu) < 1 {
		return nil, fmt.Errorf("empty PDU")
	}

	fc := FunctionCode(pdu[0])
	req := &ParsedRequest{
		Timestamp:    time.Now(),
		SrcIP:        srcIP,
		DstIP:        dstIP,
		SrcPort:      srcPort,
		DstPort:      dstPort,
		Header:       *header,
		FunctionCode: fc,
		RawPDU:       pdu,
	}

	// Check if this is an exception response (function code has high bit set)
	if pdu[0]&0x80 != 0 {
		req.IsException = true
		req.FunctionCode = FunctionCode(pdu[0] & 0x7F)
		if len(pdu) >= 2 {
			req.ExceptionCode = pdu[1]
		}
		return req, nil
	}

	// Parse register address and quantity for common function codes
	if len(pdu) >= 5 {
		switch fc {
		case ReadCoils, ReadDiscreteInputs, ReadHoldingRegs, ReadInputRegs:
			req.StartAddress = binary.BigEndian.Uint16(pdu[1:3])
			req.Quantity = binary.BigEndian.Uint16(pdu[3:5])

		case WriteSingleCoil, WriteSingleReg:
			req.StartAddress = binary.BigEndian.Uint16(pdu[1:3])
			req.Quantity = 1
			if len(pdu) >= 5 {
				req.WriteData = pdu[3:5]
			}

		case WriteMultipleCoils, WriteMultipleRegs:
			req.StartAddress = binary.BigEndian.Uint16(pdu[1:3])
			req.Quantity = binary.BigEndian.Uint16(pdu[3:5])
			if len(pdu) >= 6 {
				byteCount := int(pdu[5])
				if len(pdu) >= 6+byteCount {
					req.WriteData = pdu[6 : 6+byteCount]
				}
			}
		}
	}

	return req, nil
}

// ToOPAInput converts the parsed request into a map suitable for OPA evaluation.
func (r *ParsedRequest) ToOPAInput() map[string]interface{} {
	return map[string]interface{}{
		"src_ip":         r.SrcIP.String(),
		"dst_ip":         r.DstIP.String(),
		"src_port":       r.SrcPort,
		"dst_port":       r.DstPort,
		"unit_id":        r.Header.UnitID,
		"function_code":  uint8(r.FunctionCode),
		"function_name":  r.FunctionCode.String(),
		"is_write":       r.FunctionCode.IsWrite(),
		"risk":           r.FunctionCode.Risk(),
		"start_address":  r.StartAddress,
		"quantity":        r.Quantity,
		"has_write_data": len(r.WriteData) > 0,
		"timestamp":      r.Timestamp.Unix(),
		"hour_of_day":    r.Timestamp.Hour(),
		"day_of_week":    r.Timestamp.Weekday().String(),
	}
}
