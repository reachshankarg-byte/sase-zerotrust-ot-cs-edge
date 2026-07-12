package modbus

import (
	"net"
	"testing"
)

func TestParseMBAPHeader(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
		wantUID uint8
		wantFC  FunctionCode
	}{
		{
			name: "valid read holding registers",
			// TransID=0x0001, Proto=0x0000, Len=0x0006, Unit=0x01, FC=0x03, Addr=0x0000, Qty=0x000A
			data:    []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x0A},
			wantErr: false,
			wantUID: 1,
			wantFC:  ReadHoldingRegs,
		},
		{
			name: "valid write single register",
			// TransID=0x0002, Proto=0x0000, Len=0x0006, Unit=0x01, FC=0x06, Addr=0x0028, Val=0x00FF
			data:    []byte{0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x28, 0x00, 0xFF},
			wantErr: false,
			wantUID: 1,
			wantFC:  WriteSingleReg,
		},
		{
			name: "valid write multiple registers",
			// TransID=0x0003, Proto=0x0000, Len=0x000B, Unit=0x03, FC=0x10,
			// Addr=0x0064, Qty=0x0002, ByteCount=0x04, Data=0x00 0x0A 0x01 0x02
			data: []byte{0x00, 0x03, 0x00, 0x00, 0x00, 0x0B, 0x03, 0x10,
				0x00, 0x64, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02},
			wantErr: false,
			wantUID: 3,
			wantFC:  WriteMultipleRegs,
		},
		{
			name:    "too short",
			data:    []byte{0x00, 0x01, 0x00},
			wantErr: true,
		},
		{
			name: "wrong protocol ID",
			data: []byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x01, 0x03,
				0x00, 0x00, 0x00, 0x0A},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr {
				_, err := ParseMBAPHeader(tt.data)
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}

			req, err := ParseRequest(tt.data,
				net.IPv4(10, 0, 1, 10), net.IPv4(10, 0, 2, 10), 49152, 502)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if req.Header.UnitID != tt.wantUID {
				t.Errorf("UnitID = %d, want %d", req.Header.UnitID, tt.wantUID)
			}
			if req.FunctionCode != tt.wantFC {
				t.Errorf("FunctionCode = %v, want %v", req.FunctionCode, tt.wantFC)
			}
		})
	}
}

func TestFunctionCodeClassification(t *testing.T) {
	readCodes := []FunctionCode{ReadCoils, ReadDiscreteInputs, ReadHoldingRegs, ReadInputRegs}
	for _, fc := range readCodes {
		if fc.IsWrite() {
			t.Errorf("%v should not be a write", fc)
		}
		if fc.Risk() != "safe" {
			t.Errorf("%v risk should be safe, got %s", fc, fc.Risk())
		}
	}

	writeCodes := []FunctionCode{WriteMultipleCoils, WriteMultipleRegs}
	for _, fc := range writeCodes {
		if !fc.IsWrite() {
			t.Errorf("%v should be a write", fc)
		}
		if fc.Risk() != "dangerous" {
			t.Errorf("%v risk should be dangerous, got %s", fc, fc.Risk())
		}
	}
}

func TestToOPAInput(t *testing.T) {
	data := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03,
		0x00, 0x0A, 0x00, 0x05}

	req, err := ParseRequest(data,
		net.IPv4(10, 0, 1, 10), net.IPv4(10, 0, 2, 10), 49152, 502)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	input := req.ToOPAInput()

	if input["src_ip"] != "10.0.1.10" {
		t.Errorf("src_ip = %v, want 10.0.1.10", input["src_ip"])
	}
	if input["function_code"] != uint8(3) {
		t.Errorf("function_code = %v, want 3", input["function_code"])
	}
	if input["is_write"] != false {
		t.Error("is_write should be false for ReadHoldingRegs")
	}
	if input["start_address"] != uint16(10) {
		t.Errorf("start_address = %v, want 10", input["start_address"])
	}
	if input["quantity"] != uint16(5) {
		t.Errorf("quantity = %v, want 5", input["quantity"])
	}
}
