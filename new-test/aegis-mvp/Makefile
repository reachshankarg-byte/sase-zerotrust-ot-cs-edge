# Aegis Forge Edge — Build System
# Requires: go 1.22+, clang 15+, llvm, libbpf-dev, bpftool

.PHONY: all bpf gateway ledger dashboard clean install test

VERSION := mvp-1.0.0
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
LDFLAGS := -ldflags "-X main.Version=$(VERSION)-$(COMMIT)"

CLANG     := clang
BPF_FLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 \
             -I/usr/include/bpf -I./bpf

BUILD_DIR := ./build
BIN_DIR   := $(BUILD_DIR)/bin

# ─── Build All ────────────────────────────────────────────────────────
all: bpf gateway

# ─── BPF Programs ─────────────────────────────────────────────────────
bpf: $(BUILD_DIR)/aegis_xdp.o $(BUILD_DIR)/tc_classify.o

$(BUILD_DIR)/aegis_xdp.o: bpf/aegis_xdp.c bpf/common.h
	@mkdir -p $(BUILD_DIR)
	$(CLANG) $(BPF_FLAGS) -c $< -o $@
	@echo "✓ Built XDP program"

$(BUILD_DIR)/tc_classify.o: bpf/tc_classify.c bpf/common.h
	@mkdir -p $(BUILD_DIR)
	$(CLANG) $(BPF_FLAGS) -c $< -o $@
	@echo "✓ Built TC-BPF classifier"

# ─── Go Binaries ──────────────────────────────────────────────────────
gateway:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build $(LDFLAGS) -o $(BIN_DIR)/aegis-gateway ./cmd/gateway/
	@echo "✓ Built aegis-gateway"

ledger:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build $(LDFLAGS) -o $(BIN_DIR)/aegis-ledger ./cmd/ledger/
	@echo "✓ Built aegis-ledger"

# ─── Tests ────────────────────────────────────────────────────────────
test:
	go test ./pkg/modbus/ -v
	go test ./pkg/opaengine/ -v
	go test ./internal/... -v

test-modbus:
	go test ./pkg/modbus/ -v -run TestParse

test-policy:
	@echo "Testing OPA policies..."
	opa eval -d policies/ -i test/modbus_read_allowed.json "data.modbus.allow"
	opa eval -d policies/ -i test/modbus_write_denied.json "data.modbus.allow"

# ─── Install ──────────────────────────────────────────────────────────
install: all
	@echo "Installing Aegis Forge Edge..."
	install -d /etc/aegis/policies
	install -d /var/lib/aegis
	install -d /opt/aegis/bpf
	install -m 755 $(BIN_DIR)/aegis-gateway /usr/local/bin/
	install -m 644 $(BUILD_DIR)/aegis_xdp.o /opt/aegis/bpf/
	install -m 644 $(BUILD_DIR)/tc_classify.o /opt/aegis/bpf/
	install -m 644 policies/*.rego /etc/aegis/policies/
	test -f /etc/aegis/aegis.yaml || \
		install -m 600 configs/aegis.yaml.example /etc/aegis/aegis.yaml
	install -m 644 systemd/*.service /etc/systemd/system/
	systemctl daemon-reload
	@echo "✓ Installed. Edit /etc/aegis/aegis.yaml, then:"
	@echo "  sudo systemctl start aegis-gateway"

# ─── Clean ────────────────────────────────────────────────────────────
clean:
	rm -rf $(BUILD_DIR)
	@echo "✓ Cleaned"

# ─── Dev Helpers ──────────────────────────────────────────────────────
# Run gateway in dev mode with local config
dev: gateway
	$(BIN_DIR)/aegis-gateway --config configs/aegis.yaml.example

# Generate test Modbus traffic (requires pymodbus)
sim-modbus:
	python3 test/sim_modbus_client.py

# Watch BPF metrics
watch-metrics:
	watch -n 1 'bpftool map dump name metrics_map 2>/dev/null || echo "XDP not loaded"'

# Show current ban list
show-bans:
	bpftool map dump name ban_map 2>/dev/null || echo "XDP not loaded"

# Verify ledger chain integrity
verify-ledger:
	python3 test/verify_ledger.py /var/lib/aegis/ledger.jsonl
