// Aegis Forge Edge Gateway — Main Entry Point
//
// This is the primary daemon that orchestrates all edge device functions:
//   - Loads configuration
//   - Initializes OPA policy engine
//   - Starts XDP program management
//   - Starts DPI engine (Modbus TCP inspection)
//   - Starts enforcement reflex arc
//   - Starts REST API and metrics server
//
// All components communicate through Go channels:
//   DPI Engine → (VerdictEvent) → Enforcer → (LedgerEntry) → Ledger
//                                          → (BanIP) → XDP Map
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/aegisforge/edge/internal/dpi"
	"github.com/aegisforge/edge/internal/enforce"
	"github.com/aegisforge/edge/pkg/opaengine"
	"gopkg.in/yaml.v3"
)

// Version is set at build time via ldflags.
var Version = "mvp-1.0.0-dev"

// Config mirrors the aegis.yaml structure.
type Config struct {
	Device struct {
		ID   string `yaml:"id"`
		Name string `yaml:"name"`
		Site string `yaml:"site"`
	} `yaml:"device"`

	Interfaces struct {
		WAN  string `yaml:"wan_iface"`
		OT   string `yaml:"ot_iface"`
		Mgmt string `yaml:"mgmt_iface"`
	} `yaml:"interfaces"`

	XDP struct {
		Mode        string `yaml:"mode"`
		DefaultRate int    `yaml:"default_rate_tps"`
		DefaultBurst int   `yaml:"default_burst"`
		EnforceMode bool   `yaml:"enforce_mode"`
	} `yaml:"xdp"`

	DPI struct {
		Enabled bool `yaml:"enabled"`
		Modbus  struct {
			Enabled    bool   `yaml:"enabled"`
			ListenMode string `yaml:"listen_mode"`
			ProxyPort  int    `yaml:"proxy_port"`
		} `yaml:"modbus"`
	} `yaml:"dpi"`

	OPA struct {
		PolicyDir   string `yaml:"policy_dir"`
		HotReload   bool   `yaml:"hot_reload"`
		DefaultDeny bool   `yaml:"default_deny"`
	} `yaml:"opa"`

	Enforce struct {
		Mode           string `yaml:"mode"`
		BanDurationSec int    `yaml:"ban_duration_sec"`
		ThrottleCPU    int    `yaml:"throttle_cpu_quota"`
		LedgerPath     string `yaml:"ledger_path"`
	} `yaml:"enforce"`

	API struct {
		Listen string `yaml:"listen"`
	} `yaml:"api"`

	Dashboard struct {
		Enabled   bool   `yaml:"enabled"`
		Listen    string `yaml:"listen"`
		StaticDir string `yaml:"static_dir"`
	} `yaml:"dashboard"`

	Logging struct {
		Level  string `yaml:"level"`
		Format string `yaml:"format"`
		Prometheus struct {
			Enabled bool   `yaml:"enabled"`
			Listen  string `yaml:"listen"`
		} `yaml:"prometheus"`
	} `yaml:"logging"`
}

func main() {
	configPath := flag.String("config", "/etc/aegis/aegis.yaml", "Path to config file")
	flag.Parse()

	// ── Load Configuration ──
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load config: %v\n", err)
		os.Exit(1)
	}

	// ── Setup Logger ──
	logLevel := slog.LevelInfo
	switch cfg.Logging.Level {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	logger.Info("Aegis Forge Edge starting",
		"version", Version,
		"device", cfg.Device.ID,
		"site", cfg.Device.Site,
		"mode", cfg.Enforce.Mode,
	)

	// ── Context with graceful shutdown ──
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	var wg sync.WaitGroup

	// ── Initialize OPA Policy Engine ──
	opa, err := opaengine.NewEngine(cfg.OPA.PolicyDir, logger)
	if err != nil {
		logger.Error("Failed to initialize OPA", "err", err)
		os.Exit(1)
	}
	logger.Info("OPA policy engine initialized", "policy_dir", cfg.OPA.PolicyDir)

	// ── Initialize Enforcer ──
	enforcer, err := enforce.NewEnforcer(enforce.Config{
		BanDurationSec:   cfg.Enforce.BanDurationSec,
		ThrottleCPUQuota: cfg.Enforce.ThrottleCPU,
		LedgerPath:       cfg.Enforce.LedgerPath,
		Mode:             cfg.Enforce.Mode,
	}, logger)
	if err != nil {
		logger.Error("Failed to initialize enforcer", "err", err)
		os.Exit(1)
	}
	defer enforcer.Close()

	// ── Initialize DPI Engine ──
	dpiEngine := dpi.NewEngine(opa, logger)

	// ── Start DPI → Enforcer pipeline ──
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case evt := <-dpiEngine.Verdicts():
				if err := enforcer.ProcessVerdict(evt); err != nil {
					logger.Error("Enforcer error", "err", err)
				}
			}
		}
	}()

	// ── Start Modbus DPI ──
	if cfg.DPI.Enabled && cfg.DPI.Modbus.Enabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("Starting Modbus DPI", "interface", cfg.Interfaces.OT)
			if err := dpiEngine.ListenModbus(ctx, cfg.Interfaces.OT); err != nil {
				logger.Error("Modbus DPI failed", "err", err)
			}
		}()
	}

	// ── Start REST API ──
	wg.Add(1)
	go func() {
		defer wg.Done()
		mux := http.NewServeMux()

		// Health check
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"status":"ok","version":"%s","device":"%s"}`, Version, cfg.Device.ID)
		})

		// DPI stats
		mux.HandleFunc("/api/v1/stats/dpi", func(w http.ResponseWriter, r *http.Request) {
			stats := dpiEngine.GetStats()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"total":%d,"modbus":%d,"allowed":%d,"denied":%d,"parse_errors":%d}`,
				stats.TotalInspected, stats.ModbusRequests, stats.Allowed, stats.Denied, stats.ParseErrors)
		})

		// Enforcer stats
		mux.HandleFunc("/api/v1/stats/enforce", func(w http.ResponseWriter, r *http.Request) {
			stats := enforcer.GetStats()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"total":%d,"bans":%d,"alerts":%d,"ledger_writes":%d}`,
				stats.TotalEvents, stats.Bans, stats.Alerts, stats.LedgerWrites)
		})

		// Policy reload
		mux.HandleFunc("/api/v1/policies/reload", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "POST only", http.StatusMethodNotAllowed)
				return
			}
			if err := opa.ReloadPolicies(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			fmt.Fprintf(w, `{"status":"reloaded"}`)
		})

		srv := &http.Server{Addr: cfg.API.Listen, Handler: mux}
		logger.Info("API server starting", "listen", cfg.API.Listen)

		go func() {
			<-ctx.Done()
			srv.Close()
		}()

		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			logger.Error("API server error", "err", err)
		}
	}()

	// ── Start Prometheus metrics ──
	if cfg.Logging.Prometheus.Enabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			metricsMux := http.NewServeMux()
			metricsMux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
				dpiStats := dpiEngine.GetStats()
				enfStats := enforcer.GetStats()
				fmt.Fprintf(w, "# HELP aegis_dpi_total Total DPI inspections\n")
				fmt.Fprintf(w, "# TYPE aegis_dpi_total counter\n")
				fmt.Fprintf(w, "aegis_dpi_total %d\n", dpiStats.TotalInspected)
				fmt.Fprintf(w, "# HELP aegis_dpi_denied Denied transactions\n")
				fmt.Fprintf(w, "# TYPE aegis_dpi_denied counter\n")
				fmt.Fprintf(w, "aegis_dpi_denied %d\n", dpiStats.Denied)
				fmt.Fprintf(w, "# HELP aegis_enforce_bans Active IP bans\n")
				fmt.Fprintf(w, "# TYPE aegis_enforce_bans counter\n")
				fmt.Fprintf(w, "aegis_enforce_bans %d\n", enfStats.Bans)
				fmt.Fprintf(w, "# HELP aegis_ledger_writes Ledger entries written\n")
				fmt.Fprintf(w, "# TYPE aegis_ledger_writes counter\n")
				fmt.Fprintf(w, "aegis_ledger_writes %d\n", enfStats.LedgerWrites)
			})

			srv := &http.Server{Addr: cfg.Logging.Prometheus.Listen, Handler: metricsMux}
			logger.Info("Prometheus metrics starting", "listen", cfg.Logging.Prometheus.Listen)
			go func() {
				<-ctx.Done()
				srv.Close()
			}()
			srv.ListenAndServe()
		}()
	}

	// ── Print startup banner ──
	logger.Info("════════════════════════════════════════════════════════")
	logger.Info("  Aegis Forge Edge — OT-SASE Zero Trust Gateway")
	logger.Info("  All systems operational. Enforcing.",
		"wan", cfg.Interfaces.WAN,
		"ot", cfg.Interfaces.OT,
	)
	logger.Info("════════════════════════════════════════════════════════")

	// ── Wait for shutdown signal ──
	<-sigCh
	logger.Info("Shutdown signal received, draining...")
	cancel()
	wg.Wait()
	logger.Info("Aegis Forge Edge stopped cleanly")
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}
