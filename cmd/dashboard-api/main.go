package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"calltelemetry/internal/dashboard"
	"calltelemetry/internal/mtls"
	"calltelemetry/internal/postgres"
)

func main() {
	demo := flag.Bool("demo", false, "serve synthetic admission records")
	port := flag.Uint("port", 8090, "local HTTP port")
	static := flag.String("static", "", "directory of the dashboard's built static files (pnpm build output); omit to require a separate frontend dev server")
	telemetryBackendURL := flag.String("telemetry-backend-url", "",
		"base URL of a cmd/call-telemetry-backend instance (e.g. http://127.0.0.1:9070), to proxy its blacklist for viewing; omit to disable")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*demo, *port, *static, *telemetryBackendURL, logger); err != nil {
		logger.Error("dashboard API stopped", "error", err)
		os.Exit(1)
	}
}

func run(demo bool, port uint, staticDir, telemetryBackendURL string, logger *slog.Logger) error {
	if port == 0 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	config := dashboard.Config{Mode: "demo", Tenant: "demo", Logger: logger, Telemetry: dashboard.NewTelemetryStore(500)}
	if telemetryBackendURL != "" {
		config.Blacklist = dashboard.NewHTTPBlacklistSource(telemetryBackendURL)
	}
	if demo {
		config.Source = dashboard.NewDemo(time.Now().UTC())
		config.Rules = dashboard.NewDemoRules()
	} else {
		config.Mode = "live"
		config.Tenant = strings.TrimSpace(os.Getenv("DASHBOARD_TENANT"))
		if config.Tenant == "" || os.Getenv("DASHBOARD_DATABASE_URL") == "" {
			return errors.New("live mode requires DASHBOARD_TENANT and DASHBOARD_DATABASE_URL")
		}
		probe, err := readinessProbe(os.Getenv("DASHBOARD_EVALUATOR_URL"))
		if err != nil {
			return err
		}
		config.CheckEvaluator = probe
		store, err := postgres.Open(ctx, os.Getenv("DASHBOARD_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer store.Close()
		config.Source = store.DashboardAudit(config.Tenant)
		config.Rules = store.DashboardRules(config.Tenant)
	}
	if telemetryBackendURL != "" {
		// Paired with the Asterisk demo's call-telemetry-backend rather than
		// the SBC/trunk pipeline above — overrides Mode/Source regardless of
		// -demo/live, since Overview/Evaluations should reflect the real
		// captured calls, not a synthetic sample.
		config.Mode = "telemetry"
		config.BackendConfig = dashboard.NewHTTPBackendConfigSource(telemetryBackendURL + "/v1/config")
		config.Source = dashboard.NewTelemetrySource(config.Telemetry)
		config.CheckTelemetryBackend = telemetryBackendHealthProbe(telemetryBackendURL)
	}

	handler := dashboard.NewHandler(config)
	if staticDir != "" {
		handler = withStaticDashboard(handler, staticDir)
	}

	address := net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(port), 10))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
	}
	serverError := make(chan error, 1)
	go func() { serverError <- server.Serve(listener) }()
	logger.Info("dashboard API listening", "address", listener.Addr(), "mode", config.Mode)
	select {
	case err := <-serverError:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

// withStaticDashboard serves the dashboard's production build (pnpm build
// output) alongside the API, so a deployed VM needs no Node.js runtime.
// Requests under /api/ go to the dashboard API; anything else that matches a
// built file is served directly, and everything else falls back to
// index.html for the frontend's client-side routes (e.g. /telemetry).
func withStaticDashboard(api http.Handler, dir string) http.Handler {
	fileServer := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		if info, err := os.Stat(filepath.Join(dir, filepath.Clean(r.URL.Path))); err == nil && !info.IsDir() {
			// Vite's build output content-hashes every filename under
			// assets/, so a given URL's content never changes - safe (and
			// important for a SPA that gets redeployed in place) to cache
			// aggressively. index.html itself is excluded: it's what
			// references those hashed names, so it must always be revalidated.
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fileServer.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(dir, "index.html"))
	})
}

// telemetryBackendHealthProbe hits the telemetry backend's own GET /healthz
// (plain HTTP, same trusted-local-network trust boundary as the blacklist
// and backend-config proxies) and reports its own readiness plus the Redis
// state it already reports for the rate-limit/instance-fraud checks.
func telemetryBackendHealthProbe(baseURL string) func(context.Context) (string, string) {
	client := &http.Client{Timeout: 2 * time.Second}
	return func(ctx context.Context) (telemetry, cache string) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/healthz", nil)
		if err != nil {
			return "unavailable", "unavailable"
		}
		response, err := client.Do(request)
		if err != nil {
			return "unavailable", "unavailable"
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return "unavailable", "unavailable"
		}
		var body struct {
			Status string `json:"status"`
			Redis  string `json:"redis"`
		}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			return "unavailable", "unavailable"
		}
		telemetry = "unavailable"
		if body.Status == "ok" {
			telemetry = "ready"
		}
		return telemetry, body.Redis
	}
}

func readinessProbe(address string) (func(context.Context) string, error) {
	if address == "" {
		return func(context.Context) string { return "not_configured" }, nil
	}
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		(endpoint.Path != "" && endpoint.Path != "/") {
		return nil, errors.New("DASHBOARD_EVALUATOR_URL must be an HTTPS origin")
	}
	endpoint.Path = "/readyz"
	tlsConfig, err := mtls.ClientConfig(os.Getenv("DASHBOARD_TLS_CERT_FILE"),
		os.Getenv("DASHBOARD_TLS_KEY_FILE"), os.Getenv("DASHBOARD_TLS_CA_FILE"))
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsConfig},
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context) string {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return "unavailable"
		}
		response, err := client.Do(request)
		if err != nil {
			return "unavailable"
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return "unavailable"
		}
		return "ready"
	}, nil
}
