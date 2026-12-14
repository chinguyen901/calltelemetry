// Command call-telemetry-backend screens call metadata reported by the
// Asterisk AGI bridge (cmd/asterisk-agi) against a local blacklist, a raw
// STIR/SHAKEN verstat header, call-rate limits, call duration, and
// User-Agent patterns, and reports each verdict to the dashboard.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"calltelemetry/internal/postgres"
	"calltelemetry/internal/telemetrybackend"
	"calltelemetry/internal/telemetrybackend/duration"
	"calltelemetry/internal/telemetrybackend/feeds"
	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"calltelemetry/internal/telemetrybackend/reporting"
	"calltelemetry/internal/telemetrybackend/useragent"
	"calltelemetry/internal/telemetrybackend/via"
	"github.com/redis/go-redis/v9"
)

func main() {
	path := flag.String("config", "examples/asterisk-demo/backend.config.json", "Path to the backend configuration")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*path, logger); err != nil {
		logger.Error("call telemetry backend stopped", "error", err)
		os.Exit(1)
	}
}

func run(path string, logger *slog.Logger) error {
	config, err := telemetrybackend.LoadConfig(path)
	if err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(config.ListenAddress); err != nil {
		return errors.New("listen_address is invalid")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	blacklist, feedManager, modeStore, closeStore, err := openBlacklist(ctx, config, logger)
	if err != nil {
		return err
	}
	defer closeStore()
	feeds.StartPublicRefresh(ctx, config.Blacklist.PublicFeedURL, time.Duration(config.Blacklist.RefreshSeconds)*time.Second, blacklist, logger)

	client, err := openRedis(config.RedisAddress)
	if err != nil {
		return err
	}
	if client != nil {
		defer client.Close()
	}
	limiter := ratelimit.Limiter{
		Client: client, WindowMillis: int64(config.RateLimit.WindowSeconds) * 1000,
		CallerLimit: config.RateLimit.CallerLimit, IPLimit: config.RateLimit.IPLimit,
	}
	instances := ratelimit.InstanceGuard{
		Client: client, WindowMillis: int64(config.InstanceFraud.WindowSeconds) * 1000,
		DistinctCallerLimit: config.InstanceFraud.DistinctCallerLimit,
	}

	dashboard := reporting.NewClient([]string{config.DashboardURL}, config.AdditionalReportURLs,
		os.Getenv("DASHBOARD_INGEST_TOKEN"), logger)
	engine := telemetrybackend.NewEngine(
		blacklist, limiter, instances, useragent.NewMatcher(config.UserAgent.Patterns),
		duration.Policy{MinSeconds: config.Duration.MinSeconds, MaxSeconds: config.Duration.MaxSeconds},
		config.Scoring.VerifyAt, config.Scoring.WarningAt,
		dashboard, logger,
	)
	engine.Feeds = feedManager
	engine.Via = via.Policy{MaxHops: config.Via.MaxHops}
	engine.Timeouts = config.Timeouts()
	if engine.Modes, err = modes.NewRegistry(ctx, telemetrybackend.ModeCheckNames, config.Checks.Modes, modeStore); err != nil {
		return err
	}

	listener, err := net.Listen("tcp", config.ListenAddress)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		Handler: engine.Handler(), ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 30 * time.Second,
	}
	serverError := make(chan error, 1)
	go func() { serverError <- server.Serve(listener) }()
	logger.Info("call telemetry backend listening", "address", listener.Addr().String())

	select {
	case err := <-serverError:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

// openBlacklist keeps the lists and the check modes in PostgreSQL when
// SCREENING_DATABASE_URL is set, which also enables the third-party feeds,
// and otherwise in the configured JSON files. The first start against an
// empty database copies the blacklist file's entries over; from then on the
// file is ignored.
func openBlacklist(ctx context.Context, config telemetrybackend.Config, logger *slog.Logger) (
	*lists.Blacklist, *feeds.Manager, modes.Store, func(), error) {
	file := lists.NewFileStore(config.Blacklist.File)
	databaseURL := os.Getenv("SCREENING_DATABASE_URL")
	if databaseURL == "" {
		blacklist, err := lists.NewBlacklist(ctx, file, config.DefaultCountryCode)
		return blacklist, nil, modes.NewFileStore(config.Checks.ModesFile), func() {}, err
	}
	store, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	blacklist, feedManager, screening, err := openScreening(ctx, store, file, config, logger)
	if err != nil {
		store.Close()
		return nil, nil, nil, nil, err
	}
	return blacklist, feedManager, screening, store.Close, nil
}

func openScreening(ctx context.Context, store *postgres.Store, file lists.EntryStore, config telemetrybackend.Config, logger *slog.Logger) (
	*lists.Blacklist, *feeds.Manager, *postgres.Screening, error) {
	load, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	screening, err := store.Screening(load, config.Tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	blacklist, err := lists.NewBlacklist(load, screening, config.DefaultCountryCode)
	if err != nil {
		return nil, nil, nil, err
	}
	copied, err := blacklist.Seed(load, file)
	if err != nil {
		return nil, nil, nil, err
	}
	if copied > 0 {
		logger.Info("copied the blacklist file into PostgreSQL", "entries", copied)
	}
	feedManager, err := feeds.Start(ctx, blacklist, screening, logger)
	return blacklist, feedManager, screening, err
}

func openRedis(address string) (*redis.Client, error) {
	if address == "" {
		return nil, nil
	}
	return ratelimit.NewClient(address), nil
}
