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

	"calltelemetry/internal/telemetrybackend"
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

	blacklist, err := telemetrybackend.LoadBlacklist(config.Blacklist.File)
	if err != nil {
		return err
	}
	telemetrybackend.StartFeedRefresh(ctx, config.Blacklist.PublicFeedURL, time.Duration(config.Blacklist.RefreshSeconds)*time.Second, blacklist, logger)

	client, err := openRedis(config.RedisAddress)
	if err != nil {
		return err
	}
	if client != nil {
		defer client.Close()
	}
	limiter := telemetrybackend.RateLimiter{
		Client: client, WindowMillis: int64(config.RateLimit.WindowSeconds) * 1000,
		CallerLimit: config.RateLimit.CallerLimit, IPLimit: config.RateLimit.IPLimit,
	}
	instances := telemetrybackend.InstanceGuard{
		Client: client, WindowMillis: int64(config.InstanceFraud.WindowSeconds) * 1000,
		DistinctCallerLimit: config.InstanceFraud.DistinctCallerLimit,
	}

	dashboard := telemetrybackend.NewDashboardClient([]string{config.DashboardURL}, config.AdditionalReportURLs, logger)
	engine := telemetrybackend.NewEngine(
		blacklist, limiter, instances, telemetrybackend.NewUserAgentMatcher(config.UserAgent.Patterns),
		telemetrybackend.DurationPolicy{MinSeconds: config.Duration.MinSeconds, MaxSeconds: config.Duration.MaxSeconds},
		config.Scoring.VerifyAt, config.Scoring.WarningAt,
		dashboard, logger,
	)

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

func openRedis(address string) (*redis.Client, error) {
	if address == "" {
		return nil, nil
	}
	options := &redis.Options{
		Addr: address, DialTimeout: 200 * time.Millisecond,
		ReadTimeout: 200 * time.Millisecond, WriteTimeout: 200 * time.Millisecond,
		PoolSize: 16,
	}
	return redis.NewClient(options), nil
}
