package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"calltelemetry/internal/detectors/identity"
	"calltelemetry/internal/detectors/peerauthorization"
	"calltelemetry/internal/detectors/reputation"
	"calltelemetry/internal/detectors/velocity"
	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/evaluationapi"
	"calltelemetry/internal/mtls"
	"calltelemetry/internal/postgres"
	"calltelemetry/internal/shaken"
	"github.com/redis/go-redis/v9"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("evaluation API stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return errors.New("PORT must be an integer from 1 to 65535")
	}

	host := os.Getenv("LISTEN_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	access, err := evaluationapi.LoadAccess(os.Getenv("SBC_ACCESS_FILE"))
	if err != nil {
		return err
	}
	tlsConfig, err := loadTLS()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	verifier, err := shaken.Start(ctx, os.Getenv("SHAKEN_CONFIG_FILE"), logger)
	if err != nil {
		return err
	}
	identityTimeout := 50 * time.Millisecond
	if verifier != nil {
		identityTimeout = 550 * time.Millisecond
	}
	store, err := postgres.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer store.Close()
	snapshotCtx, stopSnapshots := context.WithCancel(ctx)
	defer stopSnapshots()
	snapshots, err := postgres.StartSnapshots(snapshotCtx, store, logger)
	if err != nil {
		return fmt.Errorf("load initial policy snapshot: %w", err)
	}
	client, err := openRedis(os.Getenv("REDIS_URL"))
	if err != nil {
		return err
	}
	if client != nil {
		defer client.Close()
	}

	audit := postgres.StartAuditWriter(store, logger)
	defer audit.Close()
	runner := evaluation.NewRunner(map[evaluation.Operation]evaluation.DetectorConfig{
		evaluation.PeerAuthorization: {Detector: peerauthorization.Detector{}, Concurrency: 128, Timeout: 50 * time.Millisecond},
		evaluation.Reputation:        {Detector: reputation.Detector{}, Concurrency: 96, Timeout: 80 * time.Millisecond},
		evaluation.Velocity:          {Detector: velocity.Detector{Client: client}, Concurrency: 32, Timeout: 200 * time.Millisecond},
		evaluation.Identity:          {Detector: identity.Detector{Verifier: verifier}, Concurrency: 64, Timeout: identityTimeout},
	}, logger)

	listener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.FormatUint(number, 10)))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()

	server := &http.Server{
		Handler: evaluationapi.NewHandler(evaluationapi.Dependencies{
			Access: access, CurrentSnapshot: snapshots.Current, Runner: runner, RecordAdmission: audit.Submit,
		}),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: time.Second,
		ReadTimeout:       time.Second,
		WriteTimeout:      time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	serverError := make(chan error, 1)
	go func() { serverError <- server.ServeTLS(listener, "", "") }()
	logger.Info("evaluation API listening", "address", listener.Addr().String(), "mutual_tls", true)

	select {
	case err := <-serverError:
		return err
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdownContext)
	}
}

func loadTLS() (*tls.Config, error) {
	certFile := os.Getenv("TLS_CERT_FILE")
	keyFile := os.Getenv("TLS_KEY_FILE")
	clientCAFile := os.Getenv("TLS_CLIENT_CA_FILE")
	if certFile == "" || keyFile == "" || clientCAFile == "" {
		return nil, errors.New("TLS_CERT_FILE, TLS_KEY_FILE, and TLS_CLIENT_CA_FILE are required")
	}
	return mtls.ServerConfig(certFile, keyFile, clientCAFile)
}

func openRedis(url string) (*redis.Client, error) {
	if url == "" {
		return nil, nil
	}
	options, err := redis.ParseURL(url)
	if err != nil {
		return nil, errors.New("REDIS_URL is invalid")
	}
	options.MaxRetries = -1
	options.DialerRetries = 1
	options.DialTimeout = 75 * time.Millisecond
	options.ReadTimeout = 100 * time.Millisecond
	options.WriteTimeout = 100 * time.Millisecond
	options.PoolTimeout = 50 * time.Millisecond
	options.PoolSize = 32
	options.MaxActiveConns = 32
	options.ContextTimeoutEnabled = true
	return redis.NewClient(options), nil
}
