package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"calltelemetry/internal/adminapi"
	"calltelemetry/internal/mtls"
	"calltelemetry/internal/postgres"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("admin API stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	access, err := adminapi.LoadAccess(os.Getenv("ADMIN_ACCESS_FILE"))
	if err != nil {
		return err
	}
	tlsConfig, err := mtls.ServerConfig(os.Getenv("ADMIN_TLS_CERT_FILE"), os.Getenv("ADMIN_TLS_KEY_FILE"), os.Getenv("ADMIN_TLS_CLIENT_CA_FILE"))
	if err != nil {
		return err
	}
	dbURL := os.Getenv("ADMIN_DATABASE_URL")
	if dbURL == "" {
		return errors.New("ADMIN_DATABASE_URL is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	store, err := postgres.Open(ctx, dbURL)
	if err != nil {
		return err
	}
	defer store.Close()

	address := os.Getenv("ADMIN_LISTEN_ADDR")
	if address == "" {
		address = "127.0.0.1:8091"
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		Handler: adminapi.NewHandler(access, store, logger), TLSConfig: tlsConfig,
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	serverError := make(chan error, 1)
	go func() { serverError <- server.ServeTLS(listener, "", "") }()
	logger.Info("admin API listening", "address", listener.Addr())
	select {
	case err := <-serverError:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}
