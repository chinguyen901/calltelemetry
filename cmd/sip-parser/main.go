package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"calltelemetry/internal/parserapi"
	"calltelemetry/internal/sipparser"
)

func main() {
	config := flag.String("config", ".local/sip-parser.json", "Path to the SIP parser configuration")
	mode := flag.String("mode", "https", "Listener mode: https, hep3, or both")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*config, *mode, logger); err != nil {
		logger.Error("SIP parser stopped", "error", err)
		os.Exit(1)
	}
}

func run(path, mode string, logger *slog.Logger) error {
	service, err := parserapi.Load(path, mode, map[string]sipparser.Factory{
		"standard": sipparser.NewStandard,
	})
	if err != nil {
		return err
	}
	var httpsListener net.Listener
	if service.TLSConfig != nil {
		httpsListener, err = net.Listen("tcp", service.Address)
		if err != nil {
			return fmt.Errorf("listen for HTTPS: %w", err)
		}
		defer httpsListener.Close()
	}
	var hepListener *net.UDPConn
	if service.HEPAddress.IsValid() {
		hepListener, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(service.HEPAddress))
		if err != nil {
			return fmt.Errorf("listen for HEP3: %w", err)
		}
		defer hepListener.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serverError := make(chan error, 2)
	var server *http.Server
	if httpsListener != nil {
		server = &http.Server{
			Handler:           service.Handler(),
			TLSConfig:         service.TLSConfig,
			ReadHeaderTimeout: time.Second,
			ReadTimeout:       time.Second,
			WriteTimeout:      time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
		}
		go func() { serverError <- server.ServeTLS(httpsListener, "", "") }()
		logger.Info("SIP parser listening", "address", httpsListener.Addr().String(), "mutual_tls", true)
	}
	var hepDone chan struct{}
	if hepListener != nil {
		hepDone = make(chan struct{})
		go func() {
			defer close(hepDone)
			serverError <- service.ServeHEP(ctx, hepListener, logger)
		}()
		logger.Info("SIP parser listening for HEP3", "address", hepListener.LocalAddr().String(), "network", "udp")
	}

	var listenErr error
	select {
	case listenErr = <-serverError:
	case <-ctx.Done():
	}
	stop()
	if server != nil {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		listenErr = errors.Join(listenErr, server.Shutdown(shutdown))
	}
	if hepDone != nil {
		<-hepDone
	}
	return listenErr
}
