package feeds

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"calltelemetry/internal/telemetrybackend/lists"
)

const feedSizeLimit = 8 << 20 // FireHOL-sized IP feeds stay well under this.

// PublicFeedPoints is the weight of a match in the single feed configured by
// blacklist.public_feed_url: the full weight of a confirmed entry, unlike the
// catalog's sources.
const PublicFeedPoints = 100

// StartPublicRefresh periodically downloads a public IP-network feed (one
// CIDR or address per line, '#' comments allowed, e.g. FireHOL's
// firehol_level1.netset) and merges it into blacklist's feed networks. It
// never touches locally confirmed entries. A no-op if feedURL is empty.
func StartPublicRefresh(ctx context.Context, feedURL string, interval time.Duration, blacklist *lists.Blacklist, logger *slog.Logger) {
	if feedURL == "" {
		return
	}
	if interval <= 0 {
		interval = time.Hour
	}
	download := newFeedDownloader()
	refresh := func() {
		prefixes, err := fetchFeed(ctx, download, feedURL)
		if err != nil {
			logger.Warn("public IP blacklist feed refresh failed", "error", err)
			return
		}
		blacklist.SetFeed("public-feed", PublicFeedPoints, time.Now().UTC(), time.Time{}, prefixes)
		logger.Info("public IP blacklist feed refreshed", "networks", len(prefixes))
	}
	go func() {
		refresh()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()
}

func fetchFeed(ctx context.Context, download feedDownloadFunc, feedURL string) ([]netip.Prefix, error) {
	data, err := download(ctx, feedURL)
	if err != nil {
		return nil, err
	}
	return parseNetworkList(data), nil
}

func parseNetworkList(data []byte) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if prefix, err := netip.ParsePrefix(line); err == nil {
			prefixes = append(prefixes, prefix)
			continue
		}
		if address, err := netip.ParseAddr(line); err == nil {
			bits := 32
			if address.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(address, bits))
		}
	}
	return prefixes
}

type feedDownloadFunc func(context.Context, string) ([]byte, error)

// newFeedDownloader builds an HTTPS client that refuses to resolve to or
// redirect toward a private/special-use address, mirroring the SSRF guard
// used for STI-PA trust documents in internal/shaken/download.go.
func newFeedDownloader() feedDownloadFunc {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(addresses) == 0 {
				return nil, errors.New("feed host lookup failed")
			}
			for _, ip := range addresses {
				if !publicFeedAddress(ip) {
					return nil, errors.New("feed host has a non-public address")
				}
			}
			for _, ip := range addresses {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, errors.New("feed host connection failed")
		},
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, location string) ([]byte, error) {
		if !validFeedURL(location) {
			return nil, errors.New("invalid feed URL")
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
		if err != nil {
			return nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, fmt.Errorf("fetch feed: %w", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("feed fetch returned %d", response.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, feedSizeLimit+1))
		if err != nil || int64(len(data)) > feedSizeLimit {
			return nil, errors.New("feed response is invalid or too large")
		}
		return data, nil
	}
}

func validFeedURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return false
	}
	if address, err := netip.ParseAddr(u.Hostname()); err == nil {
		return publicFeedAddress(address)
	}
	return strings.Contains(u.Hostname(), ".") && !strings.HasSuffix(strings.ToLower(u.Hostname()), ".localhost")
}

func publicFeedAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && ip.Zone() == ""
}
