package parserapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"time"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/mtls"
)

type backendSettings struct {
	Origin string      `json:"origin"`
	TLS    credentials `json:"tls"`
}

type backend struct {
	endpoint string
	client   *http.Client
}

func newBackend(dir string, config backendSettings) (*backend, [sha256.Size]byte, error) {
	var fingerprint [sha256.Size]byte
	target, err := url.Parse(config.Origin)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil ||
		target.ForceQuery || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return nil, fingerprint, errors.New("backend origin must be an HTTPS host with an optional port")
	}
	target.Path = "/v1/evaluations"
	target.RawPath = ""
	certFile, keyFile, caFile := config.TLS.paths(dir)
	tlsConfig, err := mtls.ClientConfig(certFile, keyFile, caFile)
	if err != nil {
		return nil, fingerprint, err
	}
	fingerprint = mtls.Fingerprint(tlsConfig.Certificates[0].Certificate[0])
	transport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		DialContext:         (&net.Dialer{Timeout: 200 * time.Millisecond, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 250 * time.Millisecond,
		MaxConnsPerHost:     128,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &backend{target.String(), client}, fingerprint, nil
}

func (b *backend) evaluate(ctx context.Context, input evaluation.Request) (int, []byte, error) {
	encoded, err := json.Marshal(input)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := b.client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge,
		http.StatusUnsupportedMediaType, http.StatusServiceUnavailable:
	default:
		return 0, nil, fmt.Errorf("unexpected evaluation status %d", response.StatusCode)
	}
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaType != "application/json" {
		return 0, nil, errors.New("evaluation response must be JSON")
	}
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > limit || !json.Valid(body) {
		return 0, nil, errors.New("invalid evaluation response")
	}
	if response.StatusCode == http.StatusOK {
		var decision evaluation.Response
		if err := json.Unmarshal(body, &decision); err != nil ||
			decision.RequestID != input.RequestID || decision.Function != evaluation.Admission || decision.Decision == nil ||
			(decision.Status != "complete" && decision.Status != "partial") {
			return 0, nil, errors.New("evaluation response does not match the admission request")
		}
		switch decision.Action {
		case "allow", "verify", "warning":
		default:
			return 0, nil, errors.New("unrecognized evaluation action")
		}
	}
	return response.StatusCode, body, nil
}
