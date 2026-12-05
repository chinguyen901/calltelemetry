// Command sipp-lab captures synthetic INVITEs from SIPp on loopback.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/mtls"
	"calltelemetry/internal/sipparser"
)

const labDir = "examples/sipp"

type scenario struct {
	Name     string                       `json:"name"`
	Trunk    string                       `json:"trunk"`
	SourceIP netip.Addr                   `json:"source_ip"`
	Identity *evaluation.IdentityEvidence `json:"identity"`
	Invites  []invite                     `json:"invites"`
	Replay   bool                         `json:"replay"`
	Expect   []expectation                `json:"expect"`
}

type invite struct {
	Caller         string `json:"caller"`
	AssertedCaller string `json:"asserted_caller"`
	Domain         string `json:"domain"`
	Privacy        string `json:"privacy"`
}

type expectation struct {
	Action      string                 `json:"action"`
	Score       *int                   `json:"risk_score"`
	Status      string                 `json:"status"`
	Check       evaluation.Operation   `json:"check"`
	CheckStatus evaluation.CheckStatus `json:"check_status"`
	Reason      string                 `json:"reason"`
	Caller10s   *int64                 `json:"caller_10s"`
	Peer60s     *int64                 `json:"peer_60s"`
}

type options struct {
	scenario    string
	sipp        string
	output      string
	origin      string
	caFile      string
	certFile    string
	keyFile     string
	captureOnly bool
}

func main() {
	var opts options
	flag.StringVar(&opts.scenario, "scenario", "list", "Scenario name, list, or all")
	flag.StringVar(&opts.sipp, "sipp", "sipp", "SIPp executable or path")
	flag.StringVar(&opts.output, "out", ".local/sipp", "Directory for SIP captures and JSON results")
	flag.StringVar(&opts.origin, "parser", "https://127.0.0.1:8081", "Loopback HTTPS origin of sip-parser")
	flag.StringVar(&opts.caFile, "ca", ".local/ca.pem", "Parser server CA bundle")
	flag.StringVar(&opts.certFile, "cert", ".local/sbc.pem", "Lab SBC client certificate")
	flag.StringVar(&opts.keyFile, "key", ".local/sbc.key", "Lab SBC client key")
	flag.BoolVar(&opts.captureOnly, "capture-only", false, "Capture and parse SIPp output locally")
	flag.Parse()
	if err := run(opts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(opts options) error {
	raw, err := os.ReadFile(filepath.Join(labDir, "scenarios.json"))
	if err != nil {
		return err
	}
	var cases []scenario
	if err := json.Unmarshal(raw, &cases); err != nil {
		return err
	}
	if opts.scenario == "list" {
		for _, c := range cases {
			fmt.Printf("%-28s %d SIPp INVITE(s)\n", c.Name, len(c.Invites))
		}
		return nil
	}
	if opts.scenario != "all" {
		i := slices.IndexFunc(cases, func(c scenario) bool { return c.Name == opts.scenario })
		if i < 0 {
			return fmt.Errorf("unknown scenario %q", opts.scenario)
		}
		cases = cases[i : i+1]
	}
	if _, err := exec.LookPath(opts.sipp); err != nil {
		return fmt.Errorf("find SIPp: %w", err)
	}
	var client *http.Client
	var endpoint string
	if !opts.captureOnly {
		client, endpoint, err = parserClient(opts)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
	}
	if err := os.MkdirAll(opts.output, 0o700); err != nil {
		return err
	}
	parser, err := sipparser.NewStandard(nil)
	if err != nil {
		return err
	}
	for _, c := range cases {
		if err := c.run(opts, parser, client, endpoint); err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
	}
	return nil
}

func (c scenario) run(opts options, parser sipparser.Parser, client *http.Client, endpoint string) error {
	count := len(c.Invites)
	want := count
	if c.Replay {
		want++
	}
	if count < 1 || count > 3 || (c.Replay && count != 1) || len(c.Expect) != want {
		return errors.New("scenario needs 1 to 3 INVITEs and one expectation per submission")
	}
	dir, err := os.MkdirTemp(opts.output, c.Name+"-")
	if err != nil {
		return err
	}
	injection := filepath.Join(dir, "sip-headers.csv")
	if err := c.writeInjection(injection); err != nil {
		return err
	}
	packets, err := capture(opts.sipp, injection, count)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, count)
	for i, packet := range packets {
		path := filepath.Join(dir, fmt.Sprintf("invite-%02d.sip", i+1))
		if err := os.WriteFile(path, packet.raw, 0o600); err != nil {
			return err
		}
		sip, err := sipparser.ParseInvite(packet.raw, parser)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		if seen[sip.CallID] {
			return errors.New("SIPp reused the Call-ID in a distinct call")
		}
		seen[sip.CallID] = true
		fmt.Printf("%s captured %s\n", c.Name, path)
	}
	if client == nil {
		return nil
	}
	if c.Replay {
		packets = append(packets, packets[0])
	}
	for i, packet := range packets {
		response, err := c.forward(client, endpoint, packet, filepath.Join(dir, fmt.Sprintf("result-%02d.json", i+1)))
		if err != nil {
			return err
		}
		if err := c.Expect[i].check(response); err != nil {
			return fmt.Errorf("submission %d: %w", i+1, err)
		}
		fmt.Printf("%s submission %d: %s (%s)\n", c.Name, i+1, response.Action, response.Status)
	}
	return nil
}

func (c scenario) writeInjection(path string) error {
	var rows strings.Builder
	rows.WriteString("SEQUENTIAL\n")
	for _, item := range c.Invites {
		asserted := item.AssertedCaller
		if asserted == "" {
			asserted = item.Caller
		}
		domain := item.Domain
		if domain == "" {
			domain = "origin.carrier.example"
		}
		privacy := item.Privacy
		if privacy == "" {
			privacy = "none"
		}
		fields := []string{item.Caller, asserted, domain, privacy, c.Name}
		for _, field := range fields {
			if strings.ContainsAny(field, ";\r\n") {
				return errors.New("SIPp injection values must occupy a single CSV field")
			}
		}
		rows.WriteString(strings.Join(fields, ";"))
		rows.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(rows.String()), 0o600)
}

type packet struct {
	raw        []byte
	observedAt time.Time
	port       uint16
}

type captureResult struct {
	packets []packet
	err     error
}

func capture(sipp, injection string, count int) ([]packet, error) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := socket.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	result := make(chan captureResult, 1)
	go func() {
		received := make([]packet, 0, count)
		buffer := make([]byte, sipparser.MaxMessageBytes)
		for range count {
			n, addr, err := socket.ReadFromUDPAddrPort(buffer)
			if err != nil {
				result <- captureResult{err: err}
				return
			}
			received = append(received, packet{slices.Clone(buffer[:n]), time.Now().UTC(), addr.Port()})
		}
		result <- captureResult{packets: received}
	}()

	command := exec.CommandContext(ctx, sipp, socket.LocalAddr().String(),
		"-sf", filepath.Join(labDir, "invite.xml"), "-inf", injection, "-i", "127.0.0.1",
		"-t", "u1", "-m", strconv.Itoa(count), "-r", "2", "-l", "1", "-nostdin")
	if output, err := command.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("SIPp exited: %w\n%s", err, strings.TrimSpace(string(output)))
	}
	captured := <-result
	return captured.packets, captured.err
}

func parserClient(opts options) (*http.Client, string, error) {
	target, err := url.Parse(opts.origin)
	if err != nil {
		return nil, "", errors.New("invalid parser origin")
	}
	ip, ipErr := netip.ParseAddr(target.Hostname())
	if ipErr != nil || !ip.IsLoopback() || target.Scheme != "https" || target.User != nil ||
		(target.Path != "" && target.Path != "/") || target.Fragment != "" || target.ForceQuery || target.RawQuery != "" {
		return nil, "", errors.New("parser origin must be HTTPS on a literal loopback address")
	}
	target.Path = "/v1/invites"
	target.RawPath = ""
	tlsConfig, err := mtls.ClientConfig(opts.certFile, opts.keyFile, opts.caFile)
	if err != nil {
		return nil, "", err
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		Timeout:   2 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, target.String(), nil
}

func (c scenario) forward(client *http.Client, endpoint string, packet packet, path string) (evaluation.Response, error) {
	var response evaluation.Response
	request, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(packet.raw))
	if err != nil {
		return response, err
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return response, err
	}
	request.Header.Set("Content-Type", "application/sip")
	request.Header.Set("X-Request-ID", "sipp-"+hex.EncodeToString(random[:]))
	request.Header.Set("X-SIP-Trunk-ID", c.Trunk)
	request.Header.Set("X-SIP-Observed-At", packet.observedAt.Format(time.RFC3339Nano))
	request.Header.Set("X-SIP-Source-IP", c.SourceIP.String())
	request.Header.Set("X-SIP-Source-Port", strconv.Itoa(int(packet.port)))
	request.Header.Set("X-SIP-Transport", "udp")
	if c.Identity != nil {
		request.Header.Set("X-SIP-Identity-Status", c.Identity.Status)
		request.Header.Set("X-SIP-Attestation", c.Identity.Attestation)
		request.Header.Set("X-SIP-Verified-ANI", c.Identity.VerifiedANIE164)
	}
	reply, err := client.Do(request)
	if err != nil {
		return response, err
	}
	defer reply.Body.Close()
	const maxResponse = 64 << 10
	body, err := io.ReadAll(io.LimitReader(reply.Body, maxResponse+1))
	if err != nil {
		return response, err
	}
	if len(body) > maxResponse || !json.Valid(body) {
		return response, errors.New("invalid parser response")
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return response, err
	}
	if reply.StatusCode != http.StatusOK {
		return response, fmt.Errorf("parser returned HTTP %d, see %s", reply.StatusCode, path)
	}
	err = json.Unmarshal(body, &response)
	return response, err
}

func (e expectation) check(response evaluation.Response) error {
	status := e.Status
	if status == "" {
		status = "complete"
	}
	if response.Decision == nil || response.Action != e.Action || response.Status != status ||
		!equalValue(e.Score, response.RiskScore) {
		return fmt.Errorf("unexpected decision or status for request %s", response.RequestID)
	}
	if response.Checks[e.Check] != e.CheckStatus {
		return fmt.Errorf("expected %s to be %s, got %s", e.Check, e.CheckStatus, response.Checks[e.Check])
	}
	if e.Reason != "" && !slices.Contains(response.ReasonCodes, e.Reason) {
		return fmt.Errorf("missing reason %s", e.Reason)
	}
	if e.Caller10s != nil || e.Peer60s != nil {
		if response.Velocity == nil ||
			!equalValue(e.Caller10s, response.Velocity.Caller10s) ||
			!equalValue(e.Peer60s, &response.Velocity.Peer60s) {
			return errors.New("velocity counters did not match")
		}
	}
	return nil
}

func equalValue[T comparable](want, got *T) bool {
	if want == nil || got == nil {
		return want == got
	}
	return *want == *got
}
