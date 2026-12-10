// Command asterisk-agi is a classic AGI script invoked by Asterisk's
// dialplan (see examples/asterisk-demo/extensions.conf) once at call start
// and once from the hangup ("h") extension. It reads channel variables and
// SIP headers off the live channel and reports them to
// cmd/call-telemetry-backend as plain JSON. Asterisk launches this program
// as a subprocess per invocation and speaks the AGI protocol over its
// stdin/stdout: an initial "agi_key: value" block terminated by a blank
// line, then command/reply pairs such as "GET VARIABLE <expr>" ->
// "200 result=1 (value)".
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	logger := log.New(os.Stderr, "call-telemetry-agi: ", log.LstdFlags)
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if err := run(mode); err != nil {
		logger.Print(err)
		os.Exit(1)
	}
}

func run(mode string) error {
	if mode != "start" && mode != "end" {
		return fmt.Errorf("unknown mode %q (expected start or end)", mode)
	}
	configPath := os.Getenv("CALL_TELEMETRY_AGI_CONFIG")
	if configPath == "" {
		configPath = "/etc/call-telemetry/agi-bridge.json"
	}
	config, err := loadBridgeConfig(configPath)
	if err != nil {
		return err
	}
	session, err := newAGISession(os.Stdin, os.Stdout)
	if err != nil {
		return err
	}
	if mode == "start" {
		return session.reportStart(config)
	}
	return session.reportEnd(config)
}

type bridgeConfig struct {
	BackendURL        string `json:"backend_url"`
	Trunk             string `json:"trunk"`
	Transport         string `json:"transport"`
	VerStatHeader     string `json:"verstat_header"`
	AttestationHeader string `json:"attestation_header"`
}

func loadBridgeConfig(path string) (bridgeConfig, error) {
	config := bridgeConfig{
		Trunk: "asterisk-demo", Transport: "udp",
		VerStatHeader: "X-VerStat", AttestationHeader: "P-Attestation-Indicator",
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return config, fmt.Errorf("read AGI bridge configuration: %w", err)
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return config, fmt.Errorf("decode AGI bridge configuration: %w", err)
	}
	if config.BackendURL == "" {
		return config, errors.New("backend_url is required")
	}
	if config.Trunk == "" {
		config.Trunk = "asterisk-demo"
	}
	if config.Transport == "" {
		config.Transport = "udp"
	}
	if config.VerStatHeader == "" {
		config.VerStatHeader = "X-VerStat"
	}
	if config.AttestationHeader == "" {
		config.AttestationHeader = "P-Attestation-Indicator"
	}
	return config, nil
}

// agiSession holds the channel variables Asterisk sent at invocation and
// lets the script issue further AGI commands on the same connection.
type agiSession struct {
	reader *bufio.Reader
	writer io.Writer
	vars   map[string]string
}

func newAGISession(stdin io.Reader, stdout io.Writer) (*agiSession, error) {
	session := &agiSession{reader: bufio.NewReader(stdin), writer: stdout, vars: map[string]string{}}
	for {
		line, err := session.reader.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read AGI request: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if key, value, ok := strings.Cut(line, ": "); ok {
			session.vars[key] = value
		}
	}
	return session, nil
}

func (s *agiSession) command(line string) (string, error) {
	if _, err := fmt.Fprintf(s.writer, "%s\n", line); err != nil {
		return "", err
	}
	reply, err := s.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(reply, "\r\n"), nil
}

// getVariable issues "GET VARIABLE <expression>", where expression may be a
// plain channel variable name or a dialplan function call such as
// "CHANNEL(pjsip,remote_addr)" or "PJSIP_HEADER(read,User-Agent)".
func (s *agiSession) getVariable(expression string) (string, bool) {
	reply, err := s.command("GET VARIABLE " + expression)
	if err != nil {
		return "", false
	}
	return parseAGIResult(reply)
}

func parseAGIResult(reply string) (string, bool) {
	rest, ok := strings.CutPrefix(reply, "200 result=")
	if !ok {
		return "", false
	}
	status, value, _ := strings.Cut(rest, " ")
	if status == "0" {
		return "", false
	}
	open, end := strings.Index(value, "("), strings.LastIndex(value, ")")
	if open == -1 || end <= open {
		return "", true
	}
	return value[open+1 : end], true
}

func (s *agiSession) reportStart(config bridgeConfig) error {
	callID, _ := s.getVariable("PJSIP_HEADER(read,Call-ID)")
	sourceIP, _ := s.getVariable("CHANNEL(pjsip,remote_addr)")
	if host, _, err := net.SplitHostPort(sourceIP); err == nil {
		sourceIP = host
	}
	userAgent, _ := s.getVariable("PJSIP_HEADER(read,User-Agent)")
	verstat, _ := s.getVariable("PJSIP_HEADER(read," + config.VerStatHeader + ")")
	attestation, _ := s.getVariable("PJSIP_HEADER(read," + config.AttestationHeader + ")")
	contact, _ := s.getVariable("PJSIP_HEADER(read,Contact)")
	sipInstance := parseSipInstance(contact)
	from, _ := s.getVariable("PJSIP_HEADER(read,From)")
	pAssertedIdentity, _ := s.getVariable("PJSIP_HEADER(read,P-Asserted-Identity)")
	identity, _ := s.getVariable("PJSIP_HEADER(read,Identity)")
	via := s.readVia()

	event := map[string]any{
		"call_id":             callID,
		"trunk":               config.Trunk,
		"observed_at":         time.Now().UTC().Format(time.RFC3339),
		"caller":              s.vars["agi_callerid"],
		"called":              s.vars["agi_extension"],
		"source_ip":           sourceIP,
		"transport":           config.Transport,
		"user_agent":          userAgent,
		"verstat":             verstat,
		"attestation":         attestation,
		"sip_instance":        sipInstance,
		"from":                from,
		"p_asserted_identity": pAssertedIdentity,
		"identity":            identity,
		"via":                 via,
	}
	return postJSON(config.BackendURL+"/v1/events/start", event)
}

// readVia collects every Via header on the inbound request, in order.
// PJSIP_HEADER has no "how many are there" query, so this tries each
// 1-based index in turn (the same way callDurationSeconds tries candidate
// dialplan functions) and stops at the first one that comes back empty.
func (s *agiSession) readVia() []string {
	var hops []string
	for i := 1; i <= 8; i++ {
		value, ok := s.getVariable(fmt.Sprintf("PJSIP_HEADER(read,Via,%d)", i))
		if !ok || value == "" {
			break
		}
		hops = append(hops, value)
	}
	return hops
}

// parseSipInstance extracts the device-identity value out of a raw Contact
// header such as `<sip:1001@10.0.0.5:5060>;+sip.instance="<urn:uuid:...>"`.
// Devices that register with this parameter (RFC 5626) use the same value
// across calls, so it works as a stable per-device fingerprint even when the
// claimed caller number changes from call to call.
func parseSipInstance(contact string) string {
	idx := strings.Index(contact, "+sip.instance=")
	if idx == -1 {
		return ""
	}
	value := contact[idx+len("+sip.instance="):]
	value = strings.Trim(value, `"`)
	if end := strings.IndexAny(value, `";`); end != -1 {
		value = value[:end]
	}
	return strings.TrimSpace(value)
}

func (s *agiSession) reportEnd(config bridgeConfig) error {
	callID, _ := s.getVariable("PJSIP_HEADER(read,Call-ID)")
	event := map[string]any{
		"call_id":          callID,
		"duration_seconds": s.callDurationSeconds(),
	}
	return postJSON(config.BackendURL+"/v1/events/end", event)
}

// callDurationSeconds tries a few Asterisk dialplan functions in order,
// since which ones are populated in the "h" extension can depend on the
// installed Asterisk version and whether app_cdr is active; the first
// numeric reply wins.
func (s *agiSession) callDurationSeconds() float64 {
	for _, expression := range []string{"CDR(billsec)", "CHANNEL(duration)", "CHANNEL(answeredtime)"} {
		if value, ok := s.getVariable(expression); ok {
			if seconds, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				return seconds
			}
		}
	}
	return 0
}

func postJSON(url string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return fmt.Errorf("post to call telemetry backend: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return fmt.Errorf("call telemetry backend returned %d", response.StatusCode)
	}
	return nil
}
