package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// parseAGIResult decodes Asterisk's "200 result=1 (value)" replies; result=0
// means the variable does not exist.
func TestParseAGIResult(t *testing.T) {
	for reply, want := range map[string]struct {
		value string
		ok    bool
	}{
		"200 result=1 (192.0.2.5:5060)":   {"192.0.2.5:5060", true},
		"200 result=1 (a (nested) value)": {"a (nested) value", true},
		"200 result=1":                    {"", true},
		"200 result=0":                    {"", false},
		"510 Invalid or unknown command":  {"", false},
	} {
		value, ok := parseAGIResult(reply)
		if value != want.value || ok != want.ok {
			t.Errorf("parseAGIResult(%q) = %q %v, want %q %v", reply, value, ok, want.value, want.ok)
		}
	}
}

func TestParseSipInstance(t *testing.T) {
	for contact, want := range map[string]string{
		`<sip:1001@10.0.0.5:5060>;+sip.instance="<urn:uuid:abc>"`:          "<urn:uuid:abc>",
		`<sip:1001@10.0.0.5:5060>;+sip.instance="<urn:uuid:abc>";reg-id=1`: "<urn:uuid:abc>",
		`<sip:1001@10.0.0.5:5060>`:                                         "",
	} {
		if got := parseSipInstance(contact); got != want {
			t.Errorf("parseSipInstance(%q) = %q, want %q", contact, got, want)
		}
	}
}

func TestLoadBridgeConfigDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agi.json")
	os.WriteFile(path, []byte(`{"backend_url":"http://127.0.0.1:9070"}`), 0o600)
	config, err := loadBridgeConfig(path)
	if err != nil || config.Trunk != "asterisk-demo" || config.Transport != "udp" || config.VerStatHeader != "X-VerStat" {
		t.Fatalf("config %+v, err %v", config, err)
	}
	os.WriteFile(path, []byte(`{}`), 0o600)
	if _, err := loadBridgeConfig(path); err == nil {
		t.Fatal("a config without backend_url was accepted")
	}
}

// fakeAsterisk answers every GET VARIABLE command from a table, the way
// Asterisk replies on the AGI connection.
func fakeAsterisk(t *testing.T, variables map[string]string) (*agiSession, func()) {
	t.Helper()
	toAGI, fromAsterisk := io.Pipe()
	fromAGI, toAsterisk := io.Pipe()
	go func() {
		io.WriteString(fromAsterisk, "agi_callerid: +84901234567\nagi_extension: 1000\n\n")
		reader := bufio.NewReader(fromAGI)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			name := strings.TrimSpace(strings.TrimPrefix(line, "GET VARIABLE "))
			if value, ok := variables[name]; ok {
				io.WriteString(fromAsterisk, "200 result=1 ("+value+")\n")
			} else {
				io.WriteString(fromAsterisk, "200 result=0\n")
			}
		}
	}()
	session, err := newAGISession(toAGI, toAsterisk)
	if err != nil {
		t.Fatal(err)
	}
	return session, func() { toAsterisk.Close(); fromAsterisk.Close() }
}

// End to end over the AGI protocol: the bridge reads the channel variables
// and posts one start event with the source IP's port stripped and every
// Via hop in order.
func TestReportStartPostsEvent(t *testing.T) {
	var event map[string]any
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/events/start" {
			t.Errorf("posted to %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&event)
	}))
	defer backend.Close()
	session, stop := fakeAsterisk(t, map[string]string{
		"PJSIP_HEADER(read,Call-ID)":    "call-1",
		"CHANNEL(pjsip,remote_addr)":    "192.0.2.5:5060",
		"PJSIP_HEADER(read,User-Agent)": "friendly-scanner",
		"PJSIP_HEADER(read,Via,1)":      "SIP/2.0/UDP 192.0.2.5",
		"PJSIP_HEADER(read,Via,2)":      "SIP/2.0/UDP 198.51.100.1",
		"PJSIP_HEADER(read,Contact)":    `<sip:a@b>;+sip.instance="<urn:uuid:1>"`,
	})
	defer stop()
	if err := session.reportStart(bridgeConfig{BackendURL: backend.URL, Trunk: "t", Transport: "udp", VerStatHeader: "X-VerStat"}); err != nil {
		t.Fatal(err)
	}
	if event["call_id"] != "call-1" || event["source_ip"] != "192.0.2.5" || event["caller"] != "+84901234567" ||
		event["sip_instance"] != "<urn:uuid:1>" || len(event["via"].([]any)) != 2 {
		t.Fatalf("event %v", event)
	}
}

// The hangup report falls back through dialplan functions until one returns
// a number, since which is populated depends on the Asterisk version.
func TestCallDurationFallsBack(t *testing.T) {
	session, stop := fakeAsterisk(t, map[string]string{"CDR(billsec)": "", "CHANNEL(duration)": "42"})
	defer stop()
	if seconds := session.callDurationSeconds(); seconds != 42 {
		t.Fatalf("duration %v, want 42", seconds)
	}
}

func TestPostJSONReportsBackendErrors(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer backend.Close()
	if err := postJSON(backend.URL, map[string]string{}); err == nil {
		t.Fatal("a 400 from the backend was not reported")
	}
}
