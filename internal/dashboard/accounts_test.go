package dashboard

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryAccounts struct {
	mu       sync.Mutex
	accounts map[string]Account
	sessions map[[32]byte]string
	actions  []Action
}

func (m *memoryAccounts) Account(_ context.Context, name string) (Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.accounts[name]
	if !ok {
		return Account{}, ErrAccountMissing
	}
	return account, nil
}

func (m *memoryAccounts) Accounts(context.Context) ([]Account, error) { return nil, nil }

func (m *memoryAccounts) CreateAccount(_ context.Context, account Account) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.accounts[account.Username]; ok {
		return ErrAccountExists
	}
	m.accounts[account.Username] = account
	return nil
}

func (m *memoryAccounts) UpdateAccount(_ context.Context, name string, change AccountChange) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.accounts[name]
	if !ok {
		return ErrAccountMissing
	}
	if change.Role != nil {
		account.Role = *change.Role
	}
	if change.Disabled != nil {
		account.Disabled = *change.Disabled
	}
	if change.PasswordHash != nil {
		account.PasswordHash = *change.PasswordHash
	}
	m.accounts[name] = account
	return nil
}

func (m *memoryAccounts) CreateSession(_ context.Context, token [32]byte, name string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[token] = name
	return nil
}

func (m *memoryAccounts) SessionAccount(ctx context.Context, token [32]byte) (Account, error) {
	m.mu.Lock()
	name := m.sessions[token]
	m.mu.Unlock()
	account, err := m.Account(ctx, name)
	if err == nil && account.Disabled {
		err = ErrAccountMissing
	}
	return account, err
}

func (m *memoryAccounts) DeleteSession(_ context.Context, token [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
	return nil
}

func (m *memoryAccounts) RecordAction(_ context.Context, action Action) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, action)
	return nil
}

func (m *memoryAccounts) Actions(context.Context, int) ([]Action, error) { return m.actions, nil }

const testPassword = "correct horse battery"

type accountsTest struct {
	t       *testing.T
	store   *memoryAccounts
	handler http.Handler
}

func newAccountsTest(t *testing.T) accountsTest {
	t.Helper()
	// Stands in for call-telemetry-backend.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(backend.Close)
	store := &memoryAccounts{accounts: map[string]Account{}, sessions: map[[32]byte]string{}}
	for name, role := range map[string]Role{"vera": RoleViewer, "oscar": RoleOperator, "ada": RoleAdmin} {
		account, err := newAccount(name, testPassword, role)
		if err != nil {
			t.Fatal(err)
		}
		store.accounts[name] = account
	}
	log := NewTelemetryStore(10)
	return accountsTest{t, store, NewHandler(Config{
		Mode: "telemetry", Source: NewTelemetrySource(log), Telemetry: log, Rules: NewDemoRules(),
		Blacklist: NewHTTPBlacklistSource(backend.URL), Accounts: store, IngestToken: "ingest-token",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})}
}

func (a accountsTest) send(method, path, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	a.t.Helper()
	request := httptest.NewRequest(method, "http://127.0.0.1/api/dashboard/"+path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	for _, change := range edit {
		change(request)
	}
	response := httptest.NewRecorder()
	a.handler.ServeHTTP(response, request)
	return response
}

func (a accountsTest) signIn(name string) func(*http.Request) {
	a.t.Helper()
	response := a.send("POST", "session", `{"username":"`+name+`","password":"`+testPassword+`"}`)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusOK || len(cookies) != 1 {
		a.t.Fatalf("sign in as %s = %d %s", name, response.Code, response.Body)
	}
	if !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		a.t.Fatalf("session cookie = %+v, want HttpOnly and SameSite=Strict", cookies[0])
	}
	return func(r *http.Request) { r.AddCookie(cookies[0]) }
}

func TestRolesLimitAccess(t *testing.T) {
	a := newAccountsTest(t)
	nobody := func(*http.Request) {}
	vera, oscar, ada := a.signIn("vera"), a.signIn("oscar"), a.signIn("ada")
	for _, test := range []struct {
		method, path, body string
		want               [4]int // nobody, viewer, operator, admin
	}{
		{"GET", "telemetry", "", [4]int{401, 200, 200, 200}},
		{"GET", "evaluations", "", [4]int{401, 200, 200, 200}},
		{"GET", "status", "", [4]int{401, 200, 200, 200}},
		{"GET", "unknown", "", [4]int{401, 404, 404, 404}},
		{"POST", "allowlist", `{"number":"1099"}`, [4]int{401, 403, 201, 201}},
		{"DELETE", "blacklist?number=1099", "{}", [4]int{401, 403, 201, 201}},
		{"POST", "blacklist/import", "{}", [4]int{401, 403, 201, 201}},
		{"POST", "feeds/voipbl/import", "{}", [4]int{401, 403, 201, 201}},
		{"GET", "check-modes", "", [4]int{401, 201, 201, 201}},
		{"PUT", "check-modes/via", `{"mode":"monitor"}`, [4]int{401, 403, 201, 201}},
		{"GET", "rate-rules", "", [4]int{401, 201, 201, 201}},
		{"PUT", "rate-rules", `{"rules":[]}`, [4]int{401, 403, 201, 201}},
		{"DELETE", "rate-rules", "{}", [4]int{401, 403, 201, 201}},
		{"GET", "accounts", "", [4]int{401, 403, 403, 200}},
		{"GET", "actions", "", [4]int{401, 403, 403, 200}},
		{"POST", "accounts", "{}", [4]int{401, 403, 403, 400}},
		{"PUT", "accounts/vera", "{}", [4]int{401, 403, 403, 200}},
		// Encoded or doubled separators must not reach a route under a weaker rule.
		{"GET", "%61ccounts", "", [4]int{401, 403, 403, 200}},
		{"POST", "telemetry", "{}", [4]int{401, 401, 401, 401}},
	} {
		for i, as := range []func(*http.Request){nobody, vera, oscar, ada} {
			if got := a.send(test.method, test.path, test.body, as); got.Code != test.want[i] {
				t.Errorf("%s %s as %d = %d %s, want %d", test.method, test.path, i, got.Code, got.Body, test.want[i])
			}
		}
	}
	for _, path := range []string{"/accounts", "./accounts", "x/../accounts"} {
		if got := a.send("GET", path, "", vera); got.Code == http.StatusOK {
			t.Errorf("GET %s as viewer = 200", path)
		}
	}
}

func TestIngestNeedsItsToken(t *testing.T) {
	a := newAccountsTest(t)
	event := `{"caller":"1001","called":"100","analytics":{"alert_lvl":"allow","details":{}}}`
	bearer := func(token string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	}
	if got := a.send("POST", "telemetry", event, bearer("wrong")); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d", got.Code)
	}
	if got := a.send("POST", "telemetry", event, bearer("ingest-token")); got.Code != http.StatusCreated {
		t.Fatalf("right token = %d %s", got.Code, got.Body)
	}
	if got := a.send("GET", "telemetry", "", bearer("ingest-token")); got.Code != http.StatusUnauthorized {
		t.Fatalf("reading with the ingest token = %d, want 401", got.Code)
	}
}

func TestSessionsEnd(t *testing.T) {
	a := newAccountsTest(t)
	oscar := a.signIn("oscar")
	if got := a.send("DELETE", "session", "{}", oscar); got.Code != http.StatusOK {
		t.Fatalf("sign out = %d", got.Code)
	}
	if got := a.send("GET", "telemetry", "", oscar); got.Code != http.StatusUnauthorized {
		t.Fatalf("request after sign out = %d, want 401", got.Code)
	}
	vera, ada := a.signIn("vera"), a.signIn("ada")
	if got := a.send("PUT", "accounts/vera", `{"disabled":true}`, ada); got.Code != http.StatusOK {
		t.Fatalf("disable = %d %s", got.Code, got.Body)
	}
	if got := a.send("GET", "telemetry", "", vera); got.Code != http.StatusUnauthorized {
		t.Fatalf("request from a disabled account = %d, want 401", got.Code)
	}
	if got := a.send("POST", "session", `{"username":"vera","password":"`+testPassword+`"}`); got.Code != http.StatusUnauthorized {
		t.Fatalf("sign in to a disabled account = %d, want 401", got.Code)
	}
}

func TestSignInLimitsFailures(t *testing.T) {
	a := newAccountsTest(t)
	for i := range maxLoginFailures {
		if got := a.send("POST", "session", `{"username":"ada","password":"wrong"}`); got.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i, got.Code)
		}
	}
	right := `{"username":"ada","password":"` + testPassword + `"}`
	if got := a.send("POST", "session", right); got.Code != http.StatusTooManyRequests {
		t.Fatalf("after too many failures = %d, want 429", got.Code)
	}
	a.signIn("oscar") // other accounts are unaffected
	if got := a.send("POST", "session", right, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }); got.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("cross-site style sign in = %d, want 415", got.Code)
	}
}

func TestChangesAreLoggedWithoutPasswords(t *testing.T) {
	a := newAccountsTest(t)
	ada, oscar := a.signIn("ada"), a.signIn("oscar")
	a.send("POST", "allowlist", `{"number":"1099","reason":"office"}`, oscar)
	if got := a.send("POST", "accounts", `{"username":"new","password":"`+testPassword+`","role":"viewer"}`, ada); got.Code != http.StatusCreated {
		t.Fatalf("create account = %d %s", got.Code, got.Body)
	}
	a.send("PUT", "password", `{"current":"`+testPassword+`","new":"another long password"}`, oscar)
	found := map[string]string{}
	for _, action := range a.store.actions {
		if strings.Contains(action.Detail, testPassword) || strings.Contains(action.Detail, "another long") {
			t.Errorf("a password was logged: %+v", action)
		}
		found[action.Action] = action.Username + " " + action.Detail
	}
	if !strings.HasPrefix(found["POST allowlist"], "oscar ") || !strings.Contains(found["POST allowlist"], "1099") {
		t.Errorf("allowlist change logged as %q", found["POST allowlist"])
	}
	if found["create account"] != "ada new role=viewer" || found["change password"] != "oscar " {
		t.Errorf("account changes logged as %q", found)
	}
}
