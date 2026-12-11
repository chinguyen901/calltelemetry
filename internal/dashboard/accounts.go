package dashboard

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Role decides what an account may do: viewers read, operators also change
// lists and rules, and admins also manage accounts.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

var roleRank = map[Role]int{RoleViewer: 1, RoleOperator: 2, RoleAdmin: 3}

type Account struct {
	Username     string    `json:"username"`
	Role         Role      `json:"role"`
	Disabled     bool      `json:"disabled"`
	CreatedAt    time.Time `json:"created_at"`
	PasswordHash string    `json:"-"`
}

// AccountChange leaves nil fields as they are.
type AccountChange struct {
	Role         *Role
	Disabled     *bool
	PasswordHash *string
}

// Action is one entry of the change log.
type Action struct {
	Username   string    `json:"username"`
	Action     string    `json:"action"`
	Detail     string    `json:"detail"`
	Status     int       `json:"status"`
	OccurredAt time.Time `json:"occurred_at"`
}

var (
	ErrAccountExists  = errors.New("that username is already taken")
	ErrAccountMissing = errors.New("that account does not exist")
	ErrLastAdmin      = errors.New("at least one enabled admin account must remain")
)

// AccountStore persists accounts, sessions and the change log. Sessions are
// identified by the SHA-256 of their token.
type AccountStore interface {
	Account(ctx context.Context, username string) (Account, error) // ErrAccountMissing
	Accounts(context.Context) ([]Account, error)
	CreateAccount(context.Context, Account) error // ErrAccountExists
	// UpdateAccount ends the account's sessions when it is disabled or its
	// password changes. It returns ErrAccountMissing or ErrLastAdmin.
	UpdateAccount(ctx context.Context, username string, change AccountChange) error
	CreateSession(ctx context.Context, token [32]byte, username string, expires time.Time) error
	// SessionAccount returns ErrAccountMissing for an unknown or expired
	// session and for a disabled account.
	SessionAccount(ctx context.Context, token [32]byte) (Account, error)
	DeleteSession(ctx context.Context, token [32]byte) error
	RecordAction(context.Context, Action) error
	Actions(ctx context.Context, limit int) ([]Action, error)
}

const (
	sessionCookie      = "ct_session"
	sessionLifetime    = 12 * time.Hour
	minPasswordLength  = 12
	maxPasswordLength  = 128
	passwordIterations = 600_000
	maxLoginFailures   = 10
	loginFailureWindow = 5 * time.Minute
	maxActionDetail    = 1000
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// SetAdmin creates an enabled admin account, or resets an existing account to
// that state with the given password.
func SetAdmin(ctx context.Context, store AccountStore, username, password string) error {
	account, err := newAccount(username, password, RoleAdmin)
	if err != nil {
		return err
	}
	err = store.CreateAccount(ctx, account)
	if errors.Is(err, ErrAccountExists) {
		enabled := false
		err = store.UpdateAccount(ctx, username, AccountChange{
			Role: &account.Role, Disabled: &enabled, PasswordHash: &account.PasswordHash,
		})
	}
	return err
}

func newAccount(username, password string, role Role) (Account, error) {
	if !usernamePattern.MatchString(username) {
		return Account{}, errors.New("usernames use a-z, 0-9, dot, underscore and hyphen, up to 64 characters")
	}
	if roleRank[role] == 0 {
		return Account{}, errors.New("role must be viewer, operator or admin")
	}
	if err := checkPassword(password); err != nil {
		return Account{}, err
	}
	hash, err := hashPassword(password)
	return Account{Username: username, Role: role, PasswordHash: hash}, err
}

func checkPassword(password string) error {
	if length := utf8.RuneCountInString(password); length < minPasswordLength || length > maxPasswordLength {
		return fmt.Errorf("passwords need %d to %d characters", minPasswordLength, maxPasswordLength)
	}
	return nil
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, sha256.Size)
	if err != nil {
		return "", err
	}
	encode := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passwordIterations, encode(salt), encode(key)), nil
}

func passwordMatches(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 {
		return false
	}
	salt, saltErr := base64.RawStdEncoding.DecodeString(parts[2])
	want, keyErr := base64.RawStdEncoding.DecodeString(parts[3])
	if saltErr != nil || keyErr != nil || len(want) != sha256.Size {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// accessControl requires a signed-in account for the dashboard API.
type accessControl struct {
	config Config
	// hashing bounds concurrent password checks, which are slow on purpose.
	hashing chan struct{}
	// unknownHash makes a sign-in for an unknown account take as long as one
	// with a wrong password.
	unknownHash string

	mu       sync.Mutex
	failures map[string]loginFailures
}

type loginFailures struct {
	count int
	since time.Time
}

func newAccessControl(config Config) *accessControl {
	unknown, err := hashPassword(rand.Text())
	if err != nil {
		panic(err) // only possible with invalid constant parameters
	}
	return &accessControl{
		config: config, hashing: make(chan struct{}, 2), unknownHash: unknown,
		failures: make(map[string]loginFailures),
	}
}

type accountKey struct{}

func requestAccount(r *http.Request) Account {
	account, _ := r.Context().Value(accountKey{}).(Account)
	return account
}

// registerAccountRoutes adds sign-in and account management, and returns the
// handler that guards every route of mux. Without an account store the API
// stays open, as it was before accounts existed.
func (c Config) registerAccountRoutes(mux *http.ServeMux) http.Handler {
	if c.Accounts == nil {
		mux.HandleFunc("GET /api/dashboard/session", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"login_required": false, "username": "", "role": RoleAdmin})
		})
		return mux
	}
	a := newAccessControl(c)
	mux.HandleFunc("GET /api/dashboard/session", a.session)
	mux.HandleFunc("POST /api/dashboard/session", a.signIn)
	mux.HandleFunc("DELETE /api/dashboard/session", a.signOut)
	mux.HandleFunc("PUT /api/dashboard/password", a.changePassword)
	mux.HandleFunc("GET /api/dashboard/accounts", a.listAccounts)
	mux.HandleFunc("POST /api/dashboard/accounts", a.createAccount)
	mux.HandleFunc("PUT /api/dashboard/accounts/{username}", a.updateAccount)
	mux.HandleFunc("GET /api/dashboard/actions", a.listActions)
	return a.guard(mux)
}

// requiredRole returns the lowest role that may make a request.
func requiredRole(method, path string) Role {
	switch {
	case path == "accounts" || strings.HasPrefix(path, "accounts/") || path == "actions":
		return RoleAdmin
	case method == http.MethodGet || method == http.MethodHead || path == "password" || path == "rules/test":
		return RoleViewer
	default:
		return RoleOperator
	}
}

func (a *accessControl) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/dashboard/")
		if path == "session" {
			next.ServeHTTP(w, r)
			return
		}
		if path == "telemetry" && r.Method == http.MethodPost {
			want := "Bearer " + a.config.IngestToken
			if a.config.IngestToken == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
				writeError(w, http.StatusUnauthorized, "The ingest token is missing or wrong.")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		account, err := a.signedIn(r)
		if errors.Is(err, ErrAccountMissing) {
			writeError(w, http.StatusUnauthorized, "Sign in to continue.")
			return
		}
		if err != nil {
			a.unavailable(w, err)
			return
		}
		required := requiredRole(r.Method, path)
		if roleRank[account.Role] < roleRank[required] {
			writeError(w, http.StatusForbidden, fmt.Sprintf("This needs the %s role.", required))
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), accountKey{}, account))
		if required != RoleOperator {
			next.ServeHTTP(w, r) // reads, or account routes that log themselves
			return
		}
		body := &capturedBody{ReadCloser: r.Body}
		r.Body = body
		response := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(response, r)
		detail := r.URL.RawQuery
		if text := strings.TrimSpace(string(body.start)); text != "" && text != "{}" {
			detail = strings.TrimSpace(detail + " " + text)
		}
		a.record(r, account.Username, r.Method+" "+path, detail, response.status)
	})
}

func (a *accessControl) signedIn(r *http.Request) (Account, error) {
	token, ok := sessionToken(r)
	if !ok {
		return Account{}, ErrAccountMissing
	}
	return a.config.Accounts.SessionAccount(r.Context(), token)
}

func sessionToken(r *http.Request) ([32]byte, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(cookie.Value)), true
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/api/dashboard", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
	})
}

func (a *accessControl) session(w http.ResponseWriter, r *http.Request) {
	account, err := a.signedIn(r)
	if err != nil && !errors.Is(err, ErrAccountMissing) {
		a.unavailable(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login_required": true, "username": account.Username, "role": account.Role})
}

func (a *accessControl) signIn(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	username := strings.ToLower(strings.TrimSpace(request.Username))
	if !usernamePattern.MatchString(username) || len(request.Password) > 4*maxPasswordLength {
		writeError(w, http.StatusUnauthorized, "The username or password is wrong.")
		return
	}
	matches, ok := a.verifyPassword(w, r, username, request.Password)
	if !ok {
		return
	}
	if !matches {
		a.record(r, username, "sign in", "", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, "The username or password is wrong.")
		return
	}
	token := rand.Text() + rand.Text()
	if err := a.config.Accounts.CreateSession(r.Context(), sha256.Sum256([]byte(token)), username, time.Now().Add(sessionLifetime)); err != nil {
		a.unavailable(w, err)
		return
	}
	a.record(r, username, "sign in", "", http.StatusOK)
	setSessionCookie(w, r, token, int(sessionLifetime.Seconds()))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// verifyPassword checks an enabled account's password, limiting repeated
// failures. It writes the response itself when it returns ok = false.
func (a *accessControl) verifyPassword(w http.ResponseWriter, r *http.Request, username, password string) (matches, ok bool) {
	select {
	case a.hashing <- struct{}{}:
		defer func() { <-a.hashing }()
	case <-r.Context().Done():
		writeError(w, http.StatusServiceUnavailable, "Too many sign-ins are in progress. Try again.")
		return false, false
	}
	if !a.reserveAttempt(username) {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again in a few minutes.")
		return false, false
	}
	account, err := a.config.Accounts.Account(r.Context(), username)
	if err != nil && !errors.Is(err, ErrAccountMissing) {
		a.unavailable(w, err)
		return false, false
	}
	hash := account.PasswordHash
	if err != nil {
		hash = a.unknownHash
	}
	matches = passwordMatches(hash, password) && err == nil && !account.Disabled
	if matches {
		a.mu.Lock()
		delete(a.failures, username)
		a.mu.Unlock()
	}
	return matches, true
}

// reserveAttempt counts an attempt as failed up front, so parallel guesses
// can't slip past the limit; a success clears the count.
func (a *accessControl) reserveAttempt(username string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if len(a.failures) > 1000 {
		for name, entry := range a.failures {
			if now.Sub(entry.since) > loginFailureWindow {
				delete(a.failures, name)
			}
		}
	}
	entry := a.failures[username]
	if now.Sub(entry.since) > loginFailureWindow {
		entry = loginFailures{since: now}
	}
	if entry.count >= maxLoginFailures {
		return false
	}
	entry.count++
	a.failures[username] = entry
	return true
}

func (a *accessControl) signOut(w http.ResponseWriter, r *http.Request) {
	if !jsonRequest(w, r) {
		return
	}
	if token, ok := sessionToken(r); ok {
		if err := a.config.Accounts.DeleteSession(r.Context(), token); err != nil {
			a.unavailable(w, err)
			return
		}
	}
	setSessionCookie(w, r, "", -1)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *accessControl) changePassword(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	if err := checkPassword(request.New); err != nil {
		writeError(w, http.StatusBadRequest, sentence(err))
		return
	}
	username := requestAccount(r).Username
	matches, ok := a.verifyPassword(w, r, username, request.Current)
	if !ok {
		return
	}
	if !matches {
		a.record(r, username, "change password", "", http.StatusForbidden)
		writeError(w, http.StatusForbidden, "The current password is wrong.")
		return
	}
	hash, err := hashPassword(request.New)
	if err == nil {
		err = a.config.Accounts.UpdateAccount(r.Context(), username, AccountChange{PasswordHash: &hash})
	}
	a.respond(w, r, http.StatusOK, "change password", "", err)
}

func (a *accessControl) listAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := a.config.Accounts.Accounts(r.Context())
	if err != nil {
		a.unavailable(w, err)
		return
	}
	writeJSON(w, http.StatusOK, accounts)
}

func (a *accessControl) createAccount(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     Role   `json:"role"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	account, err := newAccount(request.Username, request.Password, request.Role)
	if err != nil {
		writeError(w, http.StatusBadRequest, sentence(err))
		return
	}
	a.respond(w, r, http.StatusCreated, "create account", fmt.Sprintf("%s role=%s", account.Username, account.Role),
		a.config.Accounts.CreateAccount(r.Context(), account))
}

func (a *accessControl) updateAccount(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Password *string `json:"password"`
		Role     *Role   `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	username := r.PathValue("username")
	change := AccountChange{Role: request.Role, Disabled: request.Disabled}
	detail := username
	if request.Role != nil {
		if roleRank[*request.Role] == 0 {
			writeError(w, http.StatusBadRequest, "Role must be viewer, operator or admin.")
			return
		}
		detail += " role=" + string(*request.Role)
	}
	if request.Disabled != nil {
		detail += fmt.Sprintf(" disabled=%t", *request.Disabled)
	}
	if request.Password != nil {
		if err := checkPassword(*request.Password); err != nil {
			writeError(w, http.StatusBadRequest, sentence(err))
			return
		}
		hash, err := hashPassword(*request.Password)
		if err != nil {
			a.unavailable(w, err)
			return
		}
		change.PasswordHash = &hash
		detail += " password reset"
	}
	a.respond(w, r, http.StatusOK, "update account", detail, a.config.Accounts.UpdateAccount(r.Context(), username, change))
}

func (a *accessControl) listActions(w http.ResponseWriter, r *http.Request) {
	limit, ok := positive(r.URL.Query().Get("limit"), 50, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "limit must be between 1 and 500.")
		return
	}
	actions, err := a.config.Accounts.Actions(r.Context(), limit)
	if err != nil {
		a.unavailable(w, err)
		return
	}
	writeJSON(w, http.StatusOK, actions)
}

// respond logs an account change and reports its outcome.
func (a *accessControl) respond(w http.ResponseWriter, r *http.Request, success int, action, detail string, err error) {
	status := success
	switch {
	case err == nil:
	case errors.Is(err, ErrAccountMissing):
		status = http.StatusNotFound
	case errors.Is(err, ErrAccountExists), errors.Is(err, ErrLastAdmin):
		status = http.StatusConflict
	default:
		a.unavailable(w, err)
		return
	}
	a.record(r, requestAccount(r).Username, action, detail, status)
	if err != nil {
		writeError(w, status, sentence(err))
		return
	}
	writeJSON(w, status, map[string]string{"status": "ok"})
}

func (a *accessControl) record(r *http.Request, username, action, detail string, status int) {
	// The change has already happened, so log it even if the browser left.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	detail = strings.ToValidUTF8(strings.ReplaceAll(detail, "\x00", ""), "")
	if err := a.config.Accounts.RecordAction(ctx, Action{Username: username, Action: action, Detail: detail, Status: status}); err != nil {
		a.config.Logger.Error("dashboard change log write failed", "username", username, "action", action, "error", err)
	}
}

func (a *accessControl) unavailable(w http.ResponseWriter, err error) {
	a.config.Logger.Error("dashboard account storage failed", "error", err)
	writeError(w, http.StatusServiceUnavailable, "Account storage is temporarily unavailable.")
}

func readJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	if !jsonRequest(w, r) {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "The request is invalid.")
		return false
	}
	return true
}

func sentence(err error) string {
	text := err.Error()
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

// capturedBody keeps the start of a request body for the change log.
type capturedBody struct {
	io.ReadCloser
	start []byte
}

func (b *capturedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.start = append(b.start, p[:min(n, maxActionDetail-len(b.start))]...)
	return n, err
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}
