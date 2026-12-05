package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"calltelemetry/internal/evaluation"
)

var (
	ErrRuleConflict      = errors.New("This rule changed. Reload it before editing again.")
	ErrRuleDuplicate     = errors.New("A rule already uses this match type and pattern on this trunk.")
	ErrTrunkNotFound     = errors.New("This trunk is unavailable.")
	ErrRulesReadOnly     = errors.New("The dashboard database login has read-only rule access.")
	ErrRulesNotInstalled = errors.New("Apply migration 004 to enable call rule configuration.")
)

type TrunkFeatures struct {
	ID                 string `json:"id"`
	VerifyAt           int    `json:"verify_at"`
	RejectUnauthorized bool   `json:"reject_unauthorized"`
	VelocityEnabled    bool   `json:"velocity_enabled"`
	VelocityRequired   bool   `json:"velocity_required"`
	IdentityEnabled    bool   `json:"identity_enabled"`
	IdentityRequired   bool   `json:"identity_required"`
}

type Settings struct {
	Mode    string          `json:"mode"`
	Tenant  string          `json:"tenant"`
	CanEdit bool            `json:"can_edit"`
	Trunks  []TrunkFeatures `json:"trunks"`
}

type RuleStore interface {
	Settings(context.Context) (Settings, error)
	ListRules(context.Context, string) ([]evaluation.CallRule, error)
	SaveRule(context.Context, string, evaluation.CallRule) (evaluation.CallRule, error)
}

func (c Config) registerRuleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/dashboard/features", func(w http.ResponseWriter, r *http.Request) {
		settings, err := c.Rules.Settings(r.Context())
		settings.Mode, settings.Tenant = c.Mode, c.Tenant
		c.ruleResponse(w, http.StatusOK, settings, err)
	})
	mux.HandleFunc("GET /api/dashboard/rules", func(w http.ResponseWriter, r *http.Request) {
		trunk := r.URL.Query().Get("trunk")
		if !validTrunk(trunk) {
			writeError(w, http.StatusBadRequest, "Choose a trunk.")
			return
		}
		rules, err := c.Rules.ListRules(r.Context(), trunk)
		c.ruleResponse(w, http.StatusOK, rules, err)
	})
	mux.HandleFunc("POST /api/dashboard/rules", c.saveRule)
	mux.HandleFunc("PUT /api/dashboard/rules/{id}", c.saveRule)
	mux.HandleFunc("POST /api/dashboard/rules/test", c.testRules)
}

func (c Config) saveRule(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Trunk    string `json:"trunk"`
		Revision int64  `json:"revision"`
		evaluation.RuleSpec
	}
	if !decodeRuleRequest(w, r, &input) {
		return
	}
	if !validTrunk(input.Trunk) {
		writeError(w, http.StatusBadRequest, "Choose a trunk.")
		return
	}
	spec, err := input.RuleSpec.Normalize()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule := evaluation.CallRule{RuleSpec: spec}
	status := http.StatusCreated
	if r.Method == http.MethodPut {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 || input.Revision < 1 {
			writeError(w, http.StatusBadRequest, "The rule ID or revision is invalid.")
			return
		}
		rule.ID, rule.Revision = id, input.Revision
		status = http.StatusOK
	}
	saved, err := c.Rules.SaveRule(r.Context(), input.Trunk, rule)
	c.ruleResponse(w, status, saved, err)
}

func (c Config) testRules(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Trunk  string `json:"trunk"`
		Number string `json:"number"`
		Domain string `json:"domain"`
	}
	if !decodeRuleRequest(w, r, &input) {
		return
	}
	if !validTrunk(input.Trunk) {
		writeError(w, http.StatusBadRequest, "Choose a trunk.")
		return
	}
	number := strings.TrimSpace(input.Number)
	domain := strings.TrimSpace(input.Domain)
	if number == "" && domain == "" {
		writeError(w, http.StatusBadRequest, "Enter a caller number, a SIP domain, or both.")
		return
	}
	if number != "" && !evaluation.ValidNumber(number) {
		writeError(w, http.StatusBadRequest, "Enter an international caller number, such as +12025550123.")
		return
	}
	var domains []string
	if domain != "" {
		host, ok := evaluation.NormalizeDomain(domain)
		if !ok {
			writeError(w, http.StatusBadRequest, "Enter a SIP hostname, such as voice.example.net.")
			return
		}
		domains = []string{host}
	}
	rules, err := c.Rules.ListRules(r.Context(), input.Trunk)
	if err != nil {
		c.ruleResponse(w, http.StatusOK, nil, err)
		return
	}
	var set evaluation.RuleSet
	for _, rule := range rules {
		set.Add(rule)
	}
	type match struct {
		evaluation.CallRule
		Points int `json:"points"`
	}
	matches := []match{}
	for _, rule := range set.Match(number, domains) {
		matches = append(matches, match{CallRule: rule, Points: rule.Points()})
	}
	writeJSON(w, http.StatusOK, matches)
}

func validTrunk(trunk string) bool {
	return strings.TrimSpace(trunk) != "" && len(trunk) <= 128 && !strings.ContainsRune(trunk, 0)
}

func decodeRuleRequest(w http.ResponseWriter, r *http.Request, destination any) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		writeError(w, http.StatusForbidden, "Use the rule controls from the local dashboard.")
		return false
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Send a JSON rule request.")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "The rule request is invalid.")
		return false
	}
	return true
}

func (c Config) ruleResponse(w http.ResponseWriter, status int, result any, err error) {
	switch {
	case err == nil:
		writeJSON(w, status, result)
	case errors.Is(err, ErrRuleDuplicate), errors.Is(err, ErrRuleConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrTrunkNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrRulesReadOnly):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrRulesNotInstalled):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		c.Logger.Warn("dashboard rule operation failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "Call rule settings are temporarily unavailable.")
	}
}
