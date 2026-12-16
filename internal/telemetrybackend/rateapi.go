package telemetrybackend

import (
	"errors"
	"net/http"

	"calltelemetry/internal/telemetrybackend/ratelimit"
)

// rateRulesView is GET /v1/rate-rules: the rules in effect, whether an
// operator saved them (saved=false means they are the configured defaults),
// the defaults themselves, and what a rule may count by.
type rateRulesView struct {
	Rules          []ratelimit.Rule `json:"rules"`
	Saved          bool             `json:"saved"`
	Defaults       []ratelimit.Rule `json:"defaults"`
	Counter        string           `json:"counter"`
	Dimensions     []string         `json:"dimensions"`
	DistinctFields []string         `json:"distinct_fields"`
}

// registerRateRuleRoutes lets operators read, replace and reset the rate
// rules. A change applies to the next call, with no restart.
func (e *Engine) registerRateRuleRoutes(mux *http.ServeMux) {
	view := func() rateRulesView {
		rules, saved := e.RateRules.Rules()
		return rateRulesView{
			Rules: emptyIfNil(rules), Saved: saved, Defaults: emptyIfNil(e.RateRules.Defaults()), Counter: e.Counter.Kind(),
			Dimensions: ratelimit.Dimensions, DistinctFields: ratelimit.DistinctFields,
		}
	}
	mux.HandleFunc("GET /v1/rate-rules", func(w http.ResponseWriter, _ *http.Request) {
		writeTelemetryJSON(w, http.StatusOK, view())
	})
	mux.HandleFunc("PUT /v1/rate-rules", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Rules []ratelimit.Rule `json:"rules"`
		}
		if !decodeTelemetryBody(w, r, &input, maxRequestBody) {
			return
		}
		if input.Rules == nil {
			writeTelemetryError(w, http.StatusBadRequest, "Send the whole list as rules; an empty list turns every rate rule off.")
			return
		}
		if _, err := e.RateRules.Replace(r.Context(), input.Rules); err != nil {
			e.writeRuleError(w, err)
			return
		}
		e.Logger.Info("rate rules replaced", "rules", len(input.Rules))
		writeTelemetryJSON(w, http.StatusOK, view())
	})
	mux.HandleFunc("DELETE /v1/rate-rules", func(w http.ResponseWriter, r *http.Request) {
		if err := e.RateRules.Reset(r.Context()); err != nil {
			e.writeRuleError(w, err)
			return
		}
		e.Logger.Info("rate rules reset to the configuration")
		writeTelemetryJSON(w, http.StatusOK, view())
	})
}

func (e *Engine) writeRuleError(w http.ResponseWriter, err error) {
	var invalid ratelimit.ValidationError
	if errors.As(err, &invalid) {
		writeTelemetryError(w, http.StatusBadRequest, invalid.Error())
		return
	}
	e.Logger.Error("rate rules not saved", "error", err)
	writeTelemetryError(w, http.StatusServiceUnavailable, "The change could not be saved, so nothing was changed.")
}

func emptyIfNil(rules []ratelimit.Rule) []ratelimit.Rule {
	if rules == nil {
		return []ratelimit.Rule{}
	}
	return rules
}
