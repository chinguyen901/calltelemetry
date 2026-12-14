package telemetrybackend

import (
	"errors"
	"net/http"

	"calltelemetry/internal/telemetrybackend/modes"
)

// registerModeRoutes lets operators read and change each check's
// off/monitor/enforce mode. A change applies to the next call, with no
// restart.
func (e *Engine) registerModeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/check-modes", func(w http.ResponseWriter, _ *http.Request) {
		writeTelemetryJSON(w, http.StatusOK, map[string]any{"checks": e.Modes.States()})
	})
	mux.HandleFunc("PUT /v1/check-modes/{check}", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Mode string `json:"mode"`
		}
		if !decodeTelemetryBody(w, r, &input, maxRequestBody) {
			return
		}
		mode, err := modes.Parse(input.Mode)
		if err != nil {
			writeTelemetryError(w, http.StatusBadRequest, err.Error())
			return
		}
		check := r.PathValue("check")
		switch err := e.Modes.Set(r.Context(), check, mode); {
		case errors.Is(err, modes.ErrUnknownCheck):
			writeTelemetryError(w, http.StatusNotFound, "Unknown check.")
			return
		case err != nil:
			e.Logger.Error("check mode not saved", "check", check, "error", err)
			writeTelemetryError(w, http.StatusServiceUnavailable, "The change could not be saved, so nothing was changed.")
			return
		}
		e.Logger.Info("check mode changed", "check", check, "mode", mode)
		writeTelemetryJSON(w, http.StatusOK, map[string]string{"check": check, "mode": string(mode)})
	})
}
