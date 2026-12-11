package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlerAcceptsOnlyLocalOrAllowedHosts(t *testing.T) {
	handler := NewHandler(Config{Mode: "telemetry", Telemetry: NewTelemetryStore(10), AllowedHosts: []string{"192.168.56.10"}})
	for host, want := range map[string]int{
		"127.0.0.1:8090": http.StatusOK, "localhost": http.StatusOK, "192.168.56.10:8090": http.StatusOK,
		"attacker.example": http.StatusForbidden, "192.168.56.11:8090": http.StatusForbidden,
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/dashboard/telemetry", nil)
		request.Host = host
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Errorf("Host %q = %d, want %d", host, response.Code, want)
		}
	}
}
