package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEnvOrAndSplitHosts(t *testing.T) {
	t.Setenv("DASHBOARD_TEST_VALUE", "  ")
	if got := envOr("DASHBOARD_TEST_VALUE", "fallback"); got != "fallback" {
		t.Fatalf("blank variable gave %q, want the fallback", got)
	}
	t.Setenv("DASHBOARD_TEST_VALUE", " 192.168.56.10 ")
	if got := envOr("DASHBOARD_TEST_VALUE", "fallback"); got != "192.168.56.10" {
		t.Fatalf("envOr gave %q", got)
	}
	if got := splitHosts(" a , ,b,"); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("splitHosts gave %v", got)
	}
}

// The static file server must pass /api/ to the API, serve built assets with
// long caching, and fall back to index.html for client-side routes.
func TestStaticDashboard(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "assets"), 0o755)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("index"), 0o644)
	os.WriteFile(filepath.Join(dir, "assets", "app-123.js"), []byte("js"), 0o644)
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("api")) })
	handler := withStaticDashboard(api, dir)
	get := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response
	}
	if body := get("/api/dashboard/summary").Body.String(); body != "api" {
		t.Fatalf("/api/ was not routed to the API: %q", body)
	}
	asset := get("/assets/app-123.js")
	if asset.Body.String() != "js" || asset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("asset %q cache %q", asset.Body, asset.Header().Get("Cache-Control"))
	}
	route := get("/telemetry")
	if route.Body.String() != "index" || route.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("client route %q cache %q", route.Body, route.Header().Get("Cache-Control"))
	}
	if traversal := get("/../../etc/passwd"); traversal.Code != http.StatusBadRequest && traversal.Body.String() != "index" {
		t.Fatalf("path traversal returned %d %q", traversal.Code, traversal.Body)
	}
}
