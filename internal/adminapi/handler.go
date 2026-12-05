// Package adminapi manages the evaluator configuration for an authenticated tenant.
package adminapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"time"

	"calltelemetry/internal/mtls"
)

type Edit struct {
	Tenant, Actor, Operation, ExpectedETag string
	Apply                                  func(*Bundle) error
}

type Store interface {
	ReadConfiguration(context.Context, string) (Bundle, error)
	UpdateConfiguration(context.Context, Edit) (Bundle, error)
}

type api struct {
	access Access
	store  Store
	logger *slog.Logger
}

func NewHandler(access Access, store Store, logger *slog.Logger) http.Handler {
	s := &api{access: access, store: store, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/config", s.read)
	mux.HandleFunc("GET /v1/config/export", s.read)
	mux.HandleFunc("PUT /v1/config/trunks/{trunk}", s.putTrunk)
	mux.HandleFunc("PATCH /v1/config/trunks/{trunk}/features", s.patchFeatures)
	mux.HandleFunc("POST /v1/config/import", s.importConfig)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *api) read(w http.ResponseWriter, r *http.Request) {
	fingerprint, verified := mtls.PeerFingerprint(r.TLS)
	grant, allowed := s.access[fingerprint]
	if !verified || !allowed {
		writeError(w, http.StatusForbidden, "ADMIN_FORBIDDEN", "The certificate has no configuration access.")
		return
	}
	bundle, err := s.store.ReadConfiguration(r.Context(), grant.Tenant)
	if err == nil && r.URL.Path == "/v1/config/export" {
		w.Header().Set("Content-Disposition", `attachment; filename="calltelemetry-config.json"`)
	}
	s.respond(w, bundle, err)
}

func (s *api) edit(w http.ResponseWriter, r *http.Request, operation string) (Edit, bool) {
	fingerprint, verified := mtls.PeerFingerprint(r.TLS)
	grant, allowed := s.access[fingerprint]
	if !verified || !allowed || !grant.Write {
		writeError(w, http.StatusForbidden, "ADMIN_FORBIDDEN", "The certificate has no configuration write access.")
		return Edit{}, false
	}
	match := r.Header.Get("If-Match")
	if match == "" {
		writeError(w, http.StatusPreconditionRequired, "CONFIG_VERSION_REQUIRED", "Send the ETag from GET /v1/config in If-Match.")
		return Edit{}, false
	}
	return Edit{Tenant: grant.Tenant, Actor: hex.EncodeToString(fingerprint[:]), Operation: operation, ExpectedETag: match}, true
}

func (s *api) putTrunk(w http.ResponseWriter, r *http.Request) {
	edit, ok := s.edit(w, r, "put_trunk")
	if !ok {
		return
	}
	var trunk Trunk
	if !readJSON(w, r, &trunk) {
		return
	}
	id := r.PathValue("trunk")
	if trunk.ID != "" && trunk.ID != id {
		s.respond(w, Bundle{}, InvalidConfig("trunk_id must match the route"))
		return
	}
	trunk.ID = id
	if err := trunk.validate(); err != nil {
		s.respond(w, Bundle{}, err)
		return
	}
	edit.Apply = func(bundle *Bundle) error {
		bundle.putTrunk(trunk)
		return nil
	}
	result, err := s.store.UpdateConfiguration(r.Context(), edit)
	s.respond(w, result, err)
}

type featurePatch struct {
	Enabled  *bool `json:"enabled"`
	Required *bool `json:"required"`
}

func (p featurePatch) apply(feature *Feature) {
	if p.Enabled != nil {
		feature.Enabled = *p.Enabled
	}
	if p.Required != nil {
		feature.Required = *p.Required
	}
}

func (s *api) patchFeatures(w http.ResponseWriter, r *http.Request) {
	edit, ok := s.edit(w, r, "patch_features")
	if !ok {
		return
	}
	var patch struct {
		Velocity featurePatch `json:"velocity"`
		Identity featurePatch `json:"identity"`
	}
	if !readJSON(w, r, &patch) {
		return
	}
	if patch.Velocity == (featurePatch{}) && patch.Identity == (featurePatch{}) {
		s.respond(w, Bundle{}, InvalidConfig("provide a velocity or identity feature setting"))
		return
	}
	id := r.PathValue("trunk")
	edit.Apply = func(bundle *Bundle) error {
		index := slices.IndexFunc(bundle.Trunks, func(trunk Trunk) bool { return trunk.ID == id })
		if index < 0 {
			return ErrTrunkNotFound
		}
		trunk := &bundle.Trunks[index]
		patch.Velocity.apply(&trunk.Velocity.Feature)
		patch.Identity.apply(&trunk.Identity)
		if (trunk.Velocity.Required && !trunk.Velocity.Enabled) || (trunk.Identity.Required && !trunk.Identity.Enabled) {
			return InvalidConfig("a required feature must be enabled")
		}
		return nil
	}
	result, err := s.store.UpdateConfiguration(r.Context(), edit)
	s.respond(w, result, err)
}

func (s *api) importConfig(w http.ResponseWriter, r *http.Request) {
	edit, ok := s.edit(w, r, "import_merge")
	if !ok {
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode != "" && mode != "merge" && mode != "replace" {
		s.respond(w, Bundle{}, InvalidConfig("mode must be merge or replace"))
		return
	}
	replace := mode == "replace"
	if replace {
		edit.Operation = "import_replace"
	}
	var incoming Bundle
	if !readJSON(w, r, &incoming) {
		return
	}
	if err := incoming.validate(replace); err != nil {
		s.respond(w, Bundle{}, err)
		return
	}
	edit.Apply = func(bundle *Bundle) error {
		if replace {
			*bundle = incoming
		} else {
			bundle.merge(incoming)
		}
		return nil
	}
	result, err := s.store.UpdateConfiguration(r.Context(), edit)
	s.respond(w, result, err)
}

func readJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Expected application/json.")
		return false
	}
	const maxBody = 8 << 20
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "The request exceeds 8 MiB.")
		return false
	}
	if err != nil || decodeJSON(data, destination) != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "Expected one JSON document with supported fields.")
		return false
	}
	return true
}

func (s *api) respond(w http.ResponseWriter, bundle Bundle, err error) {
	if err == nil {
		var tag string
		tag, err = bundle.ETag()
		if err == nil {
			w.Header().Set("ETag", tag)
			writeJSON(w, http.StatusOK, bundle)
			return
		}
	}
	var invalid InvalidConfig
	switch {
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, "INVALID_CONFIG", invalid.Error())
	case errors.Is(err, ErrStaleConfig):
		writeError(w, http.StatusPreconditionFailed, "CONFIG_VERSION_MISMATCH", "Reload the current configuration and retry with its ETag.")
	case errors.Is(err, ErrTenantNotFound):
		writeError(w, http.StatusNotFound, "TENANT_NOT_FOUND", "The configured tenant does not exist.")
	case errors.Is(err, ErrTrunkNotFound):
		writeError(w, http.StatusNotFound, "TRUNK_NOT_FOUND", "The trunk does not exist.")
	default:
		s.logger.Error("configuration request failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Configuration is temporarily unavailable.")
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error_code": code, "message": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
