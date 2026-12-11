package telemetrybackend

import (
	"errors"
	"net/http"
	"net/netip"

	"calltelemetry/internal/telemetrybackend/feeds"
	"calltelemetry/internal/telemetrybackend/lists"
)

// registerListRoutes adds the allowlist, entry removal and third-party feed
// endpoints to the backend's API.
func (e *Engine) registerListRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/allowlist", func(w http.ResponseWriter, _ *http.Request) {
		numbers, networks := e.Blacklist.List(lists.AllowList)
		writeTelemetryJSON(w, http.StatusOK, map[string]any{"numbers": numbers, "networks": networks})
	})
	mux.HandleFunc("POST /v1/allowlist", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Number  string `json:"number"`
			Network string `json:"network"`
			Reason  string `json:"reason"`
		}
		if !decodeTelemetryBody(w, r, &input, maxRequestBody) {
			return
		}
		network, ok := numberOrNetwork(w, input.Number, input.Network)
		if !ok {
			return
		}
		var err error
		if input.Number != "" {
			err = e.Blacklist.AddNumberTo(lists.AllowList, input.Number, input.Reason)
		} else {
			err = e.Blacklist.AddNetworkTo(lists.AllowList, network, input.Reason)
		}
		if err != nil {
			e.writeListError(w, err)
			return
		}
		writeTelemetryJSON(w, http.StatusCreated, map[string]string{"status": "added"})
	})
	mux.HandleFunc("DELETE /v1/allowlist", e.removeEntry(lists.AllowList))
	mux.HandleFunc("DELETE /v1/blacklist", e.removeEntry(lists.BlockList))

	feedRoute := func(pattern string, handle http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if e.Feeds == nil {
				writeTelemetryError(w, http.StatusServiceUnavailable,
					"Third-party sources need PostgreSQL storage. Set SCREENING_DATABASE_URL on the backend.")
				return
			}
			handle(w, r)
		})
	}
	feedRoute("GET /v1/feeds", func(w http.ResponseWriter, _ *http.Request) {
		writeTelemetryJSON(w, http.StatusOK, e.Feeds.List())
	})
	feedRoute("POST /v1/feeds/{id}/preview", func(w http.ResponseWriter, r *http.Request) {
		e.respondFeed(w, http.StatusAccepted, e.Feeds.StartPreview(r.PathValue("id")))
	})
	feedRoute("GET /v1/feeds/{id}/previews/{preview}", func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Type", "text/csv; charset=utf-8")
		header.Set("Content-Disposition", `attachment; filename="blacklist-feed.csv"`)
		err := e.Feeds.WritePreviewCSV(w, r.PathValue("id"), r.PathValue("preview"))
		if errors.Is(err, feeds.ErrUnknown) || errors.Is(err, feeds.ErrPreview) {
			header.Del("Content-Disposition")
			e.respondFeed(w, 0, err)
		}
	})
	feedRoute("POST /v1/feeds/{id}/import", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			PreviewID   string `json:"preview_id"`
			AutoRefresh bool   `json:"auto_refresh"`
		}
		if decodeTelemetryBody(w, r, &input, maxRequestBody) {
			e.respondFeed(w, http.StatusAccepted, e.Feeds.StartImport(r.PathValue("id"), input.PreviewID, input.AutoRefresh))
		}
	})
	feedRoute("PUT /v1/feeds/{id}", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			AutoRefresh bool `json:"auto_refresh"`
		}
		if decodeTelemetryBody(w, r, &input, maxRequestBody) {
			e.respondFeed(w, http.StatusOK, e.Feeds.SetAutoRefresh(r.Context(), r.PathValue("id"), input.AutoRefresh))
		}
	})
	feedRoute("DELETE /v1/feeds/{id}", func(w http.ResponseWriter, r *http.Request) {
		e.respondFeed(w, http.StatusOK, e.Feeds.Remove(r.Context(), r.PathValue("id")))
	})
}

// numberOrNetwork requires exactly one of the two and parses the network.
func numberOrNetwork(w http.ResponseWriter, number, network string) (netip.Prefix, bool) {
	if (number == "") == (network == "") {
		writeTelemetryError(w, http.StatusBadRequest, "Provide either a number or a network.")
		return netip.Prefix{}, false
	}
	if network == "" {
		return netip.Prefix{}, true
	}
	prefix, err := netip.ParsePrefix(network)
	if err != nil {
		writeTelemetryError(w, http.StatusBadRequest, "network must be a CIDR, such as 203.0.113.0/24")
		return netip.Prefix{}, false
	}
	return prefix, true
}

func (e *Engine) removeEntry(list lists.EntryList) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		number := r.URL.Query().Get("number")
		network, ok := numberOrNetwork(w, number, r.URL.Query().Get("network"))
		if !ok {
			return
		}
		removed, err := e.Blacklist.Remove(list, number, network)
		switch {
		case err != nil:
			e.writeListError(w, err)
		case !removed:
			writeTelemetryError(w, http.StatusNotFound, "That entry is not on the list.")
		default:
			writeTelemetryJSON(w, http.StatusOK, map[string]string{"status": "removed"})
		}
	}
}

func (e *Engine) writeListError(w http.ResponseWriter, err error) {
	if errors.Is(err, lists.ErrStorage) {
		e.Logger.Error("list change not saved", "error", err)
		writeTelemetryError(w, http.StatusServiceUnavailable, "The change could not be saved, so nothing was changed.")
		return
	}
	writeTelemetryError(w, http.StatusBadRequest, err.Error())
}

func (e *Engine) respondFeed(w http.ResponseWriter, success int, err error) {
	switch {
	case err == nil:
		writeTelemetryJSON(w, success, map[string]string{"status": "ok"})
	case errors.Is(err, feeds.ErrUnknown), errors.Is(err, feeds.ErrNotImported):
		writeTelemetryError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, feeds.ErrBusy), errors.Is(err, feeds.ErrPreview):
		writeTelemetryError(w, http.StatusConflict, err.Error())
	default:
		e.writeListError(w, err)
	}
}
