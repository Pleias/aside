package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alpkeskin/rota/core/internal/apikey"
	"github.com/alpkeskin/rota/core/internal/config"
	"github.com/alpkeskin/rota/core/internal/database"
	"github.com/alpkeskin/rota/core/internal/fetch"
	"github.com/alpkeskin/rota/core/pkg/logger"
	"github.com/go-chi/chi/v5/middleware"
)

const maxFetchRequestBytes = 8 << 20

type FetchHandler struct {
	keys    *apikey.Store
	service *fetch.Service
}

func NewFetchHandler(cfg config.FetchConfig, db *database.DB, keys *apikey.Store, isDashboardToken func(string) bool, log *logger.Logger) *FetchHandler {
	h := &FetchHandler{keys: keys}
	if cfg.PoolID == 0 && len(cfg.AllowedOrigins) == 0 {
		return h
	}
	destinations, err := fetch.NewDestinations(cfg.AllowedOrigins)
	if err != nil || cfg.PoolID <= 0 {
		log.Warn("fetch is disabled: check FETCH_POOL_ID and FETCH_ALLOWED_ORIGINS")
		return h
	}
	h.service = fetch.NewService(db, cfg.PoolID, destinations, isDashboardToken, log)
	return h
}

func (h *FetchHandler) authorized(ctx context.Context, header http.Header) (bool, error) {
	values := header.Values(fetch.CredentialHeader)
	if len(values) != 1 {
		return false, nil
	}
	scheme, value, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false, nil
	}
	return h.keys.Authenticate(ctx, value)
}

func (h *FetchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := middleware.GetReqID(r.Context())
	w.Header().Set("X-Request-ID", id)
	if h.service == nil {
		writeFetchResult(w, r.Method, fetch.Result{Status: http.StatusServiceUnavailable, Class: "fetch-disabled"})
		return
	}
	deadline := time.Now().Add(fetch.CallTimeout)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	authorized, err := h.authorized(ctx, r.Header)
	if err != nil {
		writeFetchResult(w, r.Method, fetch.Result{Status: http.StatusServiceUnavailable, Class: "auth-unavailable"})
		return
	}
	if !authorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="fetch", header="Z-Authorization"`)
		writeFetchResult(w, r.Method, fetch.Result{Status: http.StatusUnauthorized, Class: "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeFetchResult(w, r.Method, fetch.Result{Status: http.StatusMethodNotAllowed, Class: "method-not-allowed"})
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["z"]) != 1 || q.Get("z") == "" {
		writeFetchResult(w, r.Method, fetch.Result{Status: http.StatusBadRequest, Class: "invalid-query"})
		return
	}
	raw := q.Get("z")
	target, err := url.Parse(raw)
	if err != nil || !target.IsAbs() || target.Host == "" || strings.Contains(raw, "#") {
		writeFetchResult(w, r.Method, fetch.Result{Status: http.StatusBadRequest, Class: "invalid-target"})
		return
	}

	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(deadline)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFetchRequestBytes))
	if err != nil {
		result := fetch.Result{Status: http.StatusBadRequest, Class: "invalid-body"}
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			result = fetch.Result{Status: http.StatusRequestEntityTooLarge, Class: "request-too-large"}
		} else if ctx.Err() != nil || !time.Now().Before(deadline) {
			result = fetch.Result{Status: http.StatusRequestTimeout, Class: "deadline"}
		}
		writeFetchResult(w, r.Method, result)
		return
	}
	result := h.service.Fetch(ctx, id, r.Method, target, r.Header, body)
	if len(result.Body) > 0 {
		_ = controller.SetWriteDeadline(deadline)
	}
	writeFetchResult(w, r.Method, result)
}

func writeFetchResult(w http.ResponseWriter, method string, result fetch.Result) {
	h := w.Header()
	for name, values := range result.Header {
		h[name] = values
	}
	h.Set("X-Fetch-Class", result.Class)
	h.Set("Cache-Control", "no-store, no-transform")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if result.Status >= 400 || result.Class == "redirect" {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(result.Status)
		if method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(struct {
				Class string `json:"class"`
			}{Class: result.Class})
		}
		return
	}
	h.Set("Content-Disposition", "attachment")
	if !downloadType(h.Values("Content-Type")) {
		// Serve active or unknown media types as downloads on the dashboard origin.
		h.Set("Content-Type", "application/octet-stream")
	}
	w.WriteHeader(result.Status)
	if method != http.MethodHead && len(result.Body) != 0 {
		_, _ = w.Write(result.Body)
	}
}

func downloadType(values []string) bool {
	if len(values) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil {
		return false
	}
	switch mediaType {
	case "application/pdf", "application/json", "application/octet-stream", "application/zip", "text/plain",
		"image/jpeg", "image/png", "image/gif", "image/webp", "image/avif":
		return true
	default:
		return false
	}
}
