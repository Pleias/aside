package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/alpkeskin/rota/core/internal/apikey"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type APIKeysHandler struct {
	store *apikey.Store
}

func NewAPIKeysHandler(store *apikey.Store) *APIKeysHandler {
	return &APIKeysHandler{store: store}
}

func apiKeyError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (h *APIKeysHandler) List(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	keys, err := h.store.List(r.Context())
	if err != nil {
		apiKeyError(w, http.StatusInternalServerError, "Cannot list API keys.")
		return
	}
	writeJSON(w, http.StatusOK, map[string][]apikey.Key{"keys": keys})
}

func (h *APIKeysHandler) Create(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		apiKeyError(w, http.StatusRequestEntityTooLarge, "Request body exceeds the size limit.")
		return
	}
	var fields map[string]string
	if err != nil || !utf8.Valid(body) || json.Unmarshal(body, &fields) != nil || len(fields) != 1 {
		apiKeyError(w, http.StatusBadRequest, "Invalid request body.")
		return
	}
	name := strings.TrimSpace(fields["name"])
	if name == "" || utf8.RuneCountInString(name) > 100 || strings.ContainsRune(name, 0) {
		apiKeyError(w, http.StatusBadRequest, "Invalid key name.")
		return
	}
	key, token, err := h.store.Create(r.Context(), name)
	if err != nil {
		apiKeyError(w, http.StatusInternalServerError, "Cannot create the API key.")
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Key    apikey.Key `json:"key"`
		Secret string     `json:"secret"`
	}{Key: key, Secret: token})
}

func (h *APIKeysHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	value := chi.URLParam(r, "id")
	id, err := uuid.Parse(value)
	if err != nil || id.String() != value {
		apiKeyError(w, http.StatusBadRequest, "Invalid key ID.")
		return
	}
	found, err := h.store.Revoke(r.Context(), id)
	if err != nil {
		apiKeyError(w, http.StatusInternalServerError, "Cannot revoke the API key.")
		return
	}
	if !found {
		apiKeyError(w, http.StatusNotFound, "API key not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
