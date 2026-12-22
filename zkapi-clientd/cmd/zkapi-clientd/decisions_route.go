package main

// Pi operator, patch 9 (zkapi/scripts/build-client.sh copies this file into
// a scratch copy of zkapi-clientd): POST /v1/decisions on the local API,
// for Pi's Decision Hook guard. It is sent with a zkAPI key by
// zkapi.Client.Decide; every other path goes to the stock server unchanged.

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/server"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

const (
	decisionsPath         = "/v1/decisions"
	maxDecisionsBodyBytes = 1 << 20
	maxDecisionsReply     = 4 << 20
)

func withDecisions(next http.Handler, wallet *zkapi.Client, apiKey string, requireKey bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != decisionsPath {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost {
			writeDecisionsError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only.")
			return
		}
		// Browsers never reach the paid API (as the stock server refuses them).
		if r.Header.Get("Origin") != "" {
			writeDecisionsError(w, http.StatusForbidden, "browser_origin_refused", "Browser requests are refused.")
			return
		}
		if requireKey && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+apiKey)) != 1 {
			writeDecisionsError(w, http.StatusUnauthorized, "invalid_api_key", "Missing or invalid local API key.")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDecisionsBodyBytes))
		if err != nil {
			writeDecisionsError(w, http.StatusRequestEntityTooLarge, "request_too_large", "The request is larger than 1 MiB.")
			return
		}
		if !json.Valid(body) {
			writeDecisionsError(w, http.StatusBadRequest, "invalid_json", "The request is not JSON.")
			return
		}
		response, err := wallet.Decide(r.Context(), body)
		if err != nil {
			var safe *server.BackendError
			if errors.As(inferenceError(r.Context(), err), &safe) {
				writeDecisionsError(w, safe.Status, safe.Code, safe.Message)
				return
			}
			// Unknown errors may carry keys or wallet details: never echo them.
			writeDecisionsError(w, http.StatusBadGateway, "decisions_failed", "The zkAPI Decisions request failed before a response; it may have been charged.")
			return
		}
		defer response.Body.Close()
		if contentType := response.Header.Get("Content-Type"); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(response.Body, maxDecisionsReply))
		// Drain the rest so the key is released as a completed response.
		_, _ = io.Copy(io.Discard, response.Body)
	})
}

func writeDecisionsError(w http.ResponseWriter, status int, code, message string) {
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}
