package main

// POST /v1/decisions on the local API, for OpenRouter Decisions API clients.
// The request is sent with a zkAPI key by zkapi.Client.Decide; every other
// path goes to the stock server unchanged.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"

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
		if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeDecisionsError(w, http.StatusForbidden, "browser_origin_denied", "Connect through your UI's server-side OpenAI connection.")
			return
		}
		if !requireKey && !localDecisionsRequest(r) {
			writeDecisionsError(w, http.StatusForbidden, "local_connection_required", "Connect to this API through localhost.")
			return
		}
		if requireKey {
			header := r.Header.Get("Authorization")
			provided := sha256.Sum256([]byte(strings.TrimPrefix(header, "Bearer ")))
			expected := sha256.Sum256([]byte(apiKey))
			if !strings.HasPrefix(header, "Bearer ") || subtle.ConstantTimeCompare(provided[:], expected[:]) != 1 {
				writeDecisionsError(w, http.StatusUnauthorized, "invalid_api_key", "A valid local zkAPI client API key is required.")
				return
			}
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			writeDecisionsError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Use Content-Type: application/json.")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDecisionsBodyBytes))
		if err != nil {
			writeDecisionsError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large or unreadable (1 MiB maximum).")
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
		// These headers are assigned by the local backend from its verifier
		// result, replacing any provider-supplied value. Forward only the
		// documented enum.
		switch status := response.Header.Get("X-OA-Verification-Status"); status {
		case "verified":
			w.Header().Set("X-OA-Verification-Status", status)
		case "verifier-unavailable":
			w.Header().Set("X-OA-Verification-Status", status)
			switch detail := response.Header.Get("X-OA-Verification-Detail"); detail {
			case "trusted_station_fallback":
				w.Header().Set("X-OA-Verification-Detail", detail)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(response.Body, maxDecisionsReply))
		// Drain the rest so the key is released as a completed response.
		_, _ = io.Copy(io.Discard, response.Body)
	})
}

// localDecisionsRequest mirrors the stock server's check for keyless inference:
// the peer, Host and local port must all be loopback.
func localDecisionsRequest(r *http.Request) bool {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !loopbackIP(peer) {
		return false
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "80"
	}
	if !strings.EqualFold(host, "localhost") && !loopbackIP(host) {
		return false
	}
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		_, localPort, err := net.SplitHostPort(local.String())
		if err != nil || port != localPort {
			return false
		}
	}
	return true
}

func loopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeDecisionsError(w http.ResponseWriter, status int, code, message string) {
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	data, _ := json.Marshal(map[string]any{"error": map[string]any{"message": message, "type": code, "code": code, "param": nil}})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
