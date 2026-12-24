package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
)

// inferenceGates holds the startup gate for each configured profile. The
// daemon binds its API before funding/recovery completes so management and
// health endpoints stay available; lease-issuing inference routes must wait
// until the wallet is ready, otherwise a client retry can race recovery and
// time out behind it.
var inferenceGates sync.Map // dir -> *atomic.Bool

func createInferenceGate(dir string) *atomic.Bool {
	gate := &atomic.Bool{}
	inferenceGates.Store(dir, gate)
	return gate
}

func lookupInferenceGate(dir string) *atomic.Bool {
	if value, ok := inferenceGates.Load(dir); ok {
		return value.(*atomic.Bool)
	}
	return nil
}

func markInferenceReady(dir string) {
	if gate := lookupInferenceGate(dir); gate != nil {
		gate.Store(true)
	}
}

func clearInferenceGate(dir string) {
	inferenceGates.Delete(dir)
}

func inferencePath(path string) bool {
	switch path {
	case "/v1/chat/completions", "/v1/decisions", "/v1/responses", "/api/chat", "/request":
		return true
	}
	return false
}

// gateInference rejects lease-issuing routes with a fast, retryable 503
// until the startup gate opens. Management, health and model-list routes
// remain available.
func gateInference(next http.Handler, gate *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			ready := gate == nil || gate.Load()
			w.Header().Set("X-ZKAPI-Ready", strconv.FormatBool(ready))
		}
		if gate != nil && !gate.Load() && inferencePath(r.URL.Path) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{
					"message": "zkAPI is still starting or recovering wallet state; retry shortly.",
					"type":    "service_unavailable",
					"code":    "starting",
				},
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
