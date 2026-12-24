package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestInferenceGate(t *testing.T) {
	var gate atomic.Bool
	calls := 0
	h := gateInference(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}), &gate)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if rec.Code != http.StatusServiceUnavailable || calls != 0 {
		t.Fatalf("gated inference: code=%d calls=%d", rec.Code, calls)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("gated response has no Retry-After")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/decisions", nil))
	if rec.Code != http.StatusServiceUnavailable || calls != 0 {
		t.Fatalf("gated decisions: code=%d calls=%d", rec.Code, calls)
	}

	// Read-only routes stay available during startup, and /healthz reports
	// the gate state for the supervisor.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if rec.Code != http.StatusOK || calls != 1 {
		t.Fatalf("models during startup: code=%d calls=%d", rec.Code, calls)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Header().Get("X-ZKAPI-Ready") != "false" {
		t.Fatalf("healthz gate header = %q", rec.Header().Get("X-ZKAPI-Ready"))
	}

	gate.Store(true)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if rec.Code != http.StatusOK || calls != 3 {
		t.Fatalf("ready inference: code=%d calls=%d", rec.Code, calls)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Header().Get("X-ZKAPI-Ready") != "true" {
		t.Fatalf("healthz ready header = %q", rec.Header().Get("X-ZKAPI-Ready"))
	}
}

func TestInferenceGateRegistry(t *testing.T) {
	dir := t.TempDir()
	gate := createInferenceGate(dir)
	defer clearInferenceGate(dir)
	if lookupInferenceGate(dir) != gate {
		t.Fatal("gate not registered")
	}
	markInferenceReady(dir)
	if !gate.Load() {
		t.Fatal("gate not opened")
	}
	clearInferenceGate(dir)
	if lookupInferenceGate(dir) != nil {
		t.Fatal("gate not cleared")
	}
}
