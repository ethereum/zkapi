package main

// Tests for the /v1/decisions route: refusals that happen before any payment.
// Run with the rest of cmd/zkapi-clientd.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecisionsRouteRefusesBeforePaying(t *testing.T) {
	var passed bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { passed = true })
	// A nil wallet: every case here must be refused before Decide is called.
	handler := withDecisions(next, nil, "local-key", true)

	cases := []struct {
		name   string
		req    *http.Request
		status int
		code   string
	}{
		{"GET", httptest.NewRequest(http.MethodGet, decisionsPath, nil), 405, "method_not_allowed"},
		{"browser origin", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), "Origin", "https://evil.example"), 403, "browser_origin_denied"},
		{"cross-site fetch", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), "Sec-Fetch-Site", "cross-site"), 403, "browser_origin_denied"},
		{"no key", httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), 401, "invalid_api_key"},
		{"wrong key", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), "Authorization", "Bearer nope"), 401, "invalid_api_key"},
		{"wrong content type", decisionsPOST(`{}`, ""), 415, "unsupported_media_type"},
		{"not json", decisionsPOST(`nope`, "application/json"), 400, "invalid_json"},
		{"too large", decisionsPOST(`"`+strings.Repeat("x", maxDecisionsBodyBytes)+`"`, "application/json"), 413, "request_too_large"},
	}
	for _, tc := range cases {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, tc.req)
		if recorder.Code != tc.status || !strings.Contains(recorder.Body.String(), `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", tc.name, recorder.Code, recorder.Body.String(), tc.status, tc.code)
		}
	}
	if passed {
		t.Fatal("a /v1/decisions request reached the stock server")
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if !passed {
		t.Fatal("other paths must reach the stock server unchanged")
	}
}

func TestDecisionsRouteKeylessRequiresLoopback(t *testing.T) {
	var passed bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { passed = true })
	handler := withDecisions(next, nil, "local-key", false)

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, decisionsPOST(`{"model":"typesafe/jev-1.13"}`, "application/json"))
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"code":"local_connection_required"`) {
		t.Fatalf("non-loopback keyless request: %d %s", recorder.Code, recorder.Body.String())
	}
	if passed {
		t.Fatal("a remote keyless request reached the stock server")
	}
}

func decisionsPOST(body, contentType string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer local-key")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req
}

func withHeader(r *http.Request, key, value string) *http.Request {
	r.Header.Set(key, value)
	return r
}
