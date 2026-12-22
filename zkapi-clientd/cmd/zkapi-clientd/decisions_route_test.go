package main

// Tests for patch 9 (decisions_route.go): the refusals that happen before any
// payment. Run in a scratch copy of zkapi-clientd with this file in
// cmd/zkapi-clientd.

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
		{"browser", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), "Origin", "https://evil.example"), 403, "browser_origin_refused"},
		{"no key", httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), 401, "invalid_api_key"},
		{"wrong key", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`{}`)), "Authorization", "Bearer nope"), 401, "invalid_api_key"},
		{"not json", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`nope`)), "Authorization", "Bearer local-key"), 400, "invalid_json"},
		{"too large", withHeader(httptest.NewRequest(http.MethodPost, decisionsPath, strings.NewReader(`"`+strings.Repeat("x", maxDecisionsBodyBytes)+`"`)), "Authorization", "Bearer local-key"), 413, "request_too_large"},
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

func withHeader(r *http.Request, key, value string) *http.Request {
	r.Header.Set(key, value)
	return r
}
