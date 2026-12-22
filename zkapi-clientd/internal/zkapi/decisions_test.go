package zkapi

// Tests for decisions.go: the Decisions API client and its lease handling.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDecideSendsTheBodyWithAZkapiKeyToTheDecisionsAPI(t *testing.T) {
	body := json.RawMessage(`{"model":"typesafe/jev-1.13","state":{"tool":"read"},"questions":{"q":{"type":"noul","instructions":"ok?"}}}`)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/alpha/decisions" {
			t.Errorf("path %s, want /alpha/decisions", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer ephemeral-test-key" {
			t.Error("wrong credential")
		}
		data, _ := io.ReadAll(r.Body)
		if string(data) != string(body) {
			t.Error("request body changed")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"answers":{"q":{"type":"noul","noul":0.9}}}`)
	}))
	defer upstream.Close()
	var leases atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oa/v1/lease" {
			t.Errorf("unexpected bridge path %s", r.URL.Path)
			return
		}
		leases.Add(1)
		data, _ := io.ReadAll(r.Body)
		if string(data) != `{"request_limit_micro_usd":1000000}` {
			t.Errorf("lease request %s: the Decisions payload must not cross the wallet bridge", data)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"api_key": "ephemeral-test-key", "base_url": upstream.URL, "expires_at": time.Now().Unix() + 60, "verified": true, "verification_status": "verified"})
	}, upstream)
	addTestModelPolicy(client, map[string]uint64{DecisionsBudgetModel: 1}, nil)
	if got, want := client.DecisionsURL(), upstream.URL+"/alpha/decisions"; got != want {
		t.Fatalf("DecisionsURL %s, want %s", got, want)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := client.Decide(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != 200 || string(data) != `{"answers":{"q":{"type":"noul","noul":0.9}}}` {
		t.Fatalf("status %d body %s", response.StatusCode, data)
	}
	if got := response.Header.Get("X-OA-Verification-Status"); got != "verified" {
		t.Fatalf("verification status header = %q, want verified", got)
	}
	if leases.Load() != 1 {
		t.Fatalf("%d leases, want 1", leases.Load())
	}
	// The slot is free again: a second request can take it.
	select {
	case client.requestSlot <- struct{}{}:
		<-client.requestSlot
	default:
		t.Fatal("request slot still held after the response was read")
	}
}

func TestDecideRejectsAMissingModelBeforeAnyLease(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("nothing may be sent") }))
	defer upstream.Close()
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { t.Errorf("no lease may be requested (%s)", r.URL.Path) }, upstream)
	for _, body := range []string{`{}`, `{"model":""}`, `{"model":" x "}`, `not json`} {
		_, err := client.Decide(context.Background(), json.RawMessage(body))
		var remote *Error
		if !errors.As(err, &remote) || remote.Code != "invalid_model" {
			t.Fatalf("%s: %v, want invalid_model", body, err)
		}
	}
}

func TestDecideRequiresMeteredLeaseBilling(t *testing.T) {
	client := &Client{config: Config{BillingMode: BillingTicket}}
	_, err := client.Decide(context.Background(), json.RawMessage(`{"model":"typesafe/jev-1.13"}`))
	var remote *Error
	if !errors.As(err, &remote) || remote.Status != http.StatusNotImplemented || remote.Code != "decisions_require_lease_billing" {
		t.Fatalf("%v, want 501 decisions_require_lease_billing", err)
	}
}

func TestDecisionsURLFromTheInferenceBase(t *testing.T) {
	c := &Client{config: Config{InferenceBaseURL: "https://openrouter.ai/api/v1"}}
	if got := c.DecisionsURL(); got != "https://openrouter.ai/api/alpha/decisions" {
		t.Fatal(got)
	}
}
