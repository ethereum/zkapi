package zkapi

// Decide sends one OpenRouter Decisions API request with a zkAPI key, the way
// Complete does for chat completions: the request slot, a lease from the
// private note, the configured inference transport, and the same key release
// and settlement. Structured-decision models read a state object and answer
// typed questions instead of generating text; the caller's JSON body is
// forwarded unchanged.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/activity"
	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/relay"
)

// DecisionsBudgetModel prices the lease of a Decisions request: OpenRouter's
// catalog lists the decisions router as typesafe/jev-router, whose reviewed
// cap is the $1 envelope.
const DecisionsBudgetModel = "typesafe/jev-router"

// decisionsTorIdentity keeps Decisions requests on their own Tor circuit,
// apart from conversations (each conversation has its own identity).
const decisionsTorIdentity = "zkapi-decisions"

// DecisionsURL is the Decisions endpoint next to the inference base
// (https://openrouter.ai/api/v1 → https://openrouter.ai/api/alpha/decisions).
func (c *Client) DecisionsURL() string {
	return strings.TrimSuffix(strings.TrimRight(c.config.InferenceBaseURL, "/"), "/v1") + "/alpha/decisions"
}

// Decide sends one Decisions request with a zkAPI key. Like inference, it is
// never retried automatically.
func (c *Client) Decide(ctx context.Context, body json.RawMessage) (*http.Response, error) {
	var request struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(body, &request) != nil || request.Model == "" || strings.TrimSpace(request.Model) != request.Model {
		return nil, &Error{http.StatusBadRequest, "invalid_model"}
	}
	if c.ticketMode() {
		return nil, &Error{http.StatusNotImplemented, "decisions_require_lease_billing"}
	}
	select {
	case c.requestSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := func() { <-c.requestSlot }
	transferred := false
	var selectedKey uint64
	defer func() {
		if !transferred {
			if selectedKey != 0 {
				activity.Report(ctx, activity.Event{Kind: activity.KeyReleased, Key: selectedKey})
			}
			release()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	budgetBody, _ := json.Marshal(map[string]string{"model": DecisionsBudgetModel})
	lease, err := c.waitForLease(ctx, budgetBody, true)
	if err != nil {
		return nil, err
	}
	selectedKey = lease.serial
	if err := ctx.Err(); err != nil {
		c.cachedLease = nil
		return nil, err
	}
	sendCtx := ctx
	if c.config.TorMode {
		sendCtx = relay.WithTorIdentity(ctx, decisionsTorIdentity)
	}
	req, err := http.NewRequestWithContext(sendCtx, http.MethodPost, c.DecisionsURL(), bytes.NewReader(body))
	if err != nil {
		c.cachedLease = nil
		return nil, fmt.Errorf("create decisions request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+lease.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := c.inference.Do(req)
	if response != nil {
		response.Header.Del("X-OA-Verification-Status")
		response.Header.Del("X-OA-Verification-Detail")
		response.Header.Set("X-OA-Verification-Status", lease.VerificationStatus)
		if lease.VerificationStatus == "verifier-unavailable" {
			response.Header.Set("X-OA-Verification-Detail", lease.VerificationDetail)
		}
	}
	if err != nil {
		c.cachedLease = nil
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &Error{http.StatusBadGateway, "inference_transport_failed"}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		c.cachedLease = nil
		diagnoseProviderRejection(ctx, response)
	}
	response.Body = holdResponseSlotResult(ctx, response.Body, func(complete bool) {
		if !complete {
			c.cachedLease = nil
		}
		reusable := c.cachedLease != nil && c.cachedLease.serial == lease.serial &&
			c.config.KeyReuseWindow > 0 && c.now().Before(c.cachedLease.until)
		activity.Report(ctx, activity.Event{Kind: activity.KeyReleased, Key: lease.serial,
			Complete: complete && response.StatusCode >= 200 && response.StatusCode < 300, Reusable: reusable})
		release()
	})
	transferred = true
	return response, nil
}
