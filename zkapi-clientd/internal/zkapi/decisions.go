package zkapi

// Pi operator, patch 9 (zkapi/scripts/build-client.sh copies this file into
// a scratch copy of zkapi-clientd; zkapi/ stays unmodified).
//
// Decide sends one OpenRouter Decisions API request (Jev, which Pi's Decision Hook
// guard asks about every tool call) with a zkAPI key, the way Complete does
// for chat completions: the request slot, a lease from the private note, the
// Tor-routed inference client, and the same key release and settlement. So
// Decision Hook checks are paid from the note and are not tied to the user's own
// OpenRouter account.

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

// DecisionsBudgetModel prices the lease of a Decisions request: the catalog
// lists Jev only as typesafe/jev-router (the smallest reviewed cap, $1).
const DecisionsBudgetModel = "typesafe/jev-router"

// decisionsTorIdentity keeps Decisions requests on their own Tor circuit,
// apart from conversations (each conversation has its own identity).
const decisionsTorIdentity = "pi-decision-hook"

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
	if err != nil {
		c.cachedLease = nil
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &Error{http.StatusBadGateway, "inference_transport_failed"}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		c.cachedLease = nil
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
