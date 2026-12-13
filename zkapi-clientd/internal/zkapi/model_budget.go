package zkapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Match the web client's reviewed model-budget policy. The existing public
// /chat/model-tickets endpoint supplies tier numbers, not ticket credentials.
// New tiers require explicit review; provider prices never determine the cap.
func modelBudget(tier uint64) (uint64, bool) {
	switch tier {
	case 1, 2:
		return 1_000_000, true
	case 3, 8:
		return 2_000_000, true
	case 5:
		return 3_000_000, true
	case 25:
		return 4_500_000, true
	case 100:
		return 6_000_000, true
	default:
		return 0, false
	}
}

// A model-policy read is a public, idempotent GET through the same
// tunnel as inference. One dropped tunnel or 5xx must not fail an otherwise
// healthy request (the rewrite has already run by then), so retry transient
// failures with short bounded attempts. Non-retryable statuses and malformed
// payloads still fail closed immediately.
var modelPolicyRetryDelays = []time.Duration{300 * time.Millisecond, 700 * time.Millisecond}

// The ShadeNet budget queue may hold a CONNECT for up to two epochs
// (240s by default). Metadata reads must outlast that wait; otherwise a
// queued request is cancelled and retried into the back of the queue.
const modelPolicyAttemptTimeout = 270 * time.Second

func (c *Client) modelPolicyJSON(ctx context.Context, path string, value any) error {
	deployment, _, err := deployedDeployment(c.config.Network)
	if err != nil {
		return err
	}
	url := strings.TrimRight(deployment.Privacy.IssuerURL, "/") + path
	for attempt := 0; ; attempt++ {
		raw, retry := c.fetchModelPolicy(ctx, url)
		if !retry {
			if raw == nil || json.Unmarshal(raw, value) != nil {
				return &Error{http.StatusBadGateway, "model_policy_unavailable"}
			}
			return nil
		}
		if attempt >= len(modelPolicyRetryDelays) {
			return &Error{http.StatusBadGateway, "model_policy_unavailable"}
		}
		timer := time.NewTimer(modelPolicyRetryDelays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return &Error{http.StatusBadGateway, "model_policy_unavailable"}
		case <-timer.C:
		}
	}
}

// fetchModelPolicy performs one policy read. retry reports whether a failure
// is transient (transport error, 429, 5xx); raw is non-nil only on success.
func (c *Client) fetchModelPolicy(ctx context.Context, url string) (raw []byte, retry bool) {
	ctx, cancel := context.WithTimeout(ctx, modelPolicyAttemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false
	}
	// This is public policy, fetched through the same cookie-free transport as
	// inference. Neither the selected model nor any credential is transmitted.
	req.Header.Set("Accept", "application/json")
	res, err := c.metadataClient().Do(req)
	if err != nil {
		return nil, true
	}
	defer res.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if err != nil {
		return nil, true
	}
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500
	}
	if len(raw) > 2<<20 {
		return nil, false
	}
	return raw, false
}

func (c *Client) modelBudgets(ctx context.Context) (map[string]uint64, error) {
	var prices map[string]uint64
	if err := c.modelPolicyJSON(ctx, "/chat/model-tickets", &prices); err != nil {
		return nil, err
	}
	if len(prices) == 0 {
		return nil, &Error{http.StatusBadGateway, "model_policy_unavailable"}
	}
	budgets := make(map[string]uint64, len(prices))
	for id, tier := range prices {
		if id == "" || strings.TrimSpace(id) != id || tier == 0 || tier > 9_007_199_254_740_991 {
			return nil, &Error{http.StatusBadGateway, "model_policy_unavailable"}
		}
		// Keep an explicit unreviewed assignment blocked rather than allowing
		// it to fall through to the web's untiered-model rule.
		budgets[id], _ = modelBudget(tier)
	}
	var availability struct {
		Disabled *[]string `json:"disabled_models"`
	}
	if err := c.modelPolicyJSON(ctx, "/chat/pinned-models", &availability); err != nil {
		return nil, err
	}
	if availability.Disabled == nil {
		return nil, &Error{http.StatusBadGateway, "model_policy_unavailable"}
	}
	for _, id := range *availability.Disabled {
		if id == "" || strings.TrimSpace(id) != id {
			return nil, &Error{http.StatusBadGateway, "model_policy_unavailable"}
		}
		// Retain a zero sentinel so a disabled exact :online variant cannot
		// regain authorization when request pricing normalizes its base ID.
		budgets[id] = 0
	}
	return budgets, nil
}

// ModelRequestBudget returns the reviewed per-query cap without acquiring a key.
func (c *Client) ModelRequestBudget(ctx context.Context, model string) (uint64, error) {
	body, err := json.Marshal(map[string]string{"model": model})
	if err != nil {
		return 0, err
	}
	return c.requestBudget(ctx, body)
}

func (c *Client) requestBudget(ctx context.Context, body json.RawMessage) (uint64, error) {
	var request struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(body, &request) != nil || request.Model == "" || strings.TrimSpace(request.Model) != request.Model {
		return 0, &Error{http.StatusBadRequest, "invalid_model"}
	}
	budgets, err := c.modelBudgets(ctx)
	if err != nil {
		return 0, err
	}
	// This is the web's only pricing variant normalization. Preserve :free,
	// :batch, etc. as distinct identifiers.
	if budget, exists := budgets[request.Model]; exists && budget == 0 {
		return 0, &Error{http.StatusBadRequest, "model_budget_unavailable"}
	}
	base := strings.TrimSuffix(request.Model, ":online")
	budget, ok := budgets[base]
	if ok && budget == 0 {
		return 0, &Error{http.StatusBadRequest, "model_budget_unavailable"}
	}
	if !ok {
		catalog, err := c.publicModelIDs(ctx)
		if err != nil {
			return 0, err
		}
		if !catalog[base] && !catalog[request.Model] {
			return 0, &Error{http.StatusBadRequest, "model_not_found"}
		}
		budget = untieredModelBudget(base)
	}
	return budget, nil
}

// Match modelTiers.getTicketCost after the live map has loaded: premium
// opus/image names use tier 3; thinking/instant/reasoning/default fallbacks
// use tier 1 or 2, which both map to the same $1 zkAPI envelope. An unknown
// provider ID cannot acquire a lease merely by choosing a matching name.
func untieredModelBudget(id string) uint64 {
	name := strings.ToLower(id)
	if strings.Contains(name, "opus") || strings.Contains(name, "image") {
		return 2_000_000
	}
	return 1_000_000
}

func (c *Client) publicModelIDs(ctx context.Context) (map[string]bool, error) {
	for attempt := 0; ; attempt++ {
		ids, retry, err := c.fetchPublicModelIDs(ctx)
		if err == nil {
			return ids, nil
		}
		if !retry || attempt >= len(modelPolicyRetryDelays) {
			return nil, err
		}
		timer := time.NewTimer(modelPolicyRetryDelays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, err
		case <-timer.C:
		}
	}
}

// fetchPublicModelIDs performs one catalog read. retry reports whether a
// failure is transient (transport error, 429, 5xx).
func (c *Client) fetchPublicModelIDs(ctx context.Context) (map[string]bool, bool, error) {
	unavailable := func() (map[string]bool, bool, error) {
		return nil, false, &Error{http.StatusBadGateway, "models_unavailable"}
	}
	ctx, cancel := context.WithTimeout(ctx, modelPolicyAttemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.config.InferenceBaseURL+"/models", nil)
	if err != nil {
		return unavailable()
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.metadataClient().Do(req)
	if err != nil {
		return nil, true, &Error{http.StatusBadGateway, "models_unavailable"}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, (16<<20)+1))
	if err != nil {
		return nil, true, &Error{http.StatusBadGateway, "models_unavailable"}
	}
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500, &Error{http.StatusBadGateway, "models_unavailable"}
	}
	var catalog struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if len(raw) > 16<<20 || json.Unmarshal(raw, &catalog) != nil || len(catalog.Data) == 0 {
		return unavailable()
	}
	ids := make(map[string]bool, len(catalog.Data))
	for _, model := range catalog.Data {
		if model.ID == "" || strings.TrimSpace(model.ID) != model.ID {
			return unavailable()
		}
		ids[model.ID] = true
	}
	return ids, false, nil
}

func (c *Client) Models(ctx context.Context) (json.RawMessage, error) {
	if err := c.Check(ctx); err != nil {
		return nil, err
	}
	return c.PublicModels(ctx)
}

// PublicModels reads only public catalog/policy metadata: no funded wallet,
// companion, lease acquisition, or provider credential is required.
func (c *Client) PublicModels(ctx context.Context) (json.RawMessage, error) {
	budgets, err := c.modelBudgets(ctx)
	if err != nil {
		return nil, err
	}
	catalog, err := c.publicModelIDs(ctx)
	if err != nil {
		return nil, err
	}
	for id := range catalog {
		base := strings.TrimSuffix(id, ":online")
		if _, exists := budgets[id]; exists {
			continue
		}
		if budget, exists := budgets[base]; exists {
			budgets[id] = budget
		} else {
			budgets[id] = untieredModelBudget(base)
		}
	}
	ids := make([]string, 0, len(budgets))
	for id := range budgets {
		if budgets[id] > 0 {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	models := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		provider, _, _ := strings.Cut(id, "/")
		models = append(models, map[string]any{"id": id, "object": "model", "created": 0, "owned_by": provider, "oa_request_limit_micro_usd": budgets[id]})
	}
	return json.Marshal(map[string]any{"object": "list", "data": models})
}
