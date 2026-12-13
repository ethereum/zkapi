// Package zkapi connects the Go API gateway to the pinned local zkAPI wallet
// and prover. Prompts never cross this bridge: only a verified short-lived
// provider credential does. Inference uses the caller's configured transport.
package zkapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/activity"
	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/relay"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/shadenet"
)

const (
	MainnetManifest         = "https://zkapi-mainnet.openanonymity.ai/config.json"
	SepoliaManifest         = "https://zkapi-sepolia.openanonymity.ai/config.json"
	DefaultClientURL        = "http://127.0.0.1:43134"
	DefaultInferenceBaseURL = "https://openrouter.ai/api/v1"
)

// Config is the Go-side bridge configuration. The companion is this
// repository's zkapi-walletd (crates/zkapi-companion); a daemon that does not
// speak the bridge protocol or authenticate is rejected.
type Config struct {
	TorEndpoint        string        `json:"-"`
	ClientURL          string        `json:"client_url"`
	BridgeToken        string        `json:"bridge_token"`
	Network            string        `json:"network"` // empty means mainnet; Sepolia is explicit
	InferenceBaseURL   string        `json:"inference_base_url"`
	HTTPClient         *http.Client  `json:"-"` // remote HTTPS, direct or over Wisp as configured
	MetadataHTTPClient *http.Client  `json:"-"` // policy/catalog; nil uses HTTPClient
	KeyReuseWindow     time.Duration `json:"-"` // fixed, in-memory window; zero disables reuse
	TorMode            bool          `json:"-"` // HTTPClient must use relay's tor:// transport
	ShadenetMode       bool          `json:"-"` // scope provider keys/tunnels to one conversation
	// ExitRPCURL is the user's own Ethereum RPC (--exit-rpc-url): deployment
	// checks also run through it, and exit transactions are sent through it.
	ExitRPCURL string `json:"exit_rpc_url,omitempty"`
	// BundlerURL is the user's ERC-4337 bundler for gasless withdrawals
	// (--bundler-url / zkapi.bundler_url); empty uses the profile's.
	BundlerURL string `json:"bundler_url,omitempty"`
	// BillingMode is BillingMetered (or empty) or BillingTicket.
	BillingMode string `json:"billing_mode,omitempty"`
}

type Client struct {
	leaseMu        sync.Mutex
	usedLeases     map[[32]byte]uint64
	requestSlot    chan struct{}
	settlementPoll time.Duration
	settlementWake chan struct{}
	leaseGroup     *leaseGroup // accessed only while owning requestSlot
	now            func() time.Time
	cachedLease    *reusableLease // accessed only while owning requestSlot
	conversation   conversation   // accessed only while owning requestSlot
	keySerial      uint64         // process-local display number; contains no key material
	config         Config
	local          *http.Client
	inference      *http.Client
	metadata       *http.Client
	// Package tests point these pins at local servers; production leaves
	// them nil and always uses the packaged deployment manifest.
	endpoints    *chainEndpoints
	capabilities *deploymentCapabilities
	// Ticket mode: the earlier run's claims are released once, before
	// this process claims any ticket.
	ticketRecoveryMu sync.Mutex
	ticketsRecovered bool
	// prepareTor opens the isolated SOCKS stream a delegation requires before
	// any lease; nil uses relay.PrepareTor. Tests substitute a local fake.
	prepareTor func(ctx context.Context, endpoint, destination, identity string) error
}

// chainEndpoints are the packaged deployment's remote origins. The payment RPC
// and indexer are independent sources: deposits and withdrawals are activated
// or closed only when both agree, and neither string comes from the companion.
type chainEndpoints struct{ RPC, Indexer, ProtocolServer string }

func (c *Client) packagedEndpoints() (chainEndpoints, error) {
	if c.endpoints != nil {
		return *c.endpoints, nil
	}
	deployment, _, err := deployedDeployment(c.config.Network)
	if err != nil {
		return chainEndpoints{}, err
	}
	return chainEndpoints{RPC: deployment.RPC, Indexer: deployment.IndexerURL, ProtocolServer: deployment.ProtocolServerURL}, nil
}

func (c *Client) clearanceOwnershipRequired() (bool, error) {
	if c.capabilities != nil {
		return c.capabilities.requiresClearanceOwnershipProof(), nil
	}
	deployment, _, err := deployedDeployment(c.config.Network)
	if err != nil {
		return false, err
	}
	return deployment.requiresClearanceOwnershipProof(), nil
}

// Error is safe to return to API consumers: raw companion/provider messages
// may contain credentials or protocol state and are deliberately discarded.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string {
	if e.Code == "testnet_password_required" {
		return "Sepolia password is missing or incorrect; stop the daemon and run zkapi-clientd config --setup to enter the current shared password"
	}
	if e.Code == "withdrawal_conflict" || e.Code == "withdrawal_pending" {
		return "zkAPI withdrawal is reserved; run zkapi-clientd config --menu and choose withdraw to resume the saved destination"
	}
	if e.Code == "unsettled_request_state" {
		return "zkAPI withdrawal waits for a settled note state: a chat request sent from the note's current state never settled, so the wallet sends no ownership proof from that state, and the server refused a clearance without one. Before the note expires, send one chat request through zkapi-clientd, or wait for the earlier request to settle, then run zkapi-clientd config --menu and choose withdraw again. After the note expires no chat request can settle it: choose withdraw in zkapi-clientd config --menu to send the ownership proof with an explicit acknowledgement. If the private balance stays reserved for withdrawal, contact the zkAPI operator"
	}
	if e.Code == "receipt_journal_missing" {
		return "zkAPI receipt_journal_missing: the server reports the note's current state settled by a request this wallet has no record of, usually one an earlier zkapi-clientd release discarded, so neither chat requests nor a withdrawal can continue from that state (a dishonest server could claim the same). Contact the zkAPI operator before the note expires"
	}
	if e.Code == "unsettled_clearance_reserved" {
		return "zkAPI withdrawal needs your acknowledgement: a chat request sent from the note's current state never settled, and the server already holds a withdrawal clearance for that state (for example because the zkAPI operator released it), so no chat request can settle it and the clearance is granted only with an ownership proof. Run zkapi-clientd config --menu and choose withdraw to review the risk and send the proof"
	}
	if e.Code == "ownership_proof_sent" {
		return "zkAPI note state is withdrawal-only: a withdrawal sent, or may have sent, the ownership proof of the note's current state towards the zkAPI server, and the wallet never sends a chat request from a state whose ownership proof left (the server may hold that state's clearance), so no chat request is sent from it. Run zkapi-clientd config --menu and choose withdraw to finish the withdrawal"
	}
	if e.Code == "clearance_reserved_state" {
		return "zkAPI note state is reserved for withdrawal: the server holds a withdrawal clearance for the note's current state (for example because the zkAPI operator released it) and refuses every chat request from it, so no chat request can settle it. Run zkapi-clientd config --menu and choose withdraw to withdraw the private balance"
	}
	switch e.Code {
	case "escape_required":
		return "zkAPI withdrawal needs an escape: the server cannot or will not clear a mutual close of the note's current state. Run zkapi-clientd withdraw --escape --to ADDRESS to review the escape and the amount it concedes"
	case "conceded_mismatch":
		return "zkAPI escape: the confirmed concession is not the one the exit rules allow now; review the escape again with zkapi-clientd withdraw --escape --to ADDRESS"
	case "device_not_newest":
		return "zkAPI device_not_newest: another device or backup spent the note's current state, so an escape from it would be defeated; exit from the newest state (restore the newest backup, or run zkapi-walletd exit-kit escape with the newest exit kit). Without --exit-rpc-url this was read through the pinned RPC, which the operator may run; zkapi-clientd config --exit-rpc-url URL makes every later reading come from your own RPC"
	case "exit_locked":
		return "zkAPI exit in progress: a withdrawal of this note is under way, so no chat request is made; finish it with zkapi-clientd withdraw"
	case "note_near_expiry":
		return "zkAPI note_near_expiry: the note is too close to the latest time to start an exit for a new request to settle first; withdraw the private balance"
	case "bound_fixed_at_state":
		return "zkAPI bound_fixed_at_state: every request from the note's current state carries the bound of the first; choose a cheaper model, or wait for the earlier request to settle"
	case "invalid_successor":
		return "zkAPI invalid_successor: the server signed a note state that fails the wallet's checks; it is treated as withheld. Withdraw with zkapi-clientd withdraw --escape --to ADDRESS"
	}
	if e.Status == http.StatusPaymentRequired {
		return "zkAPI private balance needs funding; run zkapi-clientd config --setup to add funding"
	}
	// A 409 is not always a pending lease: the companion also uses it for a
	// wallet lock held by another process and for settlement/session
	// conflicts. Keep those distinguishable so the operator does not chase
	// wallet recovery when the real problem is a stale walletd.
	switch e.Code {
	case "wallet_busy":
		return "zkAPI wallet is busy: another zkapi-walletd process holds the wallet lock; stop the other daemon/walletd and retry"
	case "pending_request", "lease_pending":
		return "zkAPI wallet has a pending lease; wait for settlement or recover it"
	case "pending_settlement":
		return "zkAPI wallet has a pending settlement; wait for it to finish"
	case "lease_session_conflict":
		return "zkAPI lease session conflict; wait for the current request to settle"
	}
	if e.Status == http.StatusConflict {
		return "zkAPI wallet has a pending lease; wait for settlement or recover it"
	}
	return "zkAPI " + e.Code
}

// ReceiptJournalMissingError is the companion's receipt_journal_missing: the
// server reports the note's current state settled by a request this wallet
// holds no journal or archive record of, usually one an earlier release
// discarded. It unwraps to the *Error with that code.
type ReceiptJournalMissingError struct {
	Status int
	// Nullifier is the note state's nullifier in the server's form
	// (lowercase 0x hex without leading zeros), for the operator.
	Nullifier string
}

func (e *ReceiptJournalMissingError) Error() string {
	return (&Error{e.Status, "receipt_journal_missing"}).Error() + " and give them this nullifier: " + e.Nullifier
}

func (e *ReceiptJournalMissingError) Unwrap() error {
	return &Error{e.Status, "receipt_journal_missing"}
}

func validNullifierText(value string) bool {
	digits, ok := strings.CutPrefix(value, "0x")
	if !ok || digits == "" || len(digits) > 64 || (len(digits) > 1 && digits[0] == '0') {
		return false
	}
	for _, digit := range digits {
		if !strings.ContainsRune("0123456789abcdef", digit) {
			return false
		}
	}
	return true
}

func New(config Config) (*Client, error) {
	if config.KeyReuseWindow < 0 || config.KeyReuseWindow > 5*time.Minute {
		return nil, errors.New("zkAPI key reuse window must be between zero and five minutes")
	}
	if config.ClientURL == "" {
		config.ClientURL = DefaultClientURL
	}
	config.ClientURL = strings.TrimRight(config.ClientURL, "/")
	if err := validateLoopbackURL(config.ClientURL); err != nil {
		return nil, err
	}
	if len(config.BridgeToken) < 32 || strings.ContainsAny(config.BridgeToken, "\r\n") {
		return nil, errors.New("zkAPI bridge token must contain at least 32 characters")
	}
	if config.Network == "" {
		config.Network = "mainnet"
	}
	switch config.BillingMode {
	case "", BillingMetered:
		config.BillingMode = BillingMetered
	case BillingTicket:
	default:
		return nil, errors.New("zkAPI billing mode must be metered or ticket")
	}
	if _, err := ChainID(config.Network); err != nil {
		return nil, err
	}
	if config.InferenceBaseURL == "" {
		config.InferenceBaseURL = DefaultInferenceBaseURL
	}
	config.InferenceBaseURL = strings.TrimRight(config.InferenceBaseURL, "/")
	u, err := url.Parse(config.InferenceBaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("zkAPI inference base must be an HTTPS URL without credentials, query, or fragment")
	}
	if config.HTTPClient == nil {
		return nil, errors.New("zkAPI inference requires an explicit HTTP transport")
	}
	inference := *config.HTTPClient
	inference.CheckRedirect = noRedirect
	inference.Jar = nil
	local := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}, CheckRedirect: noRedirect, Timeout: 10 * time.Minute}
	return &Client{config: config, local: local, inference: &inference, usedLeases: make(map[[32]byte]uint64), requestSlot: make(chan struct{}, 1), settlementPoll: 5 * time.Second, settlementWake: make(chan struct{}, 1), now: time.Now}, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
func validateLoopbackURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("zkAPI companion URL must be a plain HTTP loopback origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() || u.Port() == "" {
		return errors.New("zkAPI companion must use a literal loopback IP and explicit port")
	}
	return nil
}

func ChainID(network string) (uint64, error) {
	switch network {
	case "", "mainnet":
		return 1, nil
	case "sepolia":
		return 11155111, nil
	default:
		return 0, errors.New("zkAPI network must be mainnet or sepolia")
	}
}
func Manifest(network string) (string, error) {
	if _, err := ChainID(network); err != nil {
		return "", err
	}
	if network == "sepolia" {
		return SepoliaManifest, nil
	}
	return MainnetManifest, nil
}

func (c *Client) request(ctx context.Context, method, path string, body []byte) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.config.ClientURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.config.BridgeToken)
	req.Header.Set("Content-Type", "application/json")
	local := c.local
	if strings.HasPrefix(path, "/oa/v1/withdraw/") {
		copy := *c.local
		copy.Timeout = 10 * time.Minute
		local = &copy
	}
	response, err := local.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &Error{http.StatusBadGateway, "companion_unavailable"}
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 2<<20+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(data) > 2<<20 {
		return nil, &Error{http.StatusBadGateway, "invalid_companion_response"}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var failure struct {
			Error json.RawMessage `json:"error"`
			Code  string          `json:"code"`
		}
		if json.Unmarshal(data, &failure) == nil {
			// The companion uses an OpenAI-style nested error envelope. Only
			// allowlisted codes cross this boundary; its diagnostic message may
			// contain private protocol state and is never forwarded.
			var nested struct {
				Code      string `json:"code"`
				Nullifier string `json:"nullifier"`
			}
			_ = json.Unmarshal(failure.Error, &nested)
			var flat string
			_ = json.Unmarshal(failure.Error, &flat)
			if nested.Code == "receipt_journal_missing" {
				// The nullifier is what the operator needs; it crosses only
				// in its canonical form.
				if validNullifierText(nested.Nullifier) {
					return nil, &ReceiptJournalMissingError{Status: response.StatusCode, Nullifier: nested.Nullifier}
				}
				return nil, &Error{response.StatusCode, nested.Code}
			}
			for _, code := range []string{nested.Code, flat, failure.Code} {
				switch code {
				case "ticket_terms_changed", "ticket_tier_unavailable", "tickets_unavailable":
					return nil, &Error{response.StatusCode, code}
				case "lease_pending", "pending_settlement", "pending_request", "withdrawal_pending", "withdrawal_conflict", "testnet_password_required", "unsettled_request_state", "unsettled_clearance_reserved", "clearance_reserved_state", "ownership_proof_sent",
					// The concession exit (design §6.3, §6.4).
					"escape_required", "conceded_mismatch", "device_not_newest", "exit_locked", "note_near_expiry", "bound_fixed_at_state", "invalid_successor", "late_successor", "exit_lock_conflict":
					return nil, &Error{response.StatusCode, code}
				case "wallet_busy", "lease_session_conflict", "upstream_error", "indexer_error", "key_verification_failed", "no_active_note", "insufficient_balance", "deposit_pending", "invalid_input", "serialization_error", "wallet_error":
					// Codes the companion defines locally. Only the code and
					// status cross this boundary, never the response body, so
					// keeping their identity is safe and turns an opaque
					// rejection into a diagnosable one. Funding (402) and
					// conflict (409) codes still reach the established
					// status-based handling downstream.
					return nil, &Error{response.StatusCode, code}
				}
			}
		}
		return nil, &Error{response.StatusCode, "companion_request_failed"}
	}
	if !json.Valid(data) {
		return nil, &Error{http.StatusBadGateway, "invalid_companion_response"}
	}
	return json.RawMessage(data), nil
}

// Check verifies chain and independent OA key-source policy before funding,
// model discovery, or proof work. It does not spend any credits.
func (c *Client) Check(ctx context.Context) error {
	data, err := c.request(ctx, http.MethodGet, "/oa/v1/status", nil)
	if err != nil {
		return err
	}
	var result struct {
		ChainID       uint64 `json:"chain_id"`
		Mode          string `json:"mode"`
		RequireOA     bool   `json:"require_oa_org_key_source"`
		BridgeVersion int    `json:"bridge_version"`
		DeploymentID  string `json:"deployment_id"`
		Contract      string `json:"contract_address"`
		BillingAsset  string `json:"billing_asset"`
		BillingUnit   string `json:"billing_unit"`
		CircuitID     string `json:"circuit_id"`
		// Bridge 5: the concession exit, its escape routes and the setup
		// the companion's keys belong to.
		ExitConcession int    `json:"exit_concession"`
		SetupID        string `json:"setup_id"`
		// 2: the escape routes, and /oa/v1/withdraw/escape/cancel.
		EscapeRoutes int `json:"escape_routes_version"`
	}
	if json.Unmarshal(data, &result) != nil {
		return &Error{http.StatusBadGateway, "invalid_companion_response"}
	}
	expected, _ := ChainID(c.config.Network)
	if result.ChainID != expected || result.Mode != "direct_openrouter" || !result.RequireOA || result.BridgeVersion != CompanionBridgeVersion || result.ExitConcession != 1 || result.EscapeRoutes < 2 {
		return &Error{http.StatusBadGateway, "companion_policy_mismatch"}
	}
	deployment, _, err := deployedDeployment(c.config.Network)
	if err != nil || result.DeploymentID != deployment.ID || !strings.EqualFold(result.Contract, deployment.Contract) || result.BillingAsset != deployment.Asset || result.BillingUnit != deployment.Unit || result.CircuitID != deployment.Proof.Circuit || result.SetupID != deployment.Proof.SetupID {
		return &Error{http.StatusBadGateway, "companion_deployment_mismatch"}
	}
	return nil
}

// CompanionBridgeVersion is the bridge the companion must speak: 5 is the
// concession exit with the escape routes. The circuit (zkapi-v2-concession-v2
// for vault revision 4) is pinned by the deployment manifest the companion
// checks, not by the bridge version.
const CompanionBridgeVersion = 5

func hasMessages(body json.RawMessage) bool {
	var request struct {
		Messages []json.RawMessage `json:"messages"`
	}
	return json.Unmarshal(body, &request) == nil && len(request.Messages) > 0
}

// defaultCompletionTokens bounds a request that omits max_tokens. Without
// it, OpenRouter prices the model's whole output window (65,536 tokens for
// gpt-6.2-astra-pro) against the leased key and rejects the request with 402
// when the key's per-request budget is smaller. 8,192 tokens leaves ample
// room for normal answers while staying inside the issued budget.
const defaultCompletionTokens = 8192

func capDefaultCompletionTokens(body json.RawMessage) json.RawMessage {
	var object map[string]json.RawMessage
	if json.Unmarshal(body, &object) != nil {
		return body
	}
	if _, ok := object["messages"]; !ok {
		return body
	}
	if raw, ok := object["max_tokens"]; ok && string(raw) != "null" {
		return body
	}
	if raw, ok := object["max_completion_tokens"]; ok && string(raw) != "null" {
		return body
	}
	object["max_tokens"] = json.RawMessage(fmt.Sprintf("%d", defaultCompletionTokens))
	capped, err := json.Marshal(object)
	if err != nil {
		return body
	}
	return capped
}

// Complete passes the caller's JSON over the anonymous HTTP client, adding
// only a default output cap when the caller did not choose one. Raw SSE bytes
// remain available to the gateway immediately; no fake streaming or
// complete-response buffering occurs in either Go or the proof companion.
func (c *Client) metadataClient() *http.Client {
	if c.metadata != nil {
		return c.metadata
	}
	return c.inference
}

func (c *Client) Complete(ctx context.Context, body json.RawMessage) (*http.Response, error) {
	body = capDefaultCompletionTokens(body)
	// Keep one owner through the entire provider response, not just through
	// obtaining its headers. A queued caller must never spend a lease after
	// cancellation, including when cancellation races with an available slot.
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
	var identity string
	if c.config.TorMode || (c.config.ShadenetMode && hasMessages(body)) {
		var err error
		previous := c.conversation.serial
		identity, err = c.selectConversation(body)
		if err != nil {
			return nil, err
		}
		c.reportConversation(ctx, previous)
	}
	if c.config.ShadenetMode && identity != "" {
		// Policy/catalog reads and the inference request must share one
		// tunnel; otherwise the metadata tunnel sits idle during a long
		// inference and the proxy closes it before the next turn.
		ctx = shadenet.WithConversation(ctx, identity)
	}
	if c.ticketMode() {
		ticket, err := c.acquireTicket(ctx, body)
		if err != nil {
			return nil, err
		}
		// The slot serialized conversation state and the purchase only: a
		// bought ticket is settled, so its inference runs alongside others.
		transferred = true
		release()
		return c.completeWithTicket(ctx, body, identity, ticket)
	}
	lease, err := c.waitForLease(ctx, body, true)
	if err != nil {
		return nil, err
	}
	selectedKey = lease.serial
	if err := ctx.Err(); err != nil {
		c.cachedLease = nil
		return nil, err
	}
	inferenceCtx := ctx
	if c.config.TorMode {
		inferenceCtx = relay.WithTorIdentity(ctx, identity)
	}
	req, err := http.NewRequestWithContext(inferenceCtx, http.MethodPost, c.config.InferenceBaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		c.cachedLease = nil
		return nil, fmt.Errorf("create inference request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+lease.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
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
	// Only a successfully drained response retains its bounded key. An early
	// close, body error, or cancellation can leave provider usage ambiguous.
	// Never retry inference automatically, even with a replacement key.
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

// completeWithTicket sends the request with a ticket's key, outside the
// request slot, and consumes the ticket when the response ends: one ticket
// per request, as key_reuse_window_seconds 0 isolates metered keys.
// Inference is never retried automatically.
func (c *Client) completeWithTicket(ctx context.Context, body json.RawMessage, identity string, ticket ticketLease) (*http.Response, error) {
	inferenceCtx := ctx
	if c.config.TorMode {
		inferenceCtx = relay.WithTorIdentity(ctx, identity)
	}
	req, err := http.NewRequestWithContext(inferenceCtx, http.MethodPost, c.config.InferenceBaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		// Never sent: the ticket goes back unused.
		c.releaseTicket(ticket.ClientRequestID, ticket.PurchaseID, false)
		return nil, fmt.Errorf("create inference request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+ticket.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	response, err := c.inference.Do(req)
	if err != nil {
		// The provider may have received it: the ticket is spent.
		c.releaseTicket(ticket.ClientRequestID, ticket.PurchaseID, true)
		activity.Report(ctx, activity.Event{Kind: activity.KeyReleased, Key: ticket.serial})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &Error{http.StatusBadGateway, "inference_transport_failed"}
	}
	response.Header.Del("X-OA-Verification-Status")
	response.Header.Del("X-OA-Verification-Detail")
	response.Header.Set("X-OA-Verification-Status", ticket.VerificationStatus)
	if ticket.VerificationStatus == "verifier-unavailable" {
		response.Header.Set("X-OA-Verification-Detail", ticket.VerificationDetail)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		diagnoseProviderRejection(ctx, response)
	}
	response.Body = holdResponseSlotResult(ctx, response.Body, func(complete bool) {
		activity.Report(ctx, activity.Event{Kind: activity.KeyReleased, Key: ticket.serial,
			Complete: complete && response.StatusCode >= 200 && response.StatusCode < 300})
		// One ticket per request: consumed whatever the outcome.
		c.releaseTicket(ticket.ClientRequestID, ticket.PurchaseID, true)
	})
	return response, nil
}

type providerLease struct {
	APIKey             string `json:"api_key"`
	BaseURL            string `json:"base_url"`
	ExpiresAt          uint64 `json:"expires_at"`
	Verified           bool   `json:"verified"`
	VerificationStatus string `json:"verification_status"`
	VerificationDetail string `json:"verification_detail"`
	serial             uint64 // local display reference, never decoded from the companion
}

type reusableLease struct {
	providerLease
	budget uint64
	until  time.Time
}

// waitForLease acquires the request's key. With reuse false (delegation), it
// neither consumes nor leaves a cached key: the lease is fresh and its group
// retires as soon as the response slot is released.
func (c *Client) waitForLease(ctx context.Context, body json.RawMessage, reuse bool) (providerLease, error) {
	waiting, retirementAttempted := false, false
	for {
		if err := ctx.Err(); err != nil {
			return providerLease{}, err
		}
		if err := c.Check(ctx); err != nil {
			return providerLease{}, err
		}
		// Read policy after queueing and again after each settlement wait, so
		// a disabled model or changed spending tier cannot use stale pricing.
		limit, err := c.requestBudget(ctx, body)
		if err != nil {
			return providerLease{}, err
		}
		// Refresh public model policy even for cached access. A window never
		// slides, and a different coarse cap cannot expand an existing key.
		if cached := c.cachedLease; reuse && cached != nil && c.config.KeyReuseWindow > 0 &&
			cached.budget == limit && c.now().Before(cached.until) {
			activity.Diagnostic(ctx, "key=%d reused (within expiry/window and budget)", cached.serial)
			activity.Report(ctx, activity.Event{Kind: activity.KeyReused, Key: cached.serial})
			return cached.providerLease, nil
		}
		c.cachedLease = nil
		leaseBody, _ := json.Marshal(map[string]uint64{"request_limit_micro_usd": limit})
		if !waiting {
			activity.Diagnostic(ctx, "payment: requesting key; authorized spending cap=%d micro-USD (not a charge or ETH transfer)", limit)
		}
		lease, err := c.request(ctx, http.MethodPost, "/oa/v1/lease", leaseBody)
		if !isPendingSettlement(err) {
			if err != nil {
				return providerLease{}, err
			}
			accepted, err := c.acceptLease(lease, limit, reuse)
			if err == nil {
				activity.Diagnostic(ctx, "payment: key=%d acquired; actual ETH charge reported after settlement", accepted.serial)
				activity.Report(ctx, activity.Event{Kind: activity.KeyFresh, Key: accepted.serial})
			}
			return accepted, err
		}
		if !waiting {
			activity.Report(ctx, activity.Event{Kind: activity.SettlementWaiting})
			waiting = true
		}
		if !retirementAttempted {
			// The request slot is still held, so no provider response is using
			// the previous key. A reusable cache hit already returned above;
			// expiration or a changed budget requires retirement in every mode.
			// Retire it with the companion's saved proof;
			// this neither starts a withdrawal nor guesses the final charge.
			// A lost reply is never retried here. Pending settlement keeps the
			// ordinary polling path until signed wallet recovery completes.
			if err := ctx.Err(); err != nil {
				return providerLease{}, err
			}
			retirementAttempted = true
			err = c.settleGroup(ctx)
			if err == nil {
				continue
			}
			if !isPendingSettlement(err) {
				return providerLease{}, err
			}
		}
		// These codes explicitly withhold a new key. Never retry a lost or
		// malformed reply, another conflict, or provider inference: issuance
		// may already have committed. Reuse applies only to a validated in-memory key.
		timer := time.NewTimer(c.settlementPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return providerLease{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func isPendingSettlement(err error) bool {
	var pending *Error
	return errors.As(err, &pending) && pending.Status == http.StatusConflict &&
		(pending.Code == "lease_pending" || pending.Code == "pending_settlement" ||
			// The note state is bound by an earlier request's solvency
			// bound. A different-budget request must wait for that request
			// to settle; it is not a permanent wallet conflict.
			pending.Code == "bound_fixed_at_state")
}

func (c *Client) retireLease(ctx context.Context) error {
	started := time.Now()
	raw, err := c.request(ctx, http.MethodPost, "/wallet/settle", nil)
	activity.Diagnostic(ctx, "retire lease RPC finished elapsed=%s err=%v ctx=%v", time.Since(started).Round(time.Millisecond), err, ctx.Err())
	if err != nil {
		// This endpoint's pending_request means retirement/recovery has not
		// yet installed a final wallet state. It is safe to resume polling;
		// the same code from lease issuance is deliberately not retryable.
		var pending *Error
		if errors.As(err, &pending) && pending.Status == http.StatusConflict && pending.Code == "pending_request" {
			return &Error{http.StatusConflict, "pending_settlement"}
		}
		return err
	}
	var status struct {
		Pending *bool `json:"pending_request"`
	}
	if json.Unmarshal(raw, &status) != nil || status.Pending == nil {
		return &Error{http.StatusBadGateway, "invalid_companion_response"}
	}
	if *status.Pending {
		return &Error{http.StatusConflict, "pending_settlement"}
	}
	return nil
}

// A newly handed-out lease is distinct from intentional in-memory reuse. Keep
// rejecting a companion that returns a previous key, including after eviction.
func (c *Client) acceptLease(raw json.RawMessage, budget uint64, reuse bool) (providerLease, error) {
	var lease providerLease
	now := c.now()
	if json.Unmarshal(raw, &lease) != nil || !usableVerification(lease.Verified, lease.VerificationStatus, lease.VerificationDetail) || lease.APIKey == "" || strings.ContainsAny(lease.APIKey, "\r\n") || lease.ExpiresAt <= uint64(now.Unix()+1) || lease.ExpiresAt > 1<<63-1 || strings.TrimRight(lease.BaseURL, "/") != c.config.InferenceBaseURL {
		return providerLease{}, &Error{http.StatusBadGateway, "invalid_verified_lease"}
	}
	hash := sha256.Sum256([]byte(lease.APIKey))
	c.leaseMu.Lock()
	defer c.leaseMu.Unlock()
	for oldHash, expiry := range c.usedLeases {
		if expiry <= uint64(now.Unix()) {
			delete(c.usedLeases, oldHash)
		}
	}
	if _, used := c.usedLeases[hash]; used {
		return providerLease{}, &Error{http.StatusConflict, "lease_already_used"}
	}
	c.usedLeases[hash] = lease.ExpiresAt
	c.keySerial++
	lease.serial = c.keySerial
	window := c.config.KeyReuseWindow
	if !reuse {
		window = 0
	}
	until := now.Add(window)
	if expiry := time.Unix(int64(lease.ExpiresAt)-1, 0); expiry.Before(until) {
		until = expiry
	}
	c.leaseGroup = &leaseGroup{serial: lease.serial, until: until}
	c.cachedLease = nil
	if window > 0 {
		c.cachedLease = &reusableLease{providerLease: lease, budget: budget, until: until}
	}
	select {
	case c.settlementWake <- struct{}{}:
	default:
	}
	return lease, nil
}

type serializedResponseBody struct {
	io.ReadCloser
	once   sync.Once
	finish func(bool)
	ctx    context.Context
	stopMu sync.Mutex
	stop   func() bool
	closed bool
}

func holdResponseSlot(ctx context.Context, body io.ReadCloser, release func()) io.ReadCloser {
	return holdResponseSlotResult(ctx, body, func(bool) { release() })
}

func holdResponseSlotResult(ctx context.Context, body io.ReadCloser, finish func(bool)) io.ReadCloser {
	wrapped := &serializedResponseBody{ReadCloser: body, finish: finish, ctx: ctx}
	stop := context.AfterFunc(ctx, func() { _ = wrapped.Close() })
	wrapped.stopMu.Lock()
	if wrapped.closed {
		stop()
	} else {
		wrapped.stop = stop
	}
	wrapped.stopMu.Unlock()
	return wrapped
}

func (b *serializedResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		_ = b.close(err == io.EOF)
	}
	return n, err
}

func (b *serializedResponseBody) Close() error { return b.close(false) }

func (b *serializedResponseBody) close(complete bool) error {
	var err error
	b.once.Do(func() {
		b.stopMu.Lock()
		b.closed = true
		if b.stop != nil {
			b.stop()
		}
		b.stopMu.Unlock()
		err = b.ReadCloser.Close()
		b.finish(complete && err == nil && b.ctx.Err() == nil)
	})
	return err
}

func usableVerification(verified bool, status, detail string) bool {
	if status == "verified" {
		return verified && detail == ""
	}
	if verified || status != "verifier-unavailable" {
		return false
	}
	// Older companions admitted outages without the pinned station signature
	// check. Their legacy detail values must never authorize fallback here.
	return detail == "trusted_station_fallback"
}

func (c *Client) WalletStatus(ctx context.Context) (json.RawMessage, error) {
	if err := c.Check(ctx); err != nil {
		return nil, err
	}
	return c.request(ctx, http.MethodGet, "/wallet/status", nil)
}

// diagnoseProviderRejection records a bounded provider error body in verbose
// diagnostics only, then restores it for the caller. Provider errors are not
// retried automatically; the body explains whether the model/account needs
// attention.
func diagnoseProviderRejection(ctx context.Context, response *http.Response) {
	if activity.DiagnosticLevel(ctx) != activity.Verbose || response == nil || response.Body == nil {
		return
	}
	data, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	response.Body = io.NopCloser(bytes.NewReader(data))
	if err != nil {
		activity.Diagnostic(ctx, "inference provider rejected request: status=%d (body unreadable)", response.StatusCode)
		return
	}
	logged := data
	if len(logged) > 4096 {
		logged = logged[:4096]
	}
	activity.Diagnostic(ctx, "inference provider rejected request: status=%d body=%q", response.StatusCode, logged)
}
