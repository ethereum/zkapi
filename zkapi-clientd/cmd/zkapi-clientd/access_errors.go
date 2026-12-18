package main

import (
	"context"
	"errors"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/activity"
	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/server"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

// Only locally-defined messages/codes may cross the API/log boundary. Never
// log err.Error(): unknown errors can contain keys, URLs or private wallet data.
func accessPreparationError(ctx context.Context, err error) error {
	var remote *zkapi.Error
	if !errors.As(err, &remote) {
		return err
	}
	var message string
	switch remote.Code {
	case "companion_unavailable":
		message = "The wallet companion could not be reached or timed out while preparing access. Key issuance may be uncertain; check the existing wallet state before retrying. Do not delete state or redeposit."
	case "companion_request_failed":
		// Preserve established funding/conflict handling in the calling adapter.
		if remote.Status == 402 || remote.Status == 409 {
			return err
		}
		message = "The wallet companion rejected an access-preparation request. Its private diagnostic response was withheld. This does not establish insufficient funds; check companion/upstream availability and wallet state before retrying."
	case "invalid_companion_response":
		message = "The wallet companion returned an unreadable, oversized or invalid response while preparing access. Key issuance may be uncertain; preserve wallet state and avoid repeated retries."
	case "upstream_error":
		message = "The wallet companion's call to its upstream (protocol server, indexer or verifier) failed while preparing access. Nothing was sent to the provider and nothing was charged; check the transport and retry."
	case "indexer_error":
		message = "The wallet companion's indexer call failed while preparing access; nothing was charged. Check the transport/tunnel and retry."
	case "key_verification_failed":
		message = "The wallet companion could not verify the access key against the OA key source; nothing was charged. Check that the verifier is reachable and retry."
	case "wallet_error":
		message = "The wallet companion hit an internal wallet error while preparing access. Preserve the wallet state and retry."
	case "bound_fixed_at_state":
		message = "The wallet is waiting for an earlier request at this note state to settle before it can prepare access with a different budget. Wait for settlement and retry."
	case "deposit_pending":
		message = "A deposit is still pending confirmation; access cannot be prepared until it settles. Wait and retry."
	case "invalid_input":
		message = "The wallet companion refused the access request as invalid; nothing was charged. Preserve the wallet state and avoid repeated retries."
	case "serialization_error":
		message = "The wallet companion could not serialize the access request; nothing was charged. Preserve the wallet state and retry."
	case "invalid_verified_lease":
		message = "The returned access key failed local lease validation (verification, expiry, provider endpoint or required fields). It was not used for inference. Preserve wallet state; do not redeposit to fix this error."
	case "models_unavailable":
		message = "The model catalog could not be loaded from the inference service. Check the transport/tunnel and retry."
	case "invalid_wallet_readiness":
		message = "The wallet companion returned an invalid readiness response. Preserve wallet state and retry."
	case "companion_policy_mismatch", "companion_deployment_mismatch":
		message = "The wallet companion does not match this daemon's configuration. Restart the daemon and companion."
	case "lease_already_used":
		message = "The wallet companion returned an already-used access key; retry the request."
	case "inference_transport_failed":
		message = "The inference provider could not be reached after access was prepared. The request may not have completed; check wallet state before retrying."
	case "tor_preparation_failed":
		message = "Authenticated Tor route preparation failed before key acquisition. Check the configured Tor SOCKS listener; no direct fallback was used."
	default:
		return err
	}
	status := remote.Status
	if status < 400 || status > 599 {
		status = 502
	}
	activity.Diagnostic(ctx, "access preparation failed: code=%s status=%d (remote details withheld)", remote.Code, status)
	return &server.BackendError{Status: status, Code: remote.Code, Message: message}
}
