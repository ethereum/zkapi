package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/activity"
	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/server"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

func TestInferenceErrorKeepsUnknownZkapiCodesSafe(t *testing.T) {
	err := inferenceError(context.Background(), &zkapi.Error{Status: 502, Code: "models_unavailable"})
	var safe *server.BackendError
	if !errors.As(err, &safe) || safe.Code != "models_unavailable" || !strings.Contains(safe.Message, "model catalog") {
		t.Fatalf("models_unavailable = %#v", err)
	}

	err = inferenceError(context.Background(), &zkapi.Error{Status: 502, Code: "future_code"})
	if !errors.As(err, &safe) || safe.Code != "future_code" || !strings.Contains(safe.Message, "future_code") {
		t.Fatalf("unknown zkapi code = %#v", err)
	}

	raw := errors.New("secret raw error")
	if inferenceError(context.Background(), raw) != raw {
		t.Fatal("non-zkapi error was rewritten")
	}
}

func TestAccessErrorsExposeOnlyAllowlistedCodes(t *testing.T) {
	for _, code := range []string{"companion_unavailable", "companion_request_failed", "invalid_companion_response", "invalid_verified_lease", "tor_preparation_failed", "upstream_error", "indexer_error", "key_verification_failed", "wallet_error", "deposit_pending", "invalid_input", "serialization_error", "inference_transport_failed"} {
		var output bytes.Buffer
		ctx := activity.WithDiagnostics(context.Background(), activity.SemiVerbose, log.New(&output, "", 0))
		err := accessPreparationError(ctx, fmt.Errorf("secret raw error: %w", &zkapi.Error{Status: 502, Code: code}))
		var safe *server.BackendError
		if !errors.As(err, &safe) || safe.Code != code || !strings.Contains(output.String(), code) {
			t.Fatal("missing safe diagnostic", code, err)
		}
		if strings.Contains(output.String()+safe.Message, "secret raw error") {
			t.Fatal("private error leaked")
		}
	}
	for _, status := range []int{402, 409} {
		original := &zkapi.Error{Status: status, Code: "companion_request_failed"}
		if accessPreparationError(context.Background(), original) != original {
			t.Fatal("changed funding/conflict mapping")
		}
	}
	// The funding (402) and conflict (409) companion codes keep their identity
	// but are not remapped here: the established status-based handling in the
	// calling adapter still owns them.
	for _, code := range []string{"wallet_busy", "lease_session_conflict", "insufficient_balance", "no_active_note"} {
		original := &zkapi.Error{Status: 409, Code: code}
		if accessPreparationError(context.Background(), original) != original {
			t.Fatal("remapped a funding/conflict code", code)
		}
	}
	original := &zkapi.Error{Status: 502, Code: "unknown-secret-code"}
	var output bytes.Buffer
	ctx := activity.WithDiagnostics(context.Background(), activity.SemiVerbose, log.New(&output, "", 0))
	if accessPreparationError(ctx, original) != original || output.Len() != 0 {
		t.Fatal("unknown diagnostic disclosed")
	}
	if accessPreparationError(ctx, nil) != nil {
		t.Fatal("success changed")
	}
}
