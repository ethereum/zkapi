package main

import (
	"context"
	"errors"
	"strings"
	"testing"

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

func TestInferenceTransportFailureMessage(t *testing.T) {
	err := inferenceError(context.Background(), &zkapi.Error{Status: 502, Code: "inference_transport_failed"})
	var safe *server.BackendError
	if !errors.As(err, &safe) || !strings.Contains(safe.Message, "after access was prepared") {
		t.Fatalf("inference transport message = %#v", err)
	}
}
