package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// shortFundingReadDelays keeps the retry budget instant in these tests.
var shortFundingReadDelays = []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond, 4 * time.Millisecond}

func TestRetryFundingReadSucceedsAfterFailures(t *testing.T) {
	fundingReadDelays = shortFundingReadDelays
	attempts := 0
	ui := silentSetupPrompter{t}
	value, err := retryFundingRead(context.Background(), ui, "The wallet status", func() (int, error) {
		attempts++
		if attempts < 3 {
			return 0, errors.New("boom")
		}
		return 42, nil
	})
	if err != nil {
		t.Fatalf("retryFundingRead: %v", err)
	}
	if value != 42 || attempts != 3 {
		t.Fatalf("value=%d attempts=%d, want 42 after 3 attempts", value, attempts)
	}
}

func TestRetryFundingReadStopsAtBudget(t *testing.T) {
	fundingReadDelays = shortFundingReadDelays
	attempts := 0
	ui := silentSetupPrompter{t}
	_, err := retryFundingRead(context.Background(), ui, "The wallet status", func() (int, error) {
		attempts++
		return 0, errors.New("boom")
	})
	if err == nil {
		t.Fatal("retryFundingRead returned no error")
	}
	// One initial attempt plus one retry per configured delay.
	if attempts != len(fundingReadDelays)+1 {
		t.Fatalf("attempts=%d, want %d", attempts, len(fundingReadDelays)+1)
	}
}

func TestRetryFundingReadHonorsContext(t *testing.T) {
	fundingReadDelays = shortFundingReadDelays
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ui := silentSetupPrompter{t}
	first := true
	_, err := retryFundingRead(ctx, ui, "The wallet status", func() (int, error) {
		if first {
			first = false
			return 0, errors.New("boom")
		}
		cancel()
		return 0, errors.New("boom again")
	})
	if err == nil {
		t.Fatal("retryFundingRead returned no error after cancellation")
	}
}

// silentSetupPrompter absorbs the progress line retryFundingRead prints.
type silentSetupPrompter struct{ t *testing.T }

func (s silentSetupPrompter) Printf(format string, args ...any) {}
func (s silentSetupPrompter) Ask(context.Context, string, string) (string, error) {
	s.t.Fatal("unexpected Ask")
	return "", nil
}
func (s silentSetupPrompter) Confirm(context.Context, string) (bool, error) {
	s.t.Fatal("unexpected Confirm")
	return false, nil
}
func (s silentSetupPrompter) Continue(context.Context, string) (bool, error) {
	s.t.Fatal("unexpected Continue")
	return false, nil
}
