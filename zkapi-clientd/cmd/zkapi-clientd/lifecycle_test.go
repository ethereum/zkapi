package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

type lifecycleBudget struct {
	model   string
	minimum uint64
}

func (b *lifecycleBudget) ModelRequestBudget(_ context.Context, model string) (uint64, error) {
	b.model = model
	return 1_000_000, nil
}
func (b *lifecycleBudget) MinimumDeposit() (uint64, error) { return max(b.minimum, 1), nil }
func (b *lifecycleBudget) NativeUSDQuote(context.Context) (zkapi.NativeUSDQuote, error) {
	return zkapi.NativeUSDQuote{Asset: "native_eth", UnitsPerETH: 1_000_000_000, Decimals: 8, Answer: "200000000000", ExpiresAt: uint64(time.Now().Unix() + 600)}, nil
}

func TestRetryFundingUntilReady(t *testing.T) {
	old := fundingRetryBase
	fundingRetryBase = time.Millisecond
	defer func() { fundingRetryBase = old }()
	ui := &noninteractiveSetup{out: io.Discard}

	calls := 0
	if err := retryFundingUntilReady(context.Background(), ui, func(context.Context) error {
		calls++
		if calls < 3 {
			return &zkapi.Error{Status: 502, Code: "companion_unavailable"}
		}
		return nil
	}); err != nil || calls != 3 {
		t.Fatalf("transient retry: calls=%d err=%v", calls, err)
	}

	calls = 0
	permanent := &zkapi.Error{Status: 400, Code: "invalid_input"}
	if err := retryFundingUntilReady(context.Background(), ui, func(context.Context) error {
		calls++
		return permanent
	}); !errors.Is(err, permanent) || calls != 1 {
		t.Fatalf("permanent error retried: calls=%d err=%v", calls, err)
	}
}

func TestTransientFundingErrorClassification(t *testing.T) {
	transient := []error{
		&zkapi.Error{Status: 502, Code: "companion_unavailable"},
		&zkapi.Error{Status: 409, Code: "wallet_busy"},
		&managementError{message: "payment RPC unavailable; retry the saved funding attempt", scope: "withdrawal"},
		&managementError{message: "The wallet companion could not be reached or timed out", scope: "withdrawal"},
	}
	for _, err := range transient {
		if !transientFundingError(err) {
			t.Errorf("not transient: %v", err)
		}
	}
	permanent := []error{
		&zkapi.Error{Status: 400, Code: "invalid_input"},
		&managementError{message: "companion deployment mismatch", scope: "withdrawal"},
		&managementError{message: "a private withdrawal is reserved", scope: "withdrawal"},
	}
	for _, err := range permanent {
		if transientFundingError(err) {
			t.Errorf("unexpectedly transient: %v", err)
		}
	}
}

func TestWaitSetupWalletRecoversInterruptedLease(t *testing.T) {
	f := newWizardFixture()
	f.ready = func(call int) zkapi.WalletReadiness {
		if call == 1 {
			return zkapi.WalletReadiness{HasNote: true, PendingRequest: true}
		}
		return zkapi.WalletReadiness{HasNote: true}
	}
	recoveries := 0
	ready, err := waitSetupWallet(context.Background(), f, &fundingWizardUI{}, func(context.Context) error { return nil }, func(context.Context) error {
		recoveries++
		return nil
	})
	if err != nil || !ready.HasNote || recoveries != 1 {
		t.Fatalf("ready=%+v recoveries=%d err=%v", ready, recoveries, err)
	}
}

func TestServeRecommendationUsesModelAndGasWithoutApproving(t *testing.T) {
	for _, test := range []struct {
		model                       string
		fee                         string
		minimum, first, recommended uint64
	}{
		{"chosen/model", "100000000000000", 1, 500000, 1500000},
		{"chosen/model", "1000000000000000", 1, 500000, 10000000},
		{"", "100000000000000", 1, 3000000, 9000000},
		// Below the vault's minimum deposit, both quotes ask for it.
		{"chosen/model", "100000000000000", 2000000, 2000000, 2000000},
	} {
		f := newWizardFixture()
		budget := &lifecycleBudget{minimum: test.minimum}
		stopped := errors.New("stop before signing")
		f.quote = func(call int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
			if usd != 0 {
				t.Fatal("unexpected USD request")
			}
			if call == 1 {
				if amount != test.first {
					t.Fatal("wrong model conversion", amount)
				}
				q := wizardQuote()
				q.Amount = amount
				q.ExpectedFeeWei = test.fee
				return q, nil
			}
			if amount != test.recommended {
				t.Fatal("wrong recommendation", amount)
			}
			return zkapi.AddressPaymentQuote{}, stopped
		}
		ctx := context.WithValue(context.Background(), serveModelKey{}, test.model)
		if err := serveFunding(ctx, f, budget, &fundingWizardUI{}); !errors.Is(err, stopped) {
			t.Fatal(err)
		}
		if budget.model != test.model || f.approveCalls != 0 {
			t.Fatal("model mismatch or premature signing")
		}
	}
}

func TestRecommendedDeposit(t *testing.T) {
	for _, test := range []struct {
		units, minimum uint64
		fee            string
		want           uint64
	}{
		{100, 1, "1", 300}, {100, 1, "100000000000", 1000}, {1, 1, "300000001", 4},
		// The vault's minimum deposit is the floor.
		{100, 1_000_000, "100000000000", 1_000_000}, {1_000_000, 1_000_000, "1", 3_000_000},
	} {
		got, err := recommendedDeposit(test.units, test.fee, test.minimum)
		if err != nil || got != test.want {
			t.Fatalf("%+v got %d: %v", test, got, err)
		}
	}
	for _, fee := range []string{"", "-1", "not-a-number", "1000000000000000000000000000000"} {
		if _, err := recommendedDeposit(1, fee, 1); err == nil {
			t.Fatal("accepted", fee)
		}
	}
	if _, err := recommendedDeposit(^uint64(0), "1", 1); err == nil {
		t.Fatal("overflow accepted")
	}
}

func TestServeFundingExistingNoteDoesNotPrepareOrApprove(t *testing.T) {
	f := newWizardFixture()
	f.ready = func(int) zkapi.WalletReadiness { return zkapi.WalletReadiness{HasNote: true, Balance: 750001} }
	ui := &fundingWizardUI{}
	if err := serveFunding(context.Background(), f, nil, ui); err != nil {
		t.Fatal(err)
	}
	if f.quoteCalls != 0 || f.approveCalls != 0 {
		t.Fatal("existing note mutated")
	}
}

func TestServeFundingRefusesReservedWithdrawal(t *testing.T) {
	f := newWizardFixture()
	f.ready = func(int) zkapi.WalletReadiness { return zkapi.WalletReadiness{HasNote: true, WithdrawalPending: true} }
	if err := serveFunding(context.Background(), f, nil, &fundingWizardUI{}); err == nil {
		t.Fatal("expected stop")
	}
	if f.approveCalls != 0 {
		t.Fatal("approved reserved funds")
	}
}

func TestAutomaticDepositApprovalIsNarrowAndCancellable(t *testing.T) {
	ui := automaticDepositUI{&fundingWizardUI{}}
	if ok, err := ui.Continue(context.Background(), "Press Enter to continue with this deposit, or type cancel"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := ui.Continue(context.Background(), "Press Enter to withdraw, or type cancel"); ok || err == nil {
		t.Fatal("withdrawal auto-approved")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := ui.Continue(ctx, "Press Enter to continue with this deposit, or type cancel"); ok || err == nil {
		t.Fatal("cancel ignored")
	}
}

func TestServeFundingMinimumWithoutSurplusAndNoTerminal(t *testing.T) {
	f := newWizardFixture()
	f.address = func() zkapi.AddressFundingStatus { s := wizardState("waiting_funds"); s.TransactionHash = ""; return s }
	f.quote = func(_ int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		q := wizardQuote()
		q = wizardBalance(q, q.RecommendedTotalWei)
		if amount != q.Amount || usd != 0 {
			t.Fatal("saved amount replaced")
		}
		return q, nil
	}
	ui := &fundingWizardUI{}
	if err := serveFunding(context.Background(), f, nil, ui); err != nil {
		t.Fatal(err)
	}
	if f.approveCalls != 1 || ui.continues != 0 || !strings.Contains(ui.String(), "Resuming unsigned deposit threshold") {
		t.Fatal(f.approveCalls, ui.String())
	}
}
