package main

import (
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

func TestSweepDepositAmount(t *testing.T) {
	// The sweep leaves twice the quoted fee reserve public: one reserve as
	// the approval's own fee ceiling, one as margin for rotating fee views.
	q := zkapi.AddressPaymentQuote{BalanceWei: "8817812823798211", FeeReserveWei: "654387910833575"}
	got, err := sweepDepositAmount(q)
	if err != nil || got != 7509037 {
		t.Fatal(got, err)
	}
	// A balance that cannot cover two reserves sweeps nothing.
	q.BalanceWei = "1308775821667150"
	if got, err := sweepDepositAmount(q); err != nil || got != 0 {
		t.Fatal(got, err)
	}
	q.BalanceWei = "1"
	if got, err := sweepDepositAmount(q); err != nil || got != 0 {
		t.Fatal(got, err)
	}
	q.BalanceWei = "-1"
	if _, err := sweepDepositAmount(q); err == nil {
		t.Fatal("negative balance")
	}
}

func sweepFixture() (*wizardFundingFixture, *zkapi.AddressPaymentQuote) {
	f := newWizardFixture()
	current := wizardQuote()
	f.address = func() zkapi.AddressFundingStatus {
		s := wizardState("waiting_funds")
		s.Amount = current.Amount
		s.TransactionHash = ""
		return s
	}
	f.quote = func(_ int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		q := current
		q.Amount = amount
		q.PrincipalWei = new(big.Int).Mul(new(big.Int).SetUint64(amount), big.NewInt(1_000_000_000)).String()
		principal, _ := new(big.Int).SetString(q.PrincipalWei, 10)
		fee, _ := new(big.Int).SetString(q.RequiredFeeWei, 10)
		reserve, _ := new(big.Int).SetString(q.FeeReserveWei, 10)
		q.RequiredTotalWei = new(big.Int).Add(principal, fee).String()
		q.RecommendedTotalWei = new(big.Int).Add(principal, reserve).String()
		q = wizardBalance(q, current.BalanceWei)
		current = q
		return q, nil
	}
	return f, &current
}

func TestMaximizeUnsignedDepositAndRejectPending(t *testing.T) {
	f, q := sweepFixture()
	before := *q
	resized, err := maximizeUnsignedDeposit(context.Background(), f, *q, 0)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := sweepDepositAmount(before)
	if resized.Amount != want || resized.Amount <= before.Amount || f.approveCalls != 0 {
		t.Fatal("not maximized", resized.Amount, want)
	}
	f, q = sweepFixture()
	f.address = func() zkapi.AddressFundingStatus { return wizardState("deposit_pending") }
	if _, err := maximizeUnsignedDeposit(context.Background(), f, *q, 0); err == nil || f.quoteCalls != 0 {
		t.Fatal("resized pending transaction")
	}
}

func TestAutomaticDepositApprovesResizedIntent(t *testing.T) {
	f, q := sweepFixture()
	initial := *q
	want, _ := sweepDepositAmount(initial)
	f.approve = func(string) (zkapi.AddressFundingStatus, error) {
		s := wizardState("active")
		s.Amount = q.Amount
		return s, nil
	}
	if err := waitAndDeposit(context.Background(), f, initial, automaticDepositUI{&fundingWizardUI{}}, immediateWizardPoll); err != nil {
		t.Fatal(err)
	}
	if f.approveCalls != 1 || q.Amount != want {
		t.Fatal("wrong approved amount", q.Amount, want)
	}
}

func TestSweepRequotesHigherFeesBeforeApproval(t *testing.T) {
	f, q := sweepFixture()
	initial := *q
	quote := f.quote
	f.quote = func(call int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		if call == 1 {
			q.FeeReserveWei = "1000030000"
			q.FeeBufferWei = "1000005000"
		}
		return quote(call, amount, usd)
	}
	resized, err := maximizeUnsignedDeposit(context.Background(), f, initial, 0)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := sweepDepositAmount(resized)
	if f.quoteCalls != 2 || resized.Amount != want || f.approveCalls != 0 {
		t.Fatal("fee increase not requoted", f.quoteCalls, resized.Amount, want)
	}
}

func TestSweepRejectsChangedNonce(t *testing.T) {
	f, q := sweepFixture()
	quote := f.quote
	f.quote = func(call int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		next, err := quote(call, amount, usd)
		next.Nonce++
		return next, err
	}
	if _, err := maximizeUnsignedDeposit(context.Background(), f, *q, 0); err == nil || f.approveCalls != 0 {
		t.Fatal("changed nonce accepted")
	}
}

func TestManualDepositDoesNotSweep(t *testing.T) {
	f, q := sweepFixture()
	initial := *q
	f.approve = func(string) (zkapi.AddressFundingStatus, error) {
		s := wizardState("active")
		s.Amount = q.Amount
		return s, nil
	}
	if err := waitAndDeposit(context.Background(), f, initial, &fundingWizardUI{confirmations: []bool{true}}, immediateWizardPoll); err != nil {
		t.Fatal(err)
	}
	if q.Amount != initial.Amount {
		t.Fatal("explicit manual amount resized")
	}
}

// A saved sweep whose fee view rose after sizing: the balance no longer
// covers principal + required fee, so the old flow waited forever for ETH
// that would never come. The automatic path must shrink the unsigned draft
// to what still fits and approve it.
func TestStuckSweepShrinksToFitAndApproves(t *testing.T) {
	f, q := stuckSweepFixture()
	initial := *q
	required, _ := new(big.Int).SetString(initial.RequiredTotalWei, 10)
	balance, _ := new(big.Int).SetString(initial.BalanceWei, 10)
	if balance.Cmp(required) >= 0 {
		t.Fatal("fixture must start stuck")
	}
	f.approve = func(string) (zkapi.AddressFundingStatus, error) {
		s := wizardState("active")
		s.Amount = q.Amount
		return s, nil
	}
	if err := waitAndDeposit(context.Background(), f, initial, automaticDepositUI{&fundingWizardUI{}}, immediateWizardPoll); err != nil {
		t.Fatal(err)
	}
	want := uint64(1_434_998_921) // (balance - 2x reserve) in whole gwei
	if f.approveCalls != 1 || q.Amount != want {
		t.Fatal("stuck sweep did not shrink and approve", f.approveCalls, q.Amount, want)
	}
}

// Even the shrunk sweep must stay above the vault's minimum deposit; a
// draft that cannot fit above the floor keeps waiting instead of shrinking
// into a refused deposit.
func TestStuckSweepBelowVaultMinimumKeepsWaiting(t *testing.T) {
	f, q := belowFloorSweepFixture()
	initial := *q
	f.approve = func(string) (zkapi.AddressFundingStatus, error) {
		return zkapi.AddressFundingStatus{}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := waitAndDeposit(ctx, f, initial, automaticDepositUI{&fundingWizardUI{}}, immediateWizardPoll); err == nil {
		t.Fatal("expected the wait to run out")
	}
	if f.approveCalls != 0 || q.Amount != initial.Amount {
		t.Fatal("draft below the vault floor was resized or approved", f.approveCalls, q.Amount)
	}
}

func stuckSweepFixture() (*wizardFundingFixture, *zkapi.AddressPaymentQuote) {
	f := newWizardFixture()
	q := paymentTestQuote("deposit")
	q.Commitment = "0x1234"
	q.Nonce = 0
	q.Amount = 1_434_999_546
	q.BalanceWei = "1435000000000000000" // 1.435 ETH
	q.PrincipalWei = "1434999546000000000"
	// The live stuck view: the approval's minimum fee now exceeds what the
	// balance can cover above the sweep-sized principal.
	q.RequiredFeeWei = "530640793607"
	q.FeeReserveWei = "539192264474"
	q.FeeBufferWei = "8551470867" // reserve - required fee
	principal, _ := new(big.Int).SetString(q.PrincipalWei, 10)
	fee, _ := new(big.Int).SetString(q.RequiredFeeWei, 10)
	reserve, _ := new(big.Int).SetString(q.FeeReserveWei, 10)
	q.RequiredTotalWei = new(big.Int).Add(principal, fee).String()
	q.RecommendedTotalWei = new(big.Int).Add(principal, reserve).String()
	q.ExpiresAt = time.Now().Add(time.Hour).UnixMilli()
	q = wizardBalance(q, q.BalanceWei)
	current := q
	f.address = func() zkapi.AddressFundingStatus {
		s := wizardState("waiting_funds")
		s.TransactionHash = ""
		s.Amount = current.Amount
		return s
	}
	f.quote = func(_ int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		next := current
		next.Amount = amount
		p := new(big.Int).Mul(big.NewInt(int64(amount)), big.NewInt(1_000_000_000))
		next.PrincipalWei = p.String()
		next.RequiredTotalWei = new(big.Int).Add(p, fee).String()
		next.RecommendedTotalWei = new(big.Int).Add(p, reserve).String()
		next = wizardBalance(next, current.BalanceWei)
		current = next
		return next, nil
	}
	return f, &current
}

func belowFloorSweepFixture() (*wizardFundingFixture, *zkapi.AddressPaymentQuote) {
	f, q := stuckSweepFixture()
	// A 0.013 ETH balance with fees that price the draft out: the padded
	// sweep target lands below the vault minimum (12,300,000 gwei).
	q.Amount = 12_900_000
	q.BalanceWei = "13000000000000000"
	q.PrincipalWei = "12900000000000000"
	q.RequiredFeeWei = "200000000000000"
	q.FeeReserveWei = "400000000000000"
	q.FeeBufferWei = "200000000000000"
	principal, _ := new(big.Int).SetString(q.PrincipalWei, 10)
	fee, _ := new(big.Int).SetString(q.RequiredFeeWei, 10)
	reserve, _ := new(big.Int).SetString(q.FeeReserveWei, 10)
	q.RequiredTotalWei = new(big.Int).Add(principal, fee).String()
	q.RecommendedTotalWei = new(big.Int).Add(principal, reserve).String()
	*q = wizardBalance(*q, q.BalanceWei)
	current := *q
	f.quote = func(_ int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		next := current
		next.Amount = amount
		p := new(big.Int).Mul(big.NewInt(int64(amount)), big.NewInt(1_000_000_000))
		next.PrincipalWei = p.String()
		next.RequiredTotalWei = new(big.Int).Add(p, fee).String()
		next.RecommendedTotalWei = new(big.Int).Add(p, reserve).String()
		next = wizardBalance(next, current.BalanceWei)
		current = next
		return next, nil
	}
	return f, &current
}

// The shrink's own quote can save a new amount durably and then die through
// the tunnel before the wizard adopts it. The next failed poll must adopt
// the moved draft and keep going, not declare the deposit changed.
func TestWizardAdoptsInterruptedResize(t *testing.T) {
	f, q := stuckSweepFixture()
	initial := *q
	quote := f.quote
	f.quote = func(call int, amount, usd uint64) (zkapi.AddressPaymentQuote, error) {
		// Call 3: the poll for the old amount dies after the shrink already
		// saved the smaller amount; the daemon cannot even re-prepare it.
		if call == 3 && amount == initial.Amount {
			return zkapi.AddressPaymentQuote{}, errors.New("tunnel died before the response")
		}
		return quote(call, amount, usd)
	}
	f.approve = func(string) (zkapi.AddressFundingStatus, error) {
		s := wizardState("active")
		s.Amount = q.Amount
		return s, nil
	}
	if err := waitAndDeposit(context.Background(), f, initial, automaticDepositUI{&fundingWizardUI{}}, immediateWizardPoll); err != nil {
		t.Fatal(err)
	}
	want := uint64(1_434_998_921)
	if f.approveCalls != 1 || q.Amount != want {
		t.Fatal("moved draft not adopted and approved", f.approveCalls, q.Amount, want)
	}
}
