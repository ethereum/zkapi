package main

import (
	"context"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

type serveModelKey struct{}

// Automatic serve funding sizes an unsigned draft from the available balance,
// then approves only the resulting fixed deposit through the recovery-safe flow.
type automaticDepositUI struct{ setupPrompter }

func (p automaticDepositUI) Continue(ctx context.Context, question string) (bool, error) {
	if question != "Press Enter to continue with this deposit, or type cancel" {
		return false, errors.New("unexpected automatic deposit approval")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	p.Printf("serve: authorizing the displayed fixed deposit and affordable quoted network fees.\n")
	return true, nil
}

// Return principal in gwei, excluding the additional deposit fee reserve,
// and at least the vault's minimum deposit.
func recommendedDeposit(modelUnits uint64, feeWei string, minimum uint64) (uint64, error) {
	fee, ok := new(big.Int).SetString(feeWei, 10)
	if !ok || fee.Sign() < 0 || fee.BitLen() > 256 || modelUnits == 0 {
		return 0, errors.New("invalid deposit recommendation inputs")
	}
	gas := new(big.Int).Mul(fee, big.NewInt(10))
	gas.Add(gas, big.NewInt(999999999)).Quo(gas, big.NewInt(1000000000))
	model := new(big.Int).Mul(new(big.Int).SetUint64(modelUnits), big.NewInt(3))
	if model.Cmp(gas) > 0 {
		gas = model
	}
	if floor := new(big.Int).SetUint64(minimum); floor.Cmp(gas) > 0 {
		gas = floor
	}
	if !gas.IsUint64() || gas.Sign() == 0 || gas.Uint64() > 1_000_000_000_000 {
		return 0, errors.New("recommended deposit exceeds supported limit; stopped without approval")
	}
	return gas.Uint64(), nil
}

func ensureServeFunding(ctx context.Context, c config.Config, _, _ string, ui setupPrompter) error {
	transport, err := newRelayClient(c)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	wallet, err := zkapi.New(zkConfig(c, transport))
	if err != nil {
		return err
	}
	return retryFundingUntilReady(ctx, ui, func(ctx context.Context) error {
		return serveFunding(ctx, localGuidedFunding{c, wallet}, wallet, ui)
	})
}

// fundingRetryBase is the first delay between serve-funding attempts; it
// doubles up to 30s. A variable so tests can shorten it.
var fundingRetryBase = time.Second

// retryFundingUntilReady keeps the daemon alive through transient wallet,
// companion and transport failures. Only idempotent reads are retried here;
// lease issuance and signed sends keep their own recovery-safe journals.
func retryFundingUntilReady(ctx context.Context, ui setupPrompter, attempt func(context.Context) error) error {
	delay := fundingRetryBase
	for {
		err := attempt(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		if !transientFundingError(err) {
			return err
		}
		ui.Printf("Wallet/RPC is not ready; retrying in %s (saved state is unchanged).\n", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
}

func transientFundingCode(code string) bool {
	switch code {
	case "companion_unavailable", "upstream_error", "indexer_error", "key_verification_failed",
		"wallet_error", "serialization_error", "deposit_pending", "wallet_busy",
		"pending_settlement", "lease_session_conflict", "pending_request", "lease_pending":
		return true
	}
	return false
}

func transientFundingError(err error) bool {
	if err == nil {
		return false
	}
	if zkapi.IsTransientRPC(err) {
		return true
	}
	var remote *zkapi.Error
	if errors.As(err, &remote) {
		return transientFundingCode(remote.Code) || remote.Status >= 500
	}
	var managed *managementError
	if errors.As(err, &managed) {
		if transientFundingCode(managed.code) {
			return true
		}
		// Management errors may carry no code; their messages are locally
		// generated and safe to classify.
		msg := managed.message
		return strings.Contains(msg, "payment RPC unavailable") ||
			strings.Contains(msg, "wallet is busy") ||
			strings.Contains(msg, "pending lease") ||
			strings.Contains(msg, "pending settlement") ||
			strings.Contains(msg, "companion_unavailable") ||
			strings.Contains(msg, "could not be reached or timed out") ||
			strings.Contains(msg, "wallet companion hit an internal") ||
			strings.Contains(msg, "wallet companion's")
	}
	return false
}

// fundingReadDelays mirror the client's RPC retry budget, but deeper: the
// wallet companion reads the chain and the OA billing API through the same
// privacy transport, and a congested relay can stay down for minutes. A
// funding boot that would otherwise die on its first failed read now waits
// through the congestion; no saved state changes while retrying.
var fundingReadDelays = []time.Duration{time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second, 90 * time.Second, 120 * time.Second}

// retryFundingRead repeats a read-only funding step that did not answer.
// It never retries an approval or a send; those keep their own
// recovery-safe journal.
func retryFundingRead[T any](ctx context.Context, ui setupPrompter, what string, read func() (T, error)) (T, error) {
	var zero T
	for attempt := 0; ; attempt++ {
		value, err := read()
		if err == nil {
			return value, nil
		}
		if ctx.Err() != nil || attempt == len(fundingReadDelays) {
			return zero, err
		}
		if attempt == 0 {
			ui.Printf("%s did not answer; retrying without changing any saved state.\n", what)
		}
		select {
		case <-ctx.Done():
			return zero, err
		case <-time.After(fundingReadDelays[attempt]):
		}
	}
}

type fundingBudgetSource interface {
	ModelRequestBudget(context.Context, string) (uint64, error)
	NativeUSDQuote(context.Context) (zkapi.NativeUSDQuote, error)
	MinimumDeposit() (uint64, error)
}

func serveFunding(ctx context.Context, service guidedFundingService, wallet fundingBudgetSource, ui setupPrompter) error {
	var recover func(context.Context) error
	if r, ok := wallet.(interface{ RecoverPendingLease(context.Context) error }); ok {
		recover = r.RecoverPendingLease
	}
	ready, err := waitSetupWallet(ctx, service, ui, waitFundingPoll, recover)
	if err != nil {
		return err
	}
	if ready.WithdrawalPending {
		return errors.New("withdrawal is reserved; run zkapi-clientd withdraw to resume")
	}
	if ready.HasNote {
		return configuredWalletReady(ctx, service, ui)
	}
	state, err := service.Address(ctx)
	if err != nil {
		return err
	}
	if state.BillingAsset != "native_eth" {
		return errors.New("automatic funding requires native ETH")
	}
	ui.Printf("No open private note. Funding address on %s: %s\n", fundingNetwork(state.ChainID), state.Address)
	switch state.Phase {
	case "deposit_pending", "confirming":
		if err := finishGuidedDeposit(ctx, service, state, ui, waitFundingPoll); err != nil {
			return err
		}
		return configuredWalletReady(ctx, service, ui)
	case "ready", "waiting_funds":
		if state.TransactionHash != "" {
			return errors.New("saved deposit transaction requires recovery; no new deposit authorized")
		}
	default:
		return errors.New("saved funding requires recovery; refusing to replace it")
	}
	if err := showSetupEscapePayoutCredits(ctx, service, state, ui); err != nil {
		return err
	}
	var quote zkapi.AddressPaymentQuote
	if state.Amount != 0 {
		ui.Printf("Resuming unsigned deposit threshold: %s ETH; available funds above it will also be deposited.\n", fundingUnits(strconv.FormatUint(state.Amount, 10), 9))
		quote, err = retryFundingRead(ctx, ui, "The funding quote", func() (zkapi.AddressPaymentQuote, error) { return service.Quote(ctx, state.Amount, 0) })
	} else {
		model, _ := ctx.Value(serveModelKey{}).(string)
		// No application model exists yet. Use the largest supported reviewed tier.
		budget := uint64(6_000_000)
		if model != "" {
			budget, err = retryFundingRead(ctx, ui, "The model budget", func() (uint64, error) { return wallet.ModelRequestBudget(ctx, model) })
			if err != nil {
				return err
			}
		} else {
			ui.Printf("No --model selected; using conservative $6 per-query cap.\n")
		}
		price, e := retryFundingRead(ctx, ui, "The ETH price quote", func() (zkapi.NativeUSDQuote, error) { return wallet.NativeUSDQuote(ctx) })
		if e != nil {
			return e
		}
		units, e := price.GweiForUSD(budget)
		if e != nil {
			return e
		}
		// The vault refuses deposits below its minimum (min_deposit_units).
		minimum, e := retryFundingRead(ctx, ui, "The vault's minimum deposit", func() (uint64, error) { return wallet.MinimumDeposit() })
		if e != nil {
			return e
		}
		// The first unsigned quote supplies the live gas estimate. No signing occurs.
		quote, err = retryFundingRead(ctx, ui, "The funding quote", func() (zkapi.AddressPaymentQuote, error) { return service.Quote(ctx, max(units, minimum), 0) })
		if err != nil {
			return err
		}
		amount, e := recommendedDeposit(units, quote.ExpectedFeeWei, minimum)
		if e != nil {
			return e
		}
		quote, err = retryFundingRead(ctx, ui, "The funding quote", func() (zkapi.AddressPaymentQuote, error) { return service.Quote(ctx, amount, 0) })
		if err == nil && quote.Amount != amount {
			return errors.New("quote changed recommended principal; stopped without approval")
		}
		if err == nil {
			ui.Printf("Recommended minimum: max(3 × $%s query cap converted at the current ETH price, 10 × estimated deposit gas, the vault's minimum deposit). Minimum spending balance: %s ETH; network fees are extra.\n", setupUSD(budget), fundingUnits(quote.PrincipalWei, 18))
		}
	}
	if err != nil {
		return err
	}
	if quote.Amount == 0 || quote.Address != state.Address || quote.ChainID != state.ChainID || quote.DeploymentID != state.DeploymentID || (state.Amount != 0 && quote.Amount != state.Amount) {
		return errors.New("deposit quote changed wallet or saved amount")
	}
	ui.Printf("serve will deposit the available ETH minus the quoted network fee allowance once funded. Ctrl+C stops waiting and preserves recovery records.\n")
	if err := waitAndDeposit(ctx, service, quote, automaticDepositUI{ui}, waitFundingPoll); err != nil {
		return err
	}
	return configuredWalletReady(ctx, service, ui)
}
