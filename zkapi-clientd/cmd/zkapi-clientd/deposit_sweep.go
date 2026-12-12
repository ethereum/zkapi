package main

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

// Whole gwei are the note's smallest unit. Leave twice the maximum quoted
// fee allowance public, not just the optimistic estimated fee: the public
// RPC answers from rotating nodes whose fee views disagree (one applies the
// priority-fee floor to the minimum fee, another does not), so the fee the
// approval demands can approach the whole quoted reserve. Sizing against
// double the reserve leaves one reserve as margin between this sizing and
// the approval's own fee check; the margin is dust that stays in the
// receiving wallet, never spent.
func sweepDepositAmount(q zkapi.AddressPaymentQuote) (uint64, error) {
	balance, ok := new(big.Int).SetString(q.BalanceWei, 10)
	reserve, valid := new(big.Int).SetString(q.FeeReserveWei, 10)
	if !ok || !valid || balance.Sign() < 0 || reserve.Sign() < 0 || balance.BitLen() > 256 || reserve.BitLen() > 256 {
		return 0, errors.New("invalid sweep quote quantities")
	}
	available := new(big.Int).Sub(balance, new(big.Int).Lsh(reserve, 1))
	if available.Sign() <= 0 {
		return 0, nil
	}
	available.Quo(available, big.NewInt(1_000_000_000))
	if !available.IsUint64() || available.Uint64() > 1_000_000_000_000 {
		return 0, errors.New("available deposit exceeds 1000 ETH limit; use an explicit deposit amount")
	}
	return available.Uint64(), nil
}

// Resize only definitely unsigned drafts. The owner endpoint independently
// rejects pending/signed transactions and mismatched wallet state. Every new
// principal is re-simulated because it changes the commitment/calldata and gas.
//
// The public RPC answers from rotating nodes whose fee views differ by small
// amounts, so consecutive sizing quotes legitimately disagree. An unattended
// boot must not die over that: it pauses between attempts and keeps shrinking
// monotonically (never chasing fees upward) until two consecutive quotes
// agree. The saved quote's own ceiling still guards the eventual approval.
//
// floor is the smallest principal the vault accepts (0: keep the quote's own
// amount as the floor, so fresh sizing only ever grows). The stuck-resume
// path passes the vault minimum so a saved draft that no longer fits under
// risen fees can shrink below its saved amount instead of waiting forever.
func maximizeUnsignedDeposit(ctx context.Context, service guidedFundingService, q zkapi.AddressPaymentQuote, floor uint64) (zkapi.AddressPaymentQuote, error) {
	if !sameSetupDeposit(q, q) {
		return q, errors.New("cannot resize a recovery transaction")
	}
	minimum := q.Amount
	if floor != 0 && floor < minimum {
		minimum = floor
	}
	target, err := sweepDepositAmount(q)
	if err != nil {
		return q, err
	}
	// Do not reduce the initial minimum. The ordinary flow may already afford
	// the required fee even if the optional maximum allowance is not covered.
	if target <= minimum {
		return q, nil
	}
	original := q
	for attempt := 0; attempt < 12; attempt++ {
		if err := ctx.Err(); err != nil {
			return q, err
		}
		state, err := service.Address(ctx)
		if err != nil {
			return q, err
		}
		if !sameSetupFunding(state, q) || state.TransactionHash != "" || (state.Phase != "ready" && state.Phase != "waiting_funds") {
			return q, errors.New("saved deposit advanced or changed; restart serve to recover it without resizing")
		}
		next, err := service.Quote(ctx, target, 0)
		if err != nil {
			return q, err
		}
		if !sameSetupDeposit(next, next) || next.Amount != target || next.ChainID != original.ChainID || next.DeploymentID != original.DeploymentID || !strings.EqualFold(next.Address, original.Address) || !strings.EqualFold(next.Contract, original.Contract) || next.Nonce != original.Nonce {
			return q, errors.New("resized quote changed the wallet or transaction nonce; stopped without approval")
		}
		if _, err := paymentRequestURI(next); err != nil {
			return q, err
		}
		affordable, err := sweepDepositAmount(next)
		if err != nil {
			return q, err
		}
		if affordable >= target {
			return next, nil
		}
		if affordable < minimum {
			return q, errors.New("balance or fees changed while sizing the deposit; restart serve to review the saved unsigned amount")
		}
		// Only shrink on retries; do not chase falling gas prices indefinitely.
		q = next
		target = affordable
		// Give the rotating RPC nodes a beat to agree before the next quote.
		select {
		case <-ctx.Done():
			return q, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return q, errors.New("network fees changed repeatedly while sizing deposit; no approval sent; restart serve to recover the unsigned draft")
}

// shrinkUnsignedDepositToFit re-sizes an unsigned draft that no longer fits
// under the live fees down to what still fits, floored at the vault's
// minimum deposit. It is the unattended recovery for a saved sweep whose
// fee view rose between sizing and approval: wait for a balance that will
// never grow, or shrink and send.
func shrinkUnsignedDepositToFit(ctx context.Context, service guidedFundingService, q zkapi.AddressPaymentQuote) (zkapi.AddressPaymentQuote, error) {
	floor, err := service.MinimumDeposit(ctx)
	if err != nil {
		return q, err
	}
	return maximizeUnsignedDeposit(ctx, service, q, floor)
}
