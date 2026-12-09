package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

// withdrawLeftoverKey carries the leftover (wei) at the deposit address that
// the withdrawal card lists. One Enter on that card covers both legs: the
// leftover is sent after the private withdrawal, its fee paid out of it.
type withdrawLeftoverKey struct{}

// leftoverWorthListing is the least leftover the card lists and sends; less
// than this cannot pay for its own transfer.
var leftoverWorthListing = big.NewInt(100_000_000_000)

// Complete both legs under one temporary runtime. The withdrawal card lists
// the leftover, so its Enter also approves sending it: the leftover's quote
// is approved without a second question while its fee stays within twice the
// quoted reserve (it can only ever come out of the leftover itself). A
// leftover the card did not list, or a fee beyond that, is shown and asked.
func withdrawWithRemainder(ctx context.Context, c config.Config, ui setupPrompter) error {
	listed := false
	var before zkapi.AddressReturnStatus
	if requestManagementJSON(ctx, c, http.MethodGet, "/admin/return", nil, &before) == nil {
		if value, ok := new(big.Int).SetString(before.ETHBalance, 10); ok && value.Cmp(leftoverWorthListing) >= 0 {
			ctx = context.WithValue(ctx, withdrawLeftoverKey{}, value.String())
			listed = true
		}
	}
	if err := runGuidedWithdrawal(ctx, c, ui); err != nil {
		return err
	}
	closed, err := requestWithdrawal(ctx, c, http.MethodGet, nil)
	if err != nil {
		return err
	}
	if closed.Phase == "no_note" {
		ui.Printf("No saved private withdrawal destination. Use zkapi-clientd withdraw --public to return public ETH.\n")
		return nil
	}
	if closed.Phase != "complete" {
		return errors.New("private withdrawal has not completed; public fee funds were not swept")
	}
	if closed.PayoutCredited || closed.PaymasterCredited || closed.FundsWaitingInTransit {
		return errors.New("private payout still needs collection; public fee funds were not swept; recover with withdraw --claim, --claim-credit, --collect or --sweep as appropriate")
	}
	destination, err := zkapi.NormalizeWithdrawalDestination(closed.Destination)
	if err != nil {
		return err
	}
	var state zkapi.AddressReturnStatus
	if err := requestManagementJSON(ctx, c, http.MethodGet, "/admin/return", nil, &state); err != nil {
		return err
	}
	action, err := remainderAction(closed, state)
	if err != nil {
		return err
	}
	switch action {
	case "done":
		ui.Printf("Public return already completed; no duplicate sweep. Any later funds or fee dust can be returned with zkapi-clientd withdraw --public.\n")
		return nil
	case "empty":
		if closed.FeePayer == "payout" {
			ui.Printf("No public ETH remains to return: the network fee was paid from the payout, and this wallet holds no ETH.\n")
			return nil
		}
		ui.Printf("No public ETH remains to return.\n")
		return nil
	case "resume":
		ui.Printf("Resuming the saved public ETH return to the withdrawal destination.\n")
		return runPublicReturn(ctx, c, []string{"--resume"}, setupUIWriter{ui})
	}
	quote, err := requestPaymentQuote(ctx, c, http.MethodPost, "/admin/return/quote", "return", map[string]string{"destination": destination, "amount_wei": ""})
	if returnBelowFee(err) {
		// Dust that cannot pay its own transfer is not a failure of the
		// withdrawal: nothing was signed, and later funds can join it.
		ui.Printf("The private withdrawal is complete. The remaining public ETH (%s ETH) does not cover the network fee of returning it, so nothing was sent; return it later with %s.\n", fundingUnits(state.ETHBalance, 18), publicReturnCommand)
		return nil
	}
	if err != nil {
		return fmt.Errorf("private withdrawal completed; public return could not be quoted; retry %s: %w", publicReturnCommand, err)
	}
	if !strings.EqualFold(quote.Destination, destination) || !strings.EqualFold(quote.Address, closed.Address) || quote.ChainID != closed.ChainID {
		return errors.New("public return quote changed wallet or destination; stopped without approval")
	}
	if listed {
		fresh, review, err := approvePublicReturn(ctx, c, ui, destination, quote)
		if returnBelowFee(err) {
			ui.Printf("The leftover no longer covers the network fee of sending it, so nothing was sent; return it later with %s.\n", publicReturnCommand)
			return nil
		}
		if err != nil || !review {
			return err
		}
		quote = fresh
	}
	for {
		printLeftoverReceipt(ui, closed, quote, destination)
		ok, err := ui.Continue(ctx, "Press Enter to send it to your wallet too, or type no to keep it")
		if err != nil {
			return err
		}
		if !ok {
			ui.Printf("Left it there. Return it any time with %s.\n", publicReturnCommand)
			return nil
		}
		fresh, review, err := approvePublicReturn(ctx, c, ui, destination, quote)
		if returnBelowFee(err) {
			ui.Printf("The leftover no longer covers the network fee of sending it, so nothing was sent; return it later with %s.\n", publicReturnCommand)
			return nil
		}
		if err != nil || !review {
			return err
		}
		quote = fresh
	}
}

// returnBelowFee reports the daemon's refusal of a sweep whose balance does
// not exceed its maximum network fee (its "send more ETH" refusal).
func returnBelowFee(err error) bool {
	var failed *managementError
	return errors.As(err, &failed) && strings.Contains(failed.message, "send more ETH to the payment address for Ethereum network fees")
}

func remainderAction(closed zkapi.AddressWithdrawalStatus, state zkapi.AddressReturnStatus) (string, error) {
	if closed.Phase != "complete" || closed.PayoutCredited || closed.PaymasterCredited || closed.FundsWaitingInTransit || !strings.EqualFold(closed.Address, state.Address) || closed.ChainID != state.ChainID || !fundingBalance(state.ETHBalance) {
		return "", errors.New("public return status does not match completed withdrawal")
	}
	if state.Phase == "return_pending" || state.Phase == "confirming" || state.Phase == "complete" {
		if !strings.EqualFold(state.Destination, closed.Destination) {
			return "", errors.New("a saved public return uses another destination; recover it with withdraw --public")
		}
		if state.Phase == "complete" {
			return "done", nil
		}
		return "resume", nil
	}
	if state.Phase != "ready" && state.Phase != "quoted" {
		return "", errors.New("public return needs explicit recovery with withdraw --public")
	}
	if state.ETHBalance == "0" {
		return "empty", nil
	}
	return "quote", nil
}

// shortAddress keeps an address recognisable in a sentence: 0x870b…F1F3.
func shortAddress(address string) string {
	if len(address) <= 12 {
		return address
	}
	return address[:6] + "…" + address[len(address)-4:]
}

// printLeftoverReceipt shows where the user's ETH is after the private
// withdrawal: what reached their wallet, and the setup leftover still at the
// deposit address. Only exact figures; the original payment total is not
// shown because deposit fees and inference spending are not known here.
func printLeftoverReceipt(ui setupPrompter, closed zkapi.AddressWithdrawalStatus, quote zkapi.AddressPaymentQuote, destination string) {
	sent := closed.ReceivedWei
	if sent == "" {
		sent = gweiToWei(closed.Amount)
	}
	amounts := alignedETH(shortETH(sent, false), shortETH(quote.BalanceWei, false))
	rows := [][2]string{
		{amounts[0] + " ETH", "private balance        ✓ sent to " + shortAddress(destination)},
		{amounts[1] + " ETH", "left over from setup   not sent yet"},
	}
	width := 0
	for _, row := range rows {
		width = max(width, len(row[0]))
	}
	ui.Printf("\nYour ETH\n")
	for _, row := range rows {
		ui.Printf("  %*s   %s\n", width, row[0], row[1])
	}
	ui.Printf("%s\n", "The leftover is what your setup payment didn't need. Sending it costs at most "+feeETH(returnFeeCapWei(quote))+" ETH in network fees.")
}

// alignedETH pads short ETH figures to the same number of decimals, so a
// column of amounts lines up: 0.0121000 above 0.0078994.
func alignedETH(values ...string) []string {
	decimals := 0
	for _, value := range values {
		if _, fraction, ok := strings.Cut(value, "."); ok {
			decimals = max(decimals, len(fraction))
		}
	}
	out := make([]string, len(values))
	for i, value := range values {
		whole, fraction, _ := strings.Cut(value, ".")
		if decimals == 0 {
			out[i] = whole
			continue
		}
		out[i] = whole + "." + fraction + strings.Repeat("0", decimals-len(fraction))
	}
	return out
}
