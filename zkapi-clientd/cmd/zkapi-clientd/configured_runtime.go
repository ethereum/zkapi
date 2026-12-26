package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

func configurationRequired(err error) error {
	return fmt.Errorf("%w. Run zkapi-clientd config --setup to review and complete configuration (use the same --config-dir if set)", err)
}

func configuredRuntime(expected config.Config) startRuntime {
	return startRuntime{
		testnet: prepareSepoliaAccess,
		probe:   probeSetupService, companion: checkSetupCompanion,
		serve: func(ctx context.Context, dir string, c config.Config, out io.Writer) error {
			return serveSnapshot(ctx, dir, c, expected, out)
		},
		fund:     runGuidedFunding,
		interval: 500 * time.Millisecond, timeout: 90 * time.Second,
	}
}

// Serve opens a missing note through the authenticated funding flow, then stays running.
// A reserved withdrawal or uncertain transaction is never replaced.
func runConfiguredServe(ctx context.Context, dir string, c, expected config.Config, out io.Writer) error {
	ctx = context.WithValue(ctx, coverServeKey{}, true)
	createInferenceGate(dir)
	defer clearInferenceGate(dir)
	ui := &noninteractiveSetup{out: out}
	runtime := configuredRuntime(expected)
	runtime.testnet = checkSepoliaAccess
	runtime.fund = ensureServeFunding
	err := guidedStart(ctx, dir, startOptions{prepared: &c, checkOnly: true}, ui, out, runtime)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		if errors.Is(err, zkapi.ErrSepoliaUnreachable) {
			return err
		}
		return configurationRequired(err)
	}
	return nil
}

type noninteractiveSetup struct{ out io.Writer }

func (p *noninteractiveSetup) Ask(context.Context, string, string) (string, error) {
	return "", errors.New("configuration needs interactive input; run zkapi-clientd config --setup")
}
func (p *noninteractiveSetup) Confirm(context.Context, string) (bool, error) {
	return false, errors.New("funding needs your approval; run zkapi-clientd config --setup")
}
func (p *noninteractiveSetup) Continue(context.Context, string) (bool, error) {
	return false, errors.New("funding needs your approval; run zkapi-clientd config --setup")
}
func (p *noninteractiveSetup) Printf(format string, args ...any) {
	fmt.Fprintf(p.out, format, args...)
}

type setupUIWriter struct{ ui setupPrompter }

func (w setupUIWriter) Write(p []byte) (int, error) {
	w.ui.Printf("%s", p)
	return len(p), nil
}

func checkConfiguredZKAPI(ctx context.Context, c config.Config, _, _ string, ui setupPrompter) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := newRelayClient(c)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	wallet, err := zkapi.New(zkConfig(c, client))
	if err != nil {
		return err
	}
	return configuredWalletReady(ctx, localGuidedFunding{c, wallet}, ui)
}

// Deliberately does not call Address, Quote, Approve, Resume, or Withdrawal:
// even generating an unused local signing address belongs in config.
func configuredWalletReady(ctx context.Context, service guidedFundingService, ui setupPrompter) error {
	state, err := service.Readiness(ctx)
	if err != nil {
		return err
	}
	if state.WithdrawalPending {
		return errors.New("a private withdrawal is reserved; complete wallet recovery")
	}
	if !state.HasNote {
		return errors.New("the zkAPI wallet has no private balance; configure funding")
	}
	if state.PendingRequest {
		ui.Printf("A previous inference is settling; new requests will wait automatically.\n")
		return nil
	}
	return checkSetupBalance(state, ui)
}

// Config owns a temporary runtime only for the selected wallet operation. It
// returns after readiness/recovery, leaving a foreign compatible service alone.
func runConfigAction(ctx context.Context, dir string, c config.Config, action string, ui setupPrompter, out io.Writer) error {
	return runConfigActionWithUSD(ctx, dir, c, action, "", ui, out)
}

func runConfigActionWithUSD(ctx context.Context, dir string, c config.Config, action, usd string, ui setupPrompter, out io.Writer) error {
	if action == "password" {
		if c.ZKAPI.Network != "sepolia" {
			return errors.New("password configuration applies only to Sepolia zkAPI")
		}
		if err := changeSepoliaAccess(ctx, dir, c, ui); err != nil {
			return err
		}
		ui.Printf("Sepolia password saved. Restart any running daemon to use it. Run zkapi-clientd config --setup to check readiness.\n")
		return nil
	}
	runtime := configuredRuntime(c)
	switch action {
	case "setup":
	case "withdraw", "return":
		runtime.fund = func(ctx context.Context, c config.Config, _, _ string, ui setupPrompter) error {
			return configurePayment(ctx, c, action, ui)
		}
	case "repair":
		runtime.fund = func(ctx context.Context, c config.Config, _, _ string, ui setupPrompter) error {
			return runGuidedRepair(ctx, c, ui)
		}
	case "status":
		runtime.fund = checkConfiguredZKAPI
	default:
		return errors.New("unknown configuration action")
	}
	err := guidedStart(ctx, dir, startOptions{prepared: &c, setupOnly: true, quietStartup: action == "withdraw" || action == "return", usd: usd}, ui, out, runtime)
	if err != nil {
		return err
	}
	if action == "setup" || action == "status" {
		ui.Printf("\nConfiguration ready.\n")
		showClientConnection(c, ui)
		ui.Printf("Next: run zkapi-clientd chat to send your first message, or zkapi-clientd serve to serve other apps.\n")
		showCustomProfileHint(dir, ui)
	} else if action == "repair" {
		ui.Printf("\nWallet operation complete. Run zkapi-clientd config --setup to check readiness before serving.\n")
	}
	return nil
}

func configurePayment(ctx context.Context, c config.Config, action string, ui setupPrompter) error {
	if action == "withdraw" {
		return withdrawWithRemainder(ctx, c, ui)
	}
	out := setupUIWriter{ui}
	var selectedDestination, selectedAmount string
	var state zkapi.AddressReturnStatus
	if err := requestManagementJSON(ctx, c, http.MethodGet, "/admin/return", nil, &state); err != nil {
		return err
	}
	if state.Phase == "return_pending" || state.Phase == "confirming" {
		ui.Printf("Resuming the saved signed public ETH return.\n")
		return runPublicReturn(ctx, c, []string{"--resume"}, out)
	}
	if fundingBalance(state.ETHBalance) && state.ETHBalance != "0" {
		ui.Printf("%s ETH is at your deposit address (%s), where you sent ETH during setup.\n", shortETH(state.ETHBalance, false), shortAddress(state.Address))
	}
	// Same questions and card as the private withdrawal: where to, then one
	// approval. The guided return always sends everything after the fee; a
	// partial amount stays available through withdraw --public --to --amount.
	ui.Printf("Where should your ETH go? Paste your wallet address.\n")
	destination, err := ui.Ask(ctx, "Your wallet address", "")
	if err != nil {
		return err
	}
	selectedDestination = destination
	args := []string{"--to", destination}
	if err := runPublicReturn(ctx, c, args, out); err != nil {
		return err
	}
	path, kind := "/admin/return/quote", "return"
	quote, err := requestPaymentQuote(ctx, c, http.MethodGet, path, kind, nil)
	if err != nil {
		return err
	}
	if !strings.EqualFold(quote.Destination, selectedDestination) || (selectedAmount != "" && quote.PrincipalWei != selectedAmount) {
		return errors.New("the saved payment quote changed your selected destination, note, or amount; no transaction authorized")
	}
	// Display the very quote whose ID is authorized, even if an earlier quote
	// was replaced concurrently. Approval endpoints re-check its exact binding.
	for {
		printPublicReturnCard(ui, quote)
		approved, err := ui.Continue(ctx, "Press Enter to withdraw, or type cancel")
		if err != nil {
			return err
		}
		if !approved {
			return errors.New("nothing was sent; the ETH stays at your deposit address")
		}
		fresh, review, err := approvePublicReturn(ctx, c, ui, selectedDestination, quote)
		if err != nil || !review {
			return err
		}
		quote = fresh
	}
}

func printPublicReturnCard(ui setupPrompter, q zkapi.AddressPaymentQuote) {
	printCardTitle(ui, "Withdraw "+shortETH(q.BalanceWei, false)+" ETH from your deposit address")
	printCardRow(ui, "To", q.Destination)
	printCardRow(ui, "Network", fundingNetwork(q.ChainID))
	printCardRow(ui, "You receive", "at least "+shortETH(returnFloorWei(q), false)+" ETH")
	printCardRow(ui, "Network fee", "at most "+feeETH(returnFeeCapWei(q))+" ETH, paid out of what you withdraw")
}

// returnFeeCapWei is the maximum network fee shown for a public return:
// twice the quote's reserve, rounded up to two significant digits. Ethereum
// fees move between the quote and the Enter press, and the quote expires in
// seconds, so a fresh quote is approved without asking again whenever its
// reserve stays within this shown cap (and what arrives stays at or above
// returnFloorWei). Only a rise beyond it asks again.
func returnFeeCapWei(q zkapi.AddressPaymentQuote) string {
	reserve, ok := new(big.Int).SetString(q.FeeReserveWei, 10)
	if !ok || reserve.Sign() <= 0 {
		return q.FeeReserveWei
	}
	return displayedTopUpWei(new(big.Int).Lsh(reserve, 1).String())
}

// returnFloorWei is the least a sweep delivers under the shown fee cap.
func returnFloorWei(q zkapi.AddressPaymentQuote) string {
	balance, okBalance := new(big.Int).SetString(q.BalanceWei, 10)
	limit, okCap := new(big.Int).SetString(returnFeeCapWei(q), 10)
	if !okBalance || !okCap {
		return q.PrincipalWei
	}
	floor := new(big.Int).Sub(balance, limit)
	if floor.Sign() < 0 {
		floor.SetInt64(0)
	}
	return floor.String()
}

// approvePublicReturn sends the return the user just agreed to. A return
// quote lasts only seconds (it pins the current Ethereum fees), so the one on
// screen has often expired by the time Enter is pressed: take a fresh quote
// and approve it without asking again when its maximum fee is within the cap
// shown (returnFeeCapWei, so what arrives is no less than shown). A fee above
// that cap returns review=true so the caller shows the new card. A fee reading that fails
// with nothing sent is retried twice.
func approvePublicReturn(ctx context.Context, c config.Config, ui setupPrompter, destination string, shown zkapi.AddressPaymentQuote) (zkapi.AddressPaymentQuote, bool, error) {
	for attempt := 1; ; attempt++ {
		fresh, err := requestPaymentQuote(ctx, c, http.MethodPost, "/admin/return/quote", "return", map[string]string{"destination": destination, "amount_wei": ""})
		if err == nil {
			if !strings.EqualFold(fresh.Destination, destination) || !strings.EqualFold(fresh.Address, shown.Address) || fresh.ChainID != shown.ChainID {
				return fresh, false, errors.New("the return changed wallet or destination; nothing was sent")
			}
			if weiAbove(fresh.FeeReserveWei, returnFeeCapWei(shown)) {
				ui.Printf("Ethereum fees rose since this was shown, so please check the new numbers.\n")
				return fresh, true, nil
			}
			err = runPublicReturn(ctx, c, []string{"--approve", fresh.ID}, setupUIWriter{ui})
			if err == nil {
				return fresh, false, nil
			}
		}
		if ctx.Err() != nil || attempt >= 3 || !strings.Contains(err.Error(), "no transaction was sent") {
			return fresh, false, err
		}
		ui.Printf("Couldn't read Ethereum fees just now; nothing was sent. Trying again in a few seconds...\n")
		if err := waitFundingPoll(ctx); err != nil {
			return fresh, false, err
		}
	}
}

func weiAbove(a, b string) bool {
	x, okA := new(big.Int).SetString(a, 10)
	y, okB := new(big.Int).SetString(b, 10)
	return !okA || !okB || x.Cmp(y) > 0
}
