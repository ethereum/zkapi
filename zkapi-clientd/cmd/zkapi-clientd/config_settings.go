package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/cover"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/shadenet"
)

const settingsHelp = `Saved settings (stop serve before edits; no setup or payment):
  config --vault-protocol legacy|concession|default  (use alone)
  config --model MODEL | --clear-model
  config --web-search=true|false  (default: true)
  config --cover-urls 'https://permitted.example/resource'
         [--cover-rate 5] [--cover-concurrency 4]
  config --clear-cover
  config --billing-mode metered|ticket  (default: metered; ticket buys one
         fixed-price ticket per request, settled when bought, so requests
         run concurrently; see docs/CLI_ZKAPI.md)
  config                   Pretty-printed saved config (credentials redacted)
  config --setup           Explicit wallet setup/funding
These edits can include --relay-url, --key-reuse-window-seconds,
--listen and --require-api-key. Vault changes are a separate operation.
The former set-* commands have been removed.
`

// Options configure accepts with --setup: the profile options it applies before
// preparing the wallet, the deposit amount and its own selectors.
var setupFlags = map[string]bool{
	"setup": true, "usd": true, "edit": true, "menu": true, "api-key": true, "status": true,
	"network": true, "listen": true, "relay-url": true, "zkapi-binary": true, "proof-setup-dir": true,
	"exit-rpc-url": true, "bundler-url": true, "withdrawal-fees": true,
	"key-reuse-window-seconds": true, "require-api-key": true, "web-search": true,
}

// configFlagNames returns the flag names in args, stopping at "--". Values
// never start with "-" in these commands, so a bare word is a flag value.
func configFlagNames(args []string) map[string]bool {
	names := map[string]bool{}
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		names[strings.SplitN(strings.TrimLeft(arg, "-"), "=", 2)[0]] = true
	}
	return names
}

func sortedFlagNames(names map[string]bool) []string {
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	return sorted
}

// Handle profile-only settings before protocol dispatch. The same editor serves
// both engines, even if a protocol artifact is absent; it never starts a wallet.
// Vault preference keeps its existing separately locked storage, so old profiles
// need no migration. Do not pretend two file writes are an atomic transaction.
func runConfigSettings(dir string, args []string, out io.Writer) (bool, error) {
	if len(args) == 0 {
		return true, printSavedConfig(dir, out)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(out, settingsHelp)
		_, err := parseConfigureOptions([]string{"--help"}, out)
		if errors.Is(err, flag.ErrHelp) {
			err = nil
		}
		return true, err
	}
	// Wallet setup is explicit. --setup (with its --usd amount) and the
	// interactive selectors belong to configure, which accepts the network,
	// listener, transport and companion options beside them; it then rejects
	// mixed selectors itself. A settings-only edit never prepares or funds.
	names := configFlagNames(args)
	if names["setup"] || names["usd"] || names["edit"] || names["menu"] || names["api-key"] {
		for _, name := range sortedFlagNames(names) {
			if !setupFlags[name] {
				return true, fmt.Errorf("--%s is a saved setting, not a wallet setup option; save it with config --%s first, then run config --setup; nothing saved", name, name)
			}
		}
		if names["usd"] && !names["setup"] && len(names) > 1 {
			return true, errors.New("--usd is the new-deposit amount for wallet setup; add --setup to prepare and fund, or omit --usd to save settings only; nothing saved")
		}
		return false, nil
	}
	selected := false
	for _, arg := range args {
		name := strings.SplitN(strings.TrimLeft(arg, "-"), "=", 2)[0]
		switch name {
		case "web-search", "network", "zkapi-binary", "proof-setup-dir", "exit-rpc-url", "bundler-url", "withdrawal-fees", "relay-url", "shadenet-token", "listen", "require-api-key", "key-reuse-window-seconds", "billing-mode", "status", "vault-protocol", "model", "clear-model", "cover-urls", "cover-rate", "cover-concurrency", "clear-cover":
			selected = true
		}
	}
	if !selected {
		return false, nil
	}
	f := flag.NewFlagSet("config", flag.ContinueOnError)
	f.SetOutput(out)
	protocol := f.String("vault-protocol", "", "saved vault stack; use alone")
	status := f.Bool("status", false, "show all saved settings")
	model := f.String("model", "", "default target model")
	clearModel := f.Bool("clear-model", false, "clear default model")
	urls := f.String("cover-urls", "", "permitted HTTPS destinations separated by spaces")
	rate := f.Float64("cover-rate", cover.DefaultRate, "mean cover arrivals per second")
	concurrency := f.Int("cover-concurrency", cover.DefaultConcurrency, "cover worker limit")
	clearCover := f.Bool("clear-cover", false, "disable cover")
	relay := f.String("relay-url", "", "saved routing endpoint")
	shadenetToken := f.String("shadenet-token", "", "token of the local shadenet proxy; required with --relay-url shadenet://IP:PORT ('none' clears it)")
	reuse := f.Int("key-reuse-window-seconds", config.DefaultKeyReuseWindowSeconds, "key reuse window")
	billing := f.String("billing-mode", "metered", "metered (settle each key from usage) or ticket (fixed-price tickets, concurrent requests)")
	listen := f.String("listen", "", "local listener")
	requireKey := f.Bool("require-api-key", false, "require local inference key")
	webSearch := f.Bool("web-search", true, "automatically enable OpenRouter web search (search charges apply)")
	oldFields := map[string]*string{}
	for _, name := range []string{"network", "zkapi-binary", "proof-setup-dir", "exit-rpc-url", "bundler-url", "withdrawal-fees"} {
		oldFields[name] = f.String(name, "", "saved "+name+" setting")
	}
	if err := f.Parse(args); err != nil {
		return true, err
	}
	if f.NArg() != 0 {
		return true, errors.New("unexpected config arguments")
	}
	seen := map[string]bool{}
	f.Visit(func(v *flag.Flag) { seen[v.Name] = true })
	if seen["status"] || seen["vault-protocol"] {
		if len(seen) != 1 {
			return true, errors.New("use --status or --vault-protocol alone; nothing saved")
		}
		if seen["vault-protocol"] {
			p := *protocol
			if p == "default" {
				p = "--clear"
			}
			return true, runSetVaultProtocol(dir, []string{p}, out)
		}
		if !*status {
			return true, errors.New("use --status without =false")
		}
		return true, printSavedConfig(dir, out)
	}
	c, err := config.Load(dir)
	if err != nil {
		return true, configurationRequired(err)
	}
	next := c
	oldArgs := []string{}
	for name, value := range oldFields {
		if seen[name] {
			oldArgs = append(oldArgs, "--"+name+"="+*value)
		}
	}
	if len(oldArgs) > 0 {
		options, err := parseConfigureOptions(oldArgs, out)
		if err != nil {
			return true, err
		}
		next = applyConfigureOptions(next, options)
	}
	if *clearModel && seen["model"] {
		return true, errors.New("use --clear-model without --model")
	}
	if seen["model"] {
		if !config.ValidModelID(*model) {
			return true, errors.New("invalid model ID; use --clear-model to remove it")
		}
		next.DefaultModel = *model
	}
	if *clearModel {
		next.DefaultModel = ""
	}
	coverEdit := seen["cover-urls"] || seen["cover-rate"] || seen["cover-concurrency"]
	if *clearCover && coverEdit {
		return true, errors.New("cannot clear and edit cover together")
	}
	if *clearCover {
		next.Cover = cover.Config{}
	}
	if coverEdit {
		if !next.Cover.Enabled() {
			next.Cover.Rate = cover.DefaultRate
			next.Cover.Concurrency = cover.DefaultConcurrency
		}
		if seen["cover-urls"] {
			next.Cover.URLs = *urls
		}
		if seen["cover-rate"] {
			next.Cover.Rate = *rate
		}
		if seen["cover-concurrency"] {
			next.Cover.Concurrency = *concurrency
		}
		if !next.Cover.Enabled() {
			return true, errors.New("cover destinations required; use --clear-cover to disable")
		}
	}
	if seen["relay-url"] {
		next.RelayURL = *relay
	}
	if seen["shadenet-token"] {
		if *shadenetToken == "none" {
			if shadenet.IsShadenet(next.RelayURL) {
				return true, errors.New("clearing shadenet-token requires --relay-url to leave the shadenet transport")
			}
			next.ShadenetToken = ""
		} else {
			if err := shadenet.ValidateToken(*shadenetToken); err != nil {
				return true, err
			}
			next.ShadenetToken = *shadenetToken
		}
	}
	if seen["key-reuse-window-seconds"] {
		next.KeyReuseWindowSeconds = *reuse
	}
	if seen["billing-mode"] {
		next.BillingMode = *billing
	}
	if seen["listen"] {
		next.Listen = *listen
	}
	if seen["require-api-key"] {
		next.RequireAPIKey = *requireKey
	}
	if seen["web-search"] {
		next.WebSearch = *webSearch
	}
	saved, err := config.LoadVaultProtocol(dir)
	if err != nil {
		return true, err
	}
	if saved == "legacy" {
		if seen["zkapi-binary"] || seen["proof-setup-dir"] {
			return true, errors.New("legacy companion/setup overrides require a reviewed prepared profile; nothing saved")
		}
		if _, _, err := legacyDispatchPlan(dir, true, next, []string{"serve"}, "/unused/client"); err != nil {
			return true, err
		}
	}
	if err := config.Update(dir, c, next); err != nil {
		return true, err
	}
	fmt.Fprintln(out, "Saved settings. Restart serve to apply. No setup, network request or payment performed.")
	if next.Cover.Enabled() {
		fmt.Fprintln(out, "Cover consumes bandwidth and destination resources; use only permitted URLs. IsolateSOCKSAuth is required; cover does not guarantee anonymity.")
	}
	return true, nil
}
