package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/relay"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/zkapi"
)

// chatStarterModel answers when no default model is saved and none is given.
const chatStarterModel = "openai/gpt-4.1-mini"

// chatTerminal is the terminal chat needs: setup questions plus a raw prompt.
type chatTerminal interface {
	setupPrompter
	Line(context.Context, string) (string, error)
}

type chatOptions struct {
	start startOptions
	model string
}

func parseChatOptions(args []string) (chatOptions, error) {
	var o chatOptions
	f := flag.NewFlagSet("chat", flag.ContinueOnError)
	f.StringVar(&o.start.network, "network", "", "mainnet or sepolia; needed only the first time")
	f.StringVar(&o.start.usd, "usd", "", "deposit size in USD for a new deposit (skips the question)")
	f.StringVar(&o.model, "model", "", "model for this chat (default: the saved default model)")
	f.StringVar(&o.start.binary, "zkapi-binary", "", "new profiles only: path to the zkapi-walletd companion (development builds)")
	f.StringVar(&o.start.proofs, "proof-setup-dir", "", "new profiles only: path to the matching proving assets (development builds)")
	f.Usage = func() {
		fmt.Fprintln(f.Output(), "Usage: zkapi-clientd chat [--network mainnet|sepolia] [--usd AMOUNT] [--model MODEL]\nSets up and funds the wallet if needed, starts the local API, then chats in this terminal.\nThe API stays available to other apps while chat is open. Ctrl+C or /quit stops both.")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return o, err
	}
	if f.NArg() != 0 {
		return o, errors.New("unexpected chat arguments; type messages after chat starts (see zkapi-clientd chat --help)")
	}
	if n := o.start.network; n != "" && n != "mainnet" && n != "sepolia" {
		return o, errors.New("network must be mainnet or sepolia")
	}
	if o.start.usd != "" {
		if _, err := parseFundingAmountForAsset(o.start.usd, 6, "USD"); err != nil {
			return o, err
		}
	}
	for _, path := range []*string{&o.start.binary, &o.start.proofs} {
		if *path != "" {
			absolute, err := filepath.Abs(*path)
			if err != nil {
				return o, err
			}
			*path = absolute
		}
	}
	if o.model != "" && !chatModelID(o.model) {
		return o, errors.New("invalid model ID; run zkapi-clientd list-models")
	}
	return o, nil
}

// runChat is one command from nothing to a first message: it reuses guided
// setup and funding, serves the local API in this process, then reads
// messages from the terminal. Ctrl+C or /quit stops chat and the API.
func runChat(ctx context.Context, dir string, args []string, ui chatTerminal, out io.Writer) error {
	options, err := parseChatOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	style := chatStyle(false)
	if terminal, ok := ui.(interface{ interactiveOutput() bool }); ok {
		style = chatStyle(terminal.interactiveOutput())
	}
	_, statErr := os.Lstat(filepath.Join(dir, "config.json"))
	firstRun := errors.Is(statErr, os.ErrNotExist)
	var steps [3]string
	if firstRun {
		first := "Choose a network"
		switch options.start.network {
		case "sepolia":
			first = "Unlock Sepolia"
		case "mainnet":
			first = "Set up your wallet"
		}
		ui.Printf("\n%s\n", style.bold("zkAPI chat · first-time setup"))
		ui.Printf("%s\n", style.dim("Three steps to your first message:"))
		ui.Printf("  %s  %s\n", style.accent("1"), first)
		ui.Printf("  %s\n", style.dim("2  "+chatFundStep))
		ui.Printf("  %s\n", style.dim("3  Chat"))
		steps = [3]string{first, chatFundStep, "Chat"}
		ui.Printf("%s\n", chatStepHeader(style, steps, 0))
		if options.start.binary == "" && options.start.proofs == "" && options.start.network != "" {
			if binary, proofs := siblingDevCompanion(options.start.network); binary != "" {
				options.start.binary, options.start.proofs = binary, proofs
				ui.Printf("%s\n", style.dim("Using the development wallet companion next to this binary."))
			}
		}
	}
	options.start.briefNetwork = true

	runtime := startRuntime{
		testnet: prepareSepoliaAccess,
		active:  resolveActiveConfig, probe: probeSetupService, serve: serve, companion: checkSetupCompanion,
		fund:     runGuidedFunding,
		interval: 500 * time.Millisecond, timeout: 90 * time.Second,
	}
	if saved, loadErr := config.Load(dir); loadErr == nil {
		runtime.serve = configuredRuntime(saved).serve
	}
	fund := runtime.fund
	runtime.fund = func(ctx context.Context, c config.Config, usd, model string, ui setupPrompter) error {
		if firstRun {
			ui.Printf("%s\n", chatStepHeader(style, steps, 1))
			if c.ZKAPI.Network == "sepolia" {
				ui.Printf("%s\n", style.dim("Sepolia ETH is free test money; the dollar amount only sets how much to send."))
			}
		}
		return fund(ctx, c, usd, model, ui)
	}

	session := &chatSession{dir: dir, ui: ui, out: out, firstRun: firstRun, model: options.model, client: &http.Client{}, style: style, steps: steps}
	session.models = func(ctx context.Context) ([]chatModel, error) { return fetchChatModels(ctx, session.c) }
	ended := false
	options.start.chatLog = &chatLogFile{path: filepath.Join(dir, "chat.log")}
	options.start.chat = func(ctx context.Context, c config.Config) error {
		session.c = c
		err := session.run(ctx)
		ended = err == nil
		return err
	}
	err = guidedStart(ctx, dir, options.start, ui, out, runtime)
	if ctx.Err() != nil {
		ui.Printf("\nStopped. Your wallet and balance are saved; run zkapi-clientd chat to continue.\n")
		session.saveDefault()
		session.exitNote()
		return nil
	}
	if err != nil && !ended {
		if strings.Contains(err.Error(), "companion is not installed") {
			return fmt.Errorf("%w\nWith a development build, start a new profile with chat --zkapi-binary PATH --proof-setup-dir PATH, or keep zkapi-walletd-<network>-dev next to this binary", err)
		}
		return err
	}
	session.saveDefault()
	session.exitNote()
	return nil
}

// exitNote says how to get the balance back, since it stays in this profile
// after chat ends. Only shown once the wallet is funded and chat has run.
func (s *chatSession) exitNote() {
	if s.withdrew || s.c.Listen == "" {
		return
	}
	s.ui.Printf("%s\n", s.dim("Your balance stays in this profile. To move it back to your wallet: zkapi-clientd withdraw (or /withdraw in chat)."))
	showCustomProfileHint(s.dir, s.ui)
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatSession struct {
	dir            string
	c              config.Config
	ui             chatTerminal
	out            io.Writer
	client         *http.Client
	model          string
	pendingDefault string
	history        []chatMessage
	firstRun       bool
	style          chatStyle
	steps          [3]string
	withdrew       bool
	models         func(context.Context) ([]chatModel, error)
	catalog        []chatModel
}

const chatFundStep = "Fund your balance"

// chatStepHeader repeats the step map at each step, with finished steps
// ticked and the current one highlighted: the map printed at the start has
// usually scrolled away by then, and terminal lines above cannot be redrawn.
func chatStepHeader(style chatStyle, steps [3]string, current int) string {
	parts := make([]string, len(steps))
	for i, step := range steps {
		switch {
		case i < current:
			parts[i] = style.dim("✓ " + step)
		case i == current:
			parts[i] = style.accent("● " + step)
		default:
			parts[i] = style.dim("○ " + step)
		}
	}
	return "\n" + style.accent(fmt.Sprintf("━━ Step %d of 3", current+1)) + "   " + strings.Join(parts, style.dim("  ·  "))
}

func (s *chatSession) dim(text string) string { return s.style.dim(text) }

// chatStyle adds ANSI styling only when output is an interactive terminal.
// 256-colour codes, since macOS Terminal does not render 24-bit colour.
type chatStyle bool

func (s chatStyle) wrap(code, text string) string {
	if !s || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s chatStyle) dim(text string) string    { return s.wrap("2", text) }
func (s chatStyle) bold(text string) string   { return s.wrap("1", text) }
func (s chatStyle) accent(text string) string { return s.wrap("1;38;5;141", text) }

// siblingDevCompanion finds a development companion built next to this binary
// (bin/zkapi-walletd-<network>-dev) and the repository's development proving
// setup, as docs/DEVELOPMENT.md lays them out. Both must exist.
func siblingDevCompanion(network string) (string, string) {
	executable, err := os.Executable()
	if err != nil {
		return "", ""
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	dir := filepath.Dir(executable)
	binary := filepath.Join(dir, "zkapi-walletd-"+network+"-dev")
	proofs := filepath.Clean(filepath.Join(dir, "..", "..", "protocol", "setup", "v2-concession-dev"))
	if info, err := os.Stat(binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", ""
	}
	if info, err := os.Stat(proofs); err != nil || !info.IsDir() {
		return "", ""
	}
	return binary, proofs
}

func (s *chatSession) prompt() string {
	name := s.model
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return s.style.accent(name+" ›") + " "
}

func (s *chatSession) run(ctx context.Context) error {
	if s.model == "" {
		s.model = s.c.DefaultModel
	}
	if s.model == "" {
		s.model = chatStarterModel
	}
	if s.firstRun {
		s.ui.Printf("%s\n", chatStepHeader(s.style, s.steps, 2))
	} else {
		s.ui.Printf("\n")
	}
	network := "Ethereum mainnet"
	if s.c.ZKAPI.Network == "sepolia" {
		network = "Sepolia (test network)"
	}
	s.ui.Printf("%s\n", s.style.bold("Ready on "+network+". Type a message and press Enter."))
	s.ui.Printf("%s\n", s.dim("Model "+s.model+" · /model to switch · /withdraw to get your ETH back · /help · Ctrl+C to quit"))
	s.ui.Printf("%s\n\n", s.dim("Other apps can use http://"+s.c.Listen+"/v1 while chat is open (/api for details)."))
	for {
		line, err := s.ui.Line(ctx, s.prompt())
		if errors.Is(err, errTerminalInputEnded) {
			s.ui.Printf("\n")
			return nil
		}
		if err != nil {
			return err
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/") {
			if s.command(ctx, line) {
				return nil
			}
			continue
		}
		if err := s.send(ctx, line); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.ui.Printf("%s\n\n", err)
		}
	}
}

// command handles a slash command; it returns true when chat should end.
func (s *chatSession) command(ctx context.Context, line string) bool {
	fields := strings.Fields(line)
	name, arg := fields[0], ""
	if len(fields) > 1 {
		arg = fields[1]
	}
	switch name {
	case "/quit", "/exit":
		return true
	case "/help":
		s.ui.Printf("%s\n\n", s.dim(strings.Join([]string{
			"/model           list all models",
			"/model <word>    find models, e.g. /model claude; switches if one matches",
			"/model <id>      use a model for this chat",
			"/default <id>    use a model and save it as your default when you quit",
			"/new             start a new conversation",
			"/balance         show your private balance",
			"/withdraw        move your balance back to your wallet",
			"/api             connect another app to this session",
			"/quit            stop chat and the local API (or Ctrl+C)",
		}, "\n")))
	case "/model", "/default":
		if arg == "" {
			if name == "/default" {
				s.ui.Printf("Usage: /default <model id or word>, e.g. /default claude-sonnet-4.5.\n\n")
				return false
			}
			s.listModels(ctx)
			return false
		}
		id, ok := s.resolveModel(ctx, arg)
		if !ok {
			return false
		}
		s.model = id
		if name == "/default" {
			s.pendingDefault = id
			s.ui.Printf("Switched to %s. It becomes your saved default when you quit.\n\n", id)
		} else {
			s.ui.Printf("Switched to %s for this chat. /default %s also saves it.\n\n", id, id)
		}
	case "/withdraw":
		s.printWithdrawSummary(ctx)
		if err := withdrawWithRemainder(ctx, s.c, s.ui); err != nil {
			if ctx.Err() != nil {
				return true
			}
			s.ui.Printf("Withdrawal stopped: %s\nYour progress is saved; type /withdraw again, or run zkapi-clientd withdraw later.\n\n", err)
			return false
		}
		s.withdrew = true
		s.ui.Printf("\n%s\n", s.style.bold("Done: everything is back in your wallet. Chat stops here; run zkapi-clientd chat to fund it again."))
		return true
	case "/new":
		s.history = nil
		s.ui.Printf("Started a new conversation.\n\n")
	case "/balance":
		if err := checkConfiguredZKAPI(ctx, s.c, "", "", s.ui); err != nil {
			s.ui.Printf("Could not read the balance: %s\n", err)
		}
		s.ui.Printf("\n")
	case "/api":
		showClientConnection(s.c, s.ui)
		s.ui.Printf("%s\n\n", s.dim("Works with any OpenAI-compatible app while this chat is open."))
	default:
		s.ui.Printf("Unknown command %s. Type /help.\n\n", name)
	}
	return false
}

type chatModel struct {
	ID     string
	Budget uint64
}

func fetchChatModels(ctx context.Context, c config.Config) ([]chatModel, error) {
	transport, err := relay.NewClient(c.RelayURL)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	client, err := zkapi.New(zkConfig(c, transport))
	if err != nil {
		return nil, err
	}
	raw, err := client.PublicModels(ctx)
	if err != nil {
		return nil, err
	}
	var catalog struct {
		Data []struct {
			ID     string `json:"id"`
			Budget uint64 `json:"oa_request_limit_micro_usd"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil, errors.New("invalid model catalog")
	}
	var models []chatModel
	for _, model := range catalog.Data {
		if config.ValidModelID(model.ID) && model.Budget != 0 && chatListable(model.ID) {
			models = append(models, chatModel{ID: model.ID, Budget: model.Budget})
		}
	}
	sort.Slice(models, func(i, j int) bool { return models[i].ID < models[j].ID })
	return models, nil
}

// chatListable leaves out catalog entries that cannot answer a chat message:
// OpenRouter's :batch variants run as offline batch jobs.
func chatListable(id string) bool {
	return !strings.HasSuffix(id, ":batch")
}

func (s *chatSession) catalogModels(ctx context.Context) ([]chatModel, error) {
	if s.catalog == nil && s.models != nil {
		models, err := s.models(ctx)
		if err != nil {
			return nil, err
		}
		s.catalog = models
	}
	return s.catalog, nil
}

func (s *chatSession) modelHint() string {
	return s.style.bold("Switch with /model <id>, or search with /model <word> (for example /model claude).")
}

func (s *chatSession) printModels(models []chatModel) {
	width := 0
	for _, model := range models {
		width = max(width, len(model.ID))
	}
	for _, model := range models {
		marker := "  "
		id := fmt.Sprintf("%-*s", width, model.ID)
		if model.ID == s.model {
			marker, id = s.style.accent("● "), s.style.accent(id)
		}
		s.ui.Printf("%s%s  %s\n", marker, id, s.dim("up to $"+setupUSD(model.Budget)+" per message"))
	}
}

func (s *chatSession) listModels(ctx context.Context) {
	models, err := s.catalogModels(ctx)
	if err != nil || len(models) == 0 {
		s.ui.Printf("Could not load the model list. You can still switch with a full ID, for example /model %s.\n\n", chatStarterModel)
		return
	}
	s.ui.Printf("%s\n", s.modelHint())
	s.printModels(models)
	s.ui.Printf("%s\n%s\n\n", s.dim(fmt.Sprintf("%d models · current: %s", len(models), s.model)), s.modelHint())
}

// resolveModel accepts an exact ID or a search word. One match switches;
// several are listed so the user can pick.
func (s *chatSession) resolveModel(ctx context.Context, query string) (string, bool) {
	models, err := s.catalogModels(ctx)
	if err != nil || len(models) == 0 {
		if chatModelID(query) {
			return query, true
		}
		s.ui.Printf("Could not load the model list to search it. Use a full ID, for example /model %s.\n\n", chatStarterModel)
		return "", false
	}
	var matches []chatModel
	lower := strings.ToLower(query)
	for _, model := range models {
		if model.ID == query {
			return model.ID, true
		}
		if strings.Contains(strings.ToLower(model.ID), lower) {
			matches = append(matches, model)
		}
	}
	switch len(matches) {
	case 0:
		s.ui.Printf("No model matches %q. Type /model to see them all.\n\n", query)
		return "", false
	case 1:
		return matches[0].ID, true
	}
	s.printModels(matches)
	s.ui.Printf("%s\n\n", s.style.bold(fmt.Sprintf("%d models match %q. Pick one with /model <id>, for example /model %s", len(matches), query, matches[len(matches)-1].ID)))
	return "", false
}

type chatAPIError struct {
	Error struct {
		Message string `json:"message"`
		Code    string `json:"code"`
	} `json:"error"`
}

func (s *chatSession) send(ctx context.Context, text string) error {
	s.history = append(s.history, chatMessage{Role: "user", Content: text})
	reply, err := s.complete(ctx)
	if err != nil {
		s.history = s.history[:len(s.history)-1]
		return err
	}
	s.history = append(s.history, chatMessage{Role: "assistant", Content: reply})
	return nil
}

func (s *chatSession) complete(ctx context.Context) (string, error) {
	body, err := json.Marshal(map[string]any{"model": s.model, "messages": s.history, "stream": true})
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+s.c.Listen+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "text/event-stream")
	if s.c.RequireAPIKey {
		request.Header.Set("Authorization", "Bearer "+s.c.APIKey)
	}
	progress, hasProgress := s.ui.(interface {
		Progress(string)
		ClearProgress()
	})
	if hasProgress {
		progress.Progress("Paying privately and waiting for the reply...")
	}
	started := time.Now()
	waiting := hasProgress
	stopWaiting := func() {
		if waiting {
			progress.ClearProgress()
			waiting = false
		}
	}
	defer stopWaiting()

	response, err := s.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("could not reach the local API: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		stopWaiting()
		return "", chatResponseError(response)
	}
	var reply strings.Builder
	write := func(text string) {
		text = chatPrintable(text)
		if text == "" {
			return
		}
		stopWaiting()
		s.ui.Printf("%s", text)
		reply.WriteString(text)
	}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		if err := readChatStream(response.Body, write); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if reply.Len() > 0 {
				s.ui.Printf("\n")
			}
			return "", err
		}
	} else {
		var whole struct {
			Choices []struct {
				Message chatMessage `json:"message"`
			} `json:"choices"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(&whole); err != nil {
			return "", errors.New("the local API returned an unreadable reply")
		}
		for _, choice := range whole.Choices {
			write(choice.Message.Content)
		}
	}
	stopWaiting()
	if reply.Len() == 0 {
		s.ui.Printf("(empty reply)")
	}
	s.ui.Printf("\n%s\n\n", s.dim(fmt.Sprintf("%s · %.1f s · cost settles in about a minute", s.model, time.Since(started).Seconds())))
	return reply.String(), nil
}

// readChatStream passes each streamed content delta to write.
func readChatStream(body io.Reader, write func(string)) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			return nil
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(data), &chunk) != nil {
			continue
		}
		if chunk.Error != nil {
			return errors.New(chunk.Error.Message)
		}
		for _, choice := range chunk.Choices {
			write(choice.Delta.Content)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("the reply was interrupted: %w", err)
	}
	return nil
}

func chatResponseError(response *http.Response) error {
	var failure chatAPIError
	_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&failure)
	message := strings.TrimSpace(failure.Error.Message)
	if message == "" {
		message = fmt.Sprintf("the local API answered %s", response.Status)
	}
	switch failure.Error.Code {
	case "invalid_model", "model_not_found", "model_budget_unavailable":
		message += " Type /model to list models."
	}
	return errors.New(chatPrintable(message))
}

// chatModelID accepts provider/model IDs such as openai/gpt-4.1-mini.
func chatModelID(id string) bool {
	return config.ValidModelID(id) && strings.Contains(strings.Trim(id, "/"), "/")
}

// chatPrintable drops terminal control sequences from model or server text,
// keeping newlines and tabs, so a reply cannot restyle or rewrite the terminal.
func chatPrintable(text string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, text)
}

// saveDefault stores a /default choice once the API has stopped, since a
// running daemon holds the profile lock that configuration edits need.
func (s *chatSession) saveDefault() {
	if s.pendingDefault == "" {
		return
	}
	current, err := config.Load(s.dir)
	if err == nil && current.DefaultModel == s.pendingDefault {
		return
	}
	if err == nil {
		next := current
		next.DefaultModel = s.pendingDefault
		err = config.Update(s.dir, current, next)
	}
	if err != nil {
		s.ui.Printf("Could not save %s as your default: %s\nRun zkapi-clientd config --model %s once the API is stopped.\n", s.pendingDefault, err, s.pendingDefault)
		return
	}
	s.ui.Printf("Saved %s as your default model.\n", s.pendingDefault)
}

// chatLogFile keeps daemon logs off the chat screen. It opens on first write,
// after setup has created the owner-only configuration directory.
type chatLogFile struct {
	path string
	mu   sync.Mutex
	file *os.File
	err  error
}

func (l *chatLogFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil && l.err == nil {
		l.file, l.err = os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	}
	if l.err != nil {
		return len(p), nil // Logs are diagnostic; never fail serving over them.
	}
	return l.file.Write(p)
}

// printWithdrawSummary shows what /withdraw will send back before it asks
// where to: the private balance, any leftover at the deposit address (when
// it is worth sending), and the total. Best effort: if either figure cannot
// be read, it falls back to a plain sentence.
func (s *chatSession) printWithdrawSummary(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	balance, leftover := new(big.Int), new(big.Int)
	ok := false
	if transport, err := relay.NewClient(s.c.RelayURL); err == nil {
		defer transport.CloseIdleConnections()
		if wallet, err := zkapi.New(zkConfig(s.c, transport)); err == nil {
			if state, err := (localGuidedFunding{s.c, wallet}).Readiness(ctx); err == nil {
				balance.SetString(gweiToWei(state.Balance), 10)
				ok = true
			}
		}
	}
	var deposit zkapi.AddressReturnStatus
	if requestManagementJSON(ctx, s.c, http.MethodGet, "/admin/return", nil, &deposit) == nil {
		if value, valid := new(big.Int).SetString(deposit.ETHBalance, 10); valid {
			leftover = value
		}
	}
	// Dust below the cost of sending it is not worth listing.
	if leftover.Cmp(big.NewInt(100_000_000_000)) < 0 {
		leftover.SetInt64(0)
	}
	if !ok {
		s.ui.Printf("%s\n", s.dim("Withdraw: your whole private balance goes back to your wallet, plus any ETH left at your deposit address."))
		return
	}
	printCardTitle(s.ui, "Withdraw everything to your wallet")
	printCardRow(s.ui, "Balance", shortETH(balance.String(), false)+" ETH")
	if leftover.Sign() > 0 {
		printCardRow(s.ui, "Leftover", shortETH(leftover.String(), false)+" ETH at your deposit address")
		printCardRow(s.ui, "Total", "about "+shortETH(new(big.Int).Add(balance, leftover).String(), false)+" ETH, before network fees")
	}
}
