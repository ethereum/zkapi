package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
)

type chatFakeTerminal struct {
	lines  []string
	output strings.Builder
}

func (t *chatFakeTerminal) Ask(context.Context, string, string) (string, error) {
	return "", errors.New("unexpected question")
}
func (t *chatFakeTerminal) Confirm(context.Context, string) (bool, error) {
	return false, errors.New("unexpected confirmation")
}
func (t *chatFakeTerminal) Continue(context.Context, string) (bool, error) {
	return false, errors.New("unexpected continue")
}
func (t *chatFakeTerminal) Printf(format string, args ...any) {
	fmt.Fprintf(&t.output, format, args...)
}
func (t *chatFakeTerminal) Line(_ context.Context, prompt string) (string, error) {
	t.output.WriteString(prompt)
	if len(t.lines) == 0 {
		return "", errTerminalInputEnded
	}
	line := t.lines[0]
	t.lines = t.lines[1:]
	t.output.WriteString(line + "\n")
	return line, nil
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	Stream   bool          `json:"stream"`
}

func chatTestServer(t *testing.T, handle func(http.ResponseWriter, chatRequest)) (config.Config, *[]chatRequest) {
	t.Helper()
	var requests []chatRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var request chatRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		requests = append(requests, request)
		handle(w, request)
	}))
	t.Cleanup(server.Close)
	return config.Config{Listen: strings.TrimPrefix(server.URL, "http://")}, &requests
}

func streamReply(w http.ResponseWriter, parts ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, part := range parts {
		data, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]string{"content": part}}}})
		fmt.Fprintf(w, "data: %s\n\n", data)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

func TestChatKeepsHistorySwitchesModelAndQuits(t *testing.T) {
	c, requests := chatTestServer(t, func(w http.ResponseWriter, _ chatRequest) { streamReply(w, "po", "ng") })
	ui := &chatFakeTerminal{lines: []string{"Reply with pong.", "/model anthropic/claude-sonnet-4.5", "Again.", "/quit", "never read"}}
	session := &chatSession{ui: ui, c: c, client: http.DefaultClient}
	if err := session.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*requests) != 2 {
		t.Fatalf("requests = %d, want 2", len(*requests))
	}
	first, second := (*requests)[0], (*requests)[1]
	if first.Model != chatStarterModel || !first.Stream || len(first.Messages) != 1 {
		t.Fatalf("first request = %+v", first)
	}
	if second.Model != "anthropic/claude-sonnet-4.5" || len(second.Messages) != 3 || second.Messages[1] != (chatMessage{Role: "assistant", Content: "pong"}) {
		t.Fatalf("second request = %+v", second)
	}
	text := ui.output.String()
	for _, want := range []string{"Type a message and press Enter.", "gpt-4.1-mini › ", "pong\n", "claude-sonnet-4.5 › "} {
		if !strings.Contains(text, want) {
			t.Fatalf("output lacks %q:\n%s", want, text)
		}
	}
	if len(ui.lines) != 1 {
		t.Fatal("chat kept reading after /quit")
	}
}

func TestChatUsesSavedDefaultModel(t *testing.T) {
	c, requests := chatTestServer(t, func(w http.ResponseWriter, _ chatRequest) { streamReply(w, "ok") })
	c.DefaultModel = "google/gemini-2.5-flash"
	session := &chatSession{ui: &chatFakeTerminal{lines: []string{"hi"}}, c: c, client: http.DefaultClient}
	if err := session.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*requests) != 1 || (*requests)[0].Model != "google/gemini-2.5-flash" {
		t.Fatalf("requests = %+v", *requests)
	}
}

func TestChatFailedRequestIsNotKeptInHistory(t *testing.T) {
	calls := 0
	c, requests := chatTestServer(t, func(w http.ResponseWriter, _ chatRequest) {
		calls++
		if calls == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"code":"model_not_found","message":"Model not found."}}`)
			return
		}
		streamReply(w, "fine")
	})
	ui := &chatFakeTerminal{lines: []string{"first", "second"}}
	session := &chatSession{ui: ui, c: c, client: http.DefaultClient}
	if err := session.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ui.output.String(), "Model not found. Type /model to list models.") {
		t.Fatalf("output:\n%s", ui.output.String())
	}
	if got := (*requests)[1].Messages; len(got) != 1 || got[0].Content != "second" {
		t.Fatalf("second request messages = %+v", got)
	}
}

func TestChatDefaultIsDeferredUntilQuit(t *testing.T) {
	c, _ := chatTestServer(t, func(w http.ResponseWriter, _ chatRequest) { streamReply(w, "ok") })
	ui := &chatFakeTerminal{lines: []string{"/default anthropic/claude-sonnet-4.5", "/model", "/default"}}
	session := &chatSession{ui: ui, c: c, client: http.DefaultClient}
	session.command(context.Background(), ui.lines[0])
	if session.model != "anthropic/claude-sonnet-4.5" || session.pendingDefault != "anthropic/claude-sonnet-4.5" {
		t.Fatalf("model = %q, pending = %q", session.model, session.pendingDefault)
	}
	session.command(context.Background(), "/default")
	if !strings.Contains(ui.output.String(), "Usage: /default <model id") {
		t.Fatalf("output:\n%s", ui.output.String())
	}
	session.command(context.Background(), "/model not a model")
	if session.model != "anthropic/claude-sonnet-4.5" {
		t.Fatalf("invalid ID changed the model to %q", session.model)
	}
}

func TestReadChatStreamStopsAtDoneAndReportsErrors(t *testing.T) {
	var got strings.Builder
	stream := "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n: keep-alive\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\ndata: [DONE]\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"c\"}}]}\n\n"
	if err := readChatStream(strings.NewReader(stream), func(s string) { got.WriteString(s) }); err != nil || got.String() != "ab" {
		t.Fatalf("got %q, %v", got.String(), err)
	}
	err := readChatStream(strings.NewReader("data: {\"error\":{\"message\":\"budget exceeded\"}}\n\n"), func(string) {})
	if err == nil || err.Error() != "budget exceeded" {
		t.Fatalf("err = %v", err)
	}
}

func TestChatPrintableDropsTerminalControls(t *testing.T) {
	if got := chatPrintable("a\x1b[2Jb\tc\nd\x07\u009be"); got != "a[2Jb\tc\nde" {
		t.Fatalf("got %q", got)
	}
}

func TestParseChatOptions(t *testing.T) {
	if o, err := parseChatOptions([]string{"--network", "sepolia", "--usd", "20", "--model", "openai/gpt-4.1-mini"}); err != nil || o.start.network != "sepolia" || o.start.usd != "20" || o.model != "openai/gpt-4.1-mini" {
		t.Fatalf("o = %+v, err = %v", o, err)
	}
	for _, args := range [][]string{{"--network", "goerli"}, {"hello"}, {"--usd", "lots"}, {"--model", "gpt4"}} {
		if _, err := parseChatOptions(args); err == nil {
			t.Fatalf("parseChatOptions(%q) accepted invalid input", args)
		}
	}
}

func TestChatModelSearchSwitchesOnOneMatchAndListsSeveral(t *testing.T) {
	ui := &chatFakeTerminal{}
	session := &chatSession{ui: ui, model: chatStarterModel, models: func(context.Context) ([]chatModel, error) {
		return []chatModel{{"anthropic/claude-haiku-5.5", 1_000_000}, {"anthropic/claude-sonnet-4.5", 2_000_000}, {"openai/gpt-4.1-mini", 1_000_000}}, nil
	}}
	session.command(context.Background(), "/model claude")
	if session.model != chatStarterModel || !strings.Contains(ui.output.String(), "2 models match \"claude\"") {
		t.Fatalf("model = %q, output:\n%s", session.model, ui.output.String())
	}
	session.command(context.Background(), "/model SONNET")
	if session.model != "anthropic/claude-sonnet-4.5" {
		t.Fatalf("one match did not switch: %q", session.model)
	}
	session.command(context.Background(), "/model mistral")
	if session.model != "anthropic/claude-sonnet-4.5" || !strings.Contains(ui.output.String(), "No model matches \"mistral\"") {
		t.Fatalf("no-match changed the model or said nothing:\n%s", ui.output.String())
	}
	session.command(context.Background(), "/default haiku")
	if session.model != "anthropic/claude-haiku-5.5" || session.pendingDefault != "anthropic/claude-haiku-5.5" {
		t.Fatalf("model = %q, pending = %q", session.model, session.pendingDefault)
	}
	session.command(context.Background(), "/model")
	if !strings.Contains(ui.output.String(), "up to $2 per message") || strings.Count(ui.output.String(), "search with /model <word>") != 2 {
		t.Fatalf("list output:\n%s", ui.output.String())
	}
}

func TestChatStepHeaderMarksProgress(t *testing.T) {
	got := chatStepHeader(chatStyle(false), [3]string{"Unlock Sepolia", chatFundStep, "Chat"}, 1)
	if got != "\n━━ Step 2 of 3   ✓ Unlock Sepolia  ·  ● Fund your balance  ·  ○ Chat" {
		t.Fatalf("got %q", got)
	}
}

func TestChatListsNoBatchModels(t *testing.T) {
	if chatListable("openai/gpt-6.1-terra:batch") || !chatListable("openai/gpt-6.1-terra") {
		t.Fatal(":batch variants must be left out of the chat model list")
	}
}
