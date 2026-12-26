package main

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Optional presentation capabilities keep wallet operations and test prompters
// independent of the terminal. None of these methods read or authorize input.
func setupProgress(ui setupPrompter, format string, args ...any) {
	message := strings.TrimSpace(fmt.Sprintf(format, args...))
	if live, ok := ui.(interface{ Progress(string) }); ok {
		live.Progress(message)
	} else {
		ui.Printf("%s\n", message)
	}
}

func clearSetupProgress(ui setupPrompter) {
	if live, ok := ui.(interface{ ClearProgress() }); ok {
		live.ClearProgress()
	}
}

func setupPayment(ui setupPrompter, payment string) {
	if live, ok := ui.(interface{ Payment(string) }); ok {
		live.Payment(payment)
	} else {
		ui.Printf("%s", payment)
	}
}

type setupDisplay struct {
	stop                       chan struct{}
	message, payment           string
	plainMessage, plainPayment string
	started                    time.Time
	frame, rows                int
	paymentRows                int
	width, height              int
}

func (p *terminalSetupPrompter) outputTerminalSize() (int, int) {
	if output, ok := p.out.(interface{ Fd() uintptr }); ok {
		if size, err := unix.IoctlGetWinsize(int(output.Fd()), unix.TIOCGWINSZ); err == nil && size.Col > 0 && size.Row > 0 {
			return int(size.Col), int(size.Row)
		}
	}
	return 80, 24
}

func (p *terminalSetupPrompter) interactiveOutput() bool {
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	output, ok := p.out.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	_, err := unix.IoctlGetWinsize(int(output.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

func (p *terminalSetupPrompter) Progress(message string) {
	p.displayMu.Lock()
	defer p.displayMu.Unlock()
	message = setupPlainText(message)
	if !p.interactiveOutput() {
		message = strings.Replace(message, progressSpinToken, "●", 1)
		message = strings.Replace(message, progressContinuesToken, "", 1)
		if message != p.display.plainMessage {
			_, _ = fmt.Fprintln(p.out, message)
			p.display.plainMessage = message
		}
		return
	}
	if p.display.message == "" {
		p.display.started = time.Now()
		p.display.frame = 0
	}
	p.display.message = message
	if p.display.stop == nil {
		stop := make(chan struct{})
		p.display.stop = stop
		go p.animateSetup(stop)
	}
	p.renderDisplayLocked()
}

func (p *terminalSetupPrompter) Payment(payment string) {
	p.displayMu.Lock()
	defer p.displayMu.Unlock()
	if !p.interactiveOutput() {
		payment = setupPlainText(payment)
		if payment != p.display.plainPayment {
			_, _ = fmt.Fprint(p.out, payment)
			p.display.plainPayment = payment
		}
		return
	}
	p.display.payment = payment
	p.renderDisplayLocked()
}

func (p *terminalSetupPrompter) animateSetup(stop chan struct{}) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			p.displayMu.Lock()
			if p.display.stop != stop {
				p.displayMu.Unlock()
				return
			}
			p.display.frame++
			p.renderLocked(true)
			p.displayMu.Unlock()
		}
	}
}

// Prompts and durable messages take ownership of the cursor. Commit the latest
// payment details, erase the transient status, and stop all background writes.
func (p *terminalSetupPrompter) ClearProgress() {
	p.displayMu.Lock()
	defer p.displayMu.Unlock()
	p.finishDisplayLocked()
}

func (p *terminalSetupPrompter) finishDisplayLocked() {
	if p.display.stop != nil {
		close(p.display.stop)
		p.display.stop = nil
	}
	if p.display.rows > 0 {
		payment := p.display.payment
		p.display.message = ""
		p.display.payment = ""
		p.renderDisplayLocked()
		// Keep a complete, scrollable copy at a prompt or milestone, including
		// details that could not fit in the live viewport.
		if payment != "" {
			width, _ := p.outputTerminalSize()
			lines := setupPaymentLines(payment, max(1, width-1), 1<<20)
			_, _ = fmt.Fprintln(p.out, strings.Join(lines, "\n"))
		}
	}
	p.display.rows = 0
	p.display.message, p.display.payment = "", ""
	p.display.plainMessage, p.display.plainPayment = "", ""
}

func (p *terminalSetupPrompter) renderDisplayLocked() { p.renderLocked(false) }

// renderLocked draws the live region. On animation ticks (statusOnly) it
// rewrites only the status rows under the payment card when the card is
// unchanged, so the card's text is never redrawn and a selection in it (the
// address being copied) survives the spinner.
func (p *terminalSetupPrompter) renderLocked(statusOnly bool) {
	width, height := p.outputTerminalSize()
	// Leave a spare column and row so neither autowrap nor a bottom-row newline
	// can move the live region beyond the visible terminal.
	columns, rows := max(1, width-1), max(1, height-1)
	payment := setupPaymentLines(p.display.payment, columns, max(0, rows-3))
	lines := append([]string(nil), payment...)
	if p.display.message != "" {
		elapsed := int(time.Since(p.display.started).Seconds())
		spinner := string("|/-\\"[p.display.frame%4])
		message := p.display.message
		hint := "Ctrl+C to stop"
		if strings.Contains(message, progressContinuesToken) {
			message = strings.Replace(message, progressContinuesToken, "", 1)
			hint = "Ctrl+C closes this, but the withdrawal continues"
		}
		status := spinner + " " + message
		if strings.Contains(message, progressSpinToken) {
			status = strings.Replace(message, progressSpinToken, spinner, 1)
		}
		statusLines := setupWrapText(status, columns)
		// The complete message remains available in normal-width terminals.
		// At very small sizes use the remaining rows without wrapping history.
		statusLines = statusLines[:min(len(statusLines), max(1, rows-len(lines)-1))]
		lines = append(lines, statusLines...)
		if len(lines) < rows {
			lines = append(lines, setupClipText(fmt.Sprintf("  %d:%02d elapsed · %s", elapsed/60, elapsed%60, hint), columns))
		}
	}
	if len(lines) > rows {
		lines = lines[:rows]
	}
	// Terminal reflow is implementation dependent. After a resize start a new
	// region instead of guessing which earlier rows belong to us and risking
	// erasing a quote, question, or the user's shell history.
	previousRows := min(p.display.rows, rows)
	resized := p.display.width != width || p.display.height != height
	if resized {
		previousRows = 0
	}
	paymentRows := min(len(payment), len(lines))
	keep := 0
	if statusOnly && !resized && paymentRows > 0 && paymentRows == p.display.paymentRows && paymentRows < len(lines) && paymentRows < previousRows {
		keep = paymentRows
	}
	var frame strings.Builder
	if erase := previousRows - keep; erase > 0 {
		_, _ = fmt.Fprintf(&frame, "\r\x1b[%dA\x1b[J", erase)
	}
	if len(lines) > keep {
		frame.WriteString(strings.Join(lines[keep:], "\n") + "\n")
	}
	_, _ = fmt.Fprint(p.out, frame.String())
	p.display.rows, p.display.paymentRows, p.display.width, p.display.height = len(lines), paymentRows, width, height
}

// A QR must be displayed whole. On shorter/narrower terminals retain the text
// payment request and address, and reveal the QR automatically after a resize.
func setupPaymentLines(payment string, width, height int) []string {
	if payment == "" || height == 0 {
		return nil
	}
	raw := strings.Split(strings.TrimSpace(payment), "\n")
	var full, compact []string
	qrFits, hasQR := true, false
	for _, line := range raw {
		if strings.HasPrefix(line, paymentQRColors) {
			hasQR = true
			if utf8.RuneCountInString(setupPlainText(line)) > width {
				qrFits = false
			}
			full = append(full, line)
			continue
		}
		plain := setupPlainText(line)
		if (strings.HasPrefix(line, paymentEmphasis) || strings.HasPrefix(line, paymentAddressStyle)) && utf8.RuneCountInString(plain) <= width {
			// The amount (bold) and address (accent) keep their styling when
			// they fit on one line; otherwise they wrap as plain text.
			full = append(full, line)
			compact = append(compact, line)
			continue
		}
		full = append(full, setupWrapText(plain, width)...)
		if strings.Contains(plain, "scan this code") {
			continue
		}
		compact = append(compact, setupWrapText(plain, width)...)
	}
	if qrFits && len(full) <= height {
		return full
	}
	if hasQR && len(compact) < height {
		compact = append(compact, setupClipText("Enlarge the terminal to show the payment QR.", width))
	}
	// Very small viewports cannot fit a payment. Avoid a partial QR; the
	// full details are available again as soon as the terminal is enlarged.
	if len(compact) > height {
		compact = compact[:height]
		compact[height-1] = setupClipText("Enlarge terminal for full payment details.", width)
	}
	return compact
}

func setupWrapText(text string, width int) []string {
	width = max(1, width)
	var lines []string
	for _, part := range strings.Split(text, "\n") {
		runes := []rune(part)
		for len(runes) > width {
			lines = append(lines, string(runes[:width]))
			runes = runes[width:]
		}
		lines = append(lines, string(runes))
	}
	return lines
}

// progressSpinToken marks where a multi-line progress message wants the
// spinner (on its current step) instead of in front of the first line.
const progressSpinToken = "{spin}"

// progressContinuesToken marks progress for a transaction already sent to
// Ethereum: closing the terminal no longer stops anything, so the footer says
// so instead of "Ctrl+C to stop".
const progressContinuesToken = "{continues}"

func setupClipText(text string, width int) string {
	runes := []rune(text)
	if len(runes) > width {
		return string(runes[:max(0, width-1)]) + "…"
	}
	return text
}

// Only locally generated QR colors are retained by the renderer. Plain logs
// and status messages cannot inject terminal control sequences.
func setupPlainText(text string) string {
	for _, style := range []string{paymentQRColors, paymentQRReset, paymentEmphasis, paymentAddressStyle} {
		text = strings.ReplaceAll(text, style, "")
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' {
			return -1
		}
		return r
	}, text)
}
