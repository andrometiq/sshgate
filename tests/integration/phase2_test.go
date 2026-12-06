//go:build integration

// Phase-2 end-to-end test for SSHGate (task 2.5; A13b c9 moved it to the
// v2 approval path).
//
// Lock criterion for Phase 2. Wires the REAL stack end-to-end with the
// only fake being the Telegram API itself (an in-process httptest
// server we drive from the test):
//
//	Runner (real MCP, v2 sync coordinator) → sign.ApprovalClient
//	  → signerkit.Service (real) + v2 approval lifecycle (file store)
//	  → TelegramBackend as the lifecycle's notifier (real)
//	  → httptest fake Telegram: review parts + decision card
//	  → v:a / v:d tap injected from the test (card handle + challenge)
//	  → lifecycle decides; Claim mints the signature
//	Runner → ssh.Client (RunPhasedTo) → Docker openssh-server → real gate
//	                                              → /tmp/<file> on remote
//
// Scenarios:
//  1. Approve single write — parts and card rendered, the approve tap
//     resolves, the command runs on the remote, card status and audit.
//  2. Deny single write — wrapped ErrDenied, no SSH, card status, audit.
//  3. Bulk approval — RunBatch with 3 commands puts ONE decision card in
//     front of the human; one Approve tap resolves; all three run.
//  4. Wrong-user callback — a tap from another user is refused and the
//     request stays pending; the allowed user's tap then succeeds.
//  5. Pending at the wait's end — default 24 h validity, a short sync
//     budget and the coordinator's clock past W: approval_pending, the
//     card still pending, and a later approve tap executes nothing.
//  6. Timeout — pending_validity = 5m on a clock the test moves past it:
//     approval_timeout (wrapped ErrTimeout), nothing ran.
//  7. Goroutine leak — goleak.VerifyNone at the end.
//
// If Docker isn't available the test skips cleanly (same pattern as
// Phase 1).
package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/signer/backend"
)

// --- fake Telegram ------------------------------------------------------

// phase2AllowedUserID is the only Telegram user_id whose callbacks the
// backend will honour. Picked arbitrarily; the value is local to this
// test.
const phase2AllowedUserID = int64(99999)

// phase2ChatID is the DM chat that the test pre-populates into the
// ChatStore (simulating a prior /start). v2 approval cards go only to the
// allowed user's private chat, whose chat ID is the user's ID.
const phase2ChatID = phase2AllowedUserID

// fakeTG is an in-process httptest server that speaks just enough of
// the Telegram Bot API to satisfy TelegramBackend. Inbound updates
// (callback_query / message) are pushed by the test via pushCallback /
// pushMessage; outbound calls (sendMessage / edit / answerCallback) are
// captured into slice snapshots.
type fakeTG struct {
	t      *testing.T
	server *httptest.Server

	mu              sync.Mutex
	pendingUpdates  []fakeTGUpdate
	nextUpdateID    int
	nextMessageID   int
	sentMessages    []fakeTGSent
	editedMessages  []fakeTGEdit
	callbackAnswers []fakeTGAnswer

	getUpdatesCalls atomic.Int64
}

type fakeTGUpdate struct {
	UpdateID      int             `json:"update_id"`
	Message       json.RawMessage `json:"message,omitempty"`
	CallbackQuery json.RawMessage `json:"callback_query,omitempty"`
}

type fakeTGSent struct {
	ChatID      int64
	MessageID   int
	Text        string
	ReplyMarkup string
}

type fakeTGEdit struct {
	ChatID      int64
	MessageID   int
	Text        string
	ReplyMarkup string
}

type fakeTGAnswer struct {
	CallbackID string
	Text       string
}

func newFakeTG(t *testing.T) *fakeTG {
	t.Helper()
	f := &fakeTG{t: t, nextMessageID: 5000}
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.route)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// URLPattern returns the value to pass as TelegramOptions.APIEndpoint:
// "<base>/bot%s/%s" so the bot library substitutes token + method.
func (f *fakeTG) URLPattern() string {
	return f.server.URL + "/bot%s/%s"
}

func (f *fakeTG) route(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "bot") {
		http.NotFound(w, r)
		return
	}
	method := parts[1]
	_ = r.ParseForm()

	switch method {
	case "getMe":
		f.replyGetMe(w)
	case "getUpdates":
		f.replyGetUpdates(w, r)
	case "sendMessage":
		f.replySendMessage(w, r)
	case "editMessageText", "editMessageReplyMarkup":
		f.replyEditMessage(w, r)
	case "answerCallbackQuery":
		f.replyAnswerCallback(w, r)
	default:
		writeTGResult(w, json.RawMessage(`{}`))
	}
}

func (f *fakeTG) replyGetMe(w http.ResponseWriter) {
	body := json.RawMessage(`{"id":7777,"is_bot":true,"first_name":"sshgate-signer-bot","username":"signer_bot"}`)
	writeTGResult(w, body)
}

func (f *fakeTG) replyGetUpdates(w http.ResponseWriter, r *http.Request) {
	f.getUpdatesCalls.Add(1)
	timeoutSec, _ := strconv.Atoi(r.FormValue("timeout"))
	offset, _ := strconv.Atoi(r.FormValue("offset"))

	// Cap long-poll to 1s so the test isn't held hostage by the
	// backend's poll loop on shutdown. Backend uses Timeout=0 in tests
	// anyway, so this is just defensive.
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	if timeoutSec > 1 {
		deadline = time.Now().Add(time.Second)
	}
	for {
		f.mu.Lock()
		var out []fakeTGUpdate
		var keep []fakeTGUpdate
		for _, u := range f.pendingUpdates {
			if u.UpdateID >= offset {
				out = append(out, u)
			} else {
				keep = append(keep, u)
			}
		}
		if len(out) > 0 {
			f.pendingUpdates = keep
			f.mu.Unlock()
			b, _ := json.Marshal(out)
			writeTGResult(w, b)
			return
		}
		f.mu.Unlock()
		if time.Now().After(deadline) {
			writeTGResult(w, json.RawMessage(`[]`))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fakeTG) replySendMessage(w http.ResponseWriter, r *http.Request) {
	chatID, _ := strconv.ParseInt(r.FormValue("chat_id"), 10, 64)
	text := r.FormValue("text")
	rm := r.FormValue("reply_markup")
	f.mu.Lock()
	mid := f.nextMessageID
	f.nextMessageID++
	f.sentMessages = append(f.sentMessages, fakeTGSent{
		ChatID: chatID, MessageID: mid, Text: text, ReplyMarkup: rm,
	})
	f.mu.Unlock()
	body := fmt.Sprintf(`{"message_id":%d,"chat":{"id":%d,"type":"private"},"date":%d,"text":%q}`,
		mid, chatID, time.Now().Unix(), text)
	writeTGResult(w, json.RawMessage(body))
}

func (f *fakeTG) replyEditMessage(w http.ResponseWriter, r *http.Request) {
	chatID, _ := strconv.ParseInt(r.FormValue("chat_id"), 10, 64)
	mid, _ := strconv.Atoi(r.FormValue("message_id"))
	text := r.FormValue("text")
	rm := r.FormValue("reply_markup")
	f.mu.Lock()
	f.editedMessages = append(f.editedMessages, fakeTGEdit{
		ChatID: chatID, MessageID: mid, Text: text, ReplyMarkup: rm,
	})
	f.mu.Unlock()
	body := fmt.Sprintf(`{"message_id":%d,"chat":{"id":%d,"type":"private"},"date":%d,"text":%q}`,
		mid, chatID, time.Now().Unix(), text)
	writeTGResult(w, json.RawMessage(body))
}

func (f *fakeTG) replyAnswerCallback(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("callback_query_id")
	text := r.FormValue("text")
	f.mu.Lock()
	f.callbackAnswers = append(f.callbackAnswers, fakeTGAnswer{
		CallbackID: id, Text: text,
	})
	f.mu.Unlock()
	writeTGResult(w, json.RawMessage(`true`))
}

func writeTGResult(w http.ResponseWriter, result json.RawMessage) {
	body, _ := json.Marshal(struct {
		Ok     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}{Ok: true, Result: result})
	_, _ = w.Write(body)
}

// pushCallback injects a callback_query update simulating a button tap.
// data is the callback payload, e.g. "v:a:<card handle>:<challenge>".
func (f *fakeTG) pushCallback(fromID int64, username, data string, messageID int, chatID int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextUpdateID++
	uid := f.nextUpdateID
	cbID := fmt.Sprintf("cb%d", uid)
	cb := fmt.Sprintf(`{"id":%q,"from":{"id":%d,"is_bot":false,"first_name":"u","username":%q},"chat_instance":"ci","data":%q,"message":{"message_id":%d,"chat":{"id":%d,"type":"private"},"date":%d,"text":"prev"}}`,
		cbID, fromID, username, data, messageID, chatID, time.Now().Unix())
	f.pendingUpdates = append(f.pendingUpdates, fakeTGUpdate{
		UpdateID: uid, CallbackQuery: json.RawMessage(cb),
	})
}

// Snapshot helpers — lock + copy so callers don't race the server.

func (f *fakeTG) sentSnapshot() []fakeTGSent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeTGSent, len(f.sentMessages))
	copy(out, f.sentMessages)
	return out
}

func (f *fakeTG) editsSnapshot() []fakeTGEdit {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeTGEdit, len(f.editedMessages))
	copy(out, f.editedMessages)
	return out
}

func (f *fakeTG) answersSnapshot() []fakeTGAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeTGAnswer, len(f.callbackAnswers))
	copy(out, f.callbackAnswers)
	return out
}

// --- signer + telegram wiring helpers --------------------------------

// telegramStackOptions selects the lifecycle's clock and pending validity.
type telegramStackOptions struct {
	clock   elapsed.Clock // nil: elapsed.Real()
	pending time.Duration // zero: main.go's 24 h
}

// startSignerTelegram boots the real signer stack (helpers_test.go's
// approvalStack) wired as main.go's attachApprovals wires a Telegram backend:
// the TelegramBackend is the lifecycle's notifier, its linked legacy notifier
// carries v1, and its v2 callbacks are attached to the runtime before polling
// starts. The ChatStore holds the allowed user's private chat (v2 approvals
// require it), simulating a prior /start. Returns the stack, the backend and
// a cleanup func that stops polling before the stack closes.
func startSignerTelegram(t *testing.T, masterKeyPath string, fake *fakeTG, o telegramStackOptions) (*approvalStack, *backend.TelegramBackend, func()) {
	t.Helper()

	store := &backend.MemChatStore{}
	if err := store.Save(phase2ChatID); err != nil {
		t.Fatalf("ChatStore seed: %v", err)
	}
	tb, err := backend.NewTelegramBackend(backend.TelegramOptions{
		BotToken:       "phase2-test-token",
		AllowedUserID:  phase2AllowedUserID,
		ChatStore:      store,
		APIEndpoint:    fake.URLPattern(),
		Logger:         log.New(io.Discard, "", 0),
		RequestTimeout: 15 * time.Second,
		PollTimeoutSec: 0, // immediate getUpdates returns
	})
	if err != nil {
		t.Fatalf("NewTelegramBackend: %v", err)
	}
	legacy, err := backend.NewLinkedTelegramLegacyNotifier(tb)
	if err != nil {
		t.Fatalf("NewLinkedTelegramLegacyNotifier: %v", err)
	}
	stack := startApprovalStack(t, masterKeyPath, stackOptions{
		backend: tb, notifier: tb, legacy: legacy, prepare: legacy.Prepare,
		clock: o.clock, pending: o.pending,
		attach: func(r *signerkit.ApprovalRuntime) error { return tb.AttachApprovalCallbacks(r, legacy) },
	})
	backendCtx, backendCancel := context.WithCancel(context.Background())
	if err := tb.Run(backendCtx); err != nil {
		backendCancel()
		stack.cleanup()
		t.Fatalf("TelegramBackend.Run: %v", err)
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			// Polling stops first (its exit closes the v2 callbacks), then
			// the stack: socket, runtime (its cards' last edits), service.
			backendCancel()
			tb.Wait()
			stack.cleanup()
		})
	}
	return stack, tb, cleanup
}

// buildRunner constructs a real tools.Runner around the live signer
// socket and SSH key, wired for the v2 sync path (syncRunner), with a
// registry containing `alias → host:port@user`. Returns the Runner; the
// caller invokes Run / RunBatch directly.
func buildRunner(t *testing.T, socketPath, sshKeyPath string, alias, host string, port int, user string) *tools.Runner {
	t.Helper()

	regPath := filepath.Join(t.TempDir(), "servers.json")
	servers, err := registry.New(regPath)
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}

	khPath := filepath.Join(t.TempDir(), "known_hosts")
	sshClient := &sshpkg.Client{
		KeyPath:        sshKeyPath,
		KnownHostsPath: khPath,
		Timeout:        15 * time.Second,
	}

	// The gate fails CLOSED on an empty/mismatched host binding (verify.go —
	// ErrHostMismatch), and a v2 draft binds every step to the registry's
	// trusted host fingerprint. Production sources it from the TOFU pin
	// recorded at provision time; here we pin it the same way (a
	// SSHGATE_VERSION read populates known_hosts) and store it in
	// Entry.Fingerprint.
	pinCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	fp := pinContainerHostFP(pinCtx, t, sshClient, khPath)

	if err := servers.Add(alias, registry.Entry{
		Host:        host,
		Port:        port,
		User:        user,
		AddedAt:     time.Now(),
		Fingerprint: fp,
	}); err != nil {
		t.Fatalf("registry.Add: %v", err)
	}
	return syncRunner(servers, socketPath, sshClient)
}

// requireEventually polls cond until it returns true or timeout
// elapses, failing the test with msg if the deadline is hit. This is
// the test-side equivalent of testify's require.Eventually.
func requireEventually(t *testing.T, timeout time.Duration, cond func() bool, msg string, args ...any) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("requireEventually: "+msg, args...)
}

// callbackData returns every button's callback_data in a reply_markup.
func callbackData(markup string) []string {
	var m struct {
		InlineKeyboard [][]struct {
			CallbackData string `json:"callback_data"`
		} `json:"inline_keyboard"`
	}
	if json.Unmarshal([]byte(markup), &m) != nil {
		return nil
	}
	var out []string
	for _, row := range m.InlineKeyboard {
		for _, b := range row {
			out = append(out, b.CallbackData)
		}
	}
	return out
}

// v2Button returns the card's v2 callback with the given prefix ("v:a:"
// Approve, "v:d:" Deny), or "".
func v2Button(markup, prefix string) string {
	for _, d := range callbackData(markup) {
		if strings.HasPrefix(d, prefix) {
			return d
		}
	}
	return ""
}

// cardRequestID parses the "Request: <id> · Card: <handle>" line of a v2
// decision card or review part (approvalreview.DecisionCard, PackParts).
func cardRequestID(text string) string {
	const tag = "Request: "
	i := strings.Index(text, tag)
	if i < 0 {
		return ""
	}
	rest := text[i+len(tag):]
	if j := strings.IndexAny(rest, " \n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// v2Card is one decision card as the human sees it, with the review parts
// sent before it.
type v2Card struct {
	sent      fakeTGSent
	requestID string
	parts     []fakeTGSent
}

// awaitCard waits for the first v2 decision card (a sendMessage whose
// keyboard carries a v:d: callback) after the first base sends, and returns
// it with the review parts that precede it.
func (f *fakeTG) awaitCard(t *testing.T, base int) v2Card {
	t.Helper()
	var card v2Card
	requireEventually(t, 10*time.Second, func() bool {
		sent := f.sentSnapshot()
		for i := base; i < len(sent); i++ {
			if v2Button(sent[i].ReplyMarkup, "v:d:") == "" {
				continue
			}
			card = v2Card{sent: sent[i], requestID: cardRequestID(sent[i].Text)}
			for _, p := range sent[base:i] {
				if cardRequestID(p.Text) == card.requestID {
					card.parts = append(card.parts, p)
				}
			}
			return true
		}
		return false
	}, "no v2 decision card after send %d", base)
	if card.sent.ChatID != phase2ChatID {
		t.Errorf("card ChatID=%d; want the allowed user's private chat %d", card.sent.ChatID, phase2ChatID)
	}
	if card.requestID == "" {
		t.Fatalf("card has no Request: line: %q", card.sent.Text)
	}
	return card
}

// awaitApprove waits until the card offers Approve (the advisory is done:
// assist revision 1, sent with the card or edited in) and returns its
// callback data.
func (f *fakeTG) awaitApprove(t *testing.T, card v2Card) string {
	t.Helper()
	data := v2Button(card.sent.ReplyMarkup, "v:a:")
	if data != "" {
		return data
	}
	requireEventually(t, 10*time.Second, func() bool {
		for _, e := range f.editsSnapshot() {
			if e.MessageID == card.sent.MessageID {
				if d := v2Button(e.ReplyMarkup, "v:a:"); d != "" {
					data = d
					return true
				}
			}
		}
		return false
	}, "card %d never offered Approve", card.sent.MessageID)
	return data
}

// statusEdits returns the texts of every edit of message id that starts
// with "Approval: " (lifecycle EditStatus) or "signer-derived: ".
func (f *fakeTG) statusEdits(id int) []string {
	var out []string
	for _, e := range f.editsSnapshot() {
		if e.MessageID == id && (strings.HasPrefix(e.Text, "Approval: ") || strings.HasPrefix(e.Text, "signer-derived: ")) {
			out = append(out, e.Text)
		}
	}
	return out
}

// awaitStatus waits for the card's status edit text.
func (f *fakeTG) awaitStatus(t *testing.T, card v2Card, want string) {
	t.Helper()
	requireEventually(t, 10*time.Second, func() bool {
		return slices.Contains(f.statusEdits(card.sent.MessageID), want)
	}, "card %d never showed %q (status edits %v)", card.sent.MessageID, want, f.statusEdits(card.sent.MessageID))
}

// tap pushes a tap of a v2 button on the card from the allowed user, in
// the allowed user's private chat.
func (f *fakeTG) tap(card v2Card, data string) {
	f.pushCallback(phase2AllowedUserID, "operator", data, card.sent.MessageID, phase2ChatID)
}

// readAuditLines parses the audit log into a slice of records.
func readAuditLines(t *testing.T, path string) []signerkit.AuditEvent {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit %s: %v", path, err)
	}
	var out []signerkit.AuditEvent
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if line == "" {
			continue
		}
		var ev signerkit.AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

// awaitAuditDecision waits until the audit log holds the request's v2
// decision row (transition "decision...", approval.decision == want); the
// lifecycle's outbox reaches the log asynchronously.
func awaitAuditDecision(t *testing.T, path, requestID, want string) {
	t.Helper()
	var decisions []string
	requireEventually(t, 10*time.Second, func() bool {
		decisions = nil
		for _, ev := range readAuditLines(t, path) {
			a := ev.Approval
			if a == nil || a.RequestID != requestID || !strings.HasPrefix(a.Transition, ap.EventDecision) {
				continue
			}
			decisions = append(decisions, a.Decision)
			if a.Decision == want {
				return true
			}
		}
		return false
	}, "audit log has no %s decision row for request %s (decisions %v)", want, requestID, decisions)
}

// --- the test -----------------------------------------------------------

func TestPhase2EndToEnd(t *testing.T) {
	// Phase-1-style setup: SSH key + gate key generated BEFORE
	// container boot (the linuxserver image bakes the pubkey into
	// authorized_keys at startup).
	sshKeyPriv, _ := generateSSHKey(t)
	_, gatePub := generateGateKeyPair(t)
	masterKey := strings.TrimSuffix(gatePub, ".pub") + ".key"

	containerCleanup := bootContainer(t)
	t.Cleanup(containerCleanup)

	deployGateBinary(t, gatePub)

	// One fake Telegram + one signer stack (24 h pending validity) for the
	// tap scenarios. Timeout spins up its own stack on a clock it can move.
	fakeMain := newFakeTG(t)
	stackMain, _, cleanupMain := startSignerTelegram(t, masterKey, fakeMain, telegramStackOptions{})
	t.Cleanup(cleanupMain)
	runnerMain := buildRunner(t, stackMain.socket, sshKeyPriv, "test", "127.0.0.1", sshContainerPort, remoteUser)

	type runResult struct {
		out tools.RunOutput
		err error
	}
	startRun := func(runner *tools.Runner, alias, command, reason string, timeout time.Duration) <-chan runResult {
		done := make(chan runResult, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			out, err := runner.Run(ctx, tools.RunInput{Alias: alias, Command: command, Reason: reason})
			done <- runResult{out: out, err: err}
		}()
		return done
	}
	await := func(t *testing.T, done <-chan runResult, within time.Duration, what string) runResult {
		t.Helper()
		select {
		case res := <-done:
			return res
		case <-time.After(within):
			t.Fatalf("Runner.Run did not return within %s %s", within, what)
		}
		return runResult{}
	}

	t.Run("ApproveSingleWrite", func(t *testing.T) {
		// Snapshot baselines so we can spot what THIS scenario added.
		baseSent := len(fakeMain.sentSnapshot())

		// The runner blocks in its sync wait until the approve tap below.
		done := startRun(runnerMain, "test", "rm -f /tmp/test-write-1", "phase 2 approved write", 60*time.Second)

		card := fakeMain.awaitCard(t, baseSent)
		if len(card.parts) == 0 || !strings.Contains(card.parts[0].Text, "rm -f /tmp/test-write-1") {
			t.Errorf("review parts %+v do not show the command", card.parts)
		}
		approve := fakeMain.awaitApprove(t, card)

		// Inject the approve tap from the allowed user.
		fakeMain.tap(card, approve)

		res := await(t, done, 30*time.Second, "after approve")
		if res.err != nil {
			t.Fatalf("Runner.Run err=%v stdout=%q stderr=%q exit=%d",
				res.err, res.out.Stdout, res.out.Stderr, res.out.ExitCode)
		}
		if res.out.ExitCode != 0 {
			t.Errorf("ExitCode=%d; want 0 (stderr=%q)", res.out.ExitCode, res.out.Stderr)
		}
		if res.out.Kind != "write" {
			t.Errorf("Kind=%q; want write", res.out.Kind)
		}
		if !res.out.Approved {
			t.Errorf("Approved=false; want true")
		}
		if res.out.RequestID != card.requestID || res.out.ApprovalStatus != "approved" || res.out.ExecutionStatus != "succeeded" {
			t.Errorf("request %q approval %q execution %q; want the card's request %q approved and succeeded",
				res.out.RequestID, res.out.ApprovalStatus, res.out.ExecutionStatus, card.requestID)
		}

		// The card's status is edited to approved, and the audit log
		// holds the request's approved decision.
		fakeMain.awaitStatus(t, card, "Approval: approved")
		awaitAuditDecision(t, stackMain.auditPath, card.requestID, "approved")
	})

	t.Run("DenySingleWrite", func(t *testing.T) {
		baseSent := len(fakeMain.sentSnapshot())
		done := startRun(runnerMain, "test", "rm -f /tmp/test-write-2", "phase 2 denied write", 60*time.Second)

		card := fakeMain.awaitCard(t, baseSent)
		// Inject the DENY tap (Deny is on the card from the start).
		fakeMain.tap(card, v2Button(card.sent.ReplyMarkup, "v:d:"))

		res := await(t, done, 30*time.Second, "after deny")
		if res.err == nil {
			t.Fatalf("Runner.Run returned nil err on deny; want wrapped ErrDenied. out=%+v", res.out)
		}
		if !errors.Is(res.err, signpkg.ErrDenied) {
			t.Errorf("err does not wrap ErrDenied: %v", res.err)
		}
		if res.out.Denial == nil || res.out.Denial.VerdictClass != tools.VerdictApprovalDenied {
			t.Errorf("Denial = %+v; want %s", res.out.Denial, tools.VerdictApprovalDenied)
		}
		// No SSH happens on deny.
		if len(res.out.Stdout) != 0 || len(res.out.ExecutedOrdinals) != 0 {
			t.Errorf("stdout=%q executed %v on deny; the cmd should never reach the remote", res.out.Stdout, res.out.ExecutedOrdinals)
		}
		fakeMain.awaitStatus(t, card, "Approval: denied")
		awaitAuditDecision(t, stackMain.auditPath, card.requestID, "denied")
	})

	t.Run("BulkApproval", func(t *testing.T) {
		baseSent := len(fakeMain.sentSnapshot())

		type batchResult struct {
			out tools.RunBatchOutput
			err error
		}
		done := make(chan batchResult, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			out, err := runnerMain.RunBatch(ctx, tools.RunBatchInput{
				Alias: "test",
				Commands: []string{
					"touch /tmp/bulk-a",
					"touch /tmp/bulk-b",
					"touch /tmp/bulk-c",
				},
				Reason: "phase 2 bulk approval",
			})
			done <- batchResult{out: out, err: err}
		}()

		// Exactly ONE decision card for the whole batch; its review parts
		// list all three commands.
		card := fakeMain.awaitCard(t, baseSent)
		approve := fakeMain.awaitApprove(t, card)
		cards := 0
		for _, s := range fakeMain.sentSnapshot()[baseSent:] {
			if v2Button(s.ReplyMarkup, "v:d:") != "" {
				cards++
			}
		}
		if cards != 1 {
			t.Fatalf("got %d decision cards for the batch; want exactly 1", cards)
		}
		var review strings.Builder
		for _, p := range card.parts {
			review.WriteString(p.Text)
		}
		for _, c := range []string{"touch /tmp/bulk-a", "touch /tmp/bulk-b", "touch /tmp/bulk-c"} {
			if !strings.Contains(review.String(), c) {
				t.Errorf("batch review parts missing command %q: %q", c, review.String())
			}
		}

		// ONE approve tap resolves the whole batch.
		fakeMain.tap(card, approve)

		var res batchResult
		select {
		case res = <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("RunBatch did not return within 30s after approve")
		}
		if res.err != nil {
			t.Fatalf("RunBatch err=%v out=%+v", res.err, res.out)
		}
		if !res.out.Approved {
			t.Errorf("Approved=false; want true")
		}
		if res.out.Denied {
			t.Errorf("Denied=true; want false")
		}
		if len(res.out.Results) != 3 {
			t.Fatalf("len(Results)=%d; want 3", len(res.out.Results))
		}
		for i, r := range res.out.Results {
			if r.ExitCode != 0 {
				t.Errorf("Results[%d] exit=%d stderr=%q; want 0", i, r.ExitCode, r.Stderr)
			}
			if r.Skipped {
				t.Errorf("Results[%d] Skipped=true; want false", i)
			}
		}
		if res.out.RequestID != card.requestID || !slices.Equal(res.out.ExecutedOrdinals, []int{1, 2, 3}) {
			t.Errorf("request %q executed %v; want the card's request %q with [1 2 3]", res.out.RequestID, res.out.ExecutedOrdinals, card.requestID)
		}

		// All three files exist on the remote.
		stdout, _, exit, err := directUnsignedSSH(t, sshKeyPriv,
			"127.0.0.1", sshContainerPort, remoteUser, "ls /tmp/bulk-a /tmp/bulk-b /tmp/bulk-c")
		if err != nil {
			t.Fatalf("ls bulk files: %v", err)
		}
		if exit != 0 {
			t.Errorf("ls bulk files exit=%d stdout=%q; want 0 (all three should exist)", exit, stdout)
		}
		if !strings.Contains(string(stdout), "/tmp/bulk-a") ||
			!strings.Contains(string(stdout), "/tmp/bulk-b") ||
			!strings.Contains(string(stdout), "/tmp/bulk-c") {
			t.Errorf("ls bulk output missing one or more files: %q", stdout)
		}
		awaitAuditDecision(t, stackMain.auditPath, card.requestID, "approved")
	})

	t.Run("WrongUserCallbackIgnored", func(t *testing.T) {
		baseSent := len(fakeMain.sentSnapshot())
		baseAnswers := len(fakeMain.answersSnapshot())
		done := startRun(runnerMain, "test", "rm -f /tmp/test-write-4", "phase 2 wrong user", 60*time.Second)

		card := fakeMain.awaitCard(t, baseSent)
		approve := fakeMain.awaitApprove(t, card)

		// Wrong user attempts to approve.
		const wrongUserID = int64(99998)
		fakeMain.pushCallback(wrongUserID, "stranger", approve, card.sent.MessageID, phase2ChatID)

		// The backend answers "not authorized" before any v2 lookup and the
		// request stays pending: wait for the answer, then confirm the
		// run-call did NOT return.
		requireEventually(t, 5*time.Second, func() bool {
			for _, a := range fakeMain.answersSnapshot()[baseAnswers:] {
				if strings.Contains(strings.ToLower(a.Text), "not authorized") {
					return true
				}
			}
			return false
		}, "no 'not authorized' answer to the wrong user's tap")
		select {
		case res := <-done:
			t.Fatalf("Runner.Run returned %+v / err=%v after wrong-user callback; should still be pending",
				res.out, res.err)
		case <-time.After(500 * time.Millisecond):
			// good — still pending.
		}
		if edits := fakeMain.statusEdits(card.sent.MessageID); len(edits) != 0 {
			t.Fatalf("the wrong user's tap decided the card: %v", edits)
		}

		// Now inject the REAL approve tap.
		fakeMain.tap(card, approve)

		res := await(t, done, 30*time.Second, "after the authorised approve")
		if res.err != nil {
			t.Fatalf("Runner.Run err=%v after authorised approve", res.err)
		}
		if res.out.ExitCode != 0 {
			t.Errorf("ExitCode=%d after authorised approve; want 0 (stderr=%q)",
				res.out.ExitCode, res.out.Stderr)
		}
	})

	t.Run("PendingAtWaitEnd", func(t *testing.T) {
		// Sibling of Timeout: the signer keeps its default 24 h validity,
		// and the call's wait ends while the request is still pending.
		// Ruling 19 caps a sync request at 300 s, and the coordinator keeps
		// waiting to W (sync_claim_deadline - 5 s, held on both clocks) for
		// any record that expires before W, so a shortened SyncWaitBudget
		// alone no longer ends the call early (A13b D29). The coordinator's
		// clock is therefore moved: its elapsed time leaps 306 s, past W's
		// 305 s cap, while its wall clock and the signer's stay true.
		baseSent := len(fakeMain.sentSnapshot())
		runner := buildRunner(t, stackMain.socket, sshKeyPriv, "test-pending", "127.0.0.1", sshContainerPort, remoteUser)
		clock := &jumpClock{}
		runner.Clock = clock
		runner.SyncWaitBudget = 2 * time.Second
		const marker = "/tmp/test-pending-never-runs"
		done := startRun(runner, "test-pending", "touch "+marker, "phase 2 pending at the wait's end", 60*time.Second)

		card := fakeMain.awaitCard(t, baseSent)
		approve := fakeMain.awaitApprove(t, card)
		clock.JumpElapsed(306 * time.Second)

		res := await(t, done, 15*time.Second, "after its wait ended")
		if res.err == nil {
			t.Fatalf("Runner.Run returned nil err with the request pending; out=%+v", res.out)
		}
		if res.out.Denial == nil || res.out.Denial.VerdictClass != tools.VerdictApprovalPending {
			t.Errorf("Denial = %+v; want %s (err %v)", res.out.Denial, tools.VerdictApprovalPending, res.err)
		}
		if res.out.RequestID != card.requestID || res.out.ApprovalStatus != "pending" || len(res.out.ExecutedOrdinals) != 0 {
			t.Errorf("request %q approval %q executed %v; want the card's request %q, pending, nothing executed",
				res.out.RequestID, res.out.ApprovalStatus, res.out.ExecutedOrdinals, card.requestID)
		}
		// The card is still pending: no status edit.
		if edits := fakeMain.statusEdits(card.sent.MessageID); len(edits) != 0 {
			t.Fatalf("card decided before the late tap: %v", edits)
		}

		// A later approve tap decides the record, and the returned call
		// executes nothing: the signer shows it approved and never claimed,
		// and the marker never appears on the remote.
		fakeMain.tap(card, approve)
		fakeMain.awaitStatus(t, card, "Approval: approved")
		client := &signpkg.ApprovalClient{SocketPath: stackMain.socket}
		time.Sleep(2 * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		summary, err := client.Get(ctx, card.requestID)
		if err != nil {
			t.Fatalf("Get %s: %v", card.requestID, err)
		}
		if summary.ApprovalStatus != ap.ApprovalApproved || summary.ExecutionStatus != ap.ExecutionNone {
			t.Errorf("record approval %q execution %q; want approved and never claimed (%q)",
				summary.ApprovalStatus, summary.ExecutionStatus, ap.ExecutionNone)
		}
		_, stderr, exit, err := directUnsignedSSH(t, sshKeyPriv, "127.0.0.1", sshContainerPort, remoteUser, "ls "+marker)
		if err != nil || exit == 0 {
			t.Errorf("ls %s: exit=%d err=%v stderr=%q; the late-approved command must not have run", marker, exit, err, stderr)
		}
	})

	t.Run("Timeout", func(t *testing.T) {
		// Fresh signer + Telegram pair with pending_validity = 5m on a
		// clock this test moves: the request expires by the lifecycle's own
		// clock (OQ1), and the sync call returns approval_timeout (E26).
		fakeTO := newFakeTG(t)
		clock := &jumpClock{}
		stackTO, _, cleanupTO := startSignerTelegram(t, masterKey, fakeTO, telegramStackOptions{clock: clock, pending: 5 * time.Minute})
		t.Cleanup(cleanupTO)
		runnerTO := buildRunner(t, stackTO.socket, sshKeyPriv, "test-to", "127.0.0.1", sshContainerPort, remoteUser)

		done := startRun(runnerTO, "test-to", "rm -f /tmp/test-timeout", "phase 2 timeout", 60*time.Second)
		card := fakeTO.awaitCard(t, 0)

		start := time.Now()
		clock.Jump(5*time.Minute + time.Second)
		res := await(t, done, 15*time.Second, "after the signer's clock passed the request's validity")
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("timeout took %s after the expiry; want a few seconds", elapsed)
		}
		if res.err == nil {
			t.Fatalf("Runner.Run returned nil err on timeout; want wrapped ErrTimeout. out=%+v", res.out)
		}
		if !errors.Is(res.err, signpkg.ErrTimeout) {
			t.Errorf("err does not wrap ErrTimeout: %v", res.err)
		}
		if res.out.Denial == nil || res.out.Denial.VerdictClass != tools.VerdictApprovalTimeout {
			t.Errorf("Denial = %+v; want %s", res.out.Denial, tools.VerdictApprovalTimeout)
		}
		if res.out.RequestID != card.requestID || res.out.ApprovalStatus != "expired" || len(res.out.ExecutedOrdinals) != 0 {
			t.Errorf("request %q approval %q executed %v; want the card's request %q expired with nothing executed",
				res.out.RequestID, res.out.ApprovalStatus, res.out.ExecutedOrdinals, card.requestID)
		}
		fakeTO.awaitStatus(t, card, "Approval: expired")
	})

	t.Run("NoGoroutineLeaks", func(t *testing.T) {
		// Force the heavy lifetimes registered via t.Cleanup to run
		// BEFORE goleak inspects, by triggering them explicitly. The
		// parent test's t.Cleanup will re-invoke them via sync.Once
		// (idempotent).
		cleanupMain()
		containerCleanup()

		goleak.VerifyNone(t,
			// Same exclusions as Phase 1 — see comment there.
			goleak.IgnoreTopFunction("os/exec.(*Cmd).watchCtx"),
			goleak.IgnoreTopFunction("internal/poll.runtime_pollWait"),
			// The bot library's HTTP client may park idle connections
			// briefly after the server closes. The httptest server's
			// Close() reaps them, but on heavily loaded test runners
			// the reap can lag a few ms past goleak's check.
			goleak.IgnoreTopFunction("net/http.(*persistConn).readLoop"),
			goleak.IgnoreTopFunction("net/http.(*persistConn).writeLoop"),
		)
	})
}
