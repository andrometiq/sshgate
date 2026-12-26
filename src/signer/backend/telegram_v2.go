package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
)

var errApprovalSendBudget = errors.New("telegram: approval send budget exhausted")

var _ lifecycle.Notifier = (*TelegramBackend)(nil)

type approvalBurst struct {
	backend  *TelegramBackend
	deadline time.Time
}

// Burst holds the policy lock across transport calls and the actor's commits.
func (t *TelegramBackend) Burst(ctx context.Context, fn func(lifecycle.BurstSession) error) error {
	return t.burst(ctx, func(b *approvalBurst) error { return fn(b) })
}

// burst runs fn as one contiguous burst: no card, review part or other burst
// interleaves, and every call shares one 60 s send budget (E50). The budget
// starts once the chat's last 429 wait is over, so a burst queued behind a
// limited one is not failed by that wait. A burst also waits before taking
// the lock, where ctx can end the wait; a goroutine parked on Lock cannot be
// cancelled.
func (t *TelegramBackend) burst(ctx context.Context, fn func(*approvalBurst) error) error {
	limit := &t.commandRefusals.chatLimit
	if err := limit.wait(ctx); err != nil {
		return err
	}
	t.policyNotifyMu.Lock()
	defer t.policyNotifyMu.Unlock()
	if err := limit.wait(ctx); err != nil {
		return err
	}
	return fn(&approvalBurst{backend: t, deadline: time.Now().Add(60 * time.Second)})
}

// maxChatWait bounds how long Telegram's untrusted retry_after can hold back
// later bursts; a longer wait costs one more failed burst per period.
const maxChatWait = 10 * time.Minute

// chatLimit remembers when Telegram next allows a call to the approval chat:
// every 429 on the approval path moves it, never earlier.
type chatLimit struct {
	mu        sync.Mutex
	notBefore time.Time
}

// note moves the not-before time to the end of a 429's retry_after.
func (l *chatLimit) note(err error) {
	var apiError *tgbotapi.Error
	if !errors.As(err, &apiError) || apiError.Code != 429 || apiError.RetryAfter <= 0 {
		return
	}
	// Bound before converting Telegram's untrusted integer.
	wait := maxChatWait
	if int64(apiError.RetryAfter) < int64(maxChatWait/time.Second) {
		wait = time.Duration(apiError.RetryAfter) * time.Second
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if until := time.Now().Add(wait); until.After(l.notBefore) {
		l.notBefore = until
	}
}

// wait returns once the not-before time has passed, or with ctx's error.
func (l *chatLimit) wait(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		left := time.Until(l.notBefore)
		l.mu.Unlock()
		if left <= 0 {
			return nil
		}
		timer := time.NewTimer(left)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (t *TelegramBackend) approvalChat() (int64, error) {
	chat, ok, err := t.chatStore.Load()
	if err != nil {
		return 0, errors.New("telegram: linked chat unavailable")
	}
	if !ok || chat != t.allowedUserID {
		return 0, errors.New("telegram: v2 approvals require the allowed user's private chat")
	}
	return chat, nil
}

func approvalView(n lifecycle.Notification) (ar.View, error) {
	view, _, err := approvalViewWithSnapshot(n)
	return view, err
}

func approvalViewWithSnapshot(n lifecycle.Notification) (ar.View, ar.ReviewSnapshot, error) {
	snapshot, err := ar.DecodeSnapshot(n.Snapshot)
	if err != nil {
		return ar.View{}, ar.ReviewSnapshot{}, err
	}
	if (n.Revision == 0 && n.AssistState != ap.AssistPreparing) || (n.Revision == 1 && n.AssistState != ap.AssistReady && n.AssistState != ap.AssistUnavailable) || n.Revision < 0 || n.Revision > 1 {
		return ar.View{}, ar.ReviewSnapshot{}, errors.New("telegram: inconsistent assist revision")
	}
	view, err := ar.BuildView(snapshot, ar.Assist{State: n.AssistState, Reason: n.AssistReason, Result: n.Assist, Check: n.Check, ReplacesChecked: n.ReplacesChecked})
	if err != nil {
		return ar.View{}, ar.ReviewSnapshot{}, err
	}
	if !ap.ValidRequesterSub(snapshot.Requester) {
		return ar.View{}, ar.ReviewSnapshot{}, errors.New("telegram: invalid local snapshot principal")
	}
	view.Headlines = append(view.Headlines, "Record: "+ap.RecordHandle(ap.RecordKey(snapshot.Requester, snapshot.RequestID)))
	if n.PickupSeconds > 0 && snapshot.Kind.ExecutionApplicable() {
		view.Headlines = append(view.Headlines, pickupLine(n, snapshot))
	} else if snapshot.Kind.ExecutionApplicable() && !slices.Contains(view.Headlines, ar.LineNoAccount) {
		view.Headlines = append(view.Headlines, ar.LineNoAccount)
	}
	return view, snapshot, nil
}

func snapshotTTLRange(n lifecycle.Notification, snapshot ar.ReviewSnapshot) (minTTL, maxTTL int) {
	switch snapshot.Kind {
	case ap.KindCommandJob:
		for _, step := range snapshot.Steps {
			if step.TTLSeconds <= 0 {
				continue
			}
			if minTTL == 0 || step.TTLSeconds < minTTL {
				minTTL = step.TTLSeconds
			}
			if step.TTLSeconds > maxTTL {
				maxTTL = step.TTLSeconds
			}
		}
	case ap.KindTransfer:
		if snapshot.Transfer != nil && snapshot.Transfer.TTLSeconds > 0 {
			minTTL, maxTTL = snapshot.Transfer.TTLSeconds, snapshot.Transfer.TTLSeconds
		}
	}
	if n.MinEffTTL > 0 {
		if minTTL == 0 || n.MinEffTTL < minTTL {
			minTTL = n.MinEffTTL
		}
		if maxTTL == 0 {
			maxTTL = n.MinEffTTL
		}
	}
	return minTTL, maxTTL
}

func pickupLine(n lifecycle.Notification, snapshot ar.ReviewSnapshot) string {
	if n.PickupText != "" {
		return n.PickupText
	}
	minTTL, maxTTL := snapshotTTLRange(n, snapshot)
	if minTTL <= 0 {
		return fmt.Sprintf("After you approve, nothing is signed until the agent picks it up (within %d s).", n.PickupSeconds)
	}
	validity := fmt.Sprintf("%d s", minTTL)
	if maxTTL > minTTL {
		validity = fmt.Sprintf("%d–%d s", minTTL, maxTTL)
	}
	return fmt.Sprintf("After you approve, nothing is signed until the agent picks it up (within %d s). Each command's signature is then valid for %s.", n.PickupSeconds, validity)
}

func (t *TelegramBackend) logf(format string, args ...any) {
	if t != nil && t.logger != nil {
		t.logger.Printf(format, args...)
	}
}

func (b *approvalBurst) SendParts(ctx context.Context, n lifecycle.Notification) ([]int64, error) {
	view, err := approvalView(n)
	if err != nil {
		b.backend.logf("v2 approval parts (%s): %v", n.Handle, err)
		return nil, err
	}
	parts, err := ar.PackParts(view, n.Handle)
	if err != nil {
		b.backend.logf("v2 approval parts (%s): %v", n.Handle, err)
		return nil, err
	}
	chat, err := b.backend.approvalChat()
	if err != nil {
		b.backend.logf("v2 approval parts (%s): %v", n.Handle, err)
		return nil, err
	}
	ids := make([]int64, 0, len(parts))
	for _, part := range parts {
		id, err := b.send(ctx, tgbotapi.NewMessage(chat, part))
		if err != nil {
			b.backend.logf("v2 approval parts (%s): %v", n.Handle, err)
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func approvalCard(n lifecycle.Notification) (string, tgbotapi.InlineKeyboardMarkup, error) {
	if !ap.ValidCardHandle(n.Handle) || !ap.ValidChallenge(n.Challenge) {
		return "", tgbotapi.InlineKeyboardMarkup{}, errors.New("telegram: invalid card identity")
	}
	view, snapshot, err := approvalViewWithSnapshot(n)
	if err != nil {
		return "", tgbotapi.InlineKeyboardMarkup{}, err
	}
	text, err := ar.DecisionCard(view, n.Handle, len(n.PartMessageIDs), n.PartsHandle)
	if err != nil {
		return "", tgbotapi.InlineKeyboardMarkup{}, err
	}
	deny := voteRow(view.DenyLabel, "d", n.Handle, n.Challenge)
	if n.Revision != 1 {
		return text, tgbotapi.NewInlineKeyboardMarkup(deny), nil
	}
	rows := [][]tgbotapi.InlineKeyboardButton{voteRow(view.ApproveLabel, "a", n.Handle, n.Challenge), deny}
	rows = append(rows, approvalCapRows(n, snapshot)...)
	return text, tgbotapi.NewInlineKeyboardMarkup(rows...), nil
}

// voteRow is one button that has its row to itself: Approve names servers, and
// a phone cuts the text of a button that shares its row.
func voteRow(label, verb, handle, challenge string) []tgbotapi.InlineKeyboardButton {
	return tgbotapi.NewInlineKeyboardRow(tgbotapi.NewInlineKeyboardButtonData(label, "v:"+verb+":"+handle+":"+challenge))
}

func approvalCapRows(n lifecycle.Notification, snapshot ar.ReviewSnapshot) [][]tgbotapi.InlineKeyboardButton {
	suffix := ar.ApproveSuffix(snapshot)
	var rows [][]tgbotapi.InlineKeyboardButton
	switch {
	case n.PickupSeconds > 0 && snapshot.Kind.ExecutionApplicable():
		_, maxTTL := snapshotTTLRange(n, snapshot)
		for i := len(ap.ValidityCapPresetsExec) - 1; i >= 0; i-- {
			sec := ap.ValidityCapPresetsExec[i]
			if sec >= maxTTL {
				continue
			}
			label := fmt.Sprintf("Approve · valid %d s", sec) + suffix
			data := fmt.Sprintf("v:a%d:%s:%s", i, n.Handle, n.Challenge)
			rows = append(rows, tgbotapi.NewInlineKeyboardRow(tgbotapi.NewInlineKeyboardButtonData(label, data)))
		}
	case snapshot.Kind == ap.KindStandingGrant && !snapshot.Legacy && snapshot.Grant != nil:
		dur := snapshot.Grant.DurationSeconds
		for i := len(ap.ValidityCapPresetsGrant) - 1; i >= 0; i-- {
			sec := ap.ValidityCapPresetsGrant[i]
			if int64(sec) >= dur {
				continue
			}
			label := "Approve · " + formatGrantCapDuration(sec) + suffix
			data := fmt.Sprintf("v:a%d:%s:%s", i, n.Handle, n.Challenge)
			rows = append(rows, tgbotapi.NewInlineKeyboardRow(tgbotapi.NewInlineKeyboardButtonData(label, data)))
		}
	}
	return rows
}

func formatGrantCapDuration(sec int) string {
	switch {
	case sec%3600 == 0:
		return fmt.Sprintf("%d h", sec/3600)
	case sec%60 == 0:
		return fmt.Sprintf("%d min", sec/60)
	default:
		return fmt.Sprintf("%d s", sec)
	}
}

func (b *approvalBurst) SendCard(ctx context.Context, n lifecycle.Notification) (int64, error) {
	text, keyboard, err := approvalCard(n)
	if err != nil {
		b.backend.logf("v2 approval card (%s): %v", n.Handle, err)
		return 0, err
	}
	chat, err := b.backend.approvalChat()
	if err != nil {
		b.backend.logf("v2 approval card (%s): %v", n.Handle, err)
		return 0, err
	}
	msg := tgbotapi.NewMessage(chat, text)
	msg.ReplyMarkup = keyboard
	id, err := b.send(ctx, msg)
	if err != nil {
		b.backend.logf("v2 approval card (%s): %v", n.Handle, err)
		return 0, err
	}
	return id, nil
}

// send sends one message without a link preview: a review or list carries
// agent text, and a URL in it must not render as a preview box.
func (b *approvalBurst) send(ctx context.Context, msg tgbotapi.MessageConfig) (int64, error) {
	msg.DisableWebPagePreview = true
	return b.sendRequest(ctx, func(ctx context.Context) (*tgbotapi.APIResponse, error) {
		return b.backend.approvalRequest(ctx, msg)
	})
}

func (b *approvalBurst) sendRequest(ctx context.Context, request func(context.Context) (*tgbotapi.APIResponse, error)) (int64, error) {
	budget, cancel := context.WithDeadlineCause(ctx, b.deadline, errApprovalSendBudget)
	defer cancel()
	for {
		if budget.Err() != nil {
			return 0, context.Cause(budget)
		}
		response, err := request(budget)
		if err != nil && budget.Err() != nil {
			return 0, context.Cause(budget)
		}
		if err == nil {
			var sent tgbotapi.Message
			if err = json.Unmarshal(response.Result, &sent); err != nil || sent.MessageID <= 0 {
				return 0, errors.New("telegram: invalid sent message receipt")
			}
			return int64(sent.MessageID), nil
		}
		retry, waitErr := waitRateLimit(budget, err, false)
		if waitErr != nil {
			return 0, waitErr
		}
		if !retry {
			return 0, fmt.Errorf("telegram: send approval: %s", redactToken(err))
		}
	}
}

// waitRateLimit waits out a 429's retry_after (E50) and reports whether to
// try again: false for any other error, and the budget's cause when the
// budget ends the wait. A burst's send whose retry_after outlasts the budget
// waits the budget out (spec A8); a spread wait, which no other call queues
// behind (a status or offer edit), fails at once instead. A spread wait also
// grows by a random amount up to retry_after again, so concurrent edits do
// not retry together.
func waitRateLimit(budget context.Context, err error, spread bool) (bool, error) {
	var apiError *tgbotapi.Error
	deadline, bounded := budget.Deadline()
	if !errors.As(err, &apiError) || apiError.Code != 429 || apiError.RetryAfter <= 0 || !bounded {
		return false, nil
	}
	remaining := time.Until(deadline)
	// Compare in seconds before converting Telegram's untrusted integer.
	if int64(apiError.RetryAfter) > int64(remaining/time.Second) {
		if spread {
			return false, errApprovalSendBudget
		}
		<-budget.Done()
		return false, context.Cause(budget)
	}
	delay := time.Duration(apiError.RetryAfter) * time.Second
	if room := min(delay, remaining-delay); spread && room > 0 {
		delay += rand.N(room)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-budget.Done():
		return false, context.Cause(budget)
	case <-timer.C:
		return true, nil
	}
}

// A per-call client copy attaches cancellation without changing the shared bot.
type approvalHTTPClient struct {
	context context.Context
	client  tgbotapi.HTTPClient
}

func (c approvalHTTPClient) Do(r *http.Request) (*http.Response, error) {
	return c.client.Do(r.WithContext(c.context))
}
func (t *TelegramBackend) approvalRequest(ctx context.Context, config tgbotapi.Chattable) (*tgbotapi.APIResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bot := *t.bot
	bot.Debug = false
	bot.Client = approvalHTTPClient{context: ctx, client: t.bot.Client}
	response, err := bot.Request(config)
	t.commandRefusals.chatLimit.note(err)
	return response, err
}

func (t *TelegramBackend) EditCard(ctx context.Context, id int64, n lifecycle.Notification) (lifecycle.EditOutcome, error) {
	text, keyboard, err := approvalCard(n)
	if err != nil {
		return lifecycle.EditFailed, err
	}
	chat, err := t.approvalChat()
	if err != nil {
		return lifecycle.EditFailed, err
	}
	if id <= 0 {
		return lifecycle.EditFailed, errors.New("telegram: invalid card message ID")
	}
	edit := tgbotapi.NewEditMessageTextAndMarkup(chat, int(id), text, keyboard)
	edit.DisableWebPagePreview = true
	_, err = t.approvalRequest(ctx, edit)
	if err == nil {
		return lifecycle.EditConfirmed, nil
	}
	var apiError *tgbotapi.Error
	if errors.As(err, &apiError) {
		if apiError.Code == 400 && strings.Contains(apiError.Message, "message is not modified") {
			return lifecycle.EditConfirmed, nil
		}
		if apiError.Code >= 400 && apiError.Code < 500 && apiError.Code != 429 {
			return lifecycle.EditFailed, fmt.Errorf("telegram: edit approval: %s", redactToken(err))
		}
	}
	return lifecycle.EditPossible, fmt.Errorf("telegram: edit approval: %s", redactToken(err))
}

// textEdit replaces a message's text and removes its buttons.
func (t *TelegramBackend) textEdit(id int64, text string) (tgbotapi.EditMessageTextConfig, error) {
	chat, err := t.approvalChat()
	if err != nil {
		return tgbotapi.EditMessageTextConfig{}, err
	}
	if id <= 0 {
		return tgbotapi.EditMessageTextConfig{}, errors.New("telegram: invalid message ID")
	}
	return tgbotapi.NewEditMessageTextAndMarkup(chat, int(id), text, noButtons()), nil
}

// noButtons is an empty keyboard: an edit carrying it removes every button.
func noButtons() tgbotapi.InlineKeyboardMarkup {
	return tgbotapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgbotapi.InlineKeyboardButton{}}
}

// requestEdit returns the transport's error unredacted, for the caller to
// classify; "message is not modified" counts as success.
func (t *TelegramBackend) requestEdit(ctx context.Context, edit tgbotapi.Chattable) error {
	_, err := t.approvalRequest(ctx, edit)
	var apiError *tgbotapi.Error
	if errors.As(err, &apiError) && apiError.Code == 400 && strings.Contains(apiError.Message, "message is not modified") {
		return nil
	}
	return err
}

// MarkIncomplete makes one attempt to replace a card that failed mid-burst
// with a fixed not-approvable text and to remove its buttons.
func (t *TelegramBackend) MarkIncomplete(ctx context.Context, id int64) error {
	edit, err := t.textEdit(id, "INCOMPLETE — NOT APPROVABLE")
	if err != nil {
		return err
	}
	if err := t.requestEdit(ctx, edit); err != nil {
		return fmt.Errorf("telegram: edit approval: %s", redactToken(err))
	}
	return nil
}

// EditStatus makes a display state's one best-effort edit (E49). It honors a
// 429's retry_after inside the 60 s send budget, as sends do (E50), spread so
// that the edits a large confirm starts do not retry together. The actor
// records the state and drops this error, so the notifier is its one owner and
// logs it here.
func (t *TelegramBackend) EditStatus(ctx context.Context, id int64, display lifecycle.StatusDisplay) error {
	err := t.editStatus(ctx, id, display)
	if err != nil && t.logger != nil {
		t.logger.Printf("approval status edit failed: %v", err)
	}
	return err
}

func (t *TelegramBackend) editStatus(ctx context.Context, id int64, display lifecycle.StatusDisplay) error {
	text, err := approvalStatusText(display)
	if err != nil {
		return err
	}
	edit, err := t.textEdit(id, text)
	if err != nil {
		return err
	}
	return t.spreadEdit(ctx, edit)
}

// spreadEdit makes an edit that nothing queues behind, outside the policy
// lock and in its own 60 s budget: its retries spread out, and a 429 wait
// that cannot fit fails at once.
func (t *TelegramBackend) spreadEdit(ctx context.Context, edit tgbotapi.Chattable) error {
	budget, cancel := context.WithTimeoutCause(ctx, 60*time.Second, errApprovalSendBudget)
	defer cancel()
	return t.retryEdit(budget, edit, true)
}

// retryEdit makes an edit, honoring 429 until budget ends (E50).
func (t *TelegramBackend) retryEdit(budget context.Context, edit tgbotapi.Chattable, spread bool) error {
	for {
		err := t.requestEdit(budget, edit)
		if err == nil {
			return nil
		}
		if budget.Err() != nil {
			return context.Cause(budget)
		}
		retry, waitErr := waitRateLimit(budget, err, spread)
		if waitErr != nil {
			return waitErr
		}
		if !retry {
			return fmt.Errorf("telegram: edit approval: %s", redactToken(err))
		}
	}
}

// listStatusTexts say what became of an approved enrollment, or that a change of
// the list ended a request. The signer did it itself, so they name no source.
var listStatusTexts = map[string]string{
	ap.StateEnrollApplied:     "Approval: approved. The server list is saved.",
	ap.StateEnrollListChanged: "Approval: approved, but NOT applied. The list changed: ask again.",
	ap.StateEnrollWriteFailed: "Approval: approved, but the server list is NOT saved. New transfer keys on the card may be: ask again.",
	ap.StateEnrollRestart:     "Approval: approved, but the server list is NOT saved: the signer restarted. New transfer keys on the card may be: ask again.",
	ap.StateEnrollNoOutcome:   "Approval: approved. Not known yet whether the list was saved.",

	ap.StateCanceledListChanged: "Approval: canceled. The server list changed: ask again.",
}

// approvalStatusText renders E49's display states. An execution state shows
// its source label, an approval terminal none. The lifecycle picks the label
// (StatusDisplay.Label); a state with no label or the other source's is refused.
func approvalStatusText(display lifecycle.StatusDisplay) (string, error) {
	if display.Text != "" {
		return display.Text, nil
	}
	state := display.State
	text, label := "", lifecycle.LabelSignerDerived
	switch {
	case state == "approved" || state == "denied" || state == "canceled" || state == "expired" || state == "error":
		if display.Label != "" {
			return "", errors.New("telegram: approval terminal " + strconv.Quote(state) + " carries a source label")
		}
		return "Approval: " + state, nil
	case listStatusTexts[state] != "":
		if display.Label != "" {
			return "", errors.New("telegram: server list state " + strconv.Quote(state) + " carries a source label")
		}
		return listStatusTexts[state], nil
	case state == string(ap.ExecutionExecuting) || ap.JobClass(state).Valid():
		text, label = state, lifecycle.LabelClientReported
	case state == string(ap.ExecutionExpiredUnclaimed):
		text = "approved — not executed: nothing claimed it before its signatures expired"
	case state == string(ap.ExecutionUnreported):
		text = "approved and claimed — no execution report arrived; outcome unknown"
	case state == string(ap.ExecutionNotExecutable):
		switch display.Reason {
		case ap.MintReasonGrantNotLive:
			text = "not_executable: grant_not_live — approved by a standing grant that was revoked, replaced or lost before execution"
		case ap.MintReasonRevoked:
			text = "approved — revoked before it ran"
		case ap.MintReasonStaleTransferKey, ap.MintReasonReservedVerb, ap.MintReasonClockSkew, ap.MintReasonSigningFailed:
			text = "not_executable: " + display.Reason
		default:
			return "", errors.New("telegram: invalid not_executable reason " + strconv.Quote(display.Reason))
		}
	default:
		return "", errors.New("telegram: unsupported approval display state " + strconv.Quote(state))
	}
	if display.Label != label {
		return "", errors.New("telegram: execution state " + strconv.Quote(state) + " needs label " + strconv.Quote(label) + ", got " + strconv.Quote(display.Label))
	}
	return display.Label + ": " + text, nil
}
