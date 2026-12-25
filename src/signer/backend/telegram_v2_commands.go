package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const approvalUpdateLimit = 100
const commandRefusalInterval = time.Minute

type commandRefusalState struct {
	origin                time.Time
	strangerDeadline      time.Duration
	wrongUser, notPrivate uint64
	replyAfter            time.Duration
	replyLimited          bool
	// chatLimit is no command refusal: it rides on the lane's one per-backend
	// struct until it gets its own TelegramBackend field (telegram.go).
	chatLimit chatLimit
}

// The poller flushes on its next iteration after the interval, including idle polls.
// Counts contain no message text, user identifiers or chat identifiers.
func (t *TelegramBackend) flushCommandRefusals() {
	s := &t.commandRefusals
	if (s.wrongUser == 0 && s.notPrivate == 0) || t.commandElapsed() < s.strangerDeadline {
		return
	}
	transition := fmt.Sprintf("command_refused{count=%d,wrong_user=%d,not_private=%d}", saturatingCommandCount(s.wrongUser, s.notPrivate), s.wrongUser, s.notPrivate)
	err := t.writeCommandRefusal(transition, false)
	t.logger.Printf("%s audit_failed=%t", transition, err != nil)
	s.wrongUser, s.notPrivate = 0, 0
}

func saturatingCommandCount(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}

func (t *TelegramBackend) commandElapsed() time.Duration {
	if t.approvalCallbacks != nil {
		return t.approvalCallbacks.runtime.Legacy().CallbackElapsed()
	}
	if t.commandRefusals.origin.IsZero() {
		t.commandRefusals.origin = time.Now()
	}
	return time.Since(t.commandRefusals.origin)
}

func (t *TelegramBackend) countCommandRefusal(reason string) {
	t.flushCommandRefusals()
	s := &t.commandRefusals
	if s.wrongUser == 0 && s.notPrivate == 0 {
		s.strangerDeadline = t.commandElapsed() + commandRefusalInterval
	}
	if reason == "wrong_user" {
		s.wrongUser = saturatingCommandCount(s.wrongUser, 1)
	} else {
		s.notPrivate = saturatingCommandCount(s.notPrivate, 1)
	}
}

func (t *TelegramBackend) writeCommandRefusal(transition string, replay bool) error {
	if t.CommandAudit != nil {
		return t.CommandAudit.Write(signerkit.AuditEvent{TS: time.Now(), Status: "approval-" + transition, Approval: &ap.AuditMetadata{Transition: transition, Replay: replay}})
	}
	return nil
}

// handleApprovalCommand runs a registered queue command only for the allowed
// user, in a private chat whose ID is theirs, not forwarded and not
// redelivered (E64); /start keeps its legacy handler. A command is refused
// while the linked chat is not that private chat, since no reply could reach it.
func (t *TelegramBackend) handleApprovalCommand(m *tgbotapi.Message, forwarded bool) {
	reason := "unknown_command"
	switch {
	case m.From == nil || m.From.ID != t.allowedUserID:
		reason = "wrong_user"
	case m.Chat == nil || !m.Chat.IsPrivate() || m.Chat.ID != t.allowedUserID:
		reason = "not_private"
	case forwarded || m.ForwardFrom != nil || m.ForwardFromChat != nil || m.ForwardFromMessageID != 0 || m.ForwardSignature != "" || m.ForwardSenderName != "" || m.ForwardDate != 0 || m.IsAutomaticForward:
		reason = "forwarded"
	case t.commandDrain:
		reason = "redelivered"
	default:
		if handler := t.approvalCommands[m.Command()]; handler != nil {
			if _, err := t.approvalChat(); err != nil {
				t.logger.Printf("telegram /%s refused: no linked private chat", m.Command())
				t.auditCommandRefusal(m.Command(), "no_private_chat")
				return
			}
			handler(m)
			return
		}
	}
	if reason == "wrong_user" || reason == "not_private" {
		t.countCommandRefusal(reason)
		return
	}
	now := t.commandElapsed()
	t.flushCommandRefusals()
	s := &t.commandRefusals
	// One refusal per minute bounds both audit work and shared notification capacity.
	if s.replyLimited && now < s.replyAfter {
		return
	}
	s.replyLimited, s.replyAfter = true, now+commandRefusalInterval
	if err := t.writeCommandRefusal("command_refused{"+reason+"}", reason == "redelivered"); err != nil {
		t.logger.Print("telegram command refusal audit failed")
	}
	t.replyToLinkedDM("command refused: "+reason, "send command refusal")
}

// replyToLinkedDM queues a command's reply to the linked private chat only,
// never to the chat the command came from (E64). A reply can quote agent text
// (E65), so it shows no link preview. rows are its buttons.
func (t *TelegramBackend) replyToLinkedDM(text, logPrefix string, rows ...[]tgbotapi.InlineKeyboardButton) {
	chat, err := t.approvalChat()
	if err != nil {
		t.logger.Printf("%s: no linked private chat", logPrefix)
		return
	}
	message := tgbotapi.NewMessage(chat, text)
	message.DisableWebPagePreview = true
	if len(rows) > 0 {
		message.ReplyMarkup = tgbotapi.NewInlineKeyboardMarkup(rows...)
	}
	t.enqueueNotification(func() {
		if _, err := t.bot.Send(message); err != nil {
			t.logger.Printf("%s: %s", logPrefix, redactToken(err))
		}
	})
}

// queueBurst runs fn on a notification worker as one burst to the linked
// private chat: in order, never interleaved with a card's messages, and
// honoring 429 inside the 60 s send budget (E50). When fn fails, the failure
// is logged, failed runs if set, and notice goes out in a burst of its own,
// so the operator is not left with a list cut short and no word.
func (t *TelegramBackend) queueBurst(logPrefix, notice string, fn func(context.Context, *approvalBurst, int64) error, failed func()) {
	ctx := t.approvalCallbacks.ctx
	t.enqueueNotification(func() {
		err := t.chatBurst(ctx, fn)
		if err == nil {
			return
		}
		t.logger.Printf("%s: %v", logPrefix, err)
		if failed != nil {
			failed()
		}
		err = t.chatBurst(ctx, func(ctx context.Context, b *approvalBurst, chat int64) error {
			_, err := b.send(ctx, tgbotapi.NewMessage(chat, notice))
			return err
		})
		if err != nil {
			t.logger.Printf("%s notice: %v", logPrefix, err)
		}
	})
}

func (t *TelegramBackend) chatBurst(ctx context.Context, fn func(context.Context, *approvalBurst, int64) error) error {
	return t.burst(ctx, func(b *approvalBurst) error {
		chat, err := t.approvalChat()
		if err != nil {
			return err
		}
		return fn(ctx, b, chat)
	})
}

// queueOfferEdit edits an offer on a notification worker as a status edit
// is (spreadEdit): it takes no policy lock and waits behind no burst.
func (t *TelegramBackend) queueOfferEdit(logPrefix string, edit func(chat int64) tgbotapi.Chattable) {
	ctx := t.approvalCallbacks.ctx
	t.enqueueNotification(func() {
		chat, err := t.approvalChat()
		if err == nil {
			err = t.spreadEdit(ctx, edit(chat))
		}
		if err != nil {
			t.logger.Printf("%s: %v", logPrefix, err)
		}
	})
}

// auditCommandRefusal audits a refusal after the gate, without the argument.
// An ambiguous id is an E64 gate reason (gap ruling 4).
func (t *TelegramBackend) auditCommandRefusal(command, reason string) {
	family := command + "_refused"
	if reason == "ambiguous_id" {
		family = "command_refused"
	}
	if err := t.writeCommandRefusal(family+"{"+reason+"}", false); err != nil {
		t.logger.Printf("telegram %s refusal audit failed", command)
	}
}

func (t *TelegramBackend) refuseCommand(command, reply, reason string) {
	t.auditCommandRefusal(command, reason)
	t.replyToLinkedDM(reply, "send "+command+" reply")
}

// approvalOperator is the allowed user's operator ID; on local Telegram the
// one allowed user is both approver and admin (§1.3 item 4).
func (t *TelegramBackend) approvalOperator() string {
	return "telegram:" + strconv.FormatInt(t.allowedUserID, 10)
}

// resolveRefusal maps an admin-addressing error (E64) to the operator reply
// and the audit reason; ok is false for any other error.
func resolveRefusal(err error, usage string) (reply, reason string, ok bool) {
	var coded *ap.CodeError
	switch {
	case callbackUnavailable(err):
		return "signer recovering — try again", "recovering", true
	case errors.As(err, &coded) && coded.Code == ap.CodeNotFound:
		return "no record matches that id", "not_found", true
	case errors.As(err, &coded) && coded.Code == ap.CodeInvalidRequest && strings.HasPrefix(coded.Msg, "ambiguous"):
		return coded.Msg, "ambiguous_id", true
	case errors.As(err, &coded) && coded.Code == ap.CodeInvalidRequest:
		return usage, "usage", true
	}
	return "", "", false
}

// handleRenotify runs only after the E64 gate. It applies Renotify to the one
// record the id resolves to; each refusal is audited without the argument.
func (t *TelegramBackend) handleRenotify(m *tgbotapi.Message) {
	reply, refusal := t.renotify(strings.TrimSpace(m.CommandArguments()))
	if refusal != "" {
		t.auditCommandRefusal("renotify", refusal)
	}
	t.replyToLinkedDM(reply, "send renotify reply")
}

// renotify returns the operator reply and, for a refusal, its audit reason.
func (t *TelegramBackend) renotify(id string) (string, string) {
	const usage = "usage: /renotify <handle from /pending>"
	if id == "" || strings.ContainsAny(id, " \t\n") {
		return usage, "usage"
	}
	engine, handle, err := t.approvalCallbacks.runtime.ResolveAdmin(id)
	var answer ap.Answer
	if err == nil {
		answer, err = engine.Renotify(handle)
	}
	if reply, reason, ok := resolveRefusal(err, usage); ok {
		return reply, reason
	}
	switch {
	case err != nil && answer.Reason == "":
		return "renotify failed — try again", "error"
	case answer.Reason == "already_pending":
		return "re-notify already pending", answer.Reason
	case answer.Reason == "in_progress":
		return "a send is in progress — try again", answer.Reason
	case answer.Reason != "":
		return "renotify refused: " + answer.Reason, answer.Reason
	}
	return "re-notify accepted: a new review and card follow", ""
}

// /pending shows at most this many items, under one message.
const pendingLimit = 20

// handlePending runs only after the E64 gate. It only reads: v2 records and
// older-style v1 requests that wait for a decision.
func (t *TelegramBackend) handlePending(*tgbotapi.Message) {
	reply, refusal := t.pendingReply()
	if refusal != "" {
		t.auditCommandRefusal("pending", refusal)
	}
	t.replyToLinkedDM(reply, "send pending reply")
}

// pendingReply returns the operator reply and, for a refusal, its audit reason.
func (t *TelegramBackend) pendingReply() (string, string) {
	runtime := t.approvalCallbacks.runtime
	engine, err := runtime.Current()
	if err != nil {
		return "signer recovering — try again", "recovering"
	}
	records, err := engine.Pending()
	var legacy []lifecycle.LegacyPending
	legacyTotal := 0
	if err == nil {
		legacy, legacyTotal, err = runtime.Legacy().Pending(pendingLimit)
	}
	switch {
	case callbackUnavailable(err):
		return "signer recovering — try again", "recovering"
	case err != nil:
		return "pending failed — try again", "error"
	}
	return pendingText(records, legacy, legacyTotal), ""
}

// pendingText lists v2 records, then older-style v1 requests in the space
// left, each oldest first: at most pendingLimit items, in one message under
// ar.PartBytes, with counts for what is left out. Every agent- or client-controlled field is
// neutralized and cut (E65).
func pendingText(records []lifecycle.PendingRecord, legacy []lifecycle.LegacyPending, legacyTotal int) string {
	if len(records) == 0 && legacyTotal == 0 {
		return "Nothing pending."
	}
	text := fmt.Sprintf("Pending: %d new-path, %d older-style. Oldest first.", len(records), legacyTotal)
	trailer := "\n\nNot shown: %d new-path, %d older-style."
	reserve := len(fmt.Sprintf(trailer, len(records), legacyTotal))
	shown, shownLegacy := 0, 0
	add := func(heading, item string) bool {
		item = heading + fmt.Sprintf("\n\n%d. %s", shown+shownLegacy+1, item)
		if shown+shownLegacy >= pendingLimit || len(text)+len(item)+reserve >= ar.PartBytes {
			return false
		}
		text += item
		return true
	}
	for _, record := range records {
		s := record.Summary
		item := fmt.Sprintf("Record %s · %s · plan %s\n   id %s · reason: %s", ar.NeutralizeText(s.RecordHandle), ar.NeutralizeText(string(s.Kind)), ar.NeutralizeText(s.PlanHash[:min(16, len(s.PlanHash))]), excerptText(s.RequestID, 40), excerptText(record.Reason, 80))
		if !add("", item) {
			break
		}
		shown++
	}
	for _, row := range legacy {
		heading := ""
		if shownLegacy == 0 {
			heading = "\n\nOlder-style (v1) requests: Approve or Deny on their own card."
		}
		if !add(heading, legacyPendingItem(row)) {
			break
		}
		shownLegacy++
	}
	if shown < len(records) || shownLegacy < legacyTotal {
		text += fmt.Sprintf(trailer, len(records)-shown, legacyTotal-shownLegacy)
	}
	return text
}

func legacyPendingItem(row lifecycle.LegacyPending) string {
	kind := ar.NeutralizeText(string(row.Kind))
	if kind == "" {
		kind = "unreadable request"
	}
	item := fmt.Sprintf("Card %s · %s · %s left\n   id %s · from %s", ar.NeutralizeText(row.Handle), kind, row.Remaining.Round(time.Second), excerptText(row.RequestID, 40), ar.NeutralizeText(row.Principal))
	if len(row.Steps) == 0 {
		return item
	}
	step := row.Steps[0]
	var reason excerpt
	reason.max = 80
	if step.Reason == nil {
		reason.add("none")
	} else {
		for _, segment := range step.Reason.Segments {
			if segment.Hidden > 0 {
				ids := make([]string, len(segment.RuleIDs))
				for i, id := range segment.RuleIDs {
					ids[i] = ar.NeutralizeText(id)
				}
				reason.add(ap.HiddenMarker(segment.Hidden, ids))
			} else {
				reason.text(segment.Text)
			}
		}
	}
	return item + fmt.Sprintf("\n   command 1 of %d · sha256 %s · reason: %s", len(row.Steps), ar.NeutralizeText(step.CommandSHA256[:min(16, len(step.CommandSHA256))]), reason.String())
}

// excerpt builds a bounded display from indivisible pieces: a neutralized
// rune's escape or a hidden-span marker is never split. A cut ends in "…",
// which neutralized text cannot contain.
type excerpt struct {
	b   strings.Builder
	max int
	cut bool
}

func (e *excerpt) add(piece string) bool {
	if e.cut || e.b.Len()+len(piece) > e.max {
		e.cut = true
		return false
	}
	e.b.WriteString(piece)
	return true
}

// text adds s neutralized (E65), one rune or invalid byte at a time.
func (e *excerpt) text(s string) {
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		if !e.add(ar.NeutralizeText(s[i : i+size])) {
			return
		}
		i += size
	}
}

func (e *excerpt) String() string {
	if e.cut {
		return e.b.String() + "…"
	}
	return e.b.String()
}

func excerptText(s string, limit int) string {
	e := excerpt{max: limit}
	e.text(s)
	return e.String()
}

// handleDenyAll runs only after the E64 gate. It snapshots every pending v2
// record, up to the live cap; v1 requests are decided on their own cards
// (R-Q4). What refuses a list is snapshotPartsMax, never an item count.
func (t *TelegramBackend) handleDenyAll(*tgbotapi.Message) {
	runtime := t.approvalCallbacks.runtime
	engine, err := runtime.Current()
	var snap lifecycle.Snapshot
	if err == nil {
		snap, err = runtime.Snapshots().DenyAll(engine, t.approvalOperator(), ap.LocalLiveTotal)
	} else {
		err = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	}
	t.offerSnapshot("deny_all", snap, err)
}

// handleCancel runs only after the E64 gate: a single-item snapshot of the
// record a handle, or a request_id that matches exactly one record, names. A
// v1 card handle, which /pending also lists, is pointed at its card.
func (t *TelegramBackend) handleCancel(m *tgbotapi.Message) {
	runtime := t.approvalCallbacks.runtime
	id := strings.TrimSpace(m.CommandArguments())
	engine, handle, err := runtime.ResolveAdmin(id)
	if reply, reason, ok := resolveRefusal(err, "usage: /cancel <handle from /pending>"); ok {
		if (reason == "not_found" || reason == "usage") && id != "" && runtime.Legacy().HasHandle(id) {
			reply, reason = "That is an older-style (v1) request: decide it on its own card.", "v1_card"
		}
		t.refuseCommand("cancel", reply, reason)
		return
	}
	var snap lifecycle.Snapshot
	if err == nil {
		snap, err = runtime.Snapshots().Cancel(engine, t.approvalOperator(), handle)
	}
	t.offerSnapshot("cancel", snap, err)
}

// snapshotPartsMax is gap ruling #30's overflow bound. Every live record
// (ap.LocalLiveTotal) fits in seven parts at the longest fields, so only a
// list past the live cap could reach it.
const snapshotPartsMax = 12

// offerSnapshot shows the snapshot's full list, in numbered parts sent as one
// burst, with the one v:x confirmation button under the last part (E47,
// R-Q4); or it refuses and audits why. A list past snapshotPartsMax parts is
// refused, never truncated, and a snapshot whose offer fails to send is
// dropped.
func (t *TelegramBackend) offerSnapshot(command string, snap lifecycle.Snapshot, err error) {
	snapshots := t.approvalCallbacks.runtime.Snapshots()
	admin := t.approvalOperator()
	var parts []string
	if err == nil {
		if parts, err = snapshotParts(command, snap.Items); err != nil {
			snapshots.Discard(admin, snap.ID)
		}
	}
	if err != nil {
		reply, reason := t.snapshotRefusal(command, err)
		t.refuseCommand(command, reply, reason)
		return
	}
	label := fmt.Sprintf("Cancel all %d", len(snap.Items))
	if command == "cancel" {
		label = "Cancel this request"
	}
	button := tgbotapi.NewInlineKeyboardButtonData(label, "v:x:"+snap.ID+":"+snap.Challenge)
	keyboard := tgbotapi.NewInlineKeyboardMarkup(tgbotapi.NewInlineKeyboardRow(button))
	notice := fmt.Sprintf("Could not send the full /%s list, so nothing was canceled — send the command again.", command)
	t.queueBurst("send "+command+" offer", notice, func(ctx context.Context, b *approvalBurst, chat int64) error {
		for i, part := range parts {
			message := tgbotapi.NewMessage(chat, part)
			if i == len(parts)-1 {
				message.ReplyMarkup = keyboard
			}
			if _, err := b.send(ctx, message); err != nil {
				return err
			}
		}
		return nil
	}, func() { snapshots.Discard(admin, snap.ID) })
}

func (t *TelegramBackend) snapshotRefusal(command string, err error) (string, string) {
	switch {
	case callbackUnavailable(err):
		return "signer recovering — try again", "recovering"
	case errors.Is(err, lifecycle.ErrNothingPending):
		return t.nothingPendingText(), "nothing_pending"
	case errors.Is(err, lifecycle.ErrSnapshotOverflow):
		return "too many pending requests to list in full — cancel them one at a time with /cancel <handle>", "overflow"
	case errors.Is(err, lifecycle.ErrAlreadyResolved):
		return "already resolved", "already_resolved"
	}
	return command + " failed — try again", "error"
}

// nothingPendingText must not read as an empty queue while older-style
// requests wait on their own cards.
func (t *TelegramBackend) nothingPendingText() string {
	_, legacy, err := t.approvalCallbacks.runtime.Legacy().Pending(0)
	switch {
	case err != nil:
		return "No new-path requests are pending."
	case legacy == 0:
		return "Nothing pending."
	}
	return fmt.Sprintf("No new-path requests are pending. Older-style (v1) requests waiting on their own cards: %d.", legacy)
}

// snapshotParts lists every item by record handle (D1), numbered across the
// parts; nothing is cut, so a list past snapshotPartsMax parts is refused.
func snapshotParts(command string, items []lifecycle.PendingRecord) ([]string, error) {
	header := "Cancel this request?"
	if command != "cancel" {
		header = fmt.Sprintf("Pending new-path requests: %d. Cancel all of them? Requests that arrive later are not included; older-style (v1) requests are decided on their own cards.", len(items))
	}
	lines := []string{header, ""}
	for i, item := range items {
		s := item.Summary
		lines = append(lines, fmt.Sprintf("%d. Record %s · %s · id %s", i+1, ar.NeutralizeText(s.RecordHandle), ar.NeutralizeText(string(s.Kind)), excerptText(s.RequestID, 40)))
	}
	lines = append(lines, "", fmt.Sprintf("The button works once, within %d minutes.", lifecycle.SnapshotTTL/time.Minute))
	parts := packParts(lines)
	if len(parts) > snapshotPartsMax {
		return nil, lifecycle.ErrSnapshotOverflow
	}
	return parts, nil
}

// partLabel numbers the messages of a list that needs more than one.
const partLabel = "(part %d of %d)"

// packParts joins short lines into messages under ar.PartBytes, never
// splitting a line, and numbers the messages when there is more than one. A
// message drops the blank lines at its edges.
func packParts(lines []string) []string {
	budget := ar.PartBytes - len(fmt.Sprintf(partLabel, 99, 99)) - 1
	var parts []string
	part, filled := "", false
	for _, line := range lines {
		if filled && len(part)+1+len(line) >= budget {
			parts = append(parts, strings.Trim(part, "\n"))
			part, filled = "", false
		}
		part += "\n" + line
		filled = filled || line != ""
	}
	parts = append(parts, strings.Trim(part, "\n"))
	if len(parts) > 1 {
		for i := range parts {
			parts[i] = fmt.Sprintf(partLabel, i+1, len(parts)) + "\n" + parts[i]
		}
	}
	return parts
}

// handleSnapshotConfirm applies a v:x confirmation (E47, R-Q4): the owner's
// tap in the private chat, once, within the snapshot's lifetime. A refusal
// cancels nothing, answers one text and is audited with its reason. A
// confirmed offer shows its result in place of its button, and the report
// follows; a spent or expired offer loses its button at the first tap on it.
func (t *TelegramBackend) handleSnapshotConfirm(cb *tgbotapi.CallbackQuery) {
	fields := strings.Split(cb.Data, ":")
	if len(fields) != 4 || !ap.ValidCardHandle(fields[2]) || !ap.ValidChallenge(fields[3]) {
		t.answerApprovalCallback(cb, "invalid request")
		return
	}
	var results []lifecycle.ItemResult
	reason, spent := "", false
	_, chatErr := t.approvalChat()
	switch {
	case t.approvalCallbacks == nil:
		reason = lifecycle.RefusedUnknown
	case cb.From == nil || cb.From.ID != t.allowedUserID:
		reason = "wrong_user"
	case cb.Message == nil || cb.Message.Chat == nil || cb.Message.Chat.ID != t.allowedUserID || !cb.Message.Chat.IsPrivate():
		reason = "not_private"
	case chatErr != nil:
		t.logger.Print("telegram confirm refused: no linked private chat")
		reason = "no_private_chat"
	default:
		var err error
		results, err = t.approvalCallbacks.runtime.Snapshots().Confirm(t.approvalOperator(), fields[2], fields[3])
		reason = confirmRefusal(err)
		spent = reason == lifecycle.RefusedUnknown || reason == lifecycle.RefusedExpired
	}
	if reason != "" {
		t.auditCommandRefusal("confirm", reason)
		t.answerApprovalCallback(cb, lifecycle.ErrSnapshotExpired.Error())
		if spent {
			t.retireOffer(cb.Message.MessageID)
		}
		return
	}
	lines := confirmLines(results)
	t.answerApprovalCallback(cb, lines[0])
	t.queueOfferEdit("edit confirmed offer", func(chat int64) tgbotapi.Chattable {
		return tgbotapi.NewEditMessageTextAndMarkup(chat, cb.Message.MessageID, "Confirmed — "+lines[0]+" Report below.", noButtons())
	})
	notice := lines[0] + " The full report could not be sent — send /pending to see what is still pending."
	t.queueBurst("send confirm report", notice, func(ctx context.Context, b *approvalBurst, chat int64) error {
		for _, part := range packParts(lines) {
			if _, err := b.send(ctx, tgbotapi.NewMessage(chat, part)); err != nil {
				return err
			}
		}
		return nil
	}, nil)
}

// confirmRefusal is a confirmation's audit reason, "" when it was applied.
// Confirm refuses only with *RefusedConfirm; any other error still refuses,
// as "error", so it can never read as an applied confirmation.
func confirmRefusal(err error) string {
	var refused *lifecycle.RefusedConfirm
	switch {
	case err == nil:
		return ""
	case errors.As(err, &refused):
		return refused.Reason
	}
	return "error"
}

// retireOffer removes the button from an offer whose snapshot is gone, so the
// tap that found it gone is the last one audited for that message.
func (t *TelegramBackend) retireOffer(message int) {
	t.queueOfferEdit("retire spent offer", func(chat int64) tgbotapi.Chattable {
		return tgbotapi.NewEditMessageReplyMarkup(chat, message, noButtons())
	})
}

type outcomeGroup struct {
	outcome       lifecycle.ItemOutcome
	reason, label string
}

// itemOutcomes are gap ruling #29's per-item outcomes, in report order.
var itemOutcomes = []outcomeGroup{
	{lifecycle.ItemCanceled, "", "Canceled"},
	{lifecycle.ItemNotAttempted, lifecycle.ItemResolved, "Not attempted (already resolved)"},
	{lifecycle.ItemNotAttempted, lifecycle.ItemPlanChanged, "Not attempted (plan changed)"},
	{lifecycle.ItemNotAttempted, lifecycle.ItemRecovering, "Not attempted (signer recovering)"},
	{lifecycle.ItemUnknown, "", "Outcome unknown — check /pending"},
}

// handlesPerLine keeps report lines short, so a long group packs into parts.
const handlesPerLine = 10

// confirmLines reports every item's handle under its outcome, grouped; the
// first line is the summary. An outcome not in itemOutcomes reads as unknown,
// never as canceled or not attempted.
func confirmLines(results []lifecycle.ItemResult) []string {
	groups := make([][]string, len(itemOutcomes))
	for _, r := range results {
		i := slices.IndexFunc(itemOutcomes, func(o outcomeGroup) bool { return o.outcome == r.Outcome && o.reason == r.Reason })
		if i < 0 {
			i = len(itemOutcomes) - 1
		}
		groups[i] = append(groups[i], ar.NeutralizeText(r.Handle))
	}
	lines := []string{fmt.Sprintf("Canceled %d of %d.", len(groups[0]), len(results))}
	for i, handles := range groups {
		label := itemOutcomes[i].label
		for len(handles) > 0 {
			n := min(handlesPerLine, len(handles))
			lines = append(lines, label+": "+strings.Join(handles[:n], ", "))
			handles, label = handles[n:], itemOutcomes[i].label+" (continued)"
		}
	}
	return lines
}

// The pinned Bot API client predates forward_origin. Preserve it at intake.
type approvalTelegramUpdate struct {
	tgbotapi.Update
	forwarded bool
}

func (u *approvalTelegramUpdate) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &u.Update); err != nil {
		return err
	}
	var fields struct {
		Message struct {
			ForwardOrigin json.RawMessage `json:"forward_origin"`
		} `json:"message"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	u.forwarded = len(fields.Message.ForwardOrigin) != 0 && string(fields.Message.ForwardOrigin) != "null"
	return nil
}

func (t *TelegramBackend) fetchApprovalUpdates(config tgbotapi.UpdateConfig) ([]approvalTelegramUpdate, error) {
	response, err := t.bot.Request(config)
	if err != nil {
		return nil, err
	}
	var updates []approvalTelegramUpdate
	err = json.Unmarshal(response.Result, &updates)
	return updates, err
}

// /live shows at most this many items, each with its own Revoke button row.
const liveLimit = lifecycle.RevokeSnapshotLimit

type liveOfferItem struct {
	handle  string
	line    string
	button  tgbotapi.InlineKeyboardButton
	revoked bool
}

type liveOfferState struct {
	seq    uint64
	header string
	footer string
	items  []liveOfferItem
	reads  readsControl
}

func (o *liveOfferState) render() (string, tgbotapi.InlineKeyboardMarkup) {
	lines := make([]string, 0, len(o.items)+4)
	lines = append(lines, o.header, "")
	rows := make([][]tgbotapi.InlineKeyboardButton, 0, len(o.items))
	for _, item := range o.items {
		lines = append(lines, item.line)
		if !item.revoked {
			rows = append(rows, tgbotapi.NewInlineKeyboardRow(item.button))
		}
	}
	if o.reads.line != "" {
		lines = append(lines, "", o.reads.line)
	}
	lines, rows = append(lines, "", o.footer), append(rows, o.reads.rows...)
	kb := noButtons()
	if len(rows) > 0 {
		kb = tgbotapi.NewInlineKeyboardMarkup(rows...)
	}
	return strings.Join(lines, "\n"), kb
}

func buildLiveOffer(snap lifecycle.RevokeSnapshot) *liveOfferState {
	header := fmt.Sprintf("Live approvals: %d.", len(snap.Items))
	footer := fmt.Sprintf("Tap a button to revoke immediately (valid for %d minutes).", lifecycle.SnapshotTTL/time.Minute)
	if snap.Total > len(snap.Items) {
		header = fmt.Sprintf("Live approvals: %d (showing %d, grants first, then shortest time left).", snap.Total, len(snap.Items))
		footer = fmt.Sprintf("Not shown: %d. Tap a button to revoke immediately (valid for %d minutes).", snap.Total-len(snap.Items), lifecycle.SnapshotTTL/time.Minute)
	}
	items := make([]liveOfferItem, len(snap.Items))
	for i, item := range snap.Items {
		handle := ar.NeutralizeText(item.RecordHandle)
		data := fmt.Sprintf("v:k:%s:%s:%s", snap.ID, item.RecordHandle, snap.Challenge)
		label := fmt.Sprintf("Revoke %d · %s", i+1, handle)
		items[i] = liveOfferItem{
			handle: item.RecordHandle,
			line:   liveItemLine(i+1, item),
			button: tgbotapi.NewInlineKeyboardButtonData(label, data),
		}
	}
	return &liveOfferState{header: header, footer: footer, items: items}
}

func liveItemLine(index int, item ap.Live) string {
	handle := ar.NeutralizeText(item.RecordHandle)
	left := formatLiveTimeLeft(item.TimeLeftSeconds) + " left"
	if item.GateSkewNote {
		left += " (+30 s gate skew)"
	}
	parts := []string{
		fmt.Sprintf("%d. Record %s", index, handle),
		liveStateLabel(item.State),
		left,
	}
	if item.ValidityCapSeconds > 0 {
		parts = append(parts, "cap "+formatLiveCap(item.ValidityCapSeconds))
	}
	if len(item.Aliases) > 0 {
		names, unlisted := strings.CutPrefix(strings.Join(item.Aliases, ","), ap.UnlistedPrefix)
		names = excerptText(names, 20)
		if unlisted {
			names = ap.UnlistedPrefix + names
		}
		parts = append(parts, names)
	}
	if item.Headline != "" {
		parts = append(parts, excerptText(item.Headline, 36))
	}
	return strings.Join(parts, " · ")
}

func liveStateLabel(state ap.LiveState) string {
	switch state {
	case ap.LiveAwaitingPickup:
		return "awaiting pickup"
	case ap.LiveAwaitingClaim:
		return "awaiting claim"
	case ap.LiveSigned:
		return "signed"
	case ap.LiveGrant:
		return "grant"
	default:
		return ar.NeutralizeText(string(state))
	}
}

func formatLiveTimeLeft(secs int64) string {
	if secs < 0 {
		secs = 0
	}
	switch {
	case secs < 60:
		return fmt.Sprintf("%d s", secs)
	case secs < 3600:
		m, s := secs/60, secs%60
		if s == 0 {
			return fmt.Sprintf("%d m", m)
		}
		return fmt.Sprintf("%d m %d s", m, s)
	default:
		h, m, s := secs/3600, (secs%3600)/60, secs%60
		switch {
		case m == 0 && s == 0:
			return fmt.Sprintf("%d h", h)
		case s == 0:
			return fmt.Sprintf("%d h %d m", h, m)
		default:
			return fmt.Sprintf("%d h %d m %d s", h, m, s)
		}
	}
}

func formatLiveCap(sec int) string {
	switch {
	case sec >= 3600 && sec%3600 == 0:
		return fmt.Sprintf("%d h", sec/3600)
	case sec >= 900 && sec%60 == 0:
		return fmt.Sprintf("%d min", sec/60)
	default:
		return fmt.Sprintf("%d s", sec)
	}
}

func revokeResultText(res lifecycle.RevokeResult) string {
	if res.Kind == ap.KindStandingGrant {
		return "Revoked. No new commands will be signed under this grant; any already signed stay valid until they expire."
	}
	if res.Effect == lifecycle.RevokeEffectSignerCopyErased && !res.SignedAt.IsZero() && !res.ExpiresAt.IsZero() {
		signedAt := res.SignedAt.UTC()
		stopBy := res.ExpiresAt.Add(sigwire.MaxClockSkew).UTC()
		var secs int64
		if !res.At.IsZero() {
			if rem := stopBy.Sub(res.At); rem > 0 {
				secs = int64((rem + time.Second - 1) / time.Second)
			}
		} else if rem := stopBy.Sub(signedAt); rem > 0 {
			secs = int64((rem + time.Second - 1) / time.Second)
		}
		return fmt.Sprintf(
			"Revoked. Already signed and handed to the agent at %s; those signatures stop working by %s (at most %d s).",
			signedAt.Format("15:04:05"),
			stopBy.Format("15:04:05"),
			secs,
		)
	}
	return "Revoked. Nothing had been signed — it can no longer run."
}

func (t *TelegramBackend) storeLiveOffer(id string, offer *liveOfferState) {
	c := t.approvalCallbacks
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.liveOffers == nil {
		c.liveOffers = make(map[string]*liveOfferState)
	}
	if len(c.liveOffers) >= lifecycle.SnapshotsTotal {
		var oldest string
		for k, v := range c.liveOffers {
			if oldest == "" || v.seq < c.liveOffers[oldest].seq {
				oldest = k
			}
		}
		if oldest != "" {
			delete(c.liveOffers, oldest)
		}
	}
	c.liveOfferSeq++
	offer.seq = c.liveOfferSeq
	c.liveOffers[id] = offer
}

func (t *TelegramBackend) dropLiveOffer(id string) {
	c := t.approvalCallbacks
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.liveOffers, id)
	c.mu.Unlock()
}

func (t *TelegramBackend) applyLiveOfferRevoke(snapID, handle, resultText string) (string, tgbotapi.InlineKeyboardMarkup, bool) {
	c := t.approvalCallbacks
	if c == nil {
		return "", tgbotapi.InlineKeyboardMarkup{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	offer := c.liveOffers[snapID]
	if offer == nil {
		return "", tgbotapi.InlineKeyboardMarkup{}, false
	}
	remaining := 0
	found := false
	for i := range offer.items {
		if offer.items[i].handle == handle {
			offer.items[i].line = fmt.Sprintf("%d. Record %s — %s", i+1, ar.NeutralizeText(handle), resultText)
			offer.items[i].revoked = true
			found = true
		}
		if !offer.items[i].revoked {
			remaining++
		}
	}
	if !found {
		return "", tgbotapi.InlineKeyboardMarkup{}, false
	}
	text, kb := offer.render()
	if remaining == 0 {
		delete(c.liveOffers, snapID)
	}
	return text, kb, true
}

// handleLive runs only after the E64 gate. It takes a multi-use revoke
// snapshot of up to liveLimit currently live approved records and sends one
// message with a Revoke button on its own row for each item (v0.4 §3.3, §3.4).
func (t *TelegramBackend) handleLive(*tgbotapi.Message) {
	runtime := t.approvalCallbacks.runtime
	admin := t.approvalOperator()
	engine, err := runtime.Current()
	var snap lifecycle.RevokeSnapshot
	if err == nil {
		snap, err = runtime.Snapshots().Revoke(engine, admin, liveLimit)
	} else {
		err = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	}
	if err != nil {
		// Reads don't need the engine, so they can be stopped without it.
		text := "Nothing live."
		if callbackUnavailable(err) {
			text = "signer recovering — try again"
			t.auditCommandRefusal("live", "recovering")
		} else if !errors.Is(err, lifecycle.ErrNothingLive) {
			text = "live failed — try again"
			t.auditCommandRefusal("live", "error")
		}
		t.replyWithReads(text)
		return
	}
	offer := buildLiveOffer(snap)
	offer.reads = t.readsControl()
	text, keyboard := offer.render()
	t.storeLiveOffer(snap.ID, offer)
	notice := "Could not send the /live list — send /live again."
	t.queueBurst("send live list", notice, func(ctx context.Context, b *approvalBurst, chat int64) error {
		msg := tgbotapi.NewMessage(chat, text)
		msg.ReplyMarkup = keyboard
		_, err := b.send(ctx, msg)
		return err
	}, func() {
		t.dropLiveOffer(snap.ID)
		runtime.Snapshots().Discard(admin, snap.ID)
	})
}

// Data of the two buttons for reads: v:r:stop, and v:r:<when reads were stopped,
// in Unix nanoseconds> to allow them. Both work until the state is another one.
const (
	readsPrefix   = "v:r:"
	stopReadsData = readsPrefix + "stop"
)

// readsShown bounds the servers that /live names as being read.
const readsShown = 10

// readsControl is what /live says about reads: who reads, and the button to stop
// or to allow them. It is empty for a signer that hands out no leases.
type readsControl struct {
	line string
	rows [][]tgbotapi.InlineKeyboardButton
}

func (t *TelegramBackend) readsControl() readsControl {
	if t.ReadLeases == nil {
		return readsControl{}
	}
	// Not "Reads: ...": the signer can't know which servers have the lease on, and
	// the others are read without one.
	line, label, data := "Reads with a lease: none", "Stop reads", stopReadsData
	if since, stopped := t.ReadLeases.Stopped(); stopped && since.IsZero() {
		return readsControl{line: "Read leases: stopped, because the signer can't look at its file reads-stopped."}
	} else if stopped {
		line, label, data = "Read leases: stopped", "Allow reads", readsPrefix+strconv.FormatInt(since.UnixNano(), 10)
	} else if names := t.ReadLeases.Reading(time.Now()); len(names) > readsShown {
		line = fmt.Sprintf("Reads with a lease: %s and %d more", strings.Join(names[:readsShown], ", "), len(names)-readsShown)
	} else if len(names) > 0 {
		line = "Reads with a lease: " + strings.Join(names, ", ")
	}
	return readsControl{line + ".", [][]tgbotapi.InlineKeyboardButton{{tgbotapi.NewInlineKeyboardButtonData(label, data)}}}
}

func (t *TelegramBackend) replyWithReads(text string) {
	reads := t.readsControl()
	t.replyToLinkedDM(strings.TrimSpace(text+"\n\n"+reads.line), "send live reply", reads.rows...)
}

// handleReads applies a tap on "Stop reads" or "Allow reads": the owner's, in the
// private chat. The other button comes with the reply.
func (t *TelegramBackend) handleReads(cb *tgbotapi.CallbackQuery) {
	since, err := strconv.ParseInt(strings.TrimPrefix(cb.Data, readsPrefix), 10, 64)
	stop := cb.Data == stopReadsData
	if t.ReadLeases == nil || !stop && err != nil {
		t.answerApprovalCallback(cb, "invalid request")
		return
	}
	if t.refuseTap(cb, "live") {
		return
	}
	event, text := "reads_allowed", "Read leases are handed out again."
	if stop {
		event, text = "reads_stopped", "No more read leases. Servers with the lease on stop answering reads within 15 minutes; servers without it still answer."+t.liveGrantsText()
		err = t.ReadLeases.Stop()
	} else {
		err = t.ReadLeases.Allow(time.Unix(0, since))
	}
	switch {
	case errors.Is(err, signerkit.ErrReadsStoppedAgain):
		text = "Read leases were stopped again after that message, so they stay stopped."
		t.auditCommandRefusal("live", "stopped_again")
	case err != nil:
		t.logger.Printf("telegram %s: %v", event, err)
		text = "The signer could not save this for certain. What holds now:"
		t.auditCommandRefusal("live", "write_failed")
	default:
		t.auditDecision(event, nil, nil)
	}
	t.answerApprovalCallback(cb, "")
	t.replyWithReads(text)
}

// liveGrantsText says that a stop of reads leaves the grants alone.
func (t *TelegramBackend) liveGrantsText() string {
	var live []ap.Live
	engine, err := t.approvalCallbacks.runtime.Current()
	if err == nil {
		live, err = engine.ListLive()
	}
	if err != nil {
		return " Live grants can also read: see /live."
	}
	live = slices.DeleteFunc(live, func(l ap.Live) bool { return l.Kind != ap.KindStandingGrant })
	if len(live) == 0 {
		return ""
	}
	return fmt.Sprintf(" Grants still live: %d. They can also read: revoke them with /live.", len(live))
}

// handleRevoke runs only after the E64 gate. It revokes one live record named
// by its 16-char record handle or unambiguous request_id (v0.4 §3.4).
func (t *TelegramBackend) handleRevoke(m *tgbotapi.Message) {
	reply, refusal := t.revokeCommand(strings.TrimSpace(m.CommandArguments()))
	if refusal != "" {
		t.auditCommandRefusal("revoke", refusal)
	}
	t.replyToLinkedDM(reply, "send revoke reply")
}

func (t *TelegramBackend) revokeCommand(id string) (string, string) {
	const usage = "usage: /revoke <handle from /live>"
	if id == "" || strings.ContainsAny(id, " \t\n") {
		return usage, "usage"
	}
	engine, handle, err := t.approvalCallbacks.runtime.ResolveAdmin(id)
	var res lifecycle.RevokeResult
	if err == nil {
		res, err = engine.RevokeRecord(handle, t.approvalOperator())
	}
	if reply, reason, ok := resolveRefusal(err, usage); ok {
		return reply, reason
	}
	if err != nil {
		return "revoke failed — try again", "error"
	}
	if res.NotLive || !res.Revoked {
		return "already not live", "not_live"
	}
	return revokeResultText(res), ""
}

// handleRevokeConfirm applies one per-item v:k revoke tap from a /live
// message (v0.4 §3.4): no second confirmation step, edits only the tapped
// line, removes only its button, and leaves the other buttons valid.
func (t *TelegramBackend) handleRevokeConfirm(cb *tgbotapi.CallbackQuery) {
	snapID, handle, challenge, ok := parseRevokeCallback(cb.Data)
	if !ok {
		t.answerApprovalCallback(cb, "invalid request")
		return
	}
	var res lifecycle.RevokeResult
	var callErr error
	reason, spent := "", false
	_, chatErr := t.approvalChat()
	switch {
	case t.approvalCallbacks == nil:
		reason = lifecycle.RefusedUnknown
	case cb.From == nil || cb.From.ID != t.allowedUserID:
		reason = "wrong_user"
	case cb.Message == nil || cb.Message.Chat == nil || cb.Message.Chat.ID != t.allowedUserID || !cb.Message.Chat.IsPrivate():
		reason = "not_private"
	case chatErr != nil:
		t.logger.Print("telegram revoke confirm refused: no linked private chat")
		reason = "no_private_chat"
	default:
		res, callErr = t.approvalCallbacks.runtime.Snapshots().ConfirmRevoke(t.approvalOperator(), snapID, handle, challenge)
		if callErr != nil {
			var refused *lifecycle.RefusedConfirm
			switch {
			case errors.As(callErr, &refused):
				reason = refused.Reason
				spent = reason == lifecycle.RefusedUnknown || reason == lifecycle.RefusedExpired
			case callbackUnavailable(callErr):
				t.auditCommandRefusal("revoke", "recovering")
				t.answerApprovalCallback(cb, "signer recovering — try again")
				return
			default:
				t.auditCommandRefusal("revoke", "error")
				t.answerApprovalCallback(cb, "revoke failed — try again")
				return
			}
		}
	}
	if reason != "" {
		t.auditCommandRefusal("revoke", reason)
		if reason == lifecycle.RefusedItemUsed {
			t.answerApprovalCallback(cb, "already not live")
			return
		}
		t.answerApprovalCallback(cb, lifecycle.ErrSnapshotExpired.Error())
		if spent {
			t.dropLiveOffer(snapID)
			if cb.Message != nil && cb.Message.MessageID > 0 {
				t.retireOffer(cb.Message.MessageID)
			}
		}
		return
	}
	resultText := "already not live"
	if res.Revoked && !res.NotLive {
		resultText = revokeResultText(res)
	}
	t.answerApprovalCallback(cb, resultText)
	if text, kb, found := t.applyLiveOfferRevoke(snapID, handle, resultText); found {
		t.queueOfferEdit("edit live revoke", func(chat int64) tgbotapi.Chattable {
			edit := tgbotapi.NewEditMessageTextAndMarkup(chat, cb.Message.MessageID, text, kb)
			edit.DisableWebPagePreview = true
			return edit
		})
	}
}
