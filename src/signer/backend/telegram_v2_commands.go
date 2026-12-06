package backend

import (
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
)

const approvalUpdateLimit = 100
const commandRefusalInterval = time.Minute

type commandRefusalState struct {
	origin                time.Time
	strangerDeadline      time.Duration
	wrongUser, notPrivate uint64
	replyAfter            time.Duration
	replyLimited          bool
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

// AttachApprovalCallbacks registers the queue commands behind this gate (E64).
// /start retains its legacy handler.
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
// never to the chat the command came from (E64).
func (t *TelegramBackend) replyToLinkedDM(text, logPrefix string) {
	t.sendToLinkedDM(text, nil, logPrefix)
}

// sendToLinkedDM is replyToLinkedDM with an optional keyboard. It reports
// false when there is no linked private chat to send to.
func (t *TelegramBackend) sendToLinkedDM(text string, markup any, logPrefix string) bool {
	chat, err := t.approvalChat()
	if err != nil {
		return false
	}
	message := tgbotapi.NewMessage(chat, text)
	message.ReplyMarkup = markup
	t.enqueueNotification(func() {
		if _, err := t.bot.Send(message); err != nil {
			t.logger.Printf("%s: %s", logPrefix, redactToken(err))
		}
	})
	return true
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

func excerptText(s string, max int) string {
	e := excerpt{max: max}
	e.text(s)
	return e.String()
}

// denyAllLimit refuses a deny-all before rendering. Every item line is longer
// than 64 bytes (a 16-byte handle, a kind and a 25-byte request ID), so a
// longer list could not fit one message anyway.
const denyAllLimit = ar.PartBytes / 64

// handleDenyAll runs only after the E64 gate. It snapshots every pending v2
// record; v1 requests are decided on their own cards (R-Q4).
func (t *TelegramBackend) handleDenyAll(*tgbotapi.Message) {
	runtime := t.approvalCallbacks.runtime
	engine, err := runtime.Current()
	var snap lifecycle.Snapshot
	if err == nil {
		snap, err = runtime.Snapshots().DenyAll(engine, t.approvalOperator(), denyAllLimit)
	} else {
		err = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	}
	t.offerSnapshot("deny_all", snap, err)
}

// handleCancel runs only after the E64 gate: a single-item snapshot of the
// record a handle, or a request_id that matches exactly one record, names.
func (t *TelegramBackend) handleCancel(m *tgbotapi.Message) {
	runtime := t.approvalCallbacks.runtime
	engine, handle, err := runtime.ResolveAdmin(strings.TrimSpace(m.CommandArguments()))
	if reply, reason, ok := resolveRefusal(err, "usage: /cancel <handle from /pending>"); ok {
		t.refuseCommand("cancel", reply, reason)
		return
	}
	var snap lifecycle.Snapshot
	if err == nil {
		snap, err = runtime.Snapshots().Cancel(engine, t.approvalOperator(), handle)
	}
	t.offerSnapshot("cancel", snap, err)
}

// offerSnapshot shows the snapshot's full list under one v:x confirmation
// button (E47, R-Q4), or refuses and audits why. A list that does not fit one
// message is refused and its snapshot dropped, never truncated.
func (t *TelegramBackend) offerSnapshot(command string, snap lifecycle.Snapshot, err error) {
	snapshots := t.approvalCallbacks.runtime.Snapshots()
	text := ""
	if err == nil {
		text = snapshotText(command, snap.Items)
		if len(text) >= ar.PartBytes {
			snapshots.Discard(t.approvalOperator(), snap.ID)
			err = lifecycle.ErrSnapshotOverflow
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
	if !t.sendToLinkedDM(text, tgbotapi.NewInlineKeyboardMarkup(tgbotapi.NewInlineKeyboardRow(button)), "send "+command+" reply") {
		snapshots.Discard(t.approvalOperator(), snap.ID)
	}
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

// snapshotText lists every item by record handle (D1); nothing is cut, so the
// caller refuses a list that does not fit.
func snapshotText(command string, items []lifecycle.PendingRecord) string {
	var b strings.Builder
	if command == "cancel" {
		b.WriteString("Cancel this request?\n")
	} else {
		fmt.Fprintf(&b, "Pending new-path requests: %d. Cancel all of them? Requests that arrive later are not included; older-style (v1) requests are decided on their own cards.\n", len(items))
	}
	for i, item := range items {
		s := item.Summary
		fmt.Fprintf(&b, "\n%d. Record %s · %s · id %s", i+1, ar.NeutralizeText(s.RecordHandle), ar.NeutralizeText(string(s.Kind)), excerptText(s.RequestID, 40))
	}
	fmt.Fprintf(&b, "\n\nThe button works once, within %d minutes.", lifecycle.SnapshotTTL/time.Minute)
	return b.String()
}

// handleSnapshotConfirm applies a v:x confirmation (E47, R-Q4): the owner's
// tap in the private chat, once, within the snapshot's lifetime. A refusal
// cancels nothing, answers one text and is audited with its reason.
func (t *TelegramBackend) handleSnapshotConfirm(cb *tgbotapi.CallbackQuery) {
	fields := strings.Split(cb.Data, ":")
	if len(fields) != 4 || !ap.ValidCardHandle(fields[2]) || !ap.ValidChallenge(fields[3]) {
		t.answerApprovalCallback(cb, "invalid request")
		return
	}
	var results []lifecycle.ItemResult
	var err error
	switch {
	case t.approvalCallbacks == nil:
		err = &lifecycle.RefusedConfirm{Reason: lifecycle.RefusedUnknown}
	case cb.From == nil || cb.From.ID != t.allowedUserID || cb.Message == nil || cb.Message.Chat == nil || cb.Message.Chat.ID != t.allowedUserID || !cb.Message.Chat.IsPrivate():
		err = &lifecycle.RefusedConfirm{Reason: "not_private"}
	default:
		results, err = t.approvalCallbacks.runtime.Snapshots().Confirm(t.approvalOperator(), fields[2], fields[3])
	}
	if err != nil {
		var refused *lifecycle.RefusedConfirm
		reason := "error"
		if errors.As(err, &refused) {
			reason = refused.Reason
		}
		t.auditCommandRefusal("confirm", reason)
		t.answerApprovalCallback(cb, lifecycle.ErrSnapshotExpired.Error())
		return
	}
	text := confirmText(results)
	summary, _, _ := strings.Cut(text, "\n")
	t.answerApprovalCallback(cb, summary)
	t.replyToLinkedDM(text, "send confirm reply")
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

// confirmText reports every item's handle under its outcome, grouped so the
// longest list fits one message. An outcome not in itemOutcomes reads as
// unknown, never as canceled or not attempted.
func confirmText(results []lifecycle.ItemResult) string {
	groups := make([][]string, len(itemOutcomes))
	for _, r := range results {
		i := slices.IndexFunc(itemOutcomes, func(o outcomeGroup) bool { return o.outcome == r.Outcome && o.reason == r.Reason })
		if i < 0 {
			i = len(itemOutcomes) - 1
		}
		groups[i] = append(groups[i], ar.NeutralizeText(r.Handle))
	}
	text := fmt.Sprintf("Canceled %d of %d.", len(groups[0]), len(results))
	for i, handles := range groups {
		if len(handles) > 0 {
			text += "\n" + itemOutcomes[i].label + ": " + strings.Join(handles, ", ")
		}
	}
	return text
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
