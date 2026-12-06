package backend

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
)

const confirmRefused = "snapshot expired — send the command again"

// submit records principal's requests with the given IDs, one second apart.
func (f *callbackFixture) submit(t *testing.T, principal string, ids ...int) {
	t.Helper()
	for _, id := range ids {
		if _, err := f.engine.Submit(t.Context(), principal, pendingDraft(id)); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(time.Second)
	}
}

func (f *callbackFixture) decision(t *testing.T, principal string, id int) *ap.Decision {
	t.Helper()
	r, err := f.store.Load(ap.RecordKey(principal, st.ID(id)))
	if err != nil {
		t.Fatal(err)
	}
	return r.Header.Decision
}

func handleOf(principal string, id int) string {
	return ap.RecordHandle(ap.RecordKey(principal, st.ID(id)))
}

// sent drains the queued sends and returns every message sent.
func (f *callbackFixture) sent(t *testing.T) []approvalAPICall {
	t.Helper()
	for len(f.backend.notifications) > 0 {
		(<-f.backend.notifications)()
	}
	var out []approvalAPICall
	for _, call := range f.api.snapshot() {
		if call.method == "sendMessage" {
			out = append(out, call)
		}
	}
	return out
}

// offer returns the last snapshot offer's text, its button, and a tap on it.
func (f *callbackFixture) offer(t *testing.T) (string, string, *tgbotapi.CallbackQuery) {
	t.Helper()
	calls := f.sent(t)
	for i := len(calls) - 1; i >= 0; i-- {
		markup := calls[i].form.Get("reply_markup")
		start := strings.Index(markup, "v:x:")
		if start < 0 {
			continue
		}
		if calls[i].form.Get("chat_id") != "42" {
			t.Fatalf("offer sent to chat %s", calls[i].form.Get("chat_id"))
		}
		data := markup[start:]
		data = data[:strings.Index(data, `"`)]
		return calls[i].form.Get("text"), markup, &tgbotapi.CallbackQuery{ID: "confirm", From: &tgbotapi.User{ID: 42}, Message: &tgbotapi.Message{MessageID: 7, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}}, Data: data}
	}
	t.Fatal("no snapshot offer")
	return "", "", nil
}

// tap returns only this tap's answers: earlier queued sends run first.
func (f *callbackFixture) tap(t *testing.T, cb *tgbotapi.CallbackQuery) []string {
	t.Helper()
	f.sent(t)
	f.api.reset()
	f.backend.dispatch(tgbotapi.Update{CallbackQuery: cb})
	return f.answers()
}

func transitions(a *commandAudit) []string {
	var out []string
	for _, e := range a.events {
		out = append(out, e.Approval.Transition)
	}
	return out
}

func TestSnapshotTextGolden(t *testing.T) {
	items := []lc.PendingRecord{pendingRecord("abcdefghijklmnop", st.ID(1), "Rotate logs"), pendingRecord("qrstuvwxyzabcdef", st.ID(1), "")}
	want := `Pending new-path requests: 2. Cancel all of them? Requests that arrive later are not included; older-style (v1) requests are decided on their own cards.

1. Record abcdefghijklmnop · command_job · id a2_0000000000000000000001
2. Record qrstuvwxyzabcdef · command_job · id a2_0000000000000000000001

The button works once, within 5 minutes.`
	if got := snapshotText("deny_all", items); got != want {
		t.Fatalf("deny_all got:\n%s\nwant:\n%s", got, want)
	}
	want = `Cancel this request?

1. Record abcdefghijklmnop · command_job · id a2_0000000000000000000001

The button works once, within 5 minutes.`
	if got := snapshotText("cancel", items[:1]); got != want {
		t.Fatalf("cancel got:\n%s\nwant:\n%s", got, want)
	}
}

var snapshotLine = regexp.MustCompile(`^(Pending new-path requests: [0-9]+\. Cancel all|Cancel this request\?$|[0-9]+\. Record |The button works once|$)`)

func TestSnapshotTextNeutralizesEveryField(t *testing.T) {
	hostile := "x\n2. Record forged · approved ✓\u202e\u200b \\u{2713}\xff\x1b[0m"
	got := snapshotText("deny_all", []lc.PendingRecord{{Summary: ap.Summary{RecordHandle: hostile, Kind: ap.Kind(hostile), RequestID: hostile}}})
	for _, line := range strings.Split(got, "\n") {
		if !snapshotLine.MatchString(line) {
			t.Fatalf("line not from the renderer: %q\n%s", line, got)
		}
	}
	if strings.Count(got, "\n1. ") != 1 || strings.Contains(got, "\n2. ") {
		t.Fatalf("item structure forged:\n%s", got)
	}
	for _, r := range got {
		if r >= 0x80 && !strings.ContainsRune("·…", r) {
			t.Fatalf("input rune %U survived:\n%s", r, got)
		}
	}
	if strings.Count(got, `x\x0a2. Record forged \u{00B7} approved `) != 3 || !strings.Contains(got, `\u{202E}\u{200B} \\u{2713}\xff\x1b[0m`) {
		t.Fatalf("handle, kind and request ID must each be neutralized:\n%s", got)
	}
}

// The count limit never refuses a list that would fit: one more item than
// the limit, each as short as a valid record allows, cannot fit one message.
func TestDenyAllLimitRefusesOnlyListsThatCannotFit(t *testing.T) {
	items := make([]lc.PendingRecord, denyAllLimit+1)
	for i := range items {
		items[i] = lc.PendingRecord{Summary: ap.Summary{RecordHandle: "abcdefghijklmnop", Kind: ap.KindTransfer, RequestID: st.ID(i)}}
	}
	if got := len(snapshotText("deny_all", items)); got < ar.PartBytes {
		t.Fatalf("%d shortest items render %d bytes, under %d", len(items), got, ar.PartBytes)
	}
}

func TestConfirmTextGroupsEveryOutcome(t *testing.T) {
	results := []lc.ItemResult{
		{Handle: "aaaaaaaaaaaaaaaa", Outcome: lc.ItemCanceled},
		{Handle: "bbbbbbbbbbbbbbbb", Outcome: lc.ItemNotAttempted, Reason: lc.ItemResolved},
		{Handle: "cccccccccccccccc", Outcome: lc.ItemUnknown},
		{Handle: "dddddddddddddddd", Outcome: lc.ItemNotAttempted, Reason: lc.ItemPlanChanged},
		{Handle: "eeeeeeeeeeeeeeee", Outcome: lc.ItemCanceled},
		{Handle: "ffffffffffffffff", Outcome: lc.ItemNotAttempted, Reason: lc.ItemRecovering},
		{Handle: "gggggggggggggggg", Outcome: lc.ItemNotAttempted, Reason: "future"},
		{Handle: "hhhhhhhhhhhhhhhh", Outcome: lc.ItemCanceled, Reason: "future"},
		{Handle: "x\n2. forged", Outcome: "future"},
	}
	want := `Canceled 2 of 9.
Canceled: aaaaaaaaaaaaaaaa, eeeeeeeeeeeeeeee
Not attempted (already resolved): bbbbbbbbbbbbbbbb
Not attempted (plan changed): dddddddddddddddd
Not attempted (signer recovering): ffffffffffffffff
Outcome unknown — check /pending: cccccccccccccccc, gggggggggggggggg, hhhhhhhhhhhhhhhh, x\x0a2. forged`
	if got := confirmText(results); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	worst := make([]lc.ItemResult, denyAllLimit)
	for i := range worst {
		o := itemOutcomes[i%len(itemOutcomes)]
		worst[i] = lc.ItemResult{Handle: "abcdefghijklmnop", Outcome: o.outcome, Reason: o.reason}
	}
	if got := len(confirmText(worst)); got >= ar.PartBytes {
		t.Fatalf("the longest report is %d bytes", got)
	}
}

// /deny_all snapshots what is pending, two principals' records with one
// request_id included; a confirmation cancels exactly those, a later arrival
// stays pending, and a replay is inert (D1 tests, D-5, C-37).
func TestDenyAllCommandCancelsExactlyTheSnapshot(t *testing.T) {
	f := newCallbackFixture(t)
	a := &commandAudit{}
	f.backend.CommandAudit = a
	f.submit(t, st.PrincipalA, 1)
	f.submit(t, st.PrincipalB, 1)
	f.submit(t, st.PrincipalA, 2)
	f.backend.dispatch(commandUpdate(1, "/deny_all"))
	text, markup, cb := f.offer(t)
	listed := []string{handleOf(st.PrincipalA, 1), handleOf(st.PrincipalB, 1), handleOf(st.PrincipalA, 2)}
	for i, h := range listed {
		if !strings.Contains(text, fmt.Sprintf("\n%d. Record %s · command_job · id ", i+1, h)) {
			t.Fatalf("item %d missing:\n%s", i+1, text)
		}
	}
	if !strings.HasPrefix(text, "Pending new-path requests: 3.") || !strings.Contains(markup, `"text":"Cancel all 3"`) {
		t.Fatalf("offer:\n%s\n%s", text, markup)
	}
	f.submit(t, st.PrincipalA, 3)
	if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 3 of 3." {
		t.Fatalf("answers: %v", answers)
	}
	if replies := f.replies(); len(replies) != 1 || replies[0] != "Canceled 3 of 3.\nCanceled: "+strings.Join(listed, ", ") {
		t.Fatalf("replies: %q", replies)
	}
	for _, r := range []struct {
		principal string
		id        int
	}{{st.PrincipalA, 1}, {st.PrincipalB, 1}, {st.PrincipalA, 2}} {
		if d := f.decision(t, r.principal, r.id); d == nil || d.Status != ap.ApprovalCanceled || d.DecidedBy != st.Admin {
			t.Fatalf("%s/%d: %+v", r.principal, r.id, d)
		}
	}
	if len(a.events) != 0 {
		t.Fatalf("audit: %v", transitions(a))
	}
	if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != confirmRefused {
		t.Fatalf("replay answers: %v", answers)
	}
	if d := f.decision(t, st.PrincipalA, 3); d != nil {
		t.Fatalf("later arrival decided: %+v", d)
	}
	if got := transitions(a); len(got) != 1 || got[0] != "confirm_refused{unknown}" {
		t.Fatalf("replay audit: %v", got)
	}
}

// /cancel takes a handle, or a request_id that names exactly one record;
// every refusal changes nothing and is audited without the argument.
func TestCancelCommandAddressesOneRecord(t *testing.T) {
	f := newCallbackFixture(t)
	a := &commandAudit{}
	f.backend.CommandAudit = a
	f.submit(t, st.PrincipalA, 1)
	f.submit(t, st.PrincipalB, 1)
	f.submit(t, st.PrincipalA, 2)
	for _, tc := range []struct{ command, reply, audit string }{
		{"/cancel " + st.ID(1), "ambiguous id — use the handle from /pending", "command_refused{ambiguous_id}"},
		{"/cancel", "usage: /cancel <handle from /pending>", "cancel_refused{usage}"},
		{"/cancel " + handleOf(st.PrincipalA, 1) + " extra", "usage: /cancel <handle from /pending>", "cancel_refused{usage}"},
		{"/cancel abcdefghijklmnop", "no record matches that id", "cancel_refused{not_found}"},
	} {
		f.api.reset()
		a.events = nil
		f.backend.dispatch(commandUpdate(1, tc.command))
		sent := f.sent(t)
		if len(sent) != 1 || sent[0].form.Get("text") != tc.reply || sent[0].form.Get("reply_markup") != "" {
			t.Fatalf("%s: %+v", tc.command, sent)
		}
		if got := transitions(a); len(got) != 1 || got[0] != tc.audit || strings.Contains(fmt.Sprint(a.events), "extra") {
			t.Fatalf("%s audit: %v", tc.command, got)
		}
	}
	f.api.reset()
	f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalB, 1)))
	text, markup, cb := f.offer(t)
	want := "Cancel this request?\n\n1. Record " + handleOf(st.PrincipalB, 1) + " · command_job · id " + st.ID(1) + "\n\nThe button works once, within 5 minutes."
	if text != want || !strings.Contains(markup, `"text":"Cancel this request"`) {
		t.Fatalf("offer:\n%s\n%s", text, markup)
	}
	if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
		t.Fatalf("answers: %v", answers)
	}
	if f.decision(t, st.PrincipalB, 1) == nil || f.decision(t, st.PrincipalA, 1) != nil || f.decision(t, st.PrincipalA, 2) != nil {
		t.Fatal("cancel did not reach exactly the named record")
	}
	f.api.reset()
	f.backend.dispatch(commandUpdate(1, "/cancel "+st.ID(2)))
	if text, _, _ := f.offer(t); !strings.Contains(text, "1. Record "+handleOf(st.PrincipalA, 2)+" ") {
		t.Fatalf("unique request_id offer:\n%s", text)
	}
	f.api.reset()
	a.events = nil
	f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalB, 1)))
	if sent := f.sent(t); len(sent) != 1 || sent[0].form.Get("text") != "already resolved" {
		t.Fatalf("resolved: %+v", sent)
	}
	if got := transitions(a); len(got) != 1 || got[0] != "cancel_refused{already_resolved}" {
		t.Fatalf("resolved audit: %v", got)
	}
}

func TestDenyAllCommandRefusals(t *testing.T) {
	for _, tc := range []struct{ name, reply, reason string }{
		{"nothing pending", "Nothing pending.", "nothing_pending"},
		{"only v1", "No new-path requests are pending. Older-style (v1) requests waiting on their own cards: 1.", "nothing_pending"},
		{"v1 unreadable", "No new-path requests are pending.", "nothing_pending"},
		{"no generation", "signer recovering — try again", "recovering"},
		{"uncoded", "signer recovering — try again", "recovering"},
		{"stopped generation", "signer recovering — try again", "recovering"},
		{"over the count limit", "too many pending requests to list in full — cancel them one at a time with /cancel <handle>", "overflow"},
		{"over one message", "too many pending requests to list in full — cancel them one at a time with /cancel <handle>", "overflow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCallbackFixture(t)
				a := &commandAudit{}
				f.backend.CommandAudit = a
				var ids []int
				switch tc.name {
				case "only v1":
					reservation, artifact := f.prepareLegacy(t, 1)
					if err := f.runtime.legacy.DeliverLegacy(reservation, artifact); err != nil {
						t.Fatal(err)
					}
				case "v1 unreadable":
					f.runtime.legacy.Close()
				case "no generation":
					f.runtime.currentErr = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
				case "uncoded":
					f.runtime.currentErr = fmt.Errorf("startup failed")
				case "stopped generation":
					f.engine.Close()
				case "over the count limit":
					for i := 1; i <= denyAllLimit+1; i++ {
						ids = append(ids, i)
					}
				case "over one message":
					for i := 1; i <= 55; i++ {
						ids = append(ids, i)
					}
				}
				f.submit(t, st.PrincipalA, ids...)
				f.api.reset()
				f.backend.dispatch(commandUpdate(1, "/deny_all"))
				sent := f.sent(t)
				if len(sent) != 1 || sent[0].form.Get("chat_id") != "42" || sent[0].form.Get("text") != tc.reply || sent[0].form.Get("reply_markup") != "" {
					t.Fatalf("sent: %+v", sent)
				}
				if got := transitions(a); len(got) != 1 || got[0] != "deny_all_refused{"+tc.reason+"}" {
					t.Fatalf("audit: %v", got)
				}
				for _, id := range ids {
					if f.decision(t, st.PrincipalA, id) != nil {
						t.Fatalf("record %d decided", id)
					}
				}
			})
		})
	}
}

// A snapshot the adapter cannot show is dropped at once. If it were kept, the
// sixteen below would evict the admin's oldest snapshot (E75's per-admin
// bound), and its confirmation would be refused.
func TestSnapshotOfferDiscardsWhatItCannotShow(t *testing.T) {
	f := newCallbackFixture(t)
	f.submit(t, st.PrincipalA, 1)
	f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalA, 1)))
	_, _, cb := f.offer(t)
	for i := 2; i <= 55; i++ {
		f.submit(t, st.PrincipalA, i)
	}
	for range lc.SnapshotsPerAdmin {
		f.backend.dispatch(commandUpdate(1, "/deny_all"))
	}
	if err := f.backend.chatStore.Save(-42); err != nil {
		t.Fatal(err)
	}
	for range lc.SnapshotsPerAdmin {
		f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalA, 2)))
	}
	if err := f.backend.chatStore.Save(42); err != nil {
		t.Fatal(err)
	}
	if sent := f.sent(t); len(sent) != 1+lc.SnapshotsPerAdmin {
		t.Fatalf("an offer was sent: %d messages", len(sent))
	}
	if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
		t.Fatalf("the shown snapshot was evicted: %v", answers)
	}
}

// Every refused confirmation cancels nothing, answers one text, and is
// audited with its reason; a refusal before Confirm consumes nothing.
func TestSnapshotConfirmRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*callbackFixture, *tgbotapi.CallbackQuery)
		direct       bool // past handleCallback's own user check
	}{
		{"group chat", "not_private", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.Message.Chat.Type = "group" }, false},
		{"other chat", "not_private", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.Message.Chat.ID = 7 }, false},
		{"no message", "not_private", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.Message = nil }, false},
		{"wrong user", "not_private", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.From.ID = 99 }, true},
		{"no user", "not_private", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.From = nil }, true},
		{"wrong challenge", "wrong_challenge", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) {
			cb.Data = cb.Data[:len(cb.Data)-16] + "fedcba9876543210"
		}, false},
		{"unknown snapshot", "unknown", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.Data = "v:x:abcdefghijkl" + cb.Data[16:] }, false},
		{"expired", "expired", func(f *callbackFixture, _ *tgbotapi.CallbackQuery) { f.clock.Advance(lc.SnapshotTTL) }, false},
		{"new generation", "unknown", func(f *callbackFixture, _ *tgbotapi.CallbackQuery) { f.runtime.snapshots.Invalidate() }, false},
		{"restart", "unknown", func(f *callbackFixture, _ *tgbotapi.CallbackQuery) { f.runtime.snapshots = lc.NewSnapshots() }, false},
		{"unconfigured", "unknown", func(f *callbackFixture, _ *tgbotapi.CallbackQuery) { f.backend.approvalCallbacks = nil }, false},
		{"malformed", "", func(_ *callbackFixture, cb *tgbotapi.CallbackQuery) { cb.Data = "v:x:abcdefghijkl" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallbackFixture(t)
			a := &commandAudit{}
			f.backend.CommandAudit = a
			f.submit(t, st.PrincipalA, 1)
			f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalA, 1)))
			_, _, good := f.offer(t)
			cb := *good
			message := *good.Message
			cb.Message, cb.From = &message, &tgbotapi.User{ID: 42}
			chat := *message.Chat
			message.Chat = &chat
			tc.change(f, &cb)
			f.api.reset()
			if tc.direct {
				f.backend.handleApprovalCallback(&cb)
			} else {
				f.backend.dispatch(tgbotapi.Update{CallbackQuery: &cb})
			}
			want, audit := confirmRefused, []string{"confirm_refused{" + tc.reason + "}"}
			if tc.reason == "" {
				want, audit = "invalid request", nil
			}
			if answers := f.answers(); len(answers) != 1 || answers[0] != want {
				t.Fatalf("answers: %v", answers)
			}
			if got := transitions(a); fmt.Sprint(got) != fmt.Sprint(audit) {
				t.Fatalf("audit: %v", got)
			}
			if replies := f.replies(); len(replies) != 0 || f.decision(t, st.PrincipalA, 1) != nil {
				t.Fatalf("a refused confirmation acted: %q", replies)
			}
			if tc.reason == "not_private" || tc.reason == "wrong_challenge" {
				if answers := f.tap(t, good); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
					t.Fatalf("the refusal consumed the snapshot: %v", answers)
				}
			}
		})
	}
}

// A record a vote decided between the snapshot and its confirmation is
// skipped and reported, not reported as canceled (D1 tests, gap ruling #29).
func TestSnapshotConfirmReportsVoteDecidedItem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCallbackFixture(t)
		f.start(t)
		deny := f.card(t)
		deny.Data = strings.Replace(deny.Data, "v:a:", "v:d:", 1)
		f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalA, 1)))
		_, _, cb := f.offer(t)
		f.backend.handleCallback(deny)
		synctest.Wait()
		if d := f.decision(t, st.PrincipalA, 1); d == nil || d.Status != ap.ApprovalDenied {
			t.Fatalf("vote: %+v", d)
		}
		if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 0 of 1." {
			t.Fatalf("answers: %v", answers)
		}
		synctest.Wait()
		if replies := f.replies(); len(replies) != 1 || replies[0] != "Canceled 0 of 1.\nNot attempted (already resolved): "+handleOf(st.PrincipalA, 1) {
			t.Fatalf("replies: %q", replies)
		}
		if d := f.decision(t, st.PrincipalA, 1); d.Status != ap.ApprovalDenied {
			t.Fatalf("decision changed: %+v", d)
		}
	})
}
