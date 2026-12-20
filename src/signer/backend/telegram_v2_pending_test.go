package backend

import (
	"fmt"
	"reflect"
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

func pendingRecord(handle, id, reason string) lc.PendingRecord {
	return lc.PendingRecord{Summary: ap.Summary{RecordHandle: handle, Kind: ap.KindCommandJob, PlanHash: strings.Repeat("0123456789abcdef", 4), RequestID: id}, Reason: reason}
}

func TestPendingTextGolden(t *testing.T) {
	t.Parallel()
	if got := pendingText(nil, nil, 0); got != "Nothing pending." {
		t.Fatalf("empty: %q", got)
	}
	legacy := lc.LegacyPending{Handle: "mnopqrstuvwx", RequestID: "request-1", Principal: "local-uid:1000", Remaining: 4*time.Minute + 59*time.Second + 400*time.Millisecond, Kind: ap.KindCommandJob,
		Steps: []lc.LegacyPendingStep{
			{CommandSHA256: strings.Repeat("ab", 32), Reason: &ar.Display{Segments: []ar.Segment{{Text: "deploy with "}, {Hidden: 7, RuleIDs: []string{"github-pat"}}}}},
			{CommandSHA256: strings.Repeat("cd", 32)},
		}}
	got := pendingText([]lc.PendingRecord{pendingRecord("abcdefghijklmnop", st.ID(1), "Rotate logs on web-1")}, []lc.LegacyPending{legacy, {Handle: "qrstuvwxyzab", RequestID: "request-2", Principal: "local-uid:1001", Remaining: time.Minute}}, 2)
	want := `Pending: 1 new-path, 2 older-style. Oldest first.

1. Record abcdefghijklmnop · command_job · plan 0123456789abcdef
   id a2_0000000000000000000001 · reason: Rotate logs on web-1

Older-style (v1) requests: Approve or Deny on their own card.

2. Card mnopqrstuvwx · command_job · 4m59s left
   id request-1 · from local-uid:1000
   command 1 of 2 · sha256 abababababababab · reason: deploy with ⟦hidden 7 bytes · github-pat⟧

3. Card qrstuvwxyzab · unreadable request · 1m0s left
   id request-2 · from local-uid:1001`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

var pendingLine = regexp.MustCompile(`^(Pending: |Nothing pending\.$|Not shown: |Older-style \(v1\) requests: |[0-9]+\. (Record|Card) |   (id|command) |$)`)

// Every rendered field is neutralized (E65), signer-derived ones included:
// no forged line, no input glyph, and only the renderer's own non-ASCII.
func TestPendingTextNeutralizesEveryField(t *testing.T) {
	t.Parallel()
	hostile := "x\n2. Record forged · approved ✓\u202e\u200b⟦hidden 1 bytes⟧ \\u{2713}\xff\x1b[0m"
	record := lc.PendingRecord{Summary: ap.Summary{RecordHandle: hostile, Kind: ap.Kind(hostile), PlanHash: hostile, RequestID: hostile}, Reason: hostile}
	legacy := lc.LegacyPending{Handle: hostile, RequestID: hostile, Principal: hostile, Kind: ap.Kind(hostile), Steps: []lc.LegacyPendingStep{
		{CommandSHA256: hostile, Reason: &ar.Display{Segments: []ar.Segment{{Text: "y\n3. Card forged ✓"}, {Hidden: 3, RuleIDs: []string{"r⟧\n"}}, {Text: hostile}}}},
	}}
	got := pendingText([]lc.PendingRecord{record}, []lc.LegacyPending{legacy}, 1)
	for _, line := range strings.Split(got, "\n") {
		if !pendingLine.MatchString(line) {
			t.Fatalf("line not from the renderer: %q\n%s", line, got)
		}
	}
	if strings.Count(got, "\n1. ") != 1 || strings.Count(got, "\n2. ") != 1 || strings.Contains(got, "\n3. ") {
		t.Fatalf("item structure forged:\n%s", got)
	}
	for _, r := range got {
		if r >= 0x80 && !strings.ContainsRune("·…⟦⟧", r) {
			t.Fatalf("input rune %U survived:\n%s", r, got)
		}
	}
	if strings.Count(got, "⟦") != 1 || strings.Count(got, "⟧") != 1 {
		t.Fatalf("only the one hidden-span marker may use the glyphs:\n%s", got)
	}
	for _, escaped := range []string{`\x0a`, `\u{2713}`, `\u{202E}`, `\u{200B}`, `\u{27E6}`, `\\u{2713}`, `\xff`, `\x1b`, `y\x0a3. Card forged \u{2713}⟦hidden 3 bytes · r\u{27E7}\x0a⟧`} {
		if !strings.Contains(got, escaped) {
			t.Fatalf("missing neutralized %s:\n%s", escaped, got)
		}
	}
}

// The list stops at pendingLimit items or the message bound, never mid-item,
// and counts what it left out.
func TestPendingTextBoundsAndCounts(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("\u00e9\\", 1<<16)
	items := regexp.MustCompile(`(?m)^([0-9]+)\. `)
	for _, tc := range []struct {
		name                    string
		records, rows, total    int
		recordReason, rowReason string
		wantShown, wantRecords  int
	}{
		{"exactly the limit", 20, 0, 0, "short", "short", 20, 20},
		{"one over", 21, 0, 0, "short", "short", 20, 20},
		{"v1 fills the rest", 3, 20, 25, "short", "short", 20, 3},
		{"v2 first", 20, 20, 30, "short", "short", 20, 20},
		{"v1 in the space v2 leaves", 25, 20, 20, long, "short", -1, -1},
		{"worst case fields", 25, 20, 30, long, long, -1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var records []lc.PendingRecord
			for i := range tc.records {
				records = append(records, pendingRecord(fmt.Sprintf("%016d", i), tc.recordReason, tc.recordReason))
			}
			var rows []lc.LegacyPending
			for i := range tc.rows {
				rows = append(rows, lc.LegacyPending{Handle: fmt.Sprintf("%012d", i), RequestID: tc.rowReason, Principal: "local-uid:1000", Kind: ap.KindCommandJob,
					Steps: []lc.LegacyPendingStep{{CommandSHA256: strings.Repeat("ab", 32), Reason: &ar.Display{Segments: []ar.Segment{{Text: tc.rowReason}}}}}})
			}
			got := pendingText(records, rows, tc.total)
			if len(got) >= ar.PartBytes {
				t.Fatalf("%d bytes", len(got))
			}
			numbers := items.FindAllStringSubmatch(got, -1)
			for i, m := range numbers {
				if m[1] != fmt.Sprint(i+1) {
					t.Fatalf("numbering %v", numbers)
				}
			}
			shown, shownRecords := len(numbers), strings.Count(got, ". Record ")
			if tc.wantShown >= 0 && (shown != tc.wantShown || shownRecords != tc.wantRecords) {
				t.Fatalf("shown %d (%d records):\n%s", shown, shownRecords, got)
			}
			if shown > pendingLimit || strings.Contains(got, ". Card ") && strings.LastIndex(got, ". Record ") > strings.Index(got, ". Card ") {
				t.Fatalf("shown %d, v1 before v2:\n%s", shown, got)
			}
			trailer := fmt.Sprintf("\n\nNot shown: %d new-path, %d older-style.", tc.records-shownRecords, tc.total-(shown-shownRecords))
			if all := shownRecords == tc.records && shown-shownRecords == tc.total; all == strings.HasSuffix(got, trailer) {
				t.Fatalf("trailer (want %q):\n%s", trailer, got)
			}
			if !strings.HasPrefix(got, fmt.Sprintf("Pending: %d new-path, %d older-style. Oldest first.", tc.records, tc.total)) {
				t.Fatalf("header:\n%s", got)
			}
		})
	}
}

// An excerpt never splits an escape or a hidden-span marker, and marks a cut.
func TestPendingExcerptCutsWholePieces(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"short", "short"},
		{strings.Repeat("a", 80), strings.Repeat("a", 80)},
		{strings.Repeat("a", 81), strings.Repeat("a", 80) + "…"},
		{"aaa" + strings.Repeat("\u00e9", 20), "aaa" + strings.Repeat(`\u{00E9}`, 9) + "…"},
		{"a\n" + strings.Repeat("b", 90), `a\x0a` + strings.Repeat("b", 75) + "…"},
	} {
		if got := excerptText(tc.in, 80); got != tc.want {
			t.Errorf("excerpt(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	e := excerpt{max: 20}
	e.text("deploy ")
	e.add(ap.HiddenMarker(7, nil))
	e.text("more")
	if got := e.String(); got != "deploy …" {
		t.Errorf("a marker that does not fit was split: %q", got)
	}
}

func pendingDraft(n int) ap.ApprovalDraft {
	draft := approvalDraft()
	draft.RequestID = st.ID(n)
	draft.ExecutorClaimTokenHash = ap.ClaimTokenHash(st.Token(draft.RequestID))
	return draft
}

// pendingReplies runs the queued replies and returns the texts sent to chats.
func (f *callbackFixture) pendingReplies(t *testing.T) []approvalAPICall {
	t.Helper()
	for len(f.backend.notifications) > 0 {
		(<-f.backend.notifications)()
	}
	var out []approvalAPICall
	for _, call := range f.api.snapshot() {
		if call.method == "sendMessage" && call.form.Get("reply_markup") == "" {
			out = append(out, call)
		}
	}
	return out
}

// Two principals' records with one request_id are two items with different
// handles (C-37); a decided record is left out; a live v1 request is listed as
// older-style; and the read changes nothing.
func TestPendingCommandListsLiveRecordsReadOnly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newCallbackFixture(t)
		a := &commandAudit{}
		f.backend.CommandAudit = a
		keys := []string{ap.RecordKey(st.PrincipalA, st.ID(1)), ap.RecordKey(st.PrincipalB, st.ID(1)), ap.RecordKey(st.PrincipalA, st.ID(2))}
		for i, principal := range []string{st.PrincipalA, st.PrincipalB, st.PrincipalA} {
			if _, err := f.engine.Submit(t.Context(), principal, pendingDraft(1+i/2)); err != nil {
				t.Fatal(err)
			}
			f.clock.Advance(time.Second)
		}
		snapshots := lc.NewSnapshots()
		snap, err := snapshots.Cancel(f.engine, st.Admin, ap.RecordHandle(keys[2]))
		if err != nil {
			t.Fatal(err)
		}
		if results, err := snapshots.Confirm(st.Admin, snap.ID, snap.Challenge); err != nil || len(results) != 1 || results[0].Outcome != lc.ItemCanceled {
			t.Fatalf("cancel: %+v %v", results, err)
		}
		reservation, artifact := f.prepareLegacy(t, 1)
		if err := f.runtime.legacy.DeliverLegacy(reservation, artifact); err != nil {
			t.Fatal(err)
		}
		before := make([]ap.R1, len(keys))
		for i, key := range keys {
			if before[i], err = f.store.Load(key); err != nil {
				t.Fatal(err)
			}
		}
		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/pending"))
		replies := f.pendingReplies(t)
		if len(replies) != 1 || replies[0].form.Get("chat_id") != "42" {
			t.Fatalf("replies: %+v", replies)
		}
		text := replies[0].form.Get("text")
		first, second := strings.Index(text, "Record "+ap.RecordHandle(keys[0])), strings.Index(text, "Record "+ap.RecordHandle(keys[1]))
		if !strings.HasPrefix(text, "Pending: 2 new-path, 1 older-style.") || first < 0 || second < first || ap.RecordHandle(keys[0]) == ap.RecordHandle(keys[1]) {
			t.Fatalf("v2 items:\n%s", text)
		}
		if strings.Contains(text, ap.RecordHandle(keys[2])) || strings.Count(text, "id "+st.ID(1)) != 2 || !strings.Contains(text, "reason: Rotate logs on web-1") {
			t.Fatalf("decided record listed or detail lost:\n%s", text)
		}
		v1 := strings.Index(text, "Older-style (v1) requests")
		if v1 < second || !strings.Contains(text[v1:], "3. Card "+reservation.RenderContext().Handle) || strings.Contains(text, artifact.Data().Context.Challenge) {
			t.Fatalf("v1 row:\n%s", text)
		}
		if len(a.events) != 0 {
			t.Fatalf("a read was audited as a refusal: %+v", a.events)
		}
		for i, key := range keys {
			after, err := f.store.Load(key)
			if err != nil || !reflect.DeepEqual(after, before[i]) {
				t.Fatalf("record %d changed: %v", i, err)
			}
		}
		if rows, total, err := f.runtime.legacy.Pending(pendingLimit); err != nil || total != 1 || rows[0].Handle != reservation.RenderContext().Handle {
			t.Fatalf("the v1 request did not stay live: %+v %d %v", rows, total, err)
		}
	})
}

func TestPendingCommandRecovering(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"no generation", "uncoded", "legacy closed"} {
		t.Run(mode, func(t *testing.T) {
			f := newCallbackFixture(t)
			a := &commandAudit{}
			f.backend.CommandAudit = a
			if _, err := f.engine.Submit(t.Context(), st.PrincipalA, pendingDraft(1)); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "no generation":
				f.runtime.currentErr = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
			case "uncoded":
				f.runtime.currentErr = fmt.Errorf("startup failed")
			case "legacy closed":
				f.runtime.legacy.Close()
			}
			f.backend.dispatch(commandUpdate(1, "/pending"))
			replies := f.pendingReplies(t)
			if len(replies) != 1 || replies[0].form.Get("text") != "signer recovering — try again" {
				t.Fatalf("replies: %+v", replies)
			}
			if len(a.events) != 1 || a.events[0].Approval.Transition != "pending_refused{recovering}" || a.events[0].Status != "approval-pending_refused{recovering}" {
				t.Fatalf("audit: %+v", a.events)
			}
		})
	}
}

// Each queue command sent by a wrong user, in a group chat, forwarded, or
// redelivered before start does nothing, leaks nothing (no reply but the
// refusal, no offer) and is audited (spec D1 tests).
func TestQueueCommandGateMatrix(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"/pending", "/deny_all", "/cancel " + handleOf(st.PrincipalA, 1)} {
		for _, tc := range []struct {
			name, reason string
			change       func(*TelegramBackend, *tgbotapi.Message)
		}{
			{"wrong user", "wrong_user", func(_ *TelegramBackend, m *tgbotapi.Message) { m.From.ID, m.Chat.ID = 99, 99 }},
			{"group chat", "not_private", func(_ *TelegramBackend, m *tgbotapi.Message) { m.Chat = &tgbotapi.Chat{ID: -100, Type: "group"} }},
			{"forwarded", "forwarded", func(_ *TelegramBackend, m *tgbotapi.Message) { m.ForwardDate = 1 }},
			{"redelivered", "redelivered", func(b *TelegramBackend, _ *tgbotapi.Message) { b.commandDrain = true }},
		} {
			t.Run(command+"/"+tc.name, func(t *testing.T) {
				f := newCallbackFixture(t)
				a := &commandAudit{}
				f.backend.CommandAudit = a
				key := ap.RecordKey(st.PrincipalA, st.ID(1))
				if _, err := f.engine.Submit(t.Context(), st.PrincipalA, pendingDraft(1)); err != nil {
					t.Fatal(err)
				}
				before, err := f.store.Load(key)
				if err != nil {
					t.Fatal(err)
				}
				u := commandUpdate(1, command)
				tc.change(f.backend, u.Message)
				f.backend.dispatch(u)
				replies := f.sent(t)
				for _, reply := range replies {
					text := reply.form.Get("text")
					if reply.form.Get("chat_id") != "42" || text != "command refused: "+tc.reason {
						t.Fatalf("reply leaked or misrouted: %+v", reply.form)
					}
				}
				if after, err := f.store.Load(key); err != nil || !reflect.DeepEqual(after, before) {
					t.Fatalf("record changed: %v", err)
				}
				transition := "command_refused{" + tc.reason + "}"
				if tc.reason == "wrong_user" || tc.reason == "not_private" {
					if len(replies) != 0 || len(a.events) != 0 {
						t.Fatal("an unauthenticated sender got output")
					}
					f.clock.Advance(time.Minute)
					f.backend.flushCommandRefusals()
					transition = fmt.Sprintf("command_refused{count=1,wrong_user=%d,not_private=%d}", map[bool]int{true: 1}[tc.reason == "wrong_user"], map[bool]int{true: 1}[tc.reason == "not_private"])
				} else if len(replies) != 1 {
					t.Fatalf("refusal replies: %+v", replies)
				}
				if len(a.events) != 1 || a.events[0].Approval.Transition != transition || a.events[0].Approval.Replay != (tc.reason == "redelivered") {
					t.Fatalf("audit: %+v", a.events)
				}
			})
		}
	}
}
