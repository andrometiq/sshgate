package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
)

// liveDraft is a small request, a command job or a standing grant, so the
// whole live cap fits the payload budget.
func liveDraft(n int) ap.ApprovalDraft {
	if n%2 == 0 {
		draft := st.GrantDraft(st.ID(n), "web-1", time.Hour, st.T0)
		draft.StandingGrant.TrustedHostFingerprint = "SHA256:" + strings.Repeat("A", 43)
		return draft
	}
	draft := st.JobDraft(st.ID(n), ap.CoordinatorInProcessSync, st.T0, st.Write("true", 60))
	step := &draft.CommandJob.Steps[0]
	step.Target.TrustedHostFingerprint = "SHA256:" + strings.Repeat("A", 43)
	step.RegistryEntryDigest = step.Target.Digest()
	return draft
}

// /deny_all works at the live cap: 100 pending from one principal, and every
// live record across principals. The list comes as numbered parts under the
// message bound, every handle once and in order, the one button under the
// last part; the confirm cancels them all and reports each (gap ruling #30).
func TestDenyAllAtTheLiveCap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		counts []int
	}{
		{"one principal at its cap", []int{ap.LocalLivePerPrincipal}},
		{"every live record", []int{ap.LocalLivePerPrincipal, ap.LocalLivePerPrincipal, ap.LocalLiveTotal - 2*ap.LocalLivePerPrincipal}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallbackFixture(t)
			var handles []string
			for p, count := range tc.counts {
				principal := fmt.Sprintf("local-uid:%d", 1000+p)
				for n := 1; n <= count; n++ {
					if _, err := f.engine.Submit(t.Context(), principal, liveDraft(n)); err != nil {
						t.Fatalf("%s %d: %v", principal, n, err)
					}
					handles = append(handles, handleOf(principal, n))
					f.clock.Advance(time.Second)
				}
			}
			if _, err := f.engine.Submit(t.Context(), st.PrincipalA, liveDraft(ap.LocalLivePerPrincipal+1)); err == nil {
				t.Fatal("the per-principal cap admitted one more")
			}
			if len(handles) == ap.LocalLiveTotal {
				if _, err := f.engine.Submit(t.Context(), "local-uid:1009", liveDraft(1)); err == nil {
					t.Fatal("the total cap admitted one more")
				}
			}
			f.api.reset()
			f.backend.dispatch(commandUpdate(1, "/deny_all"))
			sent := f.sent(t)
			if len(sent) < 2 || len(sent) > snapshotPartsMax {
				t.Fatalf("%d parts", len(sent))
			}
			text := ""
			for i, call := range sent {
				part, markup := call.form.Get("text"), call.form.Get("reply_markup")
				label := fmt.Sprintf("(part %d of %d)\n", i+1, len(sent))
				if !strings.HasPrefix(part, label) || len(part) >= ar.PartBytes || call.form.Get("disable_web_page_preview") != "true" {
					t.Fatalf("part %d: %d bytes, %+v", i+1, len(part), call.form)
				}
				if last := i == len(sent)-1; last != strings.Contains(markup, "v:x:") || last != strings.Contains(markup, fmt.Sprintf(`"text":"Cancel all %d"`, len(handles))) {
					t.Fatalf("part %d markup: %s", i+1, markup)
				}
				text += strings.TrimPrefix(part, label) + "\n"
			}
			t.Logf("%d pending: %d parts", len(handles), len(sent))
			for i, h := range handles {
				if strings.Count(text, h) != 1 || !strings.Contains(text, fmt.Sprintf("\n%d. Record %s · ", i+1, h)) {
					t.Fatalf("item %d (%s) missing, repeated or out of order", i+1, h)
				}
			}
			_, _, cb := f.offer(t)
			if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != fmt.Sprintf("Canceled %d of %d.", len(handles), len(handles)) {
				t.Fatalf("answers: %v", answers)
			}
			report := strings.Join(f.replies(), "\n")
			for _, h := range handles {
				if strings.Count(report, h) != 1 {
					t.Fatalf("report misses %s", h)
				}
			}
			pending, err := f.engine.Pending()
			if err != nil || len(pending) != 0 {
				t.Fatalf("still pending: %d, %v", len(pending), err)
			}
		})
	}
}

// A command in an edited message or a channel post never reaches the gate:
// nothing is sent, audited or changed.
func TestQueueCommandsIgnoreEditsAndChannelPosts(t *testing.T) {
	for _, command := range []string{"/pending", "/deny_all", "/cancel " + handleOf(st.PrincipalA, 1)} {
		for _, field := range []string{"edited_message", "channel_post", "edited_channel_post"} {
			t.Run(command+"/"+field, func(t *testing.T) {
				f := newCallbackFixture(t)
				a := &commandAudit{}
				f.backend.CommandAudit = a
				f.submit(t, st.PrincipalA, 1)
				before, err := f.store.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
				if err != nil {
					t.Fatal(err)
				}
				f.api.reset()
				u := commandUpdate(1, command)
				m := u.Message
				u.Message = nil
				switch field {
				case "edited_message":
					u.EditedMessage = m
				case "channel_post":
					m.Chat = &tgbotapi.Chat{ID: -100, Type: "channel"}
					u.ChannelPost = m
				default:
					m.Chat = &tgbotapi.Chat{ID: -100, Type: "channel"}
					u.EditedChannelPost = m
				}
				f.backend.dispatch(u)
				f.backend.flushCommandRefusals()
				if calls := f.calls("sendMessage"); len(calls) != 0 || len(a.events) != 0 {
					t.Fatalf("%d sends, audit %v", len(calls), transitions(a))
				}
				if after, err := f.store.Load(ap.RecordKey(st.PrincipalA, st.ID(1))); err != nil || !reflect.DeepEqual(after, before) {
					t.Fatalf("record changed: %v", err)
				}
			})
		}
	}
}

// A stranger's v:x tap stops at the poller's user check: answered "not
// authorized", nothing consumed or audited, and the owner's tap still works.
func TestSnapshotConfirmStrangerTap(t *testing.T) {
	f := newCallbackFixture(t)
	a := &commandAudit{}
	f.backend.CommandAudit = a
	f.submit(t, st.PrincipalA, 1)
	f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalA, 1)))
	_, _, good := f.offer(t)
	stranger := *good
	stranger.From = &tgbotapi.User{ID: 99}
	if answers := f.tap(t, &stranger); len(answers) != 1 || answers[0] != "not authorized" {
		t.Fatalf("answers: %v", answers)
	}
	if len(a.events) != 0 || f.decision(t, st.PrincipalA, 1) != nil || len(f.calls("editMessageReplyMarkup")) != 0 {
		t.Fatalf("a stranger's tap acted: %v", transitions(a))
	}
	if answers := f.tap(t, good); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
		t.Fatalf("the stranger's tap consumed the snapshot: %v", answers)
	}
}

// A forwarded /pending, /deny_all or /cancel that arrives through the poller,
// marked only by forward_origin, is refused and audited before its handler.
func TestQueueCommandsForwardOriginAtIntake(t *testing.T) {
	for _, command := range []string{"/pending", "/deny_all", "/cancel " + handleOf(st.PrincipalA, 1)} {
		t.Run(command, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCallbackFixture(t)
				a := &commandAudit{}
				f.backend.CommandAudit = a
				f.submit(t, st.PrincipalA, 1)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				f.backend.runDone = make(chan struct{})
				defer close(f.backend.runDone)
				text, err := json.Marshal(command)
				if err != nil {
					t.Fatal(err)
				}
				batch := 0
				f.api.hook = func(r *http.Request, i int) (string, error) {
					if !strings.HasSuffix(r.URL.Path, "getUpdates") {
						return fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, i), nil
					}
					batch++
					if batch == 1 {
						return `{"ok":true,"result":[]}`, nil
					}
					cancel()
					synctest.Wait()
					return fmt.Sprintf(`{"ok":true,"result":[{"update_id":1,"message":{"from":{"id":42},"chat":{"id":42,"type":"private"},"text":%s,"entities":[{"type":"bot_command","offset":0,"length":%d}],"forward_origin":{"type":"user","sender_user":{"id":99},"date":1}}}]}`, text, len(strings.Fields(command)[0])), nil
				}
				f.backend.pollLoop(ctx)
				f.api.hook = nil
				if got := transitions(a); len(got) != 1 || got[0] != "command_refused{forwarded}" {
					t.Fatalf("audit: %v", got)
				}
				if sent := f.sent(t); len(sent) != 1 || sent[0].form.Get("text") != "command refused: forwarded" || sent[0].form.Get("reply_markup") != "" {
					t.Fatalf("sent: %+v", sent)
				}
				if f.decision(t, st.PrincipalA, 1) != nil {
					t.Fatal("a forwarded command acted")
				}
			})
		})
	}
}

// End to end with the engine running: a confirmed /cancel reaches the
// record's card, which its actor edits to "Approval: canceled" with the
// buttons removed (E49).
func TestSnapshotConfirmEditsTheCard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCallbackFixture(t)
		f.start(t)
		card := f.card(t)
		f.backend.dispatch(commandUpdate(1, "/cancel "+handleOf(st.PrincipalA, 1)))
		_, _, cb := f.offer(t)
		cb.Message.MessageID = 1 << 20
		if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 1 of 1." {
			t.Fatalf("answers: %v", answers)
		}
		synctest.Wait()
		var texts []string
		for _, edit := range f.calls("editMessageText") {
			if edit.form.Get("message_id") == fmt.Sprint(card.Message.MessageID) {
				texts = append(texts, edit.form.Get("text")+" "+edit.form.Get("reply_markup"))
			}
		}
		if len(texts) != 1 || texts[0] != `Approval: canceled {"inline_keyboard":[]}` {
			t.Fatalf("card edits: %q", texts)
		}
	})
}

// Concurrent status edits told the same retry_after do not retry together:
// each waits at least retry_after, at most twice it, and never past the 60 s
// budget, and they differ.
func TestApprovalEditStatusSpreadsRetries(t *testing.T) {
	for _, retryAfter := range []int{2, 50} {
		t.Run(fmt.Sprint(retryAfter), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				legacy, api, _ := legacyNotifierFixture(t)
				backend := legacy.backend
				backend.logger = log.New(io.Discard, "", 0)
				if err := backend.chatStore.Save(42); err != nil {
					t.Fatal(err)
				}
				var mu sync.Mutex
				seen := map[string]bool{}
				var retries []time.Duration
				started := time.Now()
				api.hook = func(r *http.Request, i int) (string, error) {
					mu.Lock()
					defer mu.Unlock()
					if id := r.Form.Get("message_id"); !seen[id] {
						seen[id] = true
						return fmt.Sprintf(`{"ok":false,"error_code":429,"description":"retry","parameters":{"retry_after":%d}}`, retryAfter), nil
					}
					retries = append(retries, time.Since(started))
					return fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, i), nil
				}
				var edits sync.WaitGroup
				for id := range int64(8) {
					edits.Go(func() {
						if err := backend.EditStatus(context.Background(), id+1, lifecycle.StatusDisplay{State: "canceled"}); err != nil {
							t.Error(err)
						}
					})
				}
				edits.Wait()
				wait := time.Duration(retryAfter) * time.Second
				if len(retries) != 8 {
					t.Fatalf("%d retries", len(retries))
				}
				for _, retry := range retries {
					if retry < wait || retry >= min(2*wait, 60*time.Second) {
						t.Fatalf("retried at %s", retry)
					}
				}
				if slices.Min(retries) == slices.Max(retries) {
					t.Fatalf("all retried together at %s", retries[0])
				}
			})
		})
	}
}

// The offer's parts and the confirm's report wait out a 429 inside their
// burst instead of being lost (E50): every message is retried once and
// arrives, in order.
func TestSnapshotOfferAndReportWaitOutRateLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCallbackFixture(t)
		for n := 1; n <= 60; n++ {
			if _, err := f.engine.Submit(t.Context(), st.PrincipalA, liveDraft(n)); err != nil {
				t.Fatal(err)
			}
		}
		seen := map[string]bool{}
		f.api.hook = func(r *http.Request, i int) (string, error) {
			if text := r.Form.Get("text"); strings.HasSuffix(r.URL.Path, "/sendMessage") && !seen[text] {
				seen[text] = true
				return `{"ok":false,"error_code":429,"description":"retry","parameters":{"retry_after":1}}`, nil
			}
			return fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, i), nil
		}
		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/deny_all"))
		sent := f.sent(t)
		if len(sent) != 4 || sent[0].form.Get("text") != sent[1].form.Get("text") || sent[2].form.Get("text") != sent[3].form.Get("text") || !strings.HasPrefix(sent[2].form.Get("text"), "(part 2 of 2)") {
			t.Fatalf("offer sends: %d", len(sent))
		}
		_, _, cb := f.offer(t)
		if answers := f.tap(t, cb); len(answers) != 1 || answers[0] != "Canceled 60 of 60." {
			t.Fatalf("answers: %v", answers)
		}
		if replies := f.replies(); len(replies) != 2 || replies[0] != replies[1] || !strings.HasPrefix(replies[1], "Canceled 60 of 60.\nCanceled: ") {
			t.Fatalf("report sends: %q", replies)
		}
	})
}
