package backend

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karthikeyan5/sshgate/internal/srcmut"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

const askCardLines = "Asked by an agent that sends the command itself.\n" +
	"It is signed only when the agent picks it up, within 15 min of your approval, and then runs once, within 60 s.\n"

func askDraft(now time.Time) ap.ApprovalDraft {
	draft := st.AskDraft(st.ID(1), now, "systemctl reload nginx")
	step := &draft.CommandJob.Steps[0]
	step.Target.TrustedHostFingerprint = "SHA256:" + strings.Repeat("A", 43)
	step.RegistryEntryDigest = step.Target.Digest()
	return draft
}

// TestAgentsRequestInTheChat runs an agent's request through the engine and reads
// what the person sees: the card, and the texts that replace it.
func TestAgentsRequestInTheChat(t *testing.T) {
	t.Parallel()
	const approved = "Approved. It will be signed when the agent picks it up (within 15 min)."
	// Asked at 12:00:00; the tap comes 5 s later, the pickup 2 min after it.
	const pickedUp = "Signed and picked up at 12:02:05 UTC. SSHGate doesn't hear whether it ran; the server's audit log does."
	id := st.ID(1)
	key := ap.RecordKey(st.PrincipalA, id)
	approve := func(capSeconds int) func(*testing.T, *slcFixture) {
		return func(t *testing.T, f *slcFixture) {
			f.approveDirect(t, st.PrincipalA, askDraft(f.clock.Wall()), capSeconds)
		}
	}
	ask := func(t *testing.T, f *slcFixture) {
		if _, err := f.engine.Submit(t.Context(), st.PrincipalA, askDraft(f.clock.Wall())); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(5 * time.Second)
		synctest.Wait()
	}
	pickUp := func(t *testing.T, f *slcFixture) {
		answer, err := f.engine.Claim(t.Context(), st.PrincipalA, id, ap.Claim{Token: st.Token(id), PlanHash: f.record(t).Header.PlanHash})
		if err != nil || answer.Claim != ap.ClaimSignatures {
			t.Fatalf("claim: %+v, %v", answer, err)
		}
	}
	deny := func(t *testing.T, f *slcFixture) {
		cb := f.card(t)
		cb.Data = strings.Replace(cb.Data, "v:a:", "v:d:", 1)
		f.backend.handleCallback(cb)
	}
	wait := func(d time.Duration) func(*testing.T, *slcFixture) {
		return func(t *testing.T, f *slcFixture) {
			f.clock.Advance(d)
			if err := f.engine.Reconcile(); err != nil {
				t.Fatal(err)
			}
		}
	}
	adminCancel := func(t *testing.T, f *slcFixture) {
		if _, err := f.engine.AdminCancel(ap.RecordHandle(key), ap.AdminCancel{Admin: st.Admin, PlanHash: f.record(t).Header.PlanHash}); err != nil {
			t.Fatal(err)
		}
	}
	revoke := func(t *testing.T, f *slcFixture) {
		if _, err := f.engine.RevokeRecord(ap.RecordHandle(key), st.Admin); err != nil {
			t.Fatal(err)
		}
	}
	type steps []func(*testing.T, *slcFixture)
	for name, c := range map[string]struct {
		steps steps
		want  []string // the edits after the tap, in order
	}{
		"approved":                  {steps{approve(0)}, []string{approved}},
		"approved for 15 s":         {steps{approve(15)}, []string{approved}},
		"14 min later":              {steps{approve(0), wait(14 * time.Minute)}, []string{approved}},
		"picked up":                 {steps{approve(0), wait(2 * time.Minute), pickUp}, []string{approved, pickedUp}},
		"picked up a day ago":       {steps{approve(0), wait(2 * time.Minute), pickUp, wait(24 * time.Hour)}, []string{approved, pickedUp}},
		"picked up then taken back": {steps{approve(0), wait(2 * time.Minute), pickUp, revoke}, []string{approved, pickedUp}},
		"never picked up":           {steps{approve(0), wait(15 * time.Minute)}, []string{approved, "Approved, but the agent didn't pick it up in time. Nothing was signed."}},
		"canceled by an admin":      {steps{ask, adminCancel}, []string{"Approval: canceled"}},
		"taken back by the person":  {steps{approve(0), revoke}, []string{approved, "signer-derived: approved — revoked before it ran"}},
		"denied":                    {steps{ask, deny}, []string{"Approval: denied"}},
		"nobody decided":            {steps{ask, wait(time.Hour)}, []string{"Approval: expired"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newSLCFixture(t)
				done := make(chan error, 1)
				go func() { done <- f.engine.Run(t.Context()) }()
				t.Cleanup(func() { f.engine.Close(); <-done })
				for _, step := range c.steps {
					step(t, f)
					synctest.Wait()
				}
				cards, words := 0, true
				var got []string
				for _, call := range f.api.snapshot() {
					text := call.form.Get("text")
					switch {
					case strings.Contains(call.form.Get("reply_markup"), "v:d:"):
						cards++
						if !strings.Contains(text, "\n"+askCardLines) || strings.Contains(text, "After you approve") {
							t.Errorf("the card:\n%s", text)
							words = false
						}
					case call.method == "editMessageText":
						got = append(got, text)
					}
				}
				if cards == 0 {
					t.Fatal("no card")
				}
				if !words {
					srcmut.Effect(t, "ask-card-words")
				}
				if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
					t.Errorf("got  %q\nwant %q", got, c.want)
					srcmut.Effect(t, "ask-status-words")
				}
			})
		})
	}
}

func TestLiveShowsAnAgentsRequest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })
		sum := f.approveDirect(t, st.PrincipalA, askDraft(f.clock.Wall()), 0)
		f.clock.Advance(140 * time.Second)
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.calls("sendMessage")
		live := sent[len(sent)-1].form
		if want := "1. Record " + sum.RecordHandle + " · awaiting pickup · 12 m 40 s left · "; !strings.Contains(live.Get("text"), want) || !strings.Contains(live.Get("reply_markup"), "Revoke 1") {
			t.Fatalf("want %q:\n%s\n%s", want, live.Get("text"), live.Get("reply_markup"))
		}
	})
}
