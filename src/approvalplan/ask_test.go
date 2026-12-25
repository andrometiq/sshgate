package approvalplan_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// ask submits the n-th request ID as an agent's request and returns its key.
func (r *rig) ask(n int) string {
	r.t.Helper()
	if ans := r.s.Submit(st.PrincipalA, st.AskDraft(st.ID(n), r.clock.Wall, "systemctl restart nginx")); ans.Code != "" {
		r.t.Fatalf("ask %d: %+v", n, ans)
	}
	return ap.RecordKey(st.PrincipalA, st.ID(n))
}

func (r *rig) takeBack(key string, n int) ap.Answer {
	r.t.Helper()
	return r.s.Do(key, ap.CancelAsk{Token: st.Token(st.ID(n))})
}

func TestAskIsOneSignedStepWithPickup(t *testing.T) {
	t.Parallel()
	write := st.Write("systemctl restart nginx", 60)
	draft := func(specs ...st.StepSpec) ap.ApprovalDraft {
		return st.AtPickup(st.JobDraft(st.ID(1), ap.CoordinatorAgent, st.T0, specs...))
	}
	if err := draft(write).Validate(); err != nil {
		t.Fatal(err)
	}
	withoutPickup := draft(write)
	withoutPickup.MintAtPickup = false
	admin := st.StepSpec{Route: ap.RouteSignedAdmin, Command: "SSHGATE_REVOKE", TTL: 60, Alias: "web-1"}
	for name, d := range map[string]ap.ApprovalDraft{
		"two steps":      draft(write, write),
		"a read as well": draft(write, st.Read("df -h")),
		"a reveal":       draft(st.Reveal("cat /etc/app.env")),
		"an admin verb":  draft(admin),
		"no pickup":      withoutPickup,
	} {
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "coordinator agent needs") {
			t.Errorf("%s: Validate() = %v", name, err)
		}
		d.Coordinator = ap.CoordinatorExecutor
		d.CommandJob.MaxOutputBytes = 1
		if err := d.Validate(); err != nil {
			t.Errorf("%s, not from an agent: %v", name, err)
		}
	}

	r := newRig(t)
	rec := r.rec(r.ask(1))
	for name, change := range map[string]func(*ap.R1Header){
		"no window":     func(h *ap.R1Header) { h.PickupSeconds = 0 },
		"short window":  func(h *ap.R1Header) { h.PickupSeconds = 60 },
		"two steps":     func(h *ap.R1Header) { h.StepCount, h.StepTTLs = 2, []int{60, 60} },
		"a transfer":    func(h *ap.R1Header) { h.Kind = ap.KindTransfer },
		"for a program": func(h *ap.R1Header) { h.Coordinator = ap.CoordinatorExecutor },
	} {
		header := rec
		change(&header.Header)
		header = ap.Shed(header) // the header must hold without the plan
		header.Header.Outbox = nil
		if _, err := ap.EncodeR1(header); err == nil {
			t.Errorf("a record with %s was encoded", name)
		}
	}
}

// Each coordinator has its own pickup window, to the second. The signature's 60
// seconds start at the pickup, and a repeated claim gets the same one.
func TestPickupWindowPerCoordinator(t *testing.T) {
	t.Parallel()
	for coordinator, window := range map[ap.Coordinator]time.Duration{
		ap.CoordinatorAgent: 15 * time.Minute, ap.CoordinatorExecutor: time.Minute, ap.CoordinatorInProcessSync: time.Minute,
	} {
		t.Run(string(coordinator), func(t *testing.T) {
			t.Parallel()
			approved := func(r *rig) string {
				r.s.Submit(st.PrincipalA, st.AtPickup(st.JobDraft(st.ID(1), coordinator, r.clock.Wall, st.Write("w", 60))))
				key := ap.RecordKey(st.PrincipalA, st.ID(1))
				r.approve(key)
				return key
			}
			r := newRig(t)
			key := approved(r)
			r.clock.Advance(window - time.Second)
			first := r.claim(key, st.ID(1))
			if first.Claim != ap.ClaimSignatures || !first.SignedAt.Equal(r.clock.Wall) {
				t.Fatalf("MUTATION-EFFECT window-too-short\na second before the end: %+v", first)
			}
			r.clock.Advance(59 * time.Second)
			if again := r.claim(key, st.ID(1)); !slices.Equal(again.Signatures, first.Signatures) || !again.SignedAt.Equal(first.SignedAt) {
				t.Fatalf("repeated claim: %+v, want %+v", again, first)
			}
			r.clock.Advance(time.Second)
			if late := r.claim(key, st.ID(1)); late.Claim != ap.ClaimExpired {
				t.Fatalf("after the signature's end: %+v", late)
			}

			r = newRig(t)
			key = approved(r)
			r.clock.Advance(window)
			if late := r.claim(key, st.ID(1)); late.Claim != ap.ClaimExpired || len(r.s.Released) != 0 {
				t.Fatalf("MUTATION-EFFECT window-too-long\nat the end of the window: %+v", late)
			}
		})
	}
}

// Even a grant for every command of the server leaves an agent's request to a
// person.
func TestGrantNeverCoversAnAsk(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	grant := r.rec(r.grant(st.ID(1), st.PrincipalA, time.Hour))
	if !r.covered(2, st.PrincipalA) {
		t.Fatal("the grant doesn't work at all")
	}
	ask := r.rec(r.ask(3))
	if ask.Header.Decision != nil {
		t.Fatalf("MUTATION-EFFECT grant-covers-an-ask\ndecided by %s", ask.Header.Decision.DecidedBy)
	}
	// The local signer looks for a grant before the header has a coordinator.
	ask.Header.Coordinator = ""
	if ap.GrantCovers(grant, ask) {
		t.Fatal("MUTATION-EFFECT grant-covers-a-new-ask")
	}
}

// Nobody could check what an agent says about its command, so a report changes
// nothing: the page keeps "picked up", and the signature stays revocable.
func TestAskTakesNoReport(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.ask(1)
	r.approve(key)
	first := r.claim(key, st.ID(1))
	ans := r.s.Report(key, st.Token(st.ID(1)), reportOf(ap.StepSucceeded))
	if ans.Code != ap.CodeInvalidReport || r.rec(key).Header.FinalReport != nil {
		t.Fatalf("MUTATION-EFFECT report-taken\n%+v", ans)
	}
	if again := r.claim(key, st.ID(1)); len(first.Signatures) != 1 || !slices.Equal(again.Signatures, first.Signatures) {
		t.Fatalf("claim after the report: %+v", again)
	}
	if live, ok := ap.LiveEntry(r.rec(key), r.now(), r.s.Settings, false); !ok || live.State != ap.LiveSigned {
		t.Fatalf("live entry %+v, %v", live, ok)
	}
}

func TestAskStates(t *testing.T) {
	t.Parallel()
	approve := func(r *rig, key string) { r.approve(key) }
	pickUp := func(r *rig, key string) { r.approve(key); r.claim(key, st.ID(1)) }
	for _, c := range []struct {
		name  string
		do    func(r *rig, key string)
		want  ap.AskStatus
		until time.Duration // after the wall clock at the end of do; 0 is none
	}{
		{"waiting", func(*rig, string) {}, ap.AskWaiting, 24 * time.Hour},
		{"nobody decided", func(r *rig, _ string) { r.clock.Advance(24 * time.Hour) }, ap.AskExpired, 0},
		{"denied", func(r *rig, key string) { r.s.Reconcile(key); r.s.Tap(key, ap.VoteDeny, st.Operator, true) }, ap.AskDenied, 0},
		{"no card reached the person", func(r *rig, key string) { r.s.TG.Fail = true; r.s.Reconcile(key) }, ap.AskFailed, 0},
		{"canceled by a person", func(r *rig, key string) { r.s.Cancel(key) }, ap.AskCanceled, 0},
		{"canceled by the agent", func(r *rig, key string) { r.takeBack(key, 1) }, ap.AskCanceled, 0},
		{"approved", approve, ap.AskApproved, 15 * time.Minute},
		{"not picked up", func(r *rig, key string) { approve(r, key); r.clock.Advance(15 * time.Minute) }, ap.AskLapsed, 0},
		{"revoked", func(r *rig, key string) { approve(r, key); r.s.Do(key, ap.Revoke{By: st.Operator}) }, ap.AskRevoked, 0},
		{"signing failed", func(r *rig, key string) {
			approve(r, key)
			rec := r.rec(key)
			after, _ := ap.Apply(&rec, ap.Claim{Token: st.Token(st.ID(1)), PlanHash: rec.Header.PlanHash}, r.now(), ap.Inputs{Epoch: r.s.Epoch, MintFailed: true})
			r.s.Store[key] = after
		}, ap.AskFailed, 0},
		{"picked up", pickUp, ap.AskPickedUp, time.Minute + sigwire.MaxClockSkew},
		{"picked up for 15 s", func(r *rig, key string) {
			r.s.AssistArrives(key, false)
			r.s.Reconcile(key)
			r.s.TapWithCap(key, ap.VoteApprove, st.Operator, 15, true)
			r.s.FlushPass()
			r.claim(key, st.ID(1))
		}, ap.AskPickedUp, 15*time.Second + sigwire.MaxClockSkew},
		{"picked up, then revoked", func(r *rig, key string) { pickUp(r, key); r.s.Do(key, ap.Revoke{By: st.Operator}) }, ap.AskPickedUp, time.Minute + sigwire.MaxClockSkew},
		{"picked up long ago", func(r *rig, key string) { pickUp(r, key); r.clock.Advance(3 * 24 * time.Hour) }, ap.AskPickedUp, time.Minute + sigwire.MaxClockSkew - 3*24*time.Hour},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			key := r.ask(1)
			c.do(r, key)
			got := ap.AskStateOf(r.rec(key), r.now())
			if got.State != c.want || got.RequestID != st.ID(1) || got.Server != "web-1" || got.Account != "deploy" {
				t.Fatalf("state %+v, want %s", got, c.want)
			}
			switch {
			case (got.Until != nil) != (c.until != 0):
				t.Fatalf("until %v", got.Until)
			case got.Until != nil && !got.Until.Equal(r.clock.Wall.Add(c.until)):
				t.Fatalf("MUTATION-EFFECT wrong-until\n%s, want %s", got.Until, r.clock.Wall.Add(c.until))
			}
			r.s.Tick()
			if waited := ap.AskStatusOf(r.view(key)); waited != c.want {
				t.Fatalf("a wait says %s, want %s", waited, c.want)
			}
		})
	}
}

// The signer waits for no report: once the signature is over, the record is
// settled, and shedding it keeps the state.
func TestPickedUpAskSettles(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.ask(1)
	r.approve(key)
	r.claim(key, st.ID(1))
	if sum := r.view(key); sum.Class != ap.ClassLive || sum.ExecutionStatus != ap.ExecutionPickedUp || ap.DisplayState(r.rec(key), r.now(), r.s.Settings) != "picked_up" {
		t.Fatalf("while the signature lives: %+v", sum)
	}
	r.clock.Advance(time.Minute)
	r.s.Tick()
	if sum := r.view(key); sum.Class != ap.ClassSettled {
		t.Fatalf("class %s after the signature's end", sum.Class)
	}
	if due, shed := ap.NextDueAt(r.rec(key), r.now(), r.s.Settings), r.rec(key).Header.Decision.DecidedAt.Add(r.s.Settings.Retention); !due.Equal(shed) {
		t.Fatalf("next due at %s, want the shed at %s", due, shed)
	}
	r.s.Do(key, ap.ShedRecord{Pressure: true})
	got := ap.AskStateOf(r.rec(key), r.now())
	if !r.rec(key).Header.Shed || got.State != ap.AskPickedUp || got.Until == nil || got.Server != "" {
		t.Fatalf("after the shed: %+v", got)
	}
}

func TestAskStateOnTheWire(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.ask(1)
	encoded := func() string {
		b, err := json.Marshal(ap.AskStateOf(r.rec(key), r.now()))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const common = `{"request_id":"a2_0000000000000000000001","server":"web-1","account":"deploy","state":`
	if got, want := encoded(), common+`"waiting","until":"2026-10-16T12:00:00Z"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	r.takeBack(key, 1)
	if got, want := encoded(), common+`"canceled"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCancelAsk(t *testing.T) {
	t.Parallel()
	t.Run("waiting", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		key := r.ask(1)
		if ans := r.takeBack(key, 1); ans.Code != "" || !ans.Changed {
			t.Fatalf("%+v", ans)
		}
		d := r.rec(key).Header.Decision
		if d.Status != ap.ApprovalCanceled || d.DecidedBy != "requester" || ap.DisplayState(r.rec(key), r.now(), r.s.Settings) != ap.CanceledByAgent {
			t.Fatalf("decision %+v", d)
		}
		if ans := r.takeBack(key, 1); ans.Code != "" || ans.Changed {
			t.Fatalf("again: %+v", ans)
		}
	})
	t.Run("approved", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		key := r.ask(1)
		r.approve(key)
		before := r.rec(key).Header.OutboxSeq
		r.takeBack(key, 1)
		if ans := r.claim(key, st.ID(1)); ans.Claim != ap.ClaimMaterializationError || ans.Reason != ap.MintReasonRevoked {
			t.Fatalf("claim after it: %+v", ans)
		}
		i := slices.IndexFunc(r.rec(key).Header.Outbox, func(e ap.OutboxEvent) bool { return e.Seq > before && e.Kind == ap.EventRevoked })
		if i < 0 || r.rec(key).Header.Outbox[i].Operator != "requester" {
			t.Fatalf("outbox %+v", r.rec(key).Header.Outbox)
		}
	})
	t.Run("picked up", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		key := r.ask(1)
		r.approve(key)
		r.claim(key, st.ID(1))
		r.takeBack(key, 1)
		if rec := r.rec(key); rec.Header.RevokedAt == nil || len(rec.Payload.Signatures) != 0 {
			t.Fatalf("the signer kept its copy: %+v", rec.Header)
		}
		if ans := r.claim(key, st.ID(1)); ans.Claim != ap.ClaimExpired {
			t.Fatalf("claim after it: %+v", ans)
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		ask, job := r.ask(1), r.submit(st.ID(2), ap.CoordinatorExecutor, st.Write("w", 60))
		for name, c := range map[string]struct {
			key   string
			token int
		}{"another ticket": {ask, 2}, "a job, with its own token": {job, 2}} {
			before := r.rec(c.key)
			ans := r.takeBack(c.key, c.token)
			after := r.rec(c.key)
			if ans.Code != ap.CodeInvalidClaim || !ans.Noise || after.Header.Decision != nil || !slices.Equal(eventKinds(after, before.Header.OutboxSeq), []string{ap.EventInvalidClaim}) {
				t.Errorf("%s: %+v, outbox %+v", name, ans, after.Header.Outbox)
			}
		}
	})
}

func (r *rig) records() []ap.R1 {
	var own []ap.R1
	for _, rec := range r.s.Store {
		own = append(own, rec)
	}
	return own
}

// room is the request_limit refusal's text, or "" while there is room.
func (r *rig) room() string {
	r.t.Helper()
	err := ap.AskRoom(r.records(), r.now())
	if err == nil {
		return ""
	}
	var refusal *ap.Refusal
	if !errors.As(err, &refusal) || refusal.Name != ap.RefusalRequestLimit {
		r.t.Fatalf("AskRoom = %v", err)
	}
	return refusal.Error()
}

func TestAskRoom(t *testing.T) {
	t.Parallel()
	t.Run("ten open ones", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		for n := 1; n <= 10; n++ {
			if full := r.room(); full != "" {
				t.Fatalf("before ask %d: %s", n, full)
			}
			r.ask(n)
			r.clock.Advance(time.Second)
		}
		want := "request_limit: 10 of your requests are open, or were asked in the last 10 minutes and not picked up. Ask again after 2026-10-16 12:00 UTC, or sooner if one of them is picked up."
		if full := r.room(); full != want {
			t.Fatalf("got  %s\nwant %s", full, want)
		}
		r.clock.Advance(23 * time.Hour)
		if r.room() == "" {
			t.Fatal("an old open request doesn't count")
		}
		key := ap.RecordKey(st.PrincipalA, st.ID(1))
		r.approve(key)
		if r.room() == "" {
			t.Fatal("an approved request doesn't count before its pickup")
		}
		r.claim(key, st.ID(1))
		if full := r.room(); full != "" {
			t.Fatalf("after a pickup: %s", full)
		}
	})
	t.Run("a quick pickup makes room", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		for n := 1; n <= 10; n++ {
			r.ask(n)
		}
		key := ap.RecordKey(st.PrincipalA, st.ID(1))
		r.approve(key)
		if r.room() == "" {
			t.Fatal("room before the pickup")
		}
		r.claim(key, st.ID(1))
		if full := r.room(); full != "" {
			t.Fatal(full)
		}
	})
	// Each round sends a card, so asking and canceling in turn must end too.
	t.Run("ten canceled ones", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		for n := 1; n <= 10; n++ {
			if full := r.room(); full != "" {
				t.Fatalf("before ask %d: %s", n, full)
			}
			r.takeBack(r.ask(n), n)
			r.clock.Advance(time.Second)
		}
		if full := r.room(); !strings.Contains(full, "after 2026-10-15 12:10 UTC") {
			t.Fatalf("MUTATION-EFFECT canceled-asks-make-room\nafter ten rounds: %q", full)
		}
		r.clock.Advance(10*time.Minute - 11*time.Second)
		if r.room() == "" {
			t.Fatal("a second too early")
		}
		r.clock.Advance(time.Second)
		if full := r.room(); full != "" {
			t.Fatalf("ten minutes after the first: %s", full)
		}
	})
	t.Run("the time when it is possible again", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.clock.Advance(20 * time.Second)
		for n := 1; n <= 12; n++ { // two too many, as from an older limit
			r.takeBack(r.ask(n), n)
			r.clock.Advance(time.Minute)
		}
		r.clock.StepWall(-12 * time.Minute)
		if full := r.room(); !strings.HasPrefix(full, "request_limit: 12 of ") || !strings.Contains(full, "after 2026-10-15 12:13 UTC") {
			t.Fatal(full)
		}
	})
	t.Run("other requests", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		for n := 1; n <= 20; n++ {
			r.s.Submit(st.PrincipalA, st.AtPickup(st.JobDraft(st.ID(n), ap.CoordinatorExecutor, r.clock.Wall, st.Write(fmt.Sprint("touch ", n), 60))))
		}
		if full := r.room(); full != "" {
			t.Fatal(full)
		}
	})
}
