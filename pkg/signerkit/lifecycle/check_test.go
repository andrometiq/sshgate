package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
)

// provider is an AI that answers each call only when the test says so.
type provider struct{ calls chan providerCall }

type providerCall struct {
	in     assist.Input
	answer chan func() (ap.AssistResult, error)
}

func (p provider) Assess(ctx context.Context, in assist.Input) (ap.AssistResult, error) {
	call := providerCall{in, make(chan func() (ap.AssistResult, error), 1)}
	p.calls <- call
	select {
	case answer := <-call.answer:
		return answer()
	case <-ctx.Done():
		return ap.AssistResult{}, ctx.Err()
	}
}

func (c providerCall) say(change func(*ap.AssistResult)) {
	c.answer <- func() (ap.AssistResult, error) {
		r := st.ClearAnswer(st.T0)
		if change != nil {
			change(&r)
		}
		return r, nil
	}
}
func (c providerCall) fail() {
	c.answer <- func() (ap.AssistResult, error) { return ap.AssistResult{}, errors.New("provider down") }
}

func veto(r *ap.AssistResult) { r.Instructions = ap.InstructionsBroken }

type checkRig struct {
	t *testing.T
	*Engine
	clock *elapsedtest.Fake
	store *failingStore
	ai    provider
	mints int
}

func checkInput(plan ap.ApprovalPlanV1, instructions string) (assist.Input, error) {
	return assist.RedactForCheck(plan, instructions, [32]byte{1}, redactrules.Combined())
}

func newCheckRig(t *testing.T) *checkRig {
	t.Helper()
	e, clock, store, _ := engineFixture(t)
	r := &checkRig{t: t, Engine: e, clock: clock, store: store, ai: provider{make(chan providerCall, 100)}}
	configureAssist(t, e, r.ai)
	e.config.CheckInput = checkInput
	e.config.CheckPool = assist.NewPool(CheckPlaces, assist.Timers{Now: clock.Wall})
	t.Cleanup(e.config.CheckPool.Close)
	e.config.Minter = mintFunc(func(_ context.Context, p ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
		r.mints++
		return []string{st.Sig(p.RequestID, 1, r.mints)}, nil
	})
	return r
}

// grant makes a live grant for alias, whose card got its advice already.
func (r *checkRig) grant(id int, alias string, instructed bool) {
	r.t.Helper()
	d := st.GrantDraft(st.ID(id), alias, time.Hour, r.clock.Wall())
	if instructed {
		d = st.Instructed(d)
	}
	submitDraft(r.t, r.Engine, st.PrincipalA, d)
	r.call().fail()
	awaitAssist(r.t, r.Engine, id)
	r.place(r.config.AssistPool)
	approve(r.t, r.Engine, id)
}

// place waits for a free place: a job keeps its own a moment longer than its
// answer needs to be stored.
func (r *checkRig) place(pool *assist.Pool) {
	r.t.Helper()
	for deadline := time.Now().Add(3 * time.Second); pool.Full(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatal("no place after an answer")
		}
	}
}

func (r *checkRig) call() providerCall {
	r.t.Helper()
	return receiveNotify(r.t, r.ai.calls)
}

func (r *checkRig) noCall(marker string) {
	r.t.Helper()
	select {
	case c := <-r.ai.calls:
		r.t.Fatalf("MUTATION-EFFECT %s\nthe provider got %+v", marker, c.in)
	case <-time.After(20 * time.Millisecond):
	}
}

func (r *checkRig) try(id int, alias, command string) error {
	spec := st.Write(command, 60)
	spec.Alias = alias
	_, err := r.Submit(context.Background(), st.PrincipalA, st.AtPickup(st.JobDraft(st.ID(id), ap.CoordinatorExecutor, r.clock.Wall(), spec)))
	return err
}

// ask submits a write on web-1 and returns the provider's call for its check.
func (r *checkRig) ask(id int) providerCall {
	r.t.Helper()
	r.place(r.config.CheckPool)
	if err := r.try(id, "web-1", "systemctl restart app"); err != nil {
		r.t.Fatal(err)
	}
	if h := assistRecord(r.t, r.Engine, id).Header; h.Decision != nil || h.GrantCheck == nil {
		r.t.Fatalf("MUTATION-EFFECT check-skipped\ncheck %+v, decision %+v", h.GrantCheck, h.Decision)
	} else if h.Assist != nil {
		r.t.Fatalf("MUTATION-EFFECT check-without-place\n%+v", h.Assist)
	}
	return r.call()
}

func (r *checkRig) claim(id int) ap.Answer {
	r.t.Helper()
	rec := command(r.t, r.Engine, id, ap.Tick{})
	command(r.t, r.Engine, id, ap.Flush{Through: rec.Header.OutboxSeq})
	a, err := r.Claim(context.Background(), st.PrincipalA, st.ID(id), ap.Claim{Token: st.Token(st.ID(id)), PlanHash: rec.Header.PlanHash})
	if err != nil {
		r.t.Fatal(err)
	}
	return a
}

// closed waits for the end of a check. A request that isn't clear must be
// neither approved nor signed.
func (r *checkRig) closed(id int, want ap.GrantCheckState, number int) {
	r.t.Helper()
	h := awaitAssist(r.t, r.Engine, id).Header
	if want != ap.GrantCheckClear {
		r.unsigned(id)
	}
	if h.GrantCheck.State != want || h.GrantCheck.Number != number {
		r.t.Fatalf("MUTATION-EFFECT check-closed-wrong\n%+v, want %s %d", h.GrantCheck, want, number)
	}
}

func (r *checkRig) unsigned(id int) {
	r.t.Helper()
	mints := r.mints
	if a := r.claim(id); len(a.Signatures) != 0 || r.mints != mints {
		r.t.Fatalf("MUTATION-EFFECT signed-without-clear\n%+v", a)
	}
	if h := assistRecord(r.t, r.Engine, id).Header; h.Decision != nil && h.Decision.Status == ap.ApprovalApproved && h.GrantCheck.State != ap.GrantCheckClear {
		r.t.Fatalf("MUTATION-EFFECT signed-without-clear\n%+v", h.Decision)
	}
}

func (r *checkRig) revoked(id int) string {
	r.t.Helper()
	h := assistRecord(r.t, r.Engine, id).Header
	if h.RevokedAt == nil {
		return ""
	}
	for _, event := range h.Outbox {
		if event.Kind == ap.EventRevoked {
			return "revoked " + event.Detail
		}
	}
	return "revoked"
}

func TestCheckEveryAnswer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		command string
		reply   func(providerCall)
		want    ap.GrantCheckState
	}{
		"clear":     {reply: func(c providerCall) { c.say(nil) }, want: ap.GrantCheckClear},
		"broken":    {reply: func(c providerCall) { c.say(veto) }, want: ap.GrantCheckVeto},
		"mismatch":  {reply: func(c providerCall) { c.say(func(r *ap.AssistResult) { r.Alignment = ap.AlignmentMismatch }) }, want: ap.GrantCheckVeto},
		"uncertain": {reply: func(c providerCall) { c.say(func(r *ap.AssistResult) { r.Alignment = ap.AlignmentUncertain }) }, want: ap.GrantCheckUnsure},
		"hidden":    {command: "API_TOKEN=q8Zr41LmXw72Kp05Vt ./deploy", reply: func(c providerCall) { c.say(nil) }, want: ap.GrantCheckUnsure},
		"no verdict": {reply: func(c providerCall) { c.say(func(r *ap.AssistResult) { r.Instructions = "" }) },
			want: ap.GrantCheckUnusable},
		"provider down": {reply: providerCall.fail, want: ap.GrantCheckUnavailable},
		"panic":         {reply: func(c providerCall) { c.answer <- nil }, want: ap.GrantCheckUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newCheckRig(t)
			r.grant(1, "web-1", true)
			if c.command == "" {
				c.command = "systemctl restart app"
			}
			if err := r.try(2, "web-1", c.command); err != nil {
				t.Fatal(err)
			}
			call := r.call()
			if want := st.Instructed(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0)).StandingGrant.Instructions; call.in.Instructions != want {
				t.Fatalf("MUTATION-EFFECT wrong-instructions\n%q, want the grant's %q", call.in.Instructions, want)
			}
			if strings.Contains(fmt.Sprint(call.in), "q8Zr41LmXw72Kp05Vt") {
				t.Fatal("the provider got a secret")
			}
			r.unsigned(2) // No answer yet.
			c.reply(call)
			number := 1
			if c.want == ap.GrantCheckClear {
				number = 0
			}
			r.closed(2, c.want, number)
			if c.want != ap.GrantCheckClear {
				return
			}
			if a := r.claim(2); len(a.Signatures) != 1 || r.mints != 1 {
				t.Fatalf("clear, but not signed: %+v", a)
			}
		})
	}
}

func TestCheckWithoutACall(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"redaction fails", "no provider any more"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newCheckRig(t)
			r.grant(1, "web-1", true)
			r.config.CheckInput = nil
			if name == "redaction fails" {
				r.config.CheckInput = func(ap.ApprovalPlanV1, string) (assist.Input, error) {
					return assist.Input{}, errors.New("private redactor error")
				}
			}
			if err := r.try(2, "web-1", "systemctl restart app"); err != nil {
				t.Fatal(err)
			}
			r.noCall("call-without-redaction")
			r.closed(2, ap.GrantCheckUnavailable, 1)
		})
	}
}

// Whatever ends the request or its grant meanwhile, a clear answer signs nothing.
func TestClearAnswerAfterAnEnd(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		end    func(*checkRig)
		want   ap.GrantCheckState
		number int
	}{
		"revoke": {func(r *checkRig) {
			if err := r.Revoke("web-1"); err != nil {
				r.t.Fatal(err)
			}
		}, ap.GrantCheckEnded, 0},
		"new grant": {func(r *checkRig) { r.grant(3, "web-1", false) }, ap.GrantCheckEnded, 0},
		// Only the elapsed clock sees this end, and no Reconcile has run yet.
		"end of the grant": {func(r *checkRig) { r.clock.Advance(2 * time.Second); r.clock.StepWall(-2 * time.Second) }, ap.GrantCheckEnded, 0},
		"clock":            {func(r *checkRig) { r.clock.Advance(ap.CheckTimeout) }, ap.GrantCheckUnavailable, 1},
		"clock and tick": {func(r *checkRig) {
			r.clock.Advance(ap.CheckTimeout)
			if err := r.Reconcile(); err != nil {
				r.t.Fatal(err)
			}
		}, ap.GrantCheckUnavailable, 1},
		"cancel": {func(r *checkRig) {
			h := assistRecord(r.t, r.Engine, 2).Header
			if _, err := r.AdminCancel(ap.RecordHandle(ap.RecordKey(st.PrincipalA, st.ID(2))), ap.AdminCancel{PlanHash: h.PlanHash, Admin: st.Admin}); err != nil {
				r.t.Fatal(err)
			}
		}, ap.GrantCheckClear, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newCheckRig(t)
			r.grant(1, "web-1", true)
			r.clock.Advance(time.Hour - time.Second)
			call := r.ask(2)
			c.end(r)
			call.say(nil)
			r.closed(2, c.want, c.number)
			r.unsigned(2)
		})
	}
}

// A check may take longer than the advice on a card.
func TestCheckWaitsForItsDeadline(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	call := r.ask(2)
	r.clock.Advance(ap.CheckTimeout - time.Second)
	call.say(nil)
	if c := awaitAssist(t, r.Engine, 2).Header.GrantCheck; c.State != ap.GrantCheckClear {
		t.Fatalf("MUTATION-EFFECT check-cut-short\n%+v", c)
	}
}

func TestCheckRacesWithRevoke(t *testing.T) {
	t.Parallel()
	for range 40 {
		r := newCheckRig(t)
		r.grant(1, "web-1", true)
		call := r.ask(2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); call.say(nil) }()
		go func() {
			defer wg.Done()
			if err := r.Revoke("web-1"); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		awaitAssist(t, r.Engine, 2)
		r.unsigned(2) // Clear or ended: after the revoke nothing is signed.
	}
}

func TestCheckEndsWithARestart(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	call := r.ask(2)
	config := r.config
	r.Engine.stop()
	call.say(nil)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	config.AssistPool = nil
	config.CheckPool = assist.NewPool(CheckPlaces, assist.Timers{Now: r.clock.Wall})
	restarted, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	r.Engine = restarted
	t.Cleanup(func() { restarted.Close() })
	if h := assistRecord(t, restarted, 2).Header; h.GrantCheck.State != ap.GrantCheckOpen || h.Decision != nil {
		t.Fatalf("the restart closed the check: %+v", h.GrantCheck)
	}
	r.unsigned(2)
	r.clock.Advance(ap.CheckTimeout)
	if err := restarted.Reconcile(); err != nil {
		t.Fatal(err)
	}
	r.closed(2, ap.GrantCheckUnavailable, 1)
	r.noCall("asked-again-after-restart")
	if step := ap.NotifyNext(assistRecord(t, restarted, 2), restarted.now(), restarted.epoch, restarted.config.Settings); step.Kind != ap.NotifyBurst {
		t.Fatalf("no card after the check: %+v", step)
	}
}

func TestCheckPlaces(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	var calls []providerCall
	for id := 2; id < 2+CheckPlaces; id++ {
		calls = append(calls, r.ask(id))
	}
	// The card of another server gets its advice beside them.
	if err := r.try(10, "web-2", "systemctl restart app"); err != nil {
		t.Fatal(err)
	}
	if a := assistRecord(t, r.Engine, 10).Header.Assist; a != nil {
		t.Fatalf("MUTATION-EFFECT check-took-cards-place\n%+v", a)
	}
	card := r.call()
	commits := r.store.commits
	err := r.try(5, "web-1", "systemctl restart app")
	if err == nil {
		t.Fatalf("MUTATION-EFFECT busy-check-stored\n%+v", assistRecord(t, r.Engine, 5).Header.GrantCheck)
	}
	checkCode(t, err, ap.CodeBusy)
	if r.store.commits != commits {
		t.Fatal("a busy answer stored something")
	}
	calls[0].say(nil)
	r.closed(2, ap.GrantCheckClear, 0)
	// While the one place of the cards is taken, the check still gets its own.
	r.ask(5).say(nil)
	r.closed(5, ap.GrantCheckClear, 0)
	card.fail()
}

func TestCheckLimitOfStops(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	r.grant(2, "web-2", true)
	stop := func(id, number int) {
		t.Helper()
		r.ask(id).say(veto)
		r.closed(id, ap.GrantCheckVeto, number)
	}
	for n := 1; n <= 4; n++ {
		stop(10+n, n)
	}
	if err := r.try(15, "web-2", "systemctl restart app"); err != nil {
		t.Fatal(err)
	}
	r.call().say(veto)
	r.closed(15, ap.GrantCheckVeto, 1) // Each grant counts its own.
	r.ask(16).fail()
	r.closed(16, ap.GrantCheckUnavailable, 1)
	if got := r.revoked(1); got != "" {
		t.Fatalf("MUTATION-EFFECT failure-counted-as-stop\n%s", got)
	}
	approve(t, r.Engine, 12)
	stop(17, 4) // The approved one is taken off.
	if got := r.revoked(1); got != "" {
		t.Fatalf("four stops: %s", got)
	}
	last, open := r.ask(18), r.ask(19)
	last.say(veto)
	r.closed(18, ap.GrantCheckVeto, 5)
	if got := r.revoked(1); got != "revoked "+ap.RevokedByAICheck {
		t.Fatalf("MUTATION-EFFECT limit-ignored\n%q", got)
	}
	open.say(nil)
	r.closed(19, ap.GrantCheckEnded, 0)
	if err := r.try(20, "web-1", "systemctl restart app"); err != nil {
		t.Fatal(err)
	}
	if h := assistRecord(t, r.Engine, 20).Header; h.GrantCheck != nil || h.Decision != nil {
		t.Fatalf("an ended grant covers a request: %+v", h)
	}
	if got := r.revoked(2); got != "" {
		t.Fatalf("the other grant: %s", got)
	}
}

// Any command can close a check, because the clock runs in front of each. All of
// them need the grant's count.
func TestCheckLimitOfFailures(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	closers := []func(id int){
		func(id int) { command(t, r.Engine, id, ap.Tick{}) },
		func(id int) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if err := r.flushThroughLocked(context.Background(), ap.RecordKey(st.PrincipalA, st.ID(id)), 1); err != nil {
				t.Fatal(err)
			}
		},
		func(int) {
			if err := r.Reconcile(); err != nil {
				t.Fatal(err)
			}
		},
		func(id int) {
			if a, err := r.Claim(context.Background(), st.PrincipalA, st.ID(id), ap.Claim{Token: st.Token(st.ID(id)), PlanHash: assistRecord(t, r.Engine, id).Header.PlanHash}); err != nil || len(a.Signatures) != 0 {
				t.Fatalf("%+v %v", a, err)
			}
		},
	}
	for n := 1; n <= ap.MaxGrantUnavailable; n++ {
		if got := r.revoked(1); got != "" {
			t.Fatalf("after %d: %s", n-1, got)
		}
		call := r.ask(10 + n)
		r.clock.Advance(ap.CheckTimeout)
		closers[n%len(closers)](10 + n)
		if g := assistRecord(t, r.Engine, 10+n).Header.GrantCheck; g.State != ap.GrantCheckUnavailable || g.Number != n {
			t.Fatalf("MUTATION-EFFECT tally-missing\n%+v, want number %d", g, n)
		}
		call.fail()
	}
	if got := r.revoked(1); got != "revoked "+ap.RevokedByAICheck {
		t.Fatalf("MUTATION-EFFECT limit-ignored\n%q", got)
	}
}

func TestGrantThatCannotEndStopsTheEngine(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	r.mu.Lock()
	r.projections.tallies[ap.RecordKey(st.PrincipalA, st.ID(1))] = ap.CheckTally{Stops: ap.MaxGrantStops - 1}
	r.mu.Unlock()
	call := r.ask(2)
	r.mu.Lock()
	r.config.Store = &failAfter{Store: r.config.Store, left: 1}
	r.mu.Unlock()
	call.say(veto)
	for deadline := time.Now().Add(3 * time.Second); r.Availability() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("MUTATION-EFFECT grant-lives-past-its-limit")
		}
	}
}

// failAfter fails every commit after the first left ones.
type failAfter struct {
	Store
	left int
}

func (s *failAfter) Commit(key string, r ap.R1) error {
	if s.left--; s.left < 0 {
		return errors.New("injected commit failure")
	}
	return s.Store.Commit(key, r)
}

func TestPlainGrantAsksNoAI(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", false)
	if err := r.try(2, "web-1", "systemctl restart app"); err != nil {
		t.Fatal(err)
	}
	r.noCall("plain-grant-calls-provider")
	h := assistRecord(t, r.Engine, 2).Header
	if h.GrantCheck != nil || h.Assist == nil || h.Assist.Reason != assist.ReasonGrant {
		t.Fatalf("check %+v, assist %+v", h.GrantCheck, h.Assist)
	}
	if a := r.claim(2); len(a.Signatures) != 1 {
		t.Fatalf("not signed: %+v", a)
	}
}

func TestInstructionsNeedAProvider(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.config.CheckInput = nil
	commits := r.store.commits
	d := st.Instructed(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0))
	_, err := r.Submit(context.Background(), st.PrincipalA, d)
	var refusal *ap.Refusal
	if !errors.As(err, &refusal) || refusal.Name != ap.RefusalNoAICheck || r.store.commits != commits {
		t.Fatalf("MUTATION-EFFECT instructions-without-provider\n%v", err)
	}
	r.grant(1, "web-1", false)
	for _, c := range []Config{{CheckInput: checkInput}, {CheckInput: checkInput, CheckPool: r.config.CheckPool}, {CheckInput: checkInput, Assessor: r.ai}} {
		c.Store, c.Clock, c.Freezer, c.SnapshotBuilder = &MemStore{}, r.clock, r.config.Freezer, snapshotter{}
		if _, err := New(c); err == nil {
			t.Fatal("an engine with half a check was built")
		}
	}
}

func TestCardOfACheckedRequest(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	notify := func(id int) Notification {
		t.Helper()
		rec := assistRecord(t, r.Engine, id)
		r.mu.Lock()
		defer r.mu.Unlock()
		n, err := r.notificationLocked(rec)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	instructions := st.Instructed(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0)).StandingGrant.Instructions
	r.ask(2).say(veto)
	r.closed(2, ap.GrantCheckVeto, 1)
	if c := notify(2).Check; c == nil || c.State != ap.GrantCheckVeto || c.Number != 1 || c.Instructions != instructions || !c.GrantExpiresAt.Equal(st.T0.Add(time.Hour)) {
		t.Fatalf("MUTATION-EFFECT card-without-check\n%+v", c)
	}
	// A plain grant for the same server would replace the checked one.
	submitDraft(t, r.Engine, st.PrincipalA, st.GrantDraft(st.ID(3), "web-1", time.Hour, st.T0))
	r.call().fail()
	if n := notify(3); !n.ReplacesChecked || n.Check != nil {
		t.Fatalf("MUTATION-EFFECT replacement-not-named\n%+v", n)
	}
	if notify(1).ReplacesChecked {
		t.Fatal("a grant replaces itself")
	}
	if err := r.Revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	if notify(3).ReplacesChecked {
		t.Fatal("the card names a grant that has ended")
	}
	if c := notify(2).Check; c.Instructions != instructions || !c.GrantExpiresAt.IsZero() {
		t.Fatalf("after the grant's end: %+v", c)
	}
}

func TestNoCardDuringTheCheck(t *testing.T) {
	t.Parallel()
	r := newCheckRig(t)
	r.grant(1, "web-1", true)
	cards, bursts := make(chan Notification, 10), make(chan Notification, 10)
	runNotifier(t, r.Engine, &testNotifier{
		card:  func(n Notification) (int64, error) { cards <- n; return 9, nil },
		parts: func(n Notification) ([]int64, error) { bursts <- n; return []int64{1, 2}, nil },
	})
	call := r.ask(2)
	select {
	case n := <-cards:
		t.Fatalf("a card during the check: %+v", n)
	case n := <-bursts:
		t.Fatalf("a message during the check: %+v", n)
	case <-time.After(50 * time.Millisecond):
	}
	call.say(veto)
	if n := receiveNotify(t, cards); n.Check == nil || n.Check.State != ap.GrantCheckVeto || n.Revision != 1 {
		t.Fatalf("MUTATION-EFFECT card-without-check\n%+v", n.Check)
	}
	// The first message is the one that the phone shows.
	if n := receiveNotify(t, bursts); n.Check == nil || n.Check.State != ap.GrantCheckVeto {
		t.Fatalf("MUTATION-EFFECT message-without-check\n%+v", n.Check)
	}
}

func TestLegacyAdviceDropsMismatches(t *testing.T) {
	t.Parallel()
	result := readyAssist()
	result.Alignment, result.Mismatches = ap.AlignmentNotAssessed, []ap.Mismatch{{Why: "no reason to compare with"}}
	c := cloneLegacyContext(LegacyRenderContext{Assist: assist.Snapshot{State: ap.AssistReady, Result: &result}})
	if c.Assist.Result.Mismatches != nil {
		t.Fatal("MUTATION-EFFECT v1-mismatches-kept")
	}
	if len(result.Mismatches) != 1 {
		t.Fatal("the caller's result changed")
	}
}
