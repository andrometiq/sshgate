package approvalplan_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// checked is a rig with a live grant with instructions (ID 1) and a request that
// it covers (ID 2), whose AI check is open.
func checked(t *testing.T) (r *rig, grant, key string) {
	t.Helper()
	r = newRig(t)
	grant = r.instructed(1)
	return r, grant, r.underCheck(2)
}

func (r *rig) instructed(n int) string {
	r.t.Helper()
	if ans := r.s.Submit(st.PrincipalA, st.Instructed(st.GrantDraft(st.ID(n), "web-1", time.Hour, r.clock.Wall))); ans.Code != "" {
		r.t.Fatalf("grant %d: %+v", n, ans)
	}
	key := ap.RecordKey(st.PrincipalA, st.ID(n))
	r.approve(key)
	return key
}

// underCheck submits a write that the live grant covers.
func (r *rig) underCheck(n int) string {
	r.t.Helper()
	key := submitPickupJob(r.t, r, st.ID(n), ap.CoordinatorExecutor, st.Write("systemctl restart app", 60))
	h := r.rec(key).Header
	if h.Decision != nil {
		r.t.Fatal("MUTATION-EFFECT check-skipped")
	}
	if h.GrantCheck == nil || h.GrantCheck.State != ap.GrantCheckOpen {
		r.t.Fatalf("request %d has the check %+v, want an open one", n, h.GrantCheck)
	}
	return key
}

func (r *rig) clear(key string) ap.Answer {
	r.t.Helper()
	a := st.ClearAnswer(r.clock.Wall)
	return r.s.Answer(key, ap.AssistDone{Result: &a})
}

// wantCheck fails unless key's check is closed as state with number, and unless
// a grant approved the request exactly if the check is clear.
func (r *rig) wantCheck(key string, state ap.GrantCheckState, number int) {
	r.t.Helper()
	h := r.rec(key).Header
	if d := h.Decision; state != ap.GrantCheckClear && d != nil && d.Status == ap.ApprovalApproved {
		r.t.Fatalf("MUTATION-EFFECT approved-without-clear\ncheck %+v, decision %+v", h.GrantCheck, d)
	}
	if h.GrantCheck.State != state || h.GrantCheck.Number != number {
		r.t.Fatalf("MUTATION-EFFECT check-judged-wrong\ncheck %+v, want %s %d", h.GrantCheck, state, number)
	}
	if state == ap.GrantCheckClear && (h.Decision == nil || h.Decision.DecidedBy != ap.GrantDecidedPrefix+h.GrantCheck.GrantID) {
		r.t.Fatalf("a clear check left the decision %+v", h.Decision)
	}
}

func TestCheckStates(t *testing.T) {
	t.Parallel()
	high := ap.Concern{Severity: ap.SeverityHigh, Text: "Deletes the database."}
	caution := ap.Concern{Severity: ap.SeverityCaution, Text: "Brief downtime."}
	for name, c := range map[string]struct {
		change func(*ap.AssistResult)
		want   ap.GrantCheckState
	}{
		"aligned": {func(*ap.AssistResult) {}, ap.GrantCheckClear},
		"partial": {func(a *ap.AssistResult) { a.Alignment = ap.AlignmentPartial }, ap.GrantCheckClear},
		"partial with a place": {func(a *ap.AssistResult) {
			a.Alignment, a.Mismatches = ap.AlignmentPartial, []ap.Mismatch{{Command: 1, Why: "Also deletes the logs."}}
		}, ap.GrantCheckVeto},
		"caution":             {func(a *ap.AssistResult) { a.Concerns = []ap.Concern{caution} }, ap.GrantCheckClear},
		"mismatch":            {func(a *ap.AssistResult) { a.Alignment = ap.AlignmentMismatch }, ap.GrantCheckVeto},
		"broken":              {func(a *ap.AssistResult) { a.Instructions = ap.InstructionsBroken }, ap.GrantCheckVeto},
		"high concern":        {func(a *ap.AssistResult) { a.Concerns = []ap.Concern{caution, high} }, ap.GrantCheckVeto},
		"alignment uncertain": {func(a *ap.AssistResult) { a.Alignment = ap.AlignmentUncertain }, ap.GrantCheckUnsure},
		"not assessed":        {func(a *ap.AssistResult) { a.Alignment = ap.AlignmentNotAssessed }, ap.GrantCheckUnsure},
		"verdict uncertain":   {func(a *ap.AssistResult) { a.Instructions = ap.InstructionsUncertain }, ap.GrantCheckUnsure},
		"no verdict":          {func(a *ap.AssistResult) { a.Instructions = "" }, ap.GrantCheckUnsure},
		"hidden":              {func(a *ap.AssistResult) { a.Hidden = true }, ap.GrantCheckUnsure},
		"broken and uncertain": {func(a *ap.AssistResult) {
			a.Instructions, a.Alignment, a.Hidden = ap.InstructionsBroken, ap.AlignmentUncertain, true
		}, ap.GrantCheckVeto},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, key := checked(t)
			a := st.ClearAnswer(r.clock.Wall)
			c.change(&a)
			if got := ap.JudgeCheck(a); got != c.want {
				t.Errorf("JudgeCheck = %s, want %s", got, c.want)
			}
			r.s.Answer(key, ap.AssistDone{Result: &a})
			number := 0
			if c.want.Stop() {
				number = 1
			}
			r.wantCheck(key, c.want, number)
		})
	}
	for reason, want := range map[string]ap.GrantCheckState{
		ap.AssistUnusableReason: ap.GrantCheckUnusable, "assist failed": ap.GrantCheckUnavailable, "redaction unavailable": ap.GrantCheckUnavailable,
	} {
		t.Run(reason, func(t *testing.T) {
			r, _, key := checked(t)
			r.s.Answer(key, ap.AssistDone{Unavailable: reason})
			r.wantCheck(key, want, 1)
		})
	}
}

// A clear check is signed without a person, and the audit log says by which
// grant, whose grant that is, and on which answer.
func TestClearCheckIsApprovedAndSigned(t *testing.T) {
	t.Parallel()
	r, grant, key := checked(t)
	if a := r.claim(key, st.ID(2)); a.Claim != ap.ClaimNotReady {
		t.Fatalf("a claim before the answer: %+v", a)
	}
	seq := r.rec(key).Header.OutboxSeq
	r.clock.Advance(3 * time.Second)
	r.clear(key)
	r.wantCheck(key, ap.GrantCheckClear, 0)
	rec := r.rec(key)
	h := rec.Header
	if got := eventKinds(rec, seq); !slices.Equal(got, []string{ap.EventAssist, ap.EventGrantCheck, ap.EventDecision}) {
		t.Fatalf("events %v", got)
	}
	events := h.Outbox[len(h.Outbox)-2:]
	if events[0].Decision != "clear" || events[0].Detail != st.ID(1) || events[1].Operator != r.rec(grant).Header.Decision.DecidedBy {
		t.Fatalf("events %+v", events)
	}
	if want := (ap.AssistBound{State: ap.AssistReady, Revision: 1, Digest: h.Assist.Digest}); h.Decision.AssistBound != want {
		t.Fatalf("MUTATION-EFFECT decision-without-the-answer\nbound %+v, want %+v", h.Decision.AssistBound, want)
	}
	if sum := r.view(key); sum.GrantCheck != ap.GrantCheckClear || sum.AuthMode != ap.GrantDecidedPrefix+st.ID(1) ||
		sum.AssistState != ap.AssistReady || sum.AssistRevision != 1 {
		t.Fatalf("MUTATION-EFFECT summary-without-the-check\n%+v", sum)
	}
	r.s.Tick()
	if a := r.claim(key, st.ID(2)); len(a.Signatures) != 1 {
		t.Fatalf("a claim after a clear check: %+v", a)
	}
	if r.bursts(key) != 0 {
		t.Fatal("a cleared request got a card")
	}
}

// Only the grant that opened the check can clear it, and only while it is live
// and covers the request.
func TestCheckNeedsTheLiveGrant(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(r *rig, g *ap.GrantRef){
		"revoked": func(r *rig, g *ap.GrantRef) {
			r.s.RevokeAlias("web-1")
			g.Record, g.Live = r.rec(ap.RecordKey(st.PrincipalA, st.ID(1))), false
		},
		"not live":         func(_ *rig, g *ap.GrantRef) { g.Live = false },
		"expired":          func(_ *rig, g *ap.GrantRef) { g.Record.Header.DurationSeconds = 1 },
		"another epoch":    func(r *rig, _ *ap.GrantRef) { r.s.NewEpoch() },
		"another grant":    func(r *rig, g *ap.GrantRef) { g.Record = r.rec(r.instructed(3)) },
		"no longer covers": func(_ *rig, g *ap.GrantRef) { g.Record.Header.GrantAlias = "db-1" },
		"shed":             func(_ *rig, g *ap.GrantRef) { g.Record.Payload = nil },
		"no grant":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			r, grant, key := checked(t)
			r.clock.Advance(2 * time.Second)
			g := &ap.GrantRef{Record: r.rec(grant), Live: true}
			if change == nil {
				g = nil
			} else {
				change(r, g)
			}
			a, rec := st.ClearAnswer(r.clock.Wall), r.rec(key)
			after, ans := ap.Apply(&rec, ap.AssistDone{Result: &a}, r.now(), ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, Grant: g})
			if !ans.Changed {
				t.Fatalf("MUTATION-EFFECT check-not-closed\n%+v", ans)
			}
			r.s.Store[key] = after
			r.wantCheck(key, ap.GrantCheckEnded, 0)
		})
	}
	// The other order: the grant ends after the clear answer. The claim refuses.
	r, _, key := checked(t)
	r.clear(key)
	r.s.FlushPass()
	r.s.RevokeAlias("web-1")
	if a := r.claim(key, st.ID(2)); a.Claim != ap.ClaimMaterializationError || a.Reason != ap.MintReasonGrantNotLive {
		t.Fatalf("a claim after the grant ended: %+v", a)
	}
}

// The record's own clock closes a check that nobody answers, also after a
// restart, and a late answer changes nothing.
func TestClockClosesTheCheck(t *testing.T) {
	t.Parallel()
	for _, restart := range []bool{false, true} {
		r, _, key := checked(t)
		if restart {
			r.s.Restart()
		}
		r.clock.Advance(ap.CheckTimeout - time.Nanosecond)
		r.s.Tick()
		if h := r.rec(key).Header; h.GrantCheck.State != ap.GrantCheckOpen || !ap.NextDueAt(r.rec(key), r.now(), r.s.Settings).Equal(h.CreatedAt.Add(15*time.Second)) {
			t.Fatalf("MUTATION-EFFECT check-deadline\ncheck %+v before 15 s", h.GrantCheck)
		}
		r.clock.Advance(time.Nanosecond)
		r.s.Tick()
		if r.rec(key).Header.GrantCheck.State == ap.GrantCheckOpen {
			t.Fatalf("MUTATION-EFFECT check-left-open\nrestart=%v", restart)
		}
		r.wantCheck(key, ap.GrantCheckUnavailable, 1)
		if a := r.clear(key); a.Reason != "dropped" {
			t.Fatalf("a late answer: %+v", a)
		}
		r.wantCheck(key, ap.GrantCheckUnavailable, 1)
	}
	// The answer that comes at the deadline is late too.
	r, _, key := checked(t)
	r.clock.Advance(ap.CheckTimeout)
	r.clear(key)
	r.wantCheck(key, ap.GrantCheckUnavailable, 1)
}

// While the check is open nobody is asked. After it a card goes out, with
// Approve, and a person's approval is a normal one.
func TestNoCardDuringTheCheck(t *testing.T) {
	t.Parallel()
	r, _, key := checked(t)
	if step := ap.NotifyNext(r.rec(key), r.now(), r.s.Epoch, r.s.Settings); step.Kind != ap.NotifyNone {
		t.Fatalf("MUTATION-EFFECT card-during-the-check\n%+v is due", step)
	}
	rec := r.rec(key)
	if _, ans := ap.Apply(&rec, ap.BurstStart{}, r.now(), ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}); ans.Reason != "not_due" {
		t.Fatalf("MUTATION-EFFECT burst-during-the-check\n%+v", ans)
	}
	if ans := r.s.Renotify(key); ans.Reason != "already_pending" {
		t.Fatalf("renotify during the check: %+v", ans)
	}
	if sum := r.view(key); sum.ApprovalStatus != ap.ApprovalPending || sum.GrantCheck != ap.GrantCheckOpen || sum.NotificationStatus != ap.NotificationNotStarted {
		t.Fatalf("view during the check %+v", sum)
	}
	bad := st.ClearAnswer(r.clock.Wall)
	bad.Instructions = ap.InstructionsBroken
	r.s.Answer(key, ap.AssistDone{Result: &bad})
	r.s.Reconcile(key)
	if e := r.entries(key); r.bursts(key) != 1 || len(e) != 1 || !slices.Contains(e[0].Actions, ap.ActionApprove) {
		t.Fatalf("after the check: %d bursts, entries %+v", r.bursts(key), e)
	}
	if ans := r.s.Tap(key, ap.VoteApprove, st.Operator, true); ans.Code != "" || ans.Noise {
		t.Fatalf("tap %+v", ans)
	}
	r.s.FlushPass()
	if d := r.rec(key).Header.Decision; d == nil || d.DecidedBy != st.Operator || len(r.claim(key, st.ID(2)).Signatures) != 1 {
		t.Fatalf("the person's approval: %+v", d)
	}
}

// Who decides an open check's request first decides it for good. A clear answer
// that comes later closes the check and nothing else.
func TestDecisionDuringTheCheck(t *testing.T) {
	t.Parallel()
	r, _, key := checked(t)
	if ans := r.s.Cancel(key); ans.Code != "" {
		t.Fatalf("cancel %+v", ans)
	}
	// Straight through Apply, as the harness stops at a second decision.
	a, rec := st.ClearAnswer(r.clock.Wall), r.rec(key)
	g := &ap.GrantRef{Record: r.rec(ap.RecordKey(st.PrincipalA, st.ID(1))), Live: true}
	after, _ := ap.Apply(&rec, ap.AssistDone{Result: &a}, r.now(), ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, Grant: g})
	if d := after.Header.Decision; d.Status != ap.ApprovalCanceled || after.Header.GrantCheck.State != ap.GrantCheckClear {
		t.Fatalf("MUTATION-EFFECT decided-twice\n%+v, check %+v", d, after.Header.GrantCheck)
	}

	r, _, key = checked(t)
	r.clock.Advance(ap.ValidityDefault)
	r.s.Tick()
	r.wantCheck(key, ap.GrantCheckUnavailable, 1)
	if d := r.rec(key).Header.Decision; d == nil || d.Status != ap.ApprovalExpired {
		t.Fatalf("expiry during the check: %+v", d)
	}

	r, _, key = checked(t)
	r.s.Cancel(key)
	r.clock.Advance(ap.CheckTimeout)
	r.s.Tick()
	r.wantCheck(key, ap.GrantCheckUnavailable, 1)
	if d := r.rec(key).Header.Decision; d.Status != ap.ApprovalCanceled {
		t.Fatalf("a canceled request after its check ran out: %+v", d)
	}
}

// Five stops end the grant, and so do 20 checks without an answer. A stop that a
// person approves is taken off again, and the clock's own closing counts too.
func TestCheckNumbersAndLimits(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	grant := r.instructed(1)
	stop := func(n, want int) {
		t.Helper()
		r.s.Answer(r.underCheck(n), ap.AssistDone{Unavailable: ap.AssistUnusableReason})
		r.wantCheck(ap.RecordKey(st.PrincipalA, st.ID(n)), ap.GrantCheckUnusable, want)
	}
	stop(10, 1)
	stop(11, 2)
	r.s.Answer(r.underCheck(12), ap.AssistDone{Unavailable: "assist failed"})
	r.wantCheck(ap.RecordKey(st.PrincipalA, st.ID(12)), ap.GrantCheckUnavailable, 1)
	stop(13, 3)
	r.approve(ap.RecordKey(st.PrincipalA, st.ID(13)))
	stop(14, 3)
	stop(15, 4)
	last, open := r.underCheck(16), r.underCheck(17)
	r.s.Answer(last, ap.AssistDone{Unavailable: ap.AssistUnusableReason})
	r.wantCheck(last, ap.GrantCheckUnusable, 5)
	h := r.rec(grant).Header
	if !r.rec(last).Header.GrantCheck.EndsGrant() || r.rec(ap.RecordKey(st.PrincipalA, st.ID(15))).Header.GrantCheck.EndsGrant() || h.RevokedAt == nil {
		t.Fatalf("the fifth stop left the grant %+v", h)
	}
	if e := h.Outbox[len(h.Outbox)-1]; e.Kind != ap.EventRevoked || e.Detail != ap.RevokedByAICheck {
		t.Fatalf("MUTATION-EFFECT revoke-without-its-reason\n%+v", e)
	}
	// A check that was open at the end never clears, and no number passes the limit.
	r.s.Answer(open, ap.AssistDone{Unavailable: ap.AssistUnusableReason})
	r.wantCheck(open, ap.GrantCheckUnusable, 5)

	r = newRig(t)
	grant = r.instructed(1)
	for n := 1; n <= 20; n++ {
		if r.rec(grant).Header.RevokedAt != nil {
			t.Fatalf("the grant ended after %d checks without an answer", n-1)
		}
		key := r.underCheck(100 + n)
		r.clock.Advance(ap.CheckTimeout)
		r.s.Tick()
		r.wantCheck(key, ap.GrantCheckUnavailable, n)
	}
	if r.rec(grant).Header.RevokedAt == nil {
		t.Fatal("MUTATION-EFFECT unavailable-without-end")
	}
}

// The claim's own lock: a record that says a grant with instructions approved it
// gets no signature unless its check is clear, however it came into the store.
func TestClaimNeedsTheClearCheck(t *testing.T) {
	t.Parallel()
	r, grant, key := checked(t)
	r.clear(key)
	r.s.FlushPass()
	in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, Grant: &ap.GrantRef{Record: r.rec(grant), Live: true}}
	claim := func(check *ap.GrantCheck) ap.Answer {
		t.Helper()
		rec := r.rec(key)
		rec.Header.GrantCheck = check
		cmd := ap.Claim{Token: st.Token(st.ID(2)), PlanHash: rec.Header.PlanHash}
		in := in
		if _, ans := ap.Apply(&rec, cmd, r.now(), in); ans.MintRequired {
			in.Minted, in.MintSpec = []string{st.Sig(st.ID(2), 0, 1)}, ans.MintSpec
		}
		_, ans := ap.Apply(&rec, cmd, r.now(), in)
		return ans
	}
	if ans := claim(r.rec(key).Header.GrantCheck); len(ans.Signatures) != 1 {
		t.Fatalf("the genuine record: %+v", ans)
	}
	if ans := claim(nil); ans.Claim != ap.ClaimMaterializationError || ans.Reason != ap.MintReasonGrantNotLive {
		t.Fatalf("MUTATION-EFFECT claim-without-a-check\n%+v", ans)
	}
	for _, check := range []ap.GrantCheck{
		{GrantID: st.ID(1), State: ap.GrantCheckVeto, Number: 1}, {GrantID: st.ID(1), State: ap.GrantCheckUnavailable, Number: 1},
		{GrantID: st.ID(1), State: ap.GrantCheckEnded}, {GrantID: st.ID(3), State: ap.GrantCheckClear},
	} {
		if ans := claim(&check); len(ans.Signatures) != 0 {
			t.Errorf("a claim with the check %+v: %+v", check, ans)
		}
		rec := r.rec(key)
		rec.Header.GrantCheck = &check
		if _, err := ap.EncodeR1(rec); err == nil {
			t.Fatalf("MUTATION-EFFECT grant-decision-without-clear\nstored with the check %+v", check)
		}
	}
}

func TestGrantCheckIsValidated(t *testing.T) {
	t.Parallel()
	r, _, key := checked(t)
	bad := func(name string, change func(*ap.R1Header)) {
		t.Helper()
		rec := r.rec(key)
		check := *rec.Header.GrantCheck
		rec.Header.GrantCheck = &check
		change(&rec.Header)
		if _, err := ap.EncodeR1(rec); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	bad("closed without an answer", func(h *ap.R1Header) { h.GrantCheck.State = ap.GrantCheckVeto })
	bad("unknown state", func(h *ap.R1Header) { h.GrantCheck.State = "ok" })
	bad("no grant", func(h *ap.R1Header) { h.GrantCheck.GrantID = "" })
	bad("a number while open", func(h *ap.R1Header) { h.GrantCheck.Number = 1 })
	r.s.Answer(key, ap.AssistDone{Unavailable: "assist failed"})
	bad("open after the answer", func(h *ap.R1Header) { *h.GrantCheck = ap.GrantCheck{GrantID: st.ID(1), State: ap.GrantCheckOpen} })
	bad("number over the limit", func(h *ap.R1Header) { h.GrantCheck.Number = ap.MaxGrantUnavailable + 1 })
	bad("sixth stop", func(h *ap.R1Header) { h.GrantCheck.State, h.GrantCheck.Number = ap.GrantCheckVeto, ap.MaxGrantStops+1 })
	ask := r.rec(r.ask(5))
	ask.Header.GrantCheck = &ap.GrantCheck{GrantID: st.ID(1), State: ap.GrantCheckOpen}
	if _, err := ap.EncodeR1(ask); err == nil {
		t.Error("an agent's request was stored with a check")
	}
}

func TestGrantInstructionsAreValidated(t *testing.T) {
	t.Parallel()
	for text, ok := range map[string]bool{
		"Only restart nginx.": true, "நிறுத்தாதே": true, strings.Repeat("a", ap.MaxGrantInstructionsBytes): true,
		strings.Repeat("a", ap.MaxGrantInstructionsBytes+1): false, " a": false, "a\n": false, " ": false, "a\nb": false,
		"a\x07b": false, "a\u202eb": false, "நிறுத்து ✔️": true, "a\xffb": false,
	} {
		d := st.Instructed(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0))
		d.StandingGrant.Instructions = text
		if err := d.Validate(); (err == nil) != ok {
			t.Errorf("instructions %.20q: %v, want accepted=%v", text, err, ok)
		}
	}
	hidden := st.Instructed(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0))
	hidden.StandingGrant.Instructions = "Only restart nginx.\U000E0061"
	if hidden.Validate() == nil {
		t.Fatal("MUTATION-EFFECT invisible-instructions")
	}
	if st.Instructed(st.OlderClient(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0))).Validate() == nil {
		t.Fatal("MUTATION-EFFECT instructions-without-an-account")
	}
	// They are under the plan's hash.
	hash := func(text string) string {
		d := st.Instructed(st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0))
		d.StandingGrant.Instructions = text
		h, err := ap.PlanHash(st.Freeze(d, st.PrincipalA, st.T0, time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if hash("Only restart nginx.") == hash("Only restart nginx!") {
		t.Fatal("two texts have one plan hash")
	}
}

// Without instructions nothing is new: the grant approves at once, and no stored
// byte or answer names the check.
func TestPlainGrantIsUnchanged(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	grant := r.grant(st.ID(1), st.PrincipalA, time.Hour)
	if !r.covered(2, st.PrincipalA) {
		t.Fatal("a plain grant did not approve at once")
	}
	key := ap.RecordKey(st.PrincipalA, st.ID(2))
	if b := r.rec(key).Header.Decision.AssistBound; b != (ap.AssistBound{State: ap.AssistNotApplicable}) {
		t.Fatalf("bound %+v", b)
	}
	if h := r.rec(key).Header; !h.AssistDeadline.Equal(h.CreatedAt.Add(st.AssistTimeout)) {
		t.Fatalf("deadline %s", h.AssistDeadline)
	}
	for _, v := range []any{r.rec(grant), r.rec(key), r.view(key)} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{`"grant_check"`, `"instructions"`, `"mismatches"`, `"hidden"`} {
			if strings.Contains(string(b), field) {
				t.Errorf("%s in %s", field, b)
			}
		}
	}
}

// The payload budget charges a record once, so its reservation must not move
// with the check.
func TestReservationIsTheSameInEveryCheckState(t *testing.T) {
	t.Parallel()
	r, _, key := checked(t)
	rec := r.rec(key)
	want := ap.R1Reservation(rec)
	for _, check := range []*ap.GrantCheck{
		nil, {GrantID: st.ID(1), State: ap.GrantCheckClear}, {GrantID: st.ID(1), State: ap.GrantCheckVeto, Number: ap.MaxGrantStops},
		{GrantID: st.ID(1), State: ap.GrantCheckUnavailable, Number: ap.MaxGrantUnavailable},
	} {
		rec.Header.GrantCheck = check
		if got := ap.R1Reservation(rec); got != want {
			t.Fatalf("MUTATION-EFFECT reservation-moved\n%+v reserves %d, want %d", check, got, want)
		}
	}
}
