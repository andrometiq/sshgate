package approvalplan_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func (r *rig) submitEnroll(id string, names ...string) string {
	r.t.Helper()
	if ans := r.s.Submit(st.PrincipalA, st.EnrollDraft(id, r.clock.Wall, true, names...)); ans.Code != "" {
		r.t.Fatalf("submit enrollment %s: %+v", id, ans)
	}
	return ap.RecordKey(st.PrincipalA, id)
}

// TestEnrollKindDefaults pins what an enrollment gets without a case of its
// own: nothing to claim, nothing to run and nothing to keep alive.
func TestEnrollKindDefaults(t *testing.T) {
	t.Parallel()
	kind := ap.KindEnrollServers
	if !kind.Valid() || kind.ExecutionApplicable() {
		t.Fatal("an enrollment must be a valid kind that nobody executes")
	}
	refused := map[string]func(*ap.ApprovalDraft){
		"executor_claim_token_hash": func(d *ap.ApprovalDraft) { d.ExecutorClaimTokenHash = ap.ClaimTokenHash(st.Token("x")) },
		"coordinator":               func(d *ap.ApprovalDraft) { d.Coordinator = ap.CoordinatorInProcessSync },
		"mint_at_pickup":            func(d *ap.ApprovalDraft) { d.MintAtPickup = true },
	}
	for field, change := range refused {
		d := st.EnrollDraft(st.ID(1), st.T0, false, "web-1")
		if err := d.Validate(); err != nil {
			t.Fatal(err)
		}
		change(&d)
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("a draft with %s: %v", field, err)
		}
		p := st.Freeze(st.EnrollDraft(st.ID(1), st.T0, false, "web-1"), st.PrincipalA, st.T0, ap.ValidityMin)
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		p.ExecutorClaimTokenHash, p.Coordinator, p.MintAtPickup = d.ExecutorClaimTokenHash, d.Coordinator, d.MintAtPickup
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("a plan with %s: %v", field, err)
		}
	}

	r := newRig(t)
	key := r.submitEnroll(st.ID(2), "web-1")
	h := r.rec(key).Header
	if h.StepCount != 0 || h.PickupSeconds != 0 || h.ClaimTokenHash != "" || h.RationaleOrigin != ap.OriginTrustedHumanCLI {
		t.Fatalf("header %+v", h)
	}
	r.s.AssistArrives(key, false)
	r.s.Reconcile(key)
	for _, seconds := range slices.Concat(ap.ValidityCapPresetsExec, ap.ValidityCapPresetsGrant) {
		if ans := r.s.TapWithCap(key, ap.VoteApprove, st.Operator, seconds, true); ans.Code != ap.CodeInvalidRequest {
			t.Errorf("a validity cap of %d s: %+v", seconds, ans)
		}
	}
	r.approve(key)
	if got := r.view(key); got.Class != ap.ClassSettled || got.ExecutionStatus != ap.ExecutionNotApplicable || got.GrantID != "" || got.AuthMode != "human" {
		t.Fatalf("approved enrollment %+v", got)
	}
	if ans := r.apply(key, ap.Revoke{By: st.Admin}); ans.Reason != "not_live" || ans.Changed {
		t.Fatalf("revoke %+v", ans)
	}
}

// TestEnrollAlwaysNeedsATap: a live grant for everything on the server never
// approves the server's enrollment.
func TestEnrollAlwaysNeedsATap(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	if ans := r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(1), "web-1", time.Hour, r.clock.Wall)); ans.Code != "" {
		t.Fatal(ans)
	}
	grant := ap.RecordKey(st.PrincipalA, st.ID(1))
	r.approve(grant)
	job := r.submit(st.ID(2), ap.CoordinatorExecutor, st.Write("true", 60))
	if r.rec(job).Header.Decision != nil {
		t.Fatal("this job isn't signed at pickup, so the grant must not cover it")
	}
	if ans := r.s.Submit(st.PrincipalA, st.AtPickup(st.JobDraft(st.ID(3), ap.CoordinatorExecutor, r.clock.Wall, st.Write("true", 60)))); ans.Code != "" {
		t.Fatal(ans)
	}
	if r.rec(ap.RecordKey(st.PrincipalA, st.ID(3))).Header.Decision == nil {
		t.Fatal("the grant is not live, so this test shows nothing")
	}
	key := r.submitEnroll(st.ID(4), "web-1")
	if ap.GrantCovers(r.rec(grant), r.rec(key)) || r.view(key).ApprovalStatus != ap.ApprovalPending {
		t.Fatal("a grant approved an enrollment")
	}
}

// TestEnrollAppliesOnce: only an approved enrollment gets an outcome, once,
// with one event.
func TestEnrollAppliesOnce(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.submitEnroll(st.ID(1), "web-1")
	refused := func(when, key string, cmd ap.EnrollDone) {
		t.Helper()
		before := r.rec(key)
		if ans := r.apply(key, cmd); ans.Changed || ans.Reason == "" {
			t.Fatalf("%s: %+v", when, ans)
		}
		if after := r.rec(key); after.Header.OutboxSeq != before.Header.OutboxSeq {
			t.Fatalf("%s: an event was written", when)
		}
	}
	refused("pending", key, ap.EnrollDone{Applied: true})

	denied := r.submitEnroll(st.ID(2), "web-1")
	r.s.Reconcile(denied)
	if ans := r.s.Tap(denied, ap.VoteDeny, st.Operator, true); ans.Code != "" || ans.Noise {
		t.Fatal(ans)
	}
	refused("denied", denied, ap.EnrollDone{Applied: true})
	job := r.submit(st.ID(3), ap.CoordinatorExecutor, st.Write("true", 60))
	r.approve(job)
	refused("another kind", job, ap.EnrollDone{Applied: true})

	r.approve(key)
	for _, bad := range []ap.EnrollDone{{}, {Reason: "other"}, {Applied: true, Reason: ap.EnrollListChanged}} {
		if ans := r.apply(key, bad); ans.Code != ap.CodeInvalidRequest || ans.Changed {
			t.Fatalf("%+v: %+v", bad, ans)
		}
	}
	seq := r.rec(key).Header.OutboxSeq
	r.clock.Advance(time.Second)
	at := r.clock.Wall
	ans := r.apply(key, ap.EnrollDone{Applied: true})
	want := ap.EnrollOutcome{State: ap.EnrollApplied, At: at}
	if !ans.Changed || ans.Reason != "" || ans.Enrollment == nil || *ans.Enrollment != want {
		t.Fatalf("applied: %+v", ans)
	}
	rec := r.rec(key)
	if *rec.Header.Enrollment != want || !slices.Equal(eventKinds(rec, seq), []string{ap.EventEnroll}) {
		t.Fatalf("slot %+v, events %v", rec.Header.Enrollment, eventKinds(rec, seq))
	}
	r.clock.Advance(time.Second)
	refused("a second outcome", key, ap.EnrollDone{Reason: ap.EnrollWriteFailed})
	refused("the same outcome", key, ap.EnrollDone{Applied: true})
	if *r.rec(key).Header.Enrollment != want {
		t.Fatal("the outcome changed")
	}

	before, after := r.rec(key), r.rec(key)
	after.Header.Enrollment = &ap.EnrollOutcome{State: ap.EnrollFailed, Reason: ap.EnrollRestart, At: at}
	if err := st.CheckTransition(&before, after, r.now()); err == nil || !strings.Contains(err.Error(), "enrollment") {
		t.Fatalf("the harness accepts another outcome: %v", err)
	}
	early := r.rec(key)
	early.Header.Enrollment = nil
	if err := st.CheckTransition(&early, before, ap.Now{Wall: at.Add(-time.Nanosecond)}); err == nil || !strings.Contains(err.Error(), "enrollment") {
		t.Fatalf("the harness accepts an outcome from the future: %v", err)
	}
}

// TestEnrollRestartOutcome: the outcome can still be written after a restart
// and after the payload was dropped.
func TestEnrollRestartOutcome(t *testing.T) {
	t.Parallel()
	for _, shed := range []bool{false, true} {
		r := newRig(t)
		key := r.submitEnroll(st.ID(1), "web-1")
		r.approve(key)
		if shed {
			if ans := r.apply(key, ap.ShedRecord{Pressure: true}); !ans.Changed {
				t.Fatalf("shed: %+v", ans)
			}
		}
		r.s.Restart()
		if ans := r.apply(key, ap.EnrollDone{Reason: ap.EnrollRestart}); !ans.Changed {
			t.Fatalf("shed %v: %+v", shed, ans)
		}
		got := r.view(key).Enrollment
		if got == nil || got.State != ap.EnrollFailed || got.Reason != ap.EnrollRestart {
			t.Fatalf("shed %v: %+v", shed, got)
		}
		r.s.FlushPass()
	}
}

// TestEnrollStatusStates: the message says that the outcome isn't known until
// there is one, and then what became of the enrollment. A bare "approved" would
// read as if the server were on the list.
func TestEnrollStatusStates(t *testing.T) {
	t.Parallel()
	for state, done := range map[string]ap.EnrollDone{
		"enroll_applied":      {Applied: true},
		"enroll_list_changed": {Reason: ap.EnrollListChanged},
		"enroll_write_failed": {Reason: ap.EnrollWriteFailed},
		"enroll_restart":      {Reason: ap.EnrollRestart},
	} {
		r := newRig(t)
		key := r.submitEnroll(st.ID(1), "web-1")
		if got := ap.DisplayState(r.rec(key), r.now(), r.s.Settings); got != "" {
			t.Fatalf("pending shows %q", got)
		}
		r.approve(key)
		if got := ap.DisplayState(r.rec(key), r.now(), r.s.Settings); got != "enroll_no_outcome" {
			t.Fatalf("approved shows %q", got)
		}
		r.s.Reconcile(key)
		r.apply(key, done)
		if got := ap.DisplayState(r.rec(key), r.now(), r.s.Settings); got != state {
			t.Fatalf("%+v shows %q", done, got)
		}
		r.s.Reconcile(key)
		if edits := r.rec(key).Payload.StatusEdits; !slices.Equal(edits, []ap.StatusEdit{{State: "enroll_no_outcome"}, {State: state}}) {
			t.Fatalf("%s: status edits %+v", state, edits)
		}
	}
}

// TestListChangeCancelStatus: a request that a change of the server list ended
// says so on its card. Only there: the summary for the client stays canceled.
func TestListChangeCancelStatus(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]string{"": "canceled", ap.RefusalListChanged: "canceled_list_changed"} {
		r := newRig(t)
		key := r.submit(st.ID(1), ap.CoordinatorExecutor, st.Write("touch /a", 60))
		r.apply(key, ap.AdminCancel{PlanHash: r.rec(key).Header.PlanHash, Admin: st.Operator, Reason: reason})
		if got := ap.DisplayState(r.rec(key), r.now(), r.s.Settings); got != want {
			t.Errorf("%q shows %q, want %q", reason, got, want)
		}
		if got := r.view(key).ApprovalStatus; got != ap.ApprovalCanceled {
			t.Errorf("%q: the client reads %q", reason, got)
		}
	}
}

// TestEnrollSummaryStates: submit, get and wait return the outcome once there
// is one, and approved alone never reads as applied.
func TestEnrollSummaryStates(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.submitEnroll(st.ID(1), "web-1")
	if got := r.view(key); got.Kind != ap.KindEnrollServers || got.ApprovalStatus != ap.ApprovalPending || got.Enrollment != nil {
		t.Fatalf("pending %+v", got)
	}
	r.approve(key)
	if got := r.view(key); got.ApprovalStatus != ap.ApprovalApproved || got.Enrollment != nil {
		t.Fatalf("approved %+v", got)
	}
	at := r.clock.Wall
	r.apply(key, ap.EnrollDone{Reason: ap.EnrollListChanged})
	got := r.view(key)
	if want := (ap.EnrollOutcome{State: "failed", Reason: "list_changed", At: at}); got.Enrollment == nil || *got.Enrollment != want || got.ApprovalStatus != ap.ApprovalApproved {
		t.Fatalf("failed %+v", got)
	}
}

// TestEnrollClaimRefused: an enrollment gives nobody a signature.
func TestEnrollClaimRefused(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.submitEnroll(st.ID(1), "web-1")
	r.approve(key)
	r.apply(key, ap.EnrollDone{Applied: true})
	for _, token := range [][32]byte{{}, st.Token(st.ID(1))} {
		if ans := r.s.Claim(key, token); ans.Code != ap.CodeInvalidClaim || len(ans.Signatures) != 0 || ans.MintRequired {
			t.Errorf("claim %+v", ans)
		}
		if ans := r.s.Report(key, token, ap.FinalReport{Class: ap.ClassSucceeded}); ans.Code != ap.CodeInvalidReport {
			t.Errorf("report %+v", ans)
		}
	}
}

// TestSubmitComparesEnrollment: a plan can add to an enrollment only what the
// signer works out, and the list's spelling of a name.
func TestSubmitComparesEnrollment(t *testing.T) {
	t.Parallel()
	d := st.EnrollDraft(st.ID(1), st.T0, false, "web-1", "web-2")
	for name, change := range map[string]func(*ap.EnrollServers){
		"another name":       func(e *ap.EnrollServers) { e.Servers[0].Name = "web-9" },
		"another account":    func(e *ap.EnrollServers) { e.Servers[0].Account = "root" },
		"read-only":          func(e *ap.EnrollServers) { e.Servers[0].ReadOnly = true },
		"another host key":   func(e *ap.EnrollServers) { e.Servers[0].Fingerprints = e.Servers[1].Fingerprints },
		"another address":    func(e *ap.EnrollServers) { e.Servers[0].Host = "elsewhere" },
		"a server more":      func(e *ap.EnrollServers) { s := e.Servers[1]; s.Name = "web-3"; e.Servers = append(e.Servers, s) },
		"a server less":      func(e *ap.EnrollServers) { e.Servers = e.Servers[:1] },
		"another order":      func(e *ap.EnrollServers) { e.Servers[0], e.Servers[1] = e.Servers[1], e.Servers[0] },
		"the rule turned on": func(e *ap.EnrollServers) { e.TurnOn, e.Checks = true, ap.ChecksTurnsOn },
		"transfer keys added": func(e *ap.EnrollServers) {
			e.Servers[0].BoxPub, e.Servers[0].IDPub = "box AAAA", "id AAAA"
			e.Servers[0].Effect = &ap.EnrollEffect{Changes: []string{ap.ChangeNew}, XferKeys: ap.XferAdds}
		},
	} {
		cmd := st.SubmitOf(d, st.PrincipalA, st.T0, ap.ValidityMin)
		change(cmd.Plan.EnrollServers)
		if err := cmd.Plan.Validate(); err != nil {
			t.Fatalf("%s: the plan alone must be valid: %v", name, err)
		}
		if _, ans := ap.Apply(nil, cmd, ap.Now{Wall: st.T0}, ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings}); ans.Code != ap.CodeInvalidRequest || !strings.Contains(ans.Reason, "payload differs") {
			t.Errorf("%s: %+v", name, ans)
		}
	}
	cmd := st.SubmitOf(d, st.PrincipalA, st.T0, ap.ValidityMin)
	cmd.Plan.EnrollServers.Servers[0].Name = "WEB-1"
	if _, ans := ap.Apply(nil, cmd, ap.Now{Wall: st.T0}, ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings}); !ans.Changed {
		t.Errorf("the list's spelling: %+v", ans)
	}
}

// TestAdminCancelReason: a cancellation can say that the list ended it.
func TestAdminCancelReason(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]ap.Code{"": "", ap.RefusalListChanged: "", "Not a token": ap.CodeInvalidRequest, strings.Repeat("a", 65): ap.CodeInvalidRequest} {
		r := newRig(t)
		key := r.submit(st.ID(1), ap.CoordinatorExecutor, st.Write("true", 60))
		ans := r.apply(key, ap.AdminCancel{PlanHash: r.rec(key).Header.PlanHash, Admin: st.Admin, Reason: reason})
		if ans.Code != want {
			t.Fatalf("%q: %+v", reason, ans)
		}
		if got := r.view(key); want == "" && (got.ApprovalStatus != ap.ApprovalCanceled || got.TerminalReason != reason) {
			t.Fatalf("%q: %+v", reason, got)
		}
	}
}
