package tools_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const syncFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type phasedCall struct {
	Host, User, Wire string
	Port             int
}

// fakePhased is a PhasedRunner that honours the pre-start guard: a refused
// guard sends no exec request. A signed command without a guard fails the test.
type fakePhased struct {
	mu          sync.Mutex
	t           *testing.T
	execs       []phasedCall
	stdout      string
	stderr      string
	exit        int
	err         error
	beforeGuard func()
	stdins      [][]byte // what each exec request was sent on stdin
}

func (f *fakePhased) RunPhasedTo(_ context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, stdout, stderr io.Writer) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if guard == nil && strings.HasPrefix(wire, "SSHGATE_SIG:") {
		f.t.Errorf("signed dispatch without a pre-start guard")
		return -1, &gatessh.PhasedError{Class: "failed_not_started", Phase: "pre_dial", Detail: "missing pre-start guard"}
	}
	if f.beforeGuard != nil {
		f.beforeGuard()
	}
	if guard != nil && guard() != nil {
		return -1, &gatessh.PhasedError{Class: "guard_refused", Phase: "pre_start", Detail: "pre-start guard refused"}
	}
	f.execs = append(f.execs, phasedCall{Host: host, User: user, Wire: wire, Port: port})
	if stdin != nil {
		body, _ := io.ReadAll(stdin)
		f.stdins = append(f.stdins, body)
	}
	io.WriteString(stdout, f.stdout)
	io.WriteString(stderr, f.stderr)
	return f.exit, f.err
}

func (f *fakePhased) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.execs)
}

type syncFixture struct {
	runner    *tools.Runner
	approvals *fakeApprovals
	phased    *fakePhased
	clock     *elapsedtest.Fake
	servers   *registry.Servers
}

// newSyncFixture wires a Runner whose writes reach fakeApprovals and
// fakePhased, on one fake two-clock source that backoff sleeps advance.
func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	clock := elapsedtest.NewFake(time.Now())
	servers := newRegistryWith(t, "h1", registry.Entry{Host: "1.2.3.4", Port: 2222, User: "u", Fingerprint: syncFingerprint, AddedAt: time.Now()})
	approvals := newFakeApprovals(t)
	approvals.clock = clock
	phased := &fakePhased{t: t, stdout: "done\n"}
	runner := &tools.Runner{Servers: servers, Sign: &fakeSign{}, SSH: &fakeSSH{}, Approvals: approvals, Phased: phased, Clock: clock,
		SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }}
	return &syncFixture{runner: runner, approvals: approvals, phased: phased, clock: clock, servers: servers}
}

func syncWrite() tools.RunInput {
	return tools.RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "restart after the config change"}
}

func verdict(out tools.RunOutput) string {
	if out.Denial == nil {
		return ""
	}
	return out.Denial.VerdictClass
}

// The draft the coordinator submits is the frozen plan of what runs: a
// synchronous signed_write with TTL 60 on the registry's host, the reason,
// a 300 s requested validity (OQ1) and submit_not_after 120 s out (E73). The
// Claim's envelope is what is dispatched, once, through the guard; one report
// with sequence 1 follows.
func TestRunSync_WriteRunsTheApprovedPlanOnceAndReports(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	start := fx.clock.Wall()
	out, err := fx.runner.Run(context.Background(), syncWrite())
	if err != nil || out.Denial != nil {
		t.Fatalf("Run = %+v, %v", out, err)
	}
	if !approvalplan.ValidRequestID(out.RequestID) || out.ApprovalStatus != "approved" || !out.Approved || out.AuthMode != "human" ||
		out.ExecutionStatus != "succeeded" || !slices.Equal(out.ExecutedOrdinals, []int{1}) || out.Partial || out.Stdout != "done\n" || out.Kind != "write" {
		t.Fatalf("output = %+v", out)
	}
	a := fx.approvals
	if !slices.Equal(a.calls, []string{"submit", "claim", "report"}) {
		t.Fatalf("signer calls = %v", a.calls)
	}
	d := a.drafts[0]
	step := d.CommandJob.Steps[0]
	if d.RequestID != out.RequestID || d.Coordinator != approvalplan.CoordinatorInProcessSync || d.Rationale != syncWrite().Reason ||
		d.RequestedValiditySeconds == nil || *d.RequestedValiditySeconds != 300 || !d.SubmitNotAfter.Equal(start.Add(120*time.Second).Truncate(time.Second)) ||
		len(d.CommandJob.Steps) != 1 || step.Route != approvalplan.RouteSignedWrite || step.SignatureTTLSeconds != 60 ||
		step.ExactCommand != syncWrite().Command || step.Target.TrustedHostFingerprint != syncFingerprint || step.Target.ServerAlias != "h1" {
		t.Fatalf("draft = %+v step %+v", d, step)
	}
	want := phasedCall{Host: "1.2.3.4", User: "u", Port: 2222, Wire: a.signatures[0] + " " + syncWrite().Command}
	if len(fx.phased.execs) != 1 || fx.phased.execs[0] != want {
		t.Fatalf("dispatches = %+v; want %+v", fx.phased.execs, want)
	}
	rep := a.reports
	if len(rep) != 1 || rep[0].ReportSequence != 1 || rep[0].Class != approvalplan.ClassSucceeded || !slices.Equal(rep[0].ExecutedOrdinals, []int{1}) ||
		len(rep[0].Steps) != 1 || rep[0].Steps[0].Status != approvalplan.StepSucceeded {
		t.Fatalf("reports = %+v", rep)
	}
}

// Reveal travels in the plan: route signed_reveal, the reason in the plan, and
// a reveal envelope dispatched (parity: run_reveal_test.go).
func TestRunSync_RevealTravelsInThePlan(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	in := tools.RunInput{Alias: "h1", Command: "cat /etc/app.env", Reveal: true, Reason: "read the rotated token"}
	out, err := fx.runner.Run(context.Background(), in)
	if err != nil || !out.Revealed || out.Reason != "" {
		t.Fatalf("Run = %+v, %v", out, err)
	}
	d := fx.approvals.drafts[0]
	_, payload, err := sigwire.DecodeSigned(fx.approvals.signatures[0])
	if d.Rationale != in.Reason || d.CommandJob.Steps[0].Route != approvalplan.RouteSignedReveal || err != nil || !payload.Reveal ||
		fx.phased.execs[0].Wire != fx.approvals.signatures[0]+" "+in.Command {
		t.Fatalf("reveal draft %+v payload %+v dispatch %+v", d, payload, fx.phased.execs)
	}
}

// Every write needs a reason, judged before any signer call; a reason the
// draft validator refuses is the same class. An E71 reserved verb is refused
// locally too.
func TestRunSync_LocalRefusalsBeforeAnySignerCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command, reason, verdict string
	}{
		{"no reason", "systemctl restart app", "  ", tools.VerdictReasonRequired},
		{"multi-line reason", "systemctl restart app", "restart\nnow", tools.VerdictReasonRequired},
		{"reserved admin verb", "SSHGATE_REVOKE", "remove the server", ""},
		{"reserved transfer verb", "SSHGATE_XFER_SEND x", "copy the key", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			out, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: tc.command, Reason: tc.reason})
			if err == nil || verdict(out) != tc.verdict || len(fx.approvals.calls) != 0 || fx.phased.count() != 0 {
				t.Fatalf("Run = %+v, %v; signer calls %v", out, err, fx.approvals.calls)
			}
		})
	}
}

// storage_uncertain and busy, once on each call, are resent with the same
// bytes: one request ID, one draft, one report body, one run, no Denial.
func TestRunSync_TransientAnswersResendTheSameBytes(t *testing.T) {
	t.Parallel()
	for name, transient := range map[string]error{
		"storage_uncertain": fakeWireError(approvalplan.CodeStorageUncertain),
		"busy":              fakeWireError(approvalplan.CodeBusy),
	} {
		t.Run(name, func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.decision = approvalplan.ApprovalPending
			a.fail = func(kind string, n int) error {
				if kind == "wait" && n == 2 {
					a.decideLocked(approvalplan.ApprovalApproved)
				}
				if n == 1 && kind != "get" {
					return transient
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if err != nil || out.Denial != nil || fx.phased.count() != 1 {
				t.Fatalf("Run = %+v, %v; runs %d", out, err, fx.phased.count())
			}
			for _, kind := range []string{"submit", "wait", "claim", "report"} {
				if a.count(kind) != 2 {
					t.Errorf("%s calls = %d; want 2", kind, a.count(kind))
				}
			}
			if len(a.drafts) != 2 || !sameDraft(a.drafts[0], a.drafts[1]) || len(a.sent) != 2 || fmt.Sprint(a.sent[0]) != fmt.Sprint(a.sent[1]) || len(a.reports) != 1 {
				t.Fatalf("resends differ: drafts %d, reports sent %+v", len(a.drafts), a.sent)
			}
		})
	}
}

// A lost Submit response is reconciled with Get: a landed record is used as
// is; a record that is not there is resubmitted with the same request ID.
func TestRunSync_LostSubmitReconcilesWithGet(t *testing.T) {
	t.Parallel()
	t.Run("landed", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.lose = func(n int) bool { return n == 1 }
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err != nil || fx.phased.count() != 1 || !slices.Equal(fx.approvals.calls, []string{"submit", "get", "claim", "report"}) {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, fx.approvals.calls)
		}
	})
	t.Run("not landed", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.fail = func(kind string, n int) error {
			if kind == "submit" && n == 1 {
				return fmt.Errorf("%w: submit: fake", approvalwire.ErrResponseLost)
			}
			return nil
		}
		out, err := fx.runner.Run(context.Background(), syncWrite())
		a := fx.approvals
		if err != nil || fx.phased.count() != 1 || !slices.Equal(a.calls, []string{"submit", "get", "submit", "claim", "report"}) ||
			a.drafts[0].RequestID != a.drafts[1].RequestID || !sameDraft(a.drafts[0], a.drafts[1]) {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
		}
	})
}

// The Submit phase has its own retry bound (E21): submit_not_after on the
// wall, or 125 s of E. Its end is E26's Submit-phase row: nothing submitted
// reads "too busy to accept"; an unsettled lost or uncertain answer is the
// verdict-undelivered text. It never Waits, Claims or runs.
func TestRunSync_SubmitPhaseBound(t *testing.T) {
	t.Parallel()
	busy := fakeWireError(approvalplan.CodeBusy)
	for _, tc := range []struct {
		name     string
		script   func(fx *syncFixture) func(string, int) error
		lose     bool
		verdict  string
		sentence string
		minE     time.Duration
		maxE     time.Duration
	}{
		{name: "busy until submit_not_after", script: func(*syncFixture) func(string, int) error {
			return func(string, int) error { return busy }
		}, verdict: tools.VerdictSignerUnreachable, sentence: "too busy to accept approval request", minE: 118 * time.Second, maxE: 122 * time.Second},
		{name: "wall stepped back: 125 s of E", script: func(fx *syncFixture) func(string, int) error {
			return func(_ string, n int) error {
				if n == 1 {
					fx.clock.StepWall(-7 * time.Minute)
				}
				return busy
			}
		}, verdict: tools.VerdictSignerUnreachable, sentence: "too busy to accept approval request", minE: 125 * time.Second, maxE: 127 * time.Second},
		{name: "lost then busy", lose: true, script: func(*syncFixture) func(string, int) error {
			return func(kind string, n int) error {
				if kind == "submit" && n == 1 {
					return nil
				}
				return busy
			}
		}, verdict: tools.VerdictUnknown, sentence: "may have reached the signer", minE: 118 * time.Second, maxE: 122 * time.Second},
		{name: "lost, not found, window closed", script: func(*syncFixture) func(string, int) error {
			return func(kind string, n int) error {
				switch {
				case kind == "submit" && n == 1:
					return fmt.Errorf("%w: submit: fake", approvalwire.ErrResponseLost)
				case kind == "submit":
					return fakeWireError(approvalplan.CodeSubmitWindowClosed)
				}
				return nil
			}
		}, verdict: tools.VerdictSignerUnreachable, sentence: "too busy to accept approval request", maxE: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			fx.approvals.fail = tc.script(fx)
			if tc.lose {
				fx.approvals.lose = func(n int) bool { return n == 1 }
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			spent := fx.clock.Elapsed()
			a := fx.approvals
			if err == nil || verdict(out) != tc.verdict || !strings.Contains(err.Error(), tc.sentence) || spent < tc.minE || spent > tc.maxE ||
				a.count("wait")+a.count("claim") != 0 || fx.phased.count() != 0 {
				t.Fatalf("Run = %+v, %v; E spent %v; calls %v", out, err, spent, a.calls)
			}
			for _, d := range a.drafts {
				if !sameDraft(d, a.drafts[0]) {
					t.Fatal("a resend changed the draft")
				}
			}
			if tc.verdict == tools.VerdictUnknown && !errors.Is(err, signpkg.ErrVerdictUnknown) {
				t.Fatalf("err = %v; want ErrVerdictUnknown", err)
			}
		})
	}
}

// The wait budget is a held deadline on both clocks (SA-1 rule 3.4): a wall
// step back does not extend it, a wall step forward past
// sync_claim_deadline - 5 s ends it. A still-pending request returns
// approval_pending with nothing run and no Claim; every Wait is at most 55 s.
// A 24 h record outlives W, so the budget ends the wait. An OQ1 record
// (300 s) extends the wait to W, which is held on both clocks too (N1): a
// wall step back ends it at 305 s of E, before the signer's stepped wall
// expires the record, and a wall step forward past W ends it at once, with a
// sentence that does not call a lapsed validity pending (N2).
func TestRunSync_WaitBudgetOnTwoClocks(t *testing.T) {
	t.Parallel()
	const pendingUntil, lapsed = "is still pending until", "was still pending when its validity ended at"
	for _, tc := range []struct {
		name       string
		step       time.Duration
		budget     time.Duration
		minE, maxE time.Duration
		oq1        bool
		sentence   string
	}{
		{"no step", 0, 0, 299 * time.Second, 300 * time.Second, false, pendingUntil},
		{"wall back 7 min", -7 * time.Minute, 0, 299 * time.Second, 300 * time.Second, false, pendingUntil},
		{"wall forward past W", 6 * time.Minute, 0, 0, 56 * time.Second, false, pendingUntil},
		{"short budget", 0, 30 * time.Second, 29 * time.Second, 30 * time.Second, false, pendingUntil},
		{"OQ1 record, wall back 7 min", -7 * time.Minute, 0, 304 * time.Second, 305 * time.Second, true, pendingUntil},
		{"OQ1 record, wall forward past W", 6 * time.Minute, 0, 0, 56 * time.Second, true, lapsed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			fx.runner.SyncWaitBudget = tc.budget
			a := fx.approvals
			a.decision, a.validity = approvalplan.ApprovalPending, 24*time.Hour
			if tc.oq1 {
				// The draft's 300 s; the fake expires it on its own (stepped)
				// wall only on the step back, so the forward row reaches W.
				a.validity, a.expire = 0, tc.step < 0
			}
			a.fail = func(kind string, n int) error {
				if kind == "wait" && n == 1 {
					fx.clock.StepWall(tc.step)
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			spent := fx.clock.Elapsed()
			if err == nil || verdict(out) != tools.VerdictApprovalPending || out.ApprovalStatus != "pending" || out.RequestID == "" ||
				!strings.Contains(err.Error(), tc.sentence) || (tc.sentence == lapsed && strings.Contains(err.Error(), "pending until")) || a.count("claim") != 0 || fx.phased.count() != 0 || spent < tc.minE || spent > tc.maxE {
				t.Fatalf("Run = %+v, %v; E spent %v; calls %v", out, err, spent, a.calls)
			}
			for _, w := range a.waits {
				if w > 55*time.Second || w%time.Second != 0 {
					t.Fatalf("waits = %v", a.waits)
				}
			}
		})
	}
}

// Claim is sent only after approved and retried inside the budget (E25,
// E26). A budget that ends on a busy Claim gives its own sentence, never the
// audit-record one; not_ready gives the audit-record sentence; not_ready that
// clears runs the job once.
func TestRunSync_ClaimRetriesInsideTheBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		busy        bool
		clearsAfter int
		sentence    string
	}{
		{name: "busy until the budget ends", busy: true, sentence: "was too busy to release signatures before this call's wait ended. Nothing ran."},
		{name: "not_ready until the budget ends", sentence: "could not release signatures before this call's wait ended (its audit record is not written yet). Nothing ran."},
		{name: "not_ready clears", clearsAfter: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.claimStatus = approvalplan.ClaimNotReady
			a.fail = func(kind string, n int) error {
				switch {
				case kind != "claim":
				case tc.busy:
					return fakeWireError(approvalplan.CodeBusy)
				case tc.clearsAfter != 0 && n > tc.clearsAfter:
					a.claimStatus = ""
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if tc.clearsAfter != 0 {
				if err != nil || fx.phased.count() != 1 || a.count("claim") != tc.clearsAfter+1 {
					t.Fatalf("Run = %+v, %v; claims %d", out, err, a.count("claim"))
				}
				return
			}
			spent := fx.clock.Elapsed()
			if err == nil || verdict(out) != tools.VerdictApprovalPending || !strings.Contains(err.Error(), tc.sentence) ||
				(tc.busy && strings.Contains(err.Error(), "audit record")) || fx.phased.count() != 0 || spent < 299*time.Second || spent > 302*time.Second {
				t.Fatalf("Run = %+v, %v; E spent %v", out, err, spent)
			}
		})
	}
}

// A Claim answered expired after the approved it saw is the window's close
// (E26, r5.5): expired_unexecuted with nothing run and one negative report,
// never approval_timeout. Expiry as a decision is approval_timeout, unclaimed.
func TestRunSync_ExpiryAfterAndBeforeApproval(t *testing.T) {
	t.Parallel()
	t.Run("claim expired after approved", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.claimStatus = approvalplan.ClaimExpired
		out, err := fx.runner.Run(context.Background(), syncWrite())
		rep := fx.approvals.reports
		if err == nil || verdict(out) != tools.VerdictExpiredUnexecuted || out.Denial.Retryable || out.Denial.RequiredAction != tools.ActionStopDoNotRetry ||
			!strings.Contains(err.Error(), "was approved, but its signatures expired before the signer released them") ||
			out.ExecutionStatus != "expired_unexecuted" || len(out.ExecutedOrdinals) != 0 || out.Partial || fx.phased.count() != 0 ||
			len(rep) != 1 || rep[0].Class != approvalplan.ClassExpiredUnexecuted || len(rep[0].ExecutedOrdinals) != 0 || rep[0].Steps[0].Status != approvalplan.StepExpiredUnexecuted {
			t.Fatalf("Run = %+v, %v; reports %+v", out, err, rep)
		}
	})
	for name, pending := range map[string]bool{"expired at submit": false, "expired in wait": true} {
		t.Run(name, func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.decision = approvalplan.ApprovalExpired
			if pending {
				a.decision = approvalplan.ApprovalPending
				a.fail = func(kind string, _ int) error {
					if kind == "wait" {
						a.decideLocked(approvalplan.ApprovalExpired)
					}
					return nil
				}
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if verdict(out) != tools.VerdictApprovalTimeout || !errors.Is(err, signpkg.ErrTimeout) || a.count("claim") != 0 || fx.phased.count() != 0 {
				t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
			}
		})
	}
}

// The other decisions end the call unclaimed with their own class; the v1
// sentinels stay matchable.
func TestRunSync_DeniedAndCanceled(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		decision approvalplan.ApprovalStatus
		verdict  string
		sentinel error
	}{
		{approvalplan.ApprovalDenied, tools.VerdictApprovalDenied, signpkg.ErrDenied},
		{approvalplan.ApprovalCanceled, tools.VerdictApprovalCanceled, nil},
	} {
		fx := newSyncFixture(t)
		fx.approvals.decision = tc.decision
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err == nil || verdict(out) != tc.verdict || (tc.sentinel != nil && !errors.Is(err, tc.sentinel)) || out.Approved ||
			fx.approvals.count("claim") != 0 || fx.phased.count() != 0 {
			t.Fatalf("%s: Run = %+v, %v", tc.decision, out, err)
		}
	}
}

// A signer that cannot serve v2 (E69), or envelopes that do not match the
// frozen plan, end signer_incompatible with nothing run and no retry.
func TestRunSync_SignerIncompatible(t *testing.T) {
	t.Parallel()
	t.Run("submit", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.fail = func(string, int) error { return approvalwire.ErrSignerIncompatible }
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err == nil || verdict(out) != tools.VerdictSignerIncompatible || out.Denial.RequiredAction != tools.ActionEscalateToHuman ||
			!slices.Equal(fx.approvals.calls, []string{"submit"}) || fx.phased.count() != 0 {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, fx.approvals.calls)
		}
	})
	for name, tamper := range map[string]func(p *sigwire.SigPayload){
		"command":  func(p *sigwire.SigPayload) { p.Cmd = "rm -rf /" },
		"host":     func(p *sigwire.SigPayload) { p.Host = "SHA256:other" },
		"reveal":   func(p *sigwire.SigPayload) { p.Reveal = true },
		"window":   func(p *sigwire.SigPayload) { p.Exp += 60 },
		"net":      func(p *sigwire.SigPayload) { p.Net = true },
		"decision": func(p *sigwire.SigPayload) { p.TS-- },
	} {
		t.Run(name, func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.fail = func(kind string, _ int) error {
				if kind == "claim" && a.signatures == nil {
					if err := a.mint(); err != nil {
						return err
					}
					sig, p, _ := sigwire.DecodeSigned(a.signatures[0])
					tamper(&p)
					a.signatures[0], _ = sigwire.EncodeSigned(sig, p)
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			// The released signatures are never run, and the one negative
			// report says so (fix round 1, F9).
			rep := a.reports
			if err == nil || verdict(out) != tools.VerdictSignerIncompatible || fx.phased.count() != 0 || out.ExecutionStatus != "failed_not_started" ||
				len(rep) != 1 || rep[0].Class != approvalplan.ClassFailedNotStarted || len(rep[0].ExecutedOrdinals) != 0 {
				t.Fatalf("Run = %+v, %v; reports %+v", out, err, rep)
			}
		})
	}
}

// A signed step that prints the gate's read-jail line is failed and counted
// as executed on every signed route (E10, §1.3 item 38): the read-jail Denial,
// no retry advice, and no claim that nothing ran.
func TestRunSync_SignedReadJailLineCountsAsExecuted(t *testing.T) {
	t.Parallel()
	const summary = "The gate reported that it could not confirm or set up the host's kernel read jail. An unsigned read refused this way normally did not run; if the gate's line says the read may have started, it may have run and its result is not trusted. On an approved (signed) command the line cannot prove the command did not run, so it is counted as possibly run (see executed_ordinals)."
	for _, in := range []tools.RunInput{
		{Alias: "h1", Command: "systemctl restart app", Reveal: true, Reason: "restart and show"},
		{Alias: "h1", Command: "cat /etc/app.env", Reveal: true, Reason: "read the token"},
		syncWrite(),
	} {
		t.Run(in.Command+fmt.Sprint(in.Reveal), func(t *testing.T) {
			fx := newSyncFixture(t)
			fx.phased.exit, fx.phased.stderr = 77, "gate: read jail unavailable: jail probe failed (EAGAIN); refusing to run the read unconfined\n"
			out, err := fx.runner.Run(context.Background(), in)
			rep := fx.approvals.reports
			if err == nil || verdict(out) != tools.VerdictReadJailUnavailable || out.Denial.Retryable || out.Denial.Summary != summary ||
				out.ExecutionStatus != "failed" || !slices.Equal(out.ExecutedOrdinals, []int{1}) || out.ExitCode != 77 ||
				strings.Contains(err.Error(), "nothing ran") || strings.Contains(err.Error(), "did not run") || strings.Contains(strings.ToLower(err.Error()), "retry once") ||
				len(rep) != 1 || !slices.Equal(rep[0].ExecutedOrdinals, []int{1}) || rep[0].Class != approvalplan.ClassFailed {
				t.Fatalf("Run = %+v, %v; reports %+v", out, err, rep)
			}
		})
	}
}

// After dispatch the outcome comes from jobplan.StepOutcome: a rejected exec
// request leaks no signature or payload; an SSH loss after start is
// indeterminate (may have run); a guard refusal after a slow handshake sends
// no exec request (K16, C-52); a registry change before dispatch is
// stale_target. Each is reported.
func TestRunSync_DispatchOutcomes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		setup    func(fx *syncFixture)
		verdict  string
		status   string
		executed []int
		execs    int
	}{
		{name: "exec request rejected", setup: func(fx *syncFixture) {
			fx.phased.exit, fx.phased.err = -1, &gatessh.PhasedError{Class: "failed_not_started", Phase: "exec", Detail: "exec request rejected"}
		}, status: "failed_not_started", execs: 1},
		{name: "channel lost after start", setup: func(fx *syncFixture) {
			fx.phased.exit, fx.phased.err = -1, &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "channel closed"}
		}, verdict: tools.VerdictExecutionIndeterminate, status: "indeterminate", executed: []int{1}, execs: 1},
		{name: "slow handshake", setup: func(fx *syncFixture) {
			fx.phased.beforeGuard = func() { fx.clock.Advance(59 * time.Second) }
		}, verdict: tools.VerdictExpiredUnexecuted, status: "expired_unexecuted"},
		{name: "registry changed", setup: func(fx *syncFixture) {
			a := fx.approvals
			a.fail = func(kind string, _ int) error {
				if kind == "claim" {
					fx.servers.Remove("h1")
					fx.servers.Add("h1", registry.Entry{Host: "5.6.7.8", Port: 22, User: "u", Fingerprint: syncFingerprint, AddedAt: time.Now()})
				}
				return nil
			}
		}, verdict: tools.VerdictStaleTarget, status: "stale_target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			tc.setup(fx)
			out, err := fx.runner.Run(context.Background(), syncWrite())
			rep := fx.approvals.reports
			if err == nil || verdict(out) != tc.verdict || out.ExecutionStatus != tc.status || !slices.Equal(out.ExecutedOrdinals, tc.executed) ||
				fx.phased.count() != tc.execs || len(rep) != 1 || string(rep[0].Class) != tc.status {
				t.Fatalf("Run = %+v, %v; execs %d; reports %+v", out, err, fx.phased.count(), rep)
			}
			sig, payload, _ := strings.Cut(strings.TrimPrefix(fx.approvals.signatures[0], "SSHGATE_SIG:"), ":")
			for _, text := range []string{err.Error(), out.Stdout, out.Stderr, fmt.Sprint(out.Denial)} {
				if strings.Contains(text, "SSHGATE_SIG:") || strings.Contains(text, sig) || strings.Contains(text, payload) {
					t.Fatalf("signature material leaked: %q", text)
				}
			}
		})
	}
}

// The coordinator holds deadlines, so it reads time only through
// elapsed.Clock; its timers are the backoff, transfer and key set
// wake-ups (SA-1 rule 3.4).
func TestRunSync_NoDirectTimeReads(t *testing.T) {
	t.Parallel()
	elapsedtest.AssertNoDirectTimeReads(t, []string{"sync.go", "run.go", "admin_sync.go", "transfer.go", "request_grant.go"},
		"sync.go:sleepCtx", "sync.go:transferTimers", "sync.go:keysetTimer")
}
