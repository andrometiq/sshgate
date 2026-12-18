package tools_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// Endings of the synchronous coordinator from A13b's fix round 1 (the c1-c4
// review, F1-F11 and the orchestrator's rulings on F2, F3 and F5).

var errDial = fmt.Errorf("%w: dial unix: connect: connection refused", signpkg.ErrUnreachable)

func lostAnswer(kind string) error {
	return fmt.Errorf("%w: %s: fake", approvalwire.ErrResponseLost, kind)
}

func undecodable(kind string) error {
	return fmt.Errorf("approval: %s: decode response: unknown field", kind)
}

// E26's Submit-phase row (F1, F8): once a Submit may have landed, every later
// ending is the verdict-undelivered text until an answer settles it, never
// "nothing ran, retry once it is serving". Get's not_found does not settle it,
// because Get reads the published view; a Summary or submit_window_closed does.
// A restarting signer (dial failure, lifecycle_unavailable) is waited out to
// the Submit bound (N5), so the ending then names the closed window.
func TestRunSync_UnknownSubmitStaysUnknown(t *testing.T) {
	t.Parallel()
	const bound = "its submit window closed; last answer: "
	for _, tc := range []struct {
		name  string
		setup func(fx *syncFixture)
		calls []string
		cause string
	}{
		{"storage_uncertain, then a dial failure to the bound", func(fx *syncFixture) {
			fx.approvals.fail = func(kind string, n int) error {
				if n == 1 {
					return fakeWireError(approvalplan.CodeStorageUncertain)
				}
				return errDial
			}
		}, nil, bound + errDial.Error()},
		{"storage_uncertain, then lifecycle_unavailable to the bound", func(fx *syncFixture) {
			fx.approvals.fail = func(kind string, n int) error {
				if n == 1 {
					return fakeWireError(approvalplan.CodeStorageUncertain)
				}
				return fakeWireError(approvalplan.CodeLifecycleUnavailable)
			}
		}, nil, bound},
		{"lost, then unreachable to the bound", func(fx *syncFixture) {
			fx.approvals.lose = func(n int) bool { return n == 1 }
			fx.approvals.fail = func(kind string, n int) error {
				if kind == "get" || n > 1 {
					return errDial
				}
				return nil
			}
		}, nil, bound + errDial.Error()},
		{"lost, then Get answers record_corrupt", func(fx *syncFixture) {
			fx.approvals.lose = func(n int) bool { return n == 1 }
			fx.approvals.fail = func(kind string, _ int) error {
				if kind == "get" {
					return fakeWireError(approvalplan.CodeRecordCorrupt)
				}
				return nil
			}
		}, []string{"submit", "get"}, ""},
		{"undecodable answer, Get undecodable too", func(fx *syncFixture) {
			fx.approvals.garble = func(kind string, _ int) error { return undecodable(kind) }
		}, []string{"submit", "get"}, ""},
		{"lost, Get not_found, then busy until the bound", func(fx *syncFixture) {
			fx.approvals.fail = func(kind string, n int) error {
				switch {
				case kind == "submit" && n == 1:
					return lostAnswer(kind)
				case kind == "submit":
					return fakeWireError(approvalplan.CodeBusy)
				}
				return nil
			}
		}, nil, ""},
		{"storage_uncertain, then the call is canceled", func(fx *syncFixture) {
			fx.approvals.fail = func(string, int) error { return fakeWireError(approvalplan.CodeStorageUncertain) }
			fx.runner.SyncSleep = func(context.Context, time.Duration) error { return context.Canceled }
		}, []string{"submit"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			tc.setup(fx)
			out, err := fx.runner.Run(context.Background(), syncWrite())
			a := fx.approvals
			if err == nil || verdict(out) != tools.VerdictUnknown || !errors.Is(err, signpkg.ErrVerdictUnknown) || out.Denial.Retryable ||
				!strings.Contains(err.Error(), "may have reached the signer") || !strings.Contains(err.Error(), "nothing ran from this call") ||
				strings.Contains(err.Error(), "retry once it is serving") || strings.Contains(err.Error(), "signer decided") ||
				a.count("wait")+a.count("claim") != 0 || fx.phased.count() != 0 {
				t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
			}
			if tc.calls != nil && !slices.Equal(a.calls, tc.calls) {
				t.Fatalf("calls %v; want %v", a.calls, tc.calls)
			}
			if tc.cause != "" && (!strings.Contains(err.Error(), tc.cause) || len(a.drafts) < 10) {
				t.Fatalf("err = %v after %d Submits; want the bound's ending, %q", err, len(a.drafts), tc.cause)
			}
		})
	}
	for _, restart := range []error{errDial, fakeWireError(approvalplan.CodeLifecycleUnavailable)} {
		t.Run(fmt.Sprintf("lost, then a restart (%v) that ends inside the bound: the job runs once", restart), func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.lose = func(n int) bool { return n == 1 }
			a.fail = func(kind string, n int) error {
				if kind == "get" || (kind == "submit" && n > 1 && n <= 3) {
					return restart
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			want := []string{"submit", "get", "submit", "submit", "submit", "claim", "report"}
			if err != nil || out.Denial != nil || fx.phased.count() != 1 || len(a.reports) != 1 || !slices.Equal(a.calls, want) {
				t.Fatalf("Run = %+v, %v; calls %v; want %v", out, err, a.calls, want)
			}
			for _, d := range a.drafts {
				if !sameDraft(d, a.drafts[0]) {
					t.Fatal("a resend changed the draft")
				}
			}
		})
	}
	t.Run("undecodable answer, Get finds the record", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.garble = func(kind string, n int) error {
			if kind == "submit" && n == 1 {
				return undecodable(kind)
			}
			return nil
		}
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err != nil || out.Denial != nil || fx.phased.count() != 1 || !slices.Equal(fx.approvals.calls, []string{"submit", "get", "claim", "report"}) {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, fx.approvals.calls)
		}
	})
	t.Run("a dial failure before any attempt landed is not unknown", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.fail = func(string, int) error { return errDial }
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if verdict(out) == tools.VerdictUnknown || errors.Is(err, signpkg.ErrVerdictUnknown) || !errors.Is(err, signpkg.ErrUnreachable) {
			t.Fatalf("Run = %+v, %v", out, err)
		}
	})
}

// OQ1 with the ORCH ruling on F3: a 300 s request expires before W
// (sync_claim_deadline - 5 s), so the wait runs on to W and returns
// approval_timeout, however the Submit latency, the per-call cost and the
// signer's reconcile lag place the expiry against the 300 s budget.
func TestRunSync_OQ1ExpiryIsSeenBeforeW(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ submit, call, lag time.Duration }{
		{0, 0, 0},
		{0, 0, 900 * time.Millisecond},
		{0, time.Millisecond, 0},
		{20 * time.Millisecond, time.Millisecond, 500 * time.Millisecond},
		{900 * time.Millisecond, time.Millisecond, 0},
		{1500 * time.Millisecond, time.Millisecond, 900 * time.Millisecond},
	} {
		t.Run(fmt.Sprintf("submit=%v,call=%v,lag=%v", tc.submit, tc.call, tc.lag), func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.decision, a.expire, a.expireLag = approvalplan.ApprovalPending, true, tc.lag
			a.cost = func(kind string) time.Duration {
				if kind == "submit" {
					return tc.submit + tc.call
				}
				return tc.call
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			w := a.summary.CreatedAt.Add(approvalplan.SyncClaimWindow - 5*time.Second)
			if verdict(out) != tools.VerdictApprovalTimeout || !errors.Is(err, signpkg.ErrTimeout) || out.ApprovalStatus != "expired" ||
				a.count("claim") != 0 || fx.phased.count() != 0 || !fx.clock.Wall().Before(w) {
				t.Fatalf("Run = %+v, %v; ended %v before W; waits %v", out, err, w.Sub(fx.clock.Wall()), a.waits)
			}
		})
	}
	t.Run("a record the signer never expires ends at W, pending", func(t *testing.T) {
		fx := newSyncFixture(t)
		a := fx.approvals
		a.decision = approvalplan.ApprovalPending
		a.cost = func(string) time.Duration { return time.Millisecond }
		out, err := fx.runner.Run(context.Background(), syncWrite())
		w := a.summary.CreatedAt.Add(approvalplan.SyncClaimWindow - 5*time.Second)
		if verdict(out) != tools.VerdictApprovalPending || err == nil || a.count("claim") != 0 || a.count("get") == 0 ||
			fx.clock.Wall().Before(w) || fx.clock.Wall().After(w.Add(time.Second)) {
			t.Fatalf("Run = %+v, %v; ended %v after W; calls %v", out, err, fx.clock.Wall().Sub(w), a.calls)
		}
		// N2: at W the validity has ended, so the text names it as ended.
		expires := a.summary.RequestExpiresAt.UTC().Format(time.RFC3339)
		if !strings.Contains(err.Error(), "was still pending when its validity ended at "+expires) || strings.Contains(err.Error(), "pending until") {
			t.Fatalf("err = %v; want the lapsed-validity sentence", err)
		}
	})
	t.Run("an approval seen only after W is not claimed", func(t *testing.T) {
		fx := newSyncFixture(t)
		a := fx.approvals
		a.decision = approvalplan.ApprovalPending
		late := false
		a.cost = func(kind string) time.Duration {
			if late {
				return 8 * time.Second // the tail Get answers 8 s late
			}
			return time.Millisecond // so the wait ends on its tail Get
		}
		a.fail = func(kind string, _ int) error {
			if kind == "get" {
				a.decideLocked(approvalplan.ApprovalApproved)
				late = true
			}
			return nil
		}
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if verdict(out) != tools.VerdictApprovalPending || err == nil || !strings.Contains(err.Error(), "reached this call only after its wait ended") ||
			!late || a.count("claim") != 0 || fx.phased.count() != 0 || len(a.sent) != 0 {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
		}
	})
	t.Run("approved after a short budget, inside W: Claim retries to W and runs once", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.runner.SyncWaitBudget = 30 * time.Second
		a := fx.approvals
		a.decision, a.claimStatus = approvalplan.ApprovalPending, approvalplan.ClaimNotReady
		a.fail = func(kind string, n int) error {
			switch {
			case kind == "wait" && fx.clock.Wall().Sub(a.summary.CreatedAt) >= 100*time.Second:
				a.decideLocked(approvalplan.ApprovalApproved)
			case kind == "claim" && n > 3:
				a.claimStatus = ""
			}
			return nil
		}
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err != nil || out.Denial != nil || fx.phased.count() != 1 || a.count("claim") != 4 || len(a.reports) != 1 {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
		}
	})
}

// F4: the one report is resent with the same body through a signer restart
// (dial failure, lifecycle_unavailable) and a lost answer, inside its bound; a
// report that is never accepted, or is refused, is logged with the request
// ID, class and cause, and the tool result still says what ran.
func TestRunSync_ReportSurvivesARestartOrIsLogged(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		fail     func(n int) error
		garble   func(n int) error
		sent     int
		accepted int
		logged   string
	}{
		{name: "dial failure twice", fail: func(n int) error {
			if n <= 2 {
				return errDial
			}
			return nil
		}, sent: 3, accepted: 1},
		{name: "lifecycle_unavailable once", fail: func(n int) error {
			if n == 1 {
				return fakeWireError(approvalplan.CodeLifecycleUnavailable)
			}
			return nil
		}, sent: 2, accepted: 1},
		{name: "applied, answer lost", garble: func(n int) error {
			if n == 1 {
				return lostAnswer("report")
			}
			return nil
		}, sent: 2, accepted: 1},
		{name: "unreachable to the bound", fail: func(int) error { return errDial }, accepted: 0, logged: "connection refused"},
		{name: "refused", fail: func(int) error { return fakeWireError(approvalplan.CodeInvalidReport) }, sent: 1, accepted: 0, logged: "invalid_report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			fx.phased.stdout = "output-marker-7f3\n"
			var logged strings.Builder
			fx.runner.Logger = log.New(&logged, "", 0)
			a := fx.approvals
			a.fail = func(kind string, n int) error {
				if kind == "report" && tc.fail != nil {
					return tc.fail(n)
				}
				return nil
			}
			a.garble = func(kind string, n int) error {
				if kind == "report" && tc.garble != nil {
					return tc.garble(n)
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if err != nil || out.ExitCode != 0 || out.ExecutionStatus != "succeeded" || fx.phased.count() != 1 || len(a.reports) != tc.accepted {
				t.Fatalf("Run = %+v, %v; reports accepted %d, sent %d", out, err, len(a.reports), len(a.sent))
			}
			if tc.sent != 0 && len(a.sent) != tc.sent {
				t.Fatalf("reports sent %d; want %d", len(a.sent), tc.sent)
			}
			for _, rep := range a.sent {
				if fmt.Sprint(rep) != fmt.Sprint(a.sent[0]) {
					t.Fatal("a resent report changed its body")
				}
			}
			line := logged.String()
			if tc.logged == "" {
				if line != "" {
					t.Fatalf("logged %q for an accepted report", line)
				}
				return
			}
			if !strings.Contains(line, out.RequestID) || !strings.Contains(line, "class succeeded") || !strings.Contains(line, tc.logged) ||
				strings.Count(line, "\n") != 1 || strings.Contains(line, "output-marker") {
				t.Fatalf("logged %q; want one line with the request ID, class and cause, no output", line)
			}
		})
	}
	t.Run("the negative report too", func(t *testing.T) {
		fx := newSyncFixture(t)
		a := fx.approvals
		a.claimStatus = approvalplan.ClaimExpired
		a.fail = func(kind string, n int) error {
			if kind == "report" && n == 1 {
				return errDial
			}
			return nil
		}
		out, _ := fx.runner.Run(context.Background(), syncWrite())
		if verdict(out) != tools.VerdictExpiredUnexecuted || len(a.sent) != 2 || len(a.reports) != 1 || a.reports[0].Class != approvalplan.ClassExpiredUnexecuted {
			t.Fatalf("Run = %+v; reports sent %+v", out, a.sent)
		}
	})
}

// ORCH ruling on F5: Wait and Claim are idempotent, so a signer that restarts
// (dial failure, lifecycle_unavailable) is waited out inside the budget. A
// budget that ends that way returns approval_pending with a sentence that
// names the request and says this call will not run it, never "retry once it
// is serving".
func TestRunSync_SignerRestartInsideTheBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		kind string
		fail func(n int) error
	}{
		{"wait: lost, then refused twice", "wait", func(n int) error {
			switch n {
			case 1:
				return lostAnswer("wait")
			case 2, 3:
				return errDial
			}
			return nil
		}},
		{"wait: lifecycle_unavailable twice", "wait", func(n int) error {
			if n <= 2 {
				return fakeWireError(approvalplan.CodeLifecycleUnavailable)
			}
			return nil
		}},
		{"claim: refused twice", "claim", func(n int) error {
			if n <= 2 {
				return errDial
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			if tc.kind == "wait" {
				a.decision = approvalplan.ApprovalPending
			}
			a.fail = func(kind string, n int) error {
				if kind != tc.kind {
					return nil
				}
				err := tc.fail(n)
				if err == nil && kind == "wait" {
					a.decideLocked(approvalplan.ApprovalApproved)
				}
				return err
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if err != nil || out.Denial != nil || fx.phased.count() != 1 || len(a.reports) != 1 {
				t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
			}
		})
	}
	for _, tc := range []struct {
		name, kind, sentence string
		validity             time.Duration
	}{
		{"wait: an OQ1 record", "wait", "was pending when last seen and its validity ended at", 0},
		{"wait: a record that outlives W", "wait", "may still be pending until", 24 * time.Hour},
		{"claim", "claim", "was approved, but the signer could not be reached to release signatures before this call's wait ended", 0},
	} {
		t.Run(tc.name+": refused until the budget ends", func(t *testing.T) {
			fx := newSyncFixture(t)
			a := fx.approvals
			a.validity = tc.validity
			if tc.kind == "wait" {
				a.decision = approvalplan.ApprovalPending
			}
			a.fail = func(kind string, _ int) error {
				if kind == tc.kind || (tc.kind == "wait" && kind == "get") {
					return errDial
				}
				return nil
			}
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if err == nil || verdict(out) != tools.VerdictApprovalPending || out.Denial.Retryable || !strings.Contains(err.Error(), tc.sentence) ||
				!strings.Contains(err.Error(), out.RequestID) || strings.Contains(err.Error(), "retry once it is serving") ||
				fx.phased.count() != 0 || fx.clock.Elapsed() < 299*time.Second {
				t.Fatalf("Run = %+v, %v; E spent %v", out, err, fx.clock.Elapsed())
			}
		})
	}
}

// F9 and review P2-3 (S:1982, E25): a call that ends with nothing run after a
// Claim may have released the signatures sends the one negative report; one
// whose Claims never released them sends none (the record then closes as
// expired_unclaimed). A lost Claim answer is recovered by the repeat Claim.
func TestRunSync_ClaimThatMayHaveReleased(t *testing.T) {
	t.Parallel()
	t.Run("applied, answer lost: the repeat gets the same set and runs once", func(t *testing.T) {
		fx := newSyncFixture(t)
		a := fx.approvals
		a.garble = func(kind string, n int) error {
			if kind == "claim" && n == 1 {
				return lostAnswer(kind)
			}
			return nil
		}
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if err != nil || fx.phased.count() != 1 || a.count("claim") != 2 || len(a.reports) != 1 || !slices.Equal(a.reports[0].ExecutedOrdinals, []int{1}) {
			t.Fatalf("Run = %+v, %v; calls %v", out, err, a.calls)
		}
	})
	t.Run("applied, answer lost, then unreachable to the budget: negative report", func(t *testing.T) {
		fx := newSyncFixture(t)
		a := fx.approvals
		a.garble = func(kind string, n int) error {
			if kind == "claim" && n == 1 {
				return lostAnswer(kind)
			}
			return nil
		}
		a.fail = func(kind string, n int) error {
			if kind == "claim" && n > 1 {
				return errDial
			}
			return nil
		}
		out, err := fx.runner.Run(context.Background(), syncWrite())
		rep := a.reports
		if err == nil || verdict(out) != tools.VerdictApprovalPending || fx.phased.count() != 0 || out.ExecutionStatus != "failed_not_started" ||
			len(rep) != 1 || rep[0].Class != approvalplan.ClassFailedNotStarted || len(rep[0].ExecutedOrdinals) != 0 {
			t.Fatalf("Run = %+v, %v; reports %+v", out, err, rep)
		}
	})
	t.Run("not_ready to the budget: no report", func(t *testing.T) {
		fx := newSyncFixture(t)
		fx.approvals.claimStatus = approvalplan.ClaimNotReady
		out, err := fx.runner.Run(context.Background(), syncWrite())
		if verdict(out) != tools.VerdictApprovalPending || err == nil || len(fx.approvals.sent) != 0 || out.ExecutionStatus != "" {
			t.Fatalf("Run = %+v, %v; reports sent %d", out, err, len(fx.approvals.sent))
		}
	})
}

// F11: a Wait that answers at once with no decision is paced by the backoff,
// so the coordinator never spins on the socket for the whole budget.
func TestRunSync_EarlyWaitAnswersArePaced(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	a := fx.approvals
	a.decision, a.validity, a.instantWait = approvalplan.ApprovalPending, 24*time.Hour, true
	a.fail = func(kind string, n int) error {
		if kind == "wait" && n > 5000 {
			return fakeWireError(approvalplan.CodeRecordCorrupt) // ends a spinning loop
		}
		return nil
	}
	out, err := fx.runner.Run(context.Background(), syncWrite())
	if verdict(out) != tools.VerdictApprovalPending || err == nil || a.count("wait") > 160 || fx.clock.Elapsed() < 299*time.Second {
		t.Fatalf("Run = %+v, %v; waits %d, E spent %v", out, err, a.count("wait"), fx.clock.Elapsed())
	}
}

// D51: command-job Claim must tie decided_at (and request_id) to the approved
// summary, refusing mismatched envelopes before any dial.
func TestRunSync_CommandClaimChecksDecidedAt(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.claimShift = time.Second
	out, err := fx.runner.Run(context.Background(), syncWrite())
	if err == nil || verdict(out) != tools.VerdictSignerIncompatible || fx.phased.count() != 0 || len(fx.approvals.reports) != 1 ||
		fx.approvals.reports[0].Class != approvalplan.ClassFailedNotStarted {
		t.Fatalf("Run = %+v, %v; phased=%d reports=%+v", out, err, fx.phased.count(), fx.approvals.reports)
	}
}

// Claim's last backoff sleep is capped to the remaining wait budget so a call
// does not sleep past W.
func TestRunSync_ClaimBackoffCappedAtBudget(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.runner.SyncWaitBudget = 1200 * time.Millisecond
	fx.approvals.claimStatus = approvalplan.ClaimNotReady
	out, err := fx.runner.Run(context.Background(), syncWrite())
	if err == nil || verdict(out) != tools.VerdictApprovalPending || fx.phased.count() != 0 || fx.clock.Elapsed() != fx.runner.SyncWaitBudget {
		t.Fatalf("Run = %+v, %v; E spent %v want %v", out, err, fx.clock.Elapsed(), fx.runner.SyncWaitBudget)
	}
}
