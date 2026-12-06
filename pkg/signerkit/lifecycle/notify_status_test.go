package lifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"go.uber.org/goleak"
)

func claimRecord(t *testing.T, e *Engine, sum ap.Summary) {
	t.Helper()
	flushRecord(t, e, 1)
	e.config.Minter = mintFunc(func(_ context.Context, p ap.ApprovalPlanV1, _ time.Time) ([]string, error) {
		return []string{st.Sig(p.RequestID, 1, 1)}, nil
	})
	if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, sum)); err != nil || len(ans.Signatures) != 1 {
		t.Fatalf("claim: %+v %v", ans, err)
	}
}
func reportRecord(t *testing.T, e *Engine, sum ap.Summary, status ap.StepStatus) {
	t.Helper()
	if _, err := e.Report(st.PrincipalA, st.ID(1), ap.Report{Token: st.Token(st.ID(1)), PlanHash: sum.PlanHash, Body: finalBody(status)}); err != nil {
		t.Fatalf("report %s: %v", status, err)
	}
}

// advancePastWindow moves the clock to the record's last claim_end plus after,
// and lets Clock commit what fell due.
func advancePastWindow(t *testing.T, e *Engine, clock *elapsedtest.Fake, store Store, after time.Duration) {
	t.Helper()
	rec, err := store.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
	if err != nil {
		t.Fatal(err)
	}
	end, ok := ap.LastEnd(rec)
	if !ok {
		t.Fatal("no signature window")
	}
	clock.Advance(end.Add(after).Sub(clock.Wall()))
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
}

// statusNotifier answers every card edit as a known failure and every card
// send as an error (only the error row reaches either), and reports each
// status edit.
func statusNotifier(displays chan<- StatusDisplay) *testNotifier {
	return &testNotifier{
		edit:          func(Notification) (EditOutcome, error) { return EditFailed, errors.New("message to edit not found") },
		card:          func(Notification) (int64, error) { return 0, errors.New("send failed") },
		statusDisplay: func(d StatusDisplay) { displays <- d },
	}
}

// E49: each display state gets one status edit carrying its source label —
// "client-reported" for executing and the final classes, "signer-derived" for
// the signer's own inferences, none for an approval terminal.
func TestNotifierStatusLabelPerE49State(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	type fixture struct {
		e     *Engine
		clock *elapsedtest.Fake
		store Store
		sum   ap.Summary
	}
	claimed := func(status ap.StepStatus) func(*testing.T, fixture) {
		return func(t *testing.T, f fixture) {
			voteApprove(t, f.e, 1)
			claimRecord(t, f.e, f.sum)
			reportRecord(t, f.e, f.sum, status)
		}
	}
	for _, row := range []struct {
		state, reason, label string
		reach                func(*testing.T, fixture)
	}{
		{"approved", "", "", func(t *testing.T, f fixture) { voteApprove(t, f.e, 1) }},
		{"denied", "", "", func(t *testing.T, f fixture) {
			v := readyCard(t, f.e, 1, true)
			v.Decision = ap.VoteDeny
			if _, err := f.e.Vote(v); err != nil {
				t.Fatal(err)
			}
		}},
		{"canceled", "", "", func(t *testing.T, f fixture) {
			readyCard(t, f.e, 1, true)
			command(t, f.e, 1, ap.AdminCancel{Admin: st.Admin, PlanHash: f.sum.PlanHash})
		}},
		{"expired", "", "", func(t *testing.T, f fixture) {
			readyCard(t, f.e, 1, true)
			f.clock.Advance(time.Hour)
			if err := f.e.Reconcile(); err != nil {
				t.Fatal(err)
			}
		}},
		// A known edit failure retires the card; the replacement's send fails.
		{"error", "", "", func(t *testing.T, f fixture) {
			readyCard(t, f.e, 1, false)
			command(t, f.e, 1, ap.AssistDone{Unavailable: "test unavailable"})
		}},
		{"executing", "", LabelClientReported, func(t *testing.T, f fixture) {
			voteApprove(t, f.e, 1)
			claimRecord(t, f.e, f.sum)
		}},
		{"succeeded", "", LabelClientReported, claimed(ap.StepSucceeded)},
		{"failed", "", LabelClientReported, claimed(ap.StepFailed)},
		{"failed_not_started", "", LabelClientReported, claimed(ap.StepFailedNotStarted)},
		{"indeterminate", "", LabelClientReported, claimed(ap.StepIndeterminate)},
		{"expired_unexecuted", "", LabelClientReported, claimed(ap.StepExpiredUnexecuted)},
		{"stale_target", "", LabelClientReported, claimed(ap.StepStaleTarget)},
		{"expired_unclaimed", "", LabelSignerDerived, func(t *testing.T, f fixture) {
			voteApprove(t, f.e, 1)
			advancePastWindow(t, f.e, f.clock, f.store, 0)
		}},
		{"not_executable", ap.MintReasonGrantNotLive, LabelSignerDerived, func(t *testing.T, f fixture) {
			rec := approve(t, f.e, 1)
			rec.Header.Mint = &ap.MintSlot{State: ap.MintError, Reason: ap.MintReasonGrantNotLive}
			if err := f.store.Commit(ap.RecordKey(st.PrincipalA, st.ID(1)), rec); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreported", "", LabelSignerDerived, func(t *testing.T, f fixture) {
			voteApprove(t, f.e, 1)
			claimRecord(t, f.e, f.sum)
			advancePastWindow(t, f.e, f.clock, f.store, f.e.config.Settings.ReportHorizon)
		}},
	} {
		t.Run(row.state, func(t *testing.T) {
			e, clock, store, _ := engineFixture(t)
			row.reach(t, fixture{e, clock, store, submitJob(t, e, 1)})
			recovered, err := New(e.config)
			if err != nil {
				t.Fatal(err)
			}
			displays := make(chan StatusDisplay, 4)
			runNotifier(t, recovered, statusNotifier(displays))
			want := StatusDisplay{State: row.state, Reason: row.reason, Label: row.label}
			if got := receiveNotify(t, displays); got != want {
				t.Fatalf("status display: %+v, want %+v", got, want)
			}
			after := waitNotifyRecord(t, store, func(r ap.R1) bool { return len(r.Payload.StatusEdits) == 1 })
			if after.Payload.StatusEdits[0].State != row.state {
				t.Fatalf("status edit recorded as %q", after.Payload.StatusEdits[0].State)
			}
		})
	}
}

// E49: an unreported card later replaced by a client report gets the
// report's edit as a new display state, labelled client-reported, once.
func TestNotifierUnreportedThenReportGetsClientReportedEdit(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	e, clock, store, _ := engineFixture(t)
	sum := submitJob(t, e, 1)
	voteApprove(t, e, 1)
	claimRecord(t, e, sum)
	advancePastWindow(t, e, clock, store, e.config.Settings.ReportHorizon)
	recovered, err := New(e.config)
	if err != nil {
		t.Fatal(err)
	}
	displays := make(chan StatusDisplay, 4)
	runNotifier(t, recovered, statusNotifier(displays))
	if got := receiveNotify(t, displays); got != (StatusDisplay{State: "unreported", Label: LabelSignerDerived}) {
		t.Fatalf("first edit: %+v", got)
	}
	waitNotifyRecord(t, store, func(r ap.R1) bool { return len(r.Payload.StatusEdits) == 1 })
	reportRecord(t, recovered, sum, ap.StepSucceeded)
	if got := receiveNotify(t, displays); got != (StatusDisplay{State: "succeeded", Label: LabelClientReported}) {
		t.Fatalf("edit after the report: %+v", got)
	}
	after := waitNotifyRecord(t, store, func(r ap.R1) bool { return len(r.Payload.StatusEdits) == 2 })
	if after.Payload.StatusEdits[0].State != "unreported" || after.Payload.StatusEdits[1].State != "succeeded" {
		t.Fatalf("status edits: %+v", after.Payload.StatusEdits)
	}
	recovered.mu.Lock()
	for range 20 {
		recovered.nudgeNotifyLocked(ap.RecordKey(st.PrincipalA, st.ID(1)))
	}
	recovered.mu.Unlock()
	select {
	case got := <-displays:
		t.Fatalf("status edit repeated: %+v", got)
	case <-time.After(30 * time.Millisecond):
	}
}
