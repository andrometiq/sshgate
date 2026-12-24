package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestEnrollmentNeedsAServerList(t *testing.T) {
	t.Parallel()
	e, _, store, f := engineFixture(t)
	_, err := e.Submit(context.Background(), st.PrincipalA, st.EnrollDraft(st.ID(1), st.T0, true, "web-1"))
	if !errors.Is(err, ErrNoServerList) || f.calls != 0 {
		t.Fatalf("error %v after %d freezes", err, f.calls)
	}
	if _, err := store.Load(ap.RecordKey(st.PrincipalA, st.ID(1))); err == nil {
		t.Fatal("the enrollment was stored")
	}
}

// Nothing of an enrollment goes to a provider, and its card is final at once,
// with a pool or without one.
func TestEnrollmentUsesNoAssist(t *testing.T) {
	t.Parallel()
	for _, pool := range []bool{false, true} {
		t.Run(fmt.Sprintf("pool=%v", pool), func(t *testing.T) {
			e, _, store, _ := engineFixture(t)
			if pool {
				configureAssist(t, e, assessorFunc(func(context.Context, assist.Input) (ap.AssistResult, error) {
					t.Error("the provider was asked")
					return readyAssist(), nil
				}))
			}
			submit := st.SubmitOf(st.EnrollDraft(st.ID(1), st.T0, true, "web-1"), st.PrincipalA, st.T0, time.Hour)
			rec, answer := ap.Apply(nil, submit, ap.Now{Wall: st.T0}, ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings})
			if !answer.Changed {
				t.Fatalf("%+v", answer)
			}
			key := ap.RecordKey(st.PrincipalA, st.ID(1))
			if err := store.Commit(key, rec); err != nil {
				t.Fatal(err)
			}
			e.mu.Lock()
			after, err := e.startAssistLocked(key, rec)
			e.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if got := after.Header.Assist; got == nil || got.State != ap.AssistUnavailable || got.Reason != assist.ReasonEnrollment {
				t.Fatalf("assist %+v", got)
			}
		})
	}
}

// The signer decided or saved each of these itself, so no source is named.
func TestEnrollmentStatusHasNoLabel(t *testing.T) {
	t.Parallel()
	rec, answer := ap.Apply(nil, st.SubmitOf(st.EnrollDraft(st.ID(1), st.T0, true, "web-1"), st.PrincipalA, st.T0, time.Hour), ap.Now{Wall: st.T0}, ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings})
	if !answer.Changed {
		t.Fatalf("%+v", answer)
	}
	rec.Header.Decision = &ap.Decision{Status: ap.ApprovalApproved}
	seen := map[string]bool{}
	for _, outcome := range []*ap.EnrollOutcome{
		nil,
		{State: ap.EnrollApplied},
		{State: ap.EnrollFailed, Reason: ap.EnrollListChanged},
		{State: ap.EnrollFailed, Reason: ap.EnrollWriteFailed},
		{State: ap.EnrollFailed, Reason: ap.EnrollRestart},
	} {
		rec.Header.Enrollment = outcome
		state := ap.DisplayState(rec, ap.Now{Wall: st.T0}, ap.LocalSettings)
		if label := statusLabel(state); label != "" {
			t.Errorf("%s is labelled %q", state, label)
		}
		seen[state] = true
	}
	if len(seen) != 5 {
		t.Fatalf("states %v", seen)
	}
}
