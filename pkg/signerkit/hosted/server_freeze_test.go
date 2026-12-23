package hosted

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func submitBody(t *testing.T, draft ap.ApprovalDraft) []byte {
	t.Helper()
	return approvalHTTPBody(t, aw.HostedSubmitBody{ApprovalProto: 1, Draft: draft})
}

// The list is asked before the signing key, and both of its answers end up in
// the plan.
func TestHostedFreezerAsksTheServerList(t *testing.T) {
	t.Parallel()
	draft := statetest.AtPickup(approvalDraft(1))
	target := draft.CommandJob.Steps[0].Target
	entry := ap.ServerEntry{Name: "production", Account: target.ResolvedUser, Host: target.ResolvedHost, Port: 22, Fingerprints: []string{target.TrustedHostFingerprint}}
	freezer := ordinaryFreezer{validity: time.Hour, checkKeyset: func(*ap.CommandJob) error { return nil }}
	freeze := func(d ap.ApprovalDraft, v lifecycle.ServerView) (ap.ApprovalPlanV1, error) {
		return freezer.Freeze(context.Background(), d, "client", "", statetest.T0, v)
	}
	plan, err := freeze(draft, lifecycle.ServerView{List: serverlist.List{On: true, Entries: []ap.ServerEntry{entry}}})
	if err != nil || plan.ServerCheck == nil || plan.ServerCheck.Targets[0].Names[0] != "production" || plan.ServerCheck.Targets[0].CalledAs != "web-1" {
		t.Fatalf("check %+v, %v", plan.ServerCheck, err)
	}
	if plan, err = freeze(draft, lifecycle.ServerView{}); err != nil || plan.ServerCheck != nil {
		t.Fatalf("rule off: check %+v, %v", plan.ServerCheck, err)
	}
	enroll := statetest.EnrollDraft(statetest.ID(1), statetest.T0, true, "web-1")
	if plan, err = freeze(enroll, lifecycle.ServerView{}); err != nil || plan.EnrollServers.Checks != ap.ChecksTurnsOn || plan.EnrollServers.Servers[0].Effect == nil {
		t.Fatalf("card %+v, %v", plan.EnrollServers, err)
	}
	freezer.checkKeyset = func(*ap.CommandJob) error { return errors.New("asked the signing key first") }
	_, err = freeze(draft, lifecycle.ServerView{List: serverlist.List{On: true}})
	var refusal *ap.Refusal
	if !errors.As(err, &refusal) || refusal.Name != ap.RefusalNotEnrolled {
		t.Fatalf("error %v", err)
	}
}

type refusingFreezer struct{ err error }

func (f refusingFreezer) Freeze(context.Context, ap.ApprovalDraft, string, string, time.Time, lifecycle.ServerView) (ap.ApprovalPlanV1, error) {
	return ap.ApprovalPlanV1{}, f.err
}

func TestHostedOnlyRefusalTextLeavesTheSigner(t *testing.T) {
	t.Parallel()
	refusal := &ap.Refusal{Name: ap.RefusalNotEnrolled, Text: "web-9 is not on the signer's list."}
	for name, c := range map[string]struct {
		err     error
		code    ap.Code
		message string
	}{
		"refusal": {fmt.Errorf("private path: %w", refusal), ap.CodeInvalidRequest, refusal.Error()},
		"coded":   {&ap.CodeError{Code: ap.CodeInvalidRequest, Field: "f", Msg: "private detail"}, ap.CodeInvalidRequest, "invalid_request"},
		"plain":   {errors.New("server_not_enrolled: private detail"), ap.CodeStorageUncertain, "storage_uncertain"},
	} {
		t.Run(name, func(t *testing.T) {
			s, e, db := approvalHTTPFixture(t)
			e.config.Freezer = refusingFreezer{c.err}
			w := approvalHTTPRequest(s, "POST", aw.HostedRoot, submitBody(t, approvalDraft(1)))
			got, _ := aw.ClassifyHostedResponse(aw.KindSubmit, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
			if got.Error == nil || got.Error.Code != c.code || got.Error.Message != c.message {
				t.Fatalf("MUTATION-EFFECT signer-text-leaked\nanswer %s, want %s: %q", w.Body, c.code, c.message)
			}
			if _, err := db.ReadV2(context.Background(), approvalKey(1)); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a refused request was stored: %v", err)
			}
		})
	}
}

// Nobody may be asked to approve an enrollment that no list would hold.
func TestHostedEnrollmentNeedsAServerList(t *testing.T) {
	t.Parallel()
	s, e, db := approvalHTTPFixture(t)
	e.config.Freezer = ordinaryFreezer{validity: time.Hour, checkKeyset: func(*ap.CommandJob) error { return nil }}
	body := submitBody(t, statetest.EnrollDraft(statetest.ID(1), statetest.T0, true, "web-1"))
	approvalHTTPError(t, approvalHTTPRequest(s, "POST", aw.HostedRoot, body), ap.CodeInvalidRequest)
	if _, err := db.ReadV2(context.Background(), approvalKey(1)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the enrollment was stored: %v", err)
	}
}

func commitEnrollment(t *testing.T, e *ApprovalV2Engine, id int) ap.R1 {
	t.Helper()
	submit := statetest.SubmitOf(statetest.EnrollDraft(statetest.ID(id), statetest.T0, true, "web-1"), "client", statetest.T0, time.Hour)
	rec, _, err := e.transact(context.Background(), approvalKey(id), func(*sql.Tx, *ap.R1, ap.Now) (ap.Command, ap.Inputs, error) {
		return submit, ap.Inputs{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// An older client refuses a whole page that holds a kind it doesn't know. A
// page is still full, and its cursor skips nothing.
func TestHostedListOmitsEnrollments(t *testing.T) {
	t.Parallel()
	s, e, _ := approvalHTTPFixture(t)
	for id := 1; id <= 9; id++ {
		if id == 1 || id == 5 || id == 9 {
			submitApproval(t, e, id)
		} else {
			commitEnrollment(t, e, id)
		}
	}
	for _, limit := range []int{1, 2, 3, 100} {
		seen := map[string]bool{}
		for cursor, pages := "", 0; ; pages++ {
			query, err := (aw.HostedListQuery{Limit: limit, Cursor: cursor}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			page := approvalHTTPResponse(t, aw.KindList, approvalHTTPRequest(s, "GET", aw.HostedRoot+"?"+query, nil))
			for _, summary := range page.Summaries {
				if summary.Kind != ap.KindCommandJob || seen[summary.RequestID] {
					t.Fatalf("limit %d: page %d has %s of kind %s", limit, pages, summary.RequestID, summary.Kind)
				}
				seen[summary.RequestID] = true
			}
			if cursor = page.NextCursor; cursor == "" {
				break
			}
			if len(page.Summaries) != limit || pages > 9 {
				t.Fatalf("limit %d: page %d holds %d and has a cursor", limit, pages, len(page.Summaries))
			}
		}
		if len(seen) != 3 {
			t.Fatalf("limit %d: %d jobs of 3", limit, len(seen))
		}
	}
}

// Nothing of an enrollment goes to a provider, and its card is final at once,
// with a pool or without one.
func TestHostedEnrollmentUsesNoAssist(t *testing.T) {
	t.Parallel()
	for _, pool := range []bool{false, true} {
		t.Run(fmt.Sprintf("pool=%v", pool), func(t *testing.T) {
			e, db, _ := approvalEngineFixture(t, false)
			if pool {
				e.config.AssistPool = assist.NewPool(1, assist.Timers{Now: e.config.Clock.Wall})
				t.Cleanup(e.config.AssistPool.Close)
				e.config.AssistInputBuilder = hostedAssistBuilderFunc(func(ap.ApprovalPlanV1) (assist.Input, error) {
					t.Error("an enrollment was prepared for the provider")
					return assist.Input{}, errors.New("unexpected")
				})
			}
			e.startAssist(approvalKey(1), commitEnrollment(t, e, 1))
			got := readApproval(t, db, 1).Record.Header.Assist
			if got == nil || got.State != ap.AssistUnavailable || got.Reason != assist.ReasonEnrollment {
				t.Fatalf("assist %+v", got)
			}
		})
	}
}
