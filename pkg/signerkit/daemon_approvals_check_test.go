package signerkit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	lct "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle/lifecycletest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
)

type answering func(assist.Input) ap.AssistResult

func (a answering) Assess(_ context.Context, in assist.Input) (ap.AssistResult, error) {
	return a(in), nil
}

// TestAICheckOfAGrant runs a stopped request through the whole local signer: what the
// client reads, what the person's card gets, and what stands in the audit log.
func TestAICheckOfAGrant(t *testing.T) {
	t.Parallel()
	const secret, words = "q8Zr41LmXw72Kp05Vt", "Downloads a program"
	synctest.Test(t, func(t *testing.T) {
		n := &grantSurfaceNotifier{Notifier: lct.NewNotifier(nil), cards: make(chan lc.Notification, 10)}
		h := newApprovalDispatchHarness(t, true, func(c *lc.Config) {
			c.Notifier = n
			c.AssistPool = assist.NewPool(1, assist.Timers{Now: c.Clock.Wall})
			c.CheckPool = assist.NewPool(lc.CheckPlaces, assist.Timers{Now: c.Clock.Wall})
			c.AssistInputBuilder = lct.AssistBuilder{}
			c.CheckInput = func(plan ap.ApprovalPlanV1, instructions string) (assist.Input, error) {
				return assist.RedactForCheck(plan, instructions, [32]byte{1}, redactrules.Combined())
			}
			c.Assessor = answering(func(in assist.Input) ap.AssistResult {
				if strings.Contains(in.Reason+strings.Join(in.Commands, ""), secret) {
					t.Error("the provider got the secret")
				}
				r := st.ClearAnswer(st.T0)
				r.Summary, r.Instructions = words, ap.InstructionsBroken
				return r
			})
		})
		h.service.daemon.RedactRules = redactrules.Combined()
		engine, err := h.service.approvals.Current()
		if err != nil {
			t.Fatal(err)
		}
		job := st.AtPickup(approvalDispatchDraft(st.ID(11), ap.CoordinatorExecutor, st.T0, st.Write("API_TOKEN="+secret+" ./deploy", 60)))
		job.Rationale = "Deploy with password=" + secret
		target := job.CommandJob.Steps[0]
		draft := st.Instructed(st.GrantDraft(st.ID(10), "web-1", time.Hour, st.T0))
		draft.StandingGrant.TrustedHostFingerprint, draft.StandingGrant.RegistryEntryDigest = target.Target.TrustedHostFingerprint, target.RegistryEntryDigest
		if _, err := engine.Submit(t.Context(), h.principal, draft); err != nil {
			t.Fatal(err)
		}
		card := func() (last lc.Notification) {
			last = <-n.cards
			synctest.Wait()
			for len(n.cards) > 0 {
				last = <-n.cards
			}
			return last
		}
		tap := card()
		if a, err := engine.Vote(ap.CastVote{Operator: st.Operator, Decision: ap.VoteApprove, Authn: "telegram", Card: &ap.CardTap{Handle: tap.Handle, Challenge: tap.Challenge, MsgID: 4}}); err != nil || a.Noise {
			t.Fatalf("vote: %+v %v", a, err)
		}

		var listed struct {
			Grants []map[string]any `json:"grants"`
		}
		frame := []byte(`{"kind":"list_grants","request_id":"list"}` + "\n")
		if err := json.Unmarshal(h.socket(t, frame, nil), &listed); err != nil || len(listed.Grants) != 1 || listed.Grants[0]["instructions"] != draft.StandingGrant.Instructions {
			t.Fatalf("MUTATION-EFFECT grant-listed-without-instructions\n%+v %v", listed, err)
		}

		submit := aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: job}
		if got := approvalResponse(t, aw.KindSubmit, h.socket(t, approvalRequestFrame(t, submit), nil), "").Summary; got.ApprovalStatus != ap.ApprovalPending {
			t.Fatalf("approved without an answer: %+v", got)
		}
		if c := card().Check; c == nil || c.State != ap.GrantCheckVeto || c.Number != 1 || c.Instructions != draft.StandingGrant.Instructions {
			t.Fatalf("the card's check: %+v", c)
		}
		get := aw.GetRequest{ApprovalProto: 1, Kind: aw.KindGet, RequestID: job.RequestID}
		if got := approvalResponse(t, aw.KindGet, h.socket(t, approvalRequestFrame(t, get), nil), "").Summary; got.GrantCheck != ap.GrantCheckVeto || got.ApprovalStatus != ap.ApprovalPending {
			t.Fatalf("the client reads %+v", got)
		}
		page := string(h.socket(t, approvalRequestFrame(t, aw.ListRequest{ApprovalProto: 1, Kind: aw.KindList, Limit: 100}), nil))
		if !strings.Contains(page, job.RequestID) {
			t.Fatalf("the list misses the request: %s", page)
		}
		if strings.Contains(page, "grant_check") {
			t.Fatalf("MUTATION-EFFECT new-field-in-the-list\n%s", page)
		}

		synctest.Wait()
		log, err := os.ReadFile(h.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if row := `"transition":"grant_check{` + draft.RequestID + `}","decision":"veto"`; !strings.Contains(string(log), row) {
			t.Fatalf("no row %s in\n%s", row, log)
		}
		if strings.Contains(string(log), secret) || strings.Contains(string(log), words) || strings.Contains(string(log), draft.StandingGrant.Instructions) {
			t.Fatalf("MUTATION-EFFECT private-text-in-the-log\n%s", log)
		}
	})
}
