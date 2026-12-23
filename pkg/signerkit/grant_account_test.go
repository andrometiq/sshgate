package signerkit

import (
	"bytes"
	"testing"
	"testing/synctest"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

// TestGrantForOneAccountSignsNothingForAnother edits the requester's registry
// entry after a human approved a grant for deploy: the write as root waits for
// a human and nothing is signed.
func TestGrantForOneAccountSignsNothingForAnother(t *testing.T) {
	job := func(id int, user string) ap.ApprovalDraft {
		d := approvalDispatchDraft(st.ID(id), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/approved", 60))
		d.MintAtPickup = true
		step := &d.CommandJob.Steps[0]
		step.Target.ResolvedUser = user
		step.RegistryEntryDigest = step.Target.Digest()
		return d
	}
	for _, c := range []struct {
		name          string
		edit          func(*ap.StandingGrant)
		deployCovered bool
	}{
		{"account named", func(*ap.StandingGrant) {}, true},
		{"no account named", func(g *ap.StandingGrant) { g.ResolvedUser = "" }, true},
		// The requester supplies the digest too: here it is root's, under a card
		// that says deploy.
		{"digest of the other account", func(g *ap.StandingGrant) {
			g.RegistryEntryDigest = job(9, "root").CommandJob.Steps[0].RegistryEntryDigest
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := grantAcceptanceHarness(t, c.edit)
				for i, user := range []string{"root", "deploy"} {
					draft := job(20+i, user)
					sum := approvalResponse(t, aw.KindSubmit, h.socket(t, approvalRequestFrame(t, aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: draft}), nil), "").Summary
					synctest.Wait()
					raw := h.socket(t, approvalRequestFrame(t, acceptanceClaim(20+i, sum.PlanHash)), nil)
					claim := approvalResponse(t, aw.KindClaim, raw, "").Claim
					record, err := h.store.Load(ap.RecordKey(h.principal, draft.RequestID))
					if err != nil {
						t.Fatal(err)
					}
					decision := record.Header.Decision
					if user == "deploy" && c.deployCovered {
						if decision == nil || decision.DecidedBy != ap.GrantDecidedPrefix+st.ID(10) || len(claim.Signatures) != 1 {
							t.Errorf("deploy: the grant did not sign: %+v, %s", decision, raw)
						}
						continue
					}
					if decision != nil || sum.ApprovalStatus != ap.ApprovalPending {
						t.Errorf("%s: status %q, decision %+v; want a human asked", user, sum.ApprovalStatus, decision)
					}
					if claim.Status != ap.ClaimNotReady || len(claim.Signatures) != 0 || bytes.Contains(raw, []byte("SSHGATE_SIG")) {
						t.Errorf("%s: signed without a human: %s", user, raw)
					}
				}
			})
		})
	}
}
