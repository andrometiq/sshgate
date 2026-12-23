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
// a human and nothing is signed. So does a write as deploy without pickup: its v1
// signature would be valid for root too. An older client's grant still covers it.
func TestGrantForOneAccountSignsNothingForAnother(t *testing.T) {
	job := func(id int, user string, pickup bool) ap.ApprovalDraft {
		d := approvalDispatchDraft(st.ID(id), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/approved", 60))
		d.MintAtPickup = pickup
		step := &d.CommandJob.Steps[0]
		step.Target.ResolvedUser = user
		step.RegistryEntryDigest = step.Target.Digest()
		return d
	}
	for _, c := range []struct {
		name     string
		edit     func(*ap.StandingGrant)
		pickup   bool // covers deploy with pickup
		noPickup bool // covers deploy without pickup
	}{
		{"account named", func(*ap.StandingGrant) {}, true, false},
		{"no account named", olderClientGrant, true, true},
		// The requester supplies the digest too: here it is root's, under a card
		// that says deploy.
		{"digest of the other account", func(g *ap.StandingGrant) {
			g.RegistryEntryDigest = job(9, "root", true).CommandJob.Steps[0].RegistryEntryDigest
		}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := grantAcceptanceHarness(t, c.edit)
				for i, w := range []struct {
					user            string
					pickup, covered bool
				}{{"root", true, false}, {"root", false, false}, {"deploy", true, c.pickup}, {"deploy", false, c.noPickup}} {
					draft := job(20+i, w.user, w.pickup)
					sum := approvalResponse(t, aw.KindSubmit, h.socket(t, approvalRequestFrame(t, aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: draft}), nil), "").Summary
					synctest.Wait()
					raw := h.socket(t, approvalRequestFrame(t, acceptanceClaim(20+i, sum.PlanHash)), nil)
					claim := approvalResponse(t, aw.KindClaim, raw, "").Claim
					record, err := h.store.Load(ap.RecordKey(h.principal, draft.RequestID))
					if err != nil {
						t.Fatal(err)
					}
					decision := record.Header.Decision
					if w.covered {
						if decision == nil || decision.DecidedBy != ap.GrantDecidedPrefix+st.ID(10) || len(claim.Signatures) != 1 {
							t.Errorf("%+v: the grant did not sign: %+v, %s", w, decision, raw)
						}
						continue
					}
					if decision != nil || sum.ApprovalStatus != ap.ApprovalPending {
						t.Errorf("MUTATION-EFFECT grant-decided-without-a-human %+v\nstatus %q, decision %+v; want a human asked", w, sum.ApprovalStatus, decision)
					}
					if claim.Status != ap.ClaimNotReady || len(claim.Signatures) != 0 || bytes.Contains(raw, []byte("SSHGATE_SIG")) {
						t.Errorf("MUTATION-EFFECT grant-signed-without-a-human %+v\n%s", w, raw)
					}
				}
			})
		})
	}
}
