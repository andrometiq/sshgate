package signerkit

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func withList(t *testing.T, on bool, entries []ap.ServerEntry, fn func(t *testing.T, h *listHarness)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { fn(t, newListHarness(t, on, entries...)) })
}

var bothServers = []ap.ServerEntry{webServer, dbServer}

func moved(e ap.ServerEntry, account string) ap.ServerEntry {
	e.Account = account
	return e
}

func wantCode(t *testing.T, err error, code ap.Code) {
	t.Helper()
	var coded *ap.CodeError
	if !errors.As(err, &coded) || coded.Code != code {
		t.Fatalf("error %v, want %s", err, code)
	}
}

// What a removal ends, by the state of each request, and what it leaves alone.
func TestSweepEndsEachKind(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.job(3, "db-1"))
		h.approve(1, 2, 3)
		h.wantClaim(2, ap.ClaimSignatures, "")
		h.submit(h.grant(4, "web-1"), h.grant(5, "db-1"))
		h.approve(4, 5)
		h.submit(h.job(6, "web-1"), h.job(7, "db-1"), h.transfer(8))
		h.approve(8)
		for n, grant := range map[int]int{6: 4, 7: 5} {
			if d := h.record(n).Header.Decision; d == nil || d.DecidedBy != ap.GrantDecidedPrefix+st.ID(grant) {
				t.Fatalf("request %d is not under grant %d: %+v", n, grant, d)
			}
		}
		h.submit(h.jobOn(9, "db-1", "web-1"))
		signed := h.signer.calls

		change, err := h.engine().RemoveServer(webServer, st.Operator)
		h.must(err)
		// 1, 2, 4, 6, 8, and 9, which names web-1 too.
		if change.Ended != 6 || change.Unfinished || !change.SignedUntil.Equal(h.clock.Wall().Add(sigwire.MaxSigValidity+sigwire.MaxClockSkew)) {
			t.Fatalf("change %+v", change)
		}
		h.wantClaim(1, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		h.wantClaim(2, ap.ClaimExpired, "")
		h.wantClaim(6, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		h.wantClaim(8, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		if h.signer.calls != signed {
			t.Fatalf("%d signatures after the removal", h.signer.calls-signed)
		}
		h.wantClaim(3, ap.ClaimSignatures, "")
		h.wantClaim(7, ap.ClaimSignatures, "")
		grants, err := h.engine().ListGrants(st.PrincipalA)
		h.must(err)
		if len(grants) != 1 || grants[0].Alias != "db-1" {
			t.Fatalf("grants %+v", grants)
		}
	})
	t.Run("pending", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.job(1, "web-1"), h.grant(2, "web-1"), h.job(3, "db-1"))
			_, err := h.engine().RemoveServer(webServer, st.Operator)
			h.must(err)
			for n, want := range map[int]ap.ApprovalStatus{1: ap.ApprovalCanceled, 2: ap.ApprovalCanceled} {
				if d := h.record(n).Header.Decision; d == nil || d.Status != want || d.DecidedBy != st.Operator || d.TerminalReason != ap.RefusalListChanged {
					t.Fatalf("request %d: %+v", n, d)
				}
			}
			if h.record(3).Header.Decision != nil {
				t.Fatal("a request for another server ended")
			}
			answer, err := h.vote(1, ap.VoteApprove)
			if err == nil && !answer.Noise && answer.Reason == "" {
				t.Fatalf("an ended request took a vote: %+v", answer)
			}
		})
	})
	// With the rule off, no request depends on the list.
	t.Run("off", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.job(1, "web-1"))
			h.approve(1)
			change, err := h.engine().RemoveServer(webServer, st.Operator)
			h.must(err)
			if change.Ended != 0 || !change.SignedUntil.IsZero() {
				t.Fatalf("change %+v", change)
			}
			h.wantClaim(1, ap.ClaimSignatures, "")
		})
	})
}

// An enrollment names servers that aren't on the list yet, and its own tap
// compares again.
func TestSweepKeepsEnrollments(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.enrollment(1, false, newServer("app-1")), h.enrollment(2, false, moved(webServer, "root")))
		_, err := h.engine().RemoveServer(webServer, st.Operator)
		h.must(err)
		for n := 1; n <= 2; n++ {
			if h.record(n).Header.Decision != nil {
				t.Fatalf("enrollment %d ended", n)
			}
		}
		h.approve(1)
		h.wantOutcome(1, ap.EnrollApplied, "")
		h.wantListed("app-1", "db-1")
	})
}

// The check before the signature protects, also when no sweep came: here the
// list changes without the engine.
func TestClaimEndsStaleFirst(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		h.submit(h.job(1, "web-1"), h.transfer(2))
		h.approve(1, 2)
		h.save(true, moved(webServer, "root"), dbServer)
		if got, err := h.claim(1); err != nil || got.Claim != ap.ClaimMaterializationError || got.Reason != ap.MintReasonRevoked || len(got.Signatures) != 0 {
			t.Fatalf("MUTATION-EFFECT local-claim-skips-recheck\nclaim 1: %s %q with %d signatures, %v", got.Claim, got.Reason, len(got.Signatures), err)
		}
		h.wantClaim(2, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		if h.signer.calls != 0 {
			t.Fatalf("%d signatures", h.signer.calls)
		}
		// It stays ended when the old list is back.
		h.save(true, bothServers...)
		h.wantClaim(1, ap.ClaimMaterializationError, ap.MintReasonRevoked)
	})
}

func TestRepeatClaimAfterRemoval(t *testing.T) {
	for name, change := range map[string]func(h *listHarness){
		"swept":         func(h *listHarness) { _, err := h.engine().RemoveServer(webServer, st.Operator); h.must(err) },
		"only the list": func(h *listHarness) { h.save(true, dbServer) },
	} {
		t.Run(name, func(t *testing.T) {
			withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
				h.submit(h.job(1, "web-1"))
				h.approve(1)
				h.wantClaim(1, ap.ClaimSignatures, "")
				h.wantClaim(1, ap.ClaimSignatures, "") // a repeat works while the server is listed
				change(h)
				h.wantClaim(1, ap.ClaimExpired, "")
				if p := h.record(1).Payload; p != nil && len(p.Signatures) > 0 {
					t.Fatal("the signer kept its copy")
				}
			})
		})
	}
}

// A grant from before the rule was on names no listed server. A job that itself
// holds must not be signed under it.
func TestJobUnderStaleGrantNotSigned(t *testing.T) {
	withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.grant(1, "web-1"))
		h.approve(1)
		h.save(true, bothServers...)
		h.submit(h.job(2, "web-1"))
		rec := h.record(2)
		if rec.Header.Decision == nil || rec.Payload.Plan.ServerCheck == nil {
			t.Fatalf("the job is not a checked one under the grant: %+v", rec.Header)
		}
		got, err := h.claim(2)
		if err == nil && (got.Claim == ap.ClaimSignatures || len(got.Signatures) > 0) || h.signer.calls != 0 {
			t.Fatalf("MUTATION-EFFECT local-claim-skips-grant-recheck\nsigned under a stale grant: %+v, %v", got, err)
		}
	})
}

// While the list can't be read nothing is signed and nothing ends: a claim is
// told to come back, and does once the list is repaired.
func TestUnusableListEndsNothing(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		t.Run(map[bool]string{false: "running", true: "restarted"}[restarts], func(t *testing.T) {
			withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
				reload := h.list.Reload
				if restarts {
					reload = func() { h.restart() }
				}
				h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.grant(3, "db-1"))
				h.approve(1, 3)
				h.submit(h.job(4, "db-1"))
				good := h.breakList()
				reload()
				for _, n := range []int{1, 4} {
					_, err := h.claim(n)
					wantCode(t, err, ap.CodeLifecycleUnavailable)
				}
				for n, want := range map[int]bool{1: true, 2: false, 3: true, 4: true} {
					rec := h.record(n)
					if d := rec.Header.Decision; (d != nil) != want || d != nil && d.Status != ap.ApprovalApproved || rec.Header.Mint != nil || rec.Header.RevokedAt != nil {
						t.Fatalf("request %d: %+v", n, rec.Header)
					}
				}
				h.repairList(good)
				reload()
				h.wantClaim(1, ap.ClaimSignatures, "")
				if !restarts { // a grant ends with the engine that approved it
					h.wantClaim(4, ap.ClaimSignatures, "")
				}
			})
		})
	}
}

func TestUnusableListRefusesEverySignature(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		h.submit(h.job(1, "web-1"), h.grant(2, "web-1"), h.transfer(3), h.job(5, "db-1"), h.enrollment(6, false, newServer("app-1")))
		h.approve(1, 2, 3, 5)
		h.submit(h.job(4, "web-1"))
		h.wantClaim(5, ap.ClaimSignatures, "")
		signed := h.signer.calls
		h.breakList()
		h.restart()
		for _, n := range []int{1, 3, 4, 5} {
			got, err := h.claim(n)
			if err == nil {
				t.Fatalf("MUTATION-EFFECT local-unusable-turns-checks-off\nclaim %d succeeded with unusable list: %+v", n, got)
			}
			wantCode(t, err, ap.CodeLifecycleUnavailable)
			if len(got.Signatures) > 0 {
				t.Fatalf("request %d got signatures", n)
			}
		}
		h.settle()
		_, err := h.vote(6, ap.VoteApprove)
		requireRefusal(t, err, ap.RefusalListUnusable)
		if h.record(6).Header.Decision != nil {
			t.Fatal("an enrollment was approved that can't be carried out")
		}
		for name, d := range map[string]ap.ApprovalDraft{
			"job": h.job(11, "web-1"), "grant": h.grant(12, "web-1"), "transfer": h.transfer(13), "enrollment": h.enrollment(14, false, newServer("b")),
		} {
			_, err := h.engine().Submit(t.Context(), st.PrincipalA, d)
			if err == nil {
				t.Fatalf("%s accepted", name)
			}
			requireRefusal(t, err, ap.RefusalListUnusable)
		}
		for name, request := range h.olderRequests() {
			if got := h.answered(request); !strings.Contains(got, `"error":"`+ap.RefusalListUnusable+": ") {
				t.Fatalf("older %s: %s", name, got)
			}
		}
		if h.signer.calls != signed {
			t.Fatalf("%d signatures", h.signer.calls-signed)
		}
	})
}

func TestFreezeChecksServers(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		h.submit(h.job(1, "web-1"))
		if check := h.record(1).Payload.Plan.ServerCheck; check == nil || !slices.Equal(check.Targets[0].Names, []string{"web-1"}) {
			t.Fatalf("check %+v", check)
		}
		refused := func(d ap.ApprovalDraft, name string) {
			t.Helper()
			_, err := h.engine().Submit(t.Context(), st.PrincipalA, d)
			requireRefusal(t, err, name)
		}
		refused(h.job(2, "app-1"), ap.RefusalNotEnrolled)
		refused(h.grant(3, "app-1"), ap.RefusalNotEnrolled)
		wrong := h.job(4, "web-1")
		wrong.CommandJob.Steps[0].Target.ServerAlias = "db-1"
		wrong.CommandJob.Steps[0].RegistryEntryDigest = wrong.CommandJob.Steps[0].Target.Digest()
		refused(wrong, ap.RefusalNameMismatch)
		refused(h.enrollment(5, false, webServer), ap.RefusalEnroll)
		_, err := h.engine().RemoveServer(dbServer, st.Operator)
		h.must(err)
		refused(h.transfer(6), ap.RefusalNotEnrolled)
	})
}

// The hint about other servers comes from what a person approved: an agent
// could put any name into a request.
func TestTurnOnNamesApprovedOnly(t *testing.T) {
	withList(t, false, []ap.ServerEntry{webServer}, func(t *testing.T, h *listHarness) {
		h.submit(h.job(1, "db-1"), h.job(2, "app-1"), h.job(3, "app-2"), h.job(4, "web-1"))
		h.approve(1, 4)
		_, err := h.vote(3, ap.VoteDeny)
		h.must(err)
		h.submit(h.enrollment(5, true, newServer("app-9")))
		card := h.record(5).Payload.Plan.EnrollServers
		if card.Checks != ap.ChecksTurnsOn || !slices.Equal(card.StopsWorking, []string{"db-1"}) || card.StopsMore != 0 {
			t.Fatalf("card %+v", card)
		}
	})
}

func TestEnrollCardSaysWhatEnds(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.grant(3, "web-1"), h.job(4, "db-1"), h.job(5, "web-1"))
		h.approve(2, 3)
		_, err := h.vote(5, ap.VoteDeny)
		h.must(err)
		h.submit(h.enrollment(6, false, moved(webServer, "root")))
		card := h.record(6).Payload.Plan.EnrollServers
		if card.EndsGrants != 1 || card.EndsRequests != 2 || !slices.Equal(card.EndsNames, []string{"web-1"}) {
			t.Fatalf("card %+v", card)
		}
		signed := h.signer.calls
		h.approve(6)
		h.wantOutcome(6, ap.EnrollApplied, "")
		h.wantClaim(2, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		if d := h.record(1).Header.Decision; d == nil || d.Status != ap.ApprovalCanceled {
			t.Fatalf("pending: %+v", d)
		}
		if h.record(4).Header.Decision != nil || h.signer.calls != signed {
			t.Fatal("something else happened")
		}
	})
}

// Requests from before the rule carry no check, so turning it on ends them.
func TestOldRecordsEndAtTurnOn(t *testing.T) {
	withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.grant(3, "web-1"), h.transfer(4), h.job(5, "db-1"))
		h.approve(2, 3, 4, 5)
		h.wantClaim(5, ap.ClaimSignatures, "")
		h.submit(h.enrollment(6, true, newServer("app-1")))
		if card := h.record(6).Payload.Plan.EnrollServers; card.EndsGrants != 1 || card.EndsRequests != 4 {
			t.Fatalf("card %+v", card)
		}
		signed := h.signer.calls
		h.approve(6)
		h.wantOutcome(6, ap.EnrollApplied, "")
		h.wantClaim(2, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		h.wantClaim(4, ap.ClaimMaterializationError, ap.MintReasonRevoked)
		h.wantClaim(5, ap.ClaimExpired, "")
		if d := h.record(1).Header.Decision; d == nil || d.Status != ap.ApprovalCanceled {
			t.Fatalf("pending: %+v", d)
		}
		if grants, err := h.engine().ListGrants(st.PrincipalA); err != nil || len(grants) != 0 || h.signer.calls != signed {
			t.Fatalf("grants %v, %v", grants, err)
		}
		// The same request is allowed again once it carries a check.
		h.submit(h.job(7, "web-1"))
		h.approve(7)
		h.wantClaim(7, ap.ClaimSignatures, "")
	})
}

func TestEnrollSavesKeysUnderEveryFingerprint(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		two := newServer("app-1")
		two.Fingerprints = []string{legacyFingerprint("app-1"), legacyFingerprint("app-1b")}
		slices.Sort(two.Fingerprints)
		d := h.enrollment(1, false, two)
		d.EnrollServers.Servers[0].BoxPub, d.EnrollServers.Servers[0].IDPub = keyPair(1)
		h.submit(d)
		h.approve(1)
		h.wantOutcome(1, ap.EnrollApplied, "")
		for _, fp := range two.Fingerprints {
			h.wantKeys(fp, "deploy", "app-1", 1)
		}
	})
}

// Keys of another account of the machine stay under that account's name.
func TestEnrollKeepsKeysOfOtherAccount(t *testing.T) {
	root := newServer("web-root")
	root.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
	slices.Sort(root.Fingerprints)
	withList(t, true, []ap.ServerEntry{root}, func(t *testing.T, h *listHarness) {
		h.hold(root, "deploy", 1)
		web := newServer("web-1")
		web.Fingerprints, web.Account = root.Fingerprints, "other"
		h.submit(h.enrollment(1, false, web))
		h.approve(1)
		h.wantOutcome(1, ap.EnrollApplied, "")
		for _, fp := range root.Fingerprints {
			h.wantKeys(fp, "deploy", "web-root", 1)
			h.wantKeys(fp, "other", "", 0)
		}
	})
}

// A tap applies only what the card showed.
func TestEnrollOvertakenAppliesNothing(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		first := h.enrollment(1, false, moved(webServer, "root"))
		second := h.enrollment(2, false, moved(webServer, "admin"))
		second.EnrollServers.Servers[0].BoxPub, second.EnrollServers.Servers[0].IDPub = keyPair(1)
		h.submit(first, second)
		h.approve(1, 2)
		h.wantOutcome(1, ap.EnrollApplied, "")
		h.wantOutcome(2, ap.EnrollFailed, ap.EnrollListChanged)
		list, _ := h.list.List()
		if list.Entries[1].Account != "root" {
			t.Fatalf("list %+v", list)
		}
		h.wantKeys(legacyFingerprint("web-1"), "deploy", "", 0)
		h.wantRepeatedTap(1, "approved")
		h.wantRepeatedTap(2, lc.DecisionNotApplied)
		// Only the deciding tap carries it out, not a later one.
		h.save(true, bothServers...)
		_, err := h.vote(2, ap.VoteApprove)
		h.must(err)
		h.wantOutcome(2, ap.EnrollFailed, ap.EnrollListChanged)
		h.wantListed("db-1", "web-1")
		if list, _ := h.list.List(); list.Entries[1].Account != "deploy" {
			t.Fatalf("a repeated tap changed the list: %+v", list)
		}
	})
}

func hasOutcome(rec ap.R1) bool { return rec.Header.Enrollment != nil }
func isEnded(rec ap.R1) bool {
	return rec.Header.Decision != nil && rec.Header.Decision.Status == ap.ApprovalCanceled
}

// After a stop at any step, the list, the transfer keys, the outcome and what a
// claim gets agree with each other.
func TestEnrollCrashPoints(t *testing.T) {
	for _, c := range []struct {
		name          string
		arrange       func(h *listHarness)
		unknown       bool // the engine stops, and the tap is told that nobody knows the outcome
		stops         bool // the engine stops after it answered the tap
		applied, keys bool
		reason        string
	}{
		{name: "none", applied: true, keys: true},
		{name: "vote is saved, list is not", arrange: func(h *listHarness) { h.failWrites(false, true) }, unknown: true, keys: true, reason: ap.EnrollRestart},
		{name: "list write fails", arrange: func(h *listHarness) { h.failWrites(false, false) }, keys: true, reason: ap.EnrollWriteFailed},
		{name: "transfer key write fails", arrange: func(h *listHarness) {
			h.registry.write = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
		}, reason: ap.EnrollWriteFailed},
		{name: "list is saved, answer uncertain", arrange: func(h *listHarness) { h.failWrites(true, true) }, unknown: true, applied: true, keys: true},
		{name: "outcome uncertain, lost", arrange: func(h *listHarness) { h.crash(false, false, hasOutcome) }, unknown: true, applied: true, keys: true},
		{name: "outcome uncertain, saved", arrange: func(h *listHarness) { h.crash(true, false, hasOutcome) }, unknown: true, applied: true, keys: true},
		{name: "outcome fails cleanly", arrange: func(h *listHarness) { h.crash(false, true, hasOutcome) }, unknown: true, applied: true, keys: true},
		{name: "failed outcome fails cleanly", arrange: func(h *listHarness) {
			h.failWrites(false, false)
			h.crash(false, true, hasOutcome)
		}, unknown: true, keys: true, reason: ap.EnrollRestart},
		{name: "sweep fails", arrange: func(h *listHarness) { h.crash(false, true, isEnded) }, stops: true, applied: true, keys: true},
		{name: "sweep uncertain", arrange: func(h *listHarness) { h.crash(false, false, isEnded) }, stops: true, applied: true, keys: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
				h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.job(3, "db-1"))
				h.approve(2, 3)
				d := h.enrollment(4, false, moved(webServer, "root"))
				d.EnrollServers.Servers[0].BoxPub, d.EnrollServers.Servers[0].IDPub = keyPair(1)
				h.submit(d)
				if c.arrange != nil {
					c.arrange(h)
				}
				engine := h.engine()
				answer, err := h.vote(4, ap.VoteApprove)
				if c.unknown != (err != nil) || c.unknown != errors.Is(err, lc.ErrEnrollOutcomeUnknown) {
					t.Fatalf("tap: %+v, %v", answer, err)
				}
				if err == nil && (answer.Enrollment == nil || (answer.Enrollment.State == ap.EnrollApplied) != c.applied) {
					t.Fatalf("tap: %+v", answer)
				}
				if c.stops || c.unknown {
					_, err := h.claimFrom(engine, 3)
					wantCode(t, err, ap.CodeStorageUncertain)
				}
				// Whatever this engine does until it is gone, it signs nothing for the
				// old entry once the new one may be in force.
				if c.applied {
					if got, err := h.claimFrom(engine, 2); err == nil && len(got.Signatures) > 0 {
						t.Fatalf("signed for the old entry: %+v", got)
					}
				}
				h.recover()
				h.restart()

				account := "deploy"
				if c.applied {
					account = "root"
					h.wantOutcome(4, ap.EnrollApplied, "")
					h.wantRepeatedTap(4, "approved")
					h.wantClaim(2, ap.ClaimMaterializationError, ap.MintReasonRevoked)
					if d := h.record(1).Header.Decision; d == nil || d.Status != ap.ApprovalCanceled {
						t.Fatalf("pending: %+v", d)
					}
				} else {
					h.wantOutcome(4, ap.EnrollFailed, c.reason)
					h.wantRepeatedTap(4, lc.DecisionNotApplied)
					h.wantClaim(2, ap.ClaimSignatures, "")
					if h.record(1).Header.Decision != nil {
						t.Fatal("a pending request ended")
					}
				}
				h.wantClaim(3, ap.ClaimSignatures, "")
				if list, err := h.list.List(); err != nil || len(list.Entries) != 2 || list.Entries[1].Account != account {
					t.Fatalf("list %+v, %v", list, err)
				}
				if c.keys {
					h.wantKeys(legacyFingerprint("web-1"), "root", "web-1", 1)
				} else {
					h.wantKeys(legacyFingerprint("web-1"), "root", "", 0)
				}
			})
		})
	}
}

// While the list can't be read after a stop, nobody knows whether the approved
// card was applied, and nothing says that it was.
func TestEnrollOutcomeWaitsForReadableList(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.enrollment(1, false, newServer("app-1")))
		h.failWrites(true, true)
		if _, err := h.vote(1, ap.VoteApprove); err == nil {
			t.Fatal("the uncertain write is hidden")
		}
		good := h.breakList()
		h.recover()
		if got := h.record(1).Header.Enrollment; got != nil {
			t.Fatalf("MUTATION-EFFECT local-settle-ignores-unusable\nsettled enrollment while list unusable: %+v", got)
		}
		h.wantOutcome(1, "", "")
		h.wantRepeatedTap(1, lc.DecisionNoOutcome)
		// Another tap doesn't carry it out a second time, with or without the list.
		_, err := h.vote(1, ap.VoteApprove)
		h.must(err)
		h.repairList(good)
		h.list.Reload()
		_, err = h.vote(1, ap.VoteApprove)
		h.must(err)
		h.wantOutcome(1, "", "")
		if got, err := h.engine().Get(st.PrincipalA, st.ID(1)); err != nil || got.Enrollment != nil {
			t.Fatalf("the client reads an outcome: %+v, %v", got, err)
		}
		h.restart()
		h.wantOutcome(1, ap.EnrollApplied, "")
		h.wantRepeatedTap(1, "approved")
		h.wantListed("app-1", "db-1", "web-1")
	})
}

func TestRemoveCrashPoints(t *testing.T) {
	for _, c := range []struct {
		name       string
		arrange    func(h *listHarness)
		code       ap.Code
		plain      bool
		gone       bool
		unfinished bool
	}{
		{name: "none", gone: true},
		{name: "write fails", arrange: func(h *listHarness) { h.failWrites(false, false) }, plain: true},
		{name: "write uncertain, lost", arrange: func(h *listHarness) { h.failWrites(false, true) }, code: ap.CodeStorageUncertain},
		{name: "write uncertain, saved", arrange: func(h *listHarness) { h.failWrites(true, true) }, code: ap.CodeStorageUncertain, gone: true},
		{name: "sweep fails", arrange: func(h *listHarness) { h.crash(false, true, isEnded) }, gone: true, unfinished: true},
		{name: "sweep uncertain", arrange: func(h *listHarness) { h.crash(true, false, isEnded) }, gone: true, unfinished: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
				h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.job(3, "db-1"))
				h.approve(2, 3)
				if c.arrange != nil {
					c.arrange(h)
				}
				engine := h.engine()
				change, err := engine.RemoveServer(webServer, st.Operator)
				var coded *ap.CodeError
				switch {
				case c.plain:
					if err == nil || errors.As(err, &coded) {
						t.Fatalf("error %v, want a plain one", err)
					}
				case c.code != "":
					wantCode(t, err, c.code)
				default:
					h.must(err)
				}
				if c.unfinished || c.code != "" {
					_, err := h.claimFrom(engine, 3)
					wantCode(t, err, ap.CodeStorageUncertain)
				}
				if change.Unfinished != c.unfinished || change.Server.Name != "web-1" {
					t.Fatalf("change %+v", change)
				}
				if c.gone {
					if got, err := h.claimFrom(engine, 2); err == nil && len(got.Signatures) > 0 {
						t.Fatalf("signed after the removal: %+v", got)
					}
				}
				h.recover()
				h.restart()
				if !c.gone {
					h.wantListed("db-1", "web-1")
					h.wantClaim(2, ap.ClaimSignatures, "")
					return
				}
				h.wantListed("db-1")
				h.wantClaim(2, ap.ClaimMaterializationError, ap.MintReasonRevoked)
				h.wantClaim(3, ap.ClaimSignatures, "")
				if d := h.record(1).Header.Decision; d == nil || d.Status != ap.ApprovalCanceled || d.DecidedBy != st.Operator {
					t.Fatalf("pending: %+v", d)
				}
			})
		})
	}
}

// Nobody knows which list is saved, so this engine signs nothing more, for any
// server, and its successor reads the file.
func TestUncertainListWriteStopsEngine(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.job(1, "db-1"))
		h.approve(1)
		h.failWrites(true, true)
		engine := h.engine()
		_, err := engine.RemoveServer(webServer, st.Operator)
		wantCode(t, err, ap.CodeStorageUncertain)
		_, err = h.list.List()
		requireRefusal(t, err, ap.RefusalListUnusable)
		if _, err := engine.Claim(t.Context(), st.PrincipalA, st.ID(1), ap.Claim{Token: st.Token(st.ID(1)), PlanHash: h.record(1).Header.PlanHash}); err == nil || h.signer.calls != 0 {
			t.Fatalf("the stopped engine signs: %v", err)
		}
		_, err = engine.RemoveServer(dbServer, st.Operator)
		wantCode(t, err, ap.CodeLifecycleUnavailable)
		if h.recover() == engine {
			t.Fatal("no new engine")
		}
		h.wantListed("db-1")
		h.wantClaim(1, ap.ClaimSignatures, "")
	})
}

// Without approval records, as on a system that keeps them in memory only, a
// restart keeps the list and the transfer keys and claims nothing about the rest.
func TestListSurvivesWithoutRecords(t *testing.T) {
	withList(t, false, nil, func(t *testing.T, h *listHarness) {
		d := h.enrollment(1, true, webServer)
		d.EnrollServers.Servers[0].BoxPub, d.EnrollServers.Servers[0].IDPub = keyPair(1)
		h.submit(d)
		h.approve(1)
		h.wantOutcome(1, ap.EnrollApplied, "")
		h.submit(h.enrollment(2, false, dbServer))
		h.failWrites(false, true)
		if _, err := h.vote(2, ap.VoteApprove); err == nil {
			t.Fatal("the uncertain write is hidden")
		}
		entries, err := h.store.List()
		h.must(err)
		for _, e := range entries {
			h.must(h.store.Remove(e.Key))
		}
		h.recover()
		h.wantListed("web-1")
		h.wantKeys(legacyFingerprint("web-1"), "deploy", "web-1", 1)
		if list, _ := h.list.List(); !list.On {
			t.Fatal("the rule is off")
		}
		if _, err := h.engine().Get(st.PrincipalA, st.ID(2)); err == nil {
			t.Fatal("the lost request has a state")
		}
	})
}

// during runs change in another goroutine from inside a locked step and gives it
// more time than a change needs, by writing files as it would. It returns a wait
// for its end.
func (h *listHarness) during(change func()) (wait func()) {
	started, done := make(chan struct{}), make(chan struct{})
	go func() {
		close(started)
		change()
		close(done)
	}()
	<-started
	other := filepath.Join(h.t.TempDir(), "file")
	for range 20 {
		if err := atomicWrite(other, []byte("x"), 0o600); err != nil {
			panic(err)
		}
		runtime.Gosched()
	}
	select {
	case <-done:
		h.t.Error("the change did not wait for the step before it")
	default:
	}
	return func() { <-done }
}

func TestRaceRemovalClaim(t *testing.T) {
	remove := func(h *listHarness) { _, err := h.engine().RemoveServer(webServer, st.Operator); h.must(err) }
	t.Run("claim first", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.job(1, "web-1"))
			h.approve(1)
			var wait func()
			engine := h.engine()
			h.minting = func() {
				h.minting = nil
				wait = h.during(func() {
					if change, err := engine.RemoveServer(webServer, st.Operator); err != nil || change.Ended != 1 {
						t.Errorf("%+v, %v", change, err)
					}
				})
			}
			h.wantClaim(1, ap.ClaimSignatures, "") // it ends within the time the operator is told
			wait()
			h.wantClaim(1, ap.ClaimExpired, "")
		})
	})
	t.Run("removal first", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.job(1, "web-1"))
			h.approve(1)
			var wait func()
			h.duringWrite(func() {
				wait = h.during(func() { h.wantClaim(1, ap.ClaimMaterializationError, ap.MintReasonRevoked) })
			})
			remove(h)
			wait()
			if h.signer.calls != 0 {
				t.Fatal("signed after the removal")
			}
		})
	})
}

func TestRaceTurnOnClaim(t *testing.T) {
	t.Run("claim first", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.job(1, "web-1"), h.enrollment(2, true, newServer("app-1")))
			h.approve(1)
			tap, engine := h.tap(2, ap.VoteApprove), h.engine()
			var wait func()
			h.minting = func() {
				h.minting = nil
				wait = h.during(func() {
					if _, err := engine.Vote(tap); err != nil {
						t.Error(err)
					}
				})
			}
			h.wantClaim(1, ap.ClaimSignatures, "")
			wait()
			h.wantOutcome(2, ap.EnrollApplied, "")
			h.wantClaim(1, ap.ClaimExpired, "")
		})
	})
	t.Run("turning on first", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.job(1, "web-1"), h.enrollment(2, true, newServer("app-1")))
			h.approve(1)
			var wait func()
			h.duringWrite(func() {
				wait = h.during(func() { h.wantClaim(1, ap.ClaimMaterializationError, ap.MintReasonRevoked) })
			})
			h.approve(2)
			wait()
			if h.signer.calls != 0 {
				t.Fatal("signed after the rule was on")
			}
		})
	})
}

func TestRaceEnrollEnroll(t *testing.T) {
	account := func(name string) ap.ServerEntry { return moved(newServer("app-1"), name) }
	for _, c := range []struct {
		name          string
		first, second int
		same          bool
	}{{"one first", 1, 2, false}, {"two first", 2, 1, false}, {"other servers", 1, 2, true}} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
				two := account("two")
				if c.same {
					two = newServer("app-2")
				}
				h.submit(h.enrollment(1, false, account("one")), h.enrollment(2, false, two))
				tap, engine := h.tap(c.second, ap.VoteApprove), h.engine()
				var wait func()
				h.duringWrite(func() {
					wait = h.during(func() {
						if _, err := engine.Vote(tap); err != nil {
							t.Error(err)
						}
					})
				})
				h.approve(c.first)
				wait()
				h.wantOutcome(c.first, ap.EnrollApplied, "")
				if c.same {
					h.wantOutcome(c.second, ap.EnrollApplied, "")
					h.wantListed("app-1", "app-2", "db-1", "web-1")
					return
				}
				h.wantOutcome(c.second, ap.EnrollFailed, ap.EnrollListChanged)
				list, _ := h.list.List()
				if want := map[int]string{1: "one", 2: "two"}[c.first]; list.Entries[0].Account != want {
					t.Fatalf("list %+v, want %s", list, want)
				}
			})
		})
	}
}

func TestRaceRemovalEnroll(t *testing.T) {
	t.Run("removal first", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.enrollment(1, false, moved(webServer, "root")))
			tap, engine := h.tap(1, ap.VoteApprove), h.engine()
			var wait func()
			h.duringWrite(func() {
				wait = h.during(func() {
					if _, err := engine.Vote(tap); err != nil {
						t.Error(err)
					}
				})
			})
			_, err := engine.RemoveServer(webServer, st.Operator)
			h.must(err)
			wait()
			h.wantOutcome(1, ap.EnrollFailed, ap.EnrollListChanged)
			h.wantListed("db-1")
		})
	})
	t.Run("enrollment first", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.submit(h.enrollment(1, false, moved(webServer, "root")))
			engine := h.engine()
			var wait func()
			h.duringWrite(func() {
				wait = h.during(func() {
					if _, err := engine.RemoveServer(webServer, st.Operator); !errors.Is(err, lc.ErrServerChanged) {
						t.Errorf("removal of the entry as it was: %v", err)
					}
				})
			})
			h.approve(1)
			wait()
			h.wantOutcome(1, ap.EnrollApplied, "")
			h.wantListed("db-1", "web-1")
		})
	})
}

func TestServersSnapshotWorksOnce(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		snapshots := h.runtime.Snapshots()
		offer := func(e ap.ServerEntry) (id, challenge string) {
			t.Helper()
			id, challenge, err := snapshots.RemoveServer(h.engine(), st.Operator, e)
			h.must(err)
			return id, challenge
		}
		refused := func(want string, admin, id, challenge string) {
			t.Helper()
			_, err := snapshots.ConfirmRemoveServer(admin, id, challenge)
			var got *lc.RefusedConfirm
			if !errors.As(err, &got) || got.Reason != want {
				t.Fatalf("%v, want %s", err, want)
			}
		}
		id, challenge := offer(webServer)
		other, _ := offer(dbServer)
		refused(lc.RefusedWrongAdmin, "telegram:9", id, challenge)
		refused(lc.RefusedWrongChallenge, st.Operator, other, challenge)
		change, err := snapshots.ConfirmRemoveServer(st.Operator, id, challenge)
		h.must(err)
		if change.Server.Name != "web-1" {
			t.Fatalf("change %+v", change)
		}
		refused(lc.RefusedUnknown, st.Operator, id, challenge)
		h.wantListed("db-1")

		id, challenge = offer(dbServer)
		h.clock.Advance(lc.SnapshotTTL + time.Second)
		refused(lc.RefusedExpired, st.Operator, id, challenge)

		// A cancel button of this kind of snapshot does nothing, and the reverse.
		id, challenge = offer(dbServer)
		if _, err := snapshots.Confirm(st.Operator, id, challenge); err == nil {
			t.Fatal("a cancel took a server's button")
		}
		h.submit(h.job(1, "db-1"))
		cancel, err := snapshots.DenyAll(h.engine(), st.Operator, 5)
		h.must(err)
		refused(lc.RefusedUnknown, st.Operator, cancel.ID, cancel.Challenge)
		h.wantListed("db-1")
	})
}
