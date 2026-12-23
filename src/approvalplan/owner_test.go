package approvalplan_test

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

const owner = "alice"

// No approval counts from the operator who owns the requesting machine, nor
// from one who has the machine's name; self-approval lifts it for both.
func TestOwnerApprovalDoesNotCount(t *testing.T) {
	t.Parallel()
	flags := ap.VoteFlags{DenyVeto: true, Owner: owner}
	for _, op := range []string{owner, requester} {
		h := newHosted(t, 1, "")
		if ans := h.vote(op, ap.VoteApprove, flags); ans.Noise || ans.Code != "" {
			t.Fatalf("%s: vote not recorded: %+v", op, ans)
		}
		if h.status() != ap.ApprovalPending {
			t.Logf("%s approved their own machine's request", op)
			t.Fatal("MUTATION-EFFECT owner-approved-own")
		}
		h.vote("bob", ap.VoteApprove, flags)
		if d := h.rec.Header.Decision; d == nil || d.Status != ap.ApprovalApproved || d.DecidedBy != "bob" {
			t.Fatalf("%s: decision %+v, want approved by bob alone", op, d)
		}

		h = newHosted(t, 1, "")
		h.vote(op, ap.VoteApprove, ap.VoteFlags{DenyVeto: true, AllowSelfApprove: true, Owner: owner})
		if d := h.rec.Header.Decision; d == nil || d.Status != ap.ApprovalApproved || d.DecidedBy != op {
			t.Fatalf("%s with self-approval on: decision %+v", op, d)
		}
	}

	h := newHosted(t, 1, "")
	h.vote(owner, ap.VoteApprove, ap.VoteFlags{DenyVeto: true})
	if h.status() != ap.ApprovalApproved {
		t.Fatal("without an owner, another operator's approval did not count")
	}
}

// The owner's cap must not shorten what others approved.
func TestOwnerCapIgnored(t *testing.T) {
	t.Parallel()
	flags := ap.VoteFlags{DenyVeto: true, Owner: owner}
	h := newHostedPickup(t, 1)
	h.voteCap(owner, ap.VoteApprove, flags, 15)
	h.voteCap("bob", ap.VoteApprove, flags, 30)
	if d := h.rec.Header.Decision; d == nil || d.ValidityCapSeconds != 30 {
		t.Fatalf("decision %+v, want cap 30", d)
	}
}

// Every deny counts under the veto and is named in decided_by, also one from
// the owner or the operator with the machine's name.
func TestOwnerDenyCounts(t *testing.T) {
	t.Parallel()
	flags := ap.VoteFlags{DenyVeto: true, Owner: owner}
	for _, op := range []string{owner, requester} {
		h := newHosted(t, 2, "")
		h.vote("bob", ap.VoteApprove, flags)
		h.vote(op, ap.VoteDeny, flags)
		if h.status() == ap.ApprovalPending {
			t.Logf("%s denied in vain", op)
			t.Fatal("MUTATION-EFFECT owner-deny-ignored")
		}
		if d := h.rec.Header.Decision; d == nil || d.Status != ap.ApprovalDenied || d.DecidedBy != op {
			t.Fatalf("%s: decision %+v, want denied by them", op, d)
		}

		// A deny recorded while it decided nothing counts at the next vote.
		h = newHosted(t, 1, "")
		h.vote(op, ap.VoteDeny, ap.VoteFlags{Owner: owner})
		if h.status() != ap.ApprovalPending {
			t.Fatalf("%s: a deny decided without the veto", op)
		}
		h.vote("bob", ap.VoteApprove, flags)
		if d := h.rec.Header.Decision; d == nil || d.Status != ap.ApprovalDenied || d.DecidedBy != op {
			t.Fatalf("%s: decision %+v, want denied by the earlier vote", op, d)
		}
	}
}

// Naming an owner can only take approvals away: it never approves what would
// not be approved without one, and never changes whether a deny decides.
func TestOwnerNeverLoosens(t *testing.T) {
	t.Parallel()
	rnd := rand.New(rand.NewPCG(11, 12))
	pool := []string{requester, owner, "bob", "carol", "dave"}
	tightened := 0
	for range 20000 {
		p := ap.Policy{
			RequiredApprovals: rnd.IntN(4), DenyVeto: rnd.IntN(2) == 0,
			AllowSelfApprove: rnd.IntN(4) == 0, Requester: requester,
		}
		votes := make([]ap.Vote, rnd.IntN(7))
		for i := range votes {
			votes[i] = ap.Vote{Operator: pool[rnd.IntN(len(pool))], Decision: ap.VoteApprove}
			if rnd.IntN(5) == 0 {
				votes[i].Decision = ap.VoteDeny
			}
		}
		without := ap.Decide(p, votes)
		p.Owner = owner
		with := ap.Decide(p, votes)
		if with != without {
			if without != ap.ApprovalApproved || with != ap.ApprovalPending {
				t.Fatalf("policy %+v votes %+v: %s without an owner, %s with", p, votes, without, with)
			}
			tightened++
		}
		approvers := ap.ApprovingOperators(p, votes)
		if !p.AllowSelfApprove && (slices.Contains(approvers, owner) || slices.Contains(approvers, requester)) {
			t.Fatalf("policy %+v votes %+v: approvers %v", p, votes, approvers)
		}
	}
	if tightened == 0 {
		t.Fatal("the owner never made a difference")
	}
}

// The record keeps room for the whole quorum when both approvals that
// self-approval governs stop counting.
func TestVoteRoomWithOwner(t *testing.T) {
	t.Parallel()
	const n = 3
	on := ap.VoteFlags{AllowSelfApprove: true, Owner: owner}
	off := ap.VoteFlags{Owner: owner}
	h := newHosted(t, n, "")
	h.fast = true
	h.vote(owner, ap.VoteApprove, on)
	h.vote(requester, ap.VoteApprove, on)
	for _, op := range ops("d", ap.VoteSlack) {
		h.vote(op, ap.VoteDeny, on)
	}
	for _, op := range ops("a", n) {
		if ans := h.vote(op, ap.VoteApprove, off); ans.Noise || ans.Code != "" {
			t.Fatalf("approval by %s refused: %+v", op, ans)
		}
	}
	if d := h.rec.Header.Decision; d == nil || d.Status != ap.ApprovalApproved || d.DecidedBy != "a000,a001,a002" {
		t.Fatalf("decision %+v with %d votes", d, len(h.rec.Header.Votes))
	}
}

// The local signer has one approver and no owners: each of their votes
// decides alone.
func TestLocalVotesUnchanged(t *testing.T) {
	t.Parallel()
	if want := (ap.VoteFlags{DenyVeto: true}); ap.LocalVoteFlags != want {
		t.Fatalf("local flags %+v, want %+v", ap.LocalVoteFlags, want)
	}
	for i, tc := range []struct {
		decision string
		want     ap.ApprovalStatus
	}{{ap.VoteApprove, ap.ApprovalApproved}, {ap.VoteDeny, ap.ApprovalDenied}} {
		r := newRig(t)
		key := r.submit(st.ID(i+1), ap.CoordinatorExecutor, st.Write("w", 60))
		r.s.AssistArrives(key, false)
		r.s.Reconcile(key)
		if ans := r.s.Tap(key, tc.decision, st.Operator, true); ans.Noise || ans.Code != "" {
			t.Fatalf("%s: %+v", tc.decision, ans)
		}
		if d := r.rec(key).Header.Decision; d == nil || d.Status != tc.want || d.DecidedBy != st.Operator {
			t.Fatalf("%s: decision %+v", tc.decision, d)
		}
	}
}

// The hosted live list says which machine asked; the local one has only this
// machine and keeps its shape.
func TestLiveRequester(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	key := r.submit(st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
	r.approve(key)
	settings := r.s.Settings
	for _, hosted := range []bool{true, false} {
		settings.Hosted = hosted
		live, ok := ap.LiveEntry(r.rec(key), r.now(), settings, false)
		if !ok {
			t.Fatal("not live")
		}
		got := mustJSON(t, live)
		if hosted && !strings.Contains(got, `"requester":"`+st.PrincipalA+`"`) {
			t.Fatalf("hosted entry without its requester: %s", got)
		}
		if !hosted && strings.Contains(got, "requester") {
			t.Fatalf("local entry names a requester: %s", got)
		}
	}
}
