package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func submitPickupJobAs(t *testing.T, e *Engine, principal string, id int, specs ...st.StepSpec) ap.Summary {
	t.Helper()
	if len(specs) == 0 {
		specs = []st.StepSpec{st.Write("touch /tmp/example", 60)}
	}
	draft := st.JobDraft(st.ID(id), ap.CoordinatorExecutor, e.config.Clock.Wall(), specs...)
	draft.MintAtPickup = true
	sum, err := e.Submit(context.Background(), principal, draft)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func voteApproveFor(t *testing.T, e *Engine, principal string, id int, capSeconds int) {
	t.Helper()
	key := ap.RecordKey(principal, st.ID(id))
	cardHandle := ap.CardHandleFor(key, 0)
	e.mu.Lock()
	before, err := e.load(key)
	if err != nil || before == nil {
		e.mu.Unlock()
		t.Fatalf("load %s: %v", key, err)
	}
	now := e.now()
	for _, cmd := range []ap.Command{
		ap.AssistDone{Unavailable: "test unavailable"},
		ap.BurstStart{},
		ap.BurstDone{PartMsgIDs: []int64{10}},
		ap.CardStart{Handle: cardHandle, ChalHash: ap.ChallengeHash("0123456789abcdef")},
		ap.CardDone{Handle: cardHandle, MsgID: 11},
	} {
		after, ans, err := e.commitLocked(key, before, cmd, now, ap.Inputs{})
		if err != nil || ans.Code != "" {
			e.mu.Unlock()
			t.Fatalf("prepare card %T: %+v %v", cmd, ans, err)
		}
		before = &after
	}
	e.mu.Unlock()
	ans, err := e.Vote(ap.CastVote{
		Operator:    st.Operator,
		Decision:    ap.VoteApprove,
		Authn:       "telegram",
		ValidityCap: capSeconds,
		Card:        &ap.CardTap{Handle: cardHandle, Challenge: "0123456789abcdef", MsgID: 11},
	})
	if err != nil || ans.Noise {
		t.Fatalf("vote approve %s: %+v %v", key, ans, err)
	}
}

func flushKey(t *testing.T, e *Engine, principal string, id int) {
	t.Helper()
	key := ap.RecordKey(principal, st.ID(id))
	rec, err := e.config.Store.Load(key)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ans, err := e.commitLocked(key, &rec, ap.Flush{Through: rec.Header.OutboxSeq}, e.now(), ap.Inputs{})
	if err != nil || ans.Code != "" {
		t.Fatalf("flush %s: %+v %v", key, ans, err)
	}
}

func TestClaimPickupPassesSpecAndUsesClaimTime(t *testing.T) {
	t.Parallel()
	e, clock, store, _ := engineFixture(t)
	sum := submitPickupJobAs(t, e, st.PrincipalA, 1, st.Write("touch /tmp/a", 60))
	voteApproveFor(t, e, st.PrincipalA, 1, 15)
	flushKey(t, e, st.PrincipalA, 1)

	clock.Advance(50 * time.Second)
	wantAt := clock.Wall().Truncate(time.Second)

	var gotSpec ap.MintSpec
	calls := 0
	e.config.Minter = mintFunc(func(_ context.Context, _ ap.ApprovalPlanV1, spec ap.MintSpec) ([]string, error) {
		calls++
		gotSpec = ap.MintSpec{At: spec.At, TTLs: slices.Clone(spec.TTLs)}
		// Mutate caller-visible slice to verify the engine clones spec.TTLs.
		if len(spec.TTLs) > 0 {
			spec.TTLs[0] = 999
		}
		return []string{st.Sig(st.ID(1), 1, calls)}, nil
	})

	ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, sum))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("mint calls = %d, want 1", calls)
	}
	if !gotSpec.At.Equal(wantAt) || !slices.Equal(gotSpec.TTLs, []int{15}) {
		t.Fatalf("mint spec = %+v, want At=%v TTLs=[15]", gotSpec, wantAt)
	}
	if ans.Claim != ap.ClaimSignatures || !ans.DecidedAt.Equal(st.T0) || !ans.SignedAt.Equal(wantAt) || ans.ValidityCap != 15 {
		t.Fatalf("claim answer = %+v", ans)
	}
	rec, err := store.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.Mint == nil || rec.Header.Mint.At == nil || !rec.Header.Mint.At.Equal(wantAt) {
		t.Fatalf("persisted mint slot = %+v, want minted_at=%v", rec.Header.Mint, wantAt)
	}
}

func TestNotificationCarriesPickupSecondsAndMinEffTTL(t *testing.T) {
	t.Parallel()
	e, _, store, _ := engineFixture(t)
	submitPickupJobAs(t, e, st.PrincipalA, 1, st.Read("uptime"), st.Write("touch /tmp/a", 45), st.Write("touch /tmp/b", 60))
	submitJob(t, e, 2)
	submitAccountGrant(t, e, 3, st.PrincipalA)

	pickupRec, err := store.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
	if err != nil {
		t.Fatal(err)
	}
	pickupNote := notification(pickupRec)
	if pickupNote.PickupSeconds != ap.PickupWindowSeconds || pickupNote.MinEffTTL != 45 {
		t.Fatalf("pickup notification = {PickupSeconds:%d MinEffTTL:%d}, want {60 45}", pickupNote.PickupSeconds, pickupNote.MinEffTTL)
	}

	legacyRec, err := store.Load(ap.RecordKey(st.PrincipalA, st.ID(2)))
	if err != nil {
		t.Fatal(err)
	}
	legacyNote := notification(legacyRec)
	if legacyNote.PickupSeconds != 0 || legacyNote.MinEffTTL != 60 {
		t.Fatalf("legacy notification = {PickupSeconds:%d MinEffTTL:%d}, want {0 60}", legacyNote.PickupSeconds, legacyNote.MinEffTTL)
	}

	grantRec, err := store.Load(ap.RecordKey(st.PrincipalA, st.ID(3)))
	if err != nil {
		t.Fatal(err)
	}
	grantNote := notification(grantRec)
	if grantNote.PickupSeconds != 0 || grantNote.MinEffTTL != 0 {
		t.Fatalf("grant notification = {PickupSeconds:%d MinEffTTL:%d}, want {0 0}", grantNote.PickupSeconds, grantNote.MinEffTTL)
	}
}

func TestRevokeRecordBeforeAndAfterClaimAndGrant(t *testing.T) {
	t.Parallel()
	e, clock, store, _ := engineFixture(t)

	// 1. Unclaimed pickup record: RevokeRecord before Claim gives revoked and never calls Minter.
	unclaimed := submitPickupJobAs(t, e, st.PrincipalA, 1)
	voteApproveFor(t, e, st.PrincipalA, 1, 0)
	flushKey(t, e, st.PrincipalA, 1)

	calls := 0
	e.config.Minter = mintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
		calls++
		return []string{"SSHGATE_SIG_v1_should_not_mint"}, nil
	})
	res, err := e.RevokeRecord(unclaimed.RecordHandle, st.Admin)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Revoked || res.NotLive || res.Effect != RevokeEffectNothingSigned || res.Handle != unclaimed.RecordHandle {
		t.Fatalf("revoke unclaimed = %+v", res)
	}
	claimAns, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, unclaimed))
	if err != nil {
		t.Fatal(err)
	}
	if claimAns.Claim != ap.ClaimMaterializationError || claimAns.Reason != ap.MintReasonRevoked || len(claimAns.Signatures) != 0 || calls != 0 {
		t.Fatalf("claim after revoke = %+v, calls=%d", claimAns, calls)
	}
	rec, _ := store.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
	if rec.Header.RevokedAt == nil || ap.Class(rec, e.now(), ap.LocalSettings, false) != ap.ClassSettled {
		t.Fatalf("unclaimed revoked record not settled: %+v", rec.Header)
	}
	if !slices.ContainsFunc(rec.Header.Outbox, func(ev ap.OutboxEvent) bool { return ev.Kind == ap.EventRevoked && ev.Operator == st.Admin }) {
		t.Fatalf("missing EventRevoked with operator %q: %+v", st.Admin, rec.Header.Outbox)
	}
	// Second RevokeRecord returns NotLive.
	again, err := e.RevokeRecord(unclaimed.RecordHandle, st.Admin)
	if err != nil || !again.NotLive || again.Revoked {
		t.Fatalf("repeat revoke = %+v %v", again, err)
	}

	// 2. Claimed pickup record: RevokeRecord erases signatures and reports signer_copy_erased.
	claimed := submitPickupJobAs(t, e, st.PrincipalA, 2)
	voteApproveFor(t, e, st.PrincipalA, 2, 30)
	flushKey(t, e, st.PrincipalA, 2)
	clock.Advance(20 * time.Second)
	claimAt := clock.Wall().Truncate(time.Second)
	if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(2), claimOf(2, claimed)); err != nil || ans.Claim != ap.ClaimSignatures {
		t.Fatalf("claim before revoke: %+v %v", ans, err)
	}
	clock.Advance(5 * time.Second)
	res, err = e.RevokeRecord(claimed.RecordHandle, st.Admin)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Revoked || res.NotLive || res.Effect != RevokeEffectSignerCopyErased || !res.SignedAt.Equal(claimAt) || !res.ExpiresAt.Equal(claimAt.Add(30*time.Second)) {
		t.Fatalf("revoke claimed = %+v, want signedAt=%v expiresAt=%v", res, claimAt, claimAt.Add(30*time.Second))
	}
	rec2, _ := store.Load(ap.RecordKey(st.PrincipalA, st.ID(2)))
	if rec2.Header.RevokedAt == nil || len(rec2.Payload.Signatures) != 0 || ap.Class(rec2, e.now(), ap.LocalSettings, false) != ap.ClassAwaitingReport {
		t.Fatalf("claimed revoked record: %+v sigs=%v", rec2.Header, rec2.Payload.Signatures)
	}
	if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(2), claimOf(2, claimed)); err != nil || ans.Claim != ap.ClaimExpired || len(ans.Signatures) != 0 {
		t.Fatalf("repeat claim after revoke = %+v %v", ans, err)
	}

	// 3. Pending record returns NotLive; invalid handle/by/unknown handle fail closed.
	pending := submitPickupJobAs(t, e, st.PrincipalA, 3)
	if res, err := e.RevokeRecord(pending.RecordHandle, st.Admin); err != nil || !res.NotLive || res.Revoked {
		t.Fatalf("revoke pending = %+v %v", res, err)
	}
	_, err = e.RevokeRecord("aaaaaaaaaaaaaaaa", st.Admin)
	checkCode(t, err, ap.CodeNotFound)
	_, err = e.RevokeRecord("not-a-handle", st.Admin)
	checkCode(t, err, ap.CodeInvalidRequest)
	_, err = e.RevokeRecord(pending.RecordHandle, "not an operator")
	checkCode(t, err, ap.CodeInvalidRequest)

	// 4. Live standing grant revoked by handle drops from ListGrants and blocks unclaimed grant-decided job.
	grant := submitAccountGrant(t, e, 4, st.PrincipalA)
	voteApproveFor(t, e, st.PrincipalA, 4, 0)
	covered := submitPickupJobAs(t, e, st.PrincipalA, 5)
	if covered.ApprovalStatus != ap.ApprovalApproved {
		t.Fatalf("grant did not cover job: %+v", covered)
	}
	flushKey(t, e, st.PrincipalA, 5)
	res, err = e.RevokeRecord(grant.RecordHandle, st.Admin)
	if err != nil || !res.Revoked || res.Effect != RevokeEffectNothingSigned {
		t.Fatalf("revoke grant = %+v %v", res, err)
	}
	if grants, err := e.ListGrants(st.PrincipalA); err != nil || len(grants) != 0 {
		t.Fatalf("grants after revoke: %+v %v", grants, err)
	}
	if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(5), claimOf(5, covered)); err != nil || ans.Claim != ap.ClaimMaterializationError || ans.Reason != ap.MintReasonGrantNotLive {
		t.Fatalf("covered job claim after grant revoke = %+v %v", ans, err)
	}
}

func TestListLiveAcrossTwoPrincipalsAndPureClock(t *testing.T) {
	t.Parallel()
	e, clock, store, _ := engineFixture(t)
	e.config.Minter = mintFunc(func(_ context.Context, p ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
		return []string{st.Sig(p.RequestID, 1, 1)}, nil
	})

	// Principal A:
	// - id 1: pickup job, cap 15, claimed at T0+10s -> expires at T0+25s (10s left at T0+15s)
	// - id 2: pickup job, unclaimed -> expires at T0+60s (45s left at T0+15s)
	// - id 3: standing grant, 1h -> expires at T0+1h (59m45s left at T0+15s)
	// - id 4: pending (excluded)
	// - id 5: denied (excluded)
	// - id 6: revoked pickup job (excluded)
	aSigned := submitPickupJobAs(t, e, st.PrincipalA, 1, st.Write("touch /tmp/a1", 60))
	voteApproveFor(t, e, st.PrincipalA, 1, 15)
	flushKey(t, e, st.PrincipalA, 1)

	aPickup := submitPickupJobAs(t, e, st.PrincipalA, 2, st.Write("touch /tmp/a2", 60))
	voteApproveFor(t, e, st.PrincipalA, 2, 0)

	_ = submitPickupJobAs(t, e, st.PrincipalA, 4, st.Write("touch /tmp/pending", 60))

	_ = submitPickupJobAs(t, e, st.PrincipalA, 5, st.Write("touch /tmp/denied", 60))
	denyTap := readyCard(t, e, 5, true)
	denyTap.Decision = ap.VoteDeny
	if ans, err := e.Vote(denyTap); err != nil || ans.Noise {
		t.Fatalf("deny: %+v %v", ans, err)
	}

	aRevoked := submitPickupJobAs(t, e, st.PrincipalA, 6, st.Write("touch /tmp/revoked", 60))
	voteApproveFor(t, e, st.PrincipalA, 6, 0)
	if res, err := e.RevokeRecord(aRevoked.RecordHandle, st.Admin); err != nil || !res.Revoked {
		t.Fatalf("revoke: %+v %v", res, err)
	}

	aGrant := submitAccountGrant(t, e, 3, st.PrincipalA)
	voteApproveFor(t, e, st.PrincipalA, 3, 0)

	// Principal B (reuses request IDs 1 and 2 to prove cross-principal listing):
	// - id 1: legacy job, TTL 40s, unclaimed -> expires at T0+40s (25s left at T0+15s)
	// - id 2: standing grant, 2h capped to 15m (900s) -> expires at T0+15m (14m45s left at T0+15s)
	bLegacyDraft := st.JobDraft(st.ID(1), ap.CoordinatorExecutor, clock.Wall(), st.Write("touch /tmp/b1", 40))
	bLegacy, err := e.Submit(context.Background(), st.PrincipalB, bLegacyDraft)
	if err != nil {
		t.Fatal(err)
	}
	voteApproveFor(t, e, st.PrincipalB, 1, 0)

	bGrantDraft := st.GrantDraft(st.ID(2), "db-1", 2*time.Hour, clock.Wall(), "touch /tmp/db")
	bGrant, err := e.Submit(context.Background(), st.PrincipalB, bGrantDraft)
	if err != nil {
		t.Fatal(err)
	}
	voteApproveFor(t, e, st.PrincipalB, 2, 900)

	// Claim PrincipalA id 1 at T0 + 10s, then move to T0 + 15s.
	clock.Advance(10 * time.Second)
	if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, aSigned)); err != nil || ans.Claim != ap.ClaimSignatures {
		t.Fatalf("claim aSigned: %+v %v", ans, err)
	}
	clock.Advance(5 * time.Second)

	commitsBefore := store.commits
	live, err := e.ListLive()
	if err != nil {
		t.Fatal(err)
	}
	if store.commits != commitsBefore {
		t.Fatalf("ListLive committed %d times", store.commits-commitsBefore)
	}
	wantOrder := []struct {
		handle   string
		state    ap.LiveState
		timeLeft time.Duration
		capSec   int
		skew     bool
	}{
		{bGrant.RecordHandle, ap.LiveGrant, 14*time.Minute + 45*time.Second, 900, false},
		{aGrant.RecordHandle, ap.LiveGrant, 59*time.Minute + 45*time.Second, 0, false},
		{aSigned.RecordHandle, ap.LiveSigned, 10 * time.Second, 15, true},
		{bLegacy.RecordHandle, ap.LiveAwaitingClaim, 25 * time.Second, 0, false},
		{aPickup.RecordHandle, ap.LiveAwaitingPickup, 45 * time.Second, 0, false},
	}
	if len(live) != len(wantOrder) {
		t.Fatalf("ListLive returned %d items (%+v), want %d", len(live), live, len(wantOrder))
	}
	for i, w := range wantOrder {
		g := live[i]
		if g.RecordHandle != w.handle || g.State != w.state || g.TimeLeft != w.timeLeft || g.ValidityCapSeconds != w.capSec || g.GateSkewNote != w.skew {
			t.Errorf("live[%d] = %+v, want %+v", i, g, w)
		}
	}

	// Advance past aSigned (T0+25s), bLegacy (T0+40s), aPickup (T0+60s), and bGrant (T0+15m)
	// WITHOUT ticking or committing: ListLive must drop all four in memory via pure Clock
	// and grant Held checks, leaving only aGrant, with zero commits.
	clock.Advance(20 * time.Minute)
	commitsBefore = store.commits
	live, err = e.ListLive()
	if err != nil {
		t.Fatal(err)
	}
	if store.commits != commitsBefore {
		t.Fatalf("ListLive after expiry committed %d times", store.commits-commitsBefore)
	}
	if len(live) != 1 || live[0].RecordHandle != aGrant.RecordHandle || live[0].State != ap.LiveGrant {
		t.Fatalf("ListLive after 20m = %+v, want only aGrant (%s)", live, aGrant.RecordHandle)
	}
}

func TestRevokeSnapshotMultiUsePerItemAndExpiry(t *testing.T) {
	t.Parallel()
	t.Run("per_item_multi_use", func(t *testing.T) {
		e, clock, store, _ := engineFixture(t)
		e.config.Minter = mintFunc(func(_ context.Context, p ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
			return []string{st.Sig(p.RequestID, 1, 1)}, nil
		})
		s := NewSnapshots()
		if _, err := s.Revoke(e, st.Admin, 20); !errors.Is(err, ErrNothingLive) {
			t.Fatalf("empty Revoke snapshot = %v, want ErrNothingLive", err)
		}
		if len(s.open) != 0 {
			t.Fatal("empty Revoke stored a snapshot")
		}

		// Three live items: unclaimed pickup, claimed pickup, and a standing grant.
		first := submitPickupJobAs(t, e, st.PrincipalA, 1)
		voteApproveFor(t, e, st.PrincipalA, 1, 0)

		second := submitPickupJobAs(t, e, st.PrincipalA, 2)
		voteApproveFor(t, e, st.PrincipalA, 2, 0)
		flushKey(t, e, st.PrincipalA, 2)
		if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(2), claimOf(2, second)); err != nil || ans.Claim != ap.ClaimSignatures {
			t.Fatalf("claim second: %+v %v", ans, err)
		}

		third := submitAccountGrant(t, e, 3, st.PrincipalB)
		voteApproveFor(t, e, st.PrincipalB, 3, 0)

		snap, err := s.Revoke(e, st.Admin, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Items) != 3 || snap.Total != 3 {
			t.Fatalf("revoke snapshot items=%d total=%d, want 3/3", len(snap.Items), snap.Total)
		}
		if cb := fmt.Sprintf("v:k:%s:%s:%s", snap.ID, snap.Items[0].RecordHandle, snap.Challenge); len(cb) != 50 {
			t.Fatalf("revoke callback length = %d (%q), want 50", len(cb), cb)
		}

		// Wrong admin, wrong challenge, unknown handle, and cross-kind Confirm refuse without consuming.
		wrongChal := "0000000000000000"
		if wrongChal == snap.Challenge {
			wrongChal = "1111111111111111"
		}
		commitsBefore := store.commits
		for reason, fn := range map[string]func() error{
			RefusedWrongAdmin: func() error {
				_, err := s.ConfirmRevoke(otherAdmin, snap.ID, first.RecordHandle, snap.Challenge)
				return err
			},
			RefusedWrongChallenge: func() error {
				_, err := s.ConfirmRevoke(st.Admin, snap.ID, first.RecordHandle, wrongChal)
				return err
			},
			RefusedUnknown: func() error {
				_, err := s.ConfirmRevoke(st.Admin, snap.ID, "0000000000000000", snap.Challenge)
				return err
			},
		} {
			refused(t, fn(), reason)
		}
		if _, err := s.Confirm(st.Admin, snap.ID, snap.Challenge); err == nil {
			t.Fatal("cancel Confirm accepted a revoke snapshot")
		} else {
			refused(t, err, RefusedUnknown)
		}
		if store.commits != commitsBefore {
			t.Fatal("refused revoke tap wrote")
		}

		// Tap item 1: succeeds.
		res1, err := s.ConfirmRevoke(st.Admin, snap.ID, first.RecordHandle, snap.Challenge)
		if err != nil || !res1.Revoked || res1.Effect != RevokeEffectNothingSigned {
			t.Fatalf("tap 1 = %+v %v", res1, err)
		}
		// Reused item 1 is refused and writes nothing.
		commitsBefore = store.commits
		_, err = s.ConfirmRevoke(st.Admin, snap.ID, first.RecordHandle, snap.Challenge)
		if err == nil {
			t.Log("reused revoke snapshot item was accepted instead of RefusedItemUsed")
			t.Fatal("MUTATION-EFFECT revoke-snapshot-reusable")
		}
		refused(t, err, RefusedItemUsed)
		if store.commits != commitsBefore {
			t.Fatal("reused item wrote")
		}

		// Tap item 2: succeeds and erases signatures.
		res2, err := s.ConfirmRevoke(st.Admin, snap.ID, second.RecordHandle, snap.Challenge)
		if err != nil || !res2.Revoked || res2.Effect != RevokeEffectSignerCopyErased {
			t.Fatalf("tap 2 = %+v %v", res2, err)
		}
		// Reused item 2 is refused.
		_, err = s.ConfirmRevoke(st.Admin, snap.ID, second.RecordHandle, snap.Challenge)
		refused(t, err, RefusedItemUsed)

		// Item 3 still works after two earlier items were consumed!
		res3, err := s.ConfirmRevoke(st.Admin, snap.ID, third.RecordHandle, snap.Challenge)
		if err != nil || !res3.Revoked || res3.Effect != RevokeEffectNothingSigned {
			t.Fatalf("tap 3 = %+v %v", res3, err)
		}
		// Reused item 3 is also refused.
		_, err = s.ConfirmRevoke(st.Admin, snap.ID, third.RecordHandle, snap.Challenge)
		refused(t, err, RefusedItemUsed)
		_ = clock
	})

	// Expiry after 5 min elapsed refuses every item; wall steps do not change the 5 min TTL.
	for _, row := range []struct {
		name    string
		move    func(advance, step func(time.Duration))
		expired bool
	}{
		{"elapsed", func(advance, _ func(time.Duration)) { advance(SnapshotTTL) }, true},
		{"wall stepped back", func(advance, step func(time.Duration)) { step(-time.Hour); advance(SnapshotTTL) }, true},
		{"wall stepped forward", func(_, step func(time.Duration)) { step(SnapshotTTL + time.Minute) }, false},
		{"just inside", func(advance, _ func(time.Duration)) { advance(SnapshotTTL - time.Nanosecond) }, false},
	} {
		t.Run("expiry/"+row.name, func(t *testing.T) {
			e2, clock2, _, _ := engineFixture(t)
			g1 := submitAccountGrant(t, e2, 1, st.PrincipalA)
			voteApproveFor(t, e2, st.PrincipalA, 1, 0)
			g2 := submitAccountGrant(t, e2, 2, st.PrincipalB)
			voteApproveFor(t, e2, st.PrincipalB, 2, 0)
			s2 := NewSnapshots()
			rs, err := s2.Revoke(e2, st.Admin, 20)
			if err != nil {
				t.Fatal(err)
			}
			// Consume one item before advancing; the remaining unconsumed item tests expiry.
			if res, err := s2.ConfirmRevoke(st.Admin, rs.ID, g1.RecordHandle, rs.Challenge); err != nil || !res.Revoked {
				t.Fatalf("initial tap: %+v %v", res, err)
			}
			row.move(clock2.Advance, clock2.StepWall)
			res, err := s2.ConfirmRevoke(st.Admin, rs.ID, g2.RecordHandle, rs.Challenge)
			if !row.expired {
				if err != nil || !res.Revoked {
					t.Fatalf("valid tap failed: %+v %v", res, err)
				}
				return
			}
			refused(t, err, RefusedExpired)
			// Snapshot was dropped on expiry, so every item is now refused.
			_, err = s2.ConfirmRevoke(st.Admin, rs.ID, g1.RecordHandle, rs.Challenge)
			refused(t, err, RefusedUnknown)
		})
	}
}

func TestRevokeSnapshotCountsAsOneTowardSnapshotsPerAdminAndIsolatesCancel(t *testing.T) {
	t.Parallel()
	e, _, _, _ := engineFixture(t)
	// Three live items so the revoke snapshot holds 3 items but counts as 1 snapshot.
	// Submit pending and pickup jobs before approving the grant on web-1 so the
	// grant does not auto-approve them.
	p3 := submitPickupJobAs(t, e, st.PrincipalA, 3)
	voteApproveFor(t, e, st.PrincipalA, 3, 0)
	// One pending record so DenyAll snapshots can be taken alongside.
	pending := submitJobAs(t, e, st.PrincipalA, 4)
	g1 := submitAccountGrant(t, e, 1, st.PrincipalA)
	voteApproveFor(t, e, st.PrincipalA, 1, 0)
	g2 := submitAccountGrant(t, e, 2, st.PrincipalB)
	voteApproveFor(t, e, st.PrincipalB, 2, 0)

	s := NewSnapshots()
	revSnap, err := s.Revoke(e, st.Admin, 20)
	if err != nil || len(revSnap.Items) != 3 {
		t.Fatalf("revoke snapshot: %+v %v", revSnap, err)
	}

	// Take SnapshotsPerAdmin-1 (15) deny-all snapshots: total for admin is 16, so revSnap survives.
	var lastCancel Snapshot
	for range SnapshotsPerAdmin - 1 {
		lastCancel, err = s.DenyAll(e, st.Admin, 10)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(s.open) != SnapshotsPerAdmin {
		t.Fatalf("open snapshots = %d, want %d", len(s.open), SnapshotsPerAdmin)
	}
	// Cross-kind check: ConfirmRevoke on a deny-all snapshot refuses without consuming it.
	_, err = s.ConfirmRevoke(st.Admin, lastCancel.ID, pending.RecordHandle, lastCancel.Challenge)
	refused(t, err, RefusedUnknown)
	// revSnap is still valid (counts as 1, not 3).
	if res, err := s.ConfirmRevoke(st.Admin, revSnap.ID, g1.RecordHandle, revSnap.Challenge); err != nil || !res.Revoked {
		t.Fatalf("revoke snapshot evicted too early: %+v %v", res, err)
	}

	// Taking one more deny-all snapshot pushes st.Admin over SnapshotsPerAdmin and evicts oldest (revSnap).
	if _, err := s.DenyAll(e, st.Admin, 10); err != nil {
		t.Fatal(err)
	}
	if len(s.open) != SnapshotsPerAdmin {
		t.Fatalf("open snapshots after eviction = %d, want %d", len(s.open), SnapshotsPerAdmin)
	}
	_, err = s.ConfirmRevoke(st.Admin, revSnap.ID, g2.RecordHandle, revSnap.Challenge)
	refused(t, err, RefusedUnknown)
	_, err = s.ConfirmRevoke(st.Admin, revSnap.ID, p3.RecordHandle, revSnap.Challenge)
	refused(t, err, RefusedUnknown)

	// Deny-all snapshot still works untouched.
	results, err := s.Confirm(st.Admin, lastCancel.ID, lastCancel.Challenge)
	if err != nil {
		t.Fatalf("deny-all confirm failed: %v", err)
	}
	wantResults(t, results, canceled(pending.RecordHandle))
}

func TestRevokeSnapshotConcurrentSingleConsumePerItem(t *testing.T) {
	t.Parallel()
	e, _, store, _ := engineFixture(t)
	g1 := submitAccountGrant(t, e, 1, st.PrincipalA)
	voteApproveFor(t, e, st.PrincipalA, 1, 0)
	s := NewSnapshots()
	snap, err := s.Revoke(e, st.Admin, 20)
	if err != nil {
		t.Fatal(err)
	}
	commitsBefore := store.commits
	start := make(chan struct{})
	const racers = 8
	var wins, refusals atomic.Int32
	var wg sync.WaitGroup
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := s.ConfirmRevoke(st.Admin, snap.ID, g1.RecordHandle, snap.Challenge)
			switch {
			case err == nil && res.Revoked:
				wins.Add(1)
			case errors.Is(err, ErrSnapshotExpired):
				refusals.Add(1)
			default:
				t.Errorf("unexpected result: %+v %v", res, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || refusals.Load() != racers-1 || store.commits != commitsBefore+1 {
		t.Fatalf("wins=%d refusals=%d commits=%d", wins.Load(), refusals.Load(), store.commits-commitsBefore)
	}
}

func TestRevokeSnapshotLimitCapsItemsAndReportsTotal(t *testing.T) {
	t.Parallel()
	e, _, _, _ := engineFixture(t)
	for id := 1; id <= 4; id++ {
		submitPickupJobAs(t, e, st.PrincipalA, id)
		voteApproveFor(t, e, st.PrincipalA, id, 0)
	}
	s := NewSnapshots()
	snap, err := s.Revoke(e, st.Admin, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Items) != 2 || snap.Total != 4 {
		t.Fatalf("items=%d total=%d, want 2/4", len(snap.Items), snap.Total)
	}
	if _, err := s.Revoke(e, st.Admin, 0); err == nil {
		t.Fatal("zero limit accepted")
	}
	if _, err := s.Revoke(e, "not an operator", 5); err == nil {
		t.Fatal("invalid admin accepted")
	}
}

func TestStartupFutureDatedFlagsFutureMintedAt(t *testing.T) {
	t.Parallel()
	wall := time.Date(2026, 10, 15, 14, 0, 0, 0, time.UTC)
	now := ap.Now{Wall: wall}
	makePickupClaimed := func(mintedAhead time.Duration, held, revoked bool) ap.R1 {
		at := wall.Add(mintedAhead)
		rec := ap.R1{
			Header: ap.R1Header{
				Kind:          ap.KindCommandJob,
				CreatedAt:     wall.Add(-time.Minute),
				PickupSeconds: ap.PickupWindowSeconds,
				StepTTLs:      []int{60},
				Decision:      &ap.Decision{Status: ap.ApprovalApproved, DecidedAt: wall.Add(-10 * time.Second)},
				Mint:          &ap.MintSlot{State: ap.MintSignatures, At: &at},
				ClaimCount:    1,
			},
			Payload: &ap.R1Payload{},
		}
		if held {
			rec.Payload.Signatures = []string{"sig"}
		}
		if revoked {
			revAt := wall
			rec.Header.RevokedAt = &revAt
			rec.Payload.Signatures = nil
		}
		return rec
	}

	for name, tc := range map[string]struct {
		rec  ap.R1
		want bool
	}{
		"pickup minted_at 6s ahead, bytes held":  {makePickupClaimed(6*time.Second, true, false), true},
		"pickup minted_at 2s ahead, bytes held":  {makePickupClaimed(2*time.Second, true, false), false},
		"pickup minted_at 6s ahead, bytes gone":  {makePickupClaimed(6*time.Second, false, false), false},
		"pickup minted_at 6s ahead, revoked":     {makePickupClaimed(6*time.Second, false, true), false},
		"pickup minted_at in past, decided past": {makePickupClaimed(-2*time.Second, true, false), false},
	} {
		if got := futureDated(tc.rec, now, ap.Settings{}); got != tc.want {
			t.Errorf("%s: futureDated = %v, want %v", name, got, tc.want)
		}
	}

	// End-to-end startup count: claim a pickup record at T0+50s, then step wall
	// clock back to T0+40s so decided_at (T0) is in the past while minted_at
	// (T0+50s) is 10s ahead of startup now.Wall.
	e, clock, _, _ := engineFixture(t)
	e.config.Minter = mintFunc(func(_ context.Context, p ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
		return []string{st.Sig(p.RequestID, 1, 1)}, nil
	})
	sum := submitPickupJobAs(t, e, st.PrincipalA, 1)
	voteApproveFor(t, e, st.PrincipalA, 1, 0)
	flushKey(t, e, st.PrincipalA, 1)
	clock.Advance(50 * time.Second)
	if ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, sum)); err != nil || ans.Claim != ap.ClaimSignatures {
		t.Fatalf("claim: %+v %v", ans, err)
	}
	clock.StepWall(-10 * time.Second)
	restarted, err := New(e.config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if got := restarted.FutureDatedAtStartup(); got != 1 {
		t.Fatalf("FutureDatedAtStartup() = %d, want 1", got)
	}
}

type commitHookStore struct {
	Store
	mu     sync.Mutex
	onSave func(key string, rec ap.R1) error
}

func (s *commitHookStore) Commit(key string, rec ap.R1) error {
	s.mu.Lock()
	hook := s.onSave
	s.mu.Unlock()
	if hook != nil {
		if err := hook(key, rec); err != nil {
			return err
		}
	}
	return s.Store.Commit(key, rec)
}

func TestConfirmRevokeRetryAfterStorageFault(t *testing.T) {
	t.Parallel()
	base, clock, backing, _ := engineFixture(t)
	hookStore := &commitHookStore{Store: backing}
	cfg := base.config
	cfg.Store = hookStore
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	_ = clock

	job := submitPickupJobAs(t, e, st.PrincipalA, 1)
	voteApproveFor(t, e, st.PrincipalA, 1, 0)
	alreadyRevoked := submitPickupJobAs(t, e, st.PrincipalA, 2)
	voteApproveFor(t, e, st.PrincipalA, 2, 0)
	discardedJob := submitPickupJobAs(t, e, st.PrincipalA, 3)
	voteApproveFor(t, e, st.PrincipalA, 3, 0)

	s := NewSnapshots()
	snap, err := s.Revoke(e, st.Admin, RevokeSnapshotLimit)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Storage fault on first revoke commit leaves item unconsumed so retry revokes.
	injected := errors.New("transient storage fault")
	var faultOnce atomic.Bool
	faultOnce.Store(true)
	hookStore.mu.Lock()
	hookStore.onSave = func(_ string, _ ap.R1) error {
		if faultOnce.CompareAndSwap(true, false) {
			return injected
		}
		return nil
	}
	hookStore.mu.Unlock()

	if _, err := s.ConfirmRevoke(st.Admin, snap.ID, job.RecordHandle, snap.Challenge); !errors.Is(err, injected) {
		t.Fatalf("first ConfirmRevoke err = %v, want %v", err, injected)
	}
	rec, err := backing.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.RevokedAt != nil {
		t.Fatalf("record was revoked despite storage fault: %+v", rec.Header.RevokedAt)
	}

	// Second attempt succeeds and sets revoked_at.
	res, err := s.ConfirmRevoke(st.Admin, snap.ID, job.RecordHandle, snap.Challenge)
	if err != nil || !res.Revoked || res.NotLive || res.Kind != ap.KindCommandJob {
		t.Fatalf("retry ConfirmRevoke = %+v, %v", res, err)
	}
	rec, err = backing.Load(ap.RecordKey(st.PrincipalA, st.ID(1)))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.RevokedAt == nil {
		t.Fatal("retry ConfirmRevoke did not persist revoked_at")
	}
	// Third attempt is now consumed.
	_, err = s.ConfirmRevoke(st.Admin, snap.ID, job.RecordHandle, snap.Challenge)
	refused(t, err, RefusedItemUsed)

	// 2. Completed revoke returning not_live DOES consume the item.
	if res, err := e.RevokeRecord(alreadyRevoked.RecordHandle, st.Admin); err != nil || !res.Revoked {
		t.Fatalf("out-of-band RevokeRecord = %+v, %v", res, err)
	}
	notLiveRes, err := s.ConfirmRevoke(st.Admin, snap.ID, alreadyRevoked.RecordHandle, snap.Challenge)
	if err != nil || !notLiveRes.NotLive || notLiveRes.Revoked {
		t.Fatalf("ConfirmRevoke not_live = %+v, %v", notLiveRes, err)
	}
	_, err = s.ConfirmRevoke(st.Admin, snap.ID, alreadyRevoked.RecordHandle, snap.Challenge)
	refused(t, err, RefusedItemUsed)

	// 3. If the snapshot is discarded while revokeKey fails, ConfirmRevoke does not reopen it.
	hookStore.mu.Lock()
	hookStore.onSave = func(_ string, _ ap.R1) error {
		s.Discard(st.Admin, snap.ID)
		return injected
	}
	hookStore.mu.Unlock()
	if _, err := s.ConfirmRevoke(st.Admin, snap.ID, discardedJob.RecordHandle, snap.Challenge); !errors.Is(err, injected) {
		t.Fatalf("ConfirmRevoke during discard err = %v, want %v", err, injected)
	}
	_, err = s.ConfirmRevoke(st.Admin, snap.ID, discardedJob.RecordHandle, snap.Challenge)
	refused(t, err, RefusedUnknown)
}

func TestListLiveGrantsFirstAboveRevokeSnapshotLimit(t *testing.T) {
	t.Parallel()
	e, _, _, _ := engineFixture(t)

	// One 4 h standing grant plus 25 short 60 s pickup jobs auto-approved by it.
	grant := submitAccountGrant(t, e, 100, st.PrincipalA)
	voteApproveFor(t, e, st.PrincipalA, 100, 0)
	for id := 1; id <= 25; id++ {
		sum := submitPickupJobAs(t, e, st.PrincipalA, id, st.Write(fmt.Sprintf("touch /tmp/job-%d", id), 60))
		if sum.ApprovalStatus != ap.ApprovalApproved {
			t.Fatalf("job %d approval_status = %s, want approved", id, sum.ApprovalStatus)
		}
	}

	live, err := e.ListLive()
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 26 {
		t.Fatalf("ListLive len = %d, want 26", len(live))
	}
	if live[0].Kind != ap.KindStandingGrant || live[0].RecordHandle != grant.RecordHandle {
		t.Fatalf("live[0] = %+v, want standing grant %s first", live[0], grant.RecordHandle)
	}
	for i := 1; i < len(live); i++ {
		if live[i].Kind == ap.KindStandingGrant {
			t.Fatalf("unexpected standing grant at index %d", i)
		}
		if i > 1 && live[i].TimeLeft < live[i-1].TimeLeft {
			t.Fatalf("non-grant items out of time-left order at %d: %v < %v", i, live[i].TimeLeft, live[i-1].TimeLeft)
		}
	}

	s := NewSnapshots()
	snap, err := s.Revoke(e, st.Admin, RevokeSnapshotLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Items) != RevokeSnapshotLimit || snap.Total != 26 {
		t.Fatalf("Revoke snapshot items=%d total=%d, want %d/26", len(snap.Items), snap.Total, RevokeSnapshotLimit)
	}
	if snap.Items[0].RecordHandle != grant.RecordHandle || snap.Items[0].Kind != ap.KindStandingGrant {
		t.Fatalf("snapshot item 0 = %+v, want standing grant %s", snap.Items[0], grant.RecordHandle)
	}
	res, err := s.ConfirmRevoke(st.Admin, snap.ID, grant.RecordHandle, snap.Challenge)
	if err != nil || !res.Revoked || res.Kind != ap.KindStandingGrant {
		t.Fatalf("ConfirmRevoke grant = %+v, %v", res, err)
	}
}
