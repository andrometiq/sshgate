package approvalplan_test

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func updateStep(ttl int) st.StepSpec {
	return st.StepSpec{
		Route:   ap.RouteSignedAdmin,
		Command: "SSHGATE_UPDATE " + strings.Repeat("a", 64),
		TTL:     ttl,
		Alias:   "web-1",
	}
}

func submitPickupJob(t *testing.T, r *rig, id string, coord ap.Coordinator, specs ...st.StepSpec) string {
	t.Helper()
	d := st.JobDraft(id, coord, r.clock.Wall, specs...)
	d.MintAtPickup = true
	if ans := r.s.Submit(st.PrincipalA, d); ans.Code != "" {
		t.Fatalf("submit pickup %s: %+v", id, ans)
	}
	return ap.RecordKey(st.PrincipalA, id)
}

func transferDraft(id string, pickup bool, now time.Time) ap.ApprovalDraft {
	src := st.Route("web-1")
	dst := st.Route("db-1")
	return ap.ApprovalDraft{
		Version:                ap.DraftVersion,
		Kind:                   ap.KindTransfer,
		RequestID:              id,
		Rationale:              "Transfer secret between web-1 and db-1",
		ExecutorClaimTokenHash: ap.ClaimTokenHash(st.Token(id)),
		SubmitNotAfter:         now.Add(ap.SubmitWindowMax),
		Coordinator:            ap.CoordinatorExecutor,
		MintAtPickup:           pickup,
		Transfer: &ap.Transfer{
			Source:              ap.TransferEndpoint{Target: src, Path: "/etc/app/src.key", RegistryEntryDigest: src.Digest()},
			Destination:         ap.TransferEndpoint{Target: dst, Path: "/etc/app/dst.key", RegistryEntryDigest: dst.Digest()},
			Mode:                "0600",
			SignatureTTLSeconds: ap.MaxTransferTTLSeconds,
		},
	}
}

func submitTransfer(t *testing.T, r *rig, id string, pickup bool) (string, ap.XferDigests) {
	t.Helper()
	d := transferDraft(id, pickup, r.clock.Wall)
	srcEntry := strings.Repeat("3", 64)
	dstEntry := strings.Repeat("4", 64)
	sendCmd := "SSHGATE_XFER_SEND xfer_test_1 /etc/app/src.key box-pub"
	recvCmd := "SSHGATE_XFER_RECV xfer_test_1 /etc/app/dst.key 0600 box-pub"
	plan, err := ap.FreezeDraft(d, ap.FreezeInputs{
		RequesterPrincipal: st.PrincipalA,
		Now:                r.clock.Wall,
		Validity:           r.s.Validity,
		Transfer: &ap.TransferFreezeInputs{
			Source: ap.TransferKeySnapshot{
				HostFingerprint: d.Transfer.Source.Target.TrustedHostFingerprint,
				Label:           "src-k1",
				PublicKey:       "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISrc",
				EntryDigest:     srcEntry,
			},
			Destination: ap.TransferKeySnapshot{
				HostFingerprint: d.Transfer.Destination.Target.TrustedHostFingerprint,
				Label:           "dst-k1",
				PublicKey:       "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDst",
				EntryDigest:     dstEntry,
			},
			TransferID:  "xfer_test_1",
			SendCommand: sendCmd,
			RecvCommand: recvCmd,
		},
	})
	if err != nil {
		t.Fatalf("FreezeDraft transfer: %v", err)
	}
	cmd := ap.Submit{
		Draft:             d,
		Plan:              plan,
		ReviewSnapshot:    st.Review,
		RationaleRedacted: d.Rationale,
		RequiredApprovals: 1,
		AssistDeadline:    r.clock.Wall.Add(st.AssistTimeout),
		Allowance:         ap.LocalSkew,
	}
	key := ap.RecordKey(st.PrincipalA, id)
	in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
	rec, ans := ap.Apply(nil, cmd, r.now(), in)
	if ans.Code != "" || !ans.Changed {
		t.Fatalf("submit transfer: %+v", ans)
	}
	if err := st.CheckTransition(nil, rec, r.now()); err != nil {
		t.Fatalf("transfer transition: %v", err)
	}
	r.s.Store[key] = rec
	r.s.Reserved[key] = ap.R1Reservation(rec)
	return key, ap.XferDigests{Source: srcEntry, Destination: dstEntry}
}

func approveWithCap(t *testing.T, r *rig, key string, capSeconds int) time.Time {
	t.Helper()
	r.s.AssistArrives(key, false)
	r.s.Reconcile(key)
	if ans := r.s.TapWithCap(key, ap.VoteApprove, st.Operator, capSeconds, true); ans.Code != "" || ans.Noise {
		t.Fatalf("approveWithCap %s (cap=%d): %+v", key, capSeconds, ans)
	}
	r.s.FlushPass()
	d := r.rec(key).Header.Decision
	if d == nil || d.Status != ap.ApprovalApproved {
		t.Fatalf("approveWithCap %s: decision %+v", key, d)
	}
	return d.DecidedAt
}

// (a) A pickup record claimed 50 s after the decision has windows claim + 60,
// keeps decided_at as the audited approval time, exposes MintSpec through
// Apply, and sets SignedAt = minted_at.
func TestPickupClaim50sAfterDecision(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	id := st.ID(1)
	key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Read("df -h"), st.Write("systemctl restart app", 60))
	decidedAt := r.approve(key)

	// Unclaimed pickup record: StepWindows are zero, ClaimEnd and LastEnd are pickup_end.
	rec := r.rec(key)
	pickupEnd := time.Unix(decidedAt.Unix()+ap.PickupWindowSeconds, 0).UTC()
	if got := ap.StepWindows(rec); len(got) != 2 || !got[0].IsZero() || !got[1].IsZero() {
		t.Fatalf("unclaimed pickup StepWindows = %v, want two zero ends", got)
	}
	if end, ok := ap.ClaimEnd(rec); !ok || !end.Equal(pickupEnd) {
		t.Fatalf("unclaimed pickup ClaimEnd = (%v, %v), want %v", end, ok, pickupEnd)
	}
	if last, ok := ap.LastEnd(rec); !ok || !last.Equal(pickupEnd) {
		t.Fatalf("unclaimed pickup LastEnd = (%v, %v), want %v", last, ok, pickupEnd)
	}

	// Advance 50 s + 500 ms to confirm minted_at truncates to whole seconds.
	r.clock.Advance(50*time.Second + 500*time.Millisecond)
	claimWall := r.clock.Wall
	wantSignedAt := claimWall.Truncate(time.Second)
	wantWindow := time.Unix(wantSignedAt.Unix()+60, 0).UTC()

	// Probe Apply directly: Apply must preserve MintSpec (kills Apply-drops-MintSpec mutant).
	claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
	in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
	_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
	if !probe.MintRequired || probe.MintStale {
		t.Fatalf("probe = %+v, want MintRequired=true MintStale=false", probe)
	}
	if probe.MintSpec == nil {
		t.Fatal("MUTATION-EFFECT apply-drops-mintspec")
	}
	if !probe.MintSpec.At.Equal(wantSignedAt) || !slices.Equal(probe.MintSpec.TTLs, []int{60}) {
		t.Fatalf("probe.MintSpec = %+v, want At=%v TTLs=[60]", probe.MintSpec, wantSignedAt)
	}

	// Supplying Minted without MintSpec on a pickup record must fail closed.
	inNoSpec := in
	inNoSpec.Minted = []string{st.Sig(id, 1, 1)}
	if _, bad := ap.Apply(&rec, claimCmd, r.now(), inNoSpec); bad.Code != ap.CodeInvalidRequest || bad.Changed {
		t.Fatalf("pickup claim without MintSpec = %+v, want invalid_request", bad)
	}

	// Commit first Claim with MintSpec.
	in.Minted = []string{st.Sig(id, 1, 1)}
	in.MintSpec = probe.MintSpec
	after, ans := ap.Apply(&rec, claimCmd, r.now(), in)
	if ans.Code != "" || ans.Claim != ap.ClaimSignatures || !ans.Changed {
		t.Fatalf("first claim = %+v", ans)
	}
	if len(ans.Windows) != 2 || !ans.Windows[0].IsZero() || !ans.Windows[1].Equal(wantWindow) {
		t.Logf("ans.Windows = %v, want [zero, %v]", ans.Windows, wantWindow)
		t.Fatal("MUTATION-EFFECT pickup-window-uses-decided-at")
	}
	if err := st.CheckTransition(&rec, after, r.now()); err != nil {
		t.Fatalf("CheckTransition: %v", err)
	}
	if err := st.CheckRecordAnswer(after, ans, r.now()); err != nil {
		t.Fatalf("CheckRecordAnswer: %v", err)
	}
	if !ans.DecidedAt.Equal(decidedAt) {
		t.Fatalf("ans.DecidedAt = %v, want %v", ans.DecidedAt, decidedAt)
	}
	if !ans.SignedAt.Equal(wantSignedAt) {
		t.Fatalf("ans.SignedAt = %v, want %v", ans.SignedAt, wantSignedAt)
	}
	if ans.ValidityCap != 0 {
		t.Fatalf("ans.ValidityCap = %d, want 0", ans.ValidityCap)
	}
	if after.Header.Mint == nil || after.Header.Mint.At == nil || !after.Header.Mint.At.Equal(wantSignedAt) {
		t.Fatalf("MintSlot = %+v, want minted_at=%v", after.Header.Mint, wantSignedAt)
	}
	if end, ok := ap.ClaimEnd(after); !ok || !end.Equal(wantWindow) {
		t.Fatalf("claimed pickup ClaimEnd = (%v, %v), want %v", end, ok, wantWindow)
	}

	// Repeat Claim 10 s later keeps the same minted_at, SignedAt and Windows.
	r.clock.Advance(10 * time.Second)
	repeat, ans2 := ap.Apply(&after, claimCmd, r.now(), ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings})
	if ans2.Claim != ap.ClaimSignatures || !ans2.Changed || repeat.Header.ClaimCount != 2 {
		t.Fatalf("repeat claim = %+v count=%d", ans2, repeat.Header.ClaimCount)
	}
	if !ans2.SignedAt.Equal(wantSignedAt) || !ans2.DecidedAt.Equal(decidedAt) || !ans2.Windows[1].Equal(wantWindow) {
		t.Fatalf("repeat claim fields = %+v", ans2)
	}

	// Still held at wantWindow - 1 s, erased at wantWindow; LastEnd survives Erase and Shed.
	r.clock.Wall = wantWindow.Add(-time.Second)
	notYet, ev := ap.Clock(repeat, r.now(), r.s.Epoch)
	if len(ev) != 0 || len(notYet.Payload.Signatures) == 0 {
		t.Fatal("Clock erased pickup signatures before claim + 60")
	}
	r.clock.Wall = wantWindow
	erased, ev := ap.Clock(repeat, r.now(), r.s.Epoch)
	if len(ev) != 1 || ev[0].Kind != ap.EventErase || len(erased.Payload.Signatures) != 0 {
		t.Fatalf("Clock at wantWindow: ev=%+v sigs=%d", ev, len(erased.Payload.Signatures))
	}
	if last, ok := ap.LastEnd(ap.Shed(erased)); !ok || !last.Equal(wantWindow) {
		t.Fatalf("shed pickup LastEnd = (%v, %v), want %v", last, ok, wantWindow)
	}
}

// (b) A pickup record still unclaimed at decided_at + 60 gets Clock's
// window_closed regardless of step TTL (30 s, 60 s, or 300 s), and an
// in_process_sync pickup record remains capped at created_at + 310 s.
func TestPickupUnclaimedWindowClosedAt60s(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		step st.StepSpec
	}{
		{"write_30s", st.Write("systemctl reload app", 30)},
		{"write_60s", st.Write("systemctl restart app", 60)},
		{"update_300s", updateStep(300)},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			id := st.ID(10 + i)
			key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, tc.step)
			decidedAt := r.approve(key)
			wantEnd := time.Unix(decidedAt.Unix()+ap.PickupWindowSeconds, 0).UTC()

			if end, ok := ap.ClaimEnd(r.rec(key)); !ok || !end.Equal(wantEnd) {
				t.Logf("ClaimEnd = (%v, %v), want %v", end, ok, wantEnd)
				t.Fatal("MUTATION-EFFECT pickup-claim-end-uses-ttl")
			}

			// At +30 s (for write_30s, already past TTL) and +59 s, still open.
			for _, offset := range []time.Duration{30 * time.Second, 59 * time.Second} {
				r.clock.Wall = decidedAt.Add(offset)
				after, ev := ap.Clock(r.rec(key), r.now(), r.s.Epoch)
				if len(ev) != 0 || after.Header.Mint != nil {
					t.Fatalf("at +%s: Clock unexpectedly closed pickup window: ev=%+v mint=%+v", offset, ev, after.Header.Mint)
				}
			}

			// At decided_at + 60 s, Clock commits window_closed and Claim answers expired.
			r.clock.Wall = wantEnd
			after, ev := ap.Clock(r.rec(key), r.now(), r.s.Epoch)
			if len(ev) != 1 || ev[0].Kind != ap.EventMint || ev[0].Detail != ap.MintReasonWindowClosed {
				t.Fatalf("Clock at +60 s: ev=%+v", ev)
			}
			if after.Header.Mint == nil || after.Header.Mint.State != ap.MintError || after.Header.Mint.Reason != ap.MintReasonWindowClosed {
				t.Fatalf("Mint slot at +60 s = %+v", after.Header.Mint)
			}
			before := r.rec(key)
			if err := st.CheckTransition(&before, after, r.now()); err != nil {
				t.Fatalf("CheckTransition: %v", err)
			}
			if ans := r.claim(key, id); ans.Claim != ap.ClaimExpired {
				t.Fatalf("Claim at +60 s = %+v, want expired", ans)
			}
		})
	}

	// Sync cap applies before and after Claim on pickup records.
	t.Run("sync_cap_enforced", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(20)
		key := submitPickupJob(t, r, id, ap.CoordinatorInProcessSync, st.Write("systemctl restart app", 60))
		syncEnd := r.rec(key).Header.CreatedAt.Add(ap.SyncClaimWindow)

		// Approve at created_at + 300 s: pickup_end would be +360 s, sync caps it at +310 s.
		r.clock.Advance(300 * time.Second)
		r.approve(key)
		if end, ok := ap.ClaimEnd(r.rec(key)); !ok || !end.Equal(syncEnd) {
			t.Fatalf("unclaimed sync pickup ClaimEnd = (%v, %v), want %v", end, ok, syncEnd)
		}

		// Claim at +305 s: minted_at + 60 would be +365 s, sync still caps ClaimEnd at +310 s.
		r.clock.Advance(5 * time.Second)
		if ans := r.claim(key, id); ans.Claim != ap.ClaimSignatures {
			t.Fatalf("sync pickup claim at +305 s = %+v", ans)
		}
		if end, ok := ap.ClaimEnd(r.rec(key)); !ok || !end.Equal(syncEnd) {
			t.Fatalf("claimed sync pickup ClaimEnd = (%v, %v), want %v", end, ok, syncEnd)
		}
		// At syncEnd, Clock erases held bytes.
		r.clock.Wall = syncEnd
		erased, ev := ap.Clock(r.rec(key), r.now(), r.s.Epoch)
		if len(ev) != 1 || ev[0].Kind != ap.EventErase || len(erased.Payload.Signatures) != 0 {
			t.Fatalf("sync pickup Clock at syncEnd: ev=%+v", ev)
		}
	})
}

// (c) Legacy records (PickupSeconds == 0) behave identically to before across
// single-step writes, mixed jobs, short TTL expiry, transfers, and sync jobs.
func TestLegacyRecordsBehaveAsBefore(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name              string
		coord             ap.Coordinator
		specs             []st.StepSpec
		claimDelay        time.Duration
		wantUnclaimedTTL  int
		wantClaimedTTL    int
		wantSpecTTLs      []int
		wantSignedStepIdx int
		wantWindowForIdx  int
	}{
		{
			name:              "write_60s",
			coord:             ap.CoordinatorExecutor,
			specs:             []st.StepSpec{st.Write("w", 60)},
			claimDelay:        20 * time.Second,
			wantUnclaimedTTL:  60,
			wantClaimedTTL:    60,
			wantSpecTTLs:      []int{60},
			wantSignedStepIdx: 0,
			wantWindowForIdx:  60,
		},
		{
			name:              "mixed_read_write30_write60",
			coord:             ap.CoordinatorExecutor,
			specs:             []st.StepSpec{st.Read("df -h"), st.Write("systemctl reload app", 30), st.Write("systemctl restart app", 60)},
			claimDelay:        10 * time.Second,
			wantUnclaimedTTL:  30,
			wantClaimedTTL:    60,
			wantSpecTTLs:      []int{30, 60},
			wantSignedStepIdx: 2,
			wantWindowForIdx:  60,
		},
		{
			name:              "update_300s",
			coord:             ap.CoordinatorExecutor,
			specs:             []st.StepSpec{updateStep(300)},
			claimDelay:        10 * time.Second,
			wantUnclaimedTTL:  300,
			wantClaimedTTL:    300,
			wantSpecTTLs:      []int{300},
			wantSignedStepIdx: 0,
			wantWindowForIdx:  300,
		},
		{
			name:              "sync_write_60s",
			coord:             ap.CoordinatorInProcessSync,
			specs:             []st.StepSpec{st.Write("w", 60)},
			claimDelay:        15 * time.Second,
			wantUnclaimedTTL:  60,
			wantClaimedTTL:    60,
			wantSpecTTLs:      []int{60},
			wantSignedStepIdx: 0,
			wantWindowForIdx:  60,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			id := st.ID(30 + i)
			key := r.submit(id, tc.coord, tc.specs...)
			decidedAt := r.approve(key)
			rec := r.rec(key)
			if rec.Header.PickupSeconds != 0 {
				t.Fatalf("legacy PickupSeconds = %d, want 0", rec.Header.PickupSeconds)
			}
			// Uncapped legacy vote/decision events keep empty Detail.
			for _, e := range rec.Header.Outbox {
				if (e.Kind == ap.EventVote || e.Kind == ap.EventDecision) && e.Detail != "" {
					t.Fatalf("legacy uncapped %s event got Detail=%q", e.Kind, e.Detail)
				}
			}

			wantUnclaimed := time.Unix(decidedAt.Unix()+int64(tc.wantUnclaimedTTL), 0).UTC()
			if end, ok := ap.ClaimEnd(rec); !ok || !end.Equal(wantUnclaimed) {
				t.Fatalf("unclaimed legacy ClaimEnd = (%v, %v), want %v", end, ok, wantUnclaimed)
			}

			r.clock.Advance(tc.claimDelay)
			claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
			in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
			_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
			if !probe.MintRequired || probe.MintSpec == nil {
				t.Fatalf("legacy probe = %+v", probe)
			}
			if !probe.MintSpec.At.Equal(decidedAt) || !slices.Equal(probe.MintSpec.TTLs, tc.wantSpecTTLs) {
				t.Fatalf("legacy MintSpec = %+v, want At=%v TTLs=%v", probe.MintSpec, decidedAt, tc.wantSpecTTLs)
			}

			// Existing callers pass in.Minted with in.MintSpec == nil; that must keep working.
			in.Minted = make([]string, len(tc.wantSpecTTLs))
			for j := range in.Minted {
				in.Minted[j] = st.Sig(id, j, 1)
			}
			after, ans := ap.Apply(&rec, claimCmd, r.now(), in)
			if ans.Claim != ap.ClaimSignatures || !ans.Changed {
				t.Fatalf("legacy claim = %+v", ans)
			}
			if !ans.SignedAt.IsZero() || ans.ValidityCap != 0 || after.Header.Mint.At != nil {
				t.Fatalf("legacy claim set pickup fields: SignedAt=%v Cap=%d Mint.At=%v", ans.SignedAt, ans.ValidityCap, after.Header.Mint.At)
			}
			wantStepWin := time.Unix(decidedAt.Unix()+int64(tc.wantWindowForIdx), 0).UTC()
			if !ans.Windows[tc.wantSignedStepIdx].Equal(wantStepWin) {
				t.Fatalf("legacy window[%d] = %v, want %v", tc.wantSignedStepIdx, ans.Windows[tc.wantSignedStepIdx], wantStepWin)
			}
			wantClaimed := time.Unix(decidedAt.Unix()+int64(tc.wantClaimedTTL), 0).UTC()
			if end, ok := ap.ClaimEnd(after); !ok || !end.Equal(wantClaimed) {
				t.Fatalf("claimed legacy ClaimEnd = (%v, %v), want %v", end, ok, wantClaimed)
			}
		})
	}

	// Legacy transfer keeps decided_at base and two-leg MintSpec TTLs.
	t.Run("transfer_300s", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(39)
		key, digests := submitTransfer(t, r, id, false)
		decidedAt := r.approve(key)
		r.clock.Advance(45 * time.Second)
		rec := r.rec(key)
		claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, XferDigests: &digests}
		_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
		if !probe.MintRequired || probe.MintSpec == nil || !probe.MintSpec.At.Equal(decidedAt) || !slices.Equal(probe.MintSpec.TTLs, []int{300, 300}) {
			t.Fatalf("legacy transfer probe = %+v", probe)
		}
		in.Minted = []string{st.Sig(id, 0, 1), st.Sig(id, 1, 1)}
		after, ans := ap.Apply(&rec, claimCmd, r.now(), in)
		wantEnd := time.Unix(decidedAt.Unix()+300, 0).UTC()
		if ans.Claim != ap.ClaimSignatures || !ans.SignedAt.IsZero() || after.Header.Mint.At != nil || !ans.Windows[0].Equal(wantEnd) {
			t.Fatalf("legacy transfer claim = %+v mint=%+v", ans, after.Header.Mint)
		}
	})
}

// (d) Cap 15 on a 60 s write gives 15. Cap 120 on a mixed 60/300 job gives 60
// and 120. A cap larger than a TTL never widens. Transfer legs also take cap.
func TestValidityCapEffectiveTTLs(t *testing.T) {
	t.Parallel()
	t.Run("cap15_on_write60", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(40)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("systemctl restart app", 60))
		approveWithCap(t, r, key, 15)
		rec := r.rec(key)
		if rec.Header.Decision.ValidityCapSeconds != 15 {
			t.Fatalf("Decision.ValidityCapSeconds = %d, want 15", rec.Header.Decision.ValidityCapSeconds)
		}

		r.clock.Advance(20 * time.Second)
		claimAt := r.clock.Wall.Truncate(time.Second)
		claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
		_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
		if !probe.MintRequired || probe.MintSpec == nil || !slices.Equal(probe.MintSpec.TTLs, []int{15}) {
			t.Logf("probe = %+v, want TTLs=[15]", probe)
			t.Fatal("MUTATION-EFFECT cap-effttl-max")
		}
		in.Minted = []string{st.Sig(id, 0, 1)}
		in.MintSpec = probe.MintSpec
		after, ans := ap.Apply(&rec, claimCmd, r.now(), in)
		wantEnd := time.Unix(claimAt.Unix()+15, 0).UTC()
		if ans.Claim != ap.ClaimSignatures || ans.ValidityCap != 15 || !ans.SignedAt.Equal(claimAt) || !ans.Windows[0].Equal(wantEnd) {
			t.Fatalf("claim = %+v, want end=%v cap=15", ans, wantEnd)
		}
		if end, ok := ap.ClaimEnd(after); !ok || !end.Equal(wantEnd) {
			t.Fatalf("ClaimEnd = (%v, %v), want %v", end, ok, wantEnd)
		}
	})

	t.Run("cap30_on_mixed_20_60_command_job", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(41)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Read("df -h"), st.Write("systemctl reload app", 20), st.Write("systemctl restart app", 60))
		approveWithCap(t, r, key, 30)
		rec := r.rec(key)

		r.clock.Advance(10 * time.Second)
		claimAt := r.clock.Wall.Truncate(time.Second)
		claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
		_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
		if !probe.MintRequired || probe.MintSpec == nil || !slices.Equal(probe.MintSpec.TTLs, []int{20, 30}) {
			t.Fatalf("probe = %+v, want TTLs=[20 30]", probe)
		}
		in.Minted = []string{st.Sig(id, 1, 1), st.Sig(id, 2, 1)}
		in.MintSpec = probe.MintSpec
		after, ans := ap.Apply(&rec, claimCmd, r.now(), in)
		want20 := time.Unix(claimAt.Unix()+20, 0).UTC()
		want30 := time.Unix(claimAt.Unix()+30, 0).UTC()
		if ans.Claim != ap.ClaimSignatures || ans.ValidityCap != 30 || len(ans.Windows) != 3 ||
			!ans.Windows[0].IsZero() || !ans.Windows[1].Equal(want20) || !ans.Windows[2].Equal(want30) {
			t.Fatalf("mixed capped windows = %+v, want [zero %v %v]", ans.Windows, want20, want30)
		}
		if end, ok := ap.ClaimEnd(after); !ok || !end.Equal(want30) {
			t.Fatalf("ClaimEnd = (%v, %v), want %v", end, ok, want30)
		}
	})

	t.Run("cap120_on_mixed_60_300_step_windows_and_update300", func(t *testing.T) {
		// StepWindows / ClaimEnd directly cover a mixed 60/300 StepTTLs header
		// with cap 120 -> [60, 120] (plan validation keeps admin steps single-step).
		mintedAt := st.T0.Add(10 * time.Second)
		rec := ap.R1{
			Header: ap.R1Header{
				Kind:          ap.KindCommandJob,
				StepCount:     2,
				StepTTLs:      []int{60, 300},
				PickupSeconds: ap.PickupWindowSeconds,
				ClaimCount:    1,
				Decision: &ap.Decision{
					Status:             ap.ApprovalApproved,
					DecidedAt:          st.T0,
					ValidityCapSeconds: 120,
				},
				Mint: &ap.MintSlot{State: ap.MintSignatures, At: &mintedAt},
			},
		}
		want60 := time.Unix(mintedAt.Unix()+60, 0).UTC()
		want120 := time.Unix(mintedAt.Unix()+120, 0).UTC()
		got := ap.StepWindows(rec)
		if len(got) != 2 || !got[0].Equal(want60) || !got[1].Equal(want120) {
			t.Fatalf("StepWindows(60/300, cap=120) = %v, want [%v %v]", got, want60, want120)
		}
		if end, ok := ap.ClaimEnd(rec); !ok || !end.Equal(want120) {
			t.Fatalf("ClaimEnd(60/300, cap=120) = (%v, %v), want %v", end, ok, want120)
		}

		// Single-step 300 s update job through full Apply with cap 120 -> 120.
		r := newRig(t)
		id := st.ID(44)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, updateStep(300))
		approveWithCap(t, r, key, 120)
		uRec := r.rec(key)
		r.clock.Advance(10 * time.Second)
		claimAt := r.clock.Wall.Truncate(time.Second)
		claimCmd := ap.Claim{Token: st.Token(id), PlanHash: uRec.Header.PlanHash}
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
		_, probe := ap.Apply(&uRec, claimCmd, r.now(), in)
		if !probe.MintRequired || probe.MintSpec == nil || !slices.Equal(probe.MintSpec.TTLs, []int{120}) {
			t.Fatalf("update probe = %+v, want TTLs=[120]", probe)
		}
		in.Minted = []string{st.Sig(id, 0, 1)}
		in.MintSpec = probe.MintSpec
		_, ans := ap.Apply(&uRec, claimCmd, r.now(), in)
		wantU := time.Unix(claimAt.Unix()+120, 0).UTC()
		if ans.Claim != ap.ClaimSignatures || ans.ValidityCap != 120 || !ans.Windows[0].Equal(wantU) {
			t.Fatalf("update capped claim = %+v, want end=%v", ans, wantU)
		}
	})

	t.Run("cap120_never_widens_write60", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(42)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("w", 60))
		approveWithCap(t, r, key, 120)
		rec := r.rec(key)
		r.clock.Advance(5 * time.Second)
		claimAt := r.clock.Wall.Truncate(time.Second)
		claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings}
		_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
		if !probe.MintRequired || probe.MintSpec == nil || !slices.Equal(probe.MintSpec.TTLs, []int{60}) {
			t.Fatalf("probe = %+v, want TTLs=[60]", probe)
		}
		in.Minted = []string{st.Sig(id, 0, 1)}
		in.MintSpec = probe.MintSpec
		_, ans := ap.Apply(&rec, claimCmd, r.now(), in)
		want60 := time.Unix(claimAt.Unix()+60, 0).UTC()
		if ans.Claim != ap.ClaimSignatures || !ans.Windows[0].Equal(want60) {
			t.Fatalf("claim = %+v, want end=%v", ans, want60)
		}
	})

	t.Run("cap120_on_transfer300", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(43)
		key, digests := submitTransfer(t, r, id, true)
		approveWithCap(t, r, key, 120)
		rec := r.rec(key)
		r.clock.Advance(15 * time.Second)
		claimAt := r.clock.Wall.Truncate(time.Second)
		claimCmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, XferDigests: &digests}
		_, probe := ap.Apply(&rec, claimCmd, r.now(), in)
		if !probe.MintRequired || probe.MintSpec == nil || !slices.Equal(probe.MintSpec.TTLs, []int{120, 120}) {
			t.Fatalf("transfer probe = %+v, want TTLs=[120 120]", probe)
		}
		in.Minted = []string{st.Sig(id, 0, 1), st.Sig(id, 1, 1)}
		in.MintSpec = probe.MintSpec
		_, ans := ap.Apply(&rec, claimCmd, r.now(), in)
		want120 := time.Unix(claimAt.Unix()+120, 0).UTC()
		if ans.Claim != ap.ClaimSignatures || ans.ValidityCap != 120 || !ans.SignedAt.Equal(claimAt) || !ans.Windows[0].Equal(want120) {
			t.Fatalf("transfer capped claim = %+v, want end=%v", ans, want120)
		}
	})
}

func newHostedPickup(t *testing.T, n int) *hosted {
	t.Helper()
	now := ap.Now{Wall: st.T0}
	d := st.JobDraft(st.ID(50), ap.CoordinatorExecutor, st.T0, st.Write("w", 60))
	d.MintAtPickup = true
	cmd := st.SubmitOf(d, requester, st.T0, ap.ValidityDefault)
	cmd.RequiredApprovals, cmd.Allowance = n, ap.HostedSkew
	in := ap.Inputs{Epoch: st.Epoch(1), Settings: hostedSettings}
	rec, ans := ap.Apply(nil, cmd, now, in)
	if ans.Code != "" {
		t.Fatalf("submit hosted pickup: %+v", ans)
	}
	h := &hosted{t: t, rec: rec, now: now, in: in}
	t.Cleanup(func() {
		if err := st.CheckRecord(h.rec); err != nil {
			t.Errorf("final record: %v", err)
		}
	})
	res := st.Assist(st.T0)
	h.do(ap.AssistDone{Result: &res})
	return h
}

func (h *hosted) voteCap(operator, decision string, flags ap.VoteFlags, capSec int) ap.Answer {
	h.t.Helper()
	v := ap.View(h.rec, h.now, h.in.Epoch, h.in.Settings, false)
	tap := &ap.HostedTap{PlanHash: v.PlanHash, Revision: v.AssistRevision, Digest: h.rec.Header.Assist.Digest, Actions: ap.ActionsAt(v.AssistRevision)}
	return h.do(ap.CastVote{Operator: operator, Decision: decision, Authn: "totp", Flags: flags, ValidityCap: capSec, Hosted: tap})
}

// (e) Vote caps of 30 and 15 give 15. Caps of 30 and none give 30. Audit
// outbox events carry validity_cap_seconds=<N> iff capped, and ineligible
// self-votes do not enter the deciding minimum.
func TestValidityCapQuorumMinimum(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		cap1, cap2   int
		wantDecCap   int
		wantVote1Det string
		wantVote2Det string
		wantDecDet   string
	}{
		{"30_and_15", 30, 15, 15, "validity_cap_seconds=30", "validity_cap_seconds=15", "validity_cap_seconds=15"},
		{"15_and_30", 15, 30, 15, "validity_cap_seconds=15", "validity_cap_seconds=30", "validity_cap_seconds=15"},
		{"30_and_none", 30, 0, 30, "validity_cap_seconds=30", "", "validity_cap_seconds=30"},
		{"none_and_30", 0, 30, 30, "", "validity_cap_seconds=30", "validity_cap_seconds=30"},
		{"none_and_none", 0, 0, 0, "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHostedPickup(t, 2)
			if ans := h.voteCap("alice", ap.VoteApprove, ap.VoteFlags{}, tc.cap1); ans.Code != "" || ans.Noise {
				t.Fatalf("vote1: %+v", ans)
			}
			if ans := h.voteCap("bob", ap.VoteApprove, ap.VoteFlags{}, tc.cap2); ans.Code != "" || ans.Noise {
				t.Fatalf("vote2: %+v", ans)
			}
			d := h.rec.Header.Decision
			if d == nil || d.Status != ap.ApprovalApproved || d.ValidityCapSeconds != tc.wantDecCap {
				t.Logf("decision = %+v, want ValidityCapSeconds=%d", d, tc.wantDecCap)
				t.Fatal("MUTATION-EFFECT cap-quorum-max")
			}
			var voteDetails []string
			var decDetail string
			for _, e := range h.rec.Header.Outbox {
				switch e.Kind {
				case ap.EventVote:
					voteDetails = append(voteDetails, e.Detail)
				case ap.EventDecision:
					decDetail = e.Detail
				}
			}
			if !slices.Equal(voteDetails, []string{tc.wantVote1Det, tc.wantVote2Det}) {
				t.Fatalf("vote event Details = %q, want [%q %q]", voteDetails, tc.wantVote1Det, tc.wantVote2Det)
			}
			if decDetail != tc.wantDecDet {
				t.Fatalf("decision event Detail = %q, want %q", decDetail, tc.wantDecDet)
			}
		})
	}

	t.Run("ineligible_self_vote_excluded_from_minimum", func(t *testing.T) {
		h := newHostedPickup(t, 2)
		h.voteCap(requester, ap.VoteApprove, ap.VoteFlags{}, 15)
		h.voteCap("alice", ap.VoteApprove, ap.VoteFlags{}, 30)
		h.voteCap("bob", ap.VoteApprove, ap.VoteFlags{}, 0)
		d := h.rec.Header.Decision
		if d == nil || d.Status != ap.ApprovalApproved || d.DecidedBy != "alice,bob" || d.ValidityCapSeconds != 30 {
			t.Fatalf("decision = %+v, want decided_by=alice,bob cap=30", d)
		}
	})
}

// (f) A capped Deny, a non-preset cap, and a cap on a legacy execution record
// each answer invalid_request without mutating the record.
func TestValidityCapInvalidRequest(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		setup    func(t *testing.T, r *rig) string
		decision string
		capSec   int
	}{
		{
			name: "capped_deny_pickup_job",
			setup: func(t *testing.T, r *rig) string {
				return submitPickupJob(t, r, st.ID(60), ap.CoordinatorExecutor, st.Write("w", 60))
			},
			decision: ap.VoteDeny,
			capSec:   15,
		},
		{
			name: "capped_deny_grant",
			setup: func(t *testing.T, r *rig) string {
				if ans := r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(61), "web-1", 4*time.Hour, r.clock.Wall)); ans.Code != "" {
					t.Fatalf("submit grant: %+v", ans)
				}
				return ap.RecordKey(st.PrincipalA, st.ID(61))
			},
			decision: ap.VoteDeny,
			capSec:   900,
		},
		{
			name: "non_preset_cap_exec_45",
			setup: func(t *testing.T, r *rig) string {
				return submitPickupJob(t, r, st.ID(62), ap.CoordinatorExecutor, st.Write("w", 60))
			},
			decision: ap.VoteApprove,
			capSec:   45,
		},
		{
			name: "negative_cap_exec",
			setup: func(t *testing.T, r *rig) string {
				return submitPickupJob(t, r, st.ID(63), ap.CoordinatorExecutor, st.Write("w", 60))
			},
			decision: ap.VoteApprove,
			capSec:   -15,
		},
		{
			name: "grant_preset_on_exec",
			setup: func(t *testing.T, r *rig) string {
				return submitPickupJob(t, r, st.ID(64), ap.CoordinatorExecutor, st.Write("w", 60))
			},
			decision: ap.VoteApprove,
			capSec:   900,
		},
		{
			name: "exec_preset_on_grant",
			setup: func(t *testing.T, r *rig) string {
				if ans := r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(65), "web-1", 4*time.Hour, r.clock.Wall)); ans.Code != "" {
					t.Fatalf("submit grant: %+v", ans)
				}
				return ap.RecordKey(st.PrincipalA, st.ID(65))
			},
			decision: ap.VoteApprove,
			capSec:   15,
		},
		{
			name: "cap_on_legacy_command_job",
			setup: func(t *testing.T, r *rig) string {
				return r.submit(st.ID(66), ap.CoordinatorExecutor, st.Write("w", 60))
			},
			decision: ap.VoteApprove,
			capSec:   15,
		},
		{
			name: "cap_on_legacy_transfer",
			setup: func(t *testing.T, r *rig) string {
				k, _ := submitTransfer(t, r, st.ID(67), false)
				return k
			},
			decision: ap.VoteApprove,
			capSec:   120,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			key := tc.setup(t, r)
			r.s.AssistArrives(key, false)
			r.s.Reconcile(key)
			beforeSeq := r.rec(key).Header.OutboxSeq
			ans := r.s.TapWithCap(key, tc.decision, st.Operator, tc.capSec, true)
			if ans.Code != ap.CodeInvalidRequest || ans.Changed || ans.Noise {
				t.Fatalf("ans = %+v, want CodeInvalidRequest Changed=false Noise=false", ans)
			}
			rec := r.rec(key)
			if len(rec.Header.Votes) != 0 || rec.Header.Decision != nil || rec.Header.OutboxSeq != beforeSeq {
				t.Fatalf("refused capped vote mutated record: votes=%d decision=%v seq=%d/%d",
					len(rec.Header.Votes), rec.Header.Decision, rec.Header.OutboxSeq, beforeSeq)
			}
		})
	}
}

// (g) A 4 h grant with a 1 h cap is not live at +1 h, in both GrantLive and
// the Held deadline (and never widens when cap > duration).
func TestGrantValidityCapLivenessAndHeld(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	id := st.ID(70)
	if ans := r.s.Submit(st.PrincipalA, st.GrantDraft(id, "web-1", 4*time.Hour, r.clock.Wall)); ans.Code != "" {
		t.Fatalf("submit grant: %+v", ans)
	}
	key := ap.RecordKey(st.PrincipalA, id)
	decidedAt := approveWithCap(t, r, key, 3600)
	rec := r.rec(key)
	wantExpiry := decidedAt.Add(time.Hour)

	if rec.Header.Decision.ValidityCapSeconds != 3600 {
		t.Fatalf("Decision.ValidityCapSeconds = %d, want 3600", rec.Header.Decision.ValidityCapSeconds)
	}
	if got := ap.GrantExpiresAt(rec.Header); !got.Equal(wantExpiry) {
		t.Logf("GrantExpiresAt = %v, want %v", got, wantExpiry)
		t.Fatal("MUTATION-EFFECT grant-expires-ignores-cap")
	}
	if sum := r.view(key); sum.GrantExpiresAt == nil || !sum.GrantExpiresAt.Equal(wantExpiry) {
		t.Fatalf("View.GrantExpiresAt = %v, want %v", sum.GrantExpiresAt, wantExpiry)
	}

	// GrantLive is true just before +1 h and false at +1 h.
	if !ap.GrantLive(rec, ap.Now{Wall: decidedAt.Add(59*time.Minute + 59*time.Second)}, r.s.Epoch, true) {
		t.Fatal("capped grant should be live at +59m59s")
	}
	if ap.GrantLive(rec, ap.Now{Wall: wantExpiry}, r.s.Epoch, true) {
		t.Fatal("4 h grant with 1 h cap must not be live at +1 h")
	}

	// Held deadline from AcquireGrant ends at +1 h on both wall and elapsed clocks.
	acqNow := ap.Now{Wall: decidedAt, Elapsed: time.Hour}
	held := ap.AcquireGrant(rec, acqNow)
	if !held.WallEnd.Equal(wantExpiry) {
		t.Fatalf("Held.WallEnd = %v, want %v", held.WallEnd, wantExpiry)
	}
	if held.ElapsedEnd != acqNow.Elapsed+time.Hour {
		t.Fatalf("Held.ElapsedEnd = %v, want %v", held.ElapsedEnd, acqNow.Elapsed+time.Hour)
	}
	if held.Passed(ap.Now{Wall: decidedAt.Add(59 * time.Minute), Elapsed: acqNow.Elapsed + 59*time.Minute}) {
		t.Fatal("Held passed before +1 h")
	}
	if !held.Passed(ap.Now{Wall: wantExpiry, Elapsed: acqNow.Elapsed + 30*time.Minute}) {
		t.Fatal("Held did not pass on wall clock at +1 h")
	}
	if !held.Passed(ap.Now{Wall: decidedAt.Add(30 * time.Minute), Elapsed: acqNow.Elapsed + time.Hour}) {
		t.Fatal("Held did not pass on elapsed clock at +1 h")
	}

	// Even when wall trails behind at acquisition, AcquireGrant's nominal is the
	// effective capped duration (1 h), not the uncapped 4 h duration.
	trailing := ap.AcquireGrant(rec, ap.Now{Wall: decidedAt.Add(-2 * time.Hour), Elapsed: time.Hour})
	if trailing.ElapsedEnd != time.Hour+time.Hour {
		t.Fatalf("trailing AcquireGrant ElapsedEnd = %v, want %v", trailing.ElapsedEnd, 2*time.Hour)
	}

	// Signer projection also stops covering writes at +1 h.
	if !r.covered(71, st.PrincipalA) {
		t.Fatal("capped grant should cover writes while live")
	}
	r.clock.Advance(time.Hour)
	if r.covered(72, st.PrincipalA) {
		t.Fatal("capped grant still covered a write at +1 h")
	}

	// Cap > duration never widens: 30 min grant with 1 h cap expires at +30 min.
	r2 := newRig(t)
	id2 := st.ID(73)
	if ans := r2.s.Submit(st.PrincipalA, st.GrantDraft(id2, "web-1", 30*time.Minute, r2.clock.Wall)); ans.Code != "" {
		t.Fatalf("submit 30m grant: %+v", ans)
	}
	key2 := ap.RecordKey(st.PrincipalA, id2)
	d2 := approveWithCap(t, r2, key2, 3600)
	if got := ap.GrantExpiresAt(r2.rec(key2).Header); !got.Equal(d2.Add(30 * time.Minute)) {
		t.Fatalf("cap > duration widened grant expiry: got %v, want %v", got, d2.Add(30*time.Minute))
	}
}

// (h) A pre-mint spec 6 s old gives MintRequired{Stale}; one 4 s old is
// accepted. Also verifies the upper (+ReleaseSkew) and < claim_end boundaries.
func TestPickupPreMintAcceptanceBand(t *testing.T) {
	t.Parallel()
	newApprovedPickup := func(t *testing.T, id string) (*rig, ap.R1, time.Time) {
		t.Helper()
		r := newRig(t)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("systemctl restart app", 60))
		decidedAt := r.approve(key)
		return r, r.rec(key), decidedAt
	}

	// 6 s old -> MintRequired + MintStale, record unchanged, fresh MintSpec returned.
	t.Run("6s_old_stale", func(t *testing.T) {
		r, rec, _ := newApprovedPickup(t, st.ID(80))
		r.clock.Advance(30 * time.Second)
		now := r.now()
		cmd := ap.Claim{Token: st.Token(st.ID(80)), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{
			Epoch:    r.s.Epoch,
			Settings: r.s.Settings,
			Minted:   []string{st.Sig(st.ID(80), 0, 1)},
			MintSpec: &ap.MintSpec{At: now.Wall.Truncate(time.Second).Add(-6 * time.Second), TTLs: []int{60}},
		}
		after, ans := ap.Apply(&rec, cmd, now, in)
		if !ans.MintRequired || !ans.MintStale || ans.Changed || ans.Code != "" {
			t.Logf("6 s old pre-mint = %+v, want MintRequired=true MintStale=true Changed=false", ans)
			t.Fatal("MUTATION-EFFECT premint-lag-bound-dropped")
		}
		if ans.MintSpec == nil || !ans.MintSpec.At.Equal(now.Wall.Truncate(time.Second)) {
			t.Fatalf("fresh MintSpec = %+v, want At=%v", ans.MintSpec, now.Wall.Truncate(time.Second))
		}
		if after.Header.Mint != nil {
			t.Fatalf("stale pre-mint mutated Mint slot: %+v", after.Header.Mint)
		}
	})

	// 4 s old (and exact 5 s boundary) -> accepted, MintSlot.At == spec.At.
	for _, lag := range []time.Duration{4 * time.Second, ap.MaxPreMintLag} {
		t.Run(fmt.Sprintf("%ds_old_accepted", int(lag/time.Second)), func(t *testing.T) {
			id := st.ID(81)
			r, rec, _ := newApprovedPickup(t, id)
			r.clock.Advance(30 * time.Second)
			now := r.now()
			specAt := now.Wall.Truncate(time.Second).Add(-lag)
			cmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
			in := ap.Inputs{
				Epoch:    r.s.Epoch,
				Settings: r.s.Settings,
				Minted:   []string{st.Sig(id, 0, 1)},
				MintSpec: &ap.MintSpec{At: specAt, TTLs: []int{60}},
			}
			after, ans := ap.Apply(&rec, cmd, now, in)
			if ans.Claim != ap.ClaimSignatures || ans.MintRequired || ans.MintStale || !ans.Changed {
				t.Fatalf("lag %s: ans = %+v", lag, ans)
			}
			if !ans.SignedAt.Equal(specAt) || after.Header.Mint.At == nil || !after.Header.Mint.At.Equal(specAt) {
				t.Fatalf("lag %s: SignedAt=%v Mint.At=%v, want %v", lag, ans.SignedAt, after.Header.Mint.At, specAt)
			}
			if wantWin := time.Unix(specAt.Unix()+60, 0).UTC(); !ans.Windows[0].Equal(wantWin) {
				t.Fatalf("lag %s: window=%v, want %v", lag, ans.Windows[0], wantWin)
			}
		})
	}

	// 6 s ahead (> +ReleaseSkew) -> stale; 5 s ahead (<= +ReleaseSkew, < claim_end) -> accepted.
	t.Run("future_skew_bounds", func(t *testing.T) {
		id := st.ID(82)
		r, rec, _ := newApprovedPickup(t, id)
		r.clock.Advance(30 * time.Second)
		now := r.now()
		cmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}

		inTooFar := ap.Inputs{
			Epoch: r.s.Epoch, Settings: r.s.Settings,
			Minted:   []string{st.Sig(id, 0, 1)},
			MintSpec: &ap.MintSpec{At: now.Wall.Truncate(time.Second).Add(6 * time.Second), TTLs: []int{60}},
		}
		if _, ans := ap.Apply(&rec, cmd, now, inTooFar); !ans.MintRequired || !ans.MintStale || ans.Changed {
			t.Fatalf("+6 s pre-mint = %+v, want stale", ans)
		}

		specOK := now.Wall.Truncate(time.Second).Add(ap.ReleaseSkew)
		inOK := inTooFar
		inOK.MintSpec = &ap.MintSpec{At: specOK, TTLs: []int{60}}
		if _, ans := ap.Apply(&rec, cmd, now, inOK); ans.Claim != ap.ClaimSignatures || !ans.SignedAt.Equal(specOK) {
			t.Fatalf("+5 s pre-mint = %+v, want accepted at %v", ans, specOK)
		}
	})

	// spec.At >= claim_end (even when within +ReleaseSkew of now) -> stale.
	t.Run("at_or_past_claim_end_stale", func(t *testing.T) {
		id := st.ID(83)
		r, rec, decidedAt := newApprovedPickup(t, id)
		claimEnd := time.Unix(decidedAt.Unix()+ap.PickupWindowSeconds, 0).UTC()
		r.clock.Wall = claimEnd.Add(-2 * time.Second)
		now := r.now()
		cmd := ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}
		in := ap.Inputs{
			Epoch: r.s.Epoch, Settings: r.s.Settings,
			Minted:   []string{st.Sig(id, 0, 1)},
			MintSpec: &ap.MintSpec{At: claimEnd, TTLs: []int{60}},
		}
		if _, ans := ap.Apply(&rec, cmd, now, in); !ans.MintRequired || !ans.MintStale || ans.Changed {
			t.Fatalf("spec.At == claim_end = %+v, want stale", ans)
		}
		// One second before claim_end is accepted.
		in.MintSpec = &ap.MintSpec{At: claimEnd.Add(-time.Second), TTLs: []int{60}}
		if _, ans := ap.Apply(&rec, cmd, now, in); ans.Claim != ap.ClaimSignatures {
			t.Fatalf("spec.At == claim_end-1s = %+v, want signatures", ans)
		}
	})
}

// (i) A repeat Claim on a pickup record with minted_at more than 5 s ahead of
// now commits Erase and answers expired, even when decided_at is in the past.
func TestPickupRepeatClaimFutureMintedAt(t *testing.T) {
	t.Parallel()
	t.Run("repeat_claim_future_minted_at", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(90)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("systemctl restart app", 60))
		decidedAt := r.approve(key)

		// First Claim 30 s after approval: decided_at = T0, minted_at = T0 + 30 s.
		r.clock.Advance(30 * time.Second)
		first := r.claim(key, id)
		mintedAt := decidedAt.Add(30 * time.Second).Truncate(time.Second)
		if first.Claim != ap.ClaimSignatures || !first.SignedAt.Equal(mintedAt) {
			t.Fatalf("first claim = %+v, want SignedAt=%v", first, mintedAt)
		}

		// Step wall back 4 s (minted_at <= now + 5 s): repeat Claim succeeds.
		r.clock.StepWall(-4 * time.Second)
		if ans := r.claim(key, id); ans.Claim != ap.ClaimSignatures || r.rec(key).Header.ClaimCount != 2 {
			t.Fatalf("repeat claim at -4 s = %+v", ans)
		}

		// Step wall back another 2 s (now = T0 + 24 s):
		// decided_at (T0) is well behind now + 5 s (T0 + 29 s),
		// while minted_at (T0 + 30 s) > now + 5 s (T0 + 29 s).
		// Repeat Claim must erase signatures and answer expired (kills reads-DecidedAt mutant).
		r.clock.StepWall(-2 * time.Second)
		seqBefore := r.rec(key).Header.OutboxSeq
		ans := r.claim(key, id)
		if ans.Claim != ap.ClaimExpired || !ans.Changed {
			t.Logf("repeat claim with minted_at > now+5s: ans=%+v, want ClaimExpired Changed=true", ans)
			t.Fatal("MUTATION-EFFECT repeat-claim-reads-decided-at")
		}
		rec := r.rec(key)
		if len(rec.Payload.Signatures) != 0 {
			t.Fatal("repeat claim did not erase signature bytes")
		}
		if got := eventKinds(rec, seqBefore); !slices.Contains(got, ap.EventErase) {
			t.Fatalf("events after repeat claim = %v, want %s", got, ap.EventErase)
		}
		// A later Claim stays expired.
		if again := r.claim(key, id); again.Claim != ap.ClaimExpired {
			t.Fatalf("claim after erase = %+v, want expired", again)
		}
	})

	// First Claim on a pickup record still checks decided_at <= now + 5 s (rule 3.2).
	t.Run("first_claim_still_checks_decided_at", func(t *testing.T) {
		r2 := newRig(t)
		id2 := st.ID(91)
		k2 := submitPickupJob(t, r2, id2, ap.CoordinatorExecutor, st.Write("w", 60))
		r2.approve(k2)
		r2.clock.StepWall(-6 * time.Second)
		ans := r2.claim(k2, id2)
		if ans.Claim != ap.ClaimMaterializationError || ans.Reason != ap.MintReasonClockSkew {
			t.Fatalf("first claim with decided_at > now+5s = %+v, want clock_skew", ans)
		}
	})
}

func newPickupJob(t *testing.T, policy ap.StopPolicy, specs ...st.StepSpec) *jobRig {
	t.Helper()
	d := st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, specs...)
	d.CommandJob.StopPolicy = policy
	d.MintAtPickup = true
	hash, err := ap.DraftHash(d)
	if err != nil {
		t.Fatal(err)
	}
	tok := st.Token(st.ID(1))
	job := ap.R2{
		Version: ap.R2Version, RequestID: d.RequestID, InputHash: hash, Draft: d, DraftHash: hash, CreatedAt: st.T0,
		Reservation: int64(ap.R2Reservation(d, ap.MaxJobOutputBytes)), ClaimToken: hex.EncodeToString(tok[:]),
		Steps: make([]ap.JobStep, len(specs)),
	}
	for i := range job.Steps {
		job.Steps[i].Ordinal = i + 1
	}
	return &jobRig{t: t, job: job, now: ap.Now{Wall: st.T0, Elapsed: time.Hour}, ep: epoch1}
}

// (k) JobNext's Held nominal is effTTL (15 for a 15 s cap on a 60 s write,
// and [20, 30] for a 30 s cap on a mixed 20/60 job, plus 15 on a 300 s
// transfer), preventing a trailing client wall clock from stretching
// ElapsedEnd past the cap (R-4).
func TestJobNextHeldNominalCapped(t *testing.T) {
	t.Parallel()
	t.Run("write60_cap15_trailing_clock", func(t *testing.T) {
		j := newPickupJob(t, ap.StopClassDefaultWritesOnly, st.Write("systemctl restart app", 60))
		j.approve()

		act := j.next()
		if act.Kind != ap.JobActClaim {
			t.Fatalf("act = %+v, want claim", act)
		}
		// Signer clock is 30 s ahead of client's wall clock: end - SentAt.Wall = 45 s.
		// With nominal = effTTL = 15 s, ElapsedEnd must be capped at SentAt.Elapsed + 15 s.
		signedAt := j.now.Wall.Add(30 * time.Second)
		end := time.Unix(signedAt.Unix()+15, 0).UTC()
		j.answer(act, ap.SignerAnswer{
			Claim:       ap.ClaimSignatures,
			DecidedAt:   j.now.Wall,
			Windows:     []time.Time{end},
			ValidityCap: 15,
			SentAt:      j.now,
		})
		held, ok := j.mem.Held[1]
		if !ok {
			t.Fatal("step 1 held deadline not acquired")
		}
		if !held.WallEnd.Equal(end) {
			t.Fatalf("Held.WallEnd = %v, want %v", held.WallEnd, end)
		}
		wantElapsed := j.now.Elapsed + 15*time.Second
		if held.ElapsedEnd != wantElapsed {
			t.Logf("Held.ElapsedEnd = %v, want %v (nominal 15 s, not uncapped 60 s)", held.ElapsedEnd, wantElapsed)
			t.Fatal("MUTATION-EFFECT stepttl-ignores-cap")
		}
		// K16 margin (2 s) fails at +13 s elapsed even though WallEnd is still 32 s away.
		if !j.mem.Guard(j.job, 1, ap.Now{Wall: j.now.Wall.Add(12 * time.Second), Elapsed: j.now.Elapsed + 12*time.Second}) {
			t.Fatal("K16 failed too early at +12 s")
		}
		if j.mem.Guard(j.job, 1, ap.Now{Wall: j.now.Wall.Add(13 * time.Second), Elapsed: j.now.Elapsed + 13*time.Second}) {
			t.Fatal("K16 passed at +13 s elapsed on a 15 s capped nominal")
		}
	})

	t.Run("mixed_20_60_cap30_trailing_clock", func(t *testing.T) {
		j := newPickupJob(t, ap.StopClassDefaultWritesOnly, st.Read("df -h"), st.Write("systemctl reload app", 20), st.Write("systemctl restart app", 60))
		j.approve()
		act := j.next()
		if act.Kind != ap.JobActClaim {
			t.Fatalf("act = %+v, want claim", act)
		}
		signedAt := j.now.Wall.Add(100 * time.Second)
		win20 := time.Unix(signedAt.Unix()+20, 0).UTC()
		win30 := time.Unix(signedAt.Unix()+30, 0).UTC()
		j.answer(act, ap.SignerAnswer{
			Claim:       ap.ClaimSignatures,
			DecidedAt:   j.now.Wall,
			Windows:     []time.Time{{}, win20, win30},
			ValidityCap: 30,
			SentAt:      j.now,
		})
		if got := j.mem.Held[2].ElapsedEnd; got != j.now.Elapsed+20*time.Second {
			t.Fatalf("step 2 ElapsedEnd = %v, want +20 s", got-j.now.Elapsed)
		}
		if got := j.mem.Held[3].ElapsedEnd; got != j.now.Elapsed+30*time.Second {
			t.Fatalf("step 3 ElapsedEnd = %v, want +30 s", got-j.now.Elapsed)
		}
	})

	t.Run("transfer_300_cap15_trailing_clock", func(t *testing.T) {
		d := transferDraft(st.ID(95), true, st.T0)
		hash, err := ap.DraftHash(d)
		if err != nil {
			t.Fatal(err)
		}
		tok := st.Token(d.RequestID)
		job := ap.R2{
			Version: ap.R2Version, RequestID: d.RequestID, InputHash: hash, Draft: d, DraftHash: hash,
			CreatedAt: st.T0, Reservation: int64(ap.R2Reservation(d, ap.MaxJobOutputBytes)),
			ClaimToken: hex.EncodeToString(tok[:]), Steps: []ap.JobStep{{Ordinal: 1}},
		}
		now := ap.Now{Wall: st.T0, Elapsed: time.Hour}
		mem := ap.JobMemory{Approved: true}
		signedAt := st.T0.Add(30 * time.Second)
		end := time.Unix(signedAt.Unix()+15, 0).UTC()
		cmd, mem := ap.JobOnAnswer(job, mem, ap.JobAction{Kind: ap.JobActClaim, Step: 1, Signed: true}, ap.SignerAnswer{
			Claim: ap.ClaimSignatures, DecidedAt: st.T0, Windows: []time.Time{end}, ValidityCap: 15, SentAt: now,
		})
		if cmd != nil {
			t.Fatalf("unexpected cmd: %+v", cmd)
		}
		if got := mem.Held[1].ElapsedEnd; got != now.Elapsed+15*time.Second {
			t.Fatalf("transfer Held.ElapsedEnd = %v, want +15 s", got-now.Elapsed)
		}
	})

	t.Run("non_preset_cap_refused_as_signer_incompatible", func(t *testing.T) {
		j := newPickupJob(t, ap.StopClassDefaultWritesOnly, st.Write("w", 60))
		j.approve()
		act := j.next()
		j.answer(act, ap.SignerAnswer{
			Claim: ap.ClaimSignatures, DecidedAt: j.now.Wall,
			Windows: []time.Time{j.now.Wall.Add(45 * time.Second)}, ValidityCap: 45, SentAt: j.now,
		})
		if j.job.Outcome == nil || j.job.Outcome.Kind != ap.OutcomeJobError || j.job.Outcome.Code != ap.CodeSignerIncompatible {
			t.Fatalf("non-preset cap outcome = %+v, want error{signer_incompatible}", j.job.Outcome)
		}
	})
}
