package jobplan

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// TestRunnerHoldWindowsWithCap_AcquiresEffTTLNominal proves Runner.HoldWindowsWithCap
// passes effTTL = EffectiveTTL(step.SignatureTTLSeconds, cap) as the Held nominal
// to approvalplan.Acquire (v0.4 SLC-5, SLC-7). When the client's wall clock trails
// the signer's wall clock, an uncapped nominal would allow the runner to hold a
// capped signature past its effective TTL (R-4).
func TestRunnerHoldWindowsWithCap_AcquiresEffTTLNominal(t *testing.T) {
	t.Parallel()
	options, target := draftFixture()
	draft, err := BuildRun(options, target, "systemctl restart app", false)
	if err != nil {
		t.Fatal(err)
	}
	draft.MintAtPickup = true

	// Client wall clock trails signer wall clock by 30 s.
	clientStart := target.AddedAt
	signedAt := clientStart.Add(30 * time.Second)
	clock := elapsedtest.NewFake(clientStart)
	reg := registryFunc(func(string) (approvalplan.RouteSnapshot, string, error) { return target, target.Digest(), nil })
	var execs int
	transport := guardTransport(func(io.Writer, io.Writer) (int, error) {
		execs++
		return 0, nil
	})
	r, err := NewRunner(draft, transport, reg, clock, 0)
	if err != nil {
		t.Fatal(err)
	}
	sentAt := approvalplan.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}
	windowEnd := signedAt.Add(15 * time.Second) // clientStart + 45 s
	if err := r.HoldWindowsWithCap(sentAt, []time.Time{windowEnd}, 15); err != nil {
		t.Fatalf("HoldWindowsWithCap(cap=15): %v", err)
	}
	h := r.held[1]
	if !h.WallEnd.Equal(windowEnd) {
		t.Fatalf("held.WallEnd = %v; want %v", h.WallEnd, windowEnd)
	}
	// Crucial R-4 assertion: ElapsedEnd is clamped to nominal effTTL (15 s),
	// NOT wallEnd - sentAt.Wall (45 s).
	wantElapsed := sentAt.Elapsed + 15*time.Second
	if h.ElapsedEnd != wantElapsed {
		t.Logf("held.ElapsedEnd = %v; want %v (nominal effTTL 15 s, not uncapped 45 s)", h.ElapsedEnd, wantElapsed)
		t.Fatal("MUTATION-EFFECT runner-acquire-uncapped-ttl")
	}

	// Repeat HoldWindowsWithCap must not renew an already-acquired window.
	laterSent := approvalplan.Now{Wall: clock.Wall().Add(5 * time.Second), Elapsed: clock.Elapsed() + 5*time.Second}
	if err := r.HoldWindowsWithCap(laterSent, []time.Time{windowEnd.Add(time.Minute)}, 15); err != nil {
		t.Fatalf("repeat HoldWindowsWithCap: %v", err)
	}
	if r.held[1] != h {
		t.Fatalf("repeat HoldWindowsWithCap mutated held window: %+v -> %+v", h, r.held[1])
	}

	// Advance 14 s: wall is still 31 s before windowEnd, so wall check passes,
	// but elapsed (14 s + 2 s K16 margin >= 15 s) MUST fail K16 with 0 execs.
	clock.Advance(14 * time.Second)
	res, err := r.Run(context.Background(), []Dispatch{{WireCommand: "SSHGATE_SIG:c2ln:cGF5bG9hZA systemctl restart app"}}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	assertRun(t, res, []approvalplan.StepStatus{approvalplan.StepExpiredUnexecuted})
	if execs != 0 {
		t.Fatalf("execs = %d; want 0 after elapsed cap expired", execs)
	}
}

// TestRunnerHoldWindowsWithCap_MixedTTLsAndNeverWidens checks that a cap applies
// per step as min(TTL_k, cap) and never widens a shorter step TTL.
func TestRunnerHoldWindowsWithCap_MixedTTLsAndNeverWidens(t *testing.T) {
	t.Parallel()
	options, target := draftFixture()
	draft, err := BuildBatch(options, target, []string{"touch /tmp/a", "cat /tmp/a", "touch /tmp/b"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	draft.MintAtPickup = true
	draft.CommandJob.Steps[0].SignatureTTLSeconds = 20
	draft.CommandJob.Steps[2].SignatureTTLSeconds = 60

	clientStart := target.AddedAt
	signedAt := clientStart.Add(100 * time.Second)
	clock := elapsedtest.NewFake(clientStart)
	reg := registryFunc(func(string) (approvalplan.RouteSnapshot, string, error) { return target, target.Digest(), nil })
	r, err := NewRunner(draft, guardTransport(func(io.Writer, io.Writer) (int, error) { return 0, nil }), reg, clock, 0)
	if err != nil {
		t.Fatal(err)
	}
	sentAt := approvalplan.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}
	windows := []time.Time{signedAt.Add(20 * time.Second), {}, signedAt.Add(30 * time.Second)}
	if err := r.HoldWindowsWithCap(sentAt, windows, 30); err != nil {
		t.Fatalf("HoldWindowsWithCap(cap=30): %v", err)
	}
	if r.held[1].ElapsedEnd != sentAt.Elapsed+20*time.Second {
		t.Fatalf("step 1 ElapsedEnd = %v; want %v (min(20, 30))", r.held[1].ElapsedEnd, sentAt.Elapsed+20*time.Second)
	}
	if r.held[3].ElapsedEnd != sentAt.Elapsed+30*time.Second {
		t.Fatalf("step 3 ElapsedEnd = %v; want %v (min(60, 30))", r.held[3].ElapsedEnd, sentAt.Elapsed+30*time.Second)
	}

	// Cap 120 on a 60 s write must not widen past 60 s.
	single, err := BuildRun(options, target, "touch /tmp/c", false)
	if err != nil {
		t.Fatal(err)
	}
	single.MintAtPickup = true
	r2, err := NewRunner(single, guardTransport(func(io.Writer, io.Writer) (int, error) { return 0, nil }), reg, clock, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.HoldWindowsWithCap(sentAt, []time.Time{signedAt.Add(60 * time.Second)}, 120); err != nil {
		t.Fatalf("HoldWindowsWithCap(cap=120): %v", err)
	}
	if r2.held[1].ElapsedEnd != sentAt.Elapsed+60*time.Second {
		t.Fatalf("single ElapsedEnd = %v; want %v (never widens 60 to 120)", r2.held[1].ElapsedEnd, sentAt.Elapsed+60*time.Second)
	}
}

// TestRunnerHoldWindowsWithCap_ValidationRefusesInvalidCaps confirms caps are
// accepted only on pickup drafts and only from approvalplan.ValidityCapPresetsExec.
func TestRunnerHoldWindowsWithCap_ValidationRefusesInvalidCaps(t *testing.T) {
	t.Parallel()
	options, target := draftFixture()
	clock := elapsedtest.NewFake(target.AddedAt)
	reg := registryFunc(func(string) (approvalplan.RouteSnapshot, string, error) { return target, target.Digest(), nil })
	transport := guardTransport(func(io.Writer, io.Writer) (int, error) { return 0, nil })
	sentAt := approvalplan.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}
	win := []time.Time{clock.Wall().Add(15 * time.Second)}

	for _, tc := range []struct {
		name   string
		pickup bool
		capSec int
	}{
		{"cap on legacy draft", false, 15},
		{"non-preset cap on pickup draft", true, 45},
		{"negative cap on pickup draft", true, -15},
		{"negative cap on legacy draft", false, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := BuildRun(options, target, "touch /tmp/x", false)
			if err != nil {
				t.Fatal(err)
			}
			d.MintAtPickup = tc.pickup
			r, err := NewRunner(d, transport, reg, clock, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.HoldWindowsWithCap(sentAt, win, tc.capSec); err == nil {
				t.Fatalf("HoldWindowsWithCap(pickup=%v, cap=%d) = nil; want error", tc.pickup, tc.capSec)
			}
		})
	}
}

// TestVerifyTransferLegsWithCap_PickupAndCaps verifies VerifyTransferLegsWithCap
// accepts pickup legs with ts == signed_at and exp == signed_at + effTTL,
// refuses ts == decided_at, refuses missing signed_at, accepts exp == ts + 15
// only together with cap 15, and refuses invalid caps or caps on legacy drafts.
func TestVerifyTransferLegsWithCap_PickupAndCaps(t *testing.T) {
	t.Parallel()
	r := newTransferRig(t, defaultRig())
	pickupDraft := r.draft
	pickupDraft.MintAtPickup = true
	legacyDraft := r.draft
	legacyDraft.MintAtPickup = false
	decidedAt := r.decidedAt
	signedAt := decidedAt.Add(50 * time.Second)

	signAt := func(base time.Time, ttl int) []string {
		spec := r.spec(t)
		for i := range spec.payloads {
			spec.payloads[i].TS = base.Unix()
			spec.payloads[i].Exp = base.Unix() + int64(ttl)
		}
		return r.sign(t, spec)
	}

	// Pickup uncapped: ts = signed_at, exp = signed_at + 300.
	sigsUncapped := signAt(signedAt, approvalplan.MaxTransferTTLSeconds)
	legs, err := VerifyTransferLegsWithCap(pickupDraft, signedAt, 0, sigsUncapped)
	if err != nil {
		t.Fatalf("pickup uncapped accepted failed: %v", err)
	}
	if legs.decidedAt != signedAt || legs.capSeconds != 0 {
		t.Fatalf("legs = %+v; want base=%v cap=0", legs, signedAt)
	}

	// Pickup with cap 15: exp = ts + 15 accepted ONLY with cap 15.
	sigsCap15 := signAt(signedAt, 15)
	legs15, err := VerifyTransferLegsWithCap(pickupDraft, signedAt, 15, sigsCap15)
	if err != nil {
		t.Fatalf("pickup cap=15 failed: %v", err)
	}
	if legs15.decidedAt != signedAt || legs15.capSeconds != 15 {
		t.Fatalf("legs15 = %+v; want base=%v cap=15", legs15, signedAt)
	}

	// Pickup with cap 120: exp = ts + 120 accepted with cap 120.
	if _, err := VerifyTransferLegsWithCap(pickupDraft, signedAt, 120, signAt(signedAt, 120)); err != nil {
		t.Fatalf("pickup cap=120 failed: %v", err)
	}

	// Refusal cases.
	for _, tc := range []struct {
		name      string
		draft     approvalplan.ApprovalDraft
		base      time.Time
		capSec    int
		sigs      []string
		wantField string
	}{
		{"pickup ts equals decided_at", pickupDraft, signedAt, 0, signAt(decidedAt, approvalplan.MaxTransferTTLSeconds), "send.ts"},
		{"pickup missing signed_at", pickupDraft, time.Time{}, 0, sigsUncapped, "signed_at"},
		{"pickup exp+15 without cap", pickupDraft, signedAt, 0, sigsCap15, "send.exp"},
		{"pickup exp+300 with cap 15", pickupDraft, signedAt, 15, sigsUncapped, "send.exp"},
		{"pickup non-preset cap", pickupDraft, signedAt, 45, signAt(signedAt, 45), "validity_cap_seconds"},
		{"pickup negative cap", pickupDraft, signedAt, -15, sigsCap15, "validity_cap_seconds"},
		{"legacy draft with cap 15", legacyDraft, decidedAt, 15, signAt(decidedAt, 15), "validity_cap_seconds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyTransferLegsWithCap(tc.draft, tc.base, tc.capSec, tc.sigs)
			var mismatch *LegMismatch
			if !errors.As(err, &mismatch) || mismatch.Field != tc.wantField || got != (TransferLegs{}) {
				t.Fatalf("VerifyTransferLegsWithCap = (%+v, %v); want LegMismatch{%q}", got, err, tc.wantField)
			}
		})
	}
}

// TestTransferRunnerHoldWindowsWithCap_AcquiresEffTTLNominal proves
// TransferRunner.HoldWindowsWithCap acquires with nominal effTTL (not uncapped
// 300 s) and that TransferRunner.Run re-verifies capped pickup legs.
func TestTransferRunnerHoldWindowsWithCap_AcquiresEffTTLNominal(t *testing.T) {
	t.Parallel()
	r := newTransferRig(t, defaultRig())
	r.draft.MintAtPickup = true

	// Client wall trails signer wall by 30 s.
	clientStart := r.decidedAt
	signedAt := clientStart.Add(30 * time.Second)
	clock := elapsedtest.NewFake(clientStart)

	spec := r.spec(t)
	for i := range spec.payloads {
		spec.payloads[i].TS = signedAt.Unix()
		spec.payloads[i].Exp = signedAt.Unix() + 15
	}
	sigs := r.sign(t, spec)
	legs, err := VerifyTransferLegsWithCap(r.draft, signedAt, 15, sigs)
	if err != nil {
		t.Fatalf("VerifyTransferLegsWithCap: %v", err)
	}

	reg := registryFunc(func(alias string) (approvalplan.RouteSnapshot, string, error) {
		route := r.route(alias)
		return route, route.Digest(), nil
	})

	// 1. Trailing clock: Held.ElapsedEnd must clamp to nominal 15 s (not 45 s),
	//    so advancing 14 s trips K16 before any SSH connection opens.
	var calls int
	transport := phasedFunc(func(_ context.Context, _, _ string, _ int, _ string, _ io.Reader, g func() error, _, _ io.Writer) (int, error) {
		if err := g(); err != nil {
			return -1, &gatessh.PhasedError{Class: "guard_refused"}
		}
		calls++
		return 0, nil
	})
	tr, err := NewTransferRunner(r.draft, transport, reg, clock, r.wake)
	if err != nil {
		t.Fatal(err)
	}
	sentAt := approvalplan.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}
	windowEnd := signedAt.Add(15 * time.Second) // clientStart + 45 s
	if err := tr.HoldWindowsWithCap(sentAt, []time.Time{windowEnd}, 15); err != nil {
		t.Fatalf("HoldWindowsWithCap: %v", err)
	}
	if tr.held == nil || !tr.held.WallEnd.Equal(windowEnd) {
		t.Fatalf("held = %+v; want WallEnd=%v", tr.held, windowEnd)
	}
	if want := sentAt.Elapsed + 15*time.Second; tr.held.ElapsedEnd != want {
		t.Logf("held.ElapsedEnd = %v; want %v (nominal effTTL 15 s)", tr.held.ElapsedEnd, want)
		t.Fatal("MUTATION-EFFECT transfer-runner-acquire-uncapped-ttl")
	}
	clock.Advance(14 * time.Second)
	exec, err := tr.Run(deadlineCtx{context.Background()}, legs, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if exec.Result.Status != approvalplan.StepExpiredUnexecuted || calls != 0 {
		t.Fatalf("Run = %+v (calls=%d); want expired_unexecuted with 0 calls", exec.Result, calls)
	}

	// 2. Validation refuses caps on legacy transfer or non-preset caps.
	legacyDraft := r.draft
	legacyDraft.MintAtPickup = false
	legacyRunner, err := NewTransferRunner(legacyDraft, transport, reg, clock, r.wake)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacyRunner.HoldWindowsWithCap(sentAt, []time.Time{windowEnd}, 15); err == nil {
		t.Fatal("legacy TransferRunner accepted non-zero cap")
	}
	badCapRunner, err := NewTransferRunner(r.draft, transport, reg, clock, r.wake)
	if err != nil {
		t.Fatal(err)
	}
	if err := badCapRunner.HoldWindowsWithCap(sentAt, []time.Time{windowEnd}, 45); err == nil {
		t.Fatal("pickup TransferRunner accepted non-preset cap 45")
	}

	// 3. Within window, TransferRunner.Run re-verifies capped pickup legs and succeeds.
	clock2 := elapsedtest.NewFake(signedAt)
	tr2, err := NewTransferRunner(r.draft, r.src.client, reg, clock2, r.wake)
	if err != nil {
		t.Fatal(err)
	}
	sentAt2 := approvalplan.Now{Wall: clock2.Wall(), Elapsed: clock2.Elapsed()}
	if err := tr2.HoldWindowsWithCap(sentAt2, []time.Time{windowEnd}, 15); err != nil {
		t.Fatalf("HoldWindowsWithCap: %v", err)
	}
	exec2, err := tr2.Run(deadlineCtx{context.Background()}, legs, nil)
	if err != nil {
		t.Fatalf("Run capped pickup transfer: %v", err)
	}
	if exec2.Result.Status != approvalplan.StepSucceeded || exec2.Receipt == nil || exec2.Receipt.XferID != sampleXferID {
		t.Fatalf("Run capped pickup transfer = %+v; want succeeded with receipt", exec2)
	}
}
