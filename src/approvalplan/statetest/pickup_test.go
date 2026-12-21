package statetest

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// TestPickupClaimEndProperty verifies S3 property (j) across randomized
// reachable pickup records (both executor and in_process_sync, mixed steps,
// uncapped and capped votes, non-zero pickup delays, repeat claims, wall steps,
// erasures, reports, and sheds):
//   - for every reachable claimed non-sync pickup record, ClaimEnd equals the
//     gate Exp (minted_at + max effTTL_k) of the last signed leg;
//   - for every reachable sync pickup record (unclaimed or claimed), ClaimEnd
//     is at most created_at + 310 s.
func TestPickupClaimEndProperty(t *testing.T) {
	t.Parallel()
	update := StepSpec{
		Route:   ap.RouteSignedAdmin,
		Command: "SSHGATE_UPDATE " + strings.Repeat("b", 64),
		TTL:     ap.MaxUpdateTTLSeconds,
		Alias:   "web-1",
	}

	for seed := range uint64(20) {
		t.Run(fmt.Sprintf("seed_%02d", seed), func(t *testing.T) {
			t.Parallel()
			var checkedNonSync, checkedSync, checkedDelayed int
			rnd := rand.New(rand.NewPCG(seed+100, 7))
			clock := &Clock{Wall: T0, Elapsed: time.Hour}
			s := NewSigner(clock, seed+100)
			s.Settings = ModelSettings
			s.Validity = ap.ValidityDefault
			s.Oracle = true

			// Track the MintSpec the core issued at first Claim per record so we
			// compute gate Exp independently of ClaimEnd/StepWindows.
			mintedSpecs := map[string]*ap.MintSpec{}

			verifyAll := func(step string) {
				t.Helper()
				if s.Err != nil {
					if strings.Contains(s.Err.Error(), "claimed non-sync pickup claim_end") {
						t.Logf("seed %d (%s): %v", seed, step, s.Err)
						t.Fatal("MUTATION-EFFECT pickup-window-uses-decided-at")
					}
					t.Fatalf("seed %d (%s): signer invariant error: %v", seed, step, s.Err)
				}
				for _, key := range s.keys() {
					rec := s.Store[key]
					h := rec.Header
					if h.PickupSeconds == 0 || h.Decision == nil || h.Decision.Status != ap.ApprovalApproved {
						continue
					}
					claimEnd, ok := ap.ClaimEnd(rec)
					if !ok {
						t.Fatalf("seed %d (%s) %s: approved pickup record has no ClaimEnd", seed, step, key)
					}
					syncDeadline := h.CreatedAt.Add(ap.SyncClaimWindow)
					if h.Coordinator == ap.CoordinatorInProcessSync {
						if claimEnd.After(syncDeadline) {
							t.Fatalf("seed %d (%s) %s: sync ClaimEnd %v > created_at+310s %v", seed, step, key, claimEnd, syncDeadline)
						}
						checkedSync++
						continue
					}
					if h.ClaimCount == 0 || h.Mint == nil || h.Mint.At == nil {
						continue
					}
					spec := mintedSpecs[key]
					if spec == nil {
						t.Fatalf("seed %d (%s) %s: claimed pickup record missing recorded MintSpec", seed, step, key)
					}
					// Gate Exp of the last leg from the minter's own (At, TTLs).
					var lastGateExp time.Time
					for _, ttl := range spec.TTLs {
						exp := time.Unix(spec.At.Unix()+int64(ttl), 0).UTC()
						if lastGateExp.IsZero() || exp.After(lastGateExp) {
							lastGateExp = exp
						}
					}
					if !claimEnd.Equal(lastGateExp) {
						t.Logf("seed %d (%s) %s: ClaimEnd %v != last leg gate Exp %v (decided_at=%v minted_at=%v)",
							seed, step, key, claimEnd, lastGateExp, h.Decision.DecidedAt, *h.Mint.At)
						t.Fatal("MUTATION-EFFECT pickup-window-uses-decided-at")
					}
					checkedNonSync++
					if !h.Mint.At.Equal(h.Decision.DecidedAt.Truncate(time.Second)) {
						checkedDelayed++
					}
				}
			}

			for n := 1; n <= 16; n++ {
				id := ID(n)
				coord := ap.CoordinatorExecutor
				if n%3 == 0 {
					coord = ap.CoordinatorInProcessSync
				}
				var specs []StepSpec
				if n%5 == 0 {
					// Admin steps must be their job's only step (plan.go); include
					// 300 s update jobs in the sweep alongside multi-step write/read jobs.
					specs = []StepSpec{update}
				} else {
					specs = []StepSpec{Write("systemctl restart app", 30+rnd.IntN(31))}
					if rnd.IntN(2) == 0 {
						specs = append(specs, Read("df -h"))
					}
					if rnd.IntN(2) == 0 {
						specs = append(specs, Write("systemctl reload app", 20+rnd.IntN(41)))
					}
					if rnd.IntN(3) == 0 {
						specs = append(specs, Reveal("cat /etc/app.env"))
					}
					rnd.Shuffle(len(specs), func(i, j int) { specs[i], specs[j] = specs[j], specs[i] })
				}

				d := JobDraft(id, coord, clock.Wall, specs...)
				d.MintAtPickup = true
				if ans := s.Submit(PrincipalA, d); ans.Code != "" {
					t.Fatalf("seed %d job %d submit: %+v", seed, n, ans)
				}
				key := ap.RecordKey(PrincipalA, id)

				// For some sync records, delay approval close to the 310 s sync
				// deadline so sync cap binds both before and after Claim.
				if coord == ap.CoordinatorInProcessSync && rnd.IntN(2) == 0 {
					clock.Advance(time.Duration(260+rnd.IntN(45)) * time.Second)
				} else {
					clock.Advance(time.Duration(1+rnd.IntN(4)) * time.Second)
				}

				s.AssistArrives(key, rnd.IntN(4) == 0)
				s.Reconcile(key)
				capSec := 0
				if rnd.IntN(2) == 0 {
					capSec = ap.ValidityCapPresetsExec[rnd.IntN(len(ap.ValidityCapPresetsExec))]
				}
				if ans := s.TapWithCap(key, ap.VoteApprove, Operator, capSec, true); ans.Code != "" || ans.Noise {
					t.Fatalf("seed %d job %d approve: %+v", seed, n, ans)
				}
				s.FlushPass()
				verifyAll("approved")

				// Delay pickup by 1..55 s (or past 60 s for some records so
				// unclaimed window closure is also exercised).
				delay := time.Duration(1+rnd.IntN(55)) * time.Second
				if coord == ap.CoordinatorInProcessSync {
					if left := s.Store[key].Header.CreatedAt.Add(ap.SyncClaimWindow).Sub(clock.Wall); left > 5*time.Second {
						maxDelay := min(int(left/time.Second)-1, 50)
						delay = time.Duration(1+rnd.IntN(maxDelay)) * time.Second
					} else {
						delay = time.Second
					}
				} else if n%7 == 0 {
					delay = 61 * time.Second
				}
				clock.Advance(delay)

				// Run first Claim capturing the MintSpec returned by Apply.
				rec := s.Store[key]
				cmd := ap.Claim{Token: Token(id), PlanHash: rec.Header.PlanHash}
				in := s.inputs(key)
				probe := s.apply(key, cmd, in)
				if probe.MintRequired {
					if probe.MintSpec == nil {
						t.Fatalf("seed %d job %d: MintRequired without MintSpec", seed, n)
					}
					mintedSpecs[key] = probe.MintSpec
					in.Minted = s.mint(s.Store[key])
					in.MintSpec = probe.MintSpec
					ans := s.apply(key, cmd, in)
					if ans.Claim != ap.ClaimSignatures {
						t.Fatalf("seed %d job %d: claim after mint = %+v", seed, n, ans)
					}
				}
				verifyAll("claimed")

				// Exercise repeat Claim, wall steps, Tick, and Shed/Delete paths.
				if rnd.IntN(2) == 0 {
					clock.Advance(time.Duration(1+rnd.IntN(5)) * time.Second)
					s.Claim(key, Token(id))
					verifyAll("repeat-claim")
				}
				if rnd.IntN(4) == 0 {
					clock.StepWall(time.Duration(rnd.IntN(9)-4) * time.Second)
					s.Tick()
					verifyAll("tick")
				}
			}

			// Advance past all windows and retention to verify ClaimEnd still holds
			// after Erase and Shed.
			clock.Advance(400 * time.Second)
			s.Tick()
			verifyAll("erased")
			clock.Advance(3 * time.Hour)
			s.Tick()
			verifyAll("shed")
			for _, key := range s.keys() {
				if err := CheckRecord(s.Store[key]); err != nil {
					t.Fatalf("seed %d final %s: CheckRecord: %v", seed, key, err)
				}
			}
			if checkedNonSync < 5 || checkedSync < 5 || checkedDelayed < 5 {
				t.Fatalf("seed %d: insufficient pickup property coverage: nonSync=%d sync=%d delayed=%d",
					seed, checkedNonSync, checkedSync, checkedDelayed)
			}
		})
	}
}
