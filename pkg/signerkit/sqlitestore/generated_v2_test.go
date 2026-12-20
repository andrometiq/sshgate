package sqlitestore

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

type v2Snapshot struct {
	seed     uint64
	record   ap.R1
	now      ap.Now
	settings ap.Settings
}

var (
	generatedV2Once      sync.Once
	generatedV2Cached    []v2Snapshot
	generatedV2Coverage  map[string]int
	generatedV2BuildErr  string
)

// Model.Run has no observer and deletes its store before returning. Drive its
// signer with seeded schedules instead, saving immutable transition snapshots.
func generatedV2Snapshots(t *testing.T) []v2Snapshot {
	t.Helper()
	generatedV2Once.Do(func() {
		generatedV2Cached, generatedV2Coverage, generatedV2BuildErr = buildGeneratedV2Snapshots()
	})
	if generatedV2BuildErr != "" {
		t.Fatal(generatedV2BuildErr)
	}
	t.Logf("checked %d generated snapshots; coverage: %v", len(generatedV2Cached), generatedV2Coverage)
	return generatedV2Cached
}

func buildGeneratedV2Snapshots() ([]v2Snapshot, map[string]int, string) {
	var snapshots []v2Snapshot
	coverage := map[string]int{}
	for seed := uint64(1); seed <= 12; seed++ {
		random := rand.New(rand.NewPCG(seed, 2))
		clock := &statetest.Clock{Wall: statetest.T0, Elapsed: time.Hour}
		signer := statetest.NewSigner(clock, seed)
		signer.Settings = ap.Settings{ReportHorizon: time.Duration(1+random.IntN(10)) * time.Minute, Retention: 2 * time.Hour, MaxAge: 3 * time.Hour}
		start := len(snapshots)
		// Randomize the ordering while requiring all six lifecycle paths per seed.
		for _, path := range random.Perm(6) {
			id := statetest.ID(int(seed)*10 + path)
			key := ap.RecordKey(statetest.PrincipalA, id)
			var buildErr string
			capture := func() ap.R1 {
				if buildErr != "" {
					return ap.R1{}
				}
				if signer.Err != nil {
					buildErr = signer.Err.Error()
					return ap.R1{}
				}
				rec, ok := signer.Store[key]
				if !ok {
					buildErr = fmt.Sprintf("seed %d path %d: missing record", seed, path)
					return ap.R1{}
				}
				data, err := ap.EncodeR1(rec)
				if err != nil {
					buildErr = err.Error()
					return ap.R1{}
				}
				rec, err = ap.DecodeR1(data)
				if err != nil {
					buildErr = err.Error()
					return ap.R1{}
				}
				snapshots = append(snapshots, v2Snapshot{seed, rec, clock.Now(), signer.Settings})
				mint := "none"
				if rec.Header.Mint != nil {
					mint = "error"
					if rec.Header.Mint.State == ap.MintSignatures {
						mint = "erased"
						if rec.Payload != nil && len(rec.Payload.Signatures) > 0 {
							mint = "bytes"
						}
					}
				}
				coverage["mint/"+mint]++
				if rec.Header.FinalReport != nil {
					coverage["final"]++
				}
				if rec.Header.Shed {
					coverage["shed"]++
				}
				if ap.Unflushed(rec) {
					coverage["unflushed"]++
				} else {
					coverage["flushed"]++
				}
				return rec
			}
			// Capture just before, at (before Clock), and after each deadline.
			deadline := func(name string, at time.Time, changed func(ap.R1, ap.R1) bool) {
				if buildErr != "" {
					return
				}
				clock.Advance(at.Add(-time.Second).Sub(clock.Wall))
				before := capture()
				clock.Advance(time.Second)
				capture()
				signer.Do(key, ap.Tick{})
				after := capture()
				if buildErr != "" {
					return
				}
				if !changed(before, after) {
					buildErr = fmt.Sprintf("seed %d path %d: %s transition missing", seed, path, name)
					return
				}
				coverage[name]++
			}
			signer.Submit(statetest.PrincipalA, statetest.JobDraft(id, ap.CoordinatorExecutor, clock.Wall, statetest.Write("true", 30+random.IntN(31))))
			rec := capture()
			if buildErr != "" {
				return nil, nil, buildErr
			}
			deadline("assist", rec.Header.AssistDeadline, func(a, b ap.R1) bool { return a.Header.Assist == nil && b.Header.Assist != nil })
			signer.Reconcile(key)
			capture()
			if path == 0 {
				deadline("expiry", rec.Header.RequestExpiresAt, func(a, b ap.R1) bool {
					return a.Header.Decision == nil && b.Header.Decision != nil && b.Header.Decision.Status == ap.ApprovalExpired
				})
			} else if path == 1 {
				signer.Tap(key, ap.VoteDeny, statetest.Operator, true)
				capture()
			} else {
				signer.Tap(key, ap.VoteApprove, statetest.Operator, true)
				capture()
				signer.FlushPass()
				capture()
				if path >= 3 {
					signer.Claim(key, statetest.Token(id))
					capture()
					signer.FlushPass()
					capture()
					if path == 4 {
						status := []ap.StepStatus{ap.StepSucceeded, ap.StepFailed}[random.IntN(2)]
						report := ap.FinalReport{Class: ap.AggregateJobClass([]ap.StepStatus{status}), ExecutedOrdinals: []int{1}, ResultDigest: fmt.Sprintf("%064x", seed), Steps: []ap.StepReport{{Ordinal: 1, Status: status}}}
						signer.Report(key, statetest.Token(id), report)
						capture()
					}
				}
				end, ok := ap.ClaimEnd(signer.Store[key])
				if !ok {
					return nil, nil, "missing claim deadline"
				}
				name := "erase"
				if path == 2 {
					name = "window_closed"
				}
				if path != 4 {
					deadline(name, end, func(a, b ap.R1) bool {
						if path == 2 {
							return a.Header.Mint == nil && b.Header.Mint != nil && b.Header.Mint.State == ap.MintError
						}
						return a.Payload != nil && len(a.Payload.Signatures) > 0 && b.Payload != nil && len(b.Payload.Signatures) == 0
					})
				}
				if path == 3 || path == 5 {
					last, _ := ap.LastEnd(signer.Store[key])
					deadline("horizon", last.Add(signer.Settings.ReportHorizon), func(a, b ap.R1) bool {
						before := ap.View(a, ap.Now{Wall: clock.Wall.Add(-time.Second)}, signer.Epoch, signer.Settings, false)
						after := ap.View(b, clock.Now(), signer.Epoch, signer.Settings, false)
						return before.ExecutionStatus == ap.ExecutionExecuting && after.ExecutionStatus == ap.ExecutionUnreported
					})
				}
			}
			signer.FlushPass()
			rec = capture()
			if buildErr != "" {
				return nil, nil, buildErr
			}
			if rec.Header.Decision == nil {
				return nil, nil, "missing decision"
			}
			clock.Advance(rec.Header.Decision.DecidedAt.Add(signer.Settings.Retention).Sub(clock.Wall))
			capture()
			signer.Do(key, ap.ShedRecord{})
			rec = capture()
			if buildErr != "" {
				return nil, nil, buildErr
			}
			if !rec.Header.Shed {
				return nil, nil, "retention did not shed"
			}
			signer.FlushPass()
			capture()
			clock.Advance(30 * time.Hour)
			capture()
			if buildErr != "" {
				return nil, nil, buildErr
			}
			if !signer.Do(key, ap.Delete{}).Removed {
				return nil, nil, "retention did not delete"
			}
			coverage["delete"]++
		}
		if len(snapshots) == start {
			return nil, nil, fmt.Sprintf("seed %d produced no samples", seed)
		}
	}
	for _, name := range []string{"mint/none", "mint/bytes", "mint/erased", "mint/error", "final", "shed", "unflushed", "flushed", "assist", "expiry", "window_closed", "erase", "horizon", "delete"} {
		if coverage[name] == 0 {
			return nil, nil, fmt.Sprintf("missing generated coverage: %s", name)
		}
	}
	return snapshots, coverage, ""
}
