//go:build linux

package executor

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/securestate"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestCommitPreparedRejectsStaleGeneration(t *testing.T) {
	t.Parallel()
	_, s, _ := jobStore(t)
	job := storeJob(t, 1, false)
	job.SignerAck = job.DraftHash
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	id := job.RequestID
	snap, err := s.snapshotForTransition(id)
	if err != nil {
		t.Fatal(err)
	}
	loaded, verified, err := snap.load()
	if err != nil {
		t.Fatal(err)
	}
	marked, ans := ap.ApplyJobVerified(loaded, ap.MarkStep{Ordinal: 1}, ap.Now{Wall: st.T0}, st.Epoch(1), verified)
	if !ans.Changed {
		t.Fatalf("mark refused: %+v", ans)
	}
	prepared, err := prepareCommitFromSnapshot(snap, marked, verified)
	if err != nil {
		t.Fatal(err)
	}

	// Advance the job's generation concurrently via Commit.
	if _, err := commitVerified(s, id, ap.MarkStep{Ordinal: 1}, st.T0); err != nil {
		t.Fatal(err)
	}

	writes := 0
	origUpdate := s.update
	s.update = func(fn func(*securestate.Transaction) error) error {
		writes++
		return origUpdate(fn)
	}
	committed, err := s.commitPrepared(prepared)
	if err != nil {
		t.Fatalf("stale commitPrepared err = %v, want nil", err)
	}
	if committed {
		t.Fatal("stale commitPrepared committed over newer generation")
	}
	if writes != 0 {
		t.Fatalf("stale commitPrepared touched disk %d times, want 0", writes)
	}
}

type pauseSnapshotStore struct {
	*JobStore
	onFirstSnapshot func()
	paused          atomic.Bool
}

func (p *pauseSnapshotStore) snapshotForTransition(requestID string) (jobSnapshot, error) {
	snap, err := p.JobStore.snapshotForTransition(requestID)
	if err == nil && p.onFirstSnapshot != nil && p.paused.CompareAndSwap(false, true) {
		p.onFirstSnapshot()
	}
	return snap, err
}

func TestCommandActorCommitRetriesAfterConcurrentRetention(t *testing.T) {
	t.Parallel()
	service, counted, clock, _ := submitService(t)
	job := storeJob(t, 1, false)
	job.SignerAck = job.DraftHash
	if err := counted.Commit(job); err != nil {
		t.Fatal(err)
	}
	id := job.RequestID
	if err := runStep(counted.JobStore, id, 1, outputResult([]byte("stdout-body"), []byte("stderr-body"))); err != nil {
		t.Fatal(err)
	}
	// Mark first delivery and advance past BodyRetention so retention wants to remove bodies.
	if _, err := commitVerified(counted.JobStore, id, ap.MarkDelivered{}, st.T0); err != nil {
		t.Fatal(err)
	}
	clock.Advance(ap.BodyRetention + time.Hour)

	// Wrap store so that right after commandActor takes its snapshot for SettleReport,
	// retention commits RemoveBodies on the same final job, advancing its generation.
	retentions := 0
	wrapped := &pauseSnapshotStore{
		JobStore: counted.JobStore,
		onFirstSnapshot: func() {
			retentions++
			cur, err := counted.JobStore.Load(id)
			if err != nil {
				t.Errorf("load for retention: %v", err)
				return
			}
			now := ap.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}
			cmd := ap.JobRetention(cur, now, false)
			if cmd == nil {
				t.Error("expected retention command")
				return
			}
			next, ans := ap.ApplyJobVerified(cur, cmd, now, service.epoch, counted.JobStore.VerifiedBodies(id))
			if !ans.Changed || ans.Refused != "" {
				t.Errorf("retention apply failed: %+v", ans)
				return
			}
			if err := counted.JobStore.Commit(next); err != nil {
				t.Errorf("retention commit: %v", err)
			}
		},
	}
	service.store = wrapped

	actor := &commandActor{service: service, id: id}
	if err := actor.commit(ap.SettleReport{Result: ap.ReportResult{State: ap.ReportAcked}}); err != nil {
		t.Fatalf("actor.commit after concurrent retention failed: %v", err)
	}
	if retentions != 1 {
		t.Fatalf("retentions = %d, want 1", retentions)
	}
	got, err := counted.JobStore.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.BodiesRemoved == nil {
		t.Fatal("actor.commit overwrote concurrent retention's BodiesRemoved")
	}
	if got.ReportResult == nil || got.ReportResult.State != ap.ReportAcked {
		t.Fatalf("actor.commit did not persist SettleReport after retry: %+v", got.ReportResult)
	}
}

func TestOffLockLoadAndCommitRace(t *testing.T) {
	t.Parallel()
	_, s, _ := jobStore(t)
	job := storeJob(t, 1, true)
	job.SignerAck = job.DraftHash
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	id := job.RequestID
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := s.Load(id); err != nil {
					t.Errorf("Load: %v", err)
					return
				}
				if _, err := s.LoadFacts(id); err != nil {
					t.Errorf("LoadFacts: %v", err)
					return
				}
			}
		}()
	}
	body := bytes.Repeat([]byte("a"), 8192)
	for step := 1; step <= 4; step++ {
		snap, err := s.snapshotForTransition(id)
		if err != nil {
			t.Fatal(err)
		}
		cur, verified, err := snap.load()
		if err != nil {
			t.Fatal(err)
		}
		marked, ans := ap.ApplyJobVerified(cur, ap.MarkStep{Ordinal: step}, ap.Now{Wall: st.T0}, st.Epoch(1), verified)
		if !ans.Changed {
			t.Fatalf("mark %d refused: %+v", step, ans)
		}
		prep, err := prepareCommitFromSnapshot(snap, marked, verified)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.commitPrepared(prep); err != nil || !ok {
			t.Fatalf("commitPrepared mark %d: ok=%v err=%v", step, ok, err)
		}
		res := outputResult(body, nil)
		if err := s.StageBodies(marked, step, res); err != nil {
			t.Fatal(err)
		}
		snap, err = s.snapshotForTransition(id)
		if err != nil {
			t.Fatal(err)
		}
		cur, verified, err = snap.load()
		if err != nil {
			t.Fatal(err)
		}
		recorded, ans := ap.ApplyJobVerified(cur, ap.RecordResult{Ordinal: step, Result: res}, ap.Now{Wall: st.T0}, st.Epoch(1), verified)
		if !ans.Changed {
			t.Fatalf("record %d refused: %+v", step, ans)
		}
		prep, err = prepareCommitFromSnapshot(snap, recorded, verified)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.commitPrepared(prep); err != nil || !ok {
			t.Fatalf("commitPrepared result %d: ok=%v err=%v", step, ok, err)
		}
	}
	close(stop)
	readers.Wait()
}

type loadCountingStore struct {
	Store
	loads map[string]int
}

func (l *loadCountingStore) Load(id string) (ap.R2, error) {
	l.loads[id]++
	return l.Store.Load(id)
}

func TestRetainLockedSkipsFullLoadForR26HeldLostBody(t *testing.T) {
	t.Parallel()
	local, s, _ := jobStore(t)
	job := storeJob(t, 1, false)
	job.SignerAck = job.DraftHash
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	id := job.RequestID
	if err := runStep(s, id, 1, outputResult([]byte("stdout-kept"), []byte("stderr-lost"))); err != nil {
		t.Fatal(err)
	}
	if _, err := commitVerified(s, id, ap.MarkDelivered{}, st.T0); err != nil {
		t.Fatal(err)
	}
	// Delete one body file so reopen marks the result lost (R26 holds it until FinalAt + 7d).
	entries, err := os.ReadDir(local.bodies.Name())
	if err != nil {
		t.Fatal(err)
	}
	removed := false
	for _, e := range entries {
		if filepath.Ext(e.Name()) == "" && len(e.Name()) > 2 && e.Name()[:2] == "b-" {
			if err := os.Remove(filepath.Join(local.bodies.Name(), e.Name())); err != nil {
				t.Fatal(err)
			}
			removed = true
			break
		}
	}
	if !removed {
		t.Fatal("no body file found to remove")
	}
	s = reopen(t, local, s)
	if !s.LossUnrecorded(id) {
		t.Fatal("expected unrecorded loss after removing body file")
	}
	service, _, clock, _ := submitService(t)
	counter := &loadCountingStore{Store: s, loads: map[string]int{}}
	service.store = counter
	// Before FinalAt + 7d, even under budget pressure, retainLocked must skip Load.
	clock.Advance(24 * time.Hour)
	service.mu.Lock()
	err = service.retainLocked(service.budgetLimit)
	service.mu.Unlock()
	if err != nil {
		t.Fatalf("retainLocked: %v", err)
	}
	if got := counter.loads[id]; got != 0 {
		t.Fatalf("retainLocked called full Load %d times on R26-held job, want 0", got)
	}
	if !s.LossUnrecorded(id) {
		t.Fatal("R26-held loss should remain unrecorded before FinalAt + 7d")
	}
}

func TestCommandActorCommitRefusesWhenStopping(t *testing.T) {
	t.Parallel()
	service, counted, _, _ := submitService(t)
	request := submitRequest(t, 1)
	if _, err := service.Submit(request); err != nil {
		t.Fatal(err)
	}
	id := request.Input.RequestID
	job, err := counted.LoadFacts(id)
	if err != nil {
		t.Fatal(err)
	}
	writes := 0
	origUpdate := counted.JobStore.update
	counted.JobStore.update = func(fn func(*securestate.Transaction) error) error {
		writes++
		return origUpdate(fn)
	}
	service.store = &pauseSnapshotStore{
		JobStore: counted.JobStore,
		onFirstSnapshot: func() {
			// Latch stopping after snapshotForTransition ran off-lock, before commit takes Service.mu.
			service.mu.Lock()
			service.stopping = true
			service.mu.Unlock()
		},
	}
	actor := &commandActor{service: service, id: id}
	err = actor.commit(ap.SignerAck{PlanHash: job.DraftHash})
	if err == nil {
		t.Fatal("commit succeeded after service stopping latch")
	}
	requireCode(t, err, "executor_unavailable")
	if writes != 0 {
		t.Fatalf("stopping commit touched disk %d times, want 0", writes)
	}
}
