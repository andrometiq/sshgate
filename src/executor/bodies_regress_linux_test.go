//go:build linux

package executor

// Regression tests for the body store's edges: the lost view becomes durable
// at the job's next commit, and pending deletes meet staging and failures.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/internal/securestate"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"golang.org/x/sys/unix"
)

// commitVerified is commandActor.commit without the service.
func commitVerified(s *JobStore, id string, cmd ap.JobCommand, at time.Time) (ap.R2, error) {
	job, err := s.Load(id)
	if err != nil {
		return ap.R2{}, err
	}
	next, answer := ap.ApplyJobVerified(job, cmd, ap.Now{Wall: at}, st.Epoch(1), s.VerifiedBodies(id))
	if !answer.Changed {
		return ap.R2{}, fmt.Errorf("%T refused: %+v", cmd, answer)
	}
	return next, s.Commit(next)
}

// runStep is BeforeStep then AfterStep: marker, staging, result.
func runStep(s *JobStore, id string, k int, result ap.StepResult) error {
	job, err := commitVerified(s, id, ap.MarkStep{Ordinal: k}, st.T0)
	if err != nil {
		return err
	}
	if err := s.StageBodies(job, k, result); err != nil {
		return err
	}
	_, err = commitVerified(s, id, ap.RecordResult{Ordinal: k, Result: result}, st.T0)
	return err
}

func reopen(t *testing.T, local *Local, s *JobStore) *JobStore {
	t.Helper()
	s.Close()
	s, err := local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func quarantined(t *testing.T, s *JobStore, id string) bool {
	t.Helper()
	files, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Key == ap.JobKey(id) {
			return f.Quarantined
		}
	}
	t.Fatal("no file for", id)
	return false
}

// After a lost body the runner's budget comes from the view, so the
// job may store the job's whole output again. The record must still decode.
func TestLostBodyThenOutputToTheCapRestarts(t *testing.T) {
	for _, lose := range []bool{false, true} {
		t.Run(fmt.Sprintf("lose=%v", lose), func(t *testing.T) {
			local, s, _ := jobStore(t)
			job := storeJob(t, 1, true) // 32 steps, 1 MiB streams, 8 MiB permitted
			job.SignerAck = job.DraftHash
			if err := s.Commit(job); err != nil {
				t.Fatal(err)
			}
			id := job.RequestID
			mib := func(tag int) []byte { return bytes.Repeat([]byte{byte(tag)}, 1<<20) }
			if err := runStep(s, id, 1, outputResult(mib(1), mib(2))); err != nil {
				t.Fatal(err)
			}
			if lose {
				s.Close()
				if err := os.Remove(filepath.Join(local.bodies.Name(), streamName(job, 1, true, mib(2)))); err != nil {
					t.Fatal(err)
				}
				var err error
				if s, err = local.OpenJobStore(); err != nil {
					t.Fatal(err)
				}
			}
			cur, err := s.Load(id)
			if err != nil {
				t.Fatal(err)
			}
			retained := int64(len(cur.Steps[0].Result.Stdout) + len(cur.Steps[0].Result.Stderr)) // as ensureRunner counts
			k := 2
			for left := int64(ap.MaxJobOutputBytes) - retained; left >= 2<<20; left -= 2 << 20 {
				if err := runStep(s, id, k, outputResult(mib(2*k), mib(2*k+1))); err != nil {
					t.Fatalf("step %d: %v", k, err)
				}
				k++
			}
			s = reopen(t, local, s)
			if quarantined(t, s, id) {
				t.Fatal("the store committed a record its own startup quarantines")
			}
			got, err := s.Load(id)
			if err != nil || got.Steps[0].Result.BodiesUnstorable != lose {
				t.Fatal("step 1 after the restart", err)
			}
		})
	}
}

// A start with a job's only body missing drops its token under the lost
// view. That commit records the loss with it, so restoring the file later
// changes nothing: the file is unreferenced and swept.
func TestLostBodyAtStartThenRestored(t *testing.T) {
	local, store := retentionStore(t)
	s, _ := waiterService(t, 0)
	s.store = store
	job := retentionJob(t, 1, true, true)
	if err := commitWithBodies(store, job); err != nil {
		t.Fatal(err)
	}
	name := streamName(job, 1, false, []byte("retained"))
	path := filepath.Join(local.bodies.Name(), name)
	aside := filepath.Join(filepath.Dir(local.bodies.Name()), "aside")
	store.Close()
	if err := os.Rename(path, aside); err != nil {
		t.Fatal(err)
	}
	store, err := local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	s.store = store
	retentionPass(t, s, 0) // StartCommandJobs runs retainLocked(0) first
	stored, err := ap.DecodeR2Stored(mustRead(t, filepath.Join(local.directory.Name(), ap.JobKey(job.RequestID))))
	if err != nil || stored.ClaimToken != "" || !stored.Steps[0].Result.BodiesUnstorable || stored.Steps[0].Result.StdoutBytes != 8 {
		t.Fatalf("the token drop did not record the loss: %v", err)
	}
	if err := os.Rename(aside, path); err != nil {
		t.Fatal(err)
	}
	store = reopen(t, local, store)
	if quarantined(t, store, job.RequestID) {
		t.Fatal("restoring the body file quarantined the job")
	}
	got, err := store.Load(job.RequestID)
	if err != nil || !got.Steps[0].Result.BodiesUnstorable || len(got.Steps[0].Result.Stdout) != 0 {
		t.Fatal("restored job", err)
	}
	requireBodyFiles(t, local, nil)
}

// A lost result's other file leaves within the 7 d body window,
// at the commit that records the loss.
func TestLostResultOtherFileLeaves(t *testing.T) {
	for _, other := range []bool{false, true} {
		t.Run(fmt.Sprintf("other_body=%v", other), func(t *testing.T) {
			local, store := retentionStore(t)
			s, _ := waiterService(t, 0)
			s.store = store
			stdout, stderr := []byte("revealed\n"), []byte("warn\n")
			job := recordStep(t, twoStepJob(t, 1), 1, outputResult(stdout, stderr))
			if other {
				job = recordStep(t, job, 2, outputResult([]byte("two\n"), nil))
			} else {
				job = recordStep(t, job, 2, outputResult(nil, nil))
			}
			job = applyFixture(t, job, ap.SettleReport{Result: ap.ReportResult{State: ap.ReportAcked}}, st.T0)
			if err := commitWithBodies(store, job); err != nil {
				t.Fatal(err)
			}
			store.Close()
			if err := os.Remove(filepath.Join(local.bodies.Name(), streamName(job, 1, true, stderr))); err != nil {
				t.Fatal(err)
			}
			store, err := local.OpenJobStore()
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			s.store = store
			survivor := streamName(job, 1, false, stdout)
			pass := func() map[string][]byte {
				retentionPass(t, s, 0)
				if err := store.DrainBodies(); err != nil {
					t.Fatal(err)
				}
				return bodyFiles(t, local)
			}
			files := pass()
			if _, kept := files[survivor]; kept != other {
				t.Fatalf("at the restart the survivor is kept=%v; want %v", kept, other)
			}
			s.clock.(*elapsedtest.Fake).Advance(ap.BodyRetention + time.Hour)
			if files := pass(); len(files) != 0 {
				t.Fatalf("after the body window: %d files remain", len(files))
			}
			if uncounted, _ := store.UncountedBytes(); uncounted != 0 {
				t.Fatal("still charged", uncounted)
			}
		})
	}
}

// A body equal to another step's is not its file.
func TestCommitRefusesUnstagedDuplicateBody(t *testing.T) {
	local, s, _ := jobStore(t)
	ok := []byte("ok\n")
	job := recordStep(t, twoStepJob(t, 1), 1, outputResult(ok, nil))
	if err := commitWithBodies(s, job); err != nil {
		t.Fatal(err)
	}
	job = recordStep(t, job, 2, outputResult(ok, nil))
	if err := s.Commit(job); err == nil || !bytes.Contains([]byte(err.Error()), []byte("was not staged")) {
		t.Fatal("committed step 2's unwritten file", err)
	}
	if err := s.StageBodies(job, 2, *job.Steps[1].Result); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	requireBodyFiles(t, local, map[string][]byte{streamName(job, 1, false, ok): ok, streamName(job, 2, false, ok): ok})
}

// A pending name staged again is the new record's file; no drain
// may unlink it, even one whose snapshot was taken before the staging. A
// staging refused before its write leaves the name pending.
func TestRestagedPendingNameSurvivesDrain(t *testing.T) {
	for _, when := range []string{"before_drain", "during_drain", "refused"} {
		t.Run(when, func(t *testing.T) {
			local, s, _ := jobStore(t)
			ok := []byte("ok\n")
			job := recordStep(t, twoStepJob(t, 1), 1, outputResult(ok, nil))
			if err := commitWithBodies(s, job); err != nil {
				t.Fatal(err)
			}
			if err := s.Remove(job.RequestID); err != nil {
				t.Fatal(err)
			}
			switch when {
			case "refused":
				s.bodyUpdate = func(func(*securestate.Transaction) error) error {
					return fmt.Errorf("injected: %w", unix.ENOSPC)
				}
				if err := s.StageBodies(job, 1, *job.Steps[0].Result); !errors.Is(err, unix.ENOSPC) {
					t.Fatal(err)
				}
				if counts := s.BodyCounts(); counts.PendingFiles != 1 || counts.PendingBytes != int64(len(ok)) {
					t.Fatalf("the refused staging dropped the pending file: %+v", counts)
				}
				s.bodyUpdate = s.bodyDisk.Update
				if err := s.DrainBodies(); err != nil {
					t.Fatal(err)
				}
				requireBodyFiles(t, local, nil)
				return
			case "before_drain":
				if err := commitWithBodies(s, job); err != nil {
					t.Fatal(err)
				}
			default:
				// The drain has its snapshot; the job is staged and
				// committed again before its transaction runs.
				inner := false
				s.bodyUpdate = func(fn func(*securestate.Transaction) error) error {
					if !inner {
						inner = true
						if err := commitWithBodies(s, job); err != nil {
							t.Error(err)
						}
					}
					return s.bodyDisk.Update(fn)
				}
			}
			if err := s.DrainBodies(); err != nil {
				t.Fatal(err)
			}
			name := streamName(job, 1, false, ok)
			requireBodyFiles(t, local, map[string][]byte{name: ok})
			if counts := s.BodyCounts(); counts.PendingFiles != 0 || counts.PendingBytes != 0 {
				t.Fatalf("counts %+v", counts)
			}
			s = reopen(t, local, s)
			if got, err := s.Load(job.RequestID); err != nil || !bytes.Equal(got.Steps[0].Result.Stdout, ok) || s.BodyCounts().Lost != 0 {
				t.Fatal("after a restart", err)
			}
		})
	}
}

// A body that does not match its result's digest is refused
// before any file is written.
func TestStageBodiesRefusesDigestMismatch(t *testing.T) {
	local, s, _ := jobStore(t)
	job := dispatchFixture(t, twoStepJob(t, 1), 1)
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	result := outputResult([]byte("out"), nil)
	result.StdoutSHA256 = sha256Hex([]byte("other"))
	if err := s.StageBodies(job, 1, result); err == nil {
		t.Fatal("staged a body under another digest")
	}
	requireBodyFiles(t, local, nil)
}

// A crash mid body write leaves a temp file; the open removes it.
func TestOpenRemovesBodyTemps(t *testing.T) {
	local, s, _ := jobStore(t)
	s.Close()
	temp := filepath.Join(local.bodies.Name(), ".tmp-"+hex.EncodeToString(make([]byte, 12)))
	if err := os.WriteFile(temp, bytes.Repeat([]byte("x"), 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := os.Lstat(temp); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the body temp file survived the open", err)
	}
}

// The startup sweep's definite unlink failure stays pending and is
// retried (§6 row 11); an uncertain one refuses the open.
func TestStartupSweepFailure(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprintf("uncertain=%v", uncertain), func(t *testing.T) {
			local, s, _ := jobStore(t)
			s.Close()
			stray := streamName(twoStepJob(t, 9), 1, false, []byte("x"))
			writeBody(t, local.bodies.Name(), stray, []byte("x"))
			fail := true
			wrap := func(update bodyUpdate) bodyUpdate {
				return func(fn func(*securestate.Transaction) error) error {
					switch {
					case !fail:
						return update(fn)
					case uncertain:
						if err := update(fn); err != nil {
							return err
						}
						return fmt.Errorf("%w: injected", securestate.ErrCommitUncertain)
					}
					return errors.New("injected unlink failure")
				}
			}
			s, err := local.openJobStore(wrap)
			if uncertain {
				if err == nil {
					s.Close()
					t.Fatal("an uncertain sweep opened the store")
				}
				return
			}
			if err != nil {
				t.Fatal("a definite sweep failure refused the open", err)
			}
			defer s.Close()
			if counts := s.BodyCounts(); counts.PendingFiles != 1 || counts.UnlinkFailures != 1 {
				t.Fatalf("counts %+v", counts)
			}
			if uncounted, _ := s.UncountedBytes(); uncounted != 1 {
				t.Fatal("the stray file is not charged", uncounted)
			}
			fail = false
			for range 2 {
				if err := s.DrainBodies(); err != nil {
					t.Fatal(err)
				}
			}
			requireBodyFiles(t, local, nil)
		})
	}
}

// A drain whose batch holds one file that cannot be unlinked removes the
// rest, in the same transaction.
func TestDrainSplitsAroundAStuckFile(t *testing.T) {
	local, s, _ := jobStore(t)
	var jobs []ap.R2
	for n := 1; n <= 16; n++ {
		job := recordStep(t, twoStepJob(t, n), 1, outputResult([]byte(fmt.Sprintf("out %d\n", n)), nil))
		if err := commitWithBodies(s, job); err != nil {
			t.Fatal(err)
		}
		jobs = append(jobs, job)
	}
	for _, job := range jobs {
		if err := s.Remove(job.RequestID); err != nil {
			t.Fatal(err)
		}
	}
	// One pending file is already gone; that is a removal, not a failure.
	if err := os.Remove(filepath.Join(local.bodies.Name(), streamName(jobs[2], 1, false, []byte("out 3\n")))); err != nil {
		t.Fatal(err)
	}
	// One pending file turns into a directory, which RemoveNames refuses.
	stuck := streamName(jobs[5], 1, false, []byte("out 6\n"))
	path := filepath.Join(local.bodies.Name(), stuck)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	batches := 0
	s.bodyUpdate = func(fn func(*securestate.Transaction) error) error {
		return s.bodyDisk.Update(func(tx *securestate.Transaction) error {
			batches++
			return fn(tx)
		})
	}
	if err := s.DrainBodies(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(local.bodies.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != stuck && entry.Name() != ".securestate.lock" {
			t.Fatal("left", entry.Name())
		}
	}
	if counts := s.BodyCounts(); counts.PendingFiles != 1 || counts.UnlinkFailures != 1 || batches != 1 {
		t.Fatalf("counts %+v, %d transactions", counts, batches)
	}
}

// Staging, result commits, body removal, job deletion and
// drains at once across jobs (run with -race). Afterwards the disk holds
// exactly the files the surviving records name, and a restart finds none lost.
func TestBodyStoreStageCommitDrainStorm(t *testing.T) {
	local, s, _ := jobStore(t)
	const jobs = 30
	base := make([]ap.R2, jobs)
	for n := range base {
		base[n] = twoStepJob(t, n+1)
	}
	stop := make(chan struct{})
	var drainer sync.WaitGroup
	drainer.Add(1)
	go func() {
		defer drainer.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.DrainBodies(); err != nil {
				t.Errorf("drain: %v", err)
				return
			}
		}
	}()
	shared := []byte("ok\n")
	unique := func(n, k int) []byte { return bytes.Repeat([]byte(fmt.Sprintf("job %d step %d\n", n, k)), 4096) }
	later := st.T0.Add(8 * 24 * time.Hour)
	var wg sync.WaitGroup
	for n := range base {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := base[n].RequestID
			if err := s.Commit(base[n]); err != nil {
				t.Errorf("job %d: %v", n, err)
				return
			}
			for k := 1; k <= 2; k++ {
				if err := runStep(s, id, k, outputResult(shared, unique(n, k))); err != nil {
					t.Errorf("job %d: %v", n, err)
					return
				}
			}
			switch n % 3 {
			case 1:
				if _, err := commitVerified(s, id, ap.RemoveBodies{Cause: ap.BodiesRemovedAge}, later); err != nil {
					t.Errorf("job %d: %v", n, err)
				}
			case 2:
				if err := s.Remove(id); err != nil {
					t.Errorf("job %d: %v", n, err)
				}
			}
		}(n)
	}
	wg.Wait()
	close(stop)
	drainer.Wait()
	if err := s.DrainBodies(); err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{}
	for n := range base {
		if n%3 == 0 {
			for k := 1; k <= 2; k++ {
				want[streamName(base[n], k, false, shared)] = shared
				want[streamName(base[n], k, true, unique(n, k))] = unique(n, k)
			}
		}
	}
	requireBodyFiles(t, local, want)
	if uncounted, _ := s.UncountedBytes(); uncounted != 0 || s.BodyCounts().PendingFiles != 0 {
		t.Fatal("pending after the storm", uncounted)
	}
	s = reopen(t, local, s)
	if lost := s.BodyCounts().Lost; lost != 0 {
		t.Fatalf("%d bodies lost at the restart", lost)
	}
	for n := range base {
		if n%3 != 0 {
			continue
		}
		job, err := s.Load(base[n].RequestID)
		if err != nil || !bytes.Equal(job.Steps[1].Result.Stderr, unique(n, 2)) || !bytes.Equal(job.Steps[0].Result.Stdout, shared) {
			t.Errorf("job %d after the restart: %v", n, err)
		}
	}
}

// A poll that is thrown away, and a retention pass with nothing
// due, copy no body under the service lock.
func TestBodiesLoadedOnlyWhenUsed(t *testing.T) {
	_, store := retentionStore(t)
	s, _ := waiterService(t, 0)
	final := retentionJob(t, 1, true, true)
	at := st.T0
	final.FirstDeliveredAt = &at
	if err := commitWithBodies(store, final); err != nil {
		t.Fatal(err)
	}
	live := storeJob(t, 2, false)
	if err := store.Commit(live); err != nil {
		t.Fatal(err)
	}
	counter := newLoadCounter(store)
	s.store = counter
	ids := []string{final.RequestID, live.RequestID}
	if _, complete, err := s.awaitSnapshot(ids, false); err != nil || complete || len(counter.full) != 0 {
		t.Fatal("a waiting poll loaded bodies", complete, err, counter.full)
	}
	// The answer at the deadline carries the final job's bodies.
	answer := make(chan executorwire.Response, 1)
	go func() {
		r, err := s.Await(context.Background(), executorwire.AwaitRequest{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, RequestIDs: ids, WaitSeconds: 55})
		if err != nil {
			t.Error(err)
		}
		answer <- r
	}()
	time.Sleep(250 * time.Millisecond)
	s.clock.(*elapsedtest.Fake).Advance(time.Minute)
	select {
	case r := <-answer:
		if len(r.Items) != 2 || len(r.Items[0].Job.Results) != 1 || string(r.Items[0].Job.Results[0].Stdout) != "retained" || counter.full["(*Service).awaitSnapshot"] != 1 {
			t.Fatal("the answer at the deadline", r, counter.full)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the deadline passed unanswered")
	}
	retentionPass(t, s, 0)
	retentionPass(t, s, 1)
	if counter.full["(*Service).retainLocked"] != 0 {
		t.Fatal("retention loaded a job with nothing due", counter.full)
	}
	s.clock.(*elapsedtest.Fake).Advance(ap.BodyRetention)
	retentionPass(t, s, 0)
	got, err := store.LoadFacts(final.RequestID)
	if err != nil || got.BodiesRemoved == nil || counter.full["(*Service).retainLocked"] != 1 {
		t.Fatal("the due removal", err, counter.full)
	}
}
