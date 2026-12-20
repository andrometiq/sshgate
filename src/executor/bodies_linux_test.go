//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

type bodyCommitter interface {
	StageBodies(ap.R2, int, ap.StepResult) error
	Commit(ap.R2) error
}

// commitWithBodies stages every retained body of job, as AfterStep does before
// each result commit, then commits it: for fixtures built with ApplyJob.
func commitWithBodies(store bodyCommitter, job ap.R2) error {
	if job.BodiesRemoved == nil {
		for i, step := range job.Steps {
			if r := step.Result; r != nil && len(r.Stdout)+len(r.Stderr) > 0 {
				if err := store.StageBodies(job, i+1, *r); err != nil {
					return err
				}
			}
		}
	}
	return store.Commit(job)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// outputResult is a succeeded, untruncated result with these bodies.
func outputResult(stdout, stderr []byte) ap.StepResult {
	zero := 0
	return ap.StepResult{Status: ap.StepSucceeded, ExitCode: &zero, Stdout: stdout, Stderr: stderr,
		StdoutBytes: int64(len(stdout)), StderrBytes: int64(len(stderr)), StdoutSHA256: sha256Hex(stdout), StderrSHA256: sha256Hex(stderr)}
}

// twoStepJob is an acknowledged job of two signed writes, nothing run.
func twoStepJob(t *testing.T, n int) ap.R2 {
	t.Helper()
	d := st.JobDraft(st.ID(n), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/one", 60), st.Write("touch /tmp/two", 60))
	hash, err := ap.DraftHash(d)
	if err != nil {
		t.Fatal(err)
	}
	token := st.Token(d.RequestID)
	return ap.R2{Version: ap.R2Version, RequestID: d.RequestID, InputHash: hash, Draft: d, DraftHash: hash, CreatedAt: st.T0,
		Reservation: int64(ap.R2Reservation(d, ap.PermittedOutputBytes(d))), ClaimToken: hex.EncodeToString(token[:]), SignerAck: hash,
		Steps: []ap.JobStep{{Ordinal: 1}, {Ordinal: 2}}}
}

// recordStep marks step k and records result, in memory.
func recordStep(t *testing.T, job ap.R2, k int, result ap.StepResult) ap.R2 {
	t.Helper()
	job = dispatchFixture(t, job, k)
	next, answer := ap.ApplyJob(job, ap.RecordResult{Ordinal: k, Result: result}, ap.Now{Wall: st.T0}, st.Epoch(1))
	if !answer.Changed {
		t.Fatal(answer)
	}
	return next
}

func applyFixture(t *testing.T, job ap.R2, cmd ap.JobCommand, at time.Time) ap.R2 {
	t.Helper()
	next, answer := ap.ApplyJob(job, cmd, ap.Now{Wall: at}, st.Epoch(1))
	if !answer.Changed {
		t.Fatalf("%T: %+v", cmd, answer)
	}
	return next
}

// bodyFiles reads the body directory: each b- file's name and contents.
func bodyFiles(t *testing.T, local *Local) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(local.bodies.Name())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "b-") {
			body, err := os.ReadFile(filepath.Join(local.bodies.Name(), entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files[entry.Name()] = body
		}
	}
	return files
}

func streamName(job ap.R2, ordinal int, stderr bool, body []byte) string {
	return bodyName(ap.JobKey(job.RequestID), ap.StoredBody{Ordinal: ordinal, Stderr: stderr, Digest: sha256Hex(body)})
}

func requireBodyFiles(t *testing.T, local *Local, want map[string][]byte) {
	t.Helper()
	got := bodyFiles(t, local)
	if len(got) != len(want) {
		t.Fatalf("body files %d; want %d: %v", len(got), len(want), got)
	}
	for name, body := range want {
		if !bytes.Equal(got[name], body) {
			t.Fatalf("%s holds %q; want %q", name, got[name], body)
		}
	}
}

func TestBodyStoreStoredForm(t *testing.T) {
	t.Parallel()
	local, s, dir := jobStore(t)
	stdout, stderr := []byte{0, 0xff, '"', '\n', '<'}, []byte("err")
	job := twoStepJob(t, 1)
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	job = recordStep(t, job, 1, outputResult(stdout, stderr))
	if err := s.Commit(job); err == nil || !strings.Contains(err.Error(), "not a verified body") {
		t.Fatal("committed an unstaged body", err)
	}
	requireBodyFiles(t, local, nil)
	if err := s.StageBodies(job, 1, *job.Steps[0].Result); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(filepath.Join(dir, ap.JobKey(job.RequestID)))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(record, []byte(`"stdout":`)) || bytes.Contains(record, []byte(`"stderr":`)) {
		t.Fatalf("record holds a body: %s", record)
	}
	out, errName := streamName(job, 1, false, stdout), streamName(job, 1, true, stderr)
	requireBodyFiles(t, local, map[string][]byte{out: stdout, errName: stderr})
	for _, name := range []string{out, errName} {
		info, err := os.Lstat(filepath.Join(local.bodies.Name(), name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || len(name) != 124 {
			t.Fatal("body file", name, info, err)
		}
	}
	facts, err := s.LoadFacts(job.RequestID)
	if err != nil || len(facts.Steps[0].Result.Stdout)+len(facts.Steps[0].Result.Stderr) != 0 || facts.Steps[0].Result.StdoutSHA256 != sha256Hex(stdout) {
		t.Fatal("facts", err)
	}
	want, err := ap.EncodeR2(job)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	loaded, err := s.Load(job.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ap.EncodeR2(loaded); err != nil || !bytes.Equal(got, want) {
		t.Fatal("restart changed the full record", err)
	}
	if files, err := s.List(); err != nil || len(files[0].BodyLengths) != 2 || files[0].EncodedBytes != int64(len(record)) {
		t.Fatal("metadata", files, err)
	}
}

var updateGolden = flag.Bool("update", false, "rewrite testdata/stored-form")

// The stored form of a fixed job, its record and its body files, is pinned.
// A deliberate change: go test -run TestBodyStoreGolden -update ./src/executor/
func TestBodyStoreGolden(t *testing.T) {
	t.Parallel()
	local, s, dir := jobStore(t)
	job := twoStepJob(t, 1)
	job = recordStep(t, job, 1, outputResult([]byte("first\n"), []byte("warning\n")))
	job = recordStep(t, job, 2, outputResult([]byte{0, 1, 0xfe, 0xff}, nil))
	if err := commitWithBodies(s, job); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "stored-form")
	got := bodyFiles(t, local)
	record, err := os.ReadFile(filepath.Join(dir, ap.JobKey(job.RequestID)))
	if err != nil {
		t.Fatal(err)
	}
	got[ap.JobKey(job.RequestID)] = record
	if *updateGolden {
		if err := os.RemoveAll(golden); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(golden, 0755); err != nil {
			t.Fatal(err)
		}
		for name, body := range got {
			if err := os.WriteFile(filepath.Join(golden, name), body, 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	entries, err := os.ReadDir(golden)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(got) || len(got) != 4 {
		t.Fatalf("%d golden files; stored %d", len(entries), len(got))
	}
	for _, entry := range entries {
		want, err := os.ReadFile(filepath.Join(golden, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[entry.Name()], want) {
			t.Fatalf("%s differs from its golden", entry.Name())
		}
	}
}

func TestStageBodiesTakesNoExecutorLock(t *testing.T) {
	t.Parallel()
	_, store := retentionStore(t)
	s, _ := waiterService(t, 0)
	s.store = store
	job := dispatchFixture(t, twoStepJob(t, 1), 1)
	if err := store.Commit(job); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	store.mu.Lock()
	defer store.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- store.StageBodies(job, 1, outputResult([]byte("out"), []byte("err"))) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("staging waited for an executor lock")
	}
}

func TestBodyStorePrivateCopies(t *testing.T) {
	t.Parallel()
	local, s, _ := jobStore(t)
	job := dispatchFixture(t, twoStepJob(t, 1), 1)
	if err := s.Commit(job); err != nil {
		t.Fatal(err)
	}
	caller := []byte("original")
	if err := s.StageBodies(job, 1, outputResult(caller, nil)); err != nil {
		t.Fatal(err)
	}
	caller[0] = 'X'
	job = applyFixture(t, job, ap.RecordResult{Ordinal: 1, Result: outputResult([]byte("original"), nil)}, st.T0)
	if err := s.Commit(job); err != nil {
		t.Fatal("staging kept the caller's slice", err)
	}
	name := streamName(job, 1, false, []byte("original"))
	requireBodyFiles(t, local, map[string][]byte{name: []byte("original")})
	loaded, err := s.Load(job.RequestID)
	if err != nil || string(loaded.Steps[0].Result.Stdout) != "original" {
		t.Fatal("load", err)
	}
	loaded.Steps[0].Result.Stdout[0] = 'Y'
	if again, err := s.Load(job.RequestID); err != nil || string(again.Steps[0].Result.Stdout) != "original" {
		t.Fatal("load shared its bytes", err)
	}
	if err := s.Commit(loaded); err == nil {
		t.Fatal("committed a changed body under its old digest")
	}
	requireBodyFiles(t, local, map[string][]byte{name: []byte("original")})
}

// F13: each staging failure class, through AfterStep and the body-store seam.
func TestAfterStepBodyFailureClasses(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"enospc", "edquot", "eio", "unsafe", "uncertain", "stopped", "closed"} {
		t.Run(kind, func(t *testing.T) {
			s, mem, _, request := commandFixture(t)
			local, disk := retentionStore(t)
			job := mem.jobs[request.Input.RequestID]
			job.SignerAck = job.DraftHash
			job = applyFixture(t, job, ap.MarkStep{Ordinal: 1}, st.T0)
			if err := disk.Commit(job); err != nil {
				t.Fatal(err)
			}
			s.store = disk
			writes := 0
			disk.bodyUpdate = func(fn func(*securestate.Transaction) error) error {
				if writes++; writes == 1 {
					return disk.bodyDisk.Update(fn)
				}
				switch kind {
				case "enospc":
					return fmt.Errorf("securestate: write temp: %w", unix.ENOSPC)
				case "edquot":
					return fmt.Errorf("securestate: write temp: %w", unix.EDQUOT)
				case "eio":
					return fmt.Errorf("securestate: fsync temp: %w", unix.EIO)
				case "unsafe":
					return fmt.Errorf("%w: temp", securestate.ErrUnsafe)
				case "uncertain":
					if err := disk.bodyDisk.Update(fn); err != nil {
						return err
					}
					return fmt.Errorf("%w: injected", securestate.ErrCommitUncertain)
				}
				return disk.bodyDisk.Update(fn)
			}
			switch kind {
			case "stopped":
				s.Close()
			case "closed":
				disk.Close()
			}
			stdout, stderr := []byte("out"), []byte("err")
			result := outputResult(stdout, stderr)
			actor := &commandActor{service: s, id: job.RequestID, job: &job}
			err := actor.AfterStep(1, result)
			switch kind {
			case "enospc", "edquot":
				if err != nil {
					t.Fatal("a disk refusal is not fatal", err)
				}
				got, err := disk.Load(job.RequestID)
				r := got.Steps[0].Result
				if err != nil || r == nil || !r.BodiesUnstorable || len(r.Stdout) != 0 || r.StdoutSHA256 != result.StdoutSHA256 || r.StderrBytes != 3 {
					t.Fatal("fallback result", r, err)
				}
				counts := disk.BodyCounts()
				if counts.DiskRefusals != 1 || counts.PendingFiles != 1 || counts.PendingBytes != 3 {
					t.Fatalf("counts %+v", counts)
				}
				requireBodyFiles(t, local, map[string][]byte{streamName(job, 1, false, stdout): stdout})
				disk.bodyUpdate = disk.bodyDisk.Update // the disk has room again
				if err := disk.DrainBodies(); err != nil {
					t.Fatal(err)
				}
				requireBodyFiles(t, local, nil)
			case "eio", "unsafe":
				if err == nil || isDiskRefusal(err) {
					t.Fatal("not fatal", err)
				}
				got, err := disk.Load(job.RequestID)
				if err != nil || got.Steps[0].Result != nil {
					t.Fatal("a fatal staging committed a result", err)
				}
				requireBodyFiles(t, local, map[string][]byte{streamName(job, 1, false, stdout): stdout})
			case "uncertain":
				if !errors.Is(err, securestate.ErrCommitUncertain) {
					t.Fatal(err)
				}
				if _, err := disk.LoadFacts(job.RequestID); !errors.Is(err, securestate.ErrCommitUncertain) {
					t.Fatal("not poisoned", err)
				}
				if err := disk.Commit(job); !errors.Is(err, securestate.ErrCommitUncertain) {
					t.Fatal("poisoned commit", err)
				}
				disk.Close()
				reopened, err := local.OpenJobStore()
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				got, err := reopened.Load(job.RequestID)
				if err != nil || got.Steps[0].Result != nil || got.Steps[0].Marker == nil {
					t.Fatal("restart", err)
				}
				requireBodyFiles(t, local, nil)
			case "stopped", "closed":
				if err == nil {
					t.Fatal("staged after the stop")
				}
				if writes != 0 {
					t.Fatal("wrote a body after the stop")
				}
				requireBodyFiles(t, local, nil)
			}
		})
	}
}

// §5 and §6 rows 5, 9 and 12: a lost body reads as bodies_unstorable; the
// sweep keeps referenced and quarantined files and nothing else.
func TestBodyStoreStartupLostAndSweep(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"missing", "oversize", "mismatch", "count"} {
		t.Run(kind, func(t *testing.T) {
			local, s, dir := jobStore(t)
			out1, err1, out2 := []byte("out1"), []byte("err1"), []byte("out2")
			job := twoStepJob(t, 1)
			job = recordStep(t, job, 1, outputResult(out1, err1))
			job = recordStep(t, job, 2, outputResult(out2, nil))
			quarantined := recordStep(t, twoStepJob(t, 2), 1, outputResult([]byte("q"), nil))
			for _, j := range []ap.R2{job, quarantined} {
				if err := commitWithBodies(s, j); err != nil {
					t.Fatal(err)
				}
			}
			s.Close()
			record := filepath.Join(dir, ap.JobKey(quarantined.RequestID))
			if err := os.WriteFile(record, append(mustRead(t, record), '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			bodies := local.bodies.Name()
			lostName := streamName(job, 1, false, out1)
			kept := map[string]int64{streamName(job, 1, true, err1): 4, streamName(quarantined, 1, false, []byte("q")): 1}
			switch kind {
			case "missing":
				os.Remove(filepath.Join(bodies, lostName))
			case "oversize":
				writeBody(t, bodies, lostName, bytes.Repeat([]byte("x"), int(ap.StreamOutputCap(job.Draft))+1))
				kept[lostName] = ap.StreamOutputCap(job.Draft) + 1
			case "mismatch":
				writeBody(t, bodies, lostName, []byte("OUT1"))
				kept[lostName] = 4
			case "count":
				stored, err := ap.DecodeR2Stored(mustRead(t, filepath.Join(dir, ap.JobKey(job.RequestID))))
				if err != nil {
					t.Fatal(err)
				}
				stored.Steps[0].Result.StdoutBytes++
				b, err := ap.Canonical(stored)
				if err != nil {
					t.Fatal(err)
				}
				writeBody(t, dir, ap.JobKey(job.RequestID), b)
				kept[lostName] = 4
			}
			stray := []string{
				streamName(job, 3, false, []byte("x")),
				streamName(twoStepJob(t, 9), 1, true, []byte("x")),
			}
			for _, name := range stray {
				writeBody(t, bodies, name, []byte("x"))
			}
			s, err := local.OpenJobStore()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { s.Close() }()
			got, err := s.Load(job.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			r := got.Steps[0].Result
			if !r.BodiesUnstorable || len(r.Stdout)+len(r.Stderr) != 0 || r.StdoutSHA256 != sha256Hex(out1) || r.StderrSHA256 != sha256Hex(err1) {
				t.Fatal("lost result", r)
			}
			if !bytes.Equal(got.Steps[1].Result.Stdout, out2) {
				t.Fatal("a later step lost its body")
			}
			if counts := s.BodyCounts(); counts.Lost != 1 {
				t.Fatalf("counts %+v", counts)
			}
			files := bodyFiles(t, local)
			var keptBytes int64
			for name, size := range kept {
				keptBytes += size
				if int64(len(files[name])) != size {
					t.Fatal("kept file removed", name)
				}
			}
			for _, name := range stray {
				if _, ok := files[name]; ok {
					t.Fatal("unreferenced file kept", name)
				}
			}
			if len(files) != len(kept)+1 {
				t.Fatal("files", len(files))
			}
			if uncounted, err := s.UncountedBytes(); err != nil || uncounted != keptBytes {
				t.Fatal("uncounted", uncounted, keptBytes, err)
			}
			// Startup never rewrites a record.
			jobRecord := filepath.Join(dir, ap.JobKey(job.RequestID))
			if stored, err := ap.DecodeR2Stored(mustRead(t, jobRecord)); err != nil || stored.Steps[0].Result.BodiesUnstorable {
				t.Fatal("startup rewrote the record", err)
			}
			// The job's next commit records the loss, sizes and digests
			// kept, and the lost result's files become unreferenced.
			settled := applyFixture(t, got, ap.SettleReport{Result: ap.ReportResult{State: ap.ReportAcked}}, st.T0)
			if err := s.Commit(settled); err != nil {
				t.Fatal(err)
			}
			stored, err := ap.DecodeR2Stored(mustRead(t, jobRecord))
			if r := stored.Steps[0].Result; err != nil || !r.BodiesUnstorable || r.StdoutSHA256 != sha256Hex(out1) || r.StderrBytes != 4 {
				t.Fatal("the loss was not recorded", err)
			}
			if uncounted, _ := s.UncountedBytes(); uncounted != keptBytes {
				t.Fatal("the lost result's files are no longer charged", uncounted, keptBytes)
			}
			if err := s.DrainBodies(); err != nil {
				t.Fatal(err)
			}
			q := streamName(quarantined, 1, false, []byte("q"))
			if files := bodyFiles(t, local); len(files) != 2 || files[q] == nil || files[streamName(job, 2, false, out2)] == nil {
				t.Fatal("the lost result's files stayed", files)
			}
			if uncounted, _ := s.UncountedBytes(); uncounted != 1 {
				t.Fatal("uncounted after the drain", uncounted)
			}
			// Its charge is the inline formula's for the durably lost result.
			facts, err := s.LoadFacts(job.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			full, err := s.Load(job.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			list, err := s.List()
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range list {
				if f.RequestID == job.RequestID {
					if charge, err := R2FinalCharge(facts, f.BodyLengths); err != nil || charge != oldFinalCharge(t, full) {
						t.Fatal("charge", charge, oldFinalCharge(t, full), err)
					}
				}
			}
			// A restart reads the recorded loss without a lost set.
			s.Close()
			s, err = local.OpenJobStore()
			if err != nil {
				t.Fatal(err)
			}
			again, err := s.Load(job.RequestID)
			if err != nil || !again.Steps[0].Result.BodiesUnstorable || !bytes.Equal(again.Steps[1].Result.Stdout, out2) || s.BodyCounts().Lost != 0 {
				t.Fatal("restart after the recorded loss", err, s.BodyCounts())
			}
			// Row 12: a deleted job's leftover files are unlinked later.
			if err := s.Remove(job.RequestID); err != nil {
				t.Fatal(err)
			}
			if err := s.DrainBodies(); err != nil {
				t.Fatal(err)
			}
			if files := bodyFiles(t, local); len(files) != 1 || files[q] == nil {
				t.Fatal("leftovers", files)
			}
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeBody(t *testing.T, dir, name string, body []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestBodyStoreUnsafeEntriesRefuseStartup(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"unknown-name", "ordinal-00", "uppercase-digest", "symlink", "directory", "fifo", "mode", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			local, s, _ := jobStore(t)
			s.Close()
			bodies := local.bodies.Name()
			name := streamName(twoStepJob(t, 1), 1, false, []byte("x"))
			path := filepath.Join(bodies, name)
			var err error
			switch kind {
			case "unknown-name":
				err = os.WriteFile(filepath.Join(bodies, "unexpected"), nil, 0600)
			case "ordinal-00":
				err = os.WriteFile(filepath.Join(bodies, strings.Replace(name, "-01-", "-00-", 1)), nil, 0600)
			case "uppercase-digest":
				err = os.WriteFile(filepath.Join(bodies, name[:60]+strings.ToUpper(name[60:])), nil, 0600)
			case "symlink":
				err = os.Symlink("/dev/null", path)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			case "mode":
				if err = os.WriteFile(path, []byte("x"), 0600); err == nil {
					err = os.Chmod(path, 0644)
				}
			case "hardlink":
				if err = os.WriteFile(path, []byte("x"), 0600); err == nil {
					err = os.Link(path, filepath.Join(bodies, streamName(twoStepJob(t, 2), 1, false, []byte("x"))))
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if opened, err := local.OpenJobStore(); err == nil {
				opened.Close()
				t.Fatal("unsafe body store opened")
			}
		})
	}
}

// §7: unlinks run off Service.mu, except under admission's pressure; an
// uncertain unlink poisons; a definite failure stays pending and is retried.
func TestBodyDeletion(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"age", "uncertain", "definite", "restart", "pressure"} {
		t.Run(kind, func(t *testing.T) {
			local, store := retentionStore(t)
			s, _ := waiterService(t, 0)
			s.store = store
			job := retentionJob(t, 1, true, true)
			at := st.T0
			job.FirstDeliveredAt = &at
			if err := commitWithBodies(store, job); err != nil {
				t.Fatal(err)
			}
			body := job.Steps[0].Result.Stdout
			requireBodyFiles(t, local, map[string][]byte{streamName(job, 1, false, body): body})
			unlinks, held := 0, false
			var fail error
			var logged []string
			store.logf = func(format string, args ...any) {
				if !store.bodyMu.TryLock() {
					t.Error("logged under bodyMu")
				} else {
					store.bodyMu.Unlock()
				}
				logged = append(logged, fmt.Sprintf(format, args...))
			}
			store.bodyUpdate = func(fn func(*securestate.Transaction) error) error {
				unlinks++
				if held = !s.mu.TryLock(); !held {
					s.mu.Unlock()
				}
				if fail != nil {
					return fail
				}
				err := store.bodyDisk.Update(fn)
				if err == nil && kind == "uncertain" {
					err = fmt.Errorf("%w: injected", securestate.ErrCommitUncertain)
				}
				return err
			}
			clock := s.clock.(*elapsedtest.Fake)
			if kind == "pressure" {
				clock.Advance(2 * 24 * time.Hour)
				charge, err := R2FinalCharge(job, inlineBodyLengths(job))
				if err != nil {
					t.Fatal(err)
				}
				s.budgetLimit = charge
				retentionPass(t, s, 1)
				got, err := store.LoadFacts(job.RequestID)
				if err != nil || got.BodiesRemoved == nil || got.BodiesRemoved.Cause != ap.BodiesRemovedBudget || !held {
					t.Fatal("pressure did not unlink in place", err, held)
				}
				requireBodyFiles(t, local, nil)
				return
			}
			if kind == "definite" || kind == "restart" {
				fail = errors.New("injected unlink failure")
			}
			clock.Advance(7 * 24 * time.Hour)
			s.mu.Lock()
			s.projectRetentionLocked(job)
			s.mu.Unlock()
			err := s.retainDue()
			switch kind {
			case "age":
				got, loadErr := store.LoadFacts(job.RequestID)
				if err != nil || loadErr != nil || got.BodiesRemoved == nil || held || unlinks != 1 {
					t.Fatal("age path", err, loadErr, held, unlinks)
				}
				requireBodyFiles(t, local, nil)
			case "uncertain":
				if !errors.Is(err, securestate.ErrCommitUncertain) {
					t.Fatal(err)
				}
				if _, err := store.LoadFacts(job.RequestID); !errors.Is(err, securestate.ErrCommitUncertain) {
					t.Fatal("not poisoned", err)
				}
			case "definite":
				counts := store.BodyCounts()
				if err != nil || counts.PendingFiles != 1 || counts.UnlinkFailures != 1 || len(logged) != 1 {
					t.Fatalf("definite failure: %v %+v %q", err, counts, logged)
				}
				if uncounted, _ := store.UncountedBytes(); uncounted != int64(len(body)) {
					t.Fatal("pending bytes not charged", uncounted)
				}
				// Backoff: retried after 1, 2 and 4 skipped drains; logged once.
				for range 10 {
					if err := s.retainDue(); err != nil {
						t.Fatal(err)
					}
				}
				if counts := store.BodyCounts(); counts.UnlinkFailures != 4 || counts.PendingFiles != 1 || len(logged) != 1 {
					t.Fatalf("backoff: %+v, %d log lines", counts, len(logged))
				}
				fail = nil
				for range 9 {
					if err := s.retainDue(); err != nil {
						t.Fatal(err)
					}
				}
				if store.BodyCounts().PendingFiles != 0 {
					t.Fatal("not retried after the backoff")
				}
				requireBodyFiles(t, local, nil)
				if uncounted, _ := store.UncountedBytes(); uncounted != 0 {
					t.Fatal("still charged", uncounted)
				}
			case "restart":
				// Row 9: removed in the record, not yet unlinked; the restart sweeps.
				if err != nil {
					t.Fatal(err)
				}
				store.Close()
				reopened, err := local.OpenJobStore()
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				requireBodyFiles(t, local, nil)
				s.store = reopened
				response, _, err := s.awaitSnapshot([]string{job.RequestID}, true)
				if err != nil || response.Items[0].Job.ResultStatus != "result_expired" {
					t.Fatal("await after restart", response, err)
				}
			}
		})
	}
}

// oldFinalCharge is R2FinalCharge before body files: the inline encoding.
func oldFinalCharge(t *testing.T, job ap.R2) int64 {
	t.Helper()
	if job.ReportResult == nil {
		job.ReportResult = &ap.ReportResult{State: ap.ReportRefused, Code: ap.CodeSubmitWindowClosed}
	}
	if job.FirstDeliveredAt == nil {
		at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
		job.FirstDeliveredAt = &at
	}
	if job.BodiesRemoved == nil {
		job.BodiesRemoved = &ap.BodiesRemoved{Cause: strings.Repeat("x", ap.MaxReasonTokenBytes)}
	}
	b, err := ap.Canonical(job)
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(b))
}

func TestFinalChargeMatchesInlineEncoding(t *testing.T) {
	t.Parallel()
	local, s, _ := jobStore(t)
	truncated := outputResult(bytes.Repeat([]byte("t"), 100), []byte("e"))
	truncated.StdoutBytes, truncated.Truncated = 5000, true
	full := twoStepJob(t, 1)
	full = recordStep(t, full, 1, outputResult(bytes.Repeat([]byte{0xff}, 1000), nil))
	full = recordStep(t, full, 2, truncated)
	settled := applyFixture(t, full, ap.SettleReport{Result: ap.ReportResult{State: ap.ReportAcked}}, st.T0)
	delivered := applyFixture(t, settled, ap.MarkDelivered{}, st.T0)
	removed := applyFixture(t, delivered, ap.RemoveBodies{Cause: ap.BodiesRemovedAge}, st.T0.Add(ap.BodyRetention))
	for i, job := range []ap.R2{full, settled, delivered, removed, ap.LostView(full, []int{1})} {
		got, err := R2FinalCharge(withoutBodies(job), inlineBodyLengths(job))
		if err != nil || got != oldFinalCharge(t, job) {
			t.Fatalf("case %d: charge %d; inline %d (%v)", i, got, oldFinalCharge(t, job), err)
		}
	}
	if err := commitWithBodies(s, settled); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err := local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	files, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	facts, err := s.LoadFacts(settled.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := R2FinalCharge(facts, files[0].BodyLengths); err != nil || got != oldFinalCharge(t, settled) {
		t.Fatal("stored lengths charge", got, err)
	}
}

// loadCounter attributes each load to the function that made it.
type loadCounter struct {
	Store
	mu          sync.Mutex
	full, facts map[string]int
}

func newLoadCounter(store Store) *loadCounter {
	return &loadCounter{Store: store, full: map[string]int{}, facts: map[string]int{}}
}

func (c *loadCounter) Load(id string) (ap.R2, error) {
	c.count(c.full)
	return c.Store.Load(id)
}

func (c *loadCounter) LoadFacts(id string) (ap.R2, error) {
	c.count(c.facts)
	return c.Store.LoadFacts(id)
}

func (c *loadCounter) count(m map[string]int) {
	pc, _, _, _ := runtime.Caller(2)
	name := runtime.FuncForPC(pc).Name()
	c.mu.Lock()
	m[name[strings.LastIndex(name, "/")+len("executor.")+1:]]++
	c.mu.Unlock()
}

func (c *loadCounter) check(t *testing.T, facts ...string) {
	t.Helper()
	// Transitions use snapshotForTransition (not Load); only these callers load full records.
	allowed := map[string]bool{"(*commandActor).next": true, "(*Service).retainLocked": true,
		"(*Service).retainDueJobLocked": true, "(*Service).awaitSnapshot": true, "(*Service).submitNotification": true}
	c.mu.Lock()
	defer c.mu.Unlock()
	for name := range c.full {
		if !allowed[name] {
			t.Errorf("%s loads bodies", name)
		}
	}
	for _, name := range facts {
		if c.facts[name] == 0 {
			t.Errorf("%s made no facts-only load", name)
		}
	}
}

// §4: every reader that needs no body uses LoadFacts.
func TestReadersLoadFactsOnly(t *testing.T) {
	t.Parallel()
	t.Run("command workers", func(t *testing.T) {
		s, mem, signer, request := commandFixture(t, "touch /tmp/one", "touch /tmp/two")
		_, disk := retentionStore(t)
		id := request.Input.RequestID
		if err := disk.Commit(mem.jobs[id]); err != nil {
			t.Fatal(err)
		}
		counter := newLoadCounter(disk)
		s.store = counter
		get := executorwire.GetRequest{ProtoVersion: executorwire.Proto, Kind: executorwire.KindGet, RequestID: id}
		if _, err := s.Get(get); err != nil {
			t.Fatal(err)
		}
		if _, err := s.List(executorwire.ListRequest{ProtoVersion: executorwire.Proto, Kind: executorwire.KindList, Limit: 10}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.awaitSnapshot([]string{id}, true); err != nil {
			t.Fatal(err)
		}
		if _, err := s.refreshWaiter(); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		err := s.admit(1)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if len(counter.full) != 0 {
			t.Fatal("a reader of a live job loaded bodies", counter.full)
		}
		if err := s.StartCommandJobs(signer, commandSSHFunc(successfulSSH)); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			job, err := disk.LoadFacts(id)
			if err == nil && job.ReportResult != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("job did not settle", err)
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := s.Get(get); err != nil {
			t.Fatal(err)
		}
		response, _, err := s.awaitSnapshot([]string{id}, true)
		if err != nil || string(response.Items[0].Job.Results[0].Stdout) != "output" {
			t.Fatal("final await", err)
		}
		s.mu.Lock()
		err = s.admit(1)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		s.delivered([]string{id})
		if _, err := s.SubmitAndNotify(context.Background(), request); err != nil {
			t.Fatal(err)
		}
		s.Close()
		counter.check(t, "(*Service).Get", "(*Service).List", "(*Service).awaitSnapshot", "(*Service).refreshWaiter", "(*Service).admit",
			"(*Service).retainLocked", "(*Service).StartCommandJobs", "(*Service).delivered", "(*Service).submit",
			"(*Service).submitNotification", "(*Service).observeNotification", "(*Service).SubmitAndNotify")
	})
	t.Run("submission", func(t *testing.T) {
		s, _, _, _ := submitService(t)
		defer s.Close()
		counter := newLoadCounter(s.store)
		s.store = counter
		var summary ap.Summary
		s.signer = submitSignerFake{
			submit: func(_ context.Context, draft ap.ApprovalDraft) (ap.Summary, error) {
				summary = notificationSummary(draft, ap.NotificationNotStarted)
				return summary, nil
			},
			get: func(context.Context, string) (ap.Summary, error) {
				answer := summary
				answer.NotificationStatus = ap.NotificationSent
				return answer, nil
			},
		}
		if _, err := s.SubmitAndNotify(context.Background(), submitRequest(t, 1)); err != nil {
			t.Fatal(err)
		}
		counter.check(t, "(*Service).submitNotification", "(*Service).SubmitAndNotify")
	})
}
