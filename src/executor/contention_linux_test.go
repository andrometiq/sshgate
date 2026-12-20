//go:build linux && sshgate_perf

// TestExecutorContention measures 100 concurrent submitters at production
// limits (C2, #33). It is a measurement, too slow for the unit suite under
// -race: run it with
//
//	go test -tags sshgate_perf -count=1 -run TestExecutorContention -v ./src/executor/
//
// EXECUTOR_TEST_CONFIG_PARENT puts the job and body stores on another
// filesystem (roots); the default is /tmp.
//
// Each marker's lock hold is split into segments, timed via the nil-in-production
// Service.commitStage seam and the store's update seam (no time.Now in production code).

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/securestate"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"golang.org/x/sys/unix"
)

// Exercise admission and record rewrites at unchanged production limits. The
// pure transitions stand in for SSH; every marker, body and result reaches
// disk, and each job has one awaiter polling it, as a client would.
func TestExecutorContention(t *testing.T) {
	t.Parallel()
	load, _ := os.ReadFile("/proc/loadavg")
	service, store, _, _ := submitService(t)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(store.local.bodies.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	t.Logf("load=%s config=%s fs_magic=%#x %s", strings.TrimSpace(string(load)), store.local.directory.Name(), fs.Type, dfLine(fs))
	requests := make([]executorwire.SubmitRequest, 100)
	for i := range requests {
		in := submitRequest(t, i+1).Input
		in.Tool, in.Command = "run_batch", ""
		in.Reason = strings.Repeat("<", ap.MaxRationaleBytes)
		in.MaxOutputBytes = ap.MaxStreamOutputBytes
		for j := 0; j < ap.MaxSteps; j++ {
			in.Commands = append(in.Commands, "printf '"+strings.Repeat("<", ap.MaxTotalBytes/ap.MaxSteps-len("printf '' > /tmp/job"))+"' > /tmp/job")
		}
		requests[i] = requestWith(t, in)
	}
	type admission struct {
		id      string
		latency time.Duration
		err     error
	}
	admitted := make(chan admission, len(requests))
	start := make(chan struct{})
	var group sync.WaitGroup
	for _, request := range requests {
		group.Add(1)
		go func(request executorwire.SubmitRequest) {
			defer group.Done()
			<-start
			began := time.Now()
			_, err := service.Submit(request)
			admitted <- admission{request.Input.RequestID, time.Since(began), err}
		}(request)
	}
	close(start)
	group.Wait()
	close(admitted)
	var ids []string
	var admissionLatencies []time.Duration
	refusals := 0
	for result := range admitted {
		if result.err != nil {
			var wire *executorwire.WireError
			if !errors.As(result.err, &wire) || wire.Code != "executor_full" {
				t.Fatal(result.err)
			}
			refusals++
			continue
		}
		ids = append(ids, result.id)
		admissionLatencies = append(admissionLatencies, result.latency)
	}
	if len(ids) == 0 {
		t.Fatal("no jobs admitted")
	}
	sort.Slice(admissionLatencies, func(i, j int) bool { return admissionLatencies[i] < admissionLatencies[j] })
	t.Logf("submitters=100 admitted=%d refused=%d admission_p99=%s", len(ids), refusals, admissionLatencies[(99*len(ids)-1)/100])
	// The output budget fills first, so later markers rewrite maximum-size
	// records. Every body is distinct: its job, ordinal and stream lead it.
	outputSteps := ap.MaxJobOutputBytes / (2 * ap.MaxStreamOutputBytes)
	exit := 0
	makeResult := func(id string, ordinal int) ap.StepResult {
		if ordinal > outputSteps {
			r := ap.NoOutputResult(ap.StepSucceeded, "")
			r.ExitCode = &exit
			return r
		}
		body := func(stream string) ([]byte, string) {
			b := bytes.Repeat([]byte("x"), ap.MaxStreamOutputBytes)
			copy(b, fmt.Sprintf("%s-%02d-%s-", id, ordinal, stream))
			sum := sha256.Sum256(b)
			return b, hex.EncodeToString(sum[:])
		}
		stdout, stdoutSHA := body("o")
		stderr, stderrSHA := body("e")
		return ap.StepResult{Status: ap.StepSucceeded, ExitCode: &exit, Stdout: stdout, Stderr: stderr,
			StdoutBytes: int64(len(stdout)), StderrBytes: int64(len(stderr)), StdoutSHA256: stdoutSHA, StderrSHA256: stderrSHA}
	}
	// The job store's update seam marks where Commit's write begins and ends.
	// Only the goroutine holding service.mu updates curClock; traces is guarded by traceMu.
	var curClock commitClock
	var staging atomic.Int32 // StageBodies calls in flight
	updates := store.update
	store.update = func(fn func(*securestate.Transaction) error) error {
		curClock.updates++
		curClock.updateIn = time.Now()
		err := updates(func(tx *securestate.Transaction) error {
			curClock.txIn, curClock.stagers = time.Now(), int(staging.Load())
			err := fn(tx)
			curClock.txOut = time.Now()
			return err
		})
		return err
	}
	type commitRecord struct {
		loaded, applied, encoded, locked, done time.Time
		job                                    ap.R2
		c                                      commitClock
		encodedBytes                           int64
		complete                               bool
	}
	var traceMu sync.Mutex
	traces := make(map[string]*commitRecord, len(ids))
	service.commitStage = func(id, stage string, job *ap.R2) {
		now := time.Now()
		traceMu.Lock()
		rec := traces[id]
		if rec == nil {
			rec = &commitRecord{}
			traces[id] = rec
		}
		switch stage {
		case "loaded":
			rec.loaded = now
		case "applied":
			rec.applied = now
		case "encoded":
			rec.encoded = now
		case "locked":
			rec.locked = now
			curClock = commitClock{}
		case "done":
			rec.done = now
			rec.job = *job
			rec.c = curClock
			rec.encodedBytes = store.files[ap.JobKey(id)].EncodedBytes
			rec.complete = true
		}
		traceMu.Unlock()
	}
	// transition drives the real production (*commandActor).commit path
	// (including stopping check, currentGen, commitPrepared and jobCommittedLocked).
	transition := func(id string, command ap.JobCommand, began time.Time) (ap.R2, int64, holdTiming, error) {
		actor := &commandActor{service: service, id: id}
		if err := actor.commit(command); err != nil {
			return ap.R2{}, 0, holdTiming{}, err
		}
		traceMu.Lock()
		rec := traces[id]
		delete(traces, id)
		traceMu.Unlock()
		if rec == nil || !rec.complete {
			return ap.R2{}, 0, holdTiming{}, fmt.Errorf("%T: commit produced no trace", command)
		}
		c := rec.c
		return rec.job, rec.encodedBytes, holdTiming{
			segments: [segmentCount]time.Duration{rec.locked.Sub(rec.encoded), rec.loaded.Sub(began), rec.applied.Sub(rec.loaded),
				rec.encoded.Sub(rec.applied), c.txIn.Sub(c.updateIn), c.txOut.Sub(c.txIn), rec.done.Sub(c.txOut),
				rec.done.Sub(rec.locked), rec.done.Sub(began)},
			stagers: c.stagers, updates: c.updates,
		}, nil
	}
	var written int64
	for _, id := range ids {
		written += store.files[ap.JobKey(id)].EncodedBytes
		job, err := store.LoadFacts(id)
		if err != nil {
			t.Fatal(err)
		}
		_, ackBytes, _, err := transition(id, ap.SignerAck{PlanHash: job.DraftHash}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		written += ackBytes
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var awaiters sync.WaitGroup
	for _, id := range ids {
		awaiters.Add(1)
		go func(id string) {
			defer awaiters.Done()
			for ctx.Err() == nil {
				response, err := service.Await(ctx, executorwire.AwaitRequest{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, RequestIDs: []string{id}, WaitSeconds: 55})
				if err != nil {
					return
				}
				if job := response.Items[0].Job; job != nil && job.ExecutionStatus == ap.JobFinal {
					return
				}
			}
		}(id)
	}
	var writtenMu sync.Mutex
	var bodyBytes int64
	latencies := make(chan time.Duration, len(ids)*ap.MaxSteps)
	resultLatencies := make(chan time.Duration, len(ids)*ap.MaxSteps)
	var markerHolds, resultHolds []holdTiming
	stopJournal := sampleJournal(t, store.local.directory.Name())
	start = make(chan struct{})
	for _, id := range ids {
		group.Add(1)
		go func(id string) {
			defer group.Done()
			<-start
			for ordinal := 1; ordinal <= ap.MaxSteps; ordinal++ {
				began := time.Now()
				job, encoded, hold, err := transition(id, ap.MarkStep{Ordinal: ordinal}, began)
				if err != nil {
					t.Error(err)
					return
				}
				latencies <- hold.segments[segTotal]
				// AfterStep: bodies are durable before the result commits, outside every executor lock.
				result := makeResult(id, ordinal)
				staging.Add(1)
				err = store.StageBodies(job, ordinal, result)
				staging.Add(-1)
				if err != nil {
					t.Error(err)
					return
				}
				began = time.Now()
				_, resEncoded, resHold, err := transition(id, ap.RecordResult{Ordinal: ordinal, Result: result}, began)
				if err != nil {
					t.Error(err)
					return
				}
				resultLatencies <- resHold.segments[segTotal]
				writtenMu.Lock()
				markerHolds = append(markerHolds, hold)
				resultHolds = append(resultHolds, resHold)
				written += encoded + resEncoded
				bodyBytes += int64(len(result.Stdout) + len(result.Stderr))
				writtenMu.Unlock()
			}
		}(id)
	}
	close(start)
	group.Wait()
	cancel()
	awaiters.Wait()
	stopJournal()
	if err := unix.Fstatfs(int(store.local.bodies.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	t.Logf("after the steps, before cleanup: %s", dfLine(fs))
	close(latencies)
	close(resultLatencies)
	percentiles := func(c chan time.Duration) []time.Duration {
		var samples []time.Duration
		for d := range c {
			samples = append(samples, d)
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		return samples
	}
	samples, results := percentiles(latencies), percentiles(resultLatencies)
	if len(samples) != len(ids)*ap.MaxSteps || len(results) != len(samples) {
		t.Fatalf("markers=%d results=%d want=%d", len(samples), len(results), len(ids)*ap.MaxSteps)
	}
	// Nothing dedupes: one file per job, output step and stream.
	entries, err := os.ReadDir(store.local.bodies.Name())
	if err != nil {
		t.Fatal(err)
	}
	perJob := map[string]int{}
	var onDisk int64
	files := 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "b-") {
			continue // the store's lock file
		}
		files++
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		key, _ := bodyKey(entry.Name())
		perJob[key]++
		onDisk += info.Size()
	}
	for _, id := range ids {
		if n := perJob[ap.JobKey(id)]; n != 2*outputSteps || n != 8 {
			t.Fatalf("%s has %d body files; want 8", id, n)
		}
	}
	if want := int64(len(ids)) * 8 * ap.MaxStreamOutputBytes; onDisk != want || bodyBytes != want {
		t.Fatalf("body bytes on disk %d, staged %d; want %d", onDisk, bodyBytes, want)
	}
	p99 := samples[(99*len(samples)-1)/100]
	t.Logf("record_bytes_written=%d body_bytes=%d body_files=%d awaiters=%d", written, onDisk, files, len(ids))
	t.Logf("marker_commits=%d marker_p50=%s marker_p99=%s marker_max=%s result_p99=%s result_max=%s", len(samples),
		samples[len(samples)/2], p99, samples[len(samples)-1], results[(99*len(results)-1)/100], results[len(results)-1])
	logHolds(t, "marker", markerHolds)
	logHolds(t, "result", resultHolds)
	calibrateCommit(t, store.JobStore, ids)
	if p99 > time.Second {
		t.Fatalf("marker p99 %s exceeds 1s; durable-format design required", p99)
	}
}

// The segments of one transition, in order: waiting for service.mu, Load,
// ApplyJobVerified, Commit before its write (JobStore.mu, validateStoredJob,
// EncodeR2Stored, servedEntry), securestate.Update before the callback (store
// mutex, flock, directory fsync), WriteFile (write, fsync, rename, directory
// fsync), and the rest of Commit; then the lock hold and the total.
const (
	segWait = iota
	segLoad
	segApply
	segEncode
	segTxOpen
	segWrite
	segAfter
	segHold
	segTotal
	segmentCount
)

var segmentNames = [segmentCount]string{"wait_mu", "load", "apply", "pre_write", "tx_open", "write", "after", "hold", "total"}

type holdTiming struct {
	segments [segmentCount]time.Duration
	stagers  int // StageBodies in flight when the record write began
	updates  int // job-store transactions in the Commit
}

type commitClock struct {
	updateIn, txIn, txOut time.Time
	stagers, updates      int
}

// logHolds logs p50, p99 and max of every segment, then the mean segments of
// the slowest 1% by total, and the staging writes in flight.
func logHolds(t *testing.T, kind string, holds []holdTiming) {
	t.Helper()
	if len(holds) == 0 {
		return
	}
	var line strings.Builder
	for seg := range segmentCount {
		values := make([]time.Duration, len(holds))
		for i, h := range holds {
			values[i] = h.segments[seg]
		}
		sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
		fmt.Fprintf(&line, " %s=%s/%s/%s", segmentNames[seg], ms(values[len(values)/2]), ms(values[(99*len(values)-1)/100]), ms(values[len(values)-1]))
	}
	t.Logf("%s segments p50/p99/max (ms):%s", kind, line.String())
	sorted := append([]holdTiming(nil), holds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].segments[segTotal] > sorted[j].segments[segTotal] })
	tail := sorted[:max(1, len(sorted)/100)]
	line.Reset()
	stagers, updates := 0, 0
	for seg := range segmentCount {
		var sum time.Duration
		for _, h := range tail {
			sum += h.segments[seg]
		}
		fmt.Fprintf(&line, " %s=%s", segmentNames[seg], ms(sum/time.Duration(len(tail))))
	}
	allStagers := 0
	for _, h := range holds {
		allStagers += h.stagers
		updates += h.updates
	}
	for _, h := range tail {
		stagers += h.stagers
	}
	t.Logf("%s slowest %d by total, mean (ms):%s", kind, len(tail), line.String())
	t.Logf("%s staging writes in flight at the record write: mean %.2f, slowest 1%% %.2f; job-store transactions per commit %.2f (3 fsyncs each)",
		kind, float64(allStagers)/float64(len(holds)), float64(stagers)/float64(len(tail)), float64(updates)/float64(len(holds)))
}

func ms(d time.Duration) string {
	return strconv.FormatFloat(float64(d)/float64(time.Millisecond), 'f', 1, 64)
}

func dfLine(fs unix.Statfs_t) string {
	used := fs.Blocks - fs.Bfree
	return fmt.Sprintf("free=%dMiB use=%d%%", fs.Bavail*uint64(fs.Bsize)>>20, (100*used+used+fs.Bavail-1)/(used+fs.Bavail))
}

// calibrateCommit times Commit's pre-write work alone, uncontended, on each
// job's final record: it apportions the pre_write segment.
func calibrateCommit(t *testing.T, store *JobStore, ids []string) {
	t.Helper()
	var validate, encode, served time.Duration
	var recordBytes int64
	for _, id := range ids {
		job, err := store.Load(id)
		if err != nil {
			t.Fatal(err)
		}
		key := ap.JobKey(id)
		verified := store.VerifiedBodies(id)
		available := map[string]bool{}
		for _, name := range store.files[key].names {
			available[name] = true
		}
		began := time.Now()
		if err := validateStoredJob(job); err != nil {
			t.Fatal(err)
		}
		validated := time.Now()
		record, err := ap.EncodeR2Stored(job, verified, nil)
		if err != nil {
			t.Fatal(err)
		}
		encoded := time.Now()
		if _, err := servedEntry(key, job, record, verified, available); err != nil {
			t.Fatal(err)
		}
		validate, encode, served = validate+validated.Sub(began), encode+encoded.Sub(validated), served+time.Since(encoded)
		recordBytes += int64(len(record))
	}
	n := time.Duration(len(ids))
	t.Logf("pre_write calibration, uncontended, final records (mean ms): validateStoredJob=%s EncodeR2Stored=%s servedEntry=%s record_bytes=%d",
		ms(validate/n), ms(encode/n), ms(served/n), recordBytes/int64(len(ids)))
}

// sampleJournal reads the jbd2 statistics of dir's filesystem every 100 ms
// until stopped, then logs the journal commits made during the run and the
// kernel's running average commit time. tmpfs has none.
func sampleJournal(t *testing.T, dir string) (stop func()) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	uevent, _ := os.ReadFile(fmt.Sprintf("/sys/dev/block/%d:%d/uevent", unix.Major(st.Dev), unix.Minor(st.Dev)))
	var device string
	for _, line := range strings.Split(string(uevent), "\n") {
		if name, ok := strings.CutPrefix(line, "DEVNAME="); ok {
			device = name
		}
	}
	info := filepath.Join("/proc/fs/jbd2", device+"-8", "info")
	read := func() (transactions, requested, commitMicros int64, ok bool) {
		b, err := os.ReadFile(info)
		if device == "" || err != nil {
			return 0, 0, 0, false
		}
		text := string(b)
		if _, err := fmt.Sscanf(text, "%d transactions (%d requested)", &transactions, &requested); err != nil {
			return 0, 0, 0, false
		}
		for _, line := range strings.Split(text, "\n") {
			if f := strings.Fields(line); len(f) > 0 && strings.HasSuffix(line, "average transaction commit time") {
				commitMicros, _ = strconv.ParseInt(strings.TrimSuffix(f[0], "us"), 10, 64)
			}
		}
		return transactions, requested, commitMicros, true
	}
	t0, r0, _, ok := read()
	if !ok {
		t.Logf("journal: none for %s (device %q)", dir, device)
		return func() {}
	}
	done := make(chan struct{})
	finished := make(chan []int64)
	go func() {
		var samples []int64
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				finished <- samples
				return
			case <-ticker.C:
				if _, _, c, ok := read(); ok {
					samples = append(samples, c)
				}
			}
		}
	}()
	return func() {
		close(done)
		samples := <-finished
		t1, r1, _, _ := read()
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		var p50, top int64
		if len(samples) > 0 {
			p50, top = samples[len(samples)/2], samples[len(samples)-1]
		}
		t.Logf("journal %s: commits during the steps=%d (%d requested); average commit time sampled every 100 ms: p50=%dus max=%dus (%d samples)",
			device, t1-t0, r1-r0, p50, top, len(samples))
	}
}
