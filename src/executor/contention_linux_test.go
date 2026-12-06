//go:build linux && sshgate_perf

// TestExecutorContention measures 100 concurrent submitters at production
// limits (C2, #33). It is a measurement, too slow for the unit suite under
// -race: run it with
//
//	go test -tags sshgate_perf -count=1 -run TestExecutorContention -v ./src/executor/
//
// EXECUTOR_TEST_CONFIG_PARENT puts the job and body stores on another
// filesystem (roots); the default is /tmp.

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"golang.org/x/sys/unix"
)

// Exercise admission and record rewrites at unchanged production limits. The
// pure transitions stand in for SSH; every marker, body and result reaches
// disk, and each job has one awaiter polling it, as a client would.
func TestExecutorContention(t *testing.T) {
	load, _ := os.ReadFile("/proc/loadavg")
	service, store, _, _ := submitService(t)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(store.local.bodies.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	t.Logf("load=%s config=%s fs_magic=%#x", strings.TrimSpace(string(load)), store.local.directory.Name(), fs.Type)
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
	// transition is commandActor.commit's critical section.
	transition := func(id string, command ap.JobCommand) (ap.R2, error) {
		job, err := store.Load(id)
		if err != nil {
			return ap.R2{}, err
		}
		job, answer := ap.ApplyJobVerified(job, command, ap.Now{Wall: st.T0}, service.epoch, store.VerifiedBodies(id))
		if !answer.Changed {
			return ap.R2{}, fmt.Errorf("%T: %+v", command, answer)
		}
		return job, store.Commit(job)
	}
	var written int64
	for _, id := range ids {
		written += store.files[ap.JobKey(id)].EncodedBytes
		job, err := store.LoadFacts(id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transition(id, ap.SignerAck{PlanHash: job.DraftHash}); err != nil {
			t.Fatal(err)
		}
		written += store.files[ap.JobKey(id)].EncodedBytes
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
	start = make(chan struct{})
	for _, id := range ids {
		group.Add(1)
		go func(id string) {
			defer group.Done()
			<-start
			for ordinal := 1; ordinal <= ap.MaxSteps; ordinal++ {
				began := time.Now()
				service.mu.Lock()
				job, err := transition(id, ap.MarkStep{Ordinal: ordinal})
				latency := time.Since(began)
				encoded := store.files[ap.JobKey(id)].EncodedBytes
				service.mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				latencies <- latency
				// AfterStep: bodies are durable before the result commits, outside every executor lock.
				result := makeResult(id, ordinal)
				if err := store.StageBodies(job, ordinal, result); err != nil {
					t.Error(err)
					return
				}
				began = time.Now()
				service.mu.Lock()
				_, err = transition(id, ap.RecordResult{Ordinal: ordinal, Result: result})
				encoded += store.files[ap.JobKey(id)].EncodedBytes
				service.mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				resultLatencies <- time.Since(began)
				writtenMu.Lock()
				written += encoded
				bodyBytes += int64(len(result.Stdout) + len(result.Stderr))
				writtenMu.Unlock()
			}
		}(id)
	}
	close(start)
	group.Wait()
	cancel()
	awaiters.Wait()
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
	if p99 > time.Second {
		t.Fatalf("marker p99 %s exceeds 1s; durable-format design required", p99)
	}
}
