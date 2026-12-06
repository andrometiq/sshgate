package jobplan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// evidencePattern is n bytes in which no 16-byte window repeats in practice.
func evidencePattern(n int) []byte {
	var out []byte
	for i := uint64(0); len(out) < n; i++ {
		sum := sha256.Sum256(binary.LittleEndian.AppendUint64(nil, i))
		out = append(out, sum[:]...)
	}
	return out[:n]
}

// The head is kept whatever the body cap: an executor cap of 1 byte, and the
// sync path's uncapped body, in any write chunking.
func TestCaptureEvidenceHead(t *testing.T) {
	sinks := map[string]func() *capture{
		"executor cap 1": func() *capture { return newCapture(1, &captureBudget{remaining: approvalplan.MaxJobOutputBytes}) },
		"sync uncapped":  func() *capture { return newCapture(0, nil) },
	}
	for name, sink := range sinks {
		for _, n := range []int{0, 1, 4095, 4096, 4097, 9000} {
			for _, chunk := range []int{1, 7, 4096, 9000} {
				t.Run(fmt.Sprintf("%s/n=%d/chunk=%d", name, n, chunk), func(t *testing.T) {
					out := evidencePattern(n)
					c := sink()
					c.keepEvidence()
					for rest := out; len(rest) > 0; rest = rest[min(chunk, len(rest)):] {
						if w, err := c.Write(rest[:min(chunk, len(rest))]); err != nil || w != min(chunk, len(rest)) {
							t.Fatalf("write %d, %v", w, err)
						}
					}
					if ev := c.evidence(); ev == nil || !bytes.Equal(ev.Head, out[:min(n, evidenceHeadBytes)]) || ev.Overflow != (n > evidenceHeadBytes) {
						t.Fatal("evidence head or overflow is wrong")
					}
					body, truncated := c.finish()
					if name == "executor cap 1" && (len(body) != min(n, 1) || truncated != (n > 1)) {
						t.Fatalf("body %d bytes, truncated %v", len(body), truncated)
					}
				})
			}
		}
	}
	plain := newCapture(0, nil)
	_, _ = plain.Write(evidencePattern(10))
	if plain.evidence() != nil {
		t.Fatal("a capture without keepEvidence holds evidence")
	}
}

func TestRunStepKeepsAdminEvidenceHead(t *testing.T) {
	for _, kind := range []string{"revoke", "update"} {
		for _, n := range []int{4096, 4097} {
			t.Run(fmt.Sprintf("%s/%d", kind, n), func(t *testing.T) {
				out := evidencePattern(n)
				s := newGateServer(t, func(string, []byte) gateReply { return gateReply{stdout: out} })
				run := runOnGate(t, s, kind, approvalplan.CoordinatorExecutor)
				ev := run.stdout.evidence()
				if ev == nil || !bytes.Equal(ev.Head, out[:min(n, evidenceHeadBytes)]) || ev.Overflow != (n > evidenceHeadBytes) {
					t.Fatal("evidence head or overflow is wrong")
				}
				if run.stderr.evidence() != nil {
					t.Fatal("stderr holds evidence")
				}
				result := run.exec.Result
				if len(result.Stdout) != 1 || !result.Truncated || result.StdoutBytes != int64(n) || result.StdoutSHA256 != outputDigest(result.Stdout) {
					t.Fatalf("stored stdout %q, %d bytes, truncated %v", result.Stdout, result.StdoutBytes, result.Truncated)
				}
				// A13c c3: no receipt prefix in the head is A3/U2; an overflow is A4/U3.
				want := map[string]string{"revoke": AnnRevokeReceiptMissing, "update": AnnUpdateReceiptMissing}[kind]
				if n > evidenceHeadBytes {
					want = map[string]string{"revoke": AnnRevokeReceiptMalformed, "update": AnnUpdateReceiptMalformed}[kind]
				}
				if result.Status != approvalplan.StepIndeterminate || result.Annotation != want || result.ExitCode != nil {
					t.Fatalf("status %s, annotation %q", result.Status, result.Annotation)
				}
				assertNoEvidenceLeak(t, result, ev.Head[1:])
			})
		}
	}
}

func TestRunStepEvidenceOnlyForAdmin(t *testing.T) {
	for _, kind := range []string{"read", "write", "reveal"} {
		t.Run(kind, func(t *testing.T) {
			s := newGateServer(t, func(string, []byte) gateReply { return gateReply{stdout: evidencePattern(100)} })
			run := runOnGate(t, s, kind, approvalplan.CoordinatorExecutor)
			if run.exec.Result.Status != approvalplan.StepSucceeded || run.stdout.evidence() != nil || run.stderr.evidence() != nil {
				t.Fatalf("%s: status %s, stdout evidence %v", kind, run.exec.Result.Status, run.stdout.evidence() != nil)
			}
		})
	}
}

type gateRun struct {
	draft          approvalplan.ApprovalDraft
	body           []byte // an update's streamed binary
	exec           StepExecution
	stdout, stderr *capture
}

// runOnGate runs step 1 of a job of kind on s (an executor job has
// max_output_bytes 1) and keeps the stdout and stderr captures the runner
// dispatched with.
func runOnGate(t *testing.T, s *gateServer, kind string, coordinator approvalplan.Coordinator) gateRun {
	t.Helper()
	options, target := draftFixture()
	if options.Coordinator = coordinator; coordinator == approvalplan.CoordinatorExecutor {
		options.MaxOutputBytes = 1
	}
	target.ResolvedHost, target.ResolvedPort = "127.0.0.1", s.port
	var d approvalplan.ApprovalDraft
	var err error
	var run gateRun
	switch kind {
	case "revoke":
		d, err = BuildRevoke(options, target)
	case "update":
		run.body = []byte("new gate binary")
		sum := sha256.Sum256(run.body)
		d, err = BuildUpdate(options, target, fmt.Sprintf("%x", sum), approvalplan.TrustedDisplay{StagedBasename: "gate", StagedVersion: "v1", RunningVersion: "v0", Size: int64(len(run.body))})
	case "read": // an executor job needs a signed step; step 1 is the read
		d, err = BuildBatch(options, target, []string{"cat /x", "touch /x"}, nil)
	case "write":
		d, err = BuildRun(options, target, "touch /x", false)
	case "reveal":
		d, err = BuildRun(options, target, "cat /x", true)
	}
	if err != nil {
		t.Fatal(err)
	}
	run.draft = d
	transport := phasedFunc(func(c context.Context, h, u string, p int, w string, in io.Reader, g func() error, out, errw io.Writer) (int, error) {
		run.stdout, run.stderr = out.(*capture), errw.(*capture)
		return s.client.RunPhasedTo(c, h, u, p, w, in, g, out, errw)
	})
	clock := elapsedtest.NewFake(target.AddedAt)
	r, err := NewRunner(d, transport, registryFunc(func(string) (approvalplan.RouteSnapshot, string, error) { return target, target.Digest(), nil }), clock, 0)
	if err != nil {
		t.Fatal(err)
	}
	dispatch := Dispatch{StreamedLen: int64(len(run.body))}
	if run.body != nil {
		dispatch.Stdin = bytes.NewReader(run.body)
	}
	windows := make([]time.Time, len(d.CommandJob.Steps))
	for i, step := range d.CommandJob.Steps {
		if step.Route.Signed() {
			windows[i] = clock.Wall().Add(time.Duration(step.SignatureTTLSeconds) * time.Second)
		}
	}
	if step := d.CommandJob.Steps[0]; step.Route.Signed() {
		dispatch.WireCommand = "SSHGATE_SIG:c2ln:cGF5bG9hZA " + step.ExactCommand
	}
	if err = r.HoldWindows(approvalplan.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}, windows); err != nil {
		t.Fatal(err)
	}
	if run.exec, err = r.RunStep(context.Background(), 1, dispatch, false, nil); err != nil {
		t.Fatal(err)
	}
	if s.execs.Load() != 1 || run.stdout == nil {
		t.Fatalf("%d dispatches", s.execs.Load())
	}
	return run
}

// assertNoEvidenceLeak finds no 16-byte window of secret in result's bodies,
// its annotation or its JSON: a leak of 31 bytes or more holds one.
func assertNoEvidenceLeak(t *testing.T, result approvalplan.StepResult, secret []byte) {
	t.Helper()
	blob, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range [][]byte{result.Stdout, result.Stderr, []byte(result.Annotation), blob} {
		for i := 0; i+16 <= len(secret); i += 16 {
			if bytes.Contains(field, secret[i:i+16]) {
				t.Fatalf("evidence bytes %d..%d stored in the step result", i, i+16)
			}
		}
	}
}
