package tools_test

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

type fakeExecutor struct {
	mu          sync.Mutex
	submits     []executorwire.SubmitRequest
	rawSubmits  [][]byte
	submitFn    func(call int, req executorwire.SubmitRequest) (executorwire.Response, error)
	getFn       func(id string) (executorwire.Job, error)
	awaitFn     func(ids []string, wait int) (executorwire.Response, error)
	listFn      func(limit int, cursor string) ([]executorwire.Item, string, error)
	probeErr    error
	probeCalled int
}

func (f *fakeExecutor) Submit(_ context.Context, req executorwire.SubmitRequest) (executorwire.Response, error) {
	f.mu.Lock()
	call := len(f.submits)
	f.submits = append(f.submits, req)
	if raw, err := executorwire.MarshalRequest(req); err == nil {
		f.rawSubmits = append(f.rawSubmits, raw)
	}
	fn := f.submitFn
	f.mu.Unlock()
	if fn != nil {
		return fn(call, req)
	}
	j := executorwire.FromSummary(ap.JobSummary{RequestID: req.Input.RequestID, State: ap.JobAcknowledged})
	return executorwire.Response{
		ProtoVersion:       executorwire.Proto,
		Kind:               executorwire.KindSubmit,
		OK:                 true,
		Job:                &j,
		NotificationStatus: ap.NotificationSent,
	}, nil
}

func (f *fakeExecutor) Get(_ context.Context, id string) (executorwire.Job, error) {
	f.mu.Lock()
	fn := f.getFn
	f.mu.Unlock()
	if fn != nil {
		return fn(id)
	}
	return executorwire.Job{}, &executorwire.WireError{Code: "not_found", Message: "not_found"}
}

func (f *fakeExecutor) Await(_ context.Context, ids []string, wait int) (executorwire.Response, error) {
	f.mu.Lock()
	fn := f.awaitFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ids, wait)
	}
	return executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true}, nil
}

func (f *fakeExecutor) List(_ context.Context, limit int, cursor string) ([]executorwire.Item, string, error) {
	f.mu.Lock()
	fn := f.listFn
	f.mu.Unlock()
	if fn != nil {
		return fn(limit, cursor)
	}
	return nil, "", nil
}

func (f *fakeExecutor) Probe(context.Context) error {
	f.mu.Lock()
	f.probeCalled++
	err := f.probeErr
	f.mu.Unlock()
	return err
}

func newAsyncRunner(t *testing.T, ex tools.ExecutorClient, readOnly bool) (*tools.Runner, *elapsedtest.Fake, *trackingSSH) {
	t.Helper()
	dir := t.TempDir()
	reg, err := registry.New(filepath.Join(dir, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("srv", registry.Entry{
		Host:        "203.0.113.10",
		Port:        22,
		User:        "deploy",
		Fingerprint: "SHA256:testfp",
		ReadOnly:    readOnly,
		AddedAt:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	clk := elapsedtest.NewFake(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	sshFake := newTrackingSSH()
	sshFake.setOK("203.0.113.10", "read-ok\n")
	return &tools.Runner{
		Servers:               reg,
		SSH:                   sshFake,
		Executor:              ex,
		Clock:                 clk,
		DefaultMaxOutputBytes: tools.DefaultOutputCapBytes,
	}, clk, sshFake
}

func TestAsyncReadsIgnoreAsyncAndRunImmediately(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{}
	r, _, _ := newAsyncRunner(t, ex, false)

	out, err := r.Run(context.Background(), tools.RunInput{
		Alias:   "srv",
		Command: "df -h",
		Async:   true,
	})
	if err != nil {
		t.Fatalf("Run read with async:true: %v", err)
	}
	if out.Kind != "read" || out.Async || out.Stdout != "read-ok\n" {
		t.Fatalf("read output = %+v; want sync read with stdout", out)
	}

	batchOut, err := r.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "srv",
		Commands: []string{"df -h", "uptime"},
		Async:    true,
	})
	if err != nil {
		t.Fatalf("RunBatch all-read with async:true: %v", err)
	}
	if batchOut.Async || len(batchOut.Results) != 2 {
		t.Fatalf("all-read batch output = %+v; want sync 2 results", batchOut)
	}
	if len(ex.submits) != 0 {
		t.Fatalf("executor received %d submits for read-only calls; want 0", len(ex.submits))
	}
}

func TestAsyncSubmitRunAndBatchFixesWindowAndHash(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{}
	r, clk, _ := newAsyncRunner(t, ex, false)

	out, err := r.Run(context.Background(), tools.RunInput{
		Alias:   "srv",
		Command: "systemctl restart nginx",
		Reason:  "Apply updated nginx config",
		Async:   true,
	})
	if err != nil {
		t.Fatalf("Run async write: %v", err)
	}
	if !out.Async || out.Kind != "write" || out.Approved || !ap.ValidRequestID(out.RequestID) ||
		out.ExecutionStatus != string(ap.JobAcknowledged) || out.NotificationStatus != string(ap.NotificationSent) {
		t.Fatalf("Run async out = %+v", out)
	}

	stop := false
	bout, err := r.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:       "srv",
		Commands:    []string{"ls /tmp", "touch /tmp/a"},
		StopOnError: &stop,
		Reason:      "Check tmp and touch marker",
		Async:       true,
	})
	if err != nil {
		t.Fatalf("RunBatch async write: %v", err)
	}
	if !bout.Async || !ap.ValidRequestID(bout.RequestID) || bout.ExecutionStatus != string(ap.JobAcknowledged) {
		t.Fatalf("RunBatch async out = %+v", bout)
	}

	if len(ex.submits) != 2 {
		t.Fatalf("submits = %d; want 2", len(ex.submits))
	}
	wantNotAfter := clk.Wall().UTC().Add(3600 * time.Second).Truncate(time.Second)
	for i, req := range ex.submits {
		if !req.Input.SubmitNotAfter.Equal(wantNotAfter) {
			t.Fatalf("submit[%d] submit_not_after = %v; want %v", i, req.Input.SubmitNotAfter, wantNotAfter)
		}
		h, err := req.Input.Hash()
		if err != nil || h != req.InputHash {
			t.Fatalf("submit[%d] input_hash mismatch: got %q want %q (%v)", i, req.InputHash, h, err)
		}
	}
	if ex.submits[0].Input.Tool != "run" || ex.submits[1].Input.Tool != "run_batch" {
		t.Fatalf("tools = (%q, %q); want (run, run_batch)", ex.submits[0].Input.Tool, ex.submits[1].Input.Tool)
	}
}

func TestAsyncSubmitRetriesResponseLostWithByteIdenticalRequest(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{}
	ex.submitFn = func(call int, req executorwire.SubmitRequest) (executorwire.Response, error) {
		if call == 0 {
			return executorwire.Response{}, execclient.ErrResponseLost
		}
		j := executorwire.FromSummary(ap.JobSummary{RequestID: req.Input.RequestID, State: ap.JobAcknowledged})
		return executorwire.Response{
			ProtoVersion:       executorwire.Proto,
			Kind:               executorwire.KindSubmit,
			OK:                 true,
			Job:                &j,
			NotificationStatus: ap.NotificationSent,
		}, nil
	}
	r, clk, _ := newAsyncRunner(t, ex, false)
	// Advance clock inside first call? Even better, prove byte-identical frame
	// and same submit_not_after across both attempts.
	_ = clk

	out, err := r.Run(context.Background(), tools.RunInput{
		Alias:   "srv",
		Command: "touch /tmp/retry-test",
		Reason:  "Verify R3.7 idempotent resend",
		Async:   true,
	})
	if err != nil {
		t.Fatalf("Run async retry after ErrResponseLost: %v", err)
	}
	if len(ex.rawSubmits) != 2 {
		t.Fatalf("submit attempts = %d; want 2", len(ex.rawSubmits))
	}
	if !bytes.Equal(ex.rawSubmits[0], ex.rawSubmits[1]) {
		t.Fatalf("retried submit bytes differ!\n1: %s\n2: %s", ex.rawSubmits[0], ex.rawSubmits[1])
	}
	if out.RequestID != ex.submits[0].Input.RequestID {
		t.Fatalf("out.RequestID = %q; want %q", out.RequestID, ex.submits[0].Input.RequestID)
	}
}

func TestAsyncSubmitDoubleResponseLostNamesRequestID(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{
		submitFn: func(int, executorwire.SubmitRequest) (executorwire.Response, error) {
			return executorwire.Response{}, execclient.ErrResponseLost
		},
	}
	r, _, _ := newAsyncRunner(t, ex, false)

	out, err := r.Run(context.Background(), tools.RunInput{
		Alias:   "srv",
		Command: "touch /tmp/lost-twice",
		Reason:  "Verify lost reply preserves request id",
		Async:   true,
	})
	if err == nil {
		t.Fatal("expected error after double ErrResponseLost")
	}
	if !ap.ValidRequestID(out.RequestID) {
		t.Fatalf("out.RequestID = %q; want valid request ID", out.RequestID)
	}
	if !strings.Contains(err.Error(), out.RequestID) || !strings.Contains(err.Error(), "list_pending_approvals") {
		t.Fatalf("error should name request_id and list_pending_approvals: %v", err)
	}
}

func TestAsyncExecutorUnavailableAndExecutorFullDenials(t *testing.T) {
	t.Parallel()
	t.Run("nil_executor", func(t *testing.T) {
		r, _, _ := newAsyncRunner(t, nil, false)
		out, err := r.Run(context.Background(), tools.RunInput{
			Alias: "srv", Command: "touch /tmp/x", Reason: "Test nil executor", Async: true,
		})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictExecutorUnavailable {
			t.Fatalf("out=%+v err=%v; want executor_unavailable Denial", out, err)
		}
		if out.RequestID != "" {
			t.Fatalf("out.RequestID = %q; want empty when never submitted", out.RequestID)
		}
	})

	t.Run("unavailable_sentinel", func(t *testing.T) {
		ex := &fakeExecutor{
			submitFn: func(int, executorwire.SubmitRequest) (executorwire.Response, error) {
				return executorwire.Response{}, execclient.ErrUnavailable
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		out, err := r.RunBatch(context.Background(), tools.RunBatchInput{
			Alias: "srv", Commands: []string{"touch /tmp/x"}, Reason: "Test unavailable", Async: true,
		})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictExecutorUnavailable {
			t.Fatalf("out=%+v err=%v; want executor_unavailable Denial", out, err)
		}
	})

	t.Run("executor_full_remedy", func(t *testing.T) {
		ex := &fakeExecutor{
			submitFn: func(int, executorwire.SubmitRequest) (executorwire.Response, error) {
				return executorwire.Response{}, &executorwire.WireError{Code: "executor_full", Message: "capacity"}
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		out, err := r.Run(context.Background(), tools.RunInput{
			Alias: "srv", Command: "touch /tmp/x", Reason: "Test full", Async: true,
		})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictExecutorUnavailable {
			t.Fatalf("out=%+v err=%v; want executor_unavailable Denial", out, err)
		}
		if !slices.ContainsFunc(out.Denial.HowTo, func(s string) bool { return strings.Contains(s, "await_approvals") }) {
			t.Fatalf("executor_full HowTo = %v; want mention of await_approvals", out.Denial.HowTo)
		}
	})

	t.Run("submit_window_closed", func(t *testing.T) {
		ex := &fakeExecutor{
			submitFn: func(int, executorwire.SubmitRequest) (executorwire.Response, error) {
				return executorwire.Response{}, &executorwire.WireError{Code: "submit_window_closed", Message: "closed"}
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		_, err := r.Run(context.Background(), tools.RunInput{
			Alias: "srv", Command: "touch /tmp/x", Reason: "Test window closed", Async: true,
		})
		if err == nil || !strings.Contains(err.Error(), "submit window closed") {
			t.Fatalf("err = %v; want submit window closed", err)
		}
	})
}

func TestAsyncLocalGuardsBeforeExecutor(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{}
	r, _, _ := newAsyncRunner(t, ex, false)

	zero := 0
	if _, err := r.Run(context.Background(), tools.RunInput{
		Alias: "srv", Command: "touch /tmp/x", Reason: "Cap zero", MaxOutputBytes: &zero, Async: true,
	}); err == nil {
		t.Fatal("expected max_output_bytes=0 refusal on async run")
	}

	if _, err := r.Run(context.Background(), tools.RunInput{
		Alias: "srv", Command: "curl http://127.0.0.1/", Reason: "Net async", Network: true, Async: true,
	}); err == nil {
		t.Fatal("expected refusal for network:true + async:true")
	}

	if out, err := r.Run(context.Background(), tools.RunInput{
		Alias: "srv", Command: "touch /tmp/x", Async: true,
	}); err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictReasonRequired {
		t.Fatalf("missing reason: out=%+v err=%v; want reason_required", out, err)
	}

	if _, err := r.Run(context.Background(), tools.RunInput{
		Alias: "srv", Command: "SSHGATE_REVOKE", Reason: "Reserved verb", Async: true,
	}); err == nil {
		t.Fatal("expected refusal for E71 reserved verb on async run")
	}

	roRunner, _, _ := newAsyncRunner(t, ex, true)
	if out, err := roRunner.Run(context.Background(), tools.RunInput{
		Alias: "srv", Command: "touch /tmp/x", Reason: "Write on tier 1", Async: true,
	}); err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictReadOnlyServer {
		t.Fatalf("read-only async: out=%+v err=%v; want read_only_server", out, err)
	}

	if len(ex.submits) != 0 {
		t.Fatalf("executor received %d submits for locally refused calls; want 0", len(ex.submits))
	}
}

func TestStatusProbesExecutorSocket(t *testing.T) {
	t.Parallel()
	exOK := &fakeExecutor{}
	rOK, _, _ := newAsyncRunner(t, exOK, false)
	rOK.ExecutorSockPath = "/run/user/1000/sshgate/executor.sock"
	out, err := rOK.Status(context.Background(), tools.StatusInput{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if out.ExecutorSocket == nil || !out.ExecutorSocket.Reachable || !out.ExecutorSocket.Configured || exOK.probeCalled != 1 {
		t.Fatalf("ExecutorSocket = %+v (probeCalled=%d); want reachable/configured", out.ExecutorSocket, exOK.probeCalled)
	}

	exDown := &fakeExecutor{probeErr: execclient.ErrUnavailable}
	rDown, _, _ := newAsyncRunner(t, exDown, false)
	rDown.ExecutorSockPath = filepath.Join(t.TempDir(), "missing.sock")
	outDown, err := rDown.Status(context.Background(), tools.StatusInput{})
	if err != nil {
		t.Fatalf("Status down: %v", err)
	}
	if outDown.ExecutorSocket == nil || outDown.ExecutorSocket.Reachable || outDown.ExecutorSocket.Configured || outDown.ExecutorSocket.Error == "" {
		t.Fatalf("ExecutorSocket down = %+v; want unreachable & not configured", outDown.ExecutorSocket)
	}
}

// TestRunAsyncRevealRejectedOQ2 pins owner ruling OQ2 (2026-10-18, oq2:reject):
// run(async:true, reveal:true) is refused at input validation before any
// executor or signer call and points the caller to synchronous run.
func TestRunAsyncRevealRejectedOQ2(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{}
	r, _, _ := newAsyncRunner(t, ex, false)

	for _, cmd := range []string{"cat /etc/app/secret.env", "touch /tmp/secret"} {
		out, err := r.Run(context.Background(), tools.RunInput{
			Alias:   "srv",
			Command: cmd,
			Reason:  "Need secret value",
			Reveal:  true,
			Async:   true,
		})
		if err == nil {
			t.Fatalf("cmd=%q: expected OQ2 refusal for async:true + reveal:true, got out=%+v", cmd, out)
		}
		if !strings.Contains(err.Error(), "synchronous") {
			t.Fatalf("cmd=%q: error %q should point to synchronous call", cmd, err.Error())
		}
	}
	if len(ex.submits) != 0 {
		t.Fatalf("executor received %d submits for rejected async+reveal; want 0", len(ex.submits))
	}
}

// TestAsyncResponseLostRetryNeverDowngradesToUnavailable pins P1 #1: once the
// first exec_submit returned ErrResponseLost (bytes written in full), a retry
// that hits ErrUnavailable, WireError{executor_unavailable}, or a canceled ctx
// must preserve RequestID + ErrResponseLost and must NEVER emit
// VerdictExecutorUnavailable ("not submitted").
func TestAsyncResponseLostRetryNeverDowngradesToUnavailable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		retryErr error
		cancelOn bool
	}{
		{name: "retry_unavailable", retryErr: execclient.ErrUnavailable},
		{name: "retry_stopping_wire", retryErr: &executorwire.WireError{Code: "executor_unavailable", Message: "stopping"}},
		{name: "ctx_canceled_during_first", cancelOn: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ex := &fakeExecutor{
				submitFn: func(call int, _ executorwire.SubmitRequest) (executorwire.Response, error) {
					if call == 0 {
						if tc.cancelOn {
							cancel()
						}
						return executorwire.Response{}, execclient.ErrResponseLost
					}
					return executorwire.Response{}, tc.retryErr
				},
			}
			r, _, _ := newAsyncRunner(t, ex, false)
			out, err := r.Run(ctx, tools.RunInput{
				Alias:   "srv",
				Command: "touch /tmp/uncertain",
				Reason:  "Verify uncertainty preserved",
				Async:   true,
			})
			if err == nil {
				t.Fatal("expected error")
			}
			if !ap.ValidRequestID(out.RequestID) {
				t.Fatalf("out.RequestID = %q; want valid request ID preserved", out.RequestID)
			}
			if out.Denial != nil && out.Denial.VerdictClass == tools.VerdictExecutorUnavailable {
				t.Fatalf("must NOT downgrade ErrResponseLost to executor_unavailable: %+v", out.Denial)
			}
			if !strings.Contains(err.Error(), out.RequestID) || !strings.Contains(err.Error(), "list_pending_approvals") {
				t.Fatalf("error %q must name request_id and list_pending_approvals", err.Error())
			}
			if tc.cancelOn && len(ex.submits) != 1 {
				t.Fatalf("canceled ctx should not attempt retry; got %d submits", len(ex.submits))
			}
		})
	}
}

func TestAsyncWireDenialsAndOversizeCommandDenial(t *testing.T) {
	t.Parallel()
	t.Run("wire_executor_unavailable", func(t *testing.T) {
		ex := &fakeExecutor{
			submitFn: func(int, executorwire.SubmitRequest) (executorwire.Response, error) {
				return executorwire.Response{}, &executorwire.WireError{Code: "executor_unavailable", Message: "stopping"}
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		out, err := r.Run(context.Background(), tools.RunInput{
			Alias: "srv", Command: "touch /tmp/x", Reason: "Test stopping", Async: true,
		})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictExecutorUnavailable {
			t.Fatalf("out=%+v err=%v; want executor_unavailable Denial", out, err)
		}
	})

	t.Run("wire_request_unrenderable", func(t *testing.T) {
		ex := &fakeExecutor{
			submitFn: func(int, executorwire.SubmitRequest) (executorwire.Response, error) {
				return executorwire.Response{}, &executorwire.WireError{Code: "request_unrenderable", Message: "unrenderable"}
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		out, err := r.Run(context.Background(), tools.RunInput{
			Alias: "srv", Command: "touch /tmp/x", Reason: "Test unrenderable", Async: true,
		})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictRequestUnrenderable {
			t.Fatalf("out=%+v err=%v; want request_unrenderable Denial", out, err)
		}
	})

	t.Run("oversize_command_gets_request_too_large_denial", func(t *testing.T) {
		ex := &fakeExecutor{}
		r, _, _ := newAsyncRunner(t, ex, false)
		huge := "touch /tmp/" + strings.Repeat("a", ap.MaxStepBytes+10)
		out, err := r.Run(context.Background(), tools.RunInput{
			Alias: "srv", Command: huge, Reason: "Test oversize", Async: true,
		})
		if err == nil || out.Denial == nil || out.Denial.VerdictClass != tools.VerdictRequestTooLarge {
			t.Fatalf("out=%+v err=%v; want request_too_large Denial", out, err)
		}
		if len(ex.submits) != 0 {
			t.Fatalf("executor received %d submits; want 0", len(ex.submits))
		}
	})
}
