package tools_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

const (
	awaitID1 = "a2_ABEiM0RVZneImaq7zN3u_w"
	awaitID2 = "a2_AQIDBAUGBwgJCgsMDQ4PEA"
	awaitID3 = "a2_BAUGBwgJCgsMDQ4PEBESEx"
)

type fakeAsyncApprovals struct {
	mu           sync.Mutex
	getFn        func(call int, id string) (ap.Summary, error)
	listFn       func(call int, limit int, cursor string) ([]ap.Summary, string, error)
	getCalls     map[string]int
	listCalls    int
	mutatedCalls int
}

func newFakeAsyncApprovals() *fakeAsyncApprovals {
	return &fakeAsyncApprovals{getCalls: make(map[string]int)}
}

func (f *fakeAsyncApprovals) Submit(context.Context, ap.ApprovalDraft) (ap.Summary, error) {
	f.mu.Lock()
	f.mutatedCalls++
	f.mu.Unlock()
	return ap.Summary{}, &approvalwire.WireError{Code: ap.CodeInvalidRequest, Message: "unexpected submit"}
}
func (f *fakeAsyncApprovals) Wait(context.Context, []string, time.Duration) ([]ap.Summary, error) {
	f.mu.Lock()
	f.mutatedCalls++
	f.mu.Unlock()
	return nil, nil
}
func (f *fakeAsyncApprovals) Claim(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
	f.mu.Lock()
	f.mutatedCalls++
	f.mu.Unlock()
	return approvalwire.ClaimAnswer{}, &approvalwire.WireError{Code: ap.CodeInvalidRequest, Message: "unexpected claim"}
}
func (f *fakeAsyncApprovals) Report(context.Context, string, string, [32]byte, approvalwire.Report) error {
	f.mu.Lock()
	f.mutatedCalls++
	f.mu.Unlock()
	return nil
}

func (f *fakeAsyncApprovals) Get(_ context.Context, id string) (ap.Summary, error) {
	f.mu.Lock()
	call := f.getCalls[id]
	f.getCalls[id] = call + 1
	fn := f.getFn
	f.mu.Unlock()
	if fn != nil {
		return fn(call, id)
	}
	return ap.Summary{}, &approvalwire.WireError{Code: ap.CodeNotFound, Message: approvalwire.MessageNotFound}
}

func (f *fakeAsyncApprovals) List(_ context.Context, limit int, cursor string) ([]ap.Summary, string, error) {
	f.mu.Lock()
	call := f.listCalls
	f.listCalls++
	fn := f.listFn
	f.mu.Unlock()
	if fn != nil {
		return fn(call, limit, cursor)
	}
	return nil, "", nil
}

func emptySHA() string {
	h := sha256.Sum256(nil)
	return hex.EncodeToString(h[:])
}

func shaOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestAwaitApprovalsValidation(t *testing.T) {
	t.Parallel()
	r, _, _ := newAsyncRunner(t, &fakeExecutor{}, false)

	if _, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{}); err == nil {
		t.Fatal("expected error for empty request_ids")
	}
	if _, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs: []string{"bad-id"},
	}); err == nil {
		t.Fatal("expected error for invalid request_id")
	}
	if _, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs: []string{awaitID1, awaitID1},
	}); err == nil {
		t.Fatal("expected error for duplicate request_id")
	}
	if _, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs:     []string{awaitID1},
		TimeoutSeconds: 56,
	}); err == nil {
		t.Fatal("expected error for timeout_seconds > 55")
	}
	if _, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs:     []string{awaitID1},
		TimeoutSeconds: -1,
	}); err == nil {
		t.Fatal("expected error for negative timeout_seconds")
	}
	many := make([]string, 101)
	for i := range many {
		many[i] = awaitID1
	}
	if _, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{RequestIDs: many}); err == nil {
		t.Fatal("expected error for >100 request_ids")
	}
}

// TestAwaitApprovalsAnnotationsAndReadJailRemediation verifies:
//   - Q3 ruling 36: AnnRevokeRegistryKept is rendered verbatim with NO
//     ReadJailRemediation applied and nil Denial.
//   - r5.7 C3: a signed step that printed the read-jail line (failed,
//     executed_ordinals [1], ReadJailSigned) renders failed, executed_ordinals [1],
//     ReadJailRemediation, and read_jail_unavailable Denial (retryable=false,
//     no retry advice, never says nothing ran).
func TestAwaitApprovalsAnnotationsAndReadJailRemediation(t *testing.T) {
	t.Parallel()
	exit0 := 0
	exit77 := 77
	ex := &fakeExecutor{
		awaitFn: func(ids []string, _ int) (executorwire.Response, error) {
			return executorwire.Response{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindAwait,
				OK:           true,
				Items: []executorwire.Item{
					{
						RequestID: awaitID1,
						Job: &executorwire.Job{
							RequestID:        awaitID1,
							ExecutionStatus:  ap.JobFinal,
							Steps:            []ap.StepStatus{ap.StepSucceeded},
							Class:            ap.ClassSucceeded,
							ExecutedOrdinals: []int{1},
							Results: []ap.StepResult{{
								Status:       ap.StepSucceeded,
								ExitCode:     &exit0,
								Stdout:       []byte("SSHGATE_REVOKED lines=1 dir=removed\n"),
								StdoutBytes:  36,
								StdoutSHA256: shaOf("SSHGATE_REVOKED lines=1 dir=removed\n"),
								StderrSHA256: emptySHA(),
								Annotation:   jobplan.AnnRevokeRegistryKept,
							}},
						},
					},
					{
						RequestID: awaitID2,
						Job: &executorwire.Job{
							RequestID:        awaitID2,
							ExecutionStatus:  ap.JobFinal,
							Steps:            []ap.StepStatus{ap.StepFailed},
							Class:            ap.ClassFailed,
							ExecutedOrdinals: []int{1},
							Results: []ap.StepResult{{
								Status:       ap.StepFailed,
								ExitCode:     &exit77,
								Stderr:       []byte("gate: read jail unavailable: test\n"),
								StderrBytes:  33,
								StdoutSHA256: emptySHA(),
								StderrSHA256: shaOf("gate: read jail unavailable: test\n"),
								Annotation:   jobplan.ReadJailSigned,
							}},
						},
					},
				},
			}, nil
		},
	}
	app := newFakeAsyncApprovals()
	r, _, _ := newAsyncRunner(t, ex, false)
	r.Approvals = app

	out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs: []string{awaitID1, awaitID2},
	})
	if err != nil {
		t.Fatalf("AwaitApprovals: %v", err)
	}
	if len(out.Items) != 2 {
		t.Fatalf("items = %d; want 2", len(out.Items))
	}

	// Item 1: revoke annotation verbatim, NO ReadJailRemediation, NO Denial.
	rev := out.Items[0]
	if rev.Class != string(ap.ClassSucceeded) || len(rev.Results) != 1 ||
		rev.Results[0].Annotation != jobplan.AnnRevokeRegistryKept ||
		rev.Results[0].Remediation != "" || rev.Denial != nil {
		t.Fatalf("revoke item = %+v; want verbatim AnnRevokeRegistryKept with no remediation/denial", rev)
	}

	// Item 2: signed read-jail -> failed, executed_ordinals [1], remediation, read_jail_unavailable Denial.
	jail := out.Items[1]
	if jail.Class != string(ap.ClassFailed) || len(jail.ExecutedOrdinals) != 1 || jail.ExecutedOrdinals[0] != 1 {
		t.Fatalf("jail item = %+v; want failed with executed_ordinals [1]", jail)
	}
	wantRem, _ := jobplan.ReadJailRemediation(jobplan.ReadJailSigned)
	if len(jail.Results) != 1 || jail.Results[0].Annotation != jobplan.ReadJailSigned || jail.Results[0].Remediation != wantRem {
		t.Fatalf("jail step result = %+v; want ReadJailSigned + remediation %q", jail.Results, wantRem)
	}
	if jail.Denial == nil || jail.Denial.VerdictClass != tools.VerdictReadJailUnavailable || jail.Denial.Retryable {
		t.Fatalf("jail Denial = %+v; want read_jail_unavailable non-retryable", jail.Denial)
	}
	if strings.Contains(strings.ToLower(jail.Denial.Summary), "nothing ran") {
		t.Fatalf("jail Denial summary must not claim nothing ran: %q", jail.Denial.Summary)
	}
	if app.mutatedCalls != 0 {
		t.Fatalf("await_approvals performed %d mutating signer calls; want 0", app.mutatedCalls)
	}
}

// A read step without a lease ends an async batch with the same class as run_batch.
func TestAwaitApprovalsReadLease(t *testing.T) {
	t.Parallel()
	var phased *gatessh.PhasedError
	if !errors.As(gatessh.LeaseError(errors.New("no signer")), &phased) {
		t.Fatal("LeaseError is no PhasedError")
	}
	ex := &fakeExecutor{awaitFn: func([]string, int) (executorwire.Response, error) {
		return executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true, Items: []executorwire.Item{{RequestID: awaitID1, Job: &executorwire.Job{
			RequestID: awaitID1, ExecutionStatus: ap.JobFinal, Class: ap.ClassFailed, Steps: []ap.StepStatus{ap.StepFailedNotStarted, ap.StepNotRun},
			Results: []ap.StepResult{{Status: ap.StepFailedNotStarted, StdoutSHA256: emptySHA(), StderrSHA256: emptySHA(), Annotation: phased.Detail}},
		}}}}, nil
	}}
	r, _, _ := newAsyncRunner(t, ex, false)
	r.Approvals = newFakeAsyncApprovals()
	out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{RequestIDs: []string{awaitID1}})
	if err != nil || len(out.Items) != 1 || len(out.Items[0].Results) != 1 {
		t.Fatalf("%+v, %v", out, err)
	}
	item := out.Items[0]
	if item.Denial == nil || item.Denial.VerdictClass != tools.VerdictReadLeaseUnavailable || item.Results[0].Remediation != gatessh.ReadLeaseAdvice {
		t.Errorf("denial %+v, remediation %q", item.Denial, item.Results[0].Remediation)
	}
}

func TestAwaitApprovalsC2iGoldensAndEvictedExpired(t *testing.T) {
	t.Parallel()
	revRaw, err := os.ReadFile(filepath.Join("..", "..", "executorwire", "testdata", "get-revoke-final.json"))
	if err != nil {
		t.Fatal(err)
	}
	xferRaw, err := os.ReadFile(filepath.Join("..", "..", "executorwire", "testdata", "get-transfer-final.json"))
	if err != nil {
		t.Fatal(err)
	}
	revResp, err := executorwire.DecodeResponse(executorwire.KindGet, revRaw)
	if err != nil {
		t.Fatal(err)
	}
	xferResp, err := executorwire.DecodeResponse(executorwire.KindGet, xferRaw)
	if err != nil {
		t.Fatal(err)
	}

	evicted := executorwire.Job{
		RequestID:        awaitID3,
		ExecutionStatus:  ap.JobFinal,
		Steps:            []ap.StepStatus{ap.StepSucceeded},
		Class:            ap.ClassSucceeded,
		ExecutedOrdinals: []int{1},
		ResultStatus:     "result_evicted",
	}

	ex := &fakeExecutor{
		awaitFn: func(ids []string, _ int) (executorwire.Response, error) {
			return executorwire.Response{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindAwait,
				OK:           true,
				Items: []executorwire.Item{
					{RequestID: awaitID1, Job: revResp.Job},
					{RequestID: awaitID2, Job: xferResp.Job},
					{RequestID: awaitID3, Job: &evicted},
				},
			}, nil
		},
	}
	r, _, _ := newAsyncRunner(t, ex, false)
	out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs: []string{awaitID1, awaitID2, awaitID3},
	})
	if err != nil {
		t.Fatalf("AwaitApprovals: %v", err)
	}
	if len(out.Items) != 3 {
		t.Fatalf("items = %d; want 3", len(out.Items))
	}
	for i, wantID := range []string{awaitID1, awaitID2} {
		it := out.Items[i]
		if it.RequestID != wantID || it.ExecutionStatus != string(ap.JobFinal) || it.Class != string(ap.ClassSucceeded) || len(it.Steps) != 1 || it.Steps[0] != string(ap.StepSucceeded) {
			t.Fatalf("golden item[%d] = %+v", i, it)
		}
	}
	if out.Items[2].ResultStatus != "result_evicted" || out.Items[2].Class != string(ap.ClassSucceeded) {
		t.Fatalf("evicted item = %+v; want result_evicted + succeeded", out.Items[2])
	}

	// Age-expired result check.
	evicted.ResultStatus = "result_expired"
	out2, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
		RequestIDs: []string{awaitID1, awaitID2, awaitID3},
	})
	if err != nil || out2.Items[2].ResultStatus != "result_expired" || out2.Items[2].Class != string(ap.ClassSucceeded) {
		t.Fatalf("expired item = %+v (err=%v); want result_expired + succeeded", out2.Items[2], err)
	}
}

func TestAwaitApprovalsSignerJoinSyncFallbackAndBusyBackoff(t *testing.T) {
	t.Parallel()
	ackJob := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID1, State: ap.JobAcknowledged})
	ex := &fakeExecutor{
		awaitFn: func(ids []string, _ int) (executorwire.Response, error) {
			return executorwire.Response{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindAwait,
				OK:           true,
				Items: []executorwire.Item{
					{RequestID: awaitID1, Job: &ackJob},
					{RequestID: awaitID2, Error: &executorwire.WireError{Code: "not_found", Message: "not_found"}},
					{RequestID: awaitID3, Error: &executorwire.WireError{Code: "not_found", Message: "not_found"}},
				},
			}, nil
		},
	}

	// Subcase 1: ErrBusy once on both awaitID1 (acknowledged join) and awaitID2 (sync fallback) -> retries & succeeds;
	// awaitID3 stays not_found.
	t.Run("busy_once_retries_to_real_status", func(t *testing.T) {
		clk := elapsedtest.NewFake(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
		app := newFakeAsyncApprovals()
		app.getFn = func(call int, id string) (ap.Summary, error) {
			if id == awaitID3 {
				return ap.Summary{}, &approvalwire.WireError{Code: ap.CodeNotFound, Message: approvalwire.MessageNotFound}
			}
			if call == 0 {
				return ap.Summary{}, approvalwire.ErrBusy
			}
			if id == awaitID1 {
				return ap.Summary{RequestID: id, ApprovalStatus: ap.ApprovalPending, Kind: ap.KindCommandJob}, nil
			}
			return ap.Summary{RequestID: id, ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionExpiredUnclaimed, Kind: ap.KindCommandJob}, nil
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Clock = clk
		r.SyncSleep = func(_ context.Context, d time.Duration) error {
			clk.Advance(d)
			return nil
		}
		r.Approvals = app

		out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
			RequestIDs:     []string{awaitID1, awaitID2, awaitID3},
			TimeoutSeconds: 5,
		})
		if err != nil {
			t.Fatalf("AwaitApprovals: %v", err)
		}
		if out.Items[0].ApprovalStatus != string(ap.ApprovalPending) || out.Items[0].ExecutionStatus != string(ap.JobAcknowledged) {
			t.Fatalf("item[0] = %+v; want pending/acknowledged", out.Items[0])
		}
		if out.Items[1].ApprovalStatus != string(ap.ApprovalApproved) || out.Items[1].ExecutionStatus != string(ap.ExecutionExpiredUnclaimed) {
			t.Fatalf("item[1] = %+v; want approved/expired_unclaimed", out.Items[1])
		}
		if out.Items[2].Error != "not_found" {
			t.Fatalf("item[2] = %+v; want error=not_found", out.Items[2])
		}
	})

	// Subcase 2: ErrBusy until deadline on awaitID1 and awaitID2, while awaitID3 succeeds ->
	// "unknown (signer busy — retry)" per item, no tool error, other item answered.
	t.Run("busy_until_deadline_degrades_gracefully", func(t *testing.T) {
		clk := elapsedtest.NewFake(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
		app := newFakeAsyncApprovals()
		app.getFn = func(_ int, id string) (ap.Summary, error) {
			if id == awaitID3 {
				return ap.Summary{RequestID: id, ApprovalStatus: ap.ApprovalDenied, ExecutionStatus: ap.ExecutionNotApplicable}, nil
			}
			return ap.Summary{}, approvalwire.ErrBusy
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Clock = clk
		r.SyncSleep = func(_ context.Context, d time.Duration) error {
			clk.Advance(d)
			return nil
		}
		r.Approvals = app

		out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
			RequestIDs:     []string{awaitID1, awaitID2, awaitID3},
			TimeoutSeconds: 2,
		})
		if err != nil {
			t.Fatalf("AwaitApprovals returned tool error on busy signer: %v", err)
		}
		const wantBusy = "unknown (signer busy — retry)"
		if out.Items[0].ApprovalStatus != wantBusy || out.Items[1].ApprovalStatus != wantBusy {
			t.Fatalf("busy items = (%+v, %+v); want %q", out.Items[0], out.Items[1], wantBusy)
		}
		if out.Items[2].ApprovalStatus != string(ap.ApprovalDenied) {
			t.Fatalf("item[2] = %+v; want denied", out.Items[2])
		}
	})
}

func TestListPendingApprovalsJoinUnavailableAndBusyRetry(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	ackJob := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID2, State: ap.JobAcknowledged})
	finalJob := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID3, State: ap.JobFinal, Class: ap.ClassSucceeded, Steps: []ap.StepStatus{ap.StepSucceeded}, ExecutedOrdinals: []int{1}})

	t.Run("joins_sync_abandoned_and_async_oldest_first", func(t *testing.T) {
		ex := &fakeExecutor{
			listFn: func(int, string) ([]executorwire.Item, string, error) {
				return []executorwire.Item{
					{RequestID: awaitID2, Job: &ackJob},
					{RequestID: awaitID3, Job: &finalJob},
				}, "", nil
			},
		}
		app := newFakeAsyncApprovals()
		app.listFn = func(int, int, string) ([]ap.Summary, string, error) {
			return []ap.Summary{
				{RequestID: awaitID2, RecordHandle: "h2", Kind: ap.KindCommandJob, CreatedAt: t2, RequestExpiresAt: t2.Add(time.Hour), ApprovalStatus: ap.ApprovalPending, Class: ap.ClassLive},
				{RequestID: awaitID1, RecordHandle: "h1", Kind: ap.KindCommandJob, Coordinator: ap.CoordinatorInProcessSync, CreatedAt: t1, RequestExpiresAt: t1.Add(5 * time.Minute), ApprovalStatus: ap.ApprovalPending, ExecutionStatus: ap.ExecutionNone, Class: ap.ClassLive},
				{RequestID: awaitID3, RecordHandle: "h3", Kind: ap.KindCommandJob, CreatedAt: t1.Add(-time.Minute), ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionFinal, Class: ap.ClassSettled},
			}, "", nil
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Approvals = app

		out, err := r.ListPendingApprovals(context.Background(), tools.ListPendingApprovalsInput{})
		if err != nil {
			t.Fatalf("ListPendingApprovals: %v", err)
		}
		if len(out.Items) != 2 {
			t.Fatalf("items = %+v; want 2 non-terminal items", out.Items)
		}
		// Oldest first: awaitID1 (sync abandoned), then awaitID2 (async acknowledged).
		if out.Items[0].RequestID != awaitID1 || out.Items[0].ExecutionStatus != string(ap.ExecutionNone) {
			t.Fatalf("item[0] = %+v; want abandoned sync awaitID1", out.Items[0])
		}
		if out.Items[1].RequestID != awaitID2 || out.Items[1].ExecutionStatus != string(ap.JobAcknowledged) {
			t.Fatalf("item[1] = %+v; want async acknowledged awaitID2", out.Items[1])
		}
	})

	t.Run("executor_unavailable_still_lists_signer_records", func(t *testing.T) {
		ex := &fakeExecutor{
			listFn: func(int, string) ([]executorwire.Item, string, error) {
				return nil, "", execclient.ErrUnavailable
			},
		}
		app := newFakeAsyncApprovals()
		app.listFn = func(int, int, string) ([]ap.Summary, string, error) {
			return []ap.Summary{
				{RequestID: awaitID1, CreatedAt: t1, ApprovalStatus: ap.ApprovalPending, Class: ap.ClassLive},
			}, "", nil
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Approvals = app

		out, err := r.ListPendingApprovals(context.Background(), tools.ListPendingApprovalsInput{})
		if err != nil {
			t.Fatalf("ListPendingApprovals with down executor: %v", err)
		}
		if !out.ExecutorUnavailable || len(out.Items) != 1 || out.Items[0].ExecutionStatus != "unknown (executor unavailable)" {
			t.Fatalf("out = %+v; want ExecutorUnavailable=true and unknown execution status", out)
		}
	})

	t.Run("signer_busy_once_retries_after_250ms", func(t *testing.T) {
		var slept []time.Duration
		ex := &fakeExecutor{
			listFn: func(int, string) ([]executorwire.Item, string, error) {
				return []executorwire.Item{{RequestID: awaitID2, Job: &ackJob}}, "", nil
			},
		}
		app := newFakeAsyncApprovals()
		app.listFn = func(call int, _ int, _ string) ([]ap.Summary, string, error) {
			if call == 0 {
				return nil, "", approvalwire.ErrBusy
			}
			return []ap.Summary{{RequestID: awaitID2, CreatedAt: t2, ApprovalStatus: ap.ApprovalPending, Class: ap.ClassLive}}, "", nil
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.SyncSleep = func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		}
		r.Approvals = app

		out, err := r.ListPendingApprovals(context.Background(), tools.ListPendingApprovalsInput{})
		if err != nil {
			t.Fatalf("ListPendingApprovals busy once: %v", err)
		}
		if out.SignerBusy || len(out.Items) != 1 || out.Items[0].ApprovalStatus != string(ap.ApprovalPending) {
			t.Fatalf("out = %+v; want full joined list after single retry", out)
		}
		if len(slept) != 1 || slept[0] != 250*time.Millisecond {
			t.Fatalf("slept = %v; want [250ms]", slept)
		}
	})

	t.Run("signer_busy_always_returns_executor_jobs_and_note_no_error", func(t *testing.T) {
		ex := &fakeExecutor{
			listFn: func(int, string) ([]executorwire.Item, string, error) {
				return []executorwire.Item{
					{RequestID: awaitID2, Job: &ackJob},
					{RequestID: awaitID3, Job: &finalJob},
				}, "", nil
			},
		}
		app := newFakeAsyncApprovals()
		app.listFn = func(int, int, string) ([]ap.Summary, string, error) {
			return nil, "", approvalwire.ErrBusy
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.SyncSleep = func(context.Context, time.Duration) error { return nil }
		r.Approvals = app

		out, err := r.ListPendingApprovals(context.Background(), tools.ListPendingApprovalsInput{})
		if err != nil {
			t.Fatalf("ListPendingApprovals returned tool error on persistent busy: %v", err)
		}
		if !out.SignerBusy || out.Note == "" || len(out.Items) != 1 ||
			out.Items[0].RequestID != awaitID2 || out.Items[0].ApprovalStatus != "unknown (signer busy — retry)" {
			t.Fatalf("out = %+v; want SignerBusy + note + 1 non-final executor job", out)
		}
	})

	t.Run("paginates_past_200_settled_records_and_excludes_approved_grants", func(t *testing.T) {
		// Simulate >200 historical settled rows on pages 1-3 followed by one live
		// pending approval on page 4, plus an approved live standing grant that
		// must NOT appear in list_pending_approvals.
		ex := &fakeExecutor{}
		app := newFakeAsyncApprovals()
		app.listFn = func(_ int, limit int, cursor string) ([]ap.Summary, string, error) {
			switch cursor {
			case "":
				page := make([]ap.Summary, 100)
				for i := range page {
					page[i] = ap.Summary{RequestID: awaitID3, CreatedAt: t1, ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionFinal, Class: ap.ClassSettled}
				}
				return page, "p2", nil
			case "p2":
				page := make([]ap.Summary, 100)
				for i := range page {
					page[i] = ap.Summary{RequestID: awaitID3, CreatedAt: t1, ApprovalStatus: ap.ApprovalDenied, ExecutionStatus: ap.ExecutionNotApplicable, Class: ap.ClassSettled}
				}
				return page, "p3", nil
			case "p3":
				return []ap.Summary{
					// Approved live standing grant: must be excluded (listed by list_grants).
					{RequestID: awaitID2, Kind: ap.KindStandingGrant, CreatedAt: t1, ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionNotApplicable, Class: ap.ClassLive},
					// Pending command job past raw index 200: must be returned.
					{RequestID: awaitID1, Kind: ap.KindCommandJob, CreatedAt: t2, ApprovalStatus: ap.ApprovalPending, ExecutionStatus: ap.ExecutionNone, Class: ap.ClassLive},
				}, "", nil
			default:
				return nil, "", nil
			}
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Approvals = app

		out, err := r.ListPendingApprovals(context.Background(), tools.ListPendingApprovalsInput{})
		if err != nil {
			t.Fatalf("ListPendingApprovals paginated: %v", err)
		}
		if len(out.Items) != 1 || out.Items[0].RequestID != awaitID1 {
			t.Fatalf("paginated items = %+v; want only live pending %s", out.Items, awaitID1)
		}
	})
}

func TestAwaitApprovalsUnreachableSignerPostAwaitBusyRetryWithheldAndAbortPrecedence(t *testing.T) {
	t.Parallel()
	ackJob := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID1, State: ap.JobAcknowledged})

	t.Run("acknowledged_nil_or_unreachable_signer_reports_signer_unavailable", func(t *testing.T) {
		ex := &fakeExecutor{
			awaitFn: func(ids []string, _ int) (executorwire.Response, error) {
				return executorwire.Response{
					ProtoVersion: executorwire.Proto,
					Kind:         executorwire.KindAwait,
					OK:           true,
					Items:        []executorwire.Item{{RequestID: awaitID1, Job: &ackJob}},
				}, nil
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		// r.Approvals is nil.
		out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{RequestIDs: []string{awaitID1}})
		if err != nil || out.Items[0].ApprovalStatus != "unknown (signer unavailable)" {
			t.Fatalf("nil signer out=%+v err=%v; want unknown (signer unavailable)", out, err)
		}

		app := newFakeAsyncApprovals()
		app.getFn = func(int, string) (ap.Summary, error) {
			return ap.Summary{}, approvalwire.ErrTransport
		}
		r.Approvals = app
		out2, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{RequestIDs: []string{awaitID1}})
		if err != nil || out2.Items[0].ApprovalStatus != "unknown (signer unavailable)" {
			t.Fatalf("unreachable signer out=%+v err=%v; want unknown (signer unavailable)", out2, err)
		}
	})

	t.Run("post_await_busy_once_still_retries_after_full_wait_consumed", func(t *testing.T) {
		clk := elapsedtest.NewFake(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
		ex := &fakeExecutor{
			awaitFn: func(ids []string, wait int) (executorwire.Response, error) {
				// Simulate real executor consuming the entire wait budget.
				clk.Advance(time.Duration(wait) * time.Second)
				return executorwire.Response{
					ProtoVersion: executorwire.Proto,
					Kind:         executorwire.KindAwait,
					OK:           true,
					Items:        []executorwire.Item{{RequestID: awaitID1, Job: &ackJob}},
				}, nil
			},
		}
		app := newFakeAsyncApprovals()
		app.getFn = func(call int, id string) (ap.Summary, error) {
			if call == 0 {
				return ap.Summary{}, approvalwire.ErrBusy
			}
			return ap.Summary{RequestID: id, ApprovalStatus: ap.ApprovalPending}, nil
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Clock = clk
		r.SyncSleep = func(_ context.Context, d time.Duration) error {
			clk.Advance(d)
			return nil
		}
		r.Approvals = app

		out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
			RequestIDs:     []string{awaitID1},
			TimeoutSeconds: 5,
		})
		if err != nil || out.Items[0].ApprovalStatus != string(ap.ApprovalPending) {
			t.Fatalf("post-await retry out=%+v err=%v; want pending after single retry", out, err)
		}
	})

	t.Run("result_withheld_and_abort_class_precedence_over_read_jail", func(t *testing.T) {
		exit77 := 77
		withheld := executorwire.Job{
			RequestID:        awaitID1,
			ExecutionStatus:  ap.JobFinal,
			Steps:            []ap.StepStatus{ap.StepSucceeded},
			Class:            ap.ClassSucceeded,
			ExecutedOrdinals: []int{1},
			ResultStatus:     "result_withheld",
			Hint:             "await this id alone",
		}
		mixedAbort := executorwire.Job{
			RequestID:        awaitID2,
			ExecutionStatus:  ap.JobFinal,
			Steps:            []ap.StepStatus{ap.StepFailed, ap.StepIndeterminate},
			Class:            ap.ClassIndeterminate,
			ExecutedOrdinals: []int{1, 2},
			Results: []ap.StepResult{
				{
					Status:       ap.StepFailed,
					ExitCode:     &exit77,
					StdoutSHA256: emptySHA(),
					StderrSHA256: emptySHA(),
					Annotation:   jobplan.ReadJailSigned,
				},
				{
					Status:       ap.StepIndeterminate,
					StdoutSHA256: emptySHA(),
					StderrSHA256: emptySHA(),
					Annotation:   "SSH execution indeterminate",
				},
			},
		}
		ex := &fakeExecutor{
			awaitFn: func(ids []string, _ int) (executorwire.Response, error) {
				return executorwire.Response{
					ProtoVersion: executorwire.Proto,
					Kind:         executorwire.KindAwait,
					OK:           true,
					Items: []executorwire.Item{
						{RequestID: awaitID1, Job: &withheld},
						{RequestID: awaitID2, Job: &mixedAbort},
					},
				}, nil
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
			RequestIDs: []string{awaitID1, awaitID2},
		})
		if err != nil {
			t.Fatalf("AwaitApprovals: %v", err)
		}
		if out.Items[0].ResultStatus != "result_withheld" || out.Items[0].Hint != "await this id alone" {
			t.Fatalf("withheld item = %+v", out.Items[0])
		}
		if out.Items[1].Denial == nil || out.Items[1].Denial.VerdictClass != tools.VerdictExecutionIndeterminate {
			t.Fatalf("mixed abort Denial = %+v; want execution_indeterminate winning over step read_jail", out.Items[1].Denial)
		}
		if out.Items[1].Results[0].Remediation == "" {
			t.Fatalf("step 1 should retain ReadJailRemediation: %+v", out.Items[1].Results[0])
		}
	})

	t.Run("executor_unavailable_does_not_mask_as_not_found_and_marks_executor_fallback_unknown", func(t *testing.T) {
		const awaitID4 = "a2_CAUGBwgJCgsMDQ4PEBESEx"
		ex := &fakeExecutor{
			awaitFn: func([]string, int) (executorwire.Response, error) {
				return executorwire.Response{}, execclient.ErrUnavailable
			},
		}
		app := newFakeAsyncApprovals()
		app.getFn = func(_ int, id string) (ap.Summary, error) {
			switch id {
			case awaitID1:
				// Absent from signer while executor is down: must report executor_unavailable,
				// never unqualified not_found.
				return ap.Summary{}, &approvalwire.WireError{Code: ap.CodeNotFound, Message: approvalwire.MessageNotFound}
			case awaitID2:
				// Executor-backed executing record: signer execution_status may be stale.
				return ap.Summary{
					RequestID:       id,
					Coordinator:     ap.CoordinatorExecutor,
					ApprovalStatus:  ap.ApprovalApproved,
					ExecutionStatus: ap.ExecutionExecuting,
					Kind:            ap.KindCommandJob,
				}, nil
			case awaitID3:
				// Executor-backed final record: signer already recorded durable finality.
				return ap.Summary{
					RequestID:       id,
					Coordinator:     ap.CoordinatorExecutor,
					ApprovalStatus:  ap.ApprovalApproved,
					ExecutionStatus: ap.ExecutionFinal,
					ExecutionClass:  ap.ClassSucceeded,
					Kind:            ap.KindCommandJob,
				}, nil
			case awaitID4:
				// Sync-backed pending record: keeps signer execution_status ("none").
				return ap.Summary{
					RequestID:       id,
					Coordinator:     ap.CoordinatorInProcessSync,
					ApprovalStatus:  ap.ApprovalPending,
					ExecutionStatus: ap.ExecutionNone,
					Kind:            ap.KindCommandJob,
				}, nil
			default:
				return ap.Summary{}, &approvalwire.WireError{Code: ap.CodeNotFound, Message: approvalwire.MessageNotFound}
			}
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		r.Approvals = app

		out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{
			RequestIDs:     []string{awaitID1, awaitID2, awaitID3, awaitID4},
			TimeoutSeconds: 10,
		})
		if err != nil {
			t.Fatalf("AwaitApprovals with down executor: %v", err)
		}
		if !out.ExecutorUnavailable || out.Note == "" {
			t.Fatalf("out = %+v; want ExecutorUnavailable=true and non-empty Note", out)
		}
		if out.WaitElapsed {
			t.Fatalf("WaitElapsed = true when no wait occurred; want false")
		}
		if out.Items[0].Error != "executor_unavailable" {
			t.Fatalf("item[0] (signer not_found + down executor) = %+v; want error=executor_unavailable", out.Items[0])
		}
		if out.Items[1].ApprovalStatus != string(ap.ApprovalApproved) || out.Items[1].ExecutionStatus != "unknown (executor unavailable)" {
			t.Fatalf("item[1] (executor-backed executing) = %+v; want approved + unknown (executor unavailable)", out.Items[1])
		}
		if out.Items[2].ExecutionStatus != string(ap.ExecutionFinal) || out.Items[2].Class != string(ap.ClassSucceeded) {
			t.Fatalf("item[2] (executor-backed final) = %+v; want preserved final/succeeded", out.Items[2])
		}
		if out.Items[3].ApprovalStatus != string(ap.ApprovalPending) || out.Items[3].ExecutionStatus != string(ap.ExecutionNone) {
			t.Fatalf("item[3] (sync-backed pending) = %+v; want pending/none", out.Items[3])
		}
	})

	t.Run("list_pending_executor_only_preserves_approved_state", func(t *testing.T) {
		execJob := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID1, State: ap.JobExecuting})
		subJob := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID2, State: ap.JobSubmitted})
		ex := &fakeExecutor{
			listFn: func(int, string) ([]executorwire.Item, string, error) {
				return []executorwire.Item{
					{RequestID: awaitID1, Job: &execJob},
					{RequestID: awaitID2, Job: &subJob},
				}, "", nil
			},
		}
		r, _, _ := newAsyncRunner(t, ex, false)
		// r.Approvals == nil: executing job is known approved; submitted job is unknown (signer unavailable).
		out, err := r.ListPendingApprovals(context.Background(), tools.ListPendingApprovalsInput{})
		if err != nil {
			t.Fatalf("ListPendingApprovals: %v", err)
		}
		if len(out.Items) != 2 {
			t.Fatalf("items = %+v; want 2", out.Items)
		}
		if out.Items[0].ApprovalStatus != string(ap.ApprovalApproved) {
			t.Fatalf("executing executor-only item = %+v; want approval_status=approved", out.Items[0])
		}
		if out.Items[1].ApprovalStatus != "unknown (signer unavailable)" {
			t.Fatalf("submitted executor-only item with nil signer = %+v; want unknown (signer unavailable)", out.Items[1])
		}
	})
}
