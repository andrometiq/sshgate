package tools_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

func listenTempUnix(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sg-st-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "signer.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return sock
}

func TestStatusReportsApprovalAndExecutorQueueMetrics(t *testing.T) {
	base := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	clk := elapsedtest.NewFake(base.Add(90 * time.Second))
	sock := listenTempUnix(t)

	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	approvals := &fakeAsyncApprovals{
		listFn: func(_, _ int, cursor string) ([]ap.Summary, string, error) {
			if cursor == "" {
				return []ap.Summary{
					{RequestID: "a2_p1", Kind: ap.KindCommandJob, ApprovalStatus: ap.ApprovalPending, Class: ap.ClassLive, CreatedAt: base},
					{RequestID: "a2_p2", Kind: ap.KindCommandJob, ApprovalStatus: ap.ApprovalPending, Class: ap.ClassLive, CreatedAt: base.Add(30 * time.Second)},
					// Unclaimed approved record is ClassLive, NOT ClassAwaitingReport (SA-6.5).
					{RequestID: "a2_a_live", Kind: ap.KindCommandJob, ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionNone, Class: ap.ClassLive, CreatedAt: base},
					// Claimed record with erased signatures awaiting report is ClassAwaitingReport.
					{RequestID: "a2_a_await", Kind: ap.KindCommandJob, ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionExecuting, Class: ap.ClassAwaitingReport, CreatedAt: base},
				}, "page2", nil
			}
			return []ap.Summary{
				{RequestID: "a2_d1", Kind: ap.KindCommandJob, ApprovalStatus: ap.ApprovalDenied, Class: ap.ClassSettled, CreatedAt: base},
				{RequestID: "a2_g1", Kind: ap.KindStandingGrant, ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionNotApplicable, Class: ap.ClassLive, CreatedAt: base},
			}, "", nil
		},
	}
	execFake := &fakeExecutor{
		listFn: func(_ int, cursor string) ([]executorwire.Item, string, error) {
			if cursor == "" {
				return []executorwire.Item{
					{RequestID: "a2_p1", Job: &executorwire.Job{RequestID: "a2_p1", ExecutionStatus: ap.JobSubmitted}},
					{RequestID: "a2_a1", Job: &executorwire.Job{RequestID: "a2_a1", ExecutionStatus: ap.JobExecuting}},
				}, "p2", nil
			}
			return []executorwire.Item{
				{RequestID: "a2_f1", Job: &executorwire.Job{RequestID: "a2_f1", ExecutionStatus: ap.JobFinal}},
			}, "", nil
		},
	}

	r := &tools.Runner{
		Servers:          reg,
		SSH:              &fakeSSH{},
		Approvals:        approvals,
		SignerSockPath:   sock,
		Executor:         execFake,
		ExecutorSockPath: "/tmp/fake-exec.sock",
		Clock:            clk,
	}

	out, err := r.Status(context.Background(), tools.StatusInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !out.SignerSocket.Reachable || out.ApprovalQueue == nil {
		t.Fatalf("SignerSocket=%+v ApprovalQueue=%+v; want reachable + queue summary", out.SignerSocket, out.ApprovalQueue)
	}
	aq := out.ApprovalQueue
	if aq.Pending != 2 || aq.Approved != 3 || aq.Denied != 1 || aq.AwaitingReport != 1 || aq.Total != 6 {
		t.Fatalf("ApprovalQueue = %+v; want pending=2 approved=3 denied=1 awaiting_report=1 total=6", aq)
	}
	if aq.OldestPendingSeconds == nil || *aq.OldestPendingSeconds != 90 {
		t.Fatalf("OldestPendingSeconds = %v; want 90", aq.OldestPendingSeconds)
	}
	if out.ExecutorQueue == nil {
		t.Fatal("ExecutorQueue is nil")
	}
	eq := out.ExecutorQueue
	if eq.Submitted != 1 || eq.Executing != 1 || eq.Final != 1 || eq.Total != 3 {
		t.Fatalf("ExecutorQueue = %+v; want submitted=1 executing=1 final=1 total=3", eq)
	}

	t.Run("legacy_v1_signer_omits_approval_queue", func(t *testing.T) {
		r.Approvals = &fakeAsyncApprovals{
			listFn: func(int, int, string) ([]ap.Summary, string, error) {
				return nil, "", approvalwire.ErrSignerIncompatible
			},
		}
		out2, err := r.Status(context.Background(), tools.StatusInput{})
		if err != nil {
			t.Fatal(err)
		}
		if out2.ApprovalQueue != nil {
			t.Fatalf("legacy signer ApprovalQueue = %+v; want nil", out2.ApprovalQueue)
		}
	})

	t.Run("signer_busy_surfaces_probe_error", func(t *testing.T) {
		r.Approvals = &fakeAsyncApprovals{
			listFn: func(int, int, string) ([]ap.Summary, string, error) {
				return nil, "", approvalwire.ErrBusy
			},
		}
		out3, err := r.Status(context.Background(), tools.StatusInput{})
		if err != nil {
			t.Fatal(err)
		}
		if out3.ApprovalQueue == nil || out3.ApprovalQueue.ProbeError == "" {
			t.Fatalf("busy signer ApprovalQueue = %+v; want ProbeError", out3.ApprovalQueue)
		}
	})
}
