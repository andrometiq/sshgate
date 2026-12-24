package tools_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

const gateJailLine = "gate: read jail unavailable: jail probe failed (EAGAIN); refusing to run the read unconfined\n"

type batchFixture struct {
	runner    *tools.Runner
	approvals *fakeApprovals
	ssh       *batchSSH
	clock     *elapsedtest.Fake
}

// newBatchFixture wires a Runner whose write batches reach fakeApprovals and
// a guard-honouring batchSSH, on one fake two-clock source.
func newBatchFixture(t *testing.T, responses ...sshResponse) *batchFixture {
	t.Helper()
	clock := elapsedtest.NewFake(time.Now())
	ssh := &batchSSH{byContains: responses}
	runner := &tools.Runner{Servers: newRegistryForBatch(t), Sign: &batchSign{}, SSH: ssh, Clock: clock,
		SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }}
	a := withApprovals(t, runner)
	a.clock = clock
	return &batchFixture{runner: runner, approvals: a, ssh: ssh, clock: clock}
}

func batchInput(cmds ...string) tools.RunBatchInput {
	return tools.RunBatchInput{Alias: "h1", Commands: cmds, Reason: "restart the services"}
}

func statuses(out tools.RunBatchOutput) []string {
	var s []string
	for _, r := range out.Results {
		s = append(s, r.Status)
	}
	return s
}

func reportStatuses(rep approvalwire.Report) []string {
	var s []string
	for _, st := range rep.Steps {
		s = append(s, string(st.Status))
	}
	return s
}

func batchVerdict(out tools.RunBatchOutput) string {
	if out.Denial == nil {
		return ""
	}
	return out.Denial.VerdictClass
}

// A batch with a write needs a reason, checked before any signer call (E11,
// E12); an E71 reserved verb is refused before any call; an all-read batch
// stays reason-free and prompt-free.
func TestRunBatchSync_LocalRefusalsBeforeAnySignerCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reason string
		cmds         []string
		verdict      string
	}{
		{"no reason", "", []string{"df -h", "systemctl restart app"}, tools.VerdictReasonRequired},
		{"blank reason", "  ", []string{"systemctl restart app"}, tools.VerdictReasonRequired},
		{"multi-line reason", "one\ntwo", []string{"systemctl restart app"}, tools.VerdictReasonRequired},
		{"reserved verb", "revoke", []string{"df -h", "SSHGATE_REVOKE"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newBatchFixture(t)
			out, err := fx.runner.RunBatch(context.Background(), tools.RunBatchInput{Alias: "h1", Commands: tc.cmds, Reason: tc.reason})
			if err == nil || batchVerdict(out) != tc.verdict || len(fx.approvals.calls) != 0 || len(fx.ssh.calls) != 0 {
				t.Fatalf("RunBatch = %+v, %v; signer calls %v, ssh %v", out, err, fx.approvals.calls, fx.ssh.calls)
			}
		})
	}
	fx := newBatchFixture(t)
	out, err := fx.runner.RunBatch(context.Background(), tools.RunBatchInput{Alias: "h1", Commands: []string{"df -h", "uptime"}})
	if err != nil || len(out.Results) != 2 || out.RequestID != "" || len(fx.approvals.calls) != 0 {
		t.Fatalf("all-read batch = %+v, %v; signer calls %v", out, err, fx.approvals.calls)
	}
}

// ErrBusy and storage_uncertain once on each of Submit, Wait, Claim and
// Report: each call is resent with identical bytes, the batch runs exactly
// once, and no Denial is returned (spec A13b Tests, r5.6).
func TestRunBatchSync_TransientAnswersResendTheSameBytes(t *testing.T) {
	t.Parallel()
	for name, transient := range map[string]error{
		"storage_uncertain": fakeWireError(approvalplan.CodeStorageUncertain),
		"busy":              fakeWireError(approvalplan.CodeBusy),
	} {
		t.Run(name, func(t *testing.T) {
			fx := newBatchFixture(t)
			a := fx.approvals
			a.decision = approvalplan.ApprovalPending
			a.fail = func(kind string, n int) error {
				if kind == "wait" && n == 2 {
					a.decideLocked(approvalplan.ApprovalApproved)
				}
				if n == 1 && kind != "get" {
					return transient
				}
				return nil
			}
			out, err := fx.runner.RunBatch(context.Background(), batchInput("df -h", "systemctl restart app"))
			if err != nil || out.Denial != nil || out.Denied || len(fx.ssh.calls) != 2 || !slices.Equal(statuses(out), []string{"succeeded", "succeeded"}) {
				t.Fatalf("RunBatch = %+v, %v; ssh %v", out, err, fx.ssh.calls)
			}
			for _, kind := range []string{"submit", "wait", "claim", "report"} {
				if a.count(kind) != 2 {
					t.Errorf("%s calls = %d; want 2", kind, a.count(kind))
				}
			}
			if len(a.drafts) != 2 || !sameDraft(a.drafts[0], a.drafts[1]) || len(a.sent) != 2 || fmt.Sprint(a.sent[0]) != fmt.Sprint(a.sent[1]) || len(a.reports) != 1 {
				t.Fatalf("resends differ: drafts %d, reports sent %+v", len(a.drafts), a.sent)
			}
		})
	}
}

// E29 aggregation, stop policy (E30) and the report: each case's step
// statuses, executed ordinals and partial flag match the one report sent.
func TestRunBatchSync_StepStatusesAndReport(t *testing.T) {
	t.Parallel()
	channelLost := &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "channel closed"}
	stop, run := true, false
	for _, tc := range []struct {
		name      string
		cmds      []string
		stop      *bool
		responses []sshResponse
		statuses  []string
		executed  []int
		partial   bool
		class     string
		verdict   string
		wantErr   bool
		ssh       int
	}{
		{name: "failing read then a lost write", cmds: []string{"grep x /etc/hosts", "systemctl restart app"},
			responses: []sshResponse{{match: "grep", exit: 1}, {match: "restart app", exit: -1, err: channelLost}},
			statuses:  []string{"failed", "indeterminate"}, executed: []int{1, 2}, class: "indeterminate",
			verdict: tools.VerdictExecutionIndeterminate, wantErr: true, ssh: 2},
		{name: "a third step after the lost write", cmds: []string{"grep x /etc/hosts", "systemctl restart app", "systemctl restart web"},
			responses: []sshResponse{{match: "grep", exit: 1}, {match: "restart app", exit: -1, err: channelLost}},
			statuses:  []string{"failed", "indeterminate", "not_run"}, executed: []int{1, 2}, partial: true, class: "indeterminate",
			verdict: tools.VerdictExecutionIndeterminate, wantErr: true, ssh: 2},
		{name: "stop_on_error true", cmds: []string{"systemctl restart app", "grep x /etc/hosts", "systemctl restart web"}, stop: &stop,
			responses: []sshResponse{{match: "grep", exit: 1}},
			statuses:  []string{"succeeded", "failed", "skipped"}, executed: []int{1, 2}, partial: true, class: "failed", ssh: 2},
		{name: "the step that ends the batch names the Denial", cmds: []string{"systemctl restart app", "systemctl restart web"}, stop: &run,
			responses: []sshResponse{{match: "restart app", exit: 65}, {match: "restart web", exit: -1, err: channelLost}},
			statuses:  []string{"failed", "indeterminate"}, executed: []int{1, 2}, class: "indeterminate",
			verdict: tools.VerdictExecutionIndeterminate, wantErr: true, ssh: 2},
		{name: "class default runs on after a failing read", cmds: []string{"grep x /etc/hosts", "systemctl restart app"},
			responses: []sshResponse{{match: "grep", exit: 1}},
			statuses:  []string{"failed", "succeeded"}, executed: []int{1, 2}, class: "failed", ssh: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newBatchFixture(t, tc.responses...)
			in := batchInput(tc.cmds...)
			in.StopOnError = tc.stop
			out, err := fx.runner.RunBatch(context.Background(), in)
			rep := fx.approvals.reports
			if (err != nil) != tc.wantErr || batchVerdict(out) != tc.verdict || !slices.Equal(statuses(out), tc.statuses) ||
				!slices.Equal(out.ExecutedOrdinals, tc.executed) || out.Partial != tc.partial || out.ExecutionStatus != tc.class || len(fx.ssh.calls) != tc.ssh {
				t.Fatalf("RunBatch = %+v, %v; ssh %v", out, err, fx.ssh.calls)
			}
			if len(rep) != 1 || !slices.Equal(reportStatuses(rep[0]), tc.statuses) || !slices.Equal(rep[0].ExecutedOrdinals, tc.executed) ||
				rep[0].Partial != tc.partial || string(rep[0].Class) != tc.class {
				t.Fatalf("reports = %+v", rep)
			}
			for i, r := range out.Results {
				if r.Skipped != (r.Status == "skipped" || r.Status == "not_run") {
					t.Errorf("Results[%d] status %s, Skipped %v", i, r.Status, r.Skipped)
				}
			}
		})
	}
}

// The gate's read-jail line: on a signed step it is failed and executed, so
// the class default stops and step 2 is skipped, never run; on an unsigned
// read it is failed_not_started and the write after it is not_run (E10, §1.3
// items 38-39). Either way the Denial is read_jail_unavailable.
func TestRunBatchSync_ReadJailLine(t *testing.T) {
	t.Parallel()
	const summary = "The gate reported that it could not confirm or set up the host's kernel read jail. An unsigned read refused this way normally did not run; if the gate's line says the read may have started, it may have run and its result is not trusted. On an approved (signed) command the line cannot prove the command did not run, so it is counted as possibly run (see executed_ordinals)."
	t.Run("signed step", func(t *testing.T) {
		fx := newBatchFixture(t, sshResponse{match: "restart app", exit: 77, stderr: gateJailLine})
		out, err := fx.runner.RunBatch(context.Background(), batchInput("systemctl restart app", "systemctl restart web"))
		rep := fx.approvals.reports
		if err == nil || strings.Contains(err.Error(), "nothing ran") || strings.Contains(err.Error(), "did not run") ||
			batchVerdict(out) != tools.VerdictReadJailUnavailable || out.Denial.Retryable || out.Denial.Summary != summary ||
			!slices.Equal(statuses(out), []string{"failed", "skipped"}) || !slices.Equal(out.ExecutedOrdinals, []int{1}) || !out.Partial ||
			len(fx.ssh.calls) != 1 || len(rep) != 1 || !slices.Equal(rep[0].ExecutedOrdinals, []int{1}) {
			t.Fatalf("RunBatch = %+v, %v; ssh %v; reports %+v", out, err, fx.ssh.calls, rep)
		}
		if strings.Contains(strings.ToLower(out.Results[0].Stderr), "retry once") || strings.Contains(out.Results[0].Stderr, "signer pubkey") {
			t.Errorf("step 1 stderr = %q; want the read-jail remediation only", out.Results[0].Stderr)
		}
	})
	t.Run("unsigned read ends a mixed batch", func(t *testing.T) {
		fx := newBatchFixture(t, sshResponse{match: "cat /etc/hostname", exit: 77, stderr: gateJailLine})
		out, err := fx.runner.RunBatch(context.Background(), batchInput("cat /etc/hostname", "systemctl restart app"))
		rep := fx.approvals.reports
		if err != nil || batchVerdict(out) != tools.VerdictReadJailUnavailable || out.Denial.Summary != summary ||
			!slices.Equal(statuses(out), []string{"failed_not_started", "not_run"}) || len(out.ExecutedOrdinals) != 0 ||
			len(fx.ssh.calls) != 1 || out.Results[0].ExitCode != 77 || !out.Results[1].Skipped || len(rep) != 1 || len(rep[0].ExecutedOrdinals) != 0 {
			t.Fatalf("RunBatch = %+v, %v; ssh %v; reports %+v", out, err, fx.ssh.calls, rep)
		}
	})
}

// E10, with the ORCH ruling on F2: a post-dispatch 65 on a signed step gets
// retry advice and the bad_signature Denial only when no other step of the
// batch ran, whatever stop_on_error says. Otherwise it is failed, annotated
// "gate refused (signature)", with no retry advice and no retryable Denial,
// because a resubmit would run the other steps again.
func TestRunBatchSync_SignatureRefusalRetryOnlyWhenNoOtherStepRan(t *testing.T) {
	t.Parallel()
	never := false
	for _, tc := range []struct {
		name     string
		refused  string
		stop     *bool
		statuses []string
		executed []int
		retry    bool
	}{
		{"first step, class default stops", "restart app", nil, []string{"failed", "skipped"}, []int{1}, true},
		{"later step", "restart web", nil, []string{"succeeded", "failed"}, []int{1, 2}, false},
		{"first step, stop_on_error false runs the next", "restart app", &never, []string{"failed", "succeeded"}, []int{1, 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newBatchFixture(t, sshResponse{match: tc.refused, exit: 65, stderr: "gate: signature expired\n"})
			in := batchInput("systemctl restart app", "systemctl restart web")
			in.StopOnError = tc.stop
			out, err := fx.runner.RunBatch(context.Background(), in)
			k := slices.IndexFunc(out.Results, func(r tools.CommandResult) bool { return strings.Contains(r.Command, tc.refused) })
			if err != nil || k < 0 || !slices.Equal(statuses(out), tc.statuses) || !slices.Equal(out.ExecutedOrdinals, tc.executed) {
				t.Fatalf("RunBatch = %+v, %v", out, err)
			}
			stderr := strings.ToLower(out.Results[k].Stderr)
			if tc.retry {
				if batchVerdict(out) != tools.VerdictBadSignature || !strings.Contains(stderr, "retry") {
					t.Fatalf("no other step ran: Denial %+v, stderr %q; want bad_signature with retry advice", out.Denial, stderr)
				}
				return
			}
			// N4: "after" would say the others ran first; for step 1 they ran later.
			if (out.Denial != nil && out.Denial.Retryable) || strings.Contains(stderr, "retry") || strings.Contains(stderr, "after other steps") ||
				!strings.Contains(stderr, "gate refused (signature) (exit 65); other steps of this batch ran") {
				t.Fatalf("another step ran: Denial %+v, stderr %q; want no retry advice", out.Denial, stderr)
			}
		})
	}
}

// K16 in a batch (E10, D5): a 7 min wall step back during a long step 1 does
// not extend step 2's window when E says it has ended, so step 2 is
// expired_unexecuted with no exec request; a registry change before step 2
// is stale_target. Both are reported.
func TestRunBatchSync_LaterStepRefusedBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		during  func(fx *batchFixture)
		status  string
		verdict string
	}{
		{"window ended on E despite a wall step back", func(fx *batchFixture) {
			fx.clock.Advance(61 * time.Second)
			fx.clock.StepWall(-7 * time.Minute)
		}, "expired_unexecuted", tools.VerdictExpiredUnexecuted},
		{"registry changed", func(fx *batchFixture) {
			servers := fx.runner.Servers
			servers.Remove("h1")
			servers.Add("h1", registry.Entry{Host: "5.6.7.8", Port: 22, User: "u", Fingerprint: syncFingerprint, AddedAt: time.Now()})
		}, "stale_target", tools.VerdictStaleTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newBatchFixture(t)
			fx.ssh.during = func(wire string) {
				if strings.HasSuffix(wire, "restart app") {
					tc.during(fx)
				}
			}
			out, err := fx.runner.RunBatch(context.Background(), batchInput("systemctl restart app", "systemctl restart web"))
			rep := fx.approvals.reports
			if err == nil || !strings.Contains(err.Error(), "executed_ordinals [1]") || batchVerdict(out) != tc.verdict ||
				!slices.Equal(statuses(out), []string{"succeeded", tc.status}) || !slices.Equal(out.ExecutedOrdinals, []int{1}) || !out.Partial ||
				len(fx.ssh.calls) != 1 || len(rep) != 1 || !slices.Equal(reportStatuses(rep[0]), []string{"succeeded", tc.status}) {
				t.Fatalf("RunBatch = %+v, %v; ssh %v; reports %+v", out, err, fx.ssh.calls, rep)
			}
		})
	}
}

// Nothing dispatched: the refusal's Denial and its per-instance sentence
// (E26) reach the batch as Denied with an empty Results; an incompatible
// signer stops before Wait or Claim, and the wait budget's end leaves the
// request pending without running it.
func TestRunBatchSync_EndingsBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		setup   func(a *fakeApprovals)
		verdict string
		reason  string
		calls   []string
	}{
		{"signer incompatible", func(a *fakeApprovals) {
			a.fail = func(string, int) error { return fmt.Errorf("%w: unsupported kind", approvalwire.ErrSignerIncompatible) }
		}, tools.VerdictSignerIncompatible, "cannot serve this approval request", []string{"submit"}},
		{"still pending at W, its validity ended (N2)", func(a *fakeApprovals) {
			a.decision = approvalplan.ApprovalPending
		}, tools.VerdictApprovalPending, "was still pending when its validity ended at", nil},
		{"approved, then expired before release", func(a *fakeApprovals) {
			a.claimStatus = approvalplan.ClaimExpired
		}, tools.VerdictExpiredUnexecuted, "signatures expired before the signer released them", []string{"submit", "claim", "report"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newBatchFixture(t)
			tc.setup(fx.approvals)
			out, err := fx.runner.RunBatch(context.Background(), batchInput("df -h", "systemctl restart app"))
			if err != nil || !out.Denied || batchVerdict(out) != tc.verdict || !strings.Contains(out.Reason, tc.reason) ||
				len(out.Results) != 0 || len(fx.ssh.calls) != 0 || (tc.calls != nil && !slices.Equal(fx.approvals.calls, tc.calls)) {
				t.Fatalf("RunBatch = %+v, %v; calls %v; ssh %v", out, err, fx.approvals.calls, fx.ssh.calls)
			}
		})
	}
}

// F10 (review P3-5): a later step that ends the batch with no Denial of its own
// (an SSH dial failure: failed_not_started) keeps the earlier step's Denial,
// and the output keeps every result, the request ID and executed_ordinals
// beside the error.
func TestRunBatchSync_AbortingStepKeepsEarlierDenialAndResults(t *testing.T) {
	t.Parallel()
	never := false
	fx := newBatchFixture(t, sshResponse{match: "restart app", stderr: "denied\n", exit: 77},
		sshResponse{match: "restart web", exit: -1, err: &gatessh.PhasedError{Class: "failed_not_started", Phase: "dial", Detail: "connection refused"}})
	in := batchInput("systemctl restart app", "systemctl restart web")
	in.StopOnError = &never
	out, err := fx.runner.RunBatch(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "step 2") || batchVerdict(out) != tools.VerdictMissingSignature || out.RequestID == "" ||
		!slices.Equal(statuses(out), []string{"failed", "failed_not_started"}) || !slices.Equal(out.ExecutedOrdinals, []int{1}) ||
		out.Results[0].ExitCode != 77 || !strings.HasPrefix(out.Results[0].Stderr, "denied\n") {
		t.Fatalf("RunBatch = %+v, %v", out, err)
	}
}

// Signature leak closed on run_batch (S:2023): a signed step whose exec
// request is rejected ran nothing, and neither the error nor any part of the
// output carries the envelope, the signature or the payload.
func TestRunBatchSync_ExecRejectedLeaksNoSignature(t *testing.T) {
	t.Parallel()
	fx := newBatchFixture(t, sshResponse{match: "restart app", exit: -1,
		err: &gatessh.PhasedError{Class: "failed_not_started", Phase: "exec", Detail: "exec request rejected"}})
	out, err := fx.runner.RunBatch(context.Background(), batchInput("systemctl restart app"))
	if !slices.Equal(statuses(out), []string{"failed_not_started"}) || len(out.ExecutedOrdinals) != 0 || len(fx.approvals.signatures) != 1 {
		t.Fatalf("RunBatch = %+v, %v; signatures %d", out, err, len(fx.approvals.signatures))
	}
	sig, payload, _ := strings.Cut(strings.TrimPrefix(fx.approvals.signatures[0], "SSHGATE_SIG:"), ":")
	body, _ := json.Marshal(out)
	texts := []string{string(body)}
	if err != nil {
		texts = append(texts, err.Error())
	}
	for _, text := range texts {
		if strings.Contains(text, "SSHGATE_SIG:") || strings.Contains(text, sig) || strings.Contains(text, payload) {
			t.Fatalf("signature material leaked: %q", text)
		}
	}
}
