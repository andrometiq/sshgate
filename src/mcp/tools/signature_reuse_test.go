package tools_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// reuseLines are the gate's stderr lines for a signature it will not run
// again: used before, or older than a reset of its ledger.
var reuseLines = map[string]string{
	"replay":       "gate: signature already used\n",
	"ledger floor": "gate: signature predates a ledger reset (ledger) at 2026-12-22T10:00:00Z\n",
	"boot floor":   "gate: signature predates a ledger reset (boot) at 2026-12-22T10:00:00Z; wait until the host has been up 30 s, then resubmit\n",
}

const bootWait = "wait until the host has been up 30 s"

// assertReuseDenied checks what the agent is told: the signed command may
// have run, and nothing in the answer invites a retry.
func assertReuseDenied(t *testing.T, line string, denial *tools.Denial, err error, extra ...string) {
	t.Helper()
	if denial == nil || denial.VerdictClass != tools.VerdictSignatureAlreadyUsed {
		t.Fatalf("MUTATION-EFFECT reuse-denied-as-bad-signature\ndenial = %+v, err = %v; want signature_already_used", denial, err)
	}
	if err == nil || denial.Retryable || denial.RequiredAction != tools.ActionStopDoNotRetry {
		t.Fatalf("denial = %+v, err = %v; want stop_do_not_retry, not retryable, and an error", denial, err)
	}
	if !strings.Contains(err.Error(), "may already have run") || !strings.Contains(err.Error(), "Do not retry") {
		t.Fatalf("error %q does not say the command may have run", err)
	}
	howTo := strings.Join(denial.HowTo, " ")
	if boot := strings.Contains(line, "(boot)"); strings.Contains(howTo, bootWait) != boot || strings.Contains(err.Error(), bootWait) != boot {
		t.Fatalf("boot advice in how_to %q, error %q; want it: %v", howTo, err, boot)
	}
	for _, text := range append(extra, err.Error(), howTo) {
		if strings.Contains(text, "; retry") || strings.Contains(text, "retry once") {
			t.Fatalf("retry advice reached the agent: %q", text)
		}
	}
}

func TestReusedSignatureTellsTheAgentNotToRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tinyCap := 1
	for name, line := range reuseLines {
		refuse := func(fx *syncFixture) {
			fx.phased.stdout, fx.phased.stderr, fx.phased.exit = "", line, 65
		}
		// The report to the signer never calls the step not run.
		reported := func(t *testing.T, fx *syncFixture, executed []int) {
			t.Helper()
			rep := fx.approvals.reports
			if fx.phased.count() != 1 || len(rep) != 1 || rep[0].Class != ap.ClassIndeterminate || !slices.Equal(rep[0].ExecutedOrdinals, executed) {
				t.Fatalf("%d dispatches, reports %+v; want one indeterminate report with executed %v", fx.phased.count(), rep, executed)
			}
		}
		for request, in := range map[string]tools.RunInput{
			"run write":           syncWrite(),
			"run write, tiny cap": {Alias: "h1", Command: "systemctl restart app", Reason: "restart", MaxOutputBytes: &tinyCap},
			"run reveal":          {Alias: "h1", Command: "cat /etc/app.env", Reveal: true, Reason: "check the setting"},
		} {
			t.Run(request+"/"+name, func(t *testing.T) {
				fx := newSyncFixture(t)
				refuse(fx)
				out, err := fx.runner.Run(ctx, in)
				assertReuseDenied(t, line, out.Denial, err)
				if out.ExitCode != 65 || out.ExecutionStatus != "indeterminate" {
					t.Fatalf("output = %+v; want exit 65, indeterminate", out)
				}
				reported(t, fx, []int{1})
			})
		}
		t.Run("run_batch/"+name, func(t *testing.T) {
			fx := newBatchFixture(t, sshResponse{match: "restart app", exit: 65, stderr: line})
			out, err := fx.runner.RunBatch(ctx, batchInput("df -h", "systemctl restart app", "systemctl restart db"))
			if len(out.Results) != 3 {
				t.Fatalf("RunBatch = %+v, %v", out, err)
			}
			refused := out.Results[1]
			assertReuseDenied(t, line, out.Denial, err, refused.Stderr, refused.Error)
			if refused.ExitCode != 65 || !strings.Contains(refused.Stderr, "Do not retry") || !out.Results[2].Skipped || len(fx.ssh.calls) != 2 {
				t.Fatalf("results %+v, ssh %q", out.Results, fx.ssh.calls)
			}
		})
		t.Run("revoke_server/"+name, func(t *testing.T) {
			fx, path := revokeFixture(t)
			refuse(fx)
			out, err := fx.runner.RevokeServer(ctx, revokeInput())
			assertReuseDenied(t, line, out.Denial, err)
			reported(t, fx, []int{1})
			if _, kept := onDisk(t, path)["h1"]; !kept {
				t.Fatal("the registry entry was removed")
			}
		})
		t.Run("update_gate/"+name, func(t *testing.T) {
			fx, _, _, _ := updateFixture(t)
			refuse(fx)
			out, err := fx.runner.UpdateGate(ctx, updateInput())
			assertReuseDenied(t, line, out.Denial, err)
			reported(t, fx, []int{1})
		})
		for _, leg := range []string{"send", "recv"} {
			t.Run("transfer "+leg+"/"+name, func(t *testing.T) {
				w := newXferWorld(t)
				received := false
				refuse := func(string, []byte) gateReply { return gateReply{stderr: line, exit: 65} }
				if leg == "send" {
					w.src.set(refuse)
					w.dst.set(func(string, []byte) gateReply { received = true; return gateReply{exit: 1} })
				} else {
					w.dst.set(refuse)
				}
				out, err := w.runner.Transfer(ctx, xferRequest())
				assertReuseDenied(t, line, out.Denial, err)
				if rep := w.approvals.reportsSnapshot(); received || len(rep) != 1 || rep[0].Class != ap.ClassIndeterminate {
					t.Fatalf("receive leg dispatched: %v; reports %+v", received, rep)
				}
			})
		}
	}
}

// Exit 65 without either line is still a bad signature, which one fresh
// approval can fix.
func TestExit65WithoutAReuseLineStaysBadSignature(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.phased.stdout, fx.phased.stderr, fx.phased.exit = "", "gate: signature expired\n", 65
	out, err := fx.runner.Run(context.Background(), syncWrite())
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictBadSignature || !out.Denial.Retryable || out.ExecutionStatus != "failed" {
		t.Fatalf("Run = %+v, %v; want bad_signature", out, err)
	}
}

// An executor job's durable result carries only the annotation and stderr;
// await_approvals gives it the same denial.
func TestAwaitApprovalsReportsAReusedSignature(t *testing.T) {
	t.Parallel()
	for name, line := range reuseLines {
		for _, annotation := range []string{jobplan.AnnSignatureReused, jobplan.AnnUpdateReused, jobplan.AnnRevokeReused, jobplan.AnnXferSendReused, jobplan.AnnXferRecvReused} {
			t.Run(name+"/"+annotation, func(t *testing.T) {
				executor := &fakeExecutor{awaitFn: func([]string, int) (executorwire.Response, error) {
					return executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true, Items: []executorwire.Item{{
						RequestID: awaitID1,
						Job: &executorwire.Job{RequestID: awaitID1, ExecutionStatus: ap.JobFinal, Steps: []ap.StepStatus{ap.StepIndeterminate},
							Class: ap.ClassIndeterminate, ExecutedOrdinals: []int{1},
							Results: []ap.StepResult{{Status: ap.StepIndeterminate, Stderr: []byte(line), StderrBytes: int64(len(line)),
								StdoutSHA256: emptySHA(), StderrSHA256: shaOf(line), Annotation: annotation}}},
					}}}, nil
				}}
				r, _, _ := newAsyncRunner(t, executor, false)
				r.Approvals = newFakeAsyncApprovals()
				out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{RequestIDs: []string{awaitID1}})
				if err != nil || len(out.Items) != 1 {
					t.Fatalf("AwaitApprovals = %+v, %v", out, err)
				}
				denial := out.Items[0].Denial
				if denial == nil || denial.VerdictClass != tools.VerdictSignatureAlreadyUsed || denial.Retryable {
					t.Fatalf("denial = %+v; want signature_already_used, not retryable", denial)
				}
				body, err := json.Marshal(denial)
				if err != nil || strings.Contains(string(body), bootWait) != strings.Contains(line, "(boot)") {
					t.Fatalf("denial %s, %v", body, err)
				}
			})
		}
	}
}
