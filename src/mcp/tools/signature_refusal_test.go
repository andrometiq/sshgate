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

// v2Refusals are the gate's stderr lines for a v2 signature that no retry can
// make it accept, with the verdict each gives.
var v2Refusals = map[string]struct{ line, class, remedy string }{
	"unknown key":     {"gate: unknown signing key id\n", tools.VerdictSignerKeyNotAccepted, `"sshgate keyset init"`},
	"another account": {"gate: signed payload account does not match this gate's account\n", tools.VerdictAccountMismatch, `"sshgate add"`},
}

// assertRefusalIsFinal checks an answer about one of v2Refusals: its class, a
// remedy for the user, no retry, and no claim that nothing ran.
func assertRefusalIsFinal(t *testing.T, class, remedy string, denial *tools.Denial, texts ...string) {
	t.Helper()
	if denial == nil || denial.VerdictClass != class || denial.RequiredAction != tools.ActionEscalateToHuman || denial.Retryable {
		t.Fatalf("MUTATION-EFFECT v2-refusal-not-final\ndenial %+v; want %s, escalate_to_human, not retryable (texts %q)", denial, class, texts)
	}
	body, err := json.Marshal(denial)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range append(texts, strings.ReplaceAll(string(body), `\"`, `"`)) {
		if !strings.Contains(strings.ToLower(text), "do not retry") || !strings.Contains(text, remedy) {
			t.Errorf("text %q; want \"do not retry\" and %s", text, remedy)
		}
		rest := strings.ToLower(text)
		for _, allowed := range []string{"do not retry", `"retryable":false`} {
			rest = strings.ReplaceAll(rest, allowed, "")
		}
		for _, bad := range []string{"retry", "resubmit", "nothing ran", "did not run", "not executed", "nothing was"} {
			if strings.Contains(rest, bad) {
				t.Errorf("text %q says %q", text, bad)
			}
		}
	}
}

func TestUnknownKeyNoteNeverSaysRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tinyCap := 1
	for name, refusal := range v2Refusals {
		for request, in := range map[string]tools.RunInput{
			"write":             syncWrite(),
			"write, cut output": {Alias: "h1", Command: "systemctl restart app", Reason: "restart", MaxOutputBytes: &tinyCap},
			"reveal":            {Alias: "h1", Command: "cat /etc/app.env", Reveal: true, Reason: "check the setting"},
		} {
			t.Run(request+"/"+name, func(t *testing.T) {
				fx := newSyncFixture(t)
				fx.phased.stdout, fx.phased.stderr, fx.phased.exit = "", refusal.line, 65
				out, err := fx.runner.Run(ctx, in)
				if err == nil {
					t.Logf("Run = %+v without an error", out)
					t.Fatal("MUTATION-EFFECT v2-refusal-not-final")
				}
				assertRefusalIsFinal(t, refusal.class, refusal.remedy, out.Denial, err.Error())
				if out.ExitCode != 65 || out.ExecutionStatus != "failed" || !slices.Equal(out.ExecutedOrdinals, []int{1}) {
					t.Fatalf("output %+v; want exit 65, failed, executed [1]", out)
				}
			})
		}
		t.Run("batch, cut output/"+name, func(t *testing.T) {
			fx := newBatchFixture(t, sshResponse{match: "restart app", exit: 65, stderr: strings.Repeat("banner\n", 40) + refusal.line})
			in := batchInput("df -h", "systemctl restart app")
			in.MaxOutputBytes = &tinyCap
			out, err := fx.runner.RunBatch(ctx, in)
			if err != nil || len(out.Results) != 2 {
				t.Fatalf("RunBatch = %+v, %v", out, err)
			}
			assertRefusalIsFinal(t, refusal.class, refusal.remedy, out.Denial, out.Results[1].Stderr)
		})
		for _, leg := range []string{"send", "receive"} {
			t.Run(leg+"/"+name, func(t *testing.T) {
				w := newXferWorld(t)
				refuse := func(string, []byte) gateReply { return gateReply{stderr: refusal.line, exit: 65} }
				status := "failed"
				if leg == "send" {
					w.src.set(refuse)
					status = "failed_not_started"
				} else {
					w.dst.set(refuse)
				}
				out, err := w.runner.Transfer(ctx, xferRequest())
				if err == nil {
					t.Fatalf("Transfer = %+v without an error", out)
				}
				assertRefusalIsFinal(t, refusal.class, refusal.remedy, out.Denial, err.Error())
				if rep := w.approvals.reportsSnapshot(); len(rep) != 1 || string(rep[0].Steps[0].Status) != status {
					t.Fatalf("reports %+v; want one %s step", rep, status)
				}
			})
		}
		// An executor's stored result keeps only the annotation, whatever its
		// output cap left of the gate's line.
		for _, kind := range []jobplan.StepKind{jobplan.SignedWrite, jobplan.SignedReveal, jobplan.XferSend, jobplan.XferRecv} {
			t.Run("async "+string(kind)+"/"+name, func(t *testing.T) {
				step := jobplan.StepOutcome(kind, false, jobplan.PhasedResult{Stderr: []byte(refusal.line), ExitCode: 65})
				exit := 65
				executor := &fakeExecutor{awaitFn: func([]string, int) (executorwire.Response, error) {
					return executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true, Items: []executorwire.Item{{
						RequestID: awaitID1,
						Job: &executorwire.Job{RequestID: awaitID1, ExecutionStatus: ap.JobFinal, Steps: []ap.StepStatus{ap.StepFailed},
							Class: ap.ClassFailed, ExecutedOrdinals: []int{1},
							Results: []ap.StepResult{{Status: ap.StepFailed, ExitCode: &exit, StdoutSHA256: emptySHA(), StderrSHA256: emptySHA(), Annotation: step.Annotation}}},
					}}}, nil
				}}
				r, _, _ := newAsyncRunner(t, executor, false)
				r.Approvals = newFakeAsyncApprovals()
				out, err := r.AwaitApprovals(ctx, tools.AwaitApprovalsInput{RequestIDs: []string{awaitID1}})
				if err != nil || len(out.Items) != 1 || len(out.Items[0].Results) != 1 {
					t.Fatalf("AwaitApprovals = %+v, %v", out, err)
				}
				assertRefusalIsFinal(t, refusal.class, refusal.remedy, out.Items[0].Denial, out.Items[0].Results[0].Remediation)
			})
		}
	}
}

// A gate without the signer's key says only that a v1 signature does not
// verify, which a damaged signature also gives. The text names both causes.
func TestV1BadSignatureNamesTheKey(t *testing.T) {
	t.Parallel()
	const line = "gate: signature verification failed\n"
	fail := func(fx *syncFixture) { fx.phased.stdout, fx.phased.stderr, fx.phased.exit = "", line, 65 }
	t.Run("update", func(t *testing.T) {
		fx, _, _, _ := updateFixture(t)
		fail(fx)
		out, err := fx.runner.UpdateGate(context.Background(), updateInput())
		if err == nil || !strings.Contains(err.Error(), jobplan.RepeatedRefusalAdvice) {
			t.Fatalf("UpdateGate = %+v, %v", out, err)
		}
	})
	t.Run("revoke", func(t *testing.T) {
		fx, _ := revokeFixture(t)
		fail(fx)
		out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
		if err == nil || !strings.Contains(err.Error(), jobplan.RepeatedRefusalAdvice) {
			t.Fatalf("RevokeServer = %+v, %v", out, err)
		}
	})
}
