package jobplan

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

var v2RefusalLines = map[string]string{
	ClassKeyNotAccepted:  "gate: unknown signing key id\n",
	ClassAccountMismatch: "gate: signed payload account does not match this gate's account\n",
}

// assertRefused checks a step the gate refused for its key or account: final,
// with an annotation that alone gives the class and note again, and a result
// the job record accepts.
func assertRefused(t *testing.T, class string, d approvalplan.ApprovalDraft, out StepExecution, status approvalplan.StepStatus, leg string) {
	t.Helper()
	if out.Outcome.VerdictClass != class || out.Outcome.Retryable || out.Outcome.Status != status || out.Result.Status != status {
		t.Fatalf("outcome %+v, result status %s; want %s, %s, not retryable", out.Outcome, out.Result.Status, class, status)
	}
	gotClass, note := V2RefusalAnnotation(out.Result.Annotation)
	if gotClass != class || note != out.Outcome.Message || !strings.Contains(note, "Do not retry") || !strings.HasPrefix(out.Result.Annotation, leg) {
		t.Fatalf("annotation %q gives %q, %q; the step's note is %q", out.Result.Annotation, gotClass, note, out.Outcome.Message)
	}
	if d.Coordinator == approvalplan.CoordinatorExecutor {
		assertStepCommits(t, d, out.Result, true, status == approvalplan.StepFailed)
	}
}

// The executor's cap keeps one byte of the gate's line.
func TestRunStepRefusedKeyOrAccountIsFinal(t *testing.T) {
	t.Parallel()
	for class, line := range v2RefusalLines {
		for _, kind := range []string{"write", "reveal"} {
			for _, coordinator := range []approvalplan.Coordinator{approvalplan.CoordinatorExecutor, approvalplan.CoordinatorInProcessSync} {
				t.Run(class+"/"+kind+"/"+string(coordinator), func(t *testing.T) {
					s := newGateServer(t, func(string, []byte) gateReply { return gateReply{stderr: []byte(line), exit: 65} })
					run := runOnGate(t, s, kind, coordinator)
					assertRefused(t, class, run.draft, run.exec, approvalplan.StepFailed, "the gate")
					if exit := run.exec.Result.ExitCode; exit == nil || *exit != 65 {
						t.Fatalf("exit %v, want 65", exit)
					}
				})
			}
		}
	}
}

func TestTransferLegRefusedKeyOrAccountIsFinal(t *testing.T) {
	t.Parallel()
	for class, line := range v2RefusalLines {
		t.Run("send/"+class, func(t *testing.T) {
			o := defaultRig()
			o.src = gateReply{stderr: []byte(line), exit: 65}
			r := newTransferRig(t, o)
			x := r.run(t)
			assertRefused(t, class, r.draft, x.exec, approvalplan.StepFailedNotStarted, "source leg: ")
			if x.err != nil || r.dst.conns.Load() != 0 {
				t.Fatalf("err %v, %d destination connections", x.err, r.dst.conns.Load())
			}
		})
		t.Run("recv/"+class, func(t *testing.T) {
			o := defaultRig()
			o.dst = gateReply{stderr: []byte(line), exit: 65}
			r := newTransferRig(t, o)
			x := r.run(t)
			assertRefused(t, class, r.draft, x.exec, approvalplan.StepFailed, "destination leg: ")
		})
	}
}

// Only exit 65 with the gate's own line counts, and never on an unsigned read,
// whose stderr is the command's.
func TestV2RefusalNeedsExit65AndTheGateLine(t *testing.T) {
	t.Parallel()
	line := v2RefusalLines[ClassKeyNotAccepted]
	for name, tc := range map[string]struct {
		kind StepKind
		exit int
		line string
	}{
		"no line":       {SignedWrite, 65, "gate: signature expired\n"},
		"another exit":  {SignedWrite, 1, line},
		"unsigned read": {UnsignedRead, 65, line},
	} {
		o := StepOutcome(tc.kind, false, PhasedResult{Stderr: []byte(tc.line), ExitCode: tc.exit})
		if class, _ := V2RefusalAnnotation(o.Annotation); class != "" || o.VerdictClass == ClassKeyNotAccepted {
			t.Errorf("%s: outcome %+v", name, o)
		}
	}
	// A cut stderr can hold only the note that a caller added to it.
	class, note := V2Refusal(65, line)
	if again, _ := V2Refusal(65, "\n[...truncated]\n"+note); class == "" || again != class {
		t.Errorf("the note alone gives %q, want %q", again, class)
	}
}

func TestCaptureFindsTheV2RefusalInAnyChunking(t *testing.T) {
	t.Parallel()
	for class, line := range v2RefusalLines {
		text := []byte(strings.Repeat("banner\n", 900) + line)
		for _, chunk := range []int{1, 7, len(text)} {
			c := newCapture(1, &captureBudget{remaining: 1})
			for rest := text; len(rest) > 0; rest = rest[min(chunk, len(rest)):] {
				_, _ = c.Write(rest[:min(chunk, len(rest))])
			}
			body, _ := c.finish()
			if got, _ := V2Refusal(65, string(c.outcomeBytes(body))); got != class {
				t.Errorf("%s in chunks of %d: class %q", class, chunk, got)
			}
		}
	}
}
