package jobplan

import (
	"bytes"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

var reuseLines = map[string]string{
	"replay":       "gate: signature already used\n",
	"ledger floor": "gate: signature predates a ledger reset (ledger) at 2026-12-22T10:00:00Z\n",
	"boot floor":   "gate: signature predates a ledger reset (boot) at 2026-12-22T10:00:00Z; wait until the host has been up 30 s, then resubmit\n",
}

// assertReused checks a step the gate refused as a reuse: indeterminate,
// with a fixed annotation, a do-not-retry note, and a result the job record
// accepts, so it carries no exit code.
func assertReused(t *testing.T, line string, d approvalplan.ApprovalDraft, out StepExecution, annotation string) {
	t.Helper()
	if out.Outcome.VerdictClass != ClassSignatureReused || out.Result.Status != approvalplan.StepIndeterminate {
		t.Fatalf("outcome %+v, result status %s; want %s, indeterminate", out.Outcome, out.Result.Status, ClassSignatureReused)
	}
	if out.Result.Annotation != annotation || !IsSignatureReused(annotation) || out.Result.ExitCode != nil {
		t.Fatalf("annotation %q, exit %v; want %q and no exit code", out.Result.Annotation, out.Result.ExitCode, annotation)
	}
	note := out.Outcome.Message
	if !strings.Contains(note, "may already have run") || !strings.Contains(note, "Do not retry") || strings.Contains(note, RebootWaitAdvice) != strings.Contains(line, "(boot)") {
		t.Fatalf("note %q", note)
	}
	if d.Coordinator == approvalplan.CoordinatorExecutor { // only the executor keeps a job record
		assertStepCommits(t, d, out.Result, true, true)
	}
}

// The runner recognizes the gate's line on every signed route, on both
// coordinators, even where the body cap keeps one byte of it.
func TestRunStepReusedSignatureIsIndeterminate(t *testing.T) {
	t.Parallel()
	for kind, annotation := range map[string]string{"write": AnnSignatureReused, "reveal": AnnSignatureReused, "revoke": AnnRevokeReused, "update": AnnUpdateReused} {
		for _, coordinator := range []approvalplan.Coordinator{approvalplan.CoordinatorExecutor, approvalplan.CoordinatorInProcessSync} {
			for name, line := range reuseLines {
				t.Run(kind+"/"+string(coordinator)+"/"+name, func(t *testing.T) {
					s := newGateServer(t, func(string, []byte) gateReply { return gateReply{stderr: []byte(line), exit: 65} })
					run := runOnGate(t, s, kind, coordinator)
					assertReused(t, line, run.draft, run.exec, annotation)
				})
			}
		}
	}
}

// Either leg's reuse ends the transfer step as may-have-run, and a refused
// SEND never dispatches RECV.
func TestTransferLegReusedSignatureIsIndeterminate(t *testing.T) {
	t.Parallel()
	for name, line := range reuseLines {
		t.Run("send/"+name, func(t *testing.T) {
			o := defaultRig()
			o.src = gateReply{stderr: []byte(line), exit: 65}
			r := newTransferRig(t, o)
			x := r.run(t)
			assertReused(t, line, r.draft, x.exec, AnnXferSendReused)
			if x.err != nil || x.count("send") != 1 || r.dst.conns.Load() != 0 {
				t.Fatalf("err %v, events %v, %d destination connections", x.err, x.events, r.dst.conns.Load())
			}
		})
		t.Run("recv/"+name, func(t *testing.T) {
			o := defaultRig()
			o.dst = gateReply{stderr: []byte(line), exit: 65}
			r := newTransferRig(t, o)
			x := r.run(t)
			assertReused(t, line, r.draft, x.exec, AnnXferRecvReused)
			if x.err != nil || x.count("send") != 1 || x.count("recv") != 1 {
				t.Fatalf("err %v, events %v; want each leg once", x.err, x.events)
			}
		})
	}
}

// Only exit 65 with the gate's own line is a reuse, and never on an unsigned
// read, whose stderr is the command's.
func TestSignatureReuseNeedsExit65AndTheGateLine(t *testing.T) {
	t.Parallel()
	line := reuseLines["replay"]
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
		if o.VerdictClass == ClassSignatureReused || o.Status == approvalplan.StepIndeterminate {
			t.Errorf("%s: outcome %+v; want no reuse", name, o)
		}
	}
	for _, annotation := range []string{"", AnnUpdateRefused, AnnXferRecvRefused65, line} {
		if IsSignatureReused(annotation) {
			t.Errorf("%q counts as a reuse", annotation)
		}
	}
}

// The line is found whatever the write chunking and body cap, and a stream
// without it keeps its own bytes.
func TestCaptureFindsTheReuseLineInAnyChunking(t *testing.T) {
	t.Parallel()
	for name, line := range reuseLines {
		text := []byte(strings.Repeat("banner\n", 900) + line)
		for _, chunk := range []int{1, 7, len(text)} {
			c := newCapture(1, &captureBudget{remaining: 1})
			for rest := text; len(rest) > 0; rest = rest[min(chunk, len(rest)):] {
				_, _ = c.Write(rest[:min(chunk, len(rest))])
			}
			body, _ := c.finish()
			note := SignatureReuseNote(65, string(c.outcomeBytes(body)))
			if note == "" || strings.Contains(note, RebootWaitAdvice) != (name == "boot floor") {
				t.Errorf("%s in chunks of %d: note %q", name, chunk, note)
			}
		}
	}
	plain := newCapture(0, nil)
	_, _ = plain.Write([]byte("gate: signature expired\n"))
	if body, _ := plain.finish(); !bytes.Equal(plain.outcomeBytes(body), body) {
		t.Error("a stream without the line lost its bytes")
	}
}

// A sync job has no budget; a server that sends without end still fills only a
// bounded part of memory.
func TestCaptureWithoutABudgetIsBounded(t *testing.T) {
	t.Parallel()
	c := newCapture(0, nil)
	chunk := bytes.Repeat([]byte("x"), 1<<20)
	for range gatessh.MaxOutputBytes/len(chunk) + 1 {
		_, _ = c.Write(chunk)
	}
	if body, truncated := c.finish(); len(body) != gatessh.MaxOutputBytes || !truncated || !bytes.HasSuffix(body, []byte("[...truncated]")) {
		t.Errorf("MUTATION-EFFECT capture-unbounded: kept %d bytes, truncated %v; want %d with a marker", len(body), truncated, gatessh.MaxOutputBytes)
	}
}
