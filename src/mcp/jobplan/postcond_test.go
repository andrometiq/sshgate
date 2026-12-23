package jobplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

const (
	revokeOK = "SSHGATE_REVOKED lines=2 dir=removed\n"
	// The §1.6 texts as runOnGate's sync job shows them, for stderr "boom".
	revokePartwayText = `tools: gate did not confirm revoke; the server may have been partly revoked and may be unreachable; check it before any retry (stdout="" stderr="boom" exit=%d)`
	updateUnexpected  = `tools: gate update ended with an unexpected exit; the new binary may be installed; not confirmed; check the server before any re-run (exit=%d stdout="" stderr="boom")`
)

// testEpoch is a store epoch: 128 bits of lowercase hex.
const testEpoch = "0123456789abcdef0123456789abcdef"

// updateBody is runOnGate's streamed update binary and its approved hash.
var updateBody = []byte("new gate binary")

func updateOK(hash string, size int) string {
	return fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v1.2.3\n", hash, size)
}

// The admin rows of design §1.3 over real SSH, under both coordinators. The
// executor job has max_output_bytes 1, so receipts come from the evidence
// head alone.
func TestAdminOutcomeRows(t *testing.T) {
	sum := sha256.Sum256(updateBody)
	hash := fmt.Sprintf("%x", sum)
	n := len(updateBody)
	succeeded, failed, indeterminate := approvalplan.StepSucceeded, approvalplan.StepFailed, approvalplan.StepIndeterminate
	// The unexpected-exit text of updateExitNote for a refusal exit, quoting
	// the stdout head.
	mayHave := func(exit int, head string) string {
		o := StepOutcome(AdminUpdate, false, PhasedResult{Stdout: []byte(head), Stderr: []byte("boom\n"), ExitCode: 1})
		return strings.Replace(o.Message, "(exit=1 ", fmt.Sprintf("(exit=%d ", exit), 1)
	}
	rows := []struct {
		row, kind, stdout string
		exit              uint32
		status            approvalplan.StepStatus
		annotation        string // executor; sync differs only on A5
		message           string // sync, when pinned
	}{
		{"A1", "revoke", revokeOK, 137, failed, AnnRevokeReceiptNonZeroExit, ""},
		{"A1/refusal-exit", "revoke", "x SSHGATE_REVOKED\n", 77, failed, AnnRevokeReceiptNonZeroExit, ""},
		{"A2a/65", "revoke", "", 65, failed, AnnRevokeRefused, `tools: gate did not confirm revoke (stdout="" stderr="boom" exit=65)` + ". " + RepeatedRefusalAdvice},
		{"A2a/77", "revoke", "", 77, failed, AnnRevokeRefused, `tools: gate did not confirm revoke (stdout="" stderr="boom" exit=77)`},
		{"A2b/overflow-65", "revoke", strings.Repeat("p", evidenceHeadBytes+1), 65, failed, AnnRevokeFailedPartway, ""},
		{"A2b/overflow-77", "revoke", strings.Repeat("p", evidenceHeadBytes+1), 77, failed, AnnRevokeFailedPartway, ""},
		{"A2b/1", "revoke", "", 1, failed, AnnRevokeFailedPartway, fmt.Sprintf(revokePartwayText, 1)},
		{"A2b/137", "revoke", "", 137, failed, AnnRevokeFailedPartway, fmt.Sprintf(revokePartwayText, 137)},
		{"A3", "revoke", "revoked\n", 0, indeterminate, AnnRevokeReceiptMissing, ""},
		{"A4", "revoke", "SSHGATE_REVOKED dir=gone\n", 0, indeterminate, AnnRevokeReceiptMalformed, ""},
		{"A4/two-lines", "revoke", revokeOK + revokeOK, 0, indeterminate, AnnRevokeReceiptMalformed, ""},
		{"A4/overflow", "revoke", strings.Repeat("p", evidenceHeadBytes-1) + "\n" + revokeOK, 0, indeterminate, AnnRevokeReceiptMalformed, ""},
		{"A5", "revoke", revokeOK, 0, succeeded, AnnRevokeRegistryKept, ""},
		{"U1a", "update", "", 65, failed, AnnUpdateRefused, ""},
		{"U1b", "update", "", 70, failed, AnnUpdateReplaceFailed, ""},
		{"U1c", "update", "", 77, failed, AnnUpdateDenied, ""},
		{"U1d/1", "update", "", 1, failed, AnnUpdateUnexpectedExit, fmt.Sprintf(updateUnexpected, 1)},
		{"U1d/137", "update", "", 137, failed, AnnUpdateUnexpectedExit, fmt.Sprintf(updateUnexpected, 137)},
		{"U1d/receipt", "update", updateOK(hash, n), 3, failed, AnnUpdateUnexpectedExit, ""},
		// A refusal exit with the receipt prefix in stdout, or more stdout than
		// the head, may have followed the write.
		{"U1d/receipt-65", "update", updateOK(hash, n), 65, failed, AnnUpdateUnexpectedExit, mayHave(65, updateOK(hash, n))},
		{"U1d/prefix-70", "update", "x SSHGATE_UPDATED\n", 70, failed, AnnUpdateUnexpectedExit, mayHave(70, "x SSHGATE_UPDATED")},
		{"U1d/overflow-77", "update", strings.Repeat("p", evidenceHeadBytes+1), 77, failed, AnnUpdateUnexpectedExit, mayHave(77, strings.Repeat("p", evidenceHeadBytes))},
		{"U2", "update", "updated\n", 0, indeterminate, AnnUpdateReceiptMissing, ""},
		{"U3", "update", "SSHGATE_UPDATED sha256=" + hash + " rev=v1\n", 0, indeterminate, AnnUpdateReceiptMalformed, ""},
		{"U3/overflow", "update", strings.Repeat("p", evidenceHeadBytes) + updateOK(hash, n), 0, indeterminate, AnnUpdateReceiptMalformed, ""},
		{"U4", "update", updateOK(strings.Repeat("ab", 32), n), 0, indeterminate, AnnUpdateHashMismatch, ""},
		{"U5", "update", updateOK(hash, n+1), 0, indeterminate, AnnUpdateSizeMismatch, ""},
		{"U6", "update", updateOK(hash, n), 0, succeeded, "", ""},
	}
	for _, row := range rows {
		for _, coordinator := range []approvalplan.Coordinator{approvalplan.CoordinatorExecutor, approvalplan.CoordinatorInProcessSync} {
			t.Run(row.row+"/"+string(coordinator), func(t *testing.T) {
				s := newGateServer(t, func(string, []byte) gateReply {
					return gateReply{stdout: []byte(row.stdout), stderr: []byte("boom\n"), exit: row.exit}
				})
				run := runOnGate(t, s, row.kind, coordinator)
				result, outcome := run.exec.Result, run.exec.Outcome
				want := row.annotation
				if row.row == "A5" && coordinator == approvalplan.CoordinatorInProcessSync {
					want = "" // the sync tool removes the alias itself
				}
				if result.Status != row.status || result.Annotation != want || outcome.Status != row.status || outcome.Annotation != want || outcome.Retryable {
					t.Fatalf("status %s, annotation %q, retryable %v", result.Status, result.Annotation, outcome.Retryable)
				}
				if (row.status == indeterminate) != (outcome.VerdictClass == "execution_indeterminate") {
					t.Fatalf("verdict class %q", outcome.VerdictClass)
				}
				// Q3-O14: a lowered row stores no exit code.
				switch {
				case row.status == indeterminate && result.ExitCode != nil:
					t.Fatalf("exit code %d stored", *result.ExitCode)
				case row.status != indeterminate && (result.ExitCode == nil || *result.ExitCode != int(row.exit)):
					t.Fatalf("exit code %v, want %d", result.ExitCode, row.exit)
				}
				if (row.status == succeeded) != (run.exec.Receipt != nil) {
					t.Fatalf("receipt %+v", run.exec.Receipt)
				}
				if row.message != "" && coordinator == approvalplan.CoordinatorInProcessSync && (outcome.Message != row.message || row.exit != 65 && row.exit != 77 && strings.Contains(outcome.Message, "refused")) {
					t.Fatalf("message %q", outcome.Message)
				}
				if row.kind == "update" && (len(s.received()) != 1 || !bytes.Equal(s.received()[0], updateBody)) {
					t.Fatalf("gate received %q", s.received())
				}
				switch row.row {
				case "A5":
					if *run.exec.Receipt != (Receipt{Lines: 2, Dir: "removed"}) {
						t.Fatalf("receipt %+v", *run.exec.Receipt)
					}
				case "U6":
					if r := run.exec.Receipt; r.SHA256 != hash || r.Size != int64(n) {
						t.Fatalf("receipt %+v", *r)
					}
				}
				if coordinator == approvalplan.CoordinatorExecutor {
					assertStepCommits(t, run.draft, result, false, true)
				}
			})
		}
	}
}

// assertStepCommits commits result as the job's only step (beside its marker
// when marked), reloads it from JSON and commits it again: both commits pass
// validation, the JSON is stable, and the job reads as one non-partial step
// of result's class, in executed_ordinals when executed.
func assertStepCommits(t *testing.T, d approvalplan.ApprovalDraft, result approvalplan.StepResult, marked, executed bool) {
	t.Helper()
	hash, err := approvalplan.DraftHash(d)
	if err != nil {
		t.Fatal(err)
	}
	job := approvalplan.R2{Version: approvalplan.R2Version, RequestID: d.RequestID, Draft: d, DraftHash: hash, InputHash: hash,
		CreatedAt: d.SubmitNotAfter, Reservation: int64(approvalplan.R2Reservation(d, approvalplan.PermittedOutputBytes(d))),
		Steps: []approvalplan.JobStep{{Ordinal: 1}}}
	now := approvalplan.Now{Wall: d.SubmitNotAfter}
	if marked {
		var answer approvalplan.JobAnswer
		if job, answer = approvalplan.ApplyJob(job, approvalplan.MarkStep{Ordinal: 1}, now, testEpoch); !answer.Changed {
			t.Fatalf("MarkStep refused: %s", answer.Refused)
		}
	}
	blob, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded approvalplan.StepResult
	if err := json.Unmarshal(blob, &reloaded); err != nil {
		t.Fatal(err)
	}
	if again, _ := json.Marshal(reloaded); !bytes.Equal(again, blob) {
		t.Fatalf("JSON round trip changed the result:\n%s\n%s", blob, again)
	}
	class := map[approvalplan.StepStatus]approvalplan.JobClass{approvalplan.StepSucceeded: approvalplan.ClassSucceeded,
		approvalplan.StepFailed: approvalplan.ClassFailed, approvalplan.StepIndeterminate: approvalplan.ClassIndeterminate,
		approvalplan.StepFailedNotStarted: approvalplan.ClassFailedNotStarted, approvalplan.StepExpiredUnexecuted: approvalplan.ClassExpiredUnexecuted,
		approvalplan.StepStaleTarget: approvalplan.ClassStaleTarget}[result.Status]
	ordinals := []int{}
	if executed {
		ordinals = []int{1}
	}
	for _, r := range []approvalplan.StepResult{result, reloaded} {
		next, answer := approvalplan.ApplyJob(job, approvalplan.RecordResult{Ordinal: 1, Result: r}, now, testEpoch)
		if !answer.Changed || answer.Refused != "" {
			t.Fatalf("RecordResult refused: %s", answer.Refused)
		}
		if view := approvalplan.JobView(next, testEpoch); view.Class != class || !slices.Equal(view.ExecutedOrdinals, ordinals) || view.Partial {
			t.Fatalf("job view %+v", view)
		}
	}
}

// AdminOutcome lowers only an admin step's succeeded status, re-annotates its
// failed one, fails a succeeded status a non-zero exit contradicts, and
// leaves every other input as StepOutcome made it.
func TestAdminOutcomeNeverRaises(t *testing.T) {
	sum := sha256.Sum256(updateBody)
	hash := fmt.Sprintf("%x", sum)
	evidence := map[StepKind]Evidence{AdminRevoke: {Head: []byte(revokeOK)}, AdminUpdate: {Head: []byte(updateOK(hash, len(updateBody)))},
		AdminKeyset: {Head: []byte(keysetOK(t, 8, 1, 2))}}
	approved := map[StepKind]string{AdminUpdate: hash, AdminKeyset: addKeyTwo().String()}
	kinds := []StepKind{UnsignedRead, SignedWrite, SignedReveal, AdminRevoke, AdminUpdate, AdminKeyset, XferSend, XferRecv}
	statuses := []approvalplan.StepStatus{approvalplan.StepSucceeded, approvalplan.StepFailed, approvalplan.StepIndeterminate,
		approvalplan.StepFailedNotStarted, approvalplan.StepExpiredUnexecuted}
	for _, kind := range kinds {
		for _, status := range statuses {
			for _, phased := range []PhasedResult{{ExitCode: 0}, {ExitCode: 1}, {ExitCode: -1}, {Err: fmt.Errorf("lost")}} {
				in := Outcome{Status: status, Annotation: "kept", VerdictClass: "kept", Message: "kept", Retryable: true}
				out := AdminOutcome(kind, true, phased, evidence[kind], approved[kind], int64(len(updateBody)), in)
				admin := (kind == AdminRevoke || kind == AdminUpdate || kind == AdminKeyset) && phased.Err == nil && phased.ExitCode >= 0
				switch {
				case kind == AdminKeyset && status == approvalplan.StepIndeterminate:
					if out != (Outcome{Status: status, Annotation: AnnKeysetUnconfirmed, VerdictClass: "execution_indeterminate", Message: "kept"}) {
						t.Fatalf("%v %+v: %+v", kind, phased, out)
					}
				case admin && status == approvalplan.StepFailed:
					if out.Status != status || (out.Message != "kept") != (kind == AdminKeyset) || out.Annotation == "kept" {
						t.Fatalf("%v %s %+v: %+v", kind, status, phased, out)
					}
				case admin && status == approvalplan.StepSucceeded && phased.ExitCode != 0:
					if out.Status != approvalplan.StepFailed || out.Annotation == "kept" {
						t.Fatalf("%v: a non-zero exit left %+v", kind, out)
					}
				case admin && status == approvalplan.StepSucceeded:
					if out.Status != status {
						t.Fatalf("%v: a valid receipt was lowered: %+v", kind, out)
					}
				case out != in:
					t.Fatalf("%v %s %+v changed: %+v", kind, status, phased, out)
				}
			}
		}
	}
	// A lowered row carries no retry advice.
	lowered := AdminOutcome(AdminUpdate, false, PhasedResult{}, Evidence{}, hash, int64(len(updateBody)),
		Outcome{Status: approvalplan.StepSucceeded, VerdictClass: "bad_signature", Retryable: true})
	if lowered != (Outcome{Status: approvalplan.StepIndeterminate, Annotation: AnnUpdateReceiptMissing, VerdictClass: "execution_indeterminate"}) {
		t.Fatalf("lowered %+v", lowered)
	}
}

// Q3-O14 is scoped to the rows AdminOutcome lowers: the read jail refusal
// keeps its exit 77.
func TestRunStepJailRefusalKeepsExit(t *testing.T) {
	s := newGateServer(t, func(string, []byte) gateReply {
		return gateReply{stderr: []byte("gate: read jail unavailable\n"), exit: 77}
	})
	result := runOnGate(t, s, "read", approvalplan.CoordinatorExecutor).exec.Result
	if result.Status != approvalplan.StepFailedNotStarted || result.Annotation != ReadJailRefused || result.ExitCode == nil || *result.ExitCode != 77 {
		t.Fatalf("status %s, annotation %q, exit %v", result.Status, result.Annotation, result.ExitCode)
	}
}

// A known exit outside 0..255 is no known exit: the step is indeterminate
// with no exit code, and its result commits.
func TestRunStepExitOutOfRange(t *testing.T) {
	for _, kind := range []string{"revoke", "update", "write"} {
		for _, exit := range []uint32{256, 0xFFFFFFFF} {
			t.Run(fmt.Sprintf("%s/%d", kind, exit), func(t *testing.T) {
				s := newGateServer(t, func(string, []byte) gateReply { return gateReply{exit: exit} })
				run := runOnGate(t, s, kind, approvalplan.CoordinatorExecutor)
				if result := run.exec.Result; result.Status != approvalplan.StepIndeterminate || result.ExitCode != nil || run.exec.Receipt != nil {
					t.Fatalf("status %s, exit %v", result.Status, result.ExitCode)
				}
				assertStepCommits(t, run.draft, run.exec.Result, false, true)
			})
		}
	}
}

// The sync coordinator caps admin bodies at the draft's per-stream cap, and
// Outcome.Message quotes at most the stdout evidence head.
func TestRunStepCapsSyncAdminOutput(t *testing.T) {
	out, errOut := evidencePattern(300<<10), bytes.Repeat([]byte("e"), 300<<10)
	s := newGateServer(t, func(string, []byte) gateReply { return gateReply{stdout: out, stderr: errOut, exit: 1} })
	run := runOnGate(t, s, "revoke", approvalplan.CoordinatorInProcessSync)
	result, limit := run.exec.Result, int(run.draft.CommandJob.MaxOutputBytes)
	if len(result.Stdout) != limit || len(result.Stderr) != limit || !result.Truncated || result.StdoutBytes != int64(len(out)) || result.StderrBytes != int64(len(errOut)) {
		t.Fatalf("stored %d and %d bytes of %d and %d", len(result.Stdout), len(result.Stderr), result.StdoutBytes, result.StderrBytes)
	}
	want := StepOutcome(AdminRevoke, false, PhasedResult{Stdout: out[:evidenceHeadBytes], Stderr: result.Stderr, ExitCode: 1}).Message
	if run.exec.Outcome.Message != want {
		t.Fatalf("message of %d bytes", len(run.exec.Outcome.Message))
	}
}
