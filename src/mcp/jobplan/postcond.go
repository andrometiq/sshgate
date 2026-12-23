package jobplan

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// AdminOutcome applies spec E29a's admin postconditions (rows A1-A5 and U1a-U6
// of q3-tool-port-design.md §1.3) to StepOutcome's result o for an admin step
// with a known exit. A non-zero exit is failed, with the fixed annotation for
// its exit, whatever status o claims. An exit 0 stays succeeded only with a
// valid receipt (for an update: the approved hash and the streamed length; for
// a key set step: the approved command's next keys); otherwise it is lowered to
// indeterminate. It never raises a status, and any other result passes through
// unchanged. approved is an update's hash or a key set step's whole command.
func AdminOutcome(kind StepKind, executorRun bool, phased PhasedResult, ev Evidence, approved string, streamedLen int64, o Outcome) Outcome {
	o, _ = adminOutcome(kind, executorRun, phased, ev, approved, streamedLen, o)
	return o
}

// adminOutcome also returns the receipt of a step it leaves succeeded.
func adminOutcome(kind StepKind, executorRun bool, phased PhasedResult, ev Evidence, approved string, streamedLen int64, o Outcome) (Outcome, *Receipt) {
	if kind == AdminKeyset && o.Status == approvalplan.StepIndeterminate {
		return lower(o, AnnKeysetUnconfirmed), nil // the answer was lost
	}
	if phased.Err != nil || phased.ExitCode < 0 || kind != AdminRevoke && kind != AdminUpdate && kind != AdminKeyset {
		return o, nil
	}
	if o.Status == approvalplan.StepSucceeded && phased.ExitCode != 0 {
		o.Status = approvalplan.StepFailed // the exit decides, not o
	}
	if o.Status == approvalplan.StepFailed {
		o.Annotation = adminExitAnnotation(kind, phased.ExitCode, ev)
		if o.Annotation == AnnUpdateUnexpectedExit && refusalExit(phased.ExitCode) {
			o.Message = fmt.Sprintf(updateMayHaveInstalled, phased.ExitCode, strings.TrimSpace(string(phased.Stdout)), strings.TrimSpace(string(phased.Stderr)))
		}
		if kind == AdminKeyset {
			o.Message = fmt.Sprintf("%s (exit %d; the server's own words, unverified: %.200q)", o.Annotation, phased.ExitCode, bytes.TrimSpace(phased.Stderr))
		}
		return o, nil
	}
	if o.Status != approvalplan.StepSucceeded {
		return o, nil
	}
	parse, missing, malformed := ParseRevokeReceipt, AnnRevokeReceiptMissing, AnnRevokeReceiptMalformed
	switch kind {
	case AdminKeyset:
		parse, missing, malformed = ParseKeysetReceipt, AnnKeysetUnconfirmed, AnnKeysetUnconfirmed
	case AdminUpdate:
		parse, missing, malformed = ParseUpdateReceipt, AnnUpdateReceiptMissing, AnnUpdateReceiptMalformed
	}
	class, receipt := parse(ev.Head, ev.Overflow)
	switch {
	case class == ReceiptMissing:
		return lower(o, missing), nil // A3, U2
	case class == ReceiptMalformed:
		return lower(o, malformed), nil // A4, U3
	case kind == AdminKeyset && receipt != keysetReceipt(approved):
		return lower(o, AnnKeysetUnconfirmed), nil
	case kind == AdminUpdate && receipt.SHA256 != approved:
		return lower(o, AnnUpdateHashMismatch), nil // U4
	case kind == AdminUpdate && receipt.Size != streamedLen:
		return lower(o, AnnUpdateSizeMismatch), nil // U5
	}
	if kind == AdminRevoke && executorRun {
		o.Annotation = AnnRevokeRegistryKept // A5; the sync tool removes the alias itself
	}
	return o, &receipt // A5, U6
}

// lower makes an exit-0 step without a confirmed receipt indeterminate (O2).
func lower(o Outcome, annotation string) Outcome {
	o.Status, o.Annotation, o.VerdictClass, o.Retryable = approvalplan.StepIndeterminate, annotation, "execution_indeterminate", false
	return o
}

// adminExitAnnotation is the fixed annotation of a failed admin step. Only an
// exit the gate returns before its write says "refused", and only when stdout
// shows no sign of the write: no receipt prefix in the head, no overflow.
func adminExitAnnotation(kind StepKind, exit int, ev Evidence) string {
	if kind == AdminRevoke {
		switch {
		case bytes.Contains(ev.Head, []byte(revokePrefix)):
			return AnnRevokeReceiptNonZeroExit // A1
		case (exit == 65 || exit == 77) && !ev.Overflow:
			return AnnRevokeRefused // A2a
		default:
			return AnnRevokeFailedPartway // A2b
		}
	}
	if kind == AdminKeyset {
		switch {
		case mayHaveWritten(ev, keysetPrefix) || !refusalExit(exit):
			return AnnKeysetUnconfirmed
		case exit == 70:
			return AnnKeysetReplaceFailed
		}
		return AnnKeysetRefused
	}
	if mayHaveWritten(ev, updatePrefix) {
		return AnnUpdateUnexpectedExit // U1d
	}
	switch exit {
	case 65:
		return AnnUpdateRefused // U1a
	case 70:
		return AnnUpdateReplaceFailed // U1b
	case 77:
		return AnnUpdateDenied // U1c
	default:
		return AnnUpdateUnexpectedExit // U1d
	}
}

// refusalExit is an exit a gate returns before its write.
func refusalExit(exit int) bool { return exit == 65 || exit == 70 || exit == 77 }

// mayHaveWritten says stdout holds the verb's receipt prefix or ran past the
// head, so a refusal exit cannot show that nothing was written.
func mayHaveWritten(ev Evidence, prefix string) bool {
	return ev.Overflow || bytes.Contains(ev.Head, []byte(prefix))
}

// The unexpected-exit texts of updateExitNote and xferRecvExitNote, for a
// refusal exit that mayHaveWritten contradicts.
const (
	updateMayHaveInstalled = "tools: gate update ended with an unexpected exit; the new binary may be installed; not confirmed; check the server before any re-run (exit=%d stdout=%q stderr=%q)"
	recvMayHaveWritten     = "the destination gate ended the transfer receive with an unexpected exit (exit %d): the destination file may have been written; check it before any retry."
)
