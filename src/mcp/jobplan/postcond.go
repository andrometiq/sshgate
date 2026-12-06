package jobplan

import (
	"bytes"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// AdminOutcome applies spec E29a's admin postconditions (rows A1-A5 and U1a-U6
// of q3-tool-port-design.md §1.3) to StepOutcome's result o for an admin step
// with a known exit. A failed step keeps its status and gets the fixed
// annotation for its exit. An exit 0 stays succeeded only with a valid receipt
// (for an update: the approved hash and the streamed length); otherwise it is
// lowered to indeterminate. It never raises a status, and any other result
// passes through unchanged.
func AdminOutcome(kind StepKind, executorRun bool, phased PhasedResult, ev Evidence, approvedHash string, streamedLen int64, o Outcome) Outcome {
	o, _ = adminOutcome(kind, executorRun, phased, ev, approvedHash, streamedLen, o)
	return o
}

// adminOutcome also returns the receipt of a step it leaves succeeded.
func adminOutcome(kind StepKind, executorRun bool, phased PhasedResult, ev Evidence, approvedHash string, streamedLen int64, o Outcome) (Outcome, *Receipt) {
	if phased.Err != nil || phased.ExitCode < 0 || kind != AdminRevoke && kind != AdminUpdate {
		return o, nil
	}
	if o.Status == approvalplan.StepFailed {
		o.Annotation = adminExitAnnotation(kind, phased.ExitCode, ev.Head)
		return o, nil
	}
	if o.Status != approvalplan.StepSucceeded {
		return o, nil
	}
	parse, missing, malformed := ParseRevokeReceipt, AnnRevokeReceiptMissing, AnnRevokeReceiptMalformed
	if kind == AdminUpdate {
		parse, missing, malformed = ParseUpdateReceipt, AnnUpdateReceiptMissing, AnnUpdateReceiptMalformed
	}
	class, receipt := parse(ev.Head, ev.Overflow)
	lowered := ""
	switch {
	case class == ReceiptMissing:
		lowered = missing // A3, U2
	case class == ReceiptMalformed:
		lowered = malformed // A4, U3
	case kind == AdminUpdate && receipt.SHA256 != approvedHash:
		lowered = AnnUpdateHashMismatch // U4
	case kind == AdminUpdate && receipt.Size != streamedLen:
		lowered = AnnUpdateSizeMismatch // U5
	}
	if lowered != "" {
		o.Status, o.Annotation, o.VerdictClass, o.Retryable = approvalplan.StepIndeterminate, lowered, "execution_indeterminate", false
		return o, nil
	}
	if kind == AdminRevoke && executorRun {
		o.Annotation = AnnRevokeRegistryKept // A5; the sync tool removes the alias itself
	}
	return o, &receipt // A5, U6
}

// adminExitAnnotation is the fixed annotation of a failed admin step. Only an
// exit the gate returns before its write says "refused".
func adminExitAnnotation(kind StepKind, exit int, head []byte) string {
	if kind == AdminRevoke {
		switch {
		case bytes.Contains(head, []byte(revokePrefix)):
			return AnnRevokeReceiptNonZeroExit // A1
		case exit == 65 || exit == 77:
			return AnnRevokeRefused // A2a
		default:
			return AnnRevokeFailedPartway // A2b
		}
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
