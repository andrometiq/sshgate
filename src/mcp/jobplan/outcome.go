// Package jobplan maps execution results for synchronous and asynchronous jobs.
package jobplan

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// StepKind refines a route by admin verb or transfer leg.
type StepKind string

const (
	UnsignedRead StepKind = "unsigned_read"
	SignedWrite  StepKind = "signed_write"
	SignedReveal StepKind = "signed_reveal"
	AdminRevoke  StepKind = "admin_revoke"
	AdminUpdate  StepKind = "admin_update"
	AdminKeyset  StepKind = "admin_keyset"
	XferSend     StepKind = "xfer_send"
	XferRecv     StepKind = "xfer_recv"
)

// PhasedResult holds the return values of RunPhased.
type PhasedResult struct {
	Stdout, Stderr []byte
	ExitCode       int
	Err            error
}

// Outcome carries execution certainty and tool-independent remediation.
// VerdictClass is mapped to the surface's Denial; Message is per-step text.
type Outcome struct {
	Status       approvalplan.StepStatus
	Annotation   string
	VerdictClass string
	Message      string
	Retryable    bool
}

const (
	ReadJailAfterStart = "gate reported read jail unavailable after the read may have started; its result is not trusted (counted as executed)"
	ReadJailRefused    = "gate refused the read: read jail unavailable"
	ReadJailSigned     = "gate reported read jail unavailable (unverified on a signed route; counted as executed)"
)

// ReadJailRemediation recognizes only the runner's durable annotations.
func ReadJailRemediation(annotation string) (string, bool) {
	switch annotation {
	case ReadJailAfterStart, ReadJailRefused, ReadJailSigned:
		return "Ask a human to run `~/.sshgate-gate/gate doctor` on the host; do not auto-retry.", true
	default:
		return "", false
	}
}

// ClassSignatureReused is the verdict class of a signature the gate had
// already seen (v0.4 GNK-6).
const ClassSignatureReused = "signature_already_used"

// AnnSignatureReused is the annotation of a refused reuse on a write or reveal.
const AnnSignatureReused = "the gate refused a reused signature; the command may already have run; check the host before anything else"

// RebootWaitAdvice follows a refusal whose floor is the host's boot time.
const RebootWaitAdvice = "The gate says the host rebooted less than 30 s before the signature. Once the host check shows that nothing ran and the user agrees, wait until the host has been up 30 s and submit again. That is a new approval, never an automatic retry."

// gateBootFloor is the start of a floor refusal whose floor is the host's boot.
const gateBootFloor = sigwire.GateDenyFloor + " (boot)"

// SignatureReuseNote is the do-not-retry note for a signed step the gate
// refused as a reuse: exit 65 with its replay or floor line in stderr. It is
// "" for any other result. A command that prints the line itself has run, so
// a forged line is still told the truth.
func SignatureReuseNote(exit int, stderr string) string {
	if exit != 65 || !strings.Contains(stderr, sigwire.GateDenyReplay) && !strings.Contains(stderr, sigwire.GateDenyFloor) {
		return ""
	}
	note := "gate refused the signature (exit 65): " + sigwire.GateDenyReplay + ", or older than a ledger reset; what it signed may already have run. Do not retry: check the host state with a read and ask the user before submitting again."
	if strings.Contains(stderr, gateBootFloor) {
		note += " " + RebootWaitAdvice
	}
	return note
}

// IsSignatureReused recognizes only the runners' durable annotations.
func IsSignatureReused(annotation string) bool {
	switch annotation {
	case AnnSignatureReused, AnnUpdateReused, AnnRevokeReused, AnnXferSendReused, AnnXferRecvReused:
		return true
	}
	return false
}

// The verdict classes of a v2 signature that the gate refused for its key or
// for its account (v0.4 slice 2b).
const (
	ClassKeyNotAccepted  = "signer_key_not_accepted"
	ClassAccountMismatch = "account_mismatch"
)

// RepeatedRefusalAdvice goes with "retry once" after a refused v1 signature: a
// gate that no longer trusts the signer's key gives the same answer as for a
// damaged one.
const RepeatedRefusalAdvice = `If this happens again, the server may not accept the signer's current key: ask the user to run "sshgate keyset init".`

// ClassReadLease is the verdict class of a read that did not run for want of a
// lease. The annotation of such a step starts with gatessh.NoReadLease.
const ClassReadLease = "read_lease_unavailable"

// v2Refusals are the gate's two refusals of a v2 signature that a retry cannot
// change. No text says that nothing ran: a signed step's stderr is no evidence
// for that. A transfer's annotation also names the leg.
var v2Refusals = []struct{ gateText, class, annotation, note string }{
	{sigwire.GateDenyUnknownKid, ClassKeyNotAccepted, "the gate does not accept the signer's current key",
		`The gate says it does not accept the signer's current key. Do not retry: ask the user to run "sshgate keyset init".`},
	{sigwire.GateDenyAccount, ClassAccountMismatch, "the gate runs as another account than the registered one",
		`The gate says the signature is for another account than the one it runs as: the server calls this account by another name than SSHGate has registered. Do not retry: ask the user to remove the server from servers.json and run "sshgate add" again with the server's own name for it ("id -un" shows it).`},
}

const sourceLeg, destinationLeg = "source leg: ", "destination leg: "

// V2Refusal is the class and the do-not-retry note of a signed step that the
// gate refused with exit 65 and one of v2Refusals in stderr, or empty. It also
// knows its own note, which outlives the gate's line in a cut stderr.
func V2Refusal(exit int, stderr string) (class, note string) {
	if exit != 65 {
		return "", ""
	}
	for _, r := range v2Refusals {
		if strings.Contains(stderr, r.gateText) || strings.Contains(stderr, r.note) {
			return r.class, r.note
		}
	}
	return "", ""
}

// V2RefusalAnnotation is V2Refusal for a stored result, which has only the
// annotation.
func V2RefusalAnnotation(annotation string) (class, note string) {
	annotation = strings.TrimPrefix(strings.TrimPrefix(annotation, sourceLeg), destinationLeg)
	for _, r := range v2Refusals {
		if annotation == r.annotation {
			return r.class, r.note
		}
	}
	return "", ""
}

// refusedV2 is the outcome of a step of kind that V2Refusal recognises.
func refusedV2(kind StepKind, exit int, stderr string) (Outcome, bool) {
	class, note := V2Refusal(exit, stderr)
	for _, r := range v2Refusals {
		if r.class == class {
			leg := map[StepKind]string{XferSend: sourceLeg, XferRecv: destinationLeg}[kind]
			return Outcome{Status: approvalplan.StepFailed, Annotation: leg + r.annotation, VerdictClass: class, Message: note}, true
		}
	}
	return Outcome{}, false
}

// reusedAnnotation is the fixed annotation of a refused reuse on a signed kind.
func reusedAnnotation(kind StepKind) string {
	switch kind {
	case AdminRevoke:
		return AnnRevokeReused
	case AdminUpdate:
		return AnnUpdateReused
	case XferSend:
		return AnnXferSendReused
	case XferRecv:
		return AnnXferRecvReused
	default:
		return AnnSignatureReused
	}
}

// signatureRefusals start the gate's other refusals of a signature
// (src/gate/errors.go), which one fresh signature can change.
var signatureRefusals = []string{
	"bad signed-command format",
	"signature verification failed",
	"signature expired",
	"signature not yet valid",
	"signature validity window too long",
	"signed payload has empty cmd",
	"signed payload host-key binding does not match this gate",
	"signing context or key role not permitted",
	sigwire.GateNetUnsupported,
}

// SignatureRefused reports whether an exit 65 is the gate's refusal of the
// signature, not the exit status of the signed command: a refusal is one line
// of the gate, and there is no other output. Any doubt is a no, because the
// caller advises a retry on a yes. A command that forges the line gains only a
// second request, which needs its own approval.
func SignatureRefused(exit int, stdout, stderr string) bool {
	text, ok := strings.CutPrefix(strings.TrimSuffix(stderr, "\n"), "gate: ")
	return exit == 65 && ok && stdout == "" && !strings.Contains(text, "\n") &&
		slices.ContainsFunc(signatureRefusals, func(refusal string) bool { return strings.HasPrefix(text, refusal) })
}

// StepOutcome never uses stderr as evidence that a signed step did not run.
// EarlierExecuted limits signature retry advice to the first executed step.
func StepOutcome(kind StepKind, earlierExecuted bool, phased PhasedResult) Outcome {
	if phased.Err != nil {
		outcome := Outcome{Status: approvalplan.StepIndeterminate, Annotation: "SSH execution indeterminate"}
		var phase *gatessh.PhasedError
		if errors.As(phased.Err, &phase) && phase != nil {
			switch phase.Class {
			case "failed_not_started":
				outcome.Status = approvalplan.StepFailedNotStarted
				outcome.Annotation = "SSH command not started"
				if strings.HasPrefix(phase.Detail, gatessh.NoReadLease) {
					outcome.Annotation, outcome.VerdictClass, outcome.Message = phase.Detail, ClassReadLease, gatessh.ReadLeaseAdvice
				}
			case "guard_refused":
				outcome.Status = approvalplan.StepExpiredUnexecuted
				outcome.Annotation = "signature window closed before dispatch"
				outcome.VerdictClass = "expired_unexecuted"
			}
		}
		return outcome
	}
	if phased.ExitCode < 0 {
		return Outcome{Status: approvalplan.StepIndeterminate, Annotation: "SSH execution indeterminate"}
	}
	outcome := Outcome{Status: approvalplan.StepSucceeded}
	if phased.ExitCode == 0 {
		return outcome
	}
	outcome.Status = approvalplan.StepFailed
	if kind == AdminKeyset {
		return outcome // its line is no SSHGATE_SIG envelope; adminOutcome has the texts
	}
	exit := phased.ExitCode
	stderr := string(phased.Stderr)
	if (kind == UnsignedRead || kind == SignedWrite || kind == SignedReveal) && exit == 77 && strings.Contains(stderr, "gate: read jail unavailable") {
		outcome.VerdictClass = "read_jail_unavailable"
		switch {
		case strings.Contains(stderr, "the jail failed after the read may have started"):
			outcome.Annotation = ReadJailAfterStart
		case kind == UnsignedRead:
			outcome.Status = approvalplan.StepFailedNotStarted
			outcome.Annotation = ReadJailRefused
		default:
			outcome.Annotation = ReadJailSigned
		}
		outcome.Message, _ = ReadJailRemediation(outcome.Annotation)
		return outcome
	}
	if note := SignatureReuseNote(exit, stderr); note != "" && kind != UnsignedRead {
		return Outcome{Status: approvalplan.StepIndeterminate, Annotation: reusedAnnotation(kind), VerdictClass: ClassSignatureReused, Message: note}
	}
	if refused, ok := refusedV2(kind, exit, stderr); ok && kind != UnsignedRead {
		return refused
	}
	switch kind {
	case SignedWrite, SignedReveal:
		if exit == 77 || SignatureRefused(exit, string(phased.Stdout), stderr) {
			outcome.Annotation = "gate refused (signature)"
			outcome.VerdictClass = "bad_signature"
			if exit == 77 {
				outcome.VerdictClass = "missing_signature"
			}
			outcome.Message = "Check sshgate.status and the host's signature configuration."
			outcome.Retryable = !earlierExecuted
			if outcome.Retryable {
				outcome.Message += " Retry once."
			}
			if exit == 65 {
				outcome.Message += " " + RepeatedRefusalAdvice
			}
		}
	case AdminRevoke:
		format := "tools: gate did not confirm revoke (stdout=%q stderr=%q exit=%d)"
		if exit != 65 && exit != 77 {
			format = "tools: gate did not confirm revoke; the server may have been partly revoked and may be unreachable; check it before any retry (stdout=%q stderr=%q exit=%d)"
		}
		outcome.Message = fmt.Sprintf(format, strings.TrimSpace(string(phased.Stdout)), strings.TrimSpace(stderr), exit)
		if exit == 65 {
			outcome.Message += ". " + RepeatedRefusalAdvice
		}
	case AdminUpdate:
		outcome.Message = updateExitNote(exit, strings.TrimSpace(string(phased.Stdout)), strings.TrimSpace(stderr))
	case XferSend:
		outcome.Message = xferSendExitNote(exit)
	case XferRecv:
		outcome.Message = xferRecvExitNote(exit)
	}
	return outcome
}

func xferSendExitNote(exit int) string {
	switch exit {
	case 65:
		return "the source gate refused the transfer send (exit 65): the signed leg failed to parse, or the source file was empty or over the size cap; nothing was sealed."
	case 70:
		return "the source gate could not read the source file or its transfer keys (exit 70): check src_path and that the source gate holds its xfer keys."
	case 77:
		return "the source gate denied the signed send (exit 77): read-only / no signer pubkey / missing signature — check sshgate.status."
	default:
		return fmt.Sprintf("the source gate refused the transfer send (exit %d).", exit)
	}
}

// xferRecvExitNote maps a non-zero RECV-leg gate exit to remediation. Codes per
// P3 spec §1.7: 65 = data/crypto refusal (parse / binding / attestation / cap),
// 70 = fs/key error, 77 = read-only/unsigned.
func xferRecvExitNote(exit int) string {
	switch exit {
	case 65:
		return "the destination gate refused the transfer receive (exit 65): the signed leg failed to parse, the envelope was empty/oversize/malformed, or the crypto binding/attestation failed; nothing was written."
	case 70:
		return "the destination gate could not load its transfer keys or write the destination file (exit 70): check dest_path is writable and that the destination gate holds its xfer keys."
	case 77:
		return "the destination gate denied the signed receive (exit 77): read-only / no signer pubkey / missing signature — check sshgate.status."
	default:
		return fmt.Sprintf("the destination gate ended the transfer receive with an unexpected exit (exit %d): the destination file may have been written; check it before any retry.", exit)
	}
}

// These texts mirror the update tool; A13b pins drift at adoption.
func updateExitNote(exit int, outStr, errStr string) string {
	switch exit {
	case 65:
		return fmt.Sprintf(
			"tools: gate refused the update — either the signature failed the gate's verification (bad signature, another host, or outside its time window, which clock skew can cause) or the streamed binary failed a gate check (hash mismatch / not an ELF / wrong architecture / size violation); the old gate is unchanged. The gate's stderr says which; fix that cause before any re-run. "+RepeatedRefusalAdvice+" (exit=%d stdout=%q stderr=%q)",
			exit, outStr, errStr)
	case 70:
		return fmt.Sprintf(
			"tools: gate could not replace its binary (filesystem error) — the old gate is still in place; check ~/.sshgate-gate on the server (disk space / permissions). (exit=%d stdout=%q stderr=%q)",
			exit, outStr, errStr)
	case 77:
		return fmt.Sprintf(
			"tools: the server denied the signed update (read-only / no signer pubkey / missing signature) — check sshgate.status. (exit=%d stdout=%q stderr=%q)",
			exit, outStr, errStr)
	default:
		return fmt.Sprintf(
			"tools: gate update ended with an unexpected exit; the new binary may be installed; not confirmed; check the server before any re-run (exit=%d stdout=%q stderr=%q)",
			exit, outStr, errStr)
	}
}
