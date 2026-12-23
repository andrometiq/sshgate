package jobplan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// The gate's transfer bounds (maxXferPlaintextBytes and maxXferEnvelopeBytes
// in its xfer.go): a received secret is at most 8 MiB, and a SEND stdout
// longer than the envelope bound is no usable envelope (T7).
const (
	maxTransferPlaintextBytes  = 8 << 20
	MaxTransferEnvelopeBytes   = 2*maxTransferPlaintextBytes + 64<<10
	maxTransferStderrHeadBytes = 512
)

// boundedStderrHead trims stderr and bounds what T12 quotes into Outcome.Message
// so a large gate stderr never floods tool text or server logs.
func boundedStderrHead(stderr []byte) string {
	s := strings.TrimSpace(string(stderr))
	if len(s) <= maxTransferStderrHeadBytes {
		return s
	}
	cut := maxTransferStderrHeadBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut == 0 {
		cut = maxTransferStderrHeadBytes
	}
	return s[:cut] + "..."
}

// TransferLegs are a transfer's two signed legs in canonical wire form, as
// VerifyTransferLegs accepted them for one draft. Only VerifyTransferLegs
// makes a usable value, and Run checks it again against its own draft.
type TransferLegs struct {
	sendWire, recvWire, xferID string
	requestID                  string
	decidedAt                  time.Time // base timestamp: signed_at for pickup drafts, decided_at for legacy drafts
	capSeconds                 int       // approver validity cap in seconds (0 = uncapped)
}

// LegMismatch is VerifyTransferLegs' error. Field names the check that failed.
type LegMismatch struct{ Field string }

func (e *LegMismatch) Error() string {
	return "jobplan: transfer legs disagree with the draft: " + e.Field
}

// VerifyTransferLegs checks a legacy transfer Claim's envelopes against the
// draft, in design §3.3's order. Any failure is row T1: the job ends with the
// signer_incompatible outcome before any dial. The gate still verifies the
// signatures; this only refuses legs that disagree with the draft (O9).
func VerifyTransferLegs(draft approvalplan.ApprovalDraft, decidedAt time.Time, sigs []string) (TransferLegs, error) {
	return VerifyTransferLegsWithCap(draft, decidedAt, 0, sigs)
}

// VerifyTransferLegsWithCap checks a transfer Claim's envelopes against the
// draft using base (signed_at for a pickup draft, decided_at for a legacy
// draft) and effTTL = EffectiveTTL(SignatureTTLSeconds, capSeconds) (v0.4
// SLC-5, SLC-7). A non-zero cap is allowed only on pickup drafts and must be
// in approvalplan.ValidityCapPresetsExec. Each leg must be the envelope
// sigwire.ExpectedEnvelope gives for the draft (v0.4 GNK-2), and a v2 leg must
// name its own endpoint's account.
func VerifyTransferLegsWithCap(draft approvalplan.ApprovalDraft, base time.Time, capSeconds int, sigs []string) (TransferLegs, error) {
	mismatch := func(field string) (TransferLegs, error) { return TransferLegs{}, &LegMismatch{Field: field} }
	x := draft.Transfer
	if draft.Kind != approvalplan.KindTransfer || x == nil {
		return mismatch("draft")
	}
	if base.IsZero() {
		if draft.MintAtPickup {
			return mismatch("signed_at")
		}
		return mismatch("decided_at")
	}
	if capSeconds < 0 || (capSeconds > 0 && (!draft.MintAtPickup || !slices.Contains(approvalplan.ValidityCapPresetsExec, capSeconds))) {
		return mismatch("validity_cap_seconds")
	}
	if len(sigs) != 2 {
		return mismatch("signatures")
	}
	effTTL := approvalplan.EffectiveTTL(x.SignatureTTLSeconds, capSeconds)
	var payloads [2]sigwire.SigPayload
	var wires [2]string // re-encoded: no unchecked byte reaches a host
	users := [2]string{x.Source.Target.ResolvedUser, x.Destination.Target.ResolvedUser}
	for i, leg := range []string{"send", "recv"} {
		sig, p, err := sigwire.DecodeSigned(sigs[i])
		if err == nil {
			wires[i], err = sigwire.EncodeSigned(sig, p)
		}
		// DecodeSigned refuses a v2 envelope whose kid or nonce is malformed, and
		// a v1 envelope that names an account.
		version, signingContext := sigwire.ExpectedEnvelope(p.Cmd, draft.MintAtPickup)
		switch {
		case err != nil:
			return mismatch(leg + ".envelope")
		case len(sig) != ed25519.SignatureSize:
			return mismatch(leg + ".signature")
		case p.V != version:
			return mismatch(leg + ".v")
		case sigwire.Context(p.Ctx) != signingContext:
			return mismatch(leg + ".ctx")
		case version == sigwire.EnvelopeV2 && p.User != users[i]:
			return mismatch(leg + ".user")
		case p.Net:
			return mismatch(leg + ".net")
		case p.Reveal:
			return mismatch(leg + ".reveal")
		case p.TS != base.Unix():
			return mismatch(leg + ".ts")
		case p.Exp != base.Unix()+int64(effTTL):
			return mismatch(leg + ".exp")
		}
		payloads[i] = p
	}
	send, err := xferwire.ParseSend(payloads[0].Cmd)
	if err != nil {
		return mismatch("send.cmd")
	}
	recv, err := xferwire.ParseRecv(payloads[1].Cmd)
	if err != nil {
		return mismatch("recv.cmd")
	}
	source, destination := x.Source.Target.TrustedHostFingerprint, x.Destination.Target.TrustedHostFingerprint
	switch {
	case send.SrcPath != x.Source.Path:
		return mismatch("send.src_path")
	case send.DestID != destination:
		return mismatch("send.dest_id")
	case recv.SrcID != source:
		return mismatch("recv.src_id")
	case recv.DestID != destination:
		return mismatch("recv.dest_id")
	case recv.DestPath != x.Destination.Path:
		return mismatch("recv.dest_path")
	case recv.Mode != x.Mode:
		return mismatch("recv.mode")
	case send.XferID != recv.XferID:
		return mismatch("xfer_id")
	case payloads[0].Host != source:
		return mismatch("send.host")
	case payloads[1].Host != destination:
		return mismatch("recv.host")
	}
	return TransferLegs{sendWire: wires[0], recvWire: wires[1], xferID: recv.XferID, requestID: draft.RequestID, decidedAt: base, capSeconds: capSeconds}, nil
}

// TransferStepOutcome composes a transfer's two legs into its one step
// outcome (spec E29a; design table 1.2). Each leg first goes through
// StepOutcome. send is SEND's result (its stdout, the envelope, is never
// passed; its stderr is only what StepOutcome recognizes); envelope says SEND
// printed a usable one. recv, ev and approvedID are RECV's result, its stdout
// head and its transfer ID; they are read only when SEND did not end the
// step. A step SEND ended is never executed: the RECV exec request, the only
// write, was never sent. The one exception is a SEND signature the gate had
// already seen: whoever used it first may have finished the transfer. It
// returns the receipt of a succeeded step.
func TransferStepOutcome(send PhasedResult, envelope bool, recv PhasedResult, ev Evidence, approvedID string) (Outcome, *Receipt) {
	if o, ended := sendOutcome(send, envelope); ended {
		return o, nil
	}
	o := StepOutcome(XferRecv, false, recv)
	switch o.VerdictClass {
	case ClassSignatureReused, ClassKeyNotAccepted, ClassAccountMismatch:
		return o, nil
	}
	switch o.Status {
	case approvalplan.StepExpiredUnexecuted:
		o.Annotation = AnnXferRecvWindowClosed // T9
	case approvalplan.StepFailedNotStarted:
		o.Annotation = AnnXferRecvNotStarted // T10
	case approvalplan.StepIndeterminate:
		o.Annotation, o.VerdictClass = AnnXferRecvLost, "execution_indeterminate" // T11
	case approvalplan.StepFailed:
		o.Annotation = map[int]string{65: AnnXferRecvRefused65, 70: AnnXferRecvRefused70, 77: AnnXferRecvRefused77}[recv.ExitCode]
		if o.Annotation != "" && mayHaveWritten(ev, xferPrefix) {
			o.Annotation, o.Message = "", fmt.Sprintf(recvMayHaveWritten, recv.ExitCode)
		}
		if o.Annotation == "" {
			o.Annotation = AnnXferRecvUnexpectedExit
		}
		o.Message += fmt.Sprintf(" (gate: %q)", boundedStderrHead(recv.Stderr)) // T12, bounded head
	case approvalplan.StepSucceeded:
		class, receipt := ParseXferReceipt(ev.Head, ev.Overflow)
		switch {
		case class == ReceiptMissing:
			return lower(o, AnnXferReceiptMissing), nil // T13
		case class == ReceiptMalformed:
			return lower(o, AnnXferReceiptMalformed), nil // T14
		case receipt.XferID != approvedID:
			return lower(o, AnnXferReceiptWrongID), nil // T15
		}
		return o, &receipt // T16
	}
	return o, nil
}

// sendOutcome maps a SEND leg that ends the step (T3-T7); ended is false when
// RECV may be dispatched.
func sendOutcome(send PhasedResult, envelope bool) (o Outcome, ended bool) {
	o = StepOutcome(XferSend, false, send)
	switch o.VerdictClass {
	case ClassSignatureReused:
		return o, true
	case ClassKeyNotAccepted, ClassAccountMismatch:
		o.Status = approvalplan.StepFailedNotStarted // T6: RECV was never dispatched
		return o, true
	}
	notStarted := func(annotation string) (Outcome, bool) {
		return Outcome{Status: approvalplan.StepFailedNotStarted, Annotation: annotation, Message: o.Message}, true
	}
	switch o.Status {
	case approvalplan.StepExpiredUnexecuted:
		return o, true // T3: SEND's pre-start guard
	case approvalplan.StepFailedNotStarted:
		return notStarted(AnnXferSendNotStarted) // T4
	case approvalplan.StepIndeterminate:
		return notStarted(AnnXferSendLost) // T5
	case approvalplan.StepFailed:
		annotation := map[int]string{65: AnnXferSendRefused65, 70: AnnXferSendRefused70, 77: AnnXferSendRefused77}[send.ExitCode]
		if annotation == "" {
			annotation = AnnXferSendUnexpectedExit
		}
		return notStarted(annotation) // T6
	}
	if !envelope {
		return notStarted(AnnXferNoEnvelope) // T7
	}
	return o, false
}

// envelope keeps SEND stdout up to MaxTransferEnvelopeBytes + 1 bytes: enough
// to see an oversized envelope without holding it.
type envelope struct{ buf []byte }

func (e *envelope) Write(p []byte) (int, error) {
	e.buf = append(e.buf, p[:min(len(p), MaxTransferEnvelopeBytes+1-len(e.buf))]...)
	return len(p), nil
}

func (e *envelope) usable() bool { return len(e.buf) > 0 && len(e.buf) <= MaxTransferEnvelopeBytes }

// TransferRunner runs a transfer's one job step as two legs: SEND on the
// source, then RECV on the destination with SEND's stdout, the sealed
// envelope, on its stdin. It is single-flight and dispatches once. OnRelease,
// if set, runs exactly once: when RECV's guard passes, or when the run ends
// without reaching it.
type TransferRunner struct {
	OnRelease func()
	draft     approvalplan.ApprovalDraft
	ssh       PhasedRunner
	registry  CurrentRegistry
	clock     elapsed.Clock
	wake      func(time.Duration) <-chan time.Time
	held      *approvalplan.Held
	released  bool
	ran       bool
}

// NewTransferRunner keeps its own copy of the draft. wake is the
// coordinator's timer (time.After, or its named wake-up site): jobplan reads
// time only through clock, and SEND ends when wake fires (Run).
func NewTransferRunner(draft approvalplan.ApprovalDraft, ssh PhasedRunner, registry CurrentRegistry, clock elapsed.Clock, wake func(time.Duration) <-chan time.Time) (*TransferRunner, error) {
	if err := draft.Validate(); err != nil {
		return nil, err
	}
	if draft.Kind != approvalplan.KindTransfer || draft.Transfer == nil || ssh == nil || registry == nil || clock == nil || wake == nil {
		return nil, errors.New("jobplan: invalid transfer runner configuration")
	}
	transfer := *draft.Transfer
	draft.Transfer = &transfer
	return &TransferRunner{draft: draft, ssh: ssh, registry: registry, clock: clock, wake: wake}, nil
}

// HoldWindows holds the Claim's one window, which both legs share, with both
// clocks sampled before sending that Claim. A repeat never renews it.
func (t *TransferRunner) HoldWindows(sentAt approvalplan.Now, windows []time.Time) error {
	return t.HoldWindowsWithCap(sentAt, windows, 0)
}

// HoldWindowsWithCap holds the Claim's one window with nominal effTTL =
// EffectiveTTL(Transfer.SignatureTTLSeconds, capSeconds) (v0.4 SLC-5, SLC-7).
// A non-zero cap is valid only on pickup drafts and must be in
// approvalplan.ValidityCapPresetsExec. A repeat never renews it.
func (t *TransferRunner) HoldWindowsWithCap(sentAt approvalplan.Now, windows []time.Time, capSeconds int) error {
	if t.released {
		return errors.New("jobplan: signature set released")
	}
	if capSeconds < 0 || (capSeconds > 0 && (!t.draft.MintAtPickup || !slices.Contains(approvalplan.ValidityCapPresetsExec, capSeconds))) {
		return errors.New("jobplan: invalid validity cap")
	}
	if len(windows) != 1 || windows[0].IsZero() {
		return errors.New("jobplan: invalid signature windows")
	}
	if t.held == nil {
		effTTL := approvalplan.EffectiveTTL(t.draft.Transfer.SignatureTTLSeconds, capSeconds)
		h := approvalplan.Acquire(sentAt, windows[0], time.Duration(effTTL)*time.Second)
		t.held = &h
	}
	return nil
}

// Close drops the held authority; it cannot be reacquired.
func (t *TransferRunner) Close() {
	if !t.released {
		t.released, t.held = true, nil
		if t.OnRelease != nil {
			t.OnRelease()
		}
	}
}

// windowLeft is how long K16 can still pass on the held window, on both
// clocks.
func (t *TransferRunner) windowLeft() time.Duration {
	wall, elapsed := t.clock.Wall(), t.clock.Elapsed()
	return min(t.held.WallEnd.Sub(wall), t.held.ElapsedEnd-elapsed) - approvalplan.K16Margin
}

// guard is K16 on the held window; a refusal drops it.
func (t *TransferRunner) guard() error {
	if t.held == nil || !t.held.PassesK16(approvalplan.Now{Wall: t.clock.Wall(), Elapsed: t.clock.Elapsed()}) {
		t.Close()
		return errors.New("jobplan: signature window closed")
	}
	return nil
}

// Run executes the transfer step (design table 1.2). The journal's
// BeforeStep(1), the step marker, comes before SEND's Start; AfterStep(1)
// commits the one result. Journal failures are returned as fixed errors.
// Before any dial it refuses legs VerifyTransferLegs does not accept for this
// runner's draft, and a ctx without a deadline: ctx bounds RECV, and the held
// window bounds SEND.
func (t *TransferRunner) Run(ctx context.Context, legs TransferLegs, journal StepJournal) (StepExecution, error) {
	if t.ran || t.released {
		return StepExecution{}, errors.New("jobplan: invalid transfer dispatch")
	}
	t.ran = true
	defer t.Close()
	if _, ok := ctx.Deadline(); !ok {
		return StepExecution{}, errors.New("jobplan: a transfer needs a deadline")
	}
	if legs.requestID != t.draft.RequestID {
		return StepExecution{}, &LegMismatch{Field: "request_id"}
	}
	if _, err := VerifyTransferLegsWithCap(t.draft, legs.decidedAt, legs.capSeconds, []string{legs.sendWire, legs.recvWire}); err != nil {
		return StepExecution{}, err
	}
	finish := func(out StepExecution) (StepExecution, error) {
		if out.Result.Status.Abort() {
			t.Close()
		}
		if journal != nil && journal.AfterStep(1, out.Result) != nil {
			return out, errors.New("jobplan: after-step journal failed")
		}
		return out, nil
	}
	ended := func(o Outcome) (StepExecution, error) {
		return finish(StepExecution{Result: approvalplan.NoOutputResult(o.Status, o.Annotation), Outcome: o})
	}
	refuse := func(status approvalplan.StepStatus, annotation string) (StepExecution, error) {
		return ended(Outcome{Status: status, Annotation: annotation, VerdictClass: string(status)})
	}
	x := t.draft.Transfer
	source, detail := currentRoute(t.registry, x.Source.Target.ServerAlias, x.Source.RegistryEntryDigest)
	if detail == "" {
		_, detail = currentRoute(t.registry, x.Destination.Target.ServerAlias, x.Destination.RegistryEntryDigest)
	}
	if detail != "" {
		return refuse(approvalplan.StepStaleTarget, detail) // T2
	}
	if t.guard() != nil {
		return refuse(approvalplan.StepExpiredUnexecuted, "signature window closed before dispatch") // T3
	}
	if journal != nil && journal.BeforeStep(1) != nil {
		return StepExecution{}, errors.New("jobplan: before-step journal failed")
	}
	// SEND is of no use once K16 can no longer pass: RECV could never start.
	sendCtx, stopSend := context.WithCancel(ctx)
	defer stopSend()
	go func(wake <-chan time.Time) {
		select {
		case <-wake:
			stopSend()
		case <-sendCtx.Done():
		}
	}(t.wake(t.windowLeft()))
	env := &envelope{}
	sendStderr := newCapture(0, &captureBudget{}) // keeps no body, only what StepOutcome recognizes
	exit, err := t.ssh.RunPhasedTo(sendCtx, source.ResolvedHost, source.ResolvedUser, source.ResolvedPort, legs.sendWire, nil, t.guard, env, sendStderr)
	if err != nil && sendCtx.Err() != nil && ctx.Err() == nil {
		return refuse(approvalplan.StepExpiredUnexecuted, AnnXferRecvWindowClosed) // T9: the window ended SEND
	}
	stopSend()
	send := PhasedResult{Stderr: sendStderr.outcomeBytes(nil), ExitCode: knownExit(exit), Err: err}
	if o, end := sendOutcome(send, env.usable()); end {
		return ended(o) // T3-T7
	}
	destination, detail := currentRoute(t.registry, x.Destination.Target.ServerAlias, x.Destination.RegistryEntryDigest)
	if detail != "" {
		return refuse(approvalplan.StepStaleTarget, AnnXferDestChanged) // T8
	}
	if t.guard() != nil {
		return refuse(approvalplan.StepExpiredUnexecuted, AnnXferRecvWindowClosed) // T9
	}
	// RECV bodies are capped at a transfer draft's per-stream cap on both
	// paths; the evidence head is kept separately.
	budget := &captureBudget{remaining: approvalplan.PermittedOutputBytes(t.draft)}
	stdout, stderr := newCapture(approvalplan.MaxStreamOutputBytes, budget), newCapture(approvalplan.MaxStreamOutputBytes, budget)
	stdout.keepEvidence()
	guard := func() error {
		if err := t.guard(); err != nil {
			return err
		}
		t.Close() // RECV is the last Start
		return nil
	}
	exit, err = t.ssh.RunPhasedTo(ctx, destination.ResolvedHost, destination.ResolvedUser, destination.ResolvedPort, legs.recvWire, bytes.NewReader(env.buf), guard, stdout, stderr)
	outBytes, outTruncated := stdout.finish()
	errBytes, errTruncated := stderr.finish()
	recv := PhasedResult{Stdout: outBytes, Stderr: errBytes, ExitCode: knownExit(exit), Err: err}
	outcome, receipt := TransferStepOutcome(send, true, recv, *stdout.evidence(), legs.xferID)
	result := approvalplan.StepResult{Status: outcome.Status, Annotation: outcome.Annotation,
		Stdout: outBytes, Stderr: errBytes, StdoutBytes: stdout.count, StderrBytes: stderr.count,
		StdoutSHA256: outputDigest(outBytes), StderrSHA256: outputDigest(errBytes), Truncated: outTruncated || errTruncated}
	// E38: the RECV exit is stored only on failed (T12) and succeeded (T16).
	if outcome.Status == approvalplan.StepFailed || outcome.Status == approvalplan.StepSucceeded {
		result.ExitCode = &recv.ExitCode
	}
	return finish(StepExecution{Result: result, Outcome: outcome, Receipt: receipt})
}
