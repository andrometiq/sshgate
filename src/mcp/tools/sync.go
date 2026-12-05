package tools

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The synchronous coordinator's bounds (spec A13b; E21, E25, E26, E73, OQ1).
const (
	syncSubmitWindow    = 120 * time.Second // submit_not_after = Submit + 120 s (E73)
	syncSubmitBound     = 125 * time.Second // Submit-phase retry bound on E (E21)
	syncValiditySeconds = 300               // requested validity (OQ1, ruling 19)
	syncClaimSlack      = 5 * time.Second   // W = sync_claim_deadline - 5 s (E25, E26)
	syncMaxWait         = 55 * time.Second  // one Wait call (E26)
	syncBackoffMin      = 250 * time.Millisecond
	syncBackoffMax      = 2 * time.Second
	// syncReportBound bounds the best-effort report's resends, one call
	// deadline (A5); the spec gives that loop no budget of its own.
	syncReportBound = 30 * time.Second
)

// syncJob is one synchronous v2 approval: its request ID and claim token are
// minted once per tool call, and every resend carries the same bytes (SA-2).
type syncJob struct {
	r       *Runner
	clock   elapsed.Clock
	draft   approvalplan.ApprovalDraft
	token   [32]byte
	summary approvalplan.Summary
}

// syncResult is how a synchronous job ended. run is set once it was claimed
// and dispatched; otherwise denial and err say why nothing ran, and class is
// set when a report said so.
type syncResult struct {
	summary approvalplan.Summary
	run     *jobplan.RunResult
	class   approvalplan.JobClass
	denial  *Denial
	err     error
}

// newSyncJob builds the draft with a fresh request ID and claim token. A
// draft the builder refuses never reaches the signer.
func (r *Runner) newSyncJob(reason string, build func(jobplan.DraftOptions) (approvalplan.ApprovalDraft, error)) (*syncJob, *Denial, error) {
	if r.Approvals == nil || r.Phased == nil {
		return nil, nil, errors.New("tools: Approvals or Phased is nil")
	}
	id, err := approvalplan.NewRequestID(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("tools: request id: %w", err)
	}
	j := &syncJob{r: r, clock: r.syncClock()}
	if _, err := rand.Read(j.token[:]); err != nil {
		return nil, nil, fmt.Errorf("tools: claim token: %w", err)
	}
	validity := syncValiditySeconds
	j.draft, err = build(jobplan.DraftOptions{RequestID: id, Reason: reason, ClaimTokenHash: approvalplan.ClaimTokenHash(j.token),
		SubmitNotAfter: j.clock.Wall().Add(syncSubmitWindow).Truncate(time.Second), Coordinator: approvalplan.CoordinatorInProcessSync,
		RequestedValiditySeconds: &validity})
	if err != nil {
		return nil, draftDenial(err), fmt.Errorf("tools: the request cannot be submitted for approval: %w", err)
	}
	return j, nil, nil
}

// draftDenial maps a local draft refusal; nil for one no class covers.
func draftDenial(err error) *Denial {
	var ce *approvalplan.CodeError
	switch {
	case !errors.As(err, &ce):
		return nil
	case ce.Field == "reason":
		return newDenial(VerdictReasonRequired)
	case ce.Code == approvalplan.CodeRequestTooLarge:
		return newDenial(VerdictRequestTooLarge)
	}
	return nil
}

func (r *Runner) syncClock() elapsed.Clock {
	if r.Clock != nil {
		return r.Clock
	}
	return elapsed.Real()
}

func (r *Runner) syncWaitBudget() time.Duration {
	if r.SyncWaitBudget > 0 {
		return r.SyncWaitBudget
	}
	return DefaultSyncWaitBudget
}

func (j *syncJob) now() approvalplan.Now {
	return approvalplan.Now{Wall: j.clock.Wall(), Elapsed: j.clock.Elapsed()}
}

func (j *syncJob) sleep(ctx context.Context, d time.Duration) error {
	if j.r.SyncSleep != nil {
		return j.r.SyncSleep(ctx, d)
	}
	return sleepCtx(ctx, d)
}

// sleepCtx is the coordinator's one wake-up site (SA-1 rule 3.4): a backoff
// step, never the end of a held deadline.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// syncBackoff is E25's backoff: 250 ms doubling to 2 s.
type syncBackoff time.Duration

func (b *syncBackoff) next() time.Duration {
	d := max(time.Duration(*b), syncBackoffMin)
	*b = syncBackoff(min(2*d, syncBackoffMax))
	return d
}

// transient is A13b's synchronous retry set: the same bytes are resent.
func transient(err error) bool {
	return errors.Is(err, approvalwire.ErrBusy) || errors.Is(err, approvalwire.ErrStorageUncertain) || errors.Is(err, approvalwire.ErrResponseLost)
}

func wireCode(err error, code approvalplan.Code) bool {
	var we *approvalwire.WireError
	return errors.As(err, &we) && we.Code == code
}

func (j *syncJob) end(class string, format string, args ...any) syncResult {
	return syncResult{summary: j.summary, denial: newDenial(class), err: fmt.Errorf("tools: "+format, args...)}
}

// execute runs the whole synchronous flow (spec A13b, SA-5's sync coordinator):
// Submit, Wait inside the held budget, Claim after approved, run, one report.
func (j *syncJob) execute(ctx context.Context) syncResult {
	if res, ok := j.submit(ctx); !ok {
		return res
	}
	deadline := j.summary.CreatedAt.Add(approvalplan.SyncClaimWindow)
	if j.summary.SyncClaimDeadline != nil {
		deadline = *j.summary.SyncClaimDeadline
	}
	budget := approvalplan.Acquire(j.now(), deadline.Add(-syncClaimSlack), j.r.syncWaitBudget())
	if res, ok := j.wait(ctx, budget); !ok {
		return res
	}
	sentAt, claim, res, ok := j.claim(ctx, budget)
	if !ok {
		return res
	}
	return j.dispatch(ctx, sentAt, claim)
}

// submit resends the same draft while the Submit-phase bound lasts (E21) and
// ends by E26's Submit-phase row.
func (j *syncJob) submit(ctx context.Context) (syncResult, bool) {
	id := j.draft.RequestID
	start := j.now()
	var backoff syncBackoff
	unknown := false
	for {
		s, err := j.r.Approvals.Submit(ctx, j.draft)
		if errors.Is(err, approvalwire.ErrResponseLost) {
			unknown = true
			if s, err = j.r.Approvals.Get(ctx, id); wireCode(err, approvalplan.CodeNotFound) {
				unknown, err = false, approvalwire.ErrBusy
			}
		}
		switch {
		case err == nil:
			j.summary = s
			return syncResult{}, true
		case errors.Is(err, approvalwire.ErrBusy):
		case transient(err):
			unknown = true
		case wireCode(err, approvalplan.CodeSubmitWindowClosed):
			return j.tooBusy(), false
		default:
			return j.refused(err, "submit"), false
		}
		if err := j.sleep(ctx, backoff.next()); err != nil {
			return syncResult{err: fmt.Errorf("tools: approval request %s: %w", id, err)}, false
		}
		if now := j.now(); now.Wall.After(j.draft.SubmitNotAfter) || now.Elapsed-start.Elapsed >= syncSubmitBound {
			if unknown {
				return syncResult{denial: newDenial(VerdictUnknown), err: fmt.Errorf(
					"tools: approval request %s may have reached the signer, but no answer that settles it arrived before its submit window closed; nothing ran from this call. Do NOT auto-retry: it may be pending, approved or denied. Check sshgate.status and the Telegram approval thread for %s before resubmitting: %w",
					id, id, signpkg.ErrVerdictUnknown)}, false
			}
			return j.tooBusy(), false
		}
	}
}

func (j *syncJob) tooBusy() syncResult {
	return j.end(VerdictSignerUnreachable, "The signer was too busy to accept approval request %s before its submit window closed. Nothing was submitted and nothing ran. Ask the user to check the signer before retrying.", j.draft.RequestID)
}

// refused maps a definitive signer answer or a dial failure; nothing ran.
func (j *syncJob) refused(err error, call string) syncResult {
	id := j.draft.RequestID
	var we *approvalwire.WireError
	switch {
	case errors.Is(err, approvalwire.ErrSignerIncompatible):
		return j.end(VerdictSignerIncompatible, "approval request %s: the signer cannot serve this approval request (%v); nothing ran. A human updates the signer, or its hosted server, to a v2-capable version", id, err)
	case errors.As(err, &we):
		class := ""
		switch we.Code {
		case approvalplan.CodeRequestTooLarge:
			class = VerdictRequestTooLarge
		case approvalplan.CodeRequestUnrenderable:
			class = VerdictRequestUnrenderable
		case approvalplan.CodeRecordCorrupt, approvalplan.CodeNotFound, approvalplan.CodeInvalidClaim,
			approvalplan.CodeLifecycleUnavailable, approvalplan.CodeQueueFull, approvalplan.CodeSubmitWindowAhead:
			class = VerdictSignerUnreachable
		}
		res := syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: the signer refused the %s (%s); nothing ran: %w", id, call, we.Code, err)}
		if class != "" {
			res.denial = newDenial(class)
		}
		return res
	}
	if denial := j.r.denialForSignErr(err); denial != nil {
		return syncResult{summary: j.summary, denial: denial, err: j.r.remediateSignErr(err)}
	}
	return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %s failed; nothing ran: %w", id, call, err)}
}

// wait loops Wait (at most 55 s a call) until a decision or the budget's end.
func (j *syncJob) wait(ctx context.Context, budget approvalplan.Held) (syncResult, bool) {
	id := j.draft.RequestID
	var backoff syncBackoff
	for j.summary.ApprovalStatus == approvalplan.ApprovalPending {
		now := j.now()
		left := min(budget.WallEnd.Sub(now.Wall), budget.ElapsedEnd-now.Elapsed).Truncate(time.Second)
		if left < time.Second {
			return j.end(VerdictApprovalPending, "Approval request %s is still pending until %s. Nothing ran. This synchronous call has returned, so a later approval will not execute it. Do not resubmit. Ask the user to deny it, or to approve a fresh request while you wait.",
				id, j.summary.RequestExpiresAt.UTC().Format(time.RFC3339)), false
		}
		summaries, err := j.r.Approvals.Wait(ctx, []string{id}, min(syncMaxWait, left))
		if transient(err) {
			if err := j.sleep(ctx, backoff.next()); err != nil {
				return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w", id, err)}, false
			}
			continue
		}
		if err != nil {
			return j.refused(err, "wait"), false
		}
		backoff = 0
		for _, s := range summaries {
			if s.RequestID == id {
				j.summary = s
			}
		}
	}
	switch j.summary.ApprovalStatus {
	case approvalplan.ApprovalApproved:
		return syncResult{}, true
	case approvalplan.ApprovalDenied:
		return syncResult{summary: j.summary, denial: newDenial(VerdictApprovalDenied),
			err: fmt.Errorf("tools: approval request %s was denied; nothing ran: %w", id, signpkg.ErrDenied)}, false
	case approvalplan.ApprovalCanceled:
		return j.end(VerdictApprovalCanceled, "approval request %s was canceled before it was approved; nothing ran", id), false
	case approvalplan.ApprovalExpired:
		return syncResult{summary: j.summary, denial: newDenial(VerdictApprovalTimeout),
			err: fmt.Errorf("tools: approval request %s expired before anyone approved it; nothing ran: %w", id, signpkg.ErrTimeout)}, false
	}
	return j.end(VerdictSignerUnreachable, "approval request %s ended without a decision (%s %s); nothing ran", id, j.summary.ApprovalStatus, j.summary.TerminalReason), false
}

// claim Claims only after approved, retrying inside the budget (E25, E26).
// sentAt is both clocks sampled before the Claim that returned signatures.
func (j *syncJob) claim(ctx context.Context, budget approvalplan.Held) (approvalplan.Now, approvalwire.ClaimAnswer, syncResult, bool) {
	id := j.draft.RequestID
	var backoff syncBackoff
	var last error
	for first := true; ; first = false {
		sentAt := j.now()
		if !first && budget.Passed(sentAt) {
			cause := "could not release signatures before this call's wait ended"
			switch {
			case last == nil:
				cause += " (its audit record is not written yet)"
			case errors.Is(last, approvalwire.ErrBusy):
				cause = "was too busy to release signatures before this call's wait ended"
			}
			return sentAt, approvalwire.ClaimAnswer{}, j.end(VerdictApprovalPending, "Approval request %s was approved, but the signer %s. Nothing ran. Do not resubmit; ask the user to check the signer.", id, cause), false
		}
		answer, err := j.r.Approvals.Claim(ctx, id, j.summary.PlanHash, j.token)
		switch {
		case transient(err):
			last = err
		case err != nil:
			return sentAt, answer, j.refused(err, "claim"), false
		case answer.Status == approvalplan.ClaimSignatures:
			return sentAt, answer, syncResult{}, true
		case answer.Status == approvalplan.ClaimNotReady:
			last = nil
		case answer.Status == approvalplan.ClaimExpired:
			return sentAt, answer, j.expiredUnexecuted(ctx), false
		default:
			return sentAt, answer, j.end(VerdictSignerUnreachable, "approval request %s was approved, but the signer did not release its signatures (claim answered %s %s%s); nothing ran", id, answer.Status, answer.Reason, answer.Class), false
		}
		if err := j.sleep(ctx, backoff.next()); err != nil {
			return sentAt, answer, syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w", id, err)}, false
		}
	}
}

// expiredUnexecuted ends an approved job whose Claim answered expired: the
// first step expired_unexecuted, the rest not_run, one negative report (E26).
func (j *syncJob) expiredUnexecuted(ctx context.Context) syncResult {
	steps := make([]approvalplan.JobStep, len(j.draft.CommandJob.Steps))
	for i := range steps {
		steps[i].Ordinal = i + 1
	}
	expired := approvalplan.NoOutputResult(approvalplan.StepExpiredUnexecuted, "signatures expired before the signer released them")
	steps[0].Result = &expired
	j.report(ctx, steps)
	res := j.end(VerdictExpiredUnexecuted, "Approval request %s was approved, but its signatures expired before the signer released them (its audit record was not written in time). Nothing ran. Do not resubmit automatically: ask the user to check the signer, then submit a fresh request, which needs a new approval.", j.draft.RequestID)
	res.class = approvalplan.ClassExpiredUnexecuted
	return res
}

// dispatch checks every envelope against its frozen step, runs the job
// through jobplan's runner (registry re-read, K16 pre-start guard) and
// reports what ran.
func (j *syncJob) dispatch(ctx context.Context, sentAt approvalplan.Now, claim approvalwire.ClaimAnswer) syncResult {
	id := j.draft.RequestID
	windows, wires, ok := j.acceptSignatures(claim)
	if !ok {
		return j.end(VerdictSignerIncompatible, "approval request %s: the signatures the signer released do not match the approved plan; nothing ran. A human checks the signer's version", id)
	}
	runner, err := jobplan.NewRunner(j.draft, j.r.Phased, j.r.Servers, j.clock, 0)
	if err == nil {
		err = runner.HoldWindows(sentAt, windows)
	}
	if err != nil {
		return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w; nothing ran", id, err)}
	}
	dispatches := make([]jobplan.Dispatch, len(wires))
	for i, wire := range wires {
		if wire != "" {
			dispatches[i].WireCommand = wire + " " + j.draft.CommandJob.Steps[i].ExactCommand
		}
	}
	res, err := runner.Run(ctx, dispatches, nil)
	if err != nil {
		return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w", id, err)}
	}
	steps := make([]approvalplan.JobStep, len(res.Steps))
	for i := range res.Steps {
		steps[i].Ordinal = i + 1
		if res.Steps[i].Result.Status != "" {
			steps[i].Result = &res.Steps[i].Result
		}
	}
	j.report(ctx, steps)
	return syncResult{summary: j.summary, run: &res}
}

// acceptSignatures matches every envelope to its frozen signed step,
// including its window (the executor's acceptSignatures precedent). The gate
// verifies the signature itself.
func (j *syncJob) acceptSignatures(claim approvalwire.ClaimAnswer) ([]time.Time, []string, bool) {
	steps := j.draft.CommandJob.Steps
	windows, wires := make([]time.Time, len(steps)), make([]string, len(steps))
	if claim.DecidedAt == nil {
		return nil, nil, false
	}
	at := claim.DecidedAt.Unix()
	next := 0
	for i, step := range steps {
		if !step.Route.Signed() {
			continue
		}
		if next >= len(claim.Signatures) {
			return nil, nil, false
		}
		wire := claim.Signatures[next]
		next++
		sig, p, err := sigwire.DecodeSigned(wire)
		end := at + int64(step.SignatureTTLSeconds)
		if err != nil || strings.ContainsRune(wire, ' ') || len(sig) != ed25519.SignatureSize || p.Net || p.Cmd != step.ExactCommand ||
			p.Host != step.Target.TrustedHostFingerprint || p.Reveal != (step.Route == approvalplan.RouteSignedReveal) || p.TS != at || p.Exp != end {
			return nil, nil, false
		}
		windows[i], wires[i] = time.Unix(end, 0).UTC(), wire
	}
	return windows, wires, next == len(claim.Signatures)
}

// report sends the one final report (report_sequence 1), a canonical function
// of the step results (SA-4), resending transient answers; best effort.
func (j *syncJob) report(ctx context.Context, steps []approvalplan.JobStep) {
	ctx = context.WithoutCancel(ctx)
	final := approvalplan.JobReport(approvalplan.R2{RequestID: j.draft.RequestID, Draft: j.draft, Steps: steps})
	rep := approvalwire.Report{ReportSequence: approvalwire.ReportSequence, Steps: final.Steps, Class: final.Class,
		ExecutedOrdinals: final.ExecutedOrdinals, Partial: final.Partial, ResultDigest: final.ResultDigest}
	start := j.now()
	var backoff syncBackoff
	for {
		err := j.r.Approvals.Report(ctx, j.draft.RequestID, j.summary.PlanHash, j.token, rep)
		if !transient(err) || j.now().Elapsed-start.Elapsed >= syncReportBound || j.sleep(ctx, backoff.next()) != nil {
			return
		}
	}
}
