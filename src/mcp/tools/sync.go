package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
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
	// syncTransferBound is a transfer Run's deadline, which bounds RECV
	// (A13c D11): the longest window, then as long again for RECV to finish.
	// The runner ends SEND itself once K16 can no longer pass.
	syncTransferBound = 2 * approvalplan.MaxTransferTTLSeconds * time.Second
	// syncKeysetBound is a key set approval's deadline: the claim window, then
	// the signature's, so a hanging host can't hold the command for ever.
	syncKeysetBound = approvalplan.SyncClaimWindow + approvalplan.MaxKeysetTTLSeconds*time.Second
)

// syncJob is one synchronous v2 approval: its request ID and claim token are
// minted once per tool call, and every resend carries the same bytes (SA-2).
type syncJob struct {
	r       *Runner
	clock   elapsed.Clock
	draft   approvalplan.ApprovalDraft
	token   [32]byte
	summary approvalplan.Summary
	stdin   []byte // an admin update's binary, streamed to its one signed step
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

// restarting is a signer that is restarting or recovering: its socket refuses
// or is gone, or its lifecycle is unavailable. Wait, Claim and Report are
// idempotent, so they are resent inside their bound (ORCH ruling on F5, F4).
func restarting(err error) bool {
	return errors.Is(err, signpkg.ErrUnreachable) || wireCode(err, approvalplan.CodeLifecycleUnavailable)
}

// maybeApplied reports whether a failed call may have taken effect: written
// with no answer that decoded, or storage_uncertain. A dial failure or any
// other signer answer was not applied.
func maybeApplied(err error) bool {
	var we *approvalwire.WireError
	switch {
	case err == nil:
		return false
	case errors.Is(err, approvalwire.ErrStorageUncertain):
		return true
	}
	return !errors.As(err, &we) && !errors.Is(err, approvalwire.ErrSignerIncompatible) &&
		!errors.Is(err, signpkg.ErrUnreachable) && !errors.Is(err, signpkg.ErrSignerPermission)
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
	if job := j.draft.CommandJob; job != nil && isKeysetStep(job.Steps[0]) {
		var cancel context.CancelFunc
		ctx, cancel = keysetTimer(ctx)
		defer cancel()
	}
	if res, ok := j.submit(ctx); !ok {
		return res
	}
	deadline := j.summary.CreatedAt.Add(approvalplan.SyncClaimWindow)
	if j.summary.SyncClaimDeadline != nil {
		deadline = *j.summary.SyncClaimDeadline
	}
	w := deadline.Add(-syncClaimSlack)
	acquired := j.now()
	budget := approvalplan.Acquire(acquired, w, j.r.syncWaitBudget())
	toW := approvalplan.Acquire(acquired, w, approvalplan.SyncClaimWindow-syncClaimSlack)
	waitEnd := budget
	if !j.summary.RequestExpiresAt.After(w) {
		// ORCH ruling (F3, OQ1 over E26's 300 s end): the request expires
		// before W, so the wait runs on to W and sees the expiry; the budget
		// alone ends about a second before the signer commits it.
		waitEnd = toW
	}
	if res, ok := j.wait(ctx, waitEnd); !ok {
		return res
	}
	if !j.draft.Kind.ExecutionApplicable() {
		return syncResult{summary: j.summary} // a grant: live once approved, nothing to claim
	}
	claimEnd := budget
	if budget.Passed(j.now()) {
		claimEnd = waitEnd // approved after the budget, still inside W
	}
	sentAt, claim, res, ok := j.claim(ctx, claimEnd, toW)
	if !ok {
		return res
	}
	return j.dispatch(ctx, sentAt, claim)
}

// submit resends the same draft while the Submit-phase bound lasts (E21) and
// ends by E26's Submit-phase row. Once an attempt may have landed, every
// ending is verdict-undelivered until an answer settles it: a Summary, or
// submit_window_closed, which the signer gives only for an ID it does not
// hold (SA-4 Submit). Get's not_found does not settle it: Get reads the
// published view, which can trail the commit.
func (j *syncJob) submit(ctx context.Context) (syncResult, bool) {
	id := j.draft.RequestID
	start := j.now()
	var backoff syncBackoff
	unknown := false
	var last error
	for {
		s, err := j.r.Approvals.Submit(ctx, j.draft)
		if maybeApplied(err) && !errors.Is(err, approvalwire.ErrStorageUncertain) {
			unknown = true
			if s, err = j.r.Approvals.Get(ctx, id); wireCode(err, approvalplan.CodeNotFound) {
				err = approvalwire.ErrBusy // not visible yet: resend the same draft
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
		case unknown && restarting(err):
			// A restart is the usual cause of a lost answer: resend the same
			// draft until it settles or the bound ends (ORCH ruling on F5).
		case unknown:
			return j.undelivered(err), false
		default:
			return j.refused(err, "submit"), false
		}
		last = err
		if err := j.sleep(ctx, backoff.next()); err != nil {
			if unknown {
				return j.undelivered(err), false
			}
			return syncResult{err: fmt.Errorf("tools: approval request %s: %w", id, err)}, false
		}
		if now := j.now(); now.Wall.After(j.draft.SubmitNotAfter) || now.Elapsed-start.Elapsed >= syncSubmitBound {
			if unknown {
				return j.undelivered(fmt.Errorf("its submit window closed; last answer: %w", last)), false
			}
			return j.tooBusy(), false
		}
	}
}

// undeliveredError matches signpkg.ErrVerdictUnknown and its cause without
// the v1 sentinel's text, which says the signer decided.
type undeliveredError struct {
	msg   string
	cause error
}

func (e *undeliveredError) Error() string   { return e.msg }
func (e *undeliveredError) Unwrap() []error { return []error{signpkg.ErrVerdictUnknown, e.cause} }

// undelivered is E26's verdict-undelivered ending: the request may exist.
func (j *syncJob) undelivered(cause error) syncResult {
	id := j.draft.RequestID
	return syncResult{denial: newDenial(VerdictUnknown), err: &undeliveredError{cause: cause, msg: fmt.Sprintf(
		"tools: approval request %s may have reached the signer, but no answer that settles it arrived (%v); nothing ran from this call. Do NOT auto-retry: it may be pending, approved or denied. Check sshgate.status and the Telegram approval thread for %s before resubmitting",
		id, cause, id)}}
}

// What a signer that doesn't serve a kind of request leaves the agent to do. The
// class's own text is about a signer that gave no usable answer.
const (
	transferRefusedSummary = "The signer refused this transfer: a server in it has no transfer keys registered with a local signer, or the signer is a hosted one, which serves no transfers. Nothing was transferred."
	transferRefusedHowTo   = "Do NOT retry yet. Ask the user to run `sshgate xfer-status`, then, for a server whose keys are not registered, `sshgate xfer-register <alias> --box-pub '<line>' --id-pub '<line>'` with the two lines that `sshgate add` printed, or `sshgate xfer-rotate <alias>` if they were not saved. With a hosted signer no transfer is possible."
	grantRefusedSummary    = "The signer refused this standing grant: a hosted signer serves none. No grant is live from it."
	grantRefusedHowTo      = "Do NOT retry. Ask for approval of each write instead (`run_batch` puts several on one card)."
	checkedRefusedSummary  = "The signer refused this standing grant with instructions: a hosted signer serves no grants, and a signer older than this MCP knows no instructions. No grant is live from it."
	checkedRefusedHowTo    = "Do NOT retry, also not without the instructions: that is the user's choice. Ask for approval of each write instead (`run_batch` puts several on one card)."
	revealRefusedSummary   = "The signer refused this secret reveal: a hosted signer signs none. Nothing ran."
	revealRefusedHowTo     = "Do NOT retry. Ask the user to read the secret on the server themselves, or work without it: the same read without reveal=true returns the output redacted."
	olderSignerHowTo       = "If the signer is a local one, it may be older than this MCP: ask the user to upgrade the signer first."
)

// refusedKind ends a request of a kind that the signer doesn't serve.
func (j *syncJob) refusedKind(summary, howTo, format string, args ...any) syncResult {
	res := j.end(VerdictSignerIncompatible, format, args...)
	res.denial.Summary, res.denial.HowTo = summary, []string{howTo, olderSignerHowTo}
	return res
}

func isReveal(job *approvalplan.CommandJob) bool {
	return job != nil && slices.ContainsFunc(job.Steps, func(s approvalplan.Step) bool { return s.Route == approvalplan.RouteSignedReveal })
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
	case errors.As(err, &we) && we.Code == approvalplan.CodeInvalidRequest && refusalSentence(we.Message) != we.Message:
		// The signer says what is wrong with a server in the request. The
		// cases below only guess at a reason, so they would mislead here.
		return syncResult{summary: j.summary, denial: refusalDenial(we.Message), err: &refusedError{
			text: fmt.Sprintf("tools: approval request %s: %s", id, refusalSentence(we.Message)), cause: err}}
	case errors.As(err, &we) && we.Code == approvalplan.CodeInvalidRequest && call == "submit" && j.draft.Kind == approvalplan.KindTransfer:
		// A local signer refuses a transfer whose endpoint has no usable
		// transfer key this way (A13b F1); the hosted proxy refuses every
		// transfer the same way (E32, A12). The code cannot tell them apart,
		// so the text names the remedy for the local case and the hosted one.
		src, dst := j.draft.Transfer.Source.Target.ServerAlias, j.draft.Transfer.Destination.Target.ServerAlias
		return j.refusedKind(transferRefusedSummary, transferRefusedHowTo, "approval request %s: the signer refused this transfer request (%s); nothing was transferred. A local signer answers this way when %s or %s is not registered with it for transfer: the user re-runs `sshgate xfer-register <alias>` on their machine for each of them (with `--box-pub '<line>' --id-pub '<line>'` from `sshgate add`, or `sshgate xfer-rotate <alias>` if those lines were not saved; `sshgate xfer-status` shows whether a server holds transfer keys), then you retry. A hosted signer serves no transfers. If the signer is older than this client (v0.4), upgrade the signer first.", id, we.Code, src, dst)
	case errors.As(err, &we) && we.Code == approvalplan.CodeInvalidRequest && call == "submit" && j.draft.Kind != approvalplan.KindCommandJob:
		// The draft passed the signer's own validation here, so this signer
		// does not serve the kind: the hosted proxy refuses transfers and
		// grants (E32, A12). A signer older than the AI check refuses a grant
		// with instructions the same way.
		summary, howTo := grantRefusedSummary, grantRefusedHowTo
		if g := j.draft.StandingGrant; g != nil && g.Instructions != "" {
			summary, howTo = checkedRefusedSummary, checkedRefusedHowTo
		}
		return j.refusedKind(summary, howTo, "approval request %s: the signer refused this %s request (%s); nothing ran. A hosted signer serves no transfers or standing grants, and a local signer serves a transfer only between servers registered with it for transfer. If the signer is older than this client (v0.4), upgrade the signer first.", id, j.draft.Kind, we.Code)
	case errors.As(err, &we) && we.Code == approvalplan.CodeInvalidRequest && call == "submit" && isReveal(j.draft.CommandJob):
		// The hosted signer refuses each reveal; the code doesn't say why.
		return j.refusedKind(revealRefusedSummary, revealRefusedHowTo, "approval request %s: the signer refused this secret reveal (%s); nothing ran and no secret was read. A hosted signer signs no reveals. Ask the user to read the secret on the server themselves, or to use a local Telegram signer for it. If the signer is older than this client (v0.4), upgrade the signer first.", id, we.Code)
	case errors.As(err, &we) && we.Code == approvalplan.CodeInvalidRequest && call == "submit":
		return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: the signer refused the %s (%s); nothing ran: %w. If the signer is older than this client (v0.4), upgrade the signer first.", id, call, we.Code, err)}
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

// wait loops Wait (at most 55 s a call, whole seconds) until a decision or
// end, then Gets through the last second (ORCH ruling on F3). A restarting
// signer is waited out (ORCH ruling on F5), and an early answer with no
// decision is paced by the backoff.
func (j *syncJob) wait(ctx context.Context, end approvalplan.Held) (syncResult, bool) {
	id := j.draft.RequestID
	grant := j.draft.Kind == approvalplan.KindStandingGrant
	var backoff syncBackoff
	var last error
	for j.summary.ApprovalStatus == approvalplan.ApprovalPending {
		now := j.now()
		left := min(end.WallEnd.Sub(now.Wall), end.ElapsedEnd-now.Elapsed)
		expires := j.summary.RequestExpiresAt.UTC().Format(time.RFC3339)
		lapsed := !now.Wall.Before(j.summary.RequestExpiresAt) // at W after an OQ1 extension
		switch {
		case left > 0:
		case uncleared(j.summary):
			if last != nil { // keep its text only: the request itself was not refused
				last = errors.New(last.Error())
			}
			return j.undecided(last), false
		case lapsed && restarting(last):
			return j.end(VerdictApprovalPending, "Approval request %s was pending when last seen and its validity ended at %s, but the signer could not be reached to confirm it expired before this call's wait ended (%v). Nothing ran, and this call will not run it. Do not resubmit; ask the user to check the signer.",
				id, expires, last), false
		case lapsed:
			return j.end(VerdictApprovalPending, "Approval request %s was still pending when its validity ended at %s, and the signer had not confirmed it expired when this call's wait ended. Nothing ran, and this call will not run it. Do not resubmit; ask the user to check the signer.",
				id, expires), false
		case restarting(last) && grant:
			return j.end(VerdictApprovalPending, "Standing-grant request %s may still be pending until %s, but the signer could not be reached before this call's wait ended (%v). No grant is live from it yet; if a human approves it before then, the grant goes live. Do not resubmit. Ask the user to check the signer, then check sshgate.list_grants.",
				id, expires, last), false
		case grant:
			return j.end(VerdictApprovalPending, "Standing-grant request %s is still pending until %s. No grant is live from it yet; if a human approves it before then, the grant goes live. Do not resubmit. Ask the user to approve or deny it, then check sshgate.list_grants.",
				id, expires), false
		case restarting(last):
			return j.end(VerdictApprovalPending, "Approval request %s may still be pending until %s, but the signer could not be reached before this call's wait ended (%v). Nothing ran. This synchronous call has returned, so a later approval will not execute it. Do not resubmit. Ask the user to check the signer, then deny the request or approve a fresh one.",
				id, expires, last), false
		default:
			return j.end(VerdictApprovalPending, "Approval request %s is still pending until %s. Nothing ran. This synchronous call has returned, so a later approval will not execute it. Do not resubmit. Ask the user to deny it, or to approve a fresh request while you wait.",
				id, expires), false
		}
		var summaries []approvalplan.Summary
		var err error
		wait := min(syncMaxWait, left.Truncate(time.Second))
		if wait > 0 {
			summaries, err = j.r.Approvals.Wait(ctx, []string{id}, wait)
		} else {
			var s approvalplan.Summary
			if s, err = j.r.Approvals.Get(ctx, id); err == nil {
				summaries = []approvalplan.Summary{s}
			}
		}
		switch {
		case err == nil:
			last = nil
			for _, s := range summaries {
				if s.RequestID == id {
					j.summary = s
				}
			}
			if wait > 0 && j.now().Elapsed-now.Elapsed >= wait {
				backoff = 0
				continue
			}
		case transient(err) || restarting(err):
			last = err
		case grant && !wireCode(err, approvalplan.CodeNotFound) && !wireCode(err, approvalplan.CodeRecordCorrupt):
			return j.grantMayGoLive(err), false
		default:
			return j.refused(err, "wait"), false
		}
		if j.summary.ApprovalStatus != approvalplan.ApprovalPending {
			break
		}
		if err := j.sleep(ctx, min(backoff.next(), left)); err != nil {
			if grant {
				return j.grantMayGoLive(err), false
			}
			if uncleared(j.summary) {
				return j.undecided(err), false
			}
			return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w", id, err)}, false
		}
	}
	switch j.summary.ApprovalStatus {
	case approvalplan.ApprovalApproved:
		return syncResult{}, true
	case approvalplan.ApprovalDenied:
		return syncResult{summary: j.summary, denial: newDenial(VerdictApprovalDenied),
			err: fmt.Errorf("tools: approval request %s was denied; nothing ran: %w", id, signpkg.ErrDenied)}, false
	case approvalplan.ApprovalCanceled:
		if j.summary.TerminalReason == approvalplan.RefusalListChanged {
			return j.end(VerdictApprovalCanceled, "approval request %s was canceled because the signer's server list changed; nothing ran", id), false
		}
		return j.end(VerdictApprovalCanceled, "approval request %s was canceled before it was approved; nothing ran", id), false
	case approvalplan.ApprovalExpired:
		if uncleared(j.summary) {
			return syncResult{summary: j.summary, denial: askFirstDenial(aiCheckUndecided),
				err: fmt.Errorf("tools: approval request %s expired (%w). %s", id, signpkg.ErrTimeout, aiCheckUndecided)}, false
		}
		return syncResult{summary: j.summary, denial: newDenial(VerdictApprovalTimeout),
			err: fmt.Errorf("tools: approval request %s expired before anyone approved it; nothing ran: %w", id, signpkg.ErrTimeout)}, false
	}
	return j.end(VerdictSignerUnreachable, "approval request %s ended without a decision (%s %s); nothing ran", id, j.summary.ApprovalStatus, j.summary.TerminalReason), false
}

// undecided ends a call that gives up on a request which an AI check sent to a
// person. With a cause the call missed the last answers, so it doesn't say that
// nobody decided. The call never claims after this, so nothing ran.
func (j *syncJob) undecided(cause error) syncResult {
	id, expires := j.draft.RequestID, j.summary.RequestExpiresAt.UTC().Format(time.RFC3339)
	var res syncResult
	if cause != nil {
		res = j.end(VerdictApprovalPending, "Approval request %s (valid until %s) was pending when this call last saw it, and the call ended before it saw a decision (%w). The AI check did not clear this. Nothing ran, and this call won't run it. %s", id, expires, cause, askUserFirst)
	} else {
		res = j.end(VerdictApprovalPending, "Approval request %s (valid until %s) was still pending when this call's wait ended. %s", id, expires, aiCheckUndecided)
	}
	res.denial.HowTo = []string{askUserFirst}
	return res
}

// grantMayGoLive ends a grant call that stops early (its context ended, or
// the signer refused the Wait) after Submit landed, with the request not known
// decided. A later approval still makes the grant live (D53), so the agent is
// told that instead of a bare error (A13b F2). The call knows only the last
// status it saw, so the text never states the request's state as fact, and it
// says so when the validity has already passed (fix round N3). A Wait answered
// not_found or record_corrupt keeps refused's text: that record can no longer
// be approved.
func (j *syncJob) grantMayGoLive(cause error) syncResult {
	id, expires := j.draft.RequestID, j.summary.RequestExpiresAt.UTC().Format(time.RFC3339)
	if !j.now().Wall.Before(j.summary.RequestExpiresAt) {
		return j.end(VerdictApprovalPending, "Standing-grant request %s was still pending when this call last saw it, and its validity ended at %s; this call ended before it saw a decision (%w), so the request may already be decided. If it was approved in time, the grant is live. Do not resubmit. Check sshgate.list_grants for it.",
			id, expires, cause)
	}
	return j.end(VerdictApprovalPending, "Standing-grant request %s may still be pending until %s, or may already be decided: this call ended before it saw a decision (%w). If a human approves it before then, the grant goes live. Do not resubmit. Check sshgate.list_grants for it, or ask the user to deny it.",
		id, expires, cause)
}

// claim Claims only after approved, retrying inside end, and never once toW
// has passed (E25, E26). sentAt is both clocks sampled before the Claim that
// returned signatures. A call that ends after a Claim may have released them
// sends the negative report.
func (j *syncJob) claim(ctx context.Context, end, toW approvalplan.Held) (approvalplan.Now, approvalwire.ClaimAnswer, syncResult, bool) {
	id := j.draft.RequestID
	var backoff syncBackoff
	var last error
	released := false
	stop := func(res syncResult) syncResult {
		if released {
			return j.notDispatched(ctx, res, approvalplan.StepFailedNotStarted, "the call ended before dispatch")
		}
		return res
	}
	for first := true; ; first = false {
		sentAt := j.now()
		if first && toW.Passed(sentAt) {
			return sentAt, approvalwire.ClaimAnswer{}, j.end(VerdictApprovalPending, "Approval request %s was approved, but the approval reached this call only after its wait ended, so it did not claim the signatures. Nothing ran, and this call will not run it. Do not resubmit; ask the user to check the signer.", id), false
		}
		if !first && (end.Passed(sentAt) || toW.Passed(sentAt)) {
			cause := "could not release signatures before this call's wait ended"
			switch {
			case last == nil:
				cause += " (its audit record is not written yet)"
			case errors.Is(last, approvalwire.ErrBusy):
				cause = "was too busy to release signatures before this call's wait ended"
			case restarting(last):
				cause = "could not be reached to release signatures before this call's wait ended"
			}
			return sentAt, approvalwire.ClaimAnswer{}, stop(j.end(VerdictApprovalPending, "Approval request %s was approved, but the signer %s. Nothing ran. Do not resubmit; ask the user to check the signer.", id, cause)), false
		}
		answer, err := j.r.Approvals.Claim(ctx, id, j.summary.PlanHash, j.token)
		released = released || maybeApplied(err)
		switch {
		case transient(err) || restarting(err):
			last = err
		case err != nil:
			return sentAt, answer, stop(j.refused(err, "claim")), false
		case answer.Status == approvalplan.ClaimSignatures:
			return sentAt, answer, syncResult{}, true
		case answer.Status == approvalplan.ClaimNotReady:
			last = nil
		case answer.Status == approvalplan.ClaimExpired:
			res := j.end(VerdictExpiredUnexecuted, "Approval request %s was approved, but its signatures expired before the signer released them (its audit record was not written in time). Nothing ran. Do not resubmit automatically: ask the user to check the signer, then submit a fresh request, which needs a new approval.", id)
			return sentAt, answer, j.notDispatched(ctx, res, approvalplan.StepExpiredUnexecuted, "signatures expired before the signer released them"), false
		case answer.Status == approvalplan.ClaimMaterializationError && answer.Reason == approvalplan.MintReasonRevoked:
			return sentAt, answer, stop(j.end(VerdictApprovalCanceled, "Approval request %s ended before it ran: a person revoked it or changed the signer's server list. Nothing ran. Do not resubmit; ask the user.", id)), false
		default:
			return sentAt, answer, stop(j.end(VerdictSignerUnreachable, "approval request %s was approved, but the signer did not release its signatures (claim answered %s %s%s); nothing ran", id, answer.Status, answer.Reason, answer.Class)), false
		}
		now := j.now()
		left := min(end.WallEnd.Sub(now.Wall), end.ElapsedEnd-now.Elapsed, toW.WallEnd.Sub(now.Wall), toW.ElapsedEnd-now.Elapsed)
		if left <= 0 {
			continue
		}
		if err := j.sleep(ctx, min(backoff.next(), left)); err != nil {
			return sentAt, answer, stop(syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w", id, err)}), false
		}
	}
}

// notDispatched ends an approved job this call runs nothing of: step 1 gets
// status, every later step not_run, and the one negative report goes out
// (E25, E26, S:1982).
func (j *syncJob) notDispatched(ctx context.Context, res syncResult, status approvalplan.StepStatus, annotation string) syncResult {
	first := approvalplan.NoOutputResult(status, annotation)
	res.class = j.report(ctx, j.reportSteps(nil, &first))
	return res
}

// reportSteps lists every step with the results it has; stopped, when set,
// is the first step without one.
func (j *syncJob) reportSteps(run []jobplan.StepExecution, stopped *approvalplan.StepResult) []approvalplan.JobStep {
	count := 1 // a transfer is one step with two legs (E28)
	if j.draft.CommandJob != nil {
		count = len(j.draft.CommandJob.Steps)
	}
	steps := make([]approvalplan.JobStep, count)
	for i := range steps {
		steps[i].Ordinal = i + 1
		switch {
		case i < len(run) && run[i].Result.Status != "":
			steps[i].Result = &run[i].Result
		case stopped != nil:
			steps[i].Result, stopped = stopped, nil
		}
	}
	return steps
}

// dispatch checks every envelope against its frozen step, runs the job
// through jobplan's runner (registry re-read, K16 pre-start guard) and
// reports what ran. A refusal before the run sends the negative report.
func (j *syncJob) dispatch(ctx context.Context, sentAt approvalplan.Now, claim approvalwire.ClaimAnswer) syncResult {
	if j.draft.Transfer != nil {
		return j.dispatchTransfer(ctx, sentAt, claim)
	}
	id := j.draft.RequestID
	refused := func(res syncResult, annotation string) syncResult {
		return j.notDispatched(ctx, res, approvalplan.StepFailedNotStarted, annotation)
	}
	windows, wires, ok := j.acceptSignatures(claim)
	if !ok {
		return refused(j.end(VerdictSignerIncompatible, "approval request %s: the signatures the signer released do not match the approved plan; nothing ran. A human checks the signer's version", id),
			"released signatures do not match the approved plan")
	}
	runner, err := jobplan.NewRunner(j.draft, j.r.Phased, j.r.Servers, j.clock, 0)
	if err == nil {
		err = runner.HoldWindowsWithCap(sentAt, windows, claim.ValidityCapSeconds)
	}
	if err != nil {
		return refused(syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w; nothing ran", id, err)}, "not dispatched")
	}
	dispatches := make([]jobplan.Dispatch, len(wires))
	for i, wire := range wires {
		if wire != "" {
			dispatches[i].WireCommand = wire
			if step := j.draft.CommandJob.Steps[i]; !isKeysetStep(step) { // a key set line is complete
				dispatches[i].WireCommand += " " + step.ExactCommand
			}
		}
		if wire != "" && j.stdin != nil {
			dispatches[i].Stdin, dispatches[i].StreamedLen = bytes.NewReader(j.stdin), int64(len(j.stdin))
		}
	}
	res, err := runner.Run(ctx, dispatches, nil)
	if err != nil {
		// Run refuses a dispatch before it starts the step.
		stopped := approvalplan.NoOutputResult(approvalplan.StepFailedNotStarted, "not dispatched")
		j.report(ctx, j.reportSteps(res.Steps, &stopped))
		return syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w", id, err)}
	}
	j.report(ctx, j.reportSteps(res.Steps, nil))
	return syncResult{summary: j.summary, run: &res}
}

// dispatchTransfer runs a transfer's one step as its two legs (design §1.2,
// §3.3) and reports it. The legs are bound to the Claim this call holds
// (claimedLegs); legs that disagree are row T1, signer_incompatible before
// any dial (Q3-O16), with the negative report a refused dispatch sends.
func (j *syncJob) dispatchTransfer(ctx context.Context, sentAt approvalplan.Now, claim approvalwire.ClaimAnswer) syncResult {
	id := j.draft.RequestID
	refused := func(res syncResult, annotation string) syncResult {
		return j.notDispatched(ctx, res, approvalplan.StepFailedNotStarted, annotation)
	}
	legs, windowEnd, err := j.claimedLegs(claim)
	if err != nil {
		field := "legs"
		if lm := (*jobplan.LegMismatch)(nil); errors.As(err, &lm) {
			field = lm.Field
		}
		return refused(j.end(VerdictSignerIncompatible, "approval request %s: transfer legs disagree — do not retry; check both servers (%s); nothing was transferred", id, field),
			"released signatures do not match the approved plan")
	}
	runCtx, cancel, wake := transferTimers(ctx)
	defer cancel()
	runner, err := jobplan.NewTransferRunner(j.draft, j.r.Phased, j.r.Servers, j.clock, wake)
	if err == nil {
		err = runner.HoldWindowsWithCap(sentAt, []time.Time{windowEnd}, claim.ValidityCapSeconds)
	}
	var step jobplan.StepExecution
	if err == nil {
		step, err = runner.Run(runCtx, legs, nil)
	}
	if err != nil {
		// Every refusal here comes before any dial.
		return refused(syncResult{summary: j.summary, err: fmt.Errorf("tools: approval request %s: %w; nothing ran", id, err)}, "not dispatched")
	}
	steps := []jobplan.StepExecution{step}
	j.report(ctx, j.reportSteps(steps, nil))
	view := approvalplan.JobView(approvalplan.R2{RequestID: id, Draft: j.draft, Steps: []approvalplan.JobStep{{Ordinal: 1, Result: &step.Result}}}, "")
	return syncResult{summary: j.summary, run: &jobplan.RunResult{Summary: view, Steps: steps}}
}

// claimTiming resolves the signature timestamp base and validates the validity
// cap for a ClaimAnswer against draft (v0.4 SLC-5, SLC-7): pickup drafts
// require a non-zero signed_at and accept an optional preset cap; legacy drafts
// refuse signed_at and any cap and use decided_at.
func claimTiming(draft approvalplan.ApprovalDraft, claim approvalwire.ClaimAnswer) (time.Time, bool) {
	if claim.DecidedAt == nil || claim.DecidedAt.IsZero() {
		return time.Time{}, false
	}
	if draft.MintAtPickup {
		if claim.SignedAt == nil || claim.SignedAt.IsZero() {
			return time.Time{}, false
		}
		if claim.ValidityCapSeconds != 0 && !slices.Contains(approvalplan.ValidityCapPresetsExec, claim.ValidityCapSeconds) {
			return time.Time{}, false
		}
		return *claim.SignedAt, true
	}
	if claim.SignedAt != nil || claim.ValidityCapSeconds != 0 {
		return time.Time{}, false
	}
	return *claim.DecidedAt, true
}

// claimedLegs accepts a transfer Claim's legs only for the request this call
// claimed (A13c N1, v0.4 SLC-7): the Summary it claimed with is its own
// request's, and the answer's decided_at is that request's decision. The legs
// and the runner then both come from this call's draft.
func (j *syncJob) claimedLegs(claim approvalwire.ClaimAnswer) (jobplan.TransferLegs, time.Time, error) {
	switch {
	case j.summary.RequestID != j.draft.RequestID:
		return jobplan.TransferLegs{}, time.Time{}, &jobplan.LegMismatch{Field: "request_id"}
	case claim.DecidedAt == nil || j.summary.DecidedAt == nil || !claim.DecidedAt.Equal(*j.summary.DecidedAt):
		return jobplan.TransferLegs{}, time.Time{}, &jobplan.LegMismatch{Field: "decided_at"}
	}
	var base time.Time
	if j.draft.MintAtPickup {
		if claim.SignedAt == nil || claim.SignedAt.IsZero() {
			return jobplan.TransferLegs{}, time.Time{}, &jobplan.LegMismatch{Field: "signed_at"}
		}
		base = *claim.SignedAt
	} else {
		if claim.SignedAt != nil {
			return jobplan.TransferLegs{}, time.Time{}, &jobplan.LegMismatch{Field: "signed_at"}
		}
		base = *claim.DecidedAt
	}
	legs, err := jobplan.VerifyTransferLegsWithCap(j.draft, base, claim.ValidityCapSeconds, claim.Signatures)
	if err != nil {
		return jobplan.TransferLegs{}, time.Time{}, err
	}
	effTTL := approvalplan.EffectiveTTL(j.draft.Transfer.SignatureTTLSeconds, claim.ValidityCapSeconds)
	// base keeps its sub-second precision, as the legacy window did (decided_at + ttl).
	return legs, base.Add(time.Duration(effTTL) * time.Second), nil
}

// transferTimers is a transfer's wake-up site (SA-1 rule 3.4, A13c D11):
// wake lets the runner end SEND when K16 can no longer pass, which it judges
// on the clock, and the deadline bounds RECV. Neither ends held authority.
func transferTimers(ctx context.Context) (context.Context, context.CancelFunc, func(time.Duration) <-chan time.Time) {
	ctx, cancel := context.WithTimeout(ctx, syncTransferBound)
	return ctx, cancel, time.After
}

// keysetTimer is a key set approval's wake-up site (SA-1 rule 3.4).
func keysetTimer(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, syncKeysetBound)
}

// isKeysetStep reports a step whose signature is the complete gate line. The
// validated draft has parsed it.
func isKeysetStep(step approvalplan.Step) bool {
	return strings.HasPrefix(step.ExactCommand, keyset.UpdateVerbPrefix)
}

// acceptSignatures matches every envelope to its frozen signed step,
// including its window (the executor's acceptSignatures precedent, v0.4 SLC-7)
// the version and context sigwire.ExpectedEnvelope gives for it (GNK-2), and
// the account a v2 envelope names.
// The gate verifies the signature itself; a key set line is verified here too
// (jobplan.AcceptKeysetLine).
func (j *syncJob) acceptSignatures(claim approvalwire.ClaimAnswer) ([]time.Time, []string, bool) {
	steps := j.draft.CommandJob.Steps
	windows, wires := make([]time.Time, len(steps)), make([]string, len(steps))
	if j.summary.RequestID != j.draft.RequestID || claim.DecidedAt == nil || j.summary.DecidedAt == nil || !claim.DecidedAt.Equal(*j.summary.DecidedAt) {
		return nil, nil, false
	}
	base, ok := claimTiming(j.draft, claim)
	if !ok {
		return nil, nil, false
	}
	at := base.Unix()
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
		effTTL := approvalplan.EffectiveTTL(step.SignatureTTLSeconds, claim.ValidityCapSeconds)
		end := at + int64(effTTL)
		if isKeysetStep(step) {
			if !jobplan.AcceptKeysetLine(step, wire, at, end) {
				return nil, nil, false
			}
			windows[i], wires[i] = time.Unix(end, 0).UTC(), wire
			continue
		}
		sig, p, err := sigwire.DecodeSigned(wire)
		if err != nil || strings.ContainsRune(wire, ' ') || len(sig) != ed25519.SignatureSize || p.Net || p.Cmd != step.ExactCommand ||
			p.Host != step.Target.TrustedHostFingerprint || p.Reveal != (step.Route == approvalplan.RouteSignedReveal) || p.TS != at || p.Exp != end {
			return nil, nil, false
		}
		// DecodeSigned refuses a v2 envelope whose kid or nonce is malformed.
		version, signingContext := sigwire.ExpectedEnvelope(step.ExactCommand, j.draft.MintAtPickup)
		if p.V != version || sigwire.Context(p.Ctx) != signingContext {
			return nil, nil, false
		}
		// It also refuses a v1 envelope that names an account.
		if version == sigwire.EnvelopeV2 && p.User != step.Target.ResolvedUser {
			return nil, nil, false
		}
		windows[i], wires[i] = time.Unix(end, 0).UTC(), wire
	}
	return windows, wires, next == len(claim.Signatures)
}

// report sends the one final report (report_sequence 1), a canonical function
// of the step results (SA-4), and returns its class. Transient answers and a
// restarting signer are resent with the same body inside syncReportBound; a
// report that is not accepted is logged, since nothing else says why the
// record stays executing (F4).
func (j *syncJob) report(ctx context.Context, steps []approvalplan.JobStep) approvalplan.JobClass {
	ctx = context.WithoutCancel(ctx)
	id := j.draft.RequestID
	final := approvalplan.JobReport(approvalplan.R2{RequestID: id, Draft: j.draft, Steps: steps})
	rep := approvalwire.Report{ReportSequence: approvalwire.ReportSequence, Steps: final.Steps, Class: final.Class,
		ExecutedOrdinals: final.ExecutedOrdinals, Partial: final.Partial, ResultDigest: final.ResultDigest}
	start := j.now()
	var backoff syncBackoff
	for {
		err := j.r.Approvals.Report(ctx, id, j.summary.PlanHash, j.token, rep)
		if err == nil {
			return final.Class
		}
		if !transient(err) && !restarting(err) || j.now().Elapsed-start.Elapsed >= syncReportBound || j.sleep(ctx, backoff.next()) != nil {
			j.r.logf("approval request %s: the final report (class %s) was not accepted: %v", id, final.Class, err)
			return final.Class
		}
	}
}
