package lifecycle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Vote accepts an authenticated local operator's card tap. The adapter checks
// the operator identity; local policy flags are authoritative here.
func (e *Engine) Vote(vote ap.CastVote) (ap.Answer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return ap.Answer{}, err
	}
	if vote.Card == nil || vote.Hosted != nil {
		return ap.Answer{}, &ap.CodeError{Code: ap.CodeInvalidRequest}
	}
	key, err := e.projections.cards.resolve(vote.Card.Handle)
	if err != nil {
		return ap.Answer{}, err
	}
	vote.Flags = ap.LocalVoteFlags
	before, err := e.load(key)
	if err != nil {
		return ap.Answer{}, err
	}
	if before != nil && before.Header.Kind == ap.KindEnrollServers && before.Header.Decision == nil && vote.Decision == ap.VoteApprove {
		// Nobody may approve what can't be carried out.
		if e.config.Servers == nil {
			return ap.Answer{}, ErrNoServerList
		}
		if _, err := e.config.Servers.List(); err != nil {
			return ap.Answer{}, err // Another tap doesn't help before somebody repairs the list.
		}
	}
	now := e.now()
	after, answer, err := e.commitLocked(key, before, vote, now, ap.Inputs{})
	if err != nil {
		return ap.Answer{}, err
	}
	if err := answerError(answer); err != nil {
		return answer, err
	}
	// Only the vote that decides carries it out, never a later tap.
	if before != nil && before.Header.Decision == nil && unsettled(after.Header) {
		answer.Enrollment, err = e.enrollLocked(key, after, vote.Operator, now)
		if err != nil {
			return ap.Answer{}, errors.Join(ErrEnrollOutcomeUnknown, err)
		}
	}
	return answer, nil
}

// AdminCancel accepts an authenticated admin's snapshot-bound cancellation.
// The handle identifies a record across principals without a bare request ID.
func (e *Engine) AdminCancel(handle string, cancel ap.AdminCancel) (ap.Answer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return ap.Answer{}, err
	}
	key, err := e.projections.handles.resolve(handle)
	if err != nil {
		return ap.Answer{}, err
	}
	return e.mutateLocked(key, cancel)
}

// Report acknowledges a final report only after its commit is confirmed.
func (e *Engine) Report(principal, requestID string, report ap.Report) (ap.Answer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.mutateLocked(ap.RecordKey(principal, requestID), report)
}

// CancelAsk takes an agent's request back for whoever holds its ticket. The
// state says what that still changed.
func (e *Engine) CancelAsk(principal, requestID string, cancel ap.CancelAsk) (ap.AskState, ap.Answer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := ap.RecordKey(principal, requestID)
	before, err := e.load(key)
	if err != nil {
		return ap.AskState{}, ap.Answer{}, err
	}
	now := e.now()
	after, answer, err := e.commitLocked(key, before, cancel, now, ap.Inputs{})
	if err != nil {
		return ap.AskState{}, ap.Answer{}, err
	}
	if err := answerError(answer); err != nil {
		return ap.AskState{}, answer, err
	}
	return ap.AskStateOf(after, now), answer, nil
}

func (e *Engine) mutateLocked(key string, command ap.Command) (ap.Answer, error) {
	if err := e.availabilityLocked(); err != nil {
		return ap.Answer{}, err
	}
	before, err := e.load(key)
	if err != nil {
		return ap.Answer{}, err
	}
	_, answer, err := e.commitLocked(key, before, command, e.now(), ap.Inputs{})
	if err != nil {
		return ap.Answer{}, err
	}
	return answer, answerError(answer)
}

// Revoke is alias-global de-escalation. Each live grant is a separate commit;
// retrying after a store failure safely finishes any remaining grants.
// The answer never discloses which principals held a grant.
func (e *Engine) Revoke(alias string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return err
	}
	keys := make([]string, 0, len(e.projections.grants))
	for key := range e.projections.grants {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		before, err := e.load(key)
		if err != nil {
			return err
		}
		if before == nil {
			return keyError()
		}
		if before.Header.GrantAlias != alias {
			continue
		}
		_, answer, err := e.commitLocked(key, before, ap.Revoke{}, e.now(), ap.Inputs{})
		if err != nil {
			return err
		}
		if err := answerError(answer); err != nil {
			return err
		}
	}
	return nil
}

// RevokeEffect distinguishes whether a successful revoke prevented any signing
// or erased the signer's copy of signatures already handed out (v0.4 §6).
type RevokeEffect string

const (
	RevokeEffectNothingSigned    RevokeEffect = "nothing_signed"
	RevokeEffectSignerCopyErased RevokeEffect = "signer_copy_erased"
)

// RevokeResult reports the committed outcome of Engine.RevokeRecord or a
// revoke-snapshot tap (v0.4 §3.4, §6).
type RevokeResult struct {
	Handle    string
	Kind      ap.Kind
	Revoked   bool
	NotLive   bool
	Effect    RevokeEffect
	SignedAt  time.Time
	ExpiresAt time.Time
	At        time.Time
}

// RevokeRecord ends one live grant or approved execution-applicable record
// identified by a 16-char record handle or unambiguous request_id (v0.4 §3.4).
func (e *Engine) RevokeRecord(handle, by string) (RevokeResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return RevokeResult{}, err
	}
	if by != "" && !ap.ValidOperatorID(by) {
		return RevokeResult{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "by", Msg: "is not an operator ID"}
	}
	key, err := e.resolveAdminLocked(handle)
	if err != nil {
		return RevokeResult{}, err
	}
	return e.revokeKeyLocked(key, by)
}

func (e *Engine) revokeKey(key, by string) (RevokeResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.revokeKeyLocked(key, by)
}

func (e *Engine) revokeKeyLocked(key, by string) (RevokeResult, error) {
	if err := e.availabilityLocked(); err != nil {
		return RevokeResult{}, err
	}
	if by != "" && !ap.ValidOperatorID(by) {
		return RevokeResult{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "by", Msg: "is not an operator ID"}
	}
	before, err := e.load(key)
	if err != nil {
		return RevokeResult{}, err
	}
	if before == nil {
		return RevokeResult{}, &ap.CodeError{Code: ap.CodeNotFound}
	}
	now := e.now()
	after, answer, err := e.commitLocked(key, before, ap.Revoke{By: by}, now, ap.Inputs{})
	if err != nil {
		return RevokeResult{}, err
	}
	if err := answerError(answer); err != nil {
		return RevokeResult{}, err
	}
	res := RevokeResult{Handle: ap.RecordHandle(key), Kind: before.Header.Kind, At: now.Wall}
	if answer.Reason == "not_live" {
		res.NotLive = true
		return res, nil
	}
	res.Revoked = true
	if after.Header.Kind.ExecutionApplicable() && after.Header.Mint != nil && after.Header.Mint.State == ap.MintSignatures {
		res.Effect = RevokeEffectSignerCopyErased
		if after.Header.PickupSeconds > 0 && after.Header.Mint.At != nil {
			res.SignedAt = *after.Header.Mint.At
		} else if after.Header.Decision != nil {
			res.SignedAt = after.Header.Decision.DecidedAt
		}
		if last, ok := ap.LastEnd(after); ok {
			res.ExpiresAt = last
		}
	} else {
		res.Effect = RevokeEffectNothingSigned
	}
	return res, nil
}

// StaleEnrollmentError carries the digests observed at the custody boundary.
// An unavailable enrollment has an empty digest; later reads must not replace this evidence.
type StaleEnrollmentError struct {
	Digests ap.XferDigests
}

func (*StaleEnrollmentError) Error() string { return ap.MintReasonStaleTransferKey }

// Claim is the only operation returning signatures. Every impure input and the
// mint itself are resolved under the single writer lock, after Apply's guards.
func (e *Engine) Claim(ctx context.Context, principal, requestID string, claim ap.Claim) (ap.Answer, error) {
	e.mu.Lock()
	key := ap.RecordKey(principal, requestID)
	answer, err := e.claimLocked(ctx, principal, key, claim)
	if err != nil || answer.Claim != ap.ClaimNotReady {
		e.mu.Unlock()
		return answer, err
	}
	rec, err := e.load(key)
	if err != nil || rec == nil || rec.Header.Decision == nil {
		e.mu.Unlock()
		return answer, err
	}
	waiter := e.flushWaiters[key]
	if waiter == nil {
		waiter = &flushWaiter{ready: make(chan struct{})}
		e.flushWaiters[key] = waiter
	}
	e.waitJoined.Add(1)
	defer e.waitJoined.Done()
	waiter.users++
	e.mu.Unlock()
	timer := newClaimFlushTimer()
	defer timer.Stop()
	select {
	case <-e.effectContext.Done():
	case <-ctx.Done():
	case <-waiter.ready:
	case <-timer.C:
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	waiter.users--
	if waiter.users == 0 && e.flushWaiters[key] == waiter {
		delete(e.flushWaiters, key)
	}
	if err := e.availabilityLocked(); err != nil {
		return ap.Answer{}, err
	}
	if err := ctx.Err(); err != nil {
		return ap.Answer{}, err
	}
	return e.claimLocked(ctx, principal, key, claim)
}

// claimableLocked ends a record that the server list no longer allows, before
// the claim can answer from it: a repeat claim hands out stored signatures. It
// returns the record to claim.
func (e *Engine) claimableLocked(key string, rec *ap.R1, now ap.Now) (*ap.R1, error) {
	if !e.checksServers(rec) {
		return rec, nil
	}
	holds, err := e.serverHolds(rec)
	if err != nil {
		return nil, err
	}
	if holds {
		return rec, nil
	}
	return e.endLocked(key, rec, now)
}

func (e *Engine) claimLocked(ctx context.Context, principal, key string, claim ap.Claim) (ap.Answer, error) {
	if err := e.availabilityLocked(); err != nil {
		return ap.Answer{}, err
	}
	before, err := e.load(key)
	if err != nil {
		return ap.Answer{}, err
	}
	now := e.now()
	in := ap.Inputs{}
	before, err = e.claimableLocked(key, before, now)
	if err != nil {
		return ap.Answer{}, err
	}
	_, answer, err := e.commitLocked(key, before, claim, now, in)
	if err != nil {
		return ap.Answer{}, err
	}
	if !answer.MintRequired {
		return answer, answerError(answer)
	}

	// Resolve the deciding grant, never a different grant that now covers the plan.
	if id, ok := strings.CutPrefix(before.Header.Decision.DecidedBy, ap.GrantDecidedPrefix); ok {
		e.expireGrantsLocked(now)
		grantKey := ap.RecordKey(principal, id)
		grant, err := e.load(grantKey)
		if err != nil {
			return ap.Answer{}, err
		}
		in.Grant = &ap.GrantRef{}
		if grant != nil {
			// The sweep may not have reached a grant that no longer holds.
			holds, err := e.serverHolds(grant)
			if err != nil {
				return ap.Answer{}, err
			}
			in.Grant.Record = *grant
			in.Grant.Live = holds && e.projections.grants[grantKey] != nil
		}
	}
	if before.Payload.Plan.Transfer != nil {
		if e.config.XferDigests == nil {
			return ap.Answer{}, &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
		}
		digests, err := e.config.XferDigests.Current(ctx, before.Payload.Plan)
		if err != nil {
			var stale *StaleEnrollmentError
			if !errors.As(err, &stale) || stale == nil {
				return ap.Answer{}, err
			}
			digests = stale.Digests
		}
		in.XferDigests = &digests
	}
	// Re-evaluate resolved authorization before calling the signer.
	_, answer, err = e.commitLocked(key, before, claim, now, in)
	if err != nil {
		return ap.Answer{}, err
	}
	if !answer.MintRequired {
		return answer, answerError(answer)
	}
	if e.config.Minter == nil || answer.MintSpec == nil {
		return ap.Answer{}, &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	}
	spec := *answer.MintSpec
	in.MintSpec = &spec
	in.Minted, err = e.config.Minter.Mint(ctx, before.Payload.Plan, ap.MintSpec{At: spec.At, TTLs: slices.Clone(spec.TTLs)})
	in.MintFailed = err != nil
	var stale *StaleEnrollmentError
	if errors.As(err, &stale) && before.Payload.Plan.Transfer != nil {
		in.XferDigests = &stale.Digests
	}
	if in.Minted == nil && !in.MintFailed {
		in.Minted = []string{}
	}
	_, answer, err = e.commitLocked(key, before, claim, now, in)
	if err != nil {
		return ap.Answer{}, err
	}
	return answer, answerError(answer)
}
