//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/internal/faultpoint"
	"github.com/karthikeyan5/sshgate/internal/securestate"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// CommandSigner is the command actor's approval plane. Signature bytes are
// held only by the actor and are never passed to the job store.
type CommandSigner interface {
	SubmitSigner
	Claim(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error)
	Report(context.Context, string, string, [32]byte, approvalwire.Report) error
}

// StartCommandJobs enables recovery and execution of all admitted job kinds
// (command, admin, and transfer drafts), wired by cmd/sshgate-executor.
func (s *Service) StartCommandJobs(signer CommandSigner, ssh jobplan.PhasedRunner) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if signer == nil || ssh == nil || s.stopping || s.commandSigner != nil || len(s.submissions) != 0 {
		return errors.New("executor: cannot start command workers")
	}
	if err := s.retainLocked(0); err != nil {
		return err
	}
	files, err := s.store.List()
	if err != nil {
		return err
	}
	var jobs []ap.R2
	for _, file := range files {
		if file.Quarantined {
			continue
		}
		job, err := s.store.LoadFacts(file.RequestID)
		if err != nil {
			return err
		}
		jobs = append(jobs, job)
	}
	s.commandSigner, s.commandSSH = signer, ssh
	s.actorGroup.Add(1)
	go s.retentionLoop()
	for _, job := range jobs {
		s.projectJobLocked(job)
	}
	return nil
}

func executable(job ap.R2) bool {
	if job.Draft.Transfer != nil {
		return true
	}
	if job.Draft.CommandJob == nil || len(job.Draft.CommandJob.Steps) == 0 {
		return false
	}
	for _, step := range job.Draft.CommandJob.Steps {
		if !step.Route.Valid() {
			return false
		}
	}
	return true
}

func isAdminUpdate(s ap.Step) bool {
	return s.Route == ap.RouteSignedAdmin && strings.HasPrefix(s.ExactCommand, ap.AdminVerbPrefix+"UPDATE ")
}

// holdStepWithoutDispatch holds any RouteSignedAdmin verb outside the wired
// allowlist (SSHGATE_REVOKE and SSHGATE_UPDATE, matching jobplan.stepKind).
func holdStepWithoutDispatch(s ap.Step) bool {
	return s.Route == ap.RouteSignedAdmin && s.ExactCommand != ap.AdminVerbPrefix+"REVOKE" && !isAdminUpdate(s)
}

// holdWithoutDispatch holds any command step outside the wired admin allowlist
// without starting SSH execution; the actor re-evaluates JobNext on wakes
// until K16 ends it expired_unexecuted.
func holdWithoutDispatch(job ap.R2, step int) bool {
	if job.Draft.Transfer != nil {
		return false
	}
	if job.Draft.CommandJob == nil || step < 1 || step > len(job.Draft.CommandJob.Steps) {
		return true
	}
	return holdStepWithoutDispatch(job.Draft.CommandJob.Steps[step-1])
}

// holdClaimWithoutDispatch reports whether a claimed job must be held without
// creating a runner, holding runner windows, or retaining wire signatures.
func holdClaimWithoutDispatch(job ap.R2) bool {
	if job.Draft.Transfer != nil {
		return false
	}
	if job.Draft.CommandJob == nil || len(job.Draft.CommandJob.Steps) == 0 {
		return true
	}
	for _, s := range job.Draft.CommandJob.Steps {
		if holdStepWithoutDispatch(s) {
			return true
		}
	}
	return false
}

type commandActor struct {
	service        *Service
	id             string
	memory         ap.JobMemory
	runner         *jobplan.Runner
	transferRunner *jobplan.TransferRunner
	signatures     map[int]string
	transferLegs   *jobplan.TransferLegs
	journalErr     error
	reconcile      bool
	job            *ap.R2
}

func (a *commandActor) releaseAuthority() {
	clear(a.signatures)
	a.transferLegs = nil
	clear(a.memory.Held)
}

func (a *commandActor) closeRunners() {
	if a.runner != nil {
		a.runner.Close()
	}
	if a.transferRunner != nil {
		a.transferRunner.Close()
	}
	a.releaseAuthority()
}

// Caller holds mu. Actor lifetime is separate from the coalesced nudge flag.
func (s *Service) startCommandActorLocked(id string, flag chan struct{}) {
	if s.commandSigner == nil || s.actors[id] != nil {
		return
	}
	actor := &commandActor{service: s, id: id}
	s.actors[id] = actor
	s.actorGroup.Add(1)
	go func() {
		defer s.actorGroup.Done()
		defer actor.closeRunners()
		backoff := 250 * time.Millisecond
		for {
			select {
			case <-s.effects.Done():
				return
			case <-flag:
			}
			for {
				select {
				case <-flag:
				default:
				}
				progress, done, err := actor.next()
				if err != nil {
					if s.effects.Err() == nil {
						s.reportFatal(err)
					}
					return
				}
				if done {
					s.mu.Lock()
					delete(s.actors, id)
					if s.deliveries[id] {
						s.nudgeLocked(id)
					}
					s.mu.Unlock()
					return
				}
				if progress {
					backoff = 250 * time.Millisecond
					continue
				}
				// A signer change can shorten an otherwise idle retry.
				if !commandWake(s.effects, flag, backoff) {
					return
				}
				backoff = min(2*time.Second, backoff*2)
			}
		}
	}()
}

func (a *commandActor) next() (bool, bool, error) {
	s := a.service
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return false, true, nil
	}
	var err error
	if a.job == nil {
		var loaded ap.R2
		loaded, err = s.store.Load(a.id)
		if err == nil {
			a.job = &loaded
		}
	}
	var job ap.R2
	if a.job != nil {
		job = *a.job
	}
	a.memory.Delivered = s.deliveries[a.id]
	s.mu.Unlock()
	if err != nil {
		return false, false, err
	}
	if !executable(job) {
		return false, true, nil
	}
	if ap.JobView(job, s.epoch).State == ap.JobFinal {
		a.closeRunners()
	}
	action := ap.JobNext(job, ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}, s.epoch, a.memory)
	if action.Kind == ap.JobActSubmit && a.reconcile {
		action.Kind = ap.JobActObserve
	}
	switch action.Kind {
	case ap.JobActNone:
		return false, ap.JobView(job, s.epoch).State == ap.JobFinal, nil
	case ap.JobActCommit:
		err = a.commit(action.Commit)
	case ap.JobActCheck:
		var cmd ap.JobCommand
		cmd, a.memory = ap.JobOnCheck(a.memory, action.Step, a.checkTargets(job, action.Step))
		if cmd != nil {
			err = a.commit(cmd)
		}
	case ap.JobActDispatch:
		if holdWithoutDispatch(job, action.Step) {
			return false, false, nil
		}
		err = a.dispatch(job, action)
	default:
		return a.call(job, action)
	}
	return true, false, err
}

func (a *commandActor) checkTargets(job ap.R2, step int) bool {
	if t := job.Draft.Transfer; t != nil {
		return a.checkEndpoint(t.Source.Target.ServerAlias, t.Source.RegistryEntryDigest) &&
			a.checkEndpoint(t.Destination.Target.ServerAlias, t.Destination.RegistryEntryDigest)
	}
	if job.Draft.CommandJob == nil || step < 1 || step > len(job.Draft.CommandJob.Steps) {
		return false
	}
	s := job.Draft.CommandJob.Steps[step-1]
	return a.checkEndpoint(s.Target.ServerAlias, s.RegistryEntryDigest)
}

func (a *commandActor) checkEndpoint(alias, wantDigest string) bool {
	return a.checkEndpointDetail(alias, wantDigest) == ""
}

func (a *commandActor) checkEndpointDetail(alias, wantDigest string) string {
	target, digest, err := a.service.servers.ReadCurrent(alias)
	switch {
	case err != nil && err.Error() == "registry unreadable":
		return "registry unreadable"
	case err != nil || ap.ValidateRouteSnapshot(target) != nil || digest != wantDigest || target.Digest() != digest:
		return "target changed before dispatch"
	}
	return ""
}

func (a *commandActor) call(job ap.R2, action ap.JobAction) (bool, bool, error) {
	s := a.service
	ctx, cancel := commandCallContext(s.effects)
	defer cancel()
	answer := ap.SignerAnswer{SentAt: ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}}
	var err error
	var claim approvalwire.ClaimAnswer
	var notification ap.NotificationStatus
	switch action.Kind {
	case ap.JobActSubmit, ap.JobActObserve:
		var summary ap.Summary
		if action.Kind == ap.JobActSubmit {
			faultpoint.Exit("executor.before-submit")
			summary, err = s.commandSigner.Submit(ctx, job.Draft)
		} else {
			summary, err = s.commandSigner.Get(ctx, job.RequestID)
		}
		answer.Decision, answer.PlanHash = summary.ApprovalStatus, summary.PlanHash
		if err == nil && summary.RequestID == job.RequestID && summary.NotificationStatus.Valid() {
			notification = summary.NotificationStatus
		}
		if err == nil && summary.RequestID != job.RequestID {
			answer.Code = ap.CodeSignerIncompatible
		}
	case ap.JobActClaim, ap.JobActReport:
		raw, decodeErr := hex.DecodeString(job.ClaimToken)
		if decodeErr != nil || len(raw) != 32 {
			return false, false, ErrReportAuthLost
		}
		var token [32]byte
		copy(token[:], raw)
		if action.Kind == ap.JobActClaim {
			faultpoint.Exit("executor.before-claim")
			claim, err = s.commandSigner.Claim(ctx, job.RequestID, job.SignerAck, token)
			answer.Claim, answer.Class = claim.Status, claim.Class
			if claim.Status == ap.ClaimMaterializationError && claim.Reason == ap.MintReasonRevoked {
				// Only an approval that nobody claimed answers this, so nothing ran.
				answer.Claim = ap.ClaimCanceled
			}
			if err == nil && claim.Status == ap.ClaimSignatures {
				if !a.acceptSignatures(job, claim, &answer) {
					answer.Code = ap.CodeSignerIncompatible
				}
			}
		} else {
			r := action.Report
			err = s.commandSigner.Report(ctx, job.RequestID, job.SignerAck, token, approvalwire.Report{ReportSequence: approvalwire.ReportSequence, Steps: r.Steps, Class: r.Class, ExecutedOrdinals: r.ExecutedOrdinals, Partial: r.Partial, ResultDigest: r.ResultDigest})
		}
	}
	if s.effects.Err() != nil {
		return false, true, nil
	}
	if err != nil {
		var wire *approvalwire.WireError
		if errors.Is(err, approvalwire.ErrSignerIncompatible) {
			answer.Code = ap.CodeSignerIncompatible
		} else if errors.As(err, &wire) {
			answer.Code = wire.Code
		} else {
			answer.Lost = true
		}
	}
	reconciled := action.Kind == ap.JobActObserve && job.SignerAck == ""
	if reconciled && answer.Code == ap.CodeNotFound && !answer.Lost {
		a.reconcile = false
		return false, false, nil
	}
	if action.Kind == ap.JobActSubmit && answer.Lost {
		a.reconcile = true
	}
	if reconciled && answer.Code == "" && !answer.Lost {
		action.Kind = ap.JobActSubmit
		a.reconcile = false
	}
	command, mem := ap.JobOnAnswer(job, a.memory, action, answer)
	a.memory = mem
	if command != nil {
		if err := a.commit(command); err != nil {
			return false, false, err
		}
		if action.Kind == ap.JobActSubmit && answer.Code == "" && !answer.Lost {
			job.SignerAck = answer.PlanHash
			observation, memory := ap.JobOnAnswer(job, a.memory, ap.JobAction{Kind: ap.JobActObserve}, answer)
			a.memory = memory
			if observation != nil {
				if err := a.commit(observation); err != nil {
					return false, false, err
				}
			}
		}
		a.publishNotification(notification)
		return true, false, nil
	}
	a.publishNotification(notification)
	if action.Kind == ap.JobActClaim && answer.Code == "" && !answer.Lost && answer.Claim == ap.ClaimSignatures {
		if holdClaimWithoutDispatch(job) {
			a.releaseAuthority()
			if s.onClaimSettled != nil {
				s.onClaimSettled(a.id, a.runner != nil, len(a.signatures))
			}
			return true, false, nil
		}
		if job.Draft.Transfer != nil {
			if err := a.ensureTransferRunner(job); err != nil {
				a.releaseAuthority()
				return false, false, err
			}
			if err := a.transferRunner.HoldWindowsWithCap(answer.SentAt, answer.Windows, answer.ValidityCap); err != nil {
				a.closeRunners()
				return false, false, err
			}
		} else {
			if err := a.ensureRunner(job); err != nil {
				a.releaseAuthority()
				return false, false, err
			}
			if err := a.runner.HoldWindowsWithCap(answer.SentAt, answer.Windows, answer.ValidityCap); err != nil {
				a.closeRunners()
				return false, false, err
			}
		}
		if s.onClaimSettled != nil {
			s.onClaimSettled(a.id, a.runner != nil, len(a.signatures))
		}
		return true, false, nil
	}
	return action.Kind == ap.JobActObserve && answer.Code == "" && !answer.Lost && answer.Decision == ap.ApprovalApproved, false, nil
}

// Match every envelope to its frozen step, including its authority window, the
// version and context sigwire.ExpectedEnvelope gives for it (v0.4 GNK-2), and
// the account a v2 envelope names.
// The remote gate owns cryptographic verification.
func (a *commandActor) acceptSignatures(job ap.R2, claim approvalwire.ClaimAnswer, answer *ap.SignerAnswer) bool {
	if claim.DecidedAt == nil || claim.DecidedAt.IsZero() {
		return false
	}
	var base time.Time
	if job.Draft.MintAtPickup {
		if claim.SignedAt == nil || claim.SignedAt.IsZero() {
			return false
		}
		if claim.ValidityCapSeconds != 0 && !slices.Contains(ap.ValidityCapPresetsExec, claim.ValidityCapSeconds) {
			return false
		}
		base = *claim.SignedAt
	} else {
		if claim.SignedAt != nil || claim.ValidityCapSeconds != 0 {
			return false
		}
		base = *claim.DecidedAt
	}
	answer.DecidedAt = *claim.DecidedAt
	answer.ValidityCap = claim.ValidityCapSeconds
	answer.Windows = make([]time.Time, len(job.Steps))
	if job.Draft.Transfer != nil {
		if len(job.Steps) != 1 {
			return false
		}
		legs, err := jobplan.VerifyTransferLegsWithCap(job.Draft, base, claim.ValidityCapSeconds, claim.Signatures)
		if err != nil {
			a.transferLegs = nil
			return false
		}
		effTTL := ap.EffectiveTTL(job.Draft.Transfer.SignatureTTLSeconds, claim.ValidityCapSeconds)
		answer.Windows[0] = time.Unix(base.Unix()+int64(effTTL), 0).UTC()
		clear(a.signatures)
		a.transferLegs = &legs
		return true
	}
	if job.Draft.CommandJob == nil {
		return false
	}
	signatures := make(map[int]string)
	i := 0
	for _, step := range job.Draft.CommandJob.Steps {
		if !step.Route.Signed() {
			continue
		}
		if i >= len(claim.Signatures) {
			return false
		}
		wire := claim.Signatures[i]
		signature, payload, err := sigwire.DecodeSigned(wire)
		effTTL := ap.EffectiveTTL(step.SignatureTTLSeconds, claim.ValidityCapSeconds)
		end := time.Unix(base.Unix()+int64(effTTL), 0).UTC()
		if err != nil || len(signature) != 64 || payload.Net || payload.Cmd != step.ExactCommand || payload.Host != step.Target.TrustedHostFingerprint || payload.Reveal != (step.Route == ap.RouteSignedReveal) || payload.TS != base.Unix() || payload.Exp != end.Unix() {
			return false
		}
		// DecodeSigned refuses a v2 envelope whose kid or nonce is malformed.
		version, signingContext := sigwire.ExpectedEnvelope(step.ExactCommand, job.Draft.MintAtPickup)
		if payload.V != version || sigwire.Context(payload.Ctx) != signingContext {
			return false
		}
		// It also refuses a v1 envelope that names an account.
		if version == sigwire.EnvelopeV2 && payload.User != step.Target.ResolvedUser {
			return false
		}
		signatures[step.Ordinal] = wire
		answer.Windows[step.Ordinal-1] = end
		i++
	}
	if i != len(claim.Signatures) {
		return false
	}
	clear(a.signatures)
	a.signatures = signatures
	return true
}

func (a *commandActor) ensureRunner(job ap.R2) error {
	if a.runner != nil {
		return nil
	}
	if job.Draft.CommandJob == nil {
		return errors.New("executor: command runner requires command job")
	}
	var retained int64
	for _, step := range job.Steps {
		if step.Result != nil {
			retained += int64(len(step.Result.Stdout) + len(step.Result.Stderr))
		}
	}
	var err error
	a.runner, err = jobplan.NewRunner(job.Draft, a, a.service.servers, a.service.clock, retained)
	if err != nil {
		return err
	}
	a.runner.SetOnRelease(a.releaseAuthority)
	return nil
}

func (a *commandActor) ensureTransferRunner(job ap.R2) error {
	if a.transferRunner != nil {
		return nil
	}
	if job.Draft.Transfer == nil {
		return errors.New("executor: transfer runner requires transfer job")
	}
	_, _, wake := transferTimers(nil)
	if a.service.transferWake != nil {
		wake = a.service.transferWake
	}
	var err error
	a.transferRunner, err = jobplan.NewTransferRunner(job.Draft, a, a.service.servers, a.service.clock, wake)
	if err != nil {
		return err
	}
	a.transferRunner.OnRelease = a.releaseAuthority
	return nil
}

func (a *commandActor) dispatch(job ap.R2, action ap.JobAction) error {
	a.journalErr = nil
	if job.Draft.Transfer != nil {
		return a.dispatchTransfer(job)
	}
	if err := a.ensureRunner(job); err != nil {
		return err
	}
	step := job.Draft.CommandJob.Steps[action.Step-1]
	dispatch := jobplan.Dispatch{WireCommand: a.signatures[action.Step]}
	if isAdminUpdate(step) {
		release, ok := a.service.acquireLargeBuffer(a.service.effects)
		if !ok {
			return nil
		}
		defer release()
		abortPreDispatch := func(status ap.StepStatus, annotation string) error {
			a.runner.Close()
			a.releaseAuthority()
			return a.AfterStep(action.Step, ap.NoOutputResult(status, annotation))
		}
		// Never fall through to RunStep with empty Stdin on a failed pre-read check:
		// re-checking in RunStep could see a transient state clear and dispatch
		// SSHGATE_UPDATE with 0-byte stdin, bypassing U7.
		if detail := a.checkEndpointDetail(step.Target.ServerAlias, step.RegistryEntryDigest); detail != "" {
			return abortPreDispatch(ap.StepStaleTarget, detail)
		}
		now := ap.Now{Wall: a.service.clock.Wall(), Elapsed: a.service.clock.Elapsed()}
		held, hasHeld := a.memory.Held[action.Step]
		if !hasHeld || !held.PassesK16(now) {
			return abortPreDispatch(ap.StepExpiredUnexecuted, "signature window closed before dispatch")
		}
		approvedHash, hasPrefix := strings.CutPrefix(step.ExactCommand, ap.AdminVerbPrefix+"UPDATE ")
		body, readErr := readStagedGate(a.service.stagedGatePath)
		var sum [32]byte
		if readErr == nil {
			sum = sha256.Sum256(body)
		}
		if readErr != nil || !hasPrefix || hex.EncodeToString(sum[:]) != approvedHash {
			// Row U7: staged gate binary changed, empty, oversized, or unreadable
			// since admission. Drop authority and commit failed_not_started with
			// no marker and zero SSH traffic.
			return abortPreDispatch(ap.StepFailedNotStarted, jobplan.AnnUpdateStagedChanged)
		}
		dispatch.Stdin = bytes.NewReader(body)
		dispatch.StreamedLen = int64(len(body))
	}
	_, err := a.runner.RunStep(a.service.effects, action.Step, dispatch, len(ap.JobView(job, a.service.epoch).ExecutedOrdinals) > 0, a)
	if err != nil {
		a.runner.Close()
		a.releaseAuthority()
	}
	if a.journalErr != nil {
		return a.journalErr
	}
	return err
}

func (a *commandActor) dispatchTransfer(job ap.R2) error {
	release, ok := a.service.acquireLargeBuffer(a.service.effects)
	if !ok {
		return nil
	}
	defer release()
	if err := a.ensureTransferRunner(job); err != nil {
		a.releaseAuthority()
		return err
	}
	if a.transferLegs == nil {
		a.transferRunner.Close()
		a.releaseAuthority()
		return errors.New("executor: missing transfer legs")
	}
	legs := *a.transferLegs
	runCtx, cancel, _ := transferTimers(a.service.effects)
	defer cancel()
	_, err := a.transferRunner.Run(runCtx, legs, a)
	if err != nil {
		a.transferRunner.Close()
		a.releaseAuthority()
	}
	if a.journalErr != nil {
		return a.journalErr
	}
	return err
}

func (a *commandActor) BeforeStep(ordinal int) error {
	a.journalErr = a.commit(ap.MarkStep{Ordinal: ordinal})
	return a.journalErr
}

// AfterStep makes the result's bodies durable outside every executor lock,
// then commits the result that names them. Only a definite refusal (a size
// refusal, or ENOSPC or EDQUOT before a body's rename) retries the result
// without bodies; any other error is fatal and the step reads indeterminate.
func (a *commandActor) AfterStep(ordinal int, result ap.StepResult) error {
	s := a.service
	s.mu.Lock()
	stopping, job := s.stopping, a.job
	s.mu.Unlock()
	var err error
	switch {
	case stopping:
		err = refusal("executor_unavailable")
	case job == nil:
		err = errors.New("executor: no committed record to stage against")
	default:
		err = s.store.StageBodies(*job, ordinal, result)
	}
	refused := isDiskRefusal(err)
	if err == nil {
		err = a.commit(ap.RecordResult{Ordinal: ordinal, Result: result})
	}
	var code *ap.CodeError
	if refused || errors.Is(err, securestate.ErrTooLarge) || errors.As(err, &code) && code.Code == ap.CodeRequestTooLarge {
		result.Stdout, result.Stderr = nil, nil
		result.BodiesUnstorable = true
		err = a.commit(ap.RecordResult{Ordinal: ordinal, Result: result})
	}
	a.journalErr = err
	return err
}

func (a *commandActor) commit(command ap.JobCommand) error {
	s := a.service
	stage := s.commitStage
	for {
		snap, err := s.store.snapshotForTransition(a.id)
		if err != nil {
			return err
		}
		job, verified, err := snap.load()
		if err != nil {
			return err
		}
		if stage != nil {
			stage(a.id, "loaded", nil)
		}
		now := ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}
		next, answer := ap.ApplyJobVerified(job, command, now, s.epoch, verified)
		if answer.Refused != "" || answer.AlreadyMarked {
			if gen, ok := s.store.currentGen(a.id); ok && gen != snap.entry.gen {
				continue
			}
			return errors.New("executor: job transition refused")
		}
		if !answer.Changed {
			if gen, ok := s.store.currentGen(a.id); ok && gen != snap.entry.gen {
				continue
			}
			return nil
		}
		if stage != nil {
			stage(a.id, "applied", nil)
		}
		prepared, err := prepareCommitFromSnapshot(snap, next, verified)
		if err != nil {
			if gen, ok := s.store.currentGen(a.id); ok && gen != snap.entry.gen {
				continue
			}
			return err
		}
		if stage != nil {
			stage(a.id, "encoded", nil)
		}
		s.mu.Lock()
		if stage != nil {
			stage(a.id, "locked", nil)
		}
		if s.stopping {
			s.mu.Unlock()
			return refusal("executor_unavailable")
		}
		if gen, ok := s.store.currentGen(a.id); !ok || gen != snap.entry.gen {
			s.mu.Unlock()
			if !ok {
				if _, snapErr := s.store.snapshotForTransition(a.id); snapErr != nil {
					return snapErr
				}
			}
			continue
		}
		// Process fault cuts (README "Fault cutpoints"); no-ops in release builds.
		switch command.(type) {
		case ap.SignerAck:
			faultpoint.Exit("executor.before-ack")
		case ap.RecordResult:
			faultpoint.Exit("executor.before-result")
		case ap.SettleReport:
			faultpoint.Exit("executor.before-report-result")
		}
		committed, err := s.store.commitPrepared(prepared)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		if !committed {
			s.mu.Unlock()
			continue
		}
		switch command.(type) {
		case ap.MarkDelivered:
			delete(s.deliveries, a.id)
		case ap.MarkStep:
			faultpoint.Exit("executor.after-marker")
		case ap.RecordResult:
			faultpoint.Exit("executor.after-result")
		}
		s.jobCommittedLocked(next)
		if stage != nil {
			stage(a.id, "done", &next)
		}
		s.mu.Unlock()
		return nil
	}
}

// RunPhasedTo forwards to the configured SSH transport, checking ctx before
// the runner's pre-Start guard (which releases held authority via OnRelease on
// the final signed Start or on K16 refusal).
func (a *commandActor) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, stdout, stderr io.Writer) (int, error) {
	preStart := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if guard != nil {
			return guard()
		}
		return nil
	}
	if faultpoint.Error("executor.during-step", errDuringStep) != nil {
		stdout = duringStepWriter{stdout}
	}
	return a.service.commandSSH.RunPhasedTo(ctx, host, user, port, wire, stdin, preStart, stdout, stderr)
}

var errDuringStep = errors.New("executor: during-step cut")

// duringStepWriter kills the process at the step's first output byte, after
// Start. Release builds never construct it.
type duringStepWriter struct{ io.Writer }

func (w duringStepWriter) Write(p []byte) (int, error) {
	faultpoint.Exit("executor.during-step")
	return w.Writer.Write(p)
}

// Delivery is queued only after the response write succeeds; Await itself
// remains a read. JobNext commits the timestamp independently of the caller.
func (s *Service) delivered(ids []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || s.commandSigner == nil {
		return
	}
	for _, id := range ids {
		job, err := s.store.LoadFacts(id)
		if errors.Is(err, securestate.ErrNotFound) {
			continue
		}
		if err != nil {
			s.reportFatal(err)
			continue
		}
		if !executable(job) || job.FirstDeliveredAt != nil {
			continue
		}
		s.deliveries[id] = true
		s.nudgeLocked(id)
	}
}

// transferRunBound bounds RECV after SEND completes; SEND is bounded by its
// held K16 window through TransferRunner's wake channel.
const transferRunBound = 2 * ap.MaxTransferTTLSeconds * time.Second

// Timers schedule effects; they never judge an authority window.
func commandCallContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, SubmitNotificationTimeout)
}

func transferTimers(ctx context.Context) (context.Context, context.CancelFunc, func(time.Duration) <-chan time.Time) {
	if ctx == nil {
		return nil, nil, time.After
	}
	ctx, cancel := context.WithTimeout(ctx, transferRunBound)
	return ctx, cancel, time.After
}

func (a *commandActor) publishNotification(status ap.NotificationStatus) {
	if !status.Valid() {
		return
	}
	s := a.service
	s.mu.Lock()
	defer s.mu.Unlock()
	if attempt := s.submissions[a.id]; attempt != nil && !s.stopping {
		attempt.observe(status)
	}
}

func commandWake(ctx context.Context, flag <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-flag:
		return true
	case <-timer.C:
		return true
	}
}
