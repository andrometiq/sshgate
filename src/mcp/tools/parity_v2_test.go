package tools_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// Parity table for the v2 port (spec A13b, approval-lifecycle-spec.md
// "Parity table"). Every write path moves from Runner.Sign / Runner.Xfer to
// Runner.Approvals; each test that drives a write and asserts on the v1 fake
// moves to fakeApprovals (below) with the equivalent assertion. Lines are at
// the A13b base. Construction-only uses of Sign (ping, list_servers, status*,
// list_grants, revoke_grant, outputcap reads, netcap) are unchanged, and so is
// run(network:true), which keeps its single v1 Sign call (wave-3 §7).
//
//	Test (file:line)                         | Old assertion (v1 fake)                     | New assertion (fakeApprovals)
//	-----------------------------------------+---------------------------------------------+---------------------------------------------
//	run_reveal_test.go:20-77, :131-155       | sign.gotCmds[0].Reveal/Reason               | draft step route signed_reveal/signed_write;
//	  (RevealThreadsRevealAndReason,         |                                             | plan reason equals the input; Claim returns
//	  NoRevealLeavesFlagFalse)               |                                             | the envelope the runner dispatches
//	run_batch_reveal_test.go:16              | RunBatchInput has no reveal field; every    | RunBatchInput has no reveal field (struct
//	  TestRunBatch_NeverReveals              | bulk CmdReq.Reveal is false                 | fields); no run_batch draft step is
//	                                         |                                             | signed_reveal; reads stay unsigned_read at
//	                                         |                                             | their ordinals
//	run_test.go, run_batch_test.go,          | gotCmds count/order/TTL 60/Host             | draft steps in order; signature_ttl_seconds
//	  run_batch_guards_test.go               |                                             | 60; trusted_host_fingerprint from the
//	                                         |                                             | registry; stop policy (E30)
//	run_signer_errors_test.go:223 (exit 65), | "exit 65 ... retry once" note               | E10: first executed step -> retry note; a
//	  format_internal_test.go:108-111        |                                             | later step -> failed "gate refused
//	                                         |                                             | (signature)", no retry advice
//	run_signer_errors_test.go:191-221        | read-jail 77 -> read_jail_unavailable,      | unsigned read: today's path, err == nil, the
//	  TestRun_GateReadJailDeny77             | "nothing ran", reveal and read alike        | reworded Summary; in a mixed run_batch the
//	                                         |                                             | unsigned_read step is failed_not_started.
//	                                         |                                             | Reveal: failed, executed_ordinals [1],
//	                                         |                                             | Retryable false, no "nothing ran"/"did not
//	                                         |                                             | run". Plain 77 (no line) unchanged
//	run_verdict_unknown_test.go              | v1 verdict-undelivered Denial               | ErrResponseLost -> Get reconcile; still
//	                                         |                                             | unknown -> the v2 verdict-undelivered text
//	run_error_path_denial_test.go (src/mcp), | Denial before/after Sign                    | same Denial before Submit; zero calls for
//	  run_missing_key_test.go,               |                                             | reads and Tier-1
//	  run_readonly_test.go                   |                                             |
//	run_reserved_prefix_test.go              | refused before Sign                         | E71 reserved verb refused before any call
//	update_gate_test.go (request shape)      | CmdReq.Reason "Build:" line, TTL 300        | trusted_display metadata (no binary_sha256);
//	                                         |                                             | signed_admin TTL 300; hash only in the
//	                                         |                                             | command bytes (E33)
//	update_gate_test.go:325-362 (exit 65)    | binary-check refusal, no retry advice       | unchanged wording, from StepOutcome's
//	                                         |                                             | admin_update rows, never E10's retry advice
//	revoke_server_test.go                    | Sign with TTL 60, revoke verb               | signed_admin step, TTL 60, reason required
//	request_grant_test.go                    | RequestGrant fields                         | v2 standing_grant payload with
//	                                         |                                             | trusted_host_fingerprint and
//	                                         |                                             | registry_entry_digest; reason required
//	transfer_test.go:219-258                 | h.gotReq.SrcFP/DestFP/TTLSec                | the draft's transfer fields; TTL 300; reason
//	                                         |                                             | in the input allow-list
//	transfer_test.go, update_gate_test.go,   | fake SSH.Run / SSHStdin.RunWithStdin for    | a fake jobplan.PhasedRunner (E28); same
//	  revoke_server_test.go SSH fakes        | the signed legs                             | wire, stdin and exit assertions, exit texts
//	                                         |                                             | from StepOutcome's admin and xfer rows
//	livelog_hook_test.go,                    | live-log lines around Sign                  | the same lines around Submit/Claim; reveal
//	  livelog_redact_test.go                 |                                             | output still blanked
//	server_test.go, server_alltools_test.go  | tool wiring with Sign                       | wiring adds Approvals; tool count stays 11
//	sign/client*_test.go                     | v1 client                                   | unchanged (the v1 client stays)
var _ tools.ApprovalClient = (*fakeApprovals)(nil)

// fakeApprovals is the ApprovalClient the ported write tests use. It holds one
// record. Submit freezes the draft with approvalplan.FreezeDraft, so the plan
// hash is the signer's, and decides it at once: approved unless decision says
// otherwise (pending leaves it undecided). A resend of the same draft answers
// the same record; different bytes under the same ID are a conflict. Get and
// Wait return the record's summary. Claim checks the plan hash and claim token,
// then answers by the decision; an approved record gets one real envelope per
// signed step, built as the signer's minter builds it (TS = decided_at, Exp =
// TS + TTL), the same set on every repeat. Report applies the lifecycle's
// acceptance rules (SA-4, E25: token and plan hash, approved, E29's shape with
// class, executed_ordinals and partial derived from the steps, an executed
// mask only after a Claim released signatures, an exact duplicate acked,
// anything else invalid_report) and records each accepted body once.
//
// A transfer (c6) is frozen as the signer freezes it: xferBox and xferIdent
// are the destination's box key and the source's identity key, the transfer
// ID is minted, and the two legs are built with xferwire; Claim then signs
// SEND and RECV (TS = decided_at, Exp = TS + 300). edit, when set, changes a
// leg's payload before it is signed (a tampered leg). claimShift moves the
// Claim's decided_at and its envelopes (another decision's signatures), and
// answerID renames the request a Submit answer names. An approved grant gets
// grant_id = request_id and grant_expires_at = decided_at + duration.
//
// Every call kind, every Submit body and every Report body is recorded,
// resends included. fail, when set, is asked first with the call kind and its
// 1-based count (mu held, so it may also decide the record); a non-nil answer
// fails that call before the record changes. lose makes a Submit that landed
// answer ErrResponseLost; garble, for any call kind, answers its error after
// the call applied (a lost or undecodable answer). claimStatus, when set, is every Claim's answer status. authMode
// replaces "human" on an approval. validity, when set, replaces the requested
// validity. With clock set, the record is stamped on it (sub-second kept, as
// the lifecycle stamps it), cost(kind) passes on it after each call applies,
// and a Wait on a pending record lets its whole wait pass, unless instantWait.
// With expire set, a pending record expires once the clock reaches
// request_expires_at + expireLag (the signer's reconcile), inside a Wait too.
type fakeApprovals struct {
	mu           sync.Mutex
	decision     approvalplan.ApprovalStatus
	fail         func(kind string, n int) error
	lose         func(n int) bool
	claimStatus  approvalplan.ClaimStatus
	claimReason  string // with claimStatus
	cancelReason string // the terminal reason of a canceled decision
	authMode     string
	clock        *elapsedtest.Fake
	garble       func(kind string, n int) error
	cost         func(kind string) time.Duration
	validity     time.Duration
	expire       bool
	expireLag    time.Duration
	instantWait  bool
	xferBox      *xfer.BoxKey
	xferIdent    *xfer.IDKey
	edit         func(leg int, p *sigwire.SigPayload)
	claimShift   time.Duration
	answerID     string

	calls   []string
	drafts  []approvalplan.ApprovalDraft
	reports []approvalwire.Report
	sent    []approvalwire.Report
	waits   []time.Duration

	key        ed25519.PrivateKey
	frozen     approvalplan.ApprovalDraft
	plan       *approvalplan.ApprovalPlanV1
	summary    approvalplan.Summary
	signatures []string
	claims     int
	final      *approvalplan.FinalReport
}

func newFakeApprovals(t testing.TB) *fakeApprovals {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeApprovals{key: key}
}

// begin records one call and commits a due expiry; the caller holds mu.
func (f *fakeApprovals) begin(kind string) error {
	f.calls = append(f.calls, kind)
	f.expireLocked()
	if f.fail == nil {
		return nil
	}
	return f.fail(kind, f.countLocked(kind))
}

// done ends a call that applied: its cost passes on the clock, and garble
// may replace its answer; the caller holds mu.
func (f *fakeApprovals) done(kind string) error {
	if f.clock != nil && f.cost != nil {
		f.clock.Advance(f.cost(kind))
	}
	if f.garble != nil {
		return f.garble(kind, f.countLocked(kind))
	}
	return nil
}

// expiresAt is when the signer commits the pending record's expiry.
func (f *fakeApprovals) expiresAt() time.Time {
	return f.summary.RequestExpiresAt.Add(f.expireLag)
}

// expireLocked expires a pending record whose time has come; the caller
// holds mu.
func (f *fakeApprovals) expireLocked() {
	if f.expire && f.clock != nil && f.plan != nil && f.summary.ApprovalStatus == approvalplan.ApprovalPending && !f.clock.Wall().Before(f.expiresAt()) {
		f.decideLocked(approvalplan.ApprovalExpired)
	}
}

func (f *fakeApprovals) count(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.countLocked(kind)
}

func (f *fakeApprovals) countLocked(kind string) int {
	n := 0
	for _, c := range f.calls {
		if c == kind {
			n++
		}
	}
	return n
}

func fakeWireError(code approvalplan.Code) error {
	return &approvalwire.WireError{Code: code, Message: "fake"}
}

func (f *fakeApprovals) Submit(_ context.Context, draft approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drafts = append(f.drafts, draft)
	if err := f.begin("submit"); err != nil {
		return approvalplan.Summary{}, err
	}
	if f.plan != nil {
		if f.plan.RequestID != draft.RequestID || !sameDraft(f.frozen, draft) {
			return approvalplan.Summary{}, fakeWireError(approvalplan.CodeConflict)
		}
		return f.summary, f.done("submit")
	}
	now := f.nowLocked()
	validity := 24 * time.Hour
	if s := draft.RequestedValiditySeconds; s != nil {
		validity = time.Duration(*s) * time.Second
	}
	if f.validity != 0 {
		validity = f.validity
	}
	inputs := approvalplan.FreezeInputs{RequesterPrincipal: "uid:1000", Now: now, Validity: validity}
	if draft.Transfer != nil {
		transfer, err := f.freezeTransfer(*draft.Transfer)
		if err != nil {
			return approvalplan.Summary{}, err
		}
		inputs.Transfer = transfer
	}
	plan, err := approvalplan.FreezeDraft(draft, inputs)
	if err != nil {
		code := approvalplan.CodeInvalidRequest
		if ce := (*approvalplan.CodeError)(nil); errors.As(err, &ce) {
			code = ce.Code
		}
		return approvalplan.Summary{}, fakeWireError(code)
	}
	hash, err := approvalplan.PlanHash(plan)
	if err != nil {
		return approvalplan.Summary{}, err
	}
	f.frozen, f.plan = draft, &plan
	f.summary = approvalplan.Summary{RequestID: plan.RequestID, Kind: plan.Kind, PlanHash: hash, Coordinator: plan.Coordinator,
		CreatedAt: now, RequestExpiresAt: plan.RequestExpiresAt, ApprovalStatus: approvalplan.ApprovalPending,
		ExecutionStatus: approvalplan.ExecutionNone, NotificationStatus: approvalplan.NotificationSent, Class: approvalplan.ClassLive}
	if plan.Coordinator == approvalplan.CoordinatorInProcessSync {
		deadline := now.Add(approvalplan.SyncClaimWindow)
		f.summary.SyncClaimDeadline = &deadline
	}
	if f.decision != approvalplan.ApprovalPending {
		f.decideLocked(cmp.Or(f.decision, approvalplan.ApprovalApproved))
	}
	if err := f.done("submit"); err != nil {
		return approvalplan.Summary{}, err
	}
	if f.lose != nil && f.lose(f.countLocked("submit")) {
		return approvalplan.Summary{}, fmt.Errorf("%w: submit: fake", approvalwire.ErrResponseLost)
	}
	answer := f.summary
	answer.RequestID = cmp.Or(f.answerID, answer.RequestID)
	return answer, nil
}

// freezeTransfer builds the signer's transfer inputs: snapshots of the two
// keys, a minted transfer ID and the exact legs; the caller holds mu.
func (f *fakeApprovals) freezeTransfer(x approvalplan.Transfer) (*approvalplan.TransferFreezeInputs, error) {
	if f.xferBox == nil || f.xferIdent == nil {
		return nil, fakeWireError(approvalplan.CodeInvalidRequest)
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	src, dst := x.Source.Target.TrustedHostFingerprint, x.Destination.Target.TrustedHostFingerprint
	send, err := xferwire.EncodeSend(f.xferBox.Public(), id, dst, x.Source.Path)
	if err != nil {
		return nil, err
	}
	recv, err := xferwire.EncodeRecv(f.xferIdent.Public(), id, src, dst, x.Mode, x.Destination.Path)
	if err != nil {
		return nil, err
	}
	digest := strings.Repeat("ab", 32)
	return &approvalplan.TransferFreezeInputs{
		Source:      approvalplan.TransferKeySnapshot{HostFingerprint: src, Label: "source", PublicKey: f.xferIdent.PublicText(), EntryDigest: digest},
		Destination: approvalplan.TransferKeySnapshot{HostFingerprint: dst, Label: "destination", PublicKey: f.xferBox.PublicText(), EntryDigest: digest},
		TransferID:  id, SendCommand: send, RecvCommand: recv}, nil
}

func (f *fakeApprovals) nowLocked() time.Time {
	if f.clock != nil {
		return f.clock.Wall().UTC().Round(0)
	}
	return time.Now().UTC().Round(0)
}

// decideLocked writes the decision at the fake's now; the caller holds mu.
func (f *fakeApprovals) decideLocked(status approvalplan.ApprovalStatus) {
	now := f.nowLocked()
	f.summary.ApprovalStatus, f.summary.DecidedAt = status, &now
	if status == approvalplan.ApprovalCanceled {
		f.summary.TerminalReason = f.cancelReason
	}
	if status == approvalplan.ApprovalApproved {
		f.summary.AuthMode = cmp.Or(f.authMode, "human")
		if f.plan != nil && f.plan.StandingGrant != nil {
			g := f.plan.StandingGrant
			ends := now.Add(time.Duration(g.DurationSeconds) * time.Second)
			f.summary.GrantID, f.summary.GrantExpiresAt = f.plan.RequestID, &ends
		}
	}
}

func sameDraft(a, b approvalplan.ApprovalDraft) bool {
	ha, errA := approvalplan.DraftHash(a)
	hb, errB := approvalplan.DraftHash(b)
	return errA == nil && errB == nil && ha == hb
}

func (f *fakeApprovals) Get(_ context.Context, requestID string) (approvalplan.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("get"); err != nil {
		return approvalplan.Summary{}, err
	}
	if f.plan == nil || f.plan.RequestID != requestID {
		return approvalplan.Summary{}, fakeWireError(approvalplan.CodeNotFound)
	}
	return f.summary, f.done("get")
}

func (f *fakeApprovals) Wait(_ context.Context, ids []string, wait time.Duration) ([]approvalplan.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waits = append(f.waits, wait)
	if err := f.begin("wait"); err != nil {
		return nil, err
	}
	if f.plan == nil || !slices.Contains(ids, f.plan.RequestID) {
		return nil, f.done("wait")
	}
	if f.clock != nil && f.summary.ApprovalStatus == approvalplan.ApprovalPending && !f.instantWait {
		if f.expire {
			wait = min(wait, max(0, f.expiresAt().Sub(f.clock.Wall())))
		}
		f.clock.Advance(wait)
		f.expireLocked()
	}
	return []approvalplan.Summary{f.summary}, f.done("wait")
}

// checkClaimer fails a Claim or Report that does not name this record, its
// plan hash and the token whose hash the draft carried; the caller holds mu.
func (f *fakeApprovals) checkClaimer(requestID, planHash string, token [32]byte) error {
	if f.plan == nil || f.plan.RequestID != requestID {
		return fakeWireError(approvalplan.CodeNotFound)
	}
	if planHash != f.summary.PlanHash || approvalplan.ClaimTokenHash(token) != f.plan.ExecutorClaimTokenHash {
		return fakeWireError(approvalplan.CodeInvalidClaim)
	}
	return nil
}

func (f *fakeApprovals) Claim(_ context.Context, requestID, planHash string, token [32]byte) (approvalwire.ClaimAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("claim"); err != nil {
		return approvalwire.ClaimAnswer{}, err
	}
	if err := f.checkClaimer(requestID, planHash, token); err != nil {
		return approvalwire.ClaimAnswer{}, err
	}
	if f.claimStatus != "" {
		return approvalwire.ClaimAnswer{Status: f.claimStatus, Reason: f.claimReason}, f.done("claim")
	}
	switch f.summary.ApprovalStatus {
	case approvalplan.ApprovalPending:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimNotReady}, f.done("claim")
	case approvalplan.ApprovalDenied:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimDenied}, f.done("claim")
	case approvalplan.ApprovalCanceled:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimCanceled}, f.done("claim")
	case approvalplan.ApprovalExpired:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimExpired}, f.done("claim")
	case approvalplan.ApprovalApproved:
	default:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimError}, f.done("claim")
	}
	if f.signatures == nil {
		if err := f.mint(); err != nil {
			return approvalwire.ClaimAnswer{}, err
		}
	}
	f.claims++
	decided := f.summary.DecidedAt.Add(f.claimShift)
	ans := approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, Signatures: slices.Clone(f.signatures)}
	if f.plan.MintAtPickup {
		signed := decided
		ans.SignedAt = &signed
	}
	return ans, f.done("claim")
}

// mint signs each signed step of the command job, in order, or a transfer's
// SEND and RECV legs, as the signer's approval minter does; the caller holds
// mu.
func (f *fakeApprovals) mint() error {
	at := f.summary.DecidedAt.Add(f.claimShift).Unix()
	var payloads []sigwire.SigPayload
	var users []string
	switch {
	case f.plan.CommandJob != nil:
		for _, step := range f.plan.CommandJob.Steps {
			if step.Route.Signed() {
				payloads = append(payloads, sigwire.SigPayload{Cmd: step.ExactCommand, TS: at, Exp: at + int64(step.SignatureTTLSeconds),
					Host: step.Target.TrustedHostFingerprint, Reveal: step.Route == approvalplan.RouteSignedReveal})
				users = append(users, step.Target.ResolvedUser)
			}
		}
	case f.plan.Transfer != nil:
		x := f.plan.Transfer
		exp := at + int64(x.SignatureTTLSeconds)
		payloads = []sigwire.SigPayload{{Cmd: x.SendCommand, TS: at, Exp: exp, Host: x.Source.Target.TrustedHostFingerprint},
			{Cmd: x.RecvCommand, TS: at, Exp: exp, Host: x.Destination.Target.TrustedHostFingerprint}}
		users = []string{x.Source.Target.ResolvedUser, x.Destination.Target.ResolvedUser}
	default:
		return fakeWireError(approvalplan.CodeInvalidRequest)
	}
	signatures := []string{}
	for i, payload := range payloads {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		payload.Nonce = base64.RawURLEncoding.EncodeToString(nonce[:])
		if version, signingContext := sigwire.ExpectedEnvelope(payload.Cmd, f.plan.MintAtPickup); version == sigwire.EnvelopeV2 {
			payload.V, payload.Ctx, payload.Kid, payload.User = version, string(signingContext), sigwire.KeyID(f.key.Public().(ed25519.PublicKey)), users[i]
		}
		if f.edit != nil {
			f.edit(i, &payload)
		}
		message, err := sigwire.SigningBytes(payload)
		if err != nil {
			return err
		}
		wire, err := sigwire.EncodeSigned(ed25519.Sign(f.key, message), payload)
		if err != nil {
			return err
		}
		signatures = append(signatures, wire)
	}
	f.signatures = signatures
	return nil
}

func (f *fakeApprovals) Report(_ context.Context, requestID, planHash string, token [32]byte, rep approvalwire.Report) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, rep)
	if err := f.begin("report"); err != nil {
		return err
	}
	if err := f.checkClaimer(requestID, planHash, token); err != nil {
		return err
	}
	body := approvalplan.FinalReport{Class: rep.Class, Steps: rep.Steps, ExecutedOrdinals: rep.ExecutedOrdinals, Partial: rep.Partial, ResultDigest: rep.ResultDigest}
	body.BodyDigest = approvalplan.ReportDigest(body)
	switch {
	case f.summary.ApprovalStatus != approvalplan.ApprovalApproved:
		return fakeWireError(approvalplan.CodeInvalidReport)
	case f.final != nil && f.final.BodyDigest == body.BodyDigest:
		return f.done("report")
	case f.final != nil || rep.ReportSequence != 1 || !wellFormedReport(body, fakeStepCount(f.plan)) ||
		len(body.ExecutedOrdinals) > 0 && f.claims == 0:
		return fakeWireError(approvalplan.CodeInvalidReport)
	}
	f.final = &body
	f.reports = append(f.reports, rep)
	return f.done("report")
}

// fakeStepCount is the record's step count: a transfer is one step.
func fakeStepCount(plan *approvalplan.ApprovalPlanV1) int {
	if plan.CommandJob != nil {
		return len(plan.CommandJob.Steps)
	}
	return 1
}

// wellFormedReport is the lifecycle's FinalReport check (approvalplan
// record.go validate), from its exported parts.
func wellFormedReport(body approvalplan.FinalReport, stepCount int) bool {
	if !body.Class.Valid() || len(body.Steps) != stepCount {
		return false
	}
	statuses := make([]approvalplan.StepStatus, len(body.Steps))
	for i, s := range body.Steps {
		ran := s.Status != approvalplan.StepNotRun && s.Status != approvalplan.StepSkipped
		if s.Ordinal != i+1 || !s.Status.Valid() || !ran && (s.ExitCode != nil || s.StdoutBytes != nil || s.StderrBytes != nil || s.Truncated != nil) {
			return false
		}
		statuses[i] = s.Status
	}
	executed := approvalplan.ExecutedOrdinals(statuses)
	return approvalplan.WellFormedSteps(statuses) && body.Class == approvalplan.AggregateJobClass(statuses) && body.Partial == approvalplan.Partial(statuses) &&
		(slices.Equal(body.ExecutedOrdinals, executed) || len(body.ExecutedOrdinals) == 0 && len(executed) == 0) &&
		approvalplan.ValidSHA256Hex(body.ResultDigest) && approvalplan.ValidSHA256Hex(body.BodyDigest)
}

// fakeApprovalsDraft is a sync run_batch draft [read, write] for the fake's
// own tests, with its raw claim token.
func fakeApprovalsDraft(t *testing.T) (approvalplan.ApprovalDraft, [32]byte) {
	t.Helper()
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	target := approvalplan.RouteSnapshot{ServerAlias: "node", ResolvedHost: "example.test", ResolvedPort: 22, ResolvedUser: "operator",
		TrustedHostFingerprint: "SHA256:" + strings.Repeat("A", 43), AddedAt: now}
	draft, err := jobplan.BuildBatch(jobplan.DraftOptions{RequestID: "a2_" + strings.Repeat("a", 22), Reason: "restart the app",
		ClaimTokenHash: approvalplan.ClaimTokenHash(token), SubmitNotAfter: now.Add(120 * time.Second),
		Coordinator: approvalplan.CoordinatorInProcessSync}, target, []string{"uptime", "systemctl restart app"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return draft, token
}

// The fake must answer like the signer, or a ported test passes on a bug: an
// approved Claim carries exactly one verifiable envelope per signed step,
// bound to that step's frozen command, host, reveal flag and TTL window.
func TestFakeApprovals_ClaimMintsOneEnvelopePerSignedStep(t *testing.T) {
	t.Parallel()
	f := newFakeApprovals(t)
	draft, token := fakeApprovalsDraft(t)
	ctx := context.Background()
	sum, err := f.Submit(ctx, draft)
	if err != nil || sum.ApprovalStatus != approvalplan.ApprovalApproved || sum.DecidedAt == nil || sum.SyncClaimDeadline == nil {
		t.Fatalf("Submit = %+v, %v", sum, err)
	}
	if _, err := f.Claim(ctx, draft.RequestID, sum.PlanHash, [32]byte{}); err == nil {
		t.Fatal("Claim with the wrong token succeeded")
	}
	answer, err := f.Claim(ctx, draft.RequestID, sum.PlanHash, token)
	if err != nil || answer.Status != approvalplan.ClaimSignatures || len(answer.Signatures) != 1 || !answer.DecidedAt.Equal(*sum.DecidedAt) {
		t.Fatalf("Claim = %+v, %v", answer, err)
	}
	sig, payload, err := sigwire.DecodeSigned(answer.Signatures[0])
	step := draft.CommandJob.Steps[1]
	message, encodeErr := sigwire.SigningBytes(payload)
	if err = errors.Join(err, encodeErr); err != nil || !ed25519.Verify(f.key.Public().(ed25519.PublicKey), message, sig) {
		t.Fatalf("envelope does not verify: %v", err)
	}
	if payload.Cmd != step.ExactCommand || payload.Host != step.Target.TrustedHostFingerprint || payload.Reveal || payload.Net ||
		payload.TS != sum.DecidedAt.Unix() || payload.Exp != payload.TS+int64(step.SignatureTTLSeconds) {
		t.Fatalf("envelope payload %+v does not bind step %+v", payload, step)
	}
	again, err := f.Claim(ctx, draft.RequestID, sum.PlanHash, token)
	if err != nil || !slices.Equal(again.Signatures, answer.Signatures) {
		t.Fatalf("repeat Claim = %+v, %v", again, err)
	}
}

// The fault script fails exactly the scripted call before the record changes;
// a resend of the same bytes then lands, and different bytes conflict.
func TestFakeApprovals_FailScriptAndResend(t *testing.T) {
	t.Parallel()
	f := newFakeApprovals(t)
	f.decision = approvalplan.ApprovalPending
	f.fail = func(kind string, n int) error {
		if kind == "submit" && n == 1 {
			return fakeWireError(approvalplan.CodeBusy)
		}
		return nil
	}
	draft, token := fakeApprovalsDraft(t)
	ctx := context.Background()
	if _, err := f.Submit(ctx, draft); !errors.Is(err, approvalwire.ErrBusy) {
		t.Fatalf("first Submit = %v, want busy", err)
	}
	if _, err := f.Get(ctx, draft.RequestID); err == nil {
		t.Fatal("a failed Submit created the record")
	}
	sum, err := f.Submit(ctx, draft)
	if err != nil || sum.ApprovalStatus != approvalplan.ApprovalPending {
		t.Fatalf("resend = %+v, %v", sum, err)
	}
	if again, err := f.Submit(ctx, draft); err != nil || again.PlanHash != sum.PlanHash {
		t.Fatalf("idempotent resend = %+v, %v", again, err)
	}
	changed := draft
	changed.Rationale = "another reason"
	if _, err := f.Submit(ctx, changed); err == nil {
		t.Fatal("different bytes under the same ID did not conflict")
	}
	if answer, err := f.Claim(ctx, draft.RequestID, sum.PlanHash, token); err != nil || answer.Status != approvalplan.ClaimNotReady {
		t.Fatalf("pending Claim = %+v, %v", answer, err)
	}
	if got := f.count("submit"); got != 4 || len(f.drafts) != 4 {
		t.Fatalf("submit calls %d, drafts %d; want 4 each", got, len(f.drafts))
	}
}

// The fake applies the lifecycle's report acceptance rules (SA-4, E25), so a
// report the signer would refuse fails a ported test: a negative report needs
// no Claim, an executed mask does, an exact duplicate is acked, and a second
// body or a malformed one is invalid_report.
func TestFakeApprovals_ReportAcceptanceRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	report := func(draft approvalplan.ApprovalDraft, results ...approvalplan.StepResult) approvalwire.Report {
		steps := make([]approvalplan.JobStep, len(draft.CommandJob.Steps))
		for i := range steps {
			steps[i].Ordinal = i + 1
			if i < len(results) {
				steps[i].Result = &results[i]
			}
		}
		final := approvalplan.JobReport(approvalplan.R2{RequestID: draft.RequestID, Draft: draft, Steps: steps})
		return approvalwire.Report{ReportSequence: approvalwire.ReportSequence, Steps: final.Steps, Class: final.Class,
			ExecutedOrdinals: final.ExecutedOrdinals, Partial: final.Partial, ResultDigest: final.ResultDigest}
	}
	exit := 0
	ran := approvalplan.StepResult{Status: approvalplan.StepSucceeded, ExitCode: &exit,
		StdoutSHA256: strings.Repeat("0", 64), StderrSHA256: strings.Repeat("0", 64)}
	notStarted := approvalplan.NoOutputResult(approvalplan.StepFailedNotStarted, "not dispatched")
	invalid := func(err error) bool { return wireCode(err, approvalplan.CodeInvalidReport) }

	f := newFakeApprovals(t)
	draft, token := fakeApprovalsDraft(t)
	sum, err := f.Submit(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Report(ctx, draft.RequestID, sum.PlanHash, token, report(draft, ran, ran)); !invalid(err) {
		t.Fatalf("executed report before any Claim = %v; want invalid_report", err)
	}
	negative := report(draft, notStarted)
	if err := f.Report(ctx, draft.RequestID, sum.PlanHash, token, negative); err != nil {
		t.Fatalf("negative report = %v; want accepted with no Claim", err)
	}
	if err := f.Report(ctx, draft.RequestID, sum.PlanHash, token, negative); err != nil || len(f.reports) != 1 {
		t.Fatalf("duplicate = %v, %d accepted; want acked once", err, len(f.reports))
	}
	if err := f.Report(ctx, draft.RequestID, sum.PlanHash, token, report(draft, ran, notStarted)); !invalid(err) {
		t.Fatalf("second body = %v; want invalid_report", err)
	}

	f = newFakeApprovals(t)
	if sum, err = f.Submit(ctx, draft); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Claim(ctx, draft.RequestID, sum.PlanHash, token); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*approvalwire.Report){
		"class":    func(r *approvalwire.Report) { r.Class = approvalplan.ClassFailed },
		"executed": func(r *approvalwire.Report) { r.ExecutedOrdinals = []int{1} },
		"partial":  func(r *approvalwire.Report) { r.Partial = !r.Partial },
		"sequence": func(r *approvalwire.Report) { r.ReportSequence = 2 },
		"steps":    func(r *approvalwire.Report) { r.Steps = r.Steps[:1] },
	} {
		bad := report(draft, ran, ran)
		mutate(&bad)
		if err := f.Report(ctx, draft.RequestID, sum.PlanHash, token, bad); !invalid(err) {
			t.Errorf("malformed (%s) = %v; want invalid_report", name, err)
		}
	}
	if err := f.Report(ctx, draft.RequestID, sum.PlanHash, token, report(draft, ran, ran)); err != nil {
		t.Fatalf("executed report after a Claim = %v; want accepted", err)
	}
}

func wireCode(err error, code approvalplan.Code) bool {
	var we *approvalwire.WireError
	return errors.As(err, &we) && we.Code == code
}
