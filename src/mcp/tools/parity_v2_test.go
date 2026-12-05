package tools_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
// TS + TTL), the same set on every repeat. Report records the report.
//
// Every call kind, every Submit body and every Report body is recorded,
// resends included. fail, when set, is asked first with the call kind and its
// 1-based count (mu held, so it may also decide the record); a non-nil answer
// fails that call before the record changes. lose makes a Submit that landed
// answer ErrResponseLost. claimStatus, when set, is every Claim's answer
// status. authMode replaces "human" on an approval. With clock set, the
// record is stamped on it and a Wait on a pending record lets its whole wait
// pass.
type fakeApprovals struct {
	mu          sync.Mutex
	decision    approvalplan.ApprovalStatus
	fail        func(kind string, n int) error
	lose        func(n int) bool
	claimStatus approvalplan.ClaimStatus
	authMode    string
	clock       *elapsedtest.Fake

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
}

func newFakeApprovals(t testing.TB) *fakeApprovals {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeApprovals{key: key}
}

// begin records one call; the caller holds mu.
func (f *fakeApprovals) begin(kind string) error {
	f.calls = append(f.calls, kind)
	if f.fail == nil {
		return nil
	}
	return f.fail(kind, f.countLocked(kind))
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
		return f.summary, nil
	}
	now := f.nowLocked()
	validity := 24 * time.Hour
	if s := draft.RequestedValiditySeconds; s != nil {
		validity = time.Duration(*s) * time.Second
	}
	plan, err := approvalplan.FreezeDraft(draft, approvalplan.FreezeInputs{RequesterPrincipal: "uid:1000", Now: now, Validity: validity})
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
	if f.lose != nil && f.lose(f.countLocked("submit")) {
		return approvalplan.Summary{}, fmt.Errorf("%w: submit: fake", approvalwire.ErrResponseLost)
	}
	return f.summary, nil
}

func (f *fakeApprovals) nowLocked() time.Time {
	if f.clock != nil {
		return f.clock.Wall().Truncate(time.Second)
	}
	return time.Now().UTC().Truncate(time.Second)
}

// decideLocked writes the decision at the fake's now; the caller holds mu.
func (f *fakeApprovals) decideLocked(status approvalplan.ApprovalStatus) {
	now := f.nowLocked()
	f.summary.ApprovalStatus, f.summary.DecidedAt = status, &now
	if status == approvalplan.ApprovalApproved {
		f.summary.AuthMode = cmp.Or(f.authMode, "human")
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
	return f.summary, nil
}

func (f *fakeApprovals) Wait(_ context.Context, ids []string, wait time.Duration) ([]approvalplan.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waits = append(f.waits, wait)
	if err := f.begin("wait"); err != nil {
		return nil, err
	}
	if f.plan == nil || !slices.Contains(ids, f.plan.RequestID) {
		return nil, nil
	}
	if f.clock != nil && f.summary.ApprovalStatus == approvalplan.ApprovalPending {
		f.clock.Advance(wait)
	}
	return []approvalplan.Summary{f.summary}, nil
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
		return approvalwire.ClaimAnswer{Status: f.claimStatus}, nil
	}
	switch f.summary.ApprovalStatus {
	case approvalplan.ApprovalPending:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimNotReady}, nil
	case approvalplan.ApprovalDenied:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimDenied}, nil
	case approvalplan.ApprovalCanceled:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimCanceled}, nil
	case approvalplan.ApprovalExpired:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimExpired}, nil
	case approvalplan.ApprovalApproved:
	default:
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimError}, nil
	}
	if f.signatures == nil {
		if err := f.mint(); err != nil {
			return approvalwire.ClaimAnswer{}, err
		}
	}
	decided := *f.summary.DecidedAt
	return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, Signatures: slices.Clone(f.signatures)}, nil
}

// mint signs each signed step of the command job, in order, as the signer's
// approval minter does; the caller holds mu.
func (f *fakeApprovals) mint() error {
	if f.plan.CommandJob == nil {
		return fakeWireError(approvalplan.CodeInvalidRequest)
	}
	at := f.summary.DecidedAt.Unix()
	signatures := []string{}
	for _, step := range f.plan.CommandJob.Steps {
		if !step.Route.Signed() {
			continue
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		payload := sigwire.SigPayload{Cmd: step.ExactCommand, TS: at, Exp: at + int64(step.SignatureTTLSeconds),
			Nonce: hex.EncodeToString(nonce[:]), Host: step.Target.TrustedHostFingerprint, Reveal: step.Route == approvalplan.RouteSignedReveal}
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		wire, err := sigwire.EncodeSigned(ed25519.Sign(f.key, body), payload)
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
	f.reports = append(f.reports, rep)
	return nil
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
	if err != nil || !ed25519.Verify(f.key.Public().(ed25519.PublicKey), mustJSON(t, payload), sig) {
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

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
