package tools

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

type slcFakeApprovals struct {
	submit func(context.Context, approvalplan.ApprovalDraft) (approvalplan.Summary, error)
	get    func(context.Context, string) (approvalplan.Summary, error)
	wait   func(context.Context, []string, time.Duration) ([]approvalplan.Summary, error)
	claim  func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error)
	report func(context.Context, string, string, [32]byte, approvalwire.Report) error

	calls   []string
	reports []approvalwire.Report
}

func (f *slcFakeApprovals) Submit(ctx context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
	f.calls = append(f.calls, "submit")
	if f.submit != nil {
		return f.submit(ctx, d)
	}
	return approvalplan.Summary{}, nil
}

func (f *slcFakeApprovals) Get(ctx context.Context, id string) (approvalplan.Summary, error) {
	f.calls = append(f.calls, "get")
	if f.get != nil {
		return f.get(ctx, id)
	}
	return approvalplan.Summary{}, nil
}

func (f *slcFakeApprovals) Wait(ctx context.Context, ids []string, d time.Duration) ([]approvalplan.Summary, error) {
	f.calls = append(f.calls, "wait")
	if f.wait != nil {
		return f.wait(ctx, ids, d)
	}
	return nil, nil
}

func (f *slcFakeApprovals) Claim(ctx context.Context, id, planHash string, tok [32]byte) (approvalwire.ClaimAnswer, error) {
	f.calls = append(f.calls, "claim")
	if f.claim != nil {
		return f.claim(ctx, id, planHash, tok)
	}
	return approvalwire.ClaimAnswer{}, nil
}

func (f *slcFakeApprovals) Report(ctx context.Context, id, planHash string, tok [32]byte, rep approvalwire.Report) error {
	f.calls = append(f.calls, "report")
	f.reports = append(f.reports, rep)
	if f.report != nil {
		return f.report(ctx, id, planHash, tok, rep)
	}
	return nil
}

type slcFakePhased struct {
	beforeGuard func()
	stdout      string
	execs       int
	wires       []string
}

func (f *slcFakePhased) RunPhasedTo(_ context.Context, _, _ string, _ int, wire string, _ io.Reader, guard func() error, stdout, _ io.Writer) (int, error) {
	if f.beforeGuard != nil {
		f.beforeGuard()
	}
	if guard != nil {
		if err := guard(); err != nil {
			return -1, &gatessh.PhasedError{Class: "guard_refused", Phase: "pre_start", Detail: err.Error()}
		}
	}
	f.execs++
	f.wires = append(f.wires, wire)
	_, _ = io.WriteString(stdout, f.stdout)
	return 0, nil
}

type slcNoopSSH struct{}

func (slcNoopSSH) Run(context.Context, string, string, int, string) ([]byte, []byte, int, error) {
	return nil, nil, 0, errors.New("unexpected plain SSH")
}

func (slcNoopSSH) RunWithStdin(context.Context, string, string, int, string, io.Reader) ([]byte, []byte, int, error) {
	return nil, nil, 0, errors.New("unexpected plain SSH stdin")
}

type slcNoopSign struct{}

func (slcNoopSign) Sign(context.Context, string, []signpkg.CmdReq) (signpkg.SignResult, error) {
	return signpkg.SignResult{}, errors.New("unexpected v1 Sign")
}

func (slcNoopSign) RequestGrant(context.Context, string, string, string, []string, int64) (string, int64, error) {
	return "", 0, errors.New("unexpected v1 RequestGrant")
}

func (slcNoopSign) RevokeGrant(context.Context, string, string) error {
	return errors.New("unexpected RevokeGrant")
}

func (slcNoopSign) ListGrants(context.Context, string, string) ([]signpkg.GrantInfo, error) {
	return nil, errors.New("unexpected ListGrants")
}

func slcNewRegistry(t *testing.T, t0 time.Time) (*registry.Servers, registry.Entry, registry.Entry) {
	t.Helper()
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	h1 := registry.Entry{
		Host:        "127.0.0.1",
		Port:        2222,
		User:        "ops",
		Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		AddedAt:     t0,
	}
	h2 := registry.Entry{
		Host:        "127.0.0.1",
		Port:        2223,
		User:        "ops",
		Fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		AddedAt:     t0,
	}
	if err := servers.Add("h1", h1); err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("h2", h2); err != nil {
		t.Fatal(err)
	}
	return servers, h1, h2
}

// slcSignStep mints the envelope a v0.4 signer mints for a pickup record.
func slcSignStep(t *testing.T, key ed25519.PrivateKey, step approvalplan.Step, base time.Time, ttl int) string {
	t.Helper()
	p := sigwire.SigPayload{
		Cmd:    step.ExactCommand,
		Host:   step.Target.TrustedHostFingerprint,
		Reveal: step.Route == approvalplan.RouteSignedReveal,
		TS:     base.Unix(),
		Exp:    base.Unix() + int64(ttl),
		Nonce:  "slc-sync-nonce-0123456",
	}
	return slcMintPickup(t, key, step.Target.ResolvedUser, p)
}

func slcMintPickup(t *testing.T, key ed25519.PrivateKey, user string, p sigwire.SigPayload) string {
	t.Helper()
	version, signingContext := sigwire.ExpectedEnvelope(p.Cmd, true)
	if version == sigwire.EnvelopeV2 {
		p.V, p.Ctx, p.Kid, p.User = version, string(signingContext), sigwire.KeyID(key.Public().(ed25519.PublicKey)), user
	}
	message, err := sigwire.SigningBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sigwire.EncodeSigned(ed25519.Sign(key, message), p)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func slcNewSyncCommandJob(t *testing.T, t0 time.Time, pickup bool, commands []string, mutate func(*approvalplan.ApprovalDraft)) (*syncJob, *slcFakeApprovals, *slcFakePhased, *elapsedtest.Fake, ed25519.PrivateKey) {
	t.Helper()
	servers, h1, _ := slcNewRegistry(t, t0)
	clock := elapsedtest.NewFake(t0)
	approvals := &slcFakeApprovals{}
	phased := &slcFakePhased{stdout: "ok\n"}
	r := &Runner{
		Servers:   servers,
		Approvals: approvals,
		Phased:    phased,
		SSH:       slcNoopSSH{},
		Clock:     clock,
		SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil },
	}
	id, err := approvalplan.NewRequestID(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var tok [32]byte
	_, _ = rand.Read(tok[:])
	val := syncValiditySeconds
	opts := jobplan.DraftOptions{
		RequestID:                id,
		Reason:                   "apply config update",
		ClaimTokenHash:           approvalplan.ClaimTokenHash(tok),
		SubmitNotAfter:           t0.Add(syncSubmitWindow).Truncate(time.Second),
		Coordinator:              approvalplan.CoordinatorInProcessSync,
		RequestedValiditySeconds: &val,
	}
	var draft approvalplan.ApprovalDraft
	if len(commands) == 1 {
		draft, err = jobplan.BuildRun(opts, registry.Snapshot("h1", h1), commands[0], false)
	} else {
		draft, err = jobplan.BuildBatch(opts, registry.Snapshot("h1", h1), commands, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	draft.MintAtPickup = pickup
	if mutate != nil {
		mutate(&draft)
	}
	decided := t0
	j := &syncJob{
		r:     r,
		clock: clock,
		draft: draft,
		token: tok,
		summary: approvalplan.Summary{
			RequestID:        id,
			Kind:             draft.Kind,
			PlanHash:         strings.Repeat("a", 64),
			Coordinator:      draft.Coordinator,
			CreatedAt:        t0,
			RequestExpiresAt: t0.Add(5 * time.Minute),
			ApprovalStatus:   approvalplan.ApprovalApproved,
			DecidedAt:        &decided,
			AuthMode:         "human",
		},
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return j, approvals, phased, clock, key
}

// TestSyncPickupCommandAcceptAndRefuse verifies MCP sync's S8 acceptance rules:
//   - pickup draft accepts ts = signed_at (50 s after decided_at);
//   - pickup draft refuses ts = decided_at;
//   - pickup draft with no signed_at is refused as signer_incompatible;
//   - decided_at must still equal the summary's decided_at;
//   - exp = ts + 15 is accepted only together with cap 15 (kills mutant where
//     sync drops the cap from end_k);
//   - mixed TTLs and cap > step TTL compute effTTL = min(TTL_k, cap);
//   - legacy drafts refuse signed_at and validity_cap_seconds.
func TestSyncPickupCommandAcceptAndRefuse(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	signedAt := t0.Add(50 * time.Second)

	t.Run("pickup accepts ts equals signed_at", func(t *testing.T) {
		t.Parallel()
		j, approvals, phased, clock, key := slcNewSyncCommandJob(t, t0, true, []string{"systemctl restart app"}, nil)
		clock.Advance(50 * time.Second)
		decided := *j.summary.DecidedAt
		claim := approvalwire.ClaimAnswer{
			Status:     approvalplan.ClaimSignatures,
			DecidedAt:  &decided,
			SignedAt:   &signedAt,
			Signatures: []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 60)},
		}
		windows, _, ok := j.acceptSignatures(claim)
		if !ok || len(windows) != 1 || !windows[0].Equal(signedAt.Add(60*time.Second)) {
			t.Fatalf("acceptSignatures = (%v, ok=%v); want [%v], true", windows, ok, signedAt.Add(60*time.Second))
		}
		res := j.dispatch(context.Background(), j.now(), claim)
		if res.err != nil || res.denial != nil || phased.execs != 1 || len(approvals.reports) != 1 || approvals.reports[0].Class != approvalplan.ClassSucceeded {
			t.Fatalf("dispatch = %+v (execs=%d reports=%+v)", res, phased.execs, approvals.reports)
		}
	})

	t.Run("pickup accepts exp=ts+15 with cap 15", func(t *testing.T) {
		t.Parallel()
		j, approvals, phased, clock, key := slcNewSyncCommandJob(t, t0, true, []string{"systemctl restart app"}, nil)
		clock.Advance(50 * time.Second)
		decided := *j.summary.DecidedAt
		claim := approvalwire.ClaimAnswer{
			Status:             approvalplan.ClaimSignatures,
			DecidedAt:          &decided,
			SignedAt:           &signedAt,
			ValidityCapSeconds: 15,
			Signatures:         []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 15)},
		}
		windows, _, ok := j.acceptSignatures(claim)
		if !ok || len(windows) != 1 || !windows[0].Equal(signedAt.Add(15*time.Second)) {
			t.Logf("acceptSignatures(cap=15) = (%v, ok=%v); want [%v], true", windows, ok, signedAt.Add(15*time.Second))
			t.Fatal("MUTATION-EFFECT sync-drops-cap-from-end")
		}
		res := j.dispatch(context.Background(), j.now(), claim)
		if res.err != nil || res.denial != nil || phased.execs != 1 || len(approvals.reports) != 1 || approvals.reports[0].Class != approvalplan.ClassSucceeded {
			t.Fatalf("dispatch(cap=15) = %+v (execs=%d)", res, phased.execs)
		}
	})

	t.Run("pickup mixed TTLs with cap 30 and cap 120 never widen", func(t *testing.T) {
		t.Parallel()
		j, _, _, _, key := slcNewSyncCommandJob(t, t0, true, []string{"touch /tmp/a", "cat /tmp/a", "touch /tmp/b"}, func(d *approvalplan.ApprovalDraft) {
			d.CommandJob.Steps[0].SignatureTTLSeconds = 20
			d.CommandJob.Steps[2].SignatureTTLSeconds = 60
		})
		decided := *j.summary.DecidedAt
		claim := approvalwire.ClaimAnswer{
			Status:             approvalplan.ClaimSignatures,
			DecidedAt:          &decided,
			SignedAt:           &signedAt,
			ValidityCapSeconds: 30,
			Signatures: []string{
				slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 20),
				slcSignStep(t, key, j.draft.CommandJob.Steps[2], signedAt, 30),
			},
		}
		windows, _, ok := j.acceptSignatures(claim)
		if !ok || !windows[0].Equal(signedAt.Add(20*time.Second)) || !windows[1].IsZero() || !windows[2].Equal(signedAt.Add(30*time.Second)) {
			t.Fatalf("mixed TTL windows = (%v, ok=%v); want [%v, zero, %v]", windows, ok, signedAt.Add(20*time.Second), signedAt.Add(30*time.Second))
		}

		// Cap 120 on 60 s write stays 60 s.
		j2, _, _, _, key2 := slcNewSyncCommandJob(t, t0, true, []string{"touch /tmp/c"}, nil)
		decided2 := *j2.summary.DecidedAt
		claim2 := approvalwire.ClaimAnswer{
			Status:             approvalplan.ClaimSignatures,
			DecidedAt:          &decided2,
			SignedAt:           &signedAt,
			ValidityCapSeconds: 120,
			Signatures:         []string{slcSignStep(t, key2, j2.draft.CommandJob.Steps[0], signedAt, 60)},
		}
		windows2, _, ok := j2.acceptSignatures(claim2)
		if !ok || !windows2[0].Equal(signedAt.Add(60*time.Second)) {
			t.Fatalf("cap 120 on 60s write = (%v, ok=%v); want [%v], true", windows2, ok, signedAt.Add(60*time.Second))
		}
	})

	for _, tc := range []struct {
		name   string
		pickup bool
		claim  func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer
	}{
		{
			name:   "pickup refuses ts equals decided_at",
			pickup: true,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:     approvalplan.ClaimSignatures,
					DecidedAt:  &decided,
					SignedAt:   &signedAt,
					Signatures: []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], decided, 60)},
				}
			},
		},
		{
			name:   "pickup refuses missing signed_at",
			pickup: true,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:     approvalplan.ClaimSignatures,
					DecidedAt:  &decided,
					Signatures: []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], decided, 60)},
				}
			},
		},
		{
			name:   "pickup refuses mismatched decided_at even when signed_at matches ts",
			pickup: true,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				wrongDecided := j.summary.DecidedAt.Add(time.Second)
				return approvalwire.ClaimAnswer{
					Status:     approvalplan.ClaimSignatures,
					DecidedAt:  &wrongDecided,
					SignedAt:   &signedAt,
					Signatures: []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 60)},
				}
			},
		},
		{
			name:   "pickup refuses exp=ts+15 without cap",
			pickup: true,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:     approvalplan.ClaimSignatures,
					DecidedAt:  &decided,
					SignedAt:   &signedAt,
					Signatures: []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 15)},
				}
			},
		},
		{
			name:   "pickup refuses exp=ts+60 with cap 15",
			pickup: true,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:             approvalplan.ClaimSignatures,
					DecidedAt:          &decided,
					SignedAt:           &signedAt,
					ValidityCapSeconds: 15,
					Signatures:         []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 60)},
				}
			},
		},
		{
			name:   "pickup refuses non-preset cap 45",
			pickup: true,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:             approvalplan.ClaimSignatures,
					DecidedAt:          &decided,
					SignedAt:           &signedAt,
					ValidityCapSeconds: 45,
					Signatures:         []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 45)},
				}
			},
		},
		{
			name:   "legacy refuses signed_at",
			pickup: false,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:     approvalplan.ClaimSignatures,
					DecidedAt:  &decided,
					SignedAt:   &signedAt,
					Signatures: []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 60)},
				}
			},
		},
		{
			name:   "legacy refuses validity_cap_seconds",
			pickup: false,
			claim: func(t *testing.T, j *syncJob, key ed25519.PrivateKey) approvalwire.ClaimAnswer {
				decided := *j.summary.DecidedAt
				return approvalwire.ClaimAnswer{
					Status:             approvalplan.ClaimSignatures,
					DecidedAt:          &decided,
					ValidityCapSeconds: 15,
					Signatures:         []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], decided, 15)},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			j, approvals, phased, clock, key := slcNewSyncCommandJob(t, t0, tc.pickup, []string{"systemctl restart app"}, nil)
			if tc.pickup {
				clock.Advance(50 * time.Second)
			}
			claim := tc.claim(t, j, key)
			res := j.dispatch(context.Background(), j.now(), claim)
			if res.err == nil || res.denial == nil || res.denial.VerdictClass != VerdictSignerIncompatible ||
				phased.execs != 0 || len(approvals.reports) != 1 || approvals.reports[0].Class != approvalplan.ClassFailedNotStarted {
				t.Fatalf("dispatch = %+v (execs=%d reports=%+v); want signer_incompatible + negative report", res, phased.execs, approvals.reports)
			}
		})
	}
}

// TestSyncPickupHoldWindowsAndNominalEffTTL proves sync.go passes
// claim.ValidityCapSeconds to runner.HoldWindowsWithCap so a trailing client
// wall clock still enforces nominal effTTL (15 s) at K16 pre-start guard.
func TestSyncPickupHoldWindowsAndNominalEffTTL(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	// Client wall clock at t0 trails signer wall clock by 30 s.
	signedAt := t0.Add(30 * time.Second)
	j, approvals, phased, clock, key := slcNewSyncCommandJob(t, t0, true, []string{"systemctl restart app"}, nil)
	decided := *j.summary.DecidedAt
	claim := approvalwire.ClaimAnswer{
		Status:             approvalplan.ClaimSignatures,
		DecidedAt:          &decided,
		SignedAt:           &signedAt,
		ValidityCapSeconds: 15,
		Signatures:         []string{slcSignStep(t, key, j.draft.CommandJob.Steps[0], signedAt, 15)},
	}
	// Advance 14 s during the SSH handshake: wall is still 31 s before
	// signedAt+15s, but elapsed 14 s + 2 s margin >= 15 s nominal MUST refuse.
	phased.beforeGuard = func() { clock.Advance(14 * time.Second) }
	res := j.dispatch(context.Background(), j.now(), claim)
	if res.run == nil || res.run.Summary.Class != approvalplan.ClassExpiredUnexecuted || phased.execs != 0 ||
		len(approvals.reports) != 1 || approvals.reports[0].Class != approvalplan.ClassExpiredUnexecuted {
		t.Fatalf("dispatch = %+v (execs=%d reports=%+v); want expired_unexecuted with 0 execs", res, phased.execs, approvals.reports)
	}
}

// TestSyncPickupTransferAcceptAndRefuse verifies MCP sync's transfer path
// (claimedLegs + dispatchTransfer + TransferRunner.HoldWindowsWithCap) for
// pickup drafts, caps, missing signed_at, ts = decided_at, and trailing clocks.
func TestSyncPickupTransferAcceptAndRefuse(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	signedAt := t0.Add(30 * time.Second)
	servers, h1, h2 := slcNewRegistry(t, t0)

	newTransferJob := func(pickup bool) (*syncJob, *slcFakeApprovals, *slcFakePhased, *elapsedtest.Fake, func(base time.Time, ttl int) []string) {
		clock := elapsedtest.NewFake(t0)
		approvals := &slcFakeApprovals{}
		phased := &slcFakePhased{}
		r := &Runner{Servers: servers, Approvals: approvals, Phased: phased, SSH: slcNoopSSH{}, Clock: clock}
		id, err := approvalplan.NewRequestID(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var tok [32]byte
		_, _ = rand.Read(tok[:])
		val := syncValiditySeconds
		draft, err := jobplan.BuildTransfer(jobplan.DraftOptions{
			RequestID:                id,
			Reason:                   "sync secret",
			ClaimTokenHash:           approvalplan.ClaimTokenHash(tok),
			SubmitNotAfter:           t0.Add(syncSubmitWindow).Truncate(time.Second),
			Coordinator:              approvalplan.CoordinatorInProcessSync,
			RequestedValiditySeconds: &val,
		}, registry.Snapshot("h1", h1), "/srv/app/secret.env", registry.Snapshot("h2", h2), "/etc/app/secret.env", "0600")
		if err != nil {
			t.Fatal(err)
		}
		draft.MintAtPickup = pickup
		decided := t0
		j := &syncJob{
			r:     r,
			clock: clock,
			draft: draft,
			token: tok,
			summary: approvalplan.Summary{
				RequestID:        id,
				Kind:             approvalplan.KindTransfer,
				PlanHash:         strings.Repeat("b", 64),
				Coordinator:      draft.Coordinator,
				CreatedAt:        t0,
				RequestExpiresAt: t0.Add(5 * time.Minute),
				ApprovalStatus:   approvalplan.ApprovalApproved,
				DecidedAt:        &decided,
				AuthMode:         "human",
			},
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var box [32]byte
		_, _ = rand.Read(box[:])
		idPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sendCmd, err := xferwire.EncodeSend(&box, "SyncXferID0123456789ab", h2.Fingerprint, "/srv/app/secret.env")
		if err != nil {
			t.Fatal(err)
		}
		recvCmd, err := xferwire.EncodeRecv(idPub, "SyncXferID0123456789ab", h1.Fingerprint, h2.Fingerprint, "0600", "/etc/app/secret.env")
		if err != nil {
			t.Fatal(err)
		}
		signLegs := func(base time.Time, ttl int) []string {
			mk := func(cmd string, at approvalplan.RouteSnapshot, nonce string) string {
				return slcMintPickup(t, key, at.ResolvedUser, sigwire.SigPayload{Cmd: cmd, Host: at.TrustedHostFingerprint, TS: base.Unix(), Exp: base.Unix() + int64(ttl), Nonce: nonce})
			}
			return []string{mk(sendCmd, draft.Transfer.Source.Target, "slc-send-nonce-0123456"), mk(recvCmd, draft.Transfer.Destination.Target, "slc-recv-nonce-0123456")}
		}
		return j, approvals, phased, clock, signLegs
	}

	t.Run("pickup transfer accepts cap 15 and holds nominal effTTL", func(t *testing.T) {
		t.Parallel()
		j, approvals, phased, clock, signLegs := newTransferJob(true)
		decided := *j.summary.DecidedAt
		claim := approvalwire.ClaimAnswer{
			Status:             approvalplan.ClaimSignatures,
			DecidedAt:          &decided,
			SignedAt:           &signedAt,
			ValidityCapSeconds: 15,
			Signatures:         signLegs(signedAt, 15),
		}
		_, winEnd, err := j.claimedLegs(claim)
		if err != nil || !winEnd.Equal(signedAt.Add(15*time.Second)) {
			t.Fatalf("claimedLegs = (%v, %v); want %v, nil", winEnd, err, signedAt.Add(15*time.Second))
		}
		// Client clock at t0 trails signer by 30 s; advance 14 s before SEND
		// guard -> nominal effTTL (15 s) trips K16 with 0 execs.
		phased.beforeGuard = func() { clock.Advance(14 * time.Second) }
		res := j.dispatchTransfer(context.Background(), j.now(), claim)
		if res.run == nil || res.run.Summary.Class != approvalplan.ClassExpiredUnexecuted || phased.execs != 0 ||
			len(approvals.reports) != 1 || approvals.reports[0].Class != approvalplan.ClassExpiredUnexecuted {
			t.Fatalf("dispatchTransfer = %+v (execs=%d reports=%+v)", res, phased.execs, approvals.reports)
		}
	})

	for _, tc := range []struct {
		name      string
		pickup    bool
		claim     func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer
		wantField string
	}{
		{
			name:   "pickup transfer refuses ts equals decided_at",
			pickup: true,
			claim: func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer {
				return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, SignedAt: &signedAt, Signatures: signLegs(decided, approvalplan.MaxTransferTTLSeconds)}
			},
			wantField: "send.ts",
		},
		{
			name:   "pickup transfer refuses missing signed_at",
			pickup: true,
			claim: func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer {
				return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, Signatures: signLegs(decided, approvalplan.MaxTransferTTLSeconds)}
			},
			wantField: "signed_at",
		},
		{
			name:   "pickup transfer refuses mismatched decided_at",
			pickup: true,
			claim: func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer {
				bad := decided.Add(time.Second)
				return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &bad, SignedAt: &signedAt, Signatures: signLegs(signedAt, approvalplan.MaxTransferTTLSeconds)}
			},
			wantField: "decided_at",
		},
		{
			name:   "pickup transfer refuses exp+15 without cap",
			pickup: true,
			claim: func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer {
				return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, SignedAt: &signedAt, Signatures: signLegs(signedAt, 15)}
			},
			wantField: "send.exp",
		},
		{
			name:   "legacy transfer refuses signed_at",
			pickup: false,
			claim: func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer {
				return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, SignedAt: &signedAt, Signatures: signLegs(signedAt, approvalplan.MaxTransferTTLSeconds)}
			},
			wantField: "signed_at",
		},
		{
			name:   "legacy transfer refuses cap 15",
			pickup: false,
			claim: func(decided time.Time, signLegs func(time.Time, int) []string) approvalwire.ClaimAnswer {
				return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, ValidityCapSeconds: 15, Signatures: signLegs(decided, 15)}
			},
			wantField: "validity_cap_seconds",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			j, approvals, phased, _, signLegs := newTransferJob(tc.pickup)
			claim := tc.claim(*j.summary.DecidedAt, signLegs)
			res := j.dispatchTransfer(context.Background(), j.now(), claim)
			if res.err == nil || res.denial == nil || res.denial.VerdictClass != VerdictSignerIncompatible ||
				!strings.Contains(res.err.Error(), "("+tc.wantField+")") || phased.execs != 0 ||
				len(approvals.reports) != 1 || approvals.reports[0].Class != approvalplan.ClassFailedNotStarted {
				t.Fatalf("dispatchTransfer = %+v (execs=%d reports=%+v); want signer_incompatible (%s)", res, phased.execs, approvals.reports, tc.wantField)
			}
		})
	}
}

// TestSyncDenialMapping_RevokedAndSubmitInvalidRequest verifies the sync
// denial mappings for revoked claims and submit invalid_request:
//   - Claim materialization_error{revoked} returns VerdictApprovalCanceled
//     (stop_do_not_retry, non-retryable) with the revoked text;
//   - Submit invalid_request adds the signer-first upgrade sentence across command,
//     transfer, and grant kinds without altering denial class/shape.
func TestSyncDenialMapping_RevokedAndSubmitInvalidRequest(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	const upgradeSentence = "If the signer is older than this client (v0.4), upgrade the signer first."

	t.Run("claim materialization_error revoked on run", func(t *testing.T) {
		t.Parallel()
		servers, _, _ := slcNewRegistry(t, t0)
		clock := elapsedtest.NewFake(t0)
		phased := &slcFakePhased{}
		var reqID string
		approvals := &slcFakeApprovals{
			submit: func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
				reqID = d.RequestID
				dec := t0
				return approvalplan.Summary{
					RequestID:        d.RequestID,
					Kind:             d.Kind,
					PlanHash:         strings.Repeat("a", 64),
					Coordinator:      d.Coordinator,
					CreatedAt:        t0,
					RequestExpiresAt: t0.Add(5 * time.Minute),
					ApprovalStatus:   approvalplan.ApprovalApproved,
					DecidedAt:        &dec,
				}, nil
			},
			claim: func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
				return approvalwire.ClaimAnswer{
					Status: approvalplan.ClaimMaterializationError,
					Reason: approvalplan.MintReasonRevoked,
				}, nil
			},
		}
		r := &Runner{Servers: servers, Sign: slcNoopSign{}, Approvals: approvals, Phased: phased, SSH: slcNoopSSH{}, Clock: clock}
		out, err := r.Run(context.Background(), RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "restart"})
		wantMsg := "Approval request " + reqID + " ended before it ran: a person revoked it or changed the signer's server list. Nothing ran. Do not resubmit; ask the user."
		if err == nil || !strings.Contains(err.Error(), wantMsg) {
			t.Fatalf("err = %v; want substring %q", err, wantMsg)
		}
		if out.Denial == nil || out.Denial.VerdictClass != VerdictApprovalCanceled || out.Denial.RequiredAction != ActionStopDoNotRetry || out.Denial.Retryable {
			t.Fatalf("Denial = %+v; want VerdictApprovalCanceled (stop_do_not_retry, non-retryable)", out.Denial)
		}
		if phased.execs != 0 || len(approvals.reports) != 0 {
			t.Fatalf("execs=%d reports=%d; want 0, 0", phased.execs, len(approvals.reports))
		}

		// RunBatch surfaces the same revoked message and denial class.
		batchOut, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "h1", Commands: []string{"rm /tmp/x"}, Reason: "clean"})
		wantBatchMsg := "Approval request " + reqID + " ended before it ran: a person revoked it or changed the signer's server list. Nothing ran. Do not resubmit; ask the user."
		if err != nil || !batchOut.Denied || !strings.Contains(batchOut.Reason, wantBatchMsg) ||
			batchOut.Denial == nil || batchOut.Denial.VerdictClass != VerdictApprovalCanceled || batchOut.Denial.RequiredAction != ActionStopDoNotRetry || batchOut.Denial.Retryable {
			t.Fatalf("RunBatch revoked = %+v, %v; want %q + VerdictApprovalCanceled", batchOut, err, wantBatchMsg)
		}

		// Transfer surfaces the same revoked message and denial class.
		xferOut, err := r.Transfer(context.Background(), TransferInput{SrcAlias: "h1", SrcPath: "/srv/a", DestAlias: "h2", DestPath: "/etc/a", Reason: "sync"})
		wantXferMsg := "Approval request " + reqID + " ended before it ran: a person revoked it or changed the signer's server list. Nothing ran. Do not resubmit; ask the user."
		if err == nil || !strings.Contains(err.Error(), wantXferMsg) ||
			xferOut.Denial == nil || xferOut.Denial.VerdictClass != VerdictApprovalCanceled || xferOut.Denial.RequiredAction != ActionStopDoNotRetry || xferOut.Denial.Retryable {
			t.Fatalf("Transfer revoked = %+v, %v; want %q + VerdictApprovalCanceled", xferOut, err, wantXferMsg)
		}
	})

	t.Run("claim materialization_error other reason keeps generic text", func(t *testing.T) {
		t.Parallel()
		servers, _, _ := slcNewRegistry(t, t0)
		clock := elapsedtest.NewFake(t0)
		approvals := &slcFakeApprovals{
			submit: func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
				dec := t0
				return approvalplan.Summary{
					RequestID:        d.RequestID,
					Kind:             d.Kind,
					PlanHash:         strings.Repeat("a", 64),
					Coordinator:      d.Coordinator,
					CreatedAt:        t0,
					RequestExpiresAt: t0.Add(5 * time.Minute),
					ApprovalStatus:   approvalplan.ApprovalApproved,
					DecidedAt:        &dec,
				}, nil
			},
			claim: func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
				return approvalwire.ClaimAnswer{
					Status: approvalplan.ClaimMaterializationError,
					Reason: approvalplan.MintReasonGrantNotLive,
				}, nil
			},
		}
		r := &Runner{Servers: servers, Sign: slcNoopSign{}, Approvals: approvals, Phased: &slcFakePhased{}, SSH: slcNoopSSH{}, Clock: clock}
		out, err := r.Run(context.Background(), RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "restart"})
		if err == nil || !strings.Contains(err.Error(), "did not release its signatures") || strings.Contains(err.Error(), "revoked") {
			t.Fatalf("err = %v; want existing non-revoked materialization error text", err)
		}
		if out.Denial == nil || out.Denial.VerdictClass != VerdictSignerUnreachable {
			t.Fatalf("Denial = %+v; want VerdictSignerUnreachable", out.Denial)
		}
	})

	t.Run("submit invalid_request carries signer-first sentence across command, batch, transfer, and grant", func(t *testing.T) {
		t.Parallel()
		servers, _, _ := slcNewRegistry(t, t0)
		clock := elapsedtest.NewFake(t0)
		invalidErr := &approvalwire.WireError{Code: approvalplan.CodeInvalidRequest, Message: "unknown field mint_at_pickup"}
		newRunner := func() (*Runner, *slcFakeApprovals) {
			a := &slcFakeApprovals{
				submit: func(context.Context, approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
					return approvalplan.Summary{}, invalidErr
				},
			}
			return &Runner{Servers: servers, Sign: slcNoopSign{}, Approvals: a, Phased: &slcFakePhased{}, SSH: slcNoopSSH{}, Clock: clock}, a
		}

		// Run (KindCommandJob): nil Denial (unchanged class), error text carries upgradeSentence.
		r, a := newRunner()
		runOut, err := r.Run(context.Background(), RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "restart"})
		if err == nil || !strings.Contains(err.Error(), upgradeSentence) || runOut.Denial != nil || !slices.Equal(a.calls, []string{"submit"}) {
			t.Fatalf("Run: out=%+v err=%v calls=%v", runOut, err, a.calls)
		}

		// RunBatch (KindCommandJob): Denied=true, Reason carries both existing phrase and upgradeSentence.
		r, a = newRunner()
		batchOut, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "h1", Commands: []string{"rm /tmp/x"}, Reason: "clean"})
		if err != nil || !batchOut.Denied || !strings.Contains(batchOut.Reason, upgradeSentence) ||
			!strings.Contains(batchOut.Reason, "refused the submit (invalid_request); nothing ran") || !slices.Equal(a.calls, []string{"submit"}) {
			t.Fatalf("RunBatch: out=%+v err=%v calls=%v", batchOut, err, a.calls)
		}

		// Transfer (KindTransfer): VerdictSignerIncompatible + upgradeSentence.
		r, a = newRunner()
		xferOut, err := r.Transfer(context.Background(), TransferInput{SrcAlias: "h1", SrcPath: "/srv/a", DestAlias: "h2", DestPath: "/etc/a", Reason: "sync"})
		if err == nil || xferOut.Denial == nil || xferOut.Denial.VerdictClass != VerdictSignerIncompatible ||
			!strings.Contains(err.Error(), upgradeSentence) || !slices.Equal(a.calls, []string{"submit"}) {
			t.Fatalf("Transfer: out=%+v err=%v calls=%v", xferOut, err, a.calls)
		}

		// RequestGrant (KindStandingGrant): VerdictSignerIncompatible + upgradeSentence.
		r, a = newRunner()
		grantOut, err := r.RequestGrant(context.Background(), RequestGrantInput{Alias: "h1", Scope: "all", DurationHours: 1, Reason: "deploy"})
		if err == nil || grantOut.Denial == nil || grantOut.Denial.VerdictClass != VerdictSignerIncompatible ||
			!strings.Contains(err.Error(), upgradeSentence) || !slices.Equal(a.calls, []string{"submit"}) {
			t.Fatalf("RequestGrant: out=%+v err=%v calls=%v", grantOut, err, a.calls)
		}
	})

	t.Run("non-submit invalid_request omits submit signer-first sentence", func(t *testing.T) {
		t.Parallel()
		servers, _, _ := slcNewRegistry(t, t0)
		clock := elapsedtest.NewFake(t0)
		approvals := &slcFakeApprovals{
			submit: func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
				dec := t0
				return approvalplan.Summary{
					RequestID:        d.RequestID,
					Kind:             d.Kind,
					PlanHash:         strings.Repeat("a", 64),
					Coordinator:      d.Coordinator,
					CreatedAt:        t0,
					RequestExpiresAt: t0.Add(5 * time.Minute),
					ApprovalStatus:   approvalplan.ApprovalApproved,
					DecidedAt:        &dec,
				}, nil
			},
			claim: func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
				return approvalwire.ClaimAnswer{}, &approvalwire.WireError{Code: approvalplan.CodeInvalidRequest, Message: "bad claim"}
			},
		}
		r := &Runner{Servers: servers, Sign: slcNoopSign{}, Approvals: approvals, Phased: &slcFakePhased{}, SSH: slcNoopSSH{}, Clock: clock}
		_, err := r.Run(context.Background(), RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "restart"})
		if err == nil || !strings.Contains(err.Error(), "refused the claim (invalid_request)") || strings.Contains(err.Error(), upgradeSentence) {
			t.Fatalf("claim invalid_request = %v; want refused the claim without submit upgrade sentence", err)
		}
	})
}
