//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

func setJobPickup(t *testing.T, store *waiterStore, id string, mutate func(*ap.ApprovalDraft)) ap.R2 {
	t.Helper()
	job := store.jobs[id]
	job.Draft.MintAtPickup = true
	if mutate != nil {
		mutate(&job.Draft)
	}
	hash, err := ap.DraftHash(job.Draft)
	if err != nil {
		t.Fatal(err)
	}
	job.DraftHash = hash
	job.Reservation = int64(ap.R2Reservation(job.Draft, ap.PermittedOutputBytes(job.Draft)))
	store.jobs[id] = job
	return job
}

func makeCommandClaim(t *testing.T, job ap.R2, decidedAt time.Time, signedAt *time.Time, capSec int, signBase time.Time, stepTTLs []int) approvalwire.ClaimAnswer {
	t.Helper()
	answer := approvalwire.ClaimAnswer{
		Status:             ap.ClaimSignatures,
		DecidedAt:          &decidedAt,
		SignedAt:           signedAt,
		ValidityCapSeconds: capSec,
	}
	idx := 0
	for _, step := range job.Draft.CommandJob.Steps {
		if !step.Route.Signed() {
			continue
		}
		ttl := step.SignatureTTLSeconds
		if idx < len(stepTTLs) {
			ttl = stepTTLs[idx]
		}
		idx++
		wire, err := sigwire.EncodeSigned(make([]byte, 64), asSignerMints(job.Draft, step.Target.ResolvedUser, sigwire.SigPayload{
			Cmd:    step.ExactCommand,
			Host:   step.Target.TrustedHostFingerprint,
			Reveal: step.Route == ap.RouteSignedReveal,
			TS:     signBase.Unix(),
			Exp:    signBase.Unix() + int64(ttl),
			Nonce:  "slc-test-nonce-0123456",
		}))
		if err != nil {
			t.Fatal(err)
		}
		answer.Signatures = append(answer.Signatures, wire)
	}
	return answer
}

// TestExecutorPickupCommandAcceptAndRefuse verifies the executor's S8 client
// acceptance rules for command jobs:
//   - pickup draft accepts ts = signed_at (even 50 s after decided_at);
//   - pickup draft refuses ts = decided_at (kills mutant comparing ts to DecidedAt);
//   - pickup draft with no signed_at is refused as signer_incompatible;
//   - exp = ts + 15 is accepted only together with cap 15;
//   - mixed TTLs and cap > step TTL compute effTTL = min(TTL_k, cap) without widening;
//   - legacy draft refuses signed_at or any validity cap.
func TestExecutorPickupCommandAcceptAndRefuse(t *testing.T) {
	t.Parallel()
	decidedAt := st.T0
	signedAt := st.T0.Add(50 * time.Second)

	t.Run("pickup accepts ts equals signed_at", func(t *testing.T) {
		t.Parallel()
		s, store, signer, req := commandFixture(t)
		job := setJobPickup(t, store, req.Input.RequestID, nil)
		// Advance executor clock to signedAt so K16 sees the fresh pickup window.
		s.clock.(*elapsedtest.Fake).Advance(50 * time.Second)
		signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
			return makeCommandClaim(t, job, decidedAt, &signedAt, 0, signedAt, nil), nil
		}
		var calls atomic.Int32
		if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
			calls.Add(1)
			return successfulSSH(c, w, g, out, errw)
		})); err != nil {
			t.Fatal(err)
		}
		final := waitCommand(t, s, job.RequestID, commandFinal)
		if calls.Load() != 1 || final.Outcome != nil || ap.JobView(final, s.epoch).Class != ap.ClassSucceeded {
			t.Logf("pickup command failed: calls=%d outcome=%+v view=%+v", calls.Load(), final.Outcome, ap.JobView(final, s.epoch))
			t.Fatal("MUTATION-EFFECT executor-compares-ts-to-decided-at")
		}
	})

	t.Run("pickup accepts exp=ts+15 with cap 15", func(t *testing.T) {
		t.Parallel()
		s, store, signer, req := commandFixture(t)
		job := setJobPickup(t, store, req.Input.RequestID, nil)
		s.clock.(*elapsedtest.Fake).Advance(50 * time.Second)
		signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
			return makeCommandClaim(t, job, decidedAt, &signedAt, 15, signedAt, []int{15}), nil
		}
		var calls atomic.Int32
		if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
			calls.Add(1)
			return successfulSSH(c, w, g, out, errw)
		})); err != nil {
			t.Fatal(err)
		}
		final := waitCommand(t, s, job.RequestID, commandFinal)
		if calls.Load() != 1 || final.Outcome != nil || ap.JobView(final, s.epoch).Class != ap.ClassSucceeded {
			t.Fatalf("pickup cap=15 failed: calls=%d outcome=%+v view=%+v", calls.Load(), final.Outcome, ap.JobView(final, s.epoch))
		}
	})

	t.Run("pickup mixed TTLs and cap larger than step TTL never widen", func(t *testing.T) {
		t.Parallel()
		s, store, signer, req := commandFixture(t, "touch /tmp/a", "cat /tmp/a", "touch /tmp/b")
		job := setJobPickup(t, store, req.Input.RequestID, func(d *ap.ApprovalDraft) {
			d.CommandJob.Steps[0].SignatureTTLSeconds = 20
			d.CommandJob.Steps[2].SignatureTTLSeconds = 60
		})
		s.clock.(*elapsedtest.Fake).Advance(50 * time.Second)
		signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
			return makeCommandClaim(t, job, decidedAt, &signedAt, 30, signedAt, []int{20, 30}), nil
		}
		var calls atomic.Int32
		if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
			calls.Add(1)
			return successfulSSH(c, w, g, out, errw)
		})); err != nil {
			t.Fatal(err)
		}
		final := waitCommand(t, s, job.RequestID, commandFinal)
		if calls.Load() != 3 || final.Outcome != nil || ap.JobView(final, s.epoch).Class != ap.ClassSucceeded {
			t.Fatalf("mixed TTL pickup failed: calls=%d outcome=%+v view=%+v", calls.Load(), final.Outcome, ap.JobView(final, s.epoch))
		}
	})

	t.Run("pickup cap 120 on 60s write stays 60s", func(t *testing.T) {
		t.Parallel()
		s, store, signer, req := commandFixture(t)
		job := setJobPickup(t, store, req.Input.RequestID, nil)
		s.clock.(*elapsedtest.Fake).Advance(50 * time.Second)
		signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
			return makeCommandClaim(t, job, decidedAt, &signedAt, 120, signedAt, []int{60}), nil
		}
		var calls atomic.Int32
		if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
			calls.Add(1)
			return successfulSSH(c, w, g, out, errw)
		})); err != nil {
			t.Fatal(err)
		}
		final := waitCommand(t, s, job.RequestID, commandFinal)
		if calls.Load() != 1 || final.Outcome != nil || ap.JobView(final, s.epoch).Class != ap.ClassSucceeded {
			t.Fatalf("cap 120 on 60s write failed: calls=%d outcome=%+v", calls.Load(), final.Outcome)
		}
	})

	for _, tc := range []struct {
		name   string
		pickup bool
		claim  func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer
	}{
		{
			name:   "pickup refuses ts equals decided_at",
			pickup: true,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, &signedAt, 0, decidedAt, nil)
			},
		},
		{
			name:   "pickup refuses missing signed_at",
			pickup: true,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, nil, 0, decidedAt, nil)
			},
		},
		{
			name:   "pickup refuses exp=ts+15 without cap",
			pickup: true,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, &signedAt, 0, signedAt, []int{15})
			},
		},
		{
			name:   "pickup refuses exp=ts+60 with cap 15",
			pickup: true,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, &signedAt, 15, signedAt, []int{60})
			},
		},
		{
			name:   "pickup refuses non-preset cap 45",
			pickup: true,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, &signedAt, 45, signedAt, []int{45})
			},
		},
		{
			name:   "legacy refuses signed_at",
			pickup: false,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, &signedAt, 0, signedAt, nil)
			},
		},
		{
			name:   "legacy refuses validity_cap_seconds",
			pickup: false,
			claim: func(t *testing.T, job ap.R2) approvalwire.ClaimAnswer {
				return makeCommandClaim(t, job, decidedAt, nil, 15, decidedAt, []int{15})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, store, signer, req := commandFixture(t)
			job := store.jobs[req.Input.RequestID]
			if tc.pickup {
				job = setJobPickup(t, store, req.Input.RequestID, nil)
				s.clock.(*elapsedtest.Fake).Advance(50 * time.Second)
			} else {
				job = setJobPickup(t, store, req.Input.RequestID, func(d *ap.ApprovalDraft) { d.MintAtPickup = false })
			}
			signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
				return tc.claim(t, job), nil
			}
			var calls atomic.Int32
			if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
				calls.Add(1)
				return successfulSSH(c, w, g, out, errw)
			})); err != nil {
				t.Fatal(err)
			}
			final := waitCommand(t, s, job.RequestID, commandFinal)
			if calls.Load() != 0 || final.Outcome == nil || final.Outcome.Kind != ap.OutcomeJobError || final.Outcome.Code != ap.CodeSignerIncompatible {
				t.Fatalf("expected signer_incompatible with 0 calls; got calls=%d outcome=%+v", calls.Load(), final.Outcome)
			}
		})
	}
}

// TestExecutorPickupHeldWindowsAndNominalEffTTL verifies that acceptSignatures
// populates answer.Windows = signed_at + effTTL and answer.ValidityCap = cap,
// so BOTH JobOnAnswer's a.memory.Held AND runner.HoldWindowsWithCap acquire
// with nominal effTTL (not uncapped 60 s) when the client's wall clock trails
// the signer's wall clock.
func TestExecutorPickupHeldWindowsAndNominalEffTTL(t *testing.T) {
	t.Parallel()
	s, store, signer, req := commandFixture(t)
	job := setJobPickup(t, store, req.Input.RequestID, nil)
	clock := s.clock.(*elapsedtest.Fake)

	// Executor wall clock is at st.T0, trailing signer's signedAt by 30 s.
	decidedAt := st.T0
	signedAt := st.T0.Add(30 * time.Second)
	claim := makeCommandClaim(t, job, decidedAt, &signedAt, 15, signedAt, []int{15})

	// 1. Direct unit check on acceptSignatures + JobOnAnswer Held acquisition.
	actor := &commandActor{service: s, id: job.RequestID}
	sentAt := ap.Now{Wall: clock.Wall(), Elapsed: clock.Elapsed()}
	ans := ap.SignerAnswer{SentAt: sentAt, Claim: ap.ClaimSignatures}
	if !actor.acceptSignatures(job, claim, &ans) {
		t.Fatal("acceptSignatures refused valid capped pickup claim")
	}
	wantEnd := signedAt.Add(15 * time.Second)
	if ans.ValidityCap != 15 || len(ans.Windows) != 1 || !ans.Windows[0].Equal(wantEnd) {
		t.Fatalf("answer = %+v; want ValidityCap=15 Windows=[%v]", ans, wantEnd)
	}
	_, mem := ap.JobOnAnswer(job, ap.JobMemory{Approved: true}, ap.JobAction{Kind: ap.JobActClaim, Step: 1, Signed: true}, ans)
	held := mem.Held[1]
	if !held.WallEnd.Equal(wantEnd) || held.ElapsedEnd != sentAt.Elapsed+15*time.Second {
		t.Fatalf("JobOnAnswer Held = %+v; want WallEnd=%v ElapsedEnd=%v", held, wantEnd, sentAt.Elapsed+15*time.Second)
	}

	// 2. End-to-end StartCommandJobs check: advance 14 s during the SSH
	//    handshake (after JobNext already passed K16 and wrote the marker) so
	//    ONLY runner.HoldWindowsWithCap's pre-start guard runs K16. With wall
	//    still 31 s before wantEnd, nominal effTTL (15 s) MUST reject at +14 s;
	//    an uncapped runner Acquire (60 s -> 45 s elapsed) would wrongly dispatch.
	signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
		return claim, nil
	}
	var starts atomic.Int32
	if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
		clock.Advance(14 * time.Second)
		if err := g(); err != nil {
			return -1, &gatessh.PhasedError{Class: "guard_refused"}
		}
		starts.Add(1)
		return 0, nil
	})); err != nil {
		t.Fatal(err)
	}
	final := waitCommand(t, s, job.RequestID, commandFinal)
	if starts.Load() != 0 || final.Steps[0].Result == nil || final.Steps[0].Result.Status != ap.StepExpiredUnexecuted {
		t.Fatalf("expected pre-start guard expired_unexecuted with 0 starts; got starts=%d step=%+v", starts.Load(), final.Steps[0].Result)
	}
}

// TestExecutorPickupTransferAcceptAndRefuse verifies the executor's transfer
// Claim acceptance for pickup drafts, caps, missing signed_at, ts = decided_at,
// and Held acquisition with nominal effTTL.
func TestExecutorPickupTransferAcceptAndRefuse(t *testing.T) {
	t.Parallel()
	s, _ := waiterService(t, 0)
	// Add a second distinct destination server so transfer draft validates.
	destFP := "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	if err := s.servers.Add("dest", registry.Entry{Host: "127.0.0.1", Port: 2223, User: "destuser", Fingerprint: destFP, AddedAt: st.T0}); err != nil {
		t.Fatal(err)
	}
	srcEntry, ok := s.servers.Get("server")
	if !ok {
		t.Fatal("missing fixture server")
	}
	destEntry, ok := s.servers.Get("dest")
	if !ok {
		t.Fatal("missing dest server")
	}
	const (
		srcPath = "/srv/app/secret.env"
		dstPath = "/etc/app/secret.env"
		mode    = "0600"
	)
	var token [32]byte
	token[0] = 7
	draft, err := jobplan.BuildTransfer(jobplan.DraftOptions{
		RequestID:      st.ID(700),
		Reason:         "copy secret file",
		ClaimTokenHash: ap.ClaimTokenHash(token),
		SubmitNotAfter: st.T0.Add(time.Hour),
		Coordinator:    ap.CoordinatorExecutor,
	}, registry.Snapshot("server", srcEntry), srcPath, registry.Snapshot("dest", destEntry), dstPath, mode)
	if err != nil {
		t.Fatal(err)
	}
	draft.MintAtPickup = true
	job := ap.R2{RequestID: draft.RequestID, Draft: draft, Steps: []ap.JobStep{{Ordinal: 1}}}

	var box [32]byte
	_, _ = rand.Read(box[:])
	idPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sendCmd, err := xferwire.EncodeSend(&box, "XferID0123456789abcdef", destFP, srcPath)
	if err != nil {
		t.Fatal(err)
	}
	recvCmd, err := xferwire.EncodeRecv(idPub, "XferID0123456789abcdef", srcEntry.Fingerprint, destFP, mode, dstPath)
	if err != nil {
		t.Fatal(err)
	}
	signLegs := func(base time.Time, ttl int) []string {
		sendWire, err := sigwire.EncodeSigned(make([]byte, 64), asSignerMints(draft, draft.Transfer.Source.Target.ResolvedUser, sigwire.SigPayload{Cmd: sendCmd, Host: srcEntry.Fingerprint, TS: base.Unix(), Exp: base.Unix() + int64(ttl), Nonce: "slc-send-nonce-0123456"}))
		if err != nil {
			t.Fatal(err)
		}
		recvWire, err := sigwire.EncodeSigned(make([]byte, 64), asSignerMints(draft, draft.Transfer.Destination.Target.ResolvedUser, sigwire.SigPayload{Cmd: recvCmd, Host: destFP, TS: base.Unix(), Exp: base.Unix() + int64(ttl), Nonce: "slc-recv-nonce-0123456"}))
		if err != nil {
			t.Fatal(err)
		}
		return []string{sendWire, recvWire}
	}

	decidedAt := st.T0
	signedAt := st.T0.Add(30 * time.Second)
	actor := &commandActor{service: s, id: job.RequestID}
	sentAt := ap.Now{Wall: st.T0, Elapsed: 0}

	// Valid pickup transfer with cap 15.
	ans := ap.SignerAnswer{SentAt: sentAt, Claim: ap.ClaimSignatures}
	claim := approvalwire.ClaimAnswer{
		Status:             ap.ClaimSignatures,
		DecidedAt:          &decidedAt,
		SignedAt:           &signedAt,
		ValidityCapSeconds: 15,
		Signatures:         signLegs(signedAt, 15),
	}
	if !actor.acceptSignatures(job, claim, &ans) {
		t.Fatal("acceptSignatures refused valid capped pickup transfer")
	}
	wantEnd := signedAt.Add(15 * time.Second)
	if ans.ValidityCap != 15 || !ans.Windows[0].Equal(wantEnd) || actor.transferLegs == nil {
		t.Fatalf("transfer answer = %+v (legs=%v); want cap=15 window=%v", ans, actor.transferLegs != nil, wantEnd)
	}
	// Verify JobOnAnswer holds nominal effTTL = 15 s (not 45 s).
	_, mem := ap.JobOnAnswer(job, ap.JobMemory{Approved: true}, ap.JobAction{Kind: ap.JobActClaim, Step: 1, Signed: true}, ans)
	if mem.Held[1].ElapsedEnd != sentAt.Elapsed+15*time.Second {
		t.Fatalf("transfer JobOnAnswer Held.ElapsedEnd = %v; want %v", mem.Held[1].ElapsedEnd, sentAt.Elapsed+15*time.Second)
	}

	// Refusal cases.
	legacyJob := job
	legacyJob.Draft.MintAtPickup = false
	for _, tc := range []struct {
		name  string
		j     ap.R2
		claim approvalwire.ClaimAnswer
	}{
		{"pickup ts equals decided_at", job, approvalwire.ClaimAnswer{Status: ap.ClaimSignatures, DecidedAt: &decidedAt, SignedAt: &signedAt, Signatures: signLegs(decidedAt, ap.MaxTransferTTLSeconds)}},
		{"pickup missing signed_at", job, approvalwire.ClaimAnswer{Status: ap.ClaimSignatures, DecidedAt: &decidedAt, Signatures: signLegs(decidedAt, ap.MaxTransferTTLSeconds)}},
		{"pickup exp+15 without cap", job, approvalwire.ClaimAnswer{Status: ap.ClaimSignatures, DecidedAt: &decidedAt, SignedAt: &signedAt, Signatures: signLegs(signedAt, 15)}},
		{"legacy with signed_at", legacyJob, approvalwire.ClaimAnswer{Status: ap.ClaimSignatures, DecidedAt: &decidedAt, SignedAt: &signedAt, Signatures: signLegs(signedAt, ap.MaxTransferTTLSeconds)}},
		{"legacy with cap 15", legacyJob, approvalwire.ClaimAnswer{Status: ap.ClaimSignatures, DecidedAt: &decidedAt, ValidityCapSeconds: 15, Signatures: signLegs(decidedAt, 15)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &commandActor{service: s, id: tc.j.RequestID}
			var out ap.SignerAnswer
			if a.acceptSignatures(tc.j, tc.claim, &out) {
				t.Fatalf("acceptSignatures accepted %s", tc.name)
			}
		})
	}
}
