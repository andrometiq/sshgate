package signerkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

type slcHarness struct {
	service   *Service
	runtime   *ApprovalRuntime
	engine    *lc.Engine
	clock     *elapsedtest.Fake
	store     *runtimeStore
	signer    *countingApprovalSigner
	pub       ed25519.PublicKey
	uid       uint32
	principal string
}

func newSLCHarness(t *testing.T, start time.Time, xferReg *XferRegistry, snap lc.SnapshotBuilder) *slcHarness {
	t.Helper()
	key, pub := goldenSignerKey()
	signer := &countingApprovalSigner{Signer: key}
	auditLog, err := OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditLog.Close() })
	svc, err := New(Config{Signer: signer, Backend: &StubBackend{}, Audit: auditLog, XferRegistry: xferReg})
	if err != nil {
		t.Fatal(err)
	}
	// Point daemon.NowFunc far away so any accidental wall-clock read instead of
	// spec.At is caught immediately.
	svc.daemon.NowFunc = func() time.Time { return start.Add(365 * 24 * time.Hour) }
	if snap == nil {
		snap = svc.ApprovalSnapshotBuilder()
	}

	clock := elapsedtest.NewFake(start)
	store := &runtimeStore{}
	cfg := runtimeConfig(t, store)
	var eng *lc.Engine
	cfg.NewEngine = func(s lc.Store) (*lc.Engine, error) {
		var err error
		eng, err = lc.New(lc.Config{
			Store:           s,
			Clock:           clock,
			Freezer:         svc.ApprovalFreezer(time.Hour),
			SnapshotBuilder: snap,
			Minter:          svc.ApprovalMinter(),
			XferDigests:     svc.ApprovalXferDigests(),
			AuditWriter:     svc.ApprovalAuditWriter(),
			LegacyService:   cfg.Legacy,
		})
		return eng, err
	}
	rt, err := NewApprovalRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Status(); err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachApprovals(rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.Close() })

	uid := uint32(os.Getuid())
	return &slcHarness{
		service:   svc,
		runtime:   rt,
		engine:    eng,
		clock:     clock,
		store:     store,
		signer:    signer,
		pub:       pub,
		uid:       uid,
		principal: fmt.Sprintf("local-uid:%d", uid),
	}
}

func (h *slcHarness) seedApprovedRecord(t *testing.T, draft ap.ApprovalDraft, cardHandle string, capSeconds int) ap.Summary {
	t.Helper()
	ctx := context.Background()
	sum, err := h.engine.Submit(ctx, h.principal, draft)
	if err != nil {
		t.Fatal(err)
	}
	key := ap.RecordKey(h.principal, draft.RequestID)
	rec, err := h.store.Load(key)
	if err != nil {
		t.Fatal(err)
	}
	// Prepare card and flush outbox cleanly via Apply + engine reload, or drive
	// directly via an in-store approved record? Driving Vote through engine.Vote
	// keeps projections and published state consistent.
	now := ap.Now{Wall: h.clock.Wall(), Elapsed: h.clock.Elapsed()}
	in := ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings}
	for _, cmd := range []ap.Command{
		ap.AssistDone{Unavailable: "test unavailable"},
		ap.BurstStart{},
		ap.BurstDone{PartMsgIDs: []int64{1}},
		ap.CardStart{Handle: cardHandle, ChalHash: ap.ChallengeHash("0123456789abcdef")},
		ap.CardDone{Handle: cardHandle, MsgID: 2},
	} {
		next, ans := ap.Apply(&rec, cmd, now, in)
		if ans.Code != "" || ans.Noise || !ans.Changed {
			t.Fatalf("prepare %T: %+v", cmd, ans)
		}
		rec = next
	}
	if err := h.store.Commit(key, rec); err != nil {
		t.Fatal(err)
	}
	// Reload engine generation so card handle index sees the committed CardStart/CardDone.
	if err := h.engine.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.runtime.rebuild(); err != nil {
		t.Fatal(err)
	}
	var err2 error
	h.engine, err2 = h.runtime.Current()
	if err2 != nil {
		t.Fatal(err2)
	}
	ans, err := h.engine.Vote(ap.CastVote{
		Operator:    st.Operator,
		Decision:    ap.VoteApprove,
		Authn:       "telegram",
		ValidityCap: capSeconds,
		Card:        &ap.CardTap{Handle: cardHandle, Challenge: "0123456789abcdef", MsgID: 2},
	})
	if err != nil || ans.Noise {
		t.Fatalf("vote: %+v %v", ans, err)
	}
	// Flush outbox so Claim is immediately ready (no background flusher loop needed).
	rec, err = h.store.Load(key)
	if err != nil {
		t.Fatal(err)
	}
	next, flushAns := ap.Apply(&rec, ap.Flush{Through: rec.Header.OutboxSeq}, ap.Now{Wall: h.clock.Wall(), Elapsed: h.clock.Elapsed()}, ap.Inputs{Settings: ap.LocalSettings})
	if flushAns.Code != "" {
		t.Fatalf("flush: %+v", flushAns)
	}
	if err := h.store.Commit(key, next); err != nil {
		t.Fatal(err)
	}
	if err := h.engine.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.runtime.rebuild(); err != nil {
		t.Fatal(err)
	}
	h.engine, err = h.runtime.Current()
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func (h *slcHarness) claimSocketRaw(t *testing.T, reqID, planHash string) ([]byte, aw.Response) {
	t.Helper()
	token := st.Token(reqID)
	req := aw.ClaimRequest{
		ApprovalProto: aw.Proto,
		Kind:          aw.KindClaim,
		RequestID:     reqID,
		ClaimToken:    hex.EncodeToString(token[:]),
		PlanHash:      planHash,
	}
	frame := approvalRequestFrame(t, req)
	accepted, client := peerTestConnections(t)
	server := &Server{Handler: h.service}
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	raw := []byte(runPeerTestConnection(t, server, accepted, client))
	resp, err := aw.DecodeLocalResponse(aw.KindClaim, raw)
	if err != nil && resp.Error == nil {
		t.Fatalf("DecodeLocalResponse: %v", err)
	}
	return raw, resp
}

func (h *slcHarness) claimSocket(t *testing.T, reqID, planHash string) ([]byte, aw.Response) {
	t.Helper()
	raw, resp := h.claimSocketRaw(t, reqID, planHash)
	if resp.Error != nil {
		t.Fatalf("unexpected claim error response: %+v", resp.Error)
	}
	return raw, resp
}

func verifySignedEnvelope(t *testing.T, pub ed25519.PublicKey, encoded string) sigwire.SigPayload {
	t.Helper()
	sig, payload, err := sigwire.DecodeSigned(encoded)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	message, err := sigwire.SigningBytes(payload)
	if err != nil || !ed25519.Verify(pub, message, sig) {
		t.Fatalf("signature does not verify for payload %+v", payload)
	}
	return payload
}

func TestSLCPickupClaimEnvelopeAt50sAndCappedAt15s(t *testing.T) {
	t.Parallel()

	t.Run("pickup-uncapped-50s", func(t *testing.T) {
		t.Parallel()
		h := newSLCHarness(t, st.T0, nil, nil)
		draft := approvalDispatchDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/pickup", 60))
		draft.MintAtPickup = true
		sum := h.seedApprovedRecord(t, draft, "aaaaaaaaaaaa", 0)

		// Advance 50 s after vote (inside 60 s pickup window).
		h.clock.Advance(50 * time.Second)
		wantAt := st.T0.Add(50 * time.Second)

		_, resp := h.claimSocketRaw(t, st.ID(1), sum.PlanHash)
		if resp.Error != nil && resp.Error.Code == ap.CodeLifecycleUnavailable {
			t.Logf("claim returned lifecycle_unavailable (Apply dropped MintSpec): %+v", resp.Error)
			t.Fatal("MUTATION-EFFECT apply-drops-mintspec")
		}
		if resp.Error != nil || resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 1 {
			t.Fatalf("claim response = %+v", resp)
		}
		if resp.Claim.DecidedAt == nil || !resp.Claim.DecidedAt.Equal(st.T0) {
			t.Fatalf("DecidedAt = %v, want %v", resp.Claim.DecidedAt, st.T0)
		}
		if resp.Claim.SignedAt == nil || !resp.Claim.SignedAt.Equal(wantAt) {
			t.Fatalf("SignedAt = %v, want %v", resp.Claim.SignedAt, wantAt)
		}
		if resp.Claim.ValidityCapSeconds != 0 {
			t.Fatalf("ValidityCapSeconds = %d, want 0", resp.Claim.ValidityCapSeconds)
		}
		payload := verifySignedEnvelope(t, h.pub, resp.Claim.Signatures[0])
		if payload.TS != wantAt.Unix() {
			t.Logf("envelope TS = %d, want %d (decided_at=%d)", payload.TS, wantAt.Unix(), st.T0.Unix())
			t.Fatal("MUTATION-EFFECT local-minter-signs-at-decided-at")
		}
		if payload.Exp != wantAt.Unix()+60 {
			t.Fatalf("envelope Exp = %d, want %d", payload.Exp, wantAt.Unix()+60)
		}
		if payload.Cmd != "touch /tmp/pickup" {
			t.Fatalf("payload.Cmd = %q", payload.Cmd)
		}
	})

	t.Run("pickup-capped-15s", func(t *testing.T) {
		t.Parallel()
		h := newSLCHarness(t, st.T0, nil, nil)
		draft := approvalDispatchDraft(st.ID(2), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/capped", 60))
		draft.MintAtPickup = true
		sum := h.seedApprovedRecord(t, draft, "bbbbbbbbbbbb", 15)

		h.clock.Advance(50 * time.Second)
		wantAt := st.T0.Add(50 * time.Second)

		_, resp := h.claimSocket(t, st.ID(2), sum.PlanHash)
		if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 1 {
			t.Fatalf("claim response = %+v", resp.Claim)
		}
		if resp.Claim.SignedAt == nil || !resp.Claim.SignedAt.Equal(wantAt) || resp.Claim.ValidityCapSeconds != 15 {
			t.Fatalf("SignedAt=%v Cap=%d, want %v / 15", resp.Claim.SignedAt, resp.Claim.ValidityCapSeconds, wantAt)
		}
		payload := verifySignedEnvelope(t, h.pub, resp.Claim.Signatures[0])
		if payload.Exp != wantAt.Unix()+15 {
			t.Logf("capped envelope = {TS:%d Exp:%d}, want {TS:%d Exp:%d}", payload.TS, payload.Exp, wantAt.Unix(), wantAt.Unix()+15)
			t.Fatal("MUTATION-EFFECT local-minter-uses-plan-ttls")
		}
		if payload.TS != wantAt.Unix() {
			t.Fatalf("capped envelope TS = %d, want %d", payload.TS, wantAt.Unix())
		}
	})

	t.Run("pickup-mixed-steps-cap-30s", func(t *testing.T) {
		t.Parallel()
		h := newSLCHarness(t, st.T0, nil, nil)
		draft := approvalDispatchDraft(st.ID(3), ap.CoordinatorExecutor, st.T0,
			st.Read("uptime"), st.Write("touch /tmp/short", 20), st.Write("touch /tmp/long", 60))
		draft.MintAtPickup = true
		sum := h.seedApprovedRecord(t, draft, "cccccccccccc", 30)

		h.clock.Advance(35 * time.Second)
		wantAt := st.T0.Add(35 * time.Second)

		_, resp := h.claimSocket(t, st.ID(3), sum.PlanHash)
		if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 2 {
			t.Fatalf("claim response = %+v", resp.Claim)
		}
		p0 := verifySignedEnvelope(t, h.pub, resp.Claim.Signatures[0])
		p1 := verifySignedEnvelope(t, h.pub, resp.Claim.Signatures[1])
		if p0.TS != wantAt.Unix() || p0.Exp != wantAt.Unix()+20 {
			t.Fatalf("leg 0 = {TS:%d Exp:%d}, want +20", p0.TS, p0.Exp)
		}
		if p1.TS != wantAt.Unix() || p1.Exp != wantAt.Unix()+30 {
			t.Fatalf("leg 1 = {TS:%d Exp:%d}, want +30", p1.TS, p1.Exp)
		}
	})

	t.Run("pickup-transfer-capped-120s", func(t *testing.T) {
		t.Parallel()
		registry, err := LoadXferRegistry(filepath.Join(t.TempDir(), "registry.json"))
		if err != nil {
			t.Fatal(err)
		}
		validFP := func(b byte) string {
			buf := make([]byte, 32)
			buf[0] = b
			return "SHA256:" + base64.RawStdEncoding.EncodeToString(buf)
		}
		fps := map[string]string{"web-1": validFP(1), "db-1": validFP(2)}
		for i, alias := range []string{"web-1", "db-1"} {
			var box [32]byte
			box[0] = byte(i + 1)
			identity := make(ed25519.PublicKey, 32)
			identity[0] = byte(i + 3)
			if err := registry.Register(fps[alias], "registered-"+alias, xfer.BoxPublicText(&box), xfer.IDPublicText(identity)); err != nil {
				t.Fatal(err)
			}
		}
		draft := st.JobDraft(st.ID(4), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/a", 60))
		endpoint := func(alias, path string) ap.TransferEndpoint {
			target := st.Route(alias)
			target.TrustedHostFingerprint = fps[alias]
			return ap.TransferEndpoint{Target: target, RegistryEntryDigest: target.Digest(), Path: path}
		}
		draft.Kind, draft.CommandJob = ap.KindTransfer, nil
		draft.MintAtPickup = true
		draft.Transfer = &ap.Transfer{
			Source:              endpoint("web-1", "/etc/secret"),
			Destination:         endpoint("db-1", "/srv/secret"),
			Mode:                ap.TransferMode,
			SignatureTTLSeconds: 300,
		}
		h := newSLCHarness(t, st.T0, registry, nil)
		sum := h.seedApprovedRecord(t, draft, "dddddddddddd", 120)

		h.clock.Advance(45 * time.Second)
		wantAt := st.T0.Add(45 * time.Second)

		_, resp := h.claimSocket(t, st.ID(4), sum.PlanHash)
		if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 2 {
			t.Fatalf("transfer claim response = %+v", resp.Claim)
		}
		if resp.Claim.SignedAt == nil || !resp.Claim.SignedAt.Equal(wantAt) || resp.Claim.ValidityCapSeconds != 120 {
			t.Fatalf("SignedAt=%v Cap=%d, want %v / 120", resp.Claim.SignedAt, resp.Claim.ValidityCapSeconds, wantAt)
		}
		for i, encoded := range resp.Claim.Signatures {
			p := verifySignedEnvelope(t, h.pub, encoded)
			if p.TS != wantAt.Unix() || p.Exp != wantAt.Unix()+120 {
				t.Fatalf("transfer leg %d = {TS:%d Exp:%d}, want {TS:%d Exp:%d}", i, p.TS, p.Exp, wantAt.Unix(), wantAt.Unix()+120)
			}
		}
	})
}

func TestSLCLegacyClaimGoldenUnchanged(t *testing.T) {
	// Mutates package-level randRead to match frozen wantSignHostGolden, so not parallel.
	original := randRead
	defer func() { randRead = original }()

	at := goldenNow().UTC()
	h := newSLCHarness(t, at, nil, runtimeSnapshot{})
	draft := st.JobDraft(st.ID(1), ap.CoordinatorExecutor, at, st.Write(goldenCmd, int(goldenTTL)))
	step := &draft.CommandJob.Steps[0]
	step.Target.TrustedHostFingerprint = goldenHostFP
	step.RegistryEntryDigest = step.Target.Digest()
	// Legacy record: MintAtPickup stays false.
	sum := h.seedApprovedRecord(t, draft, "eeeeeeeeeeee", 0)

	// Advance 10 s after approval: legacy Claim must still sign at decided_at (goldenNow).
	h.clock.Advance(10 * time.Second)
	randRead = fixedEntropy()

	raw, resp := h.claimSocket(t, st.ID(1), sum.PlanHash)
	if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 1 {
		t.Fatalf("legacy claim = %+v", resp.Claim)
	}
	if resp.Claim.DecidedAt == nil || !resp.Claim.DecidedAt.Equal(at) {
		t.Fatalf("DecidedAt = %v, want %v", resp.Claim.DecidedAt, at)
	}
	if resp.Claim.SignedAt != nil || resp.Claim.ValidityCapSeconds != 0 {
		t.Fatalf("legacy claim carried v0.4 fields: SignedAt=%v Cap=%d", resp.Claim.SignedAt, resp.Claim.ValidityCapSeconds)
	}
	if bytes.Contains(raw, []byte(`"signed_at"`)) || bytes.Contains(raw, []byte(`"validity_cap_seconds"`)) {
		t.Fatalf("legacy claim frame serialized v0.4 fields: %s", raw)
	}
	if resp.Claim.Signatures[0] != wantSignHostGolden {
		t.Fatalf("legacy claim envelope changed:\n got %s\nwant %s", resp.Claim.Signatures[0], wantSignHostGolden)
	}
}

func TestSLCRevokeRecordBeforeClaimRecordsZeroSignCalls(t *testing.T) {
	t.Parallel()
	for _, pickup := range []bool{true, false} {
		name := "legacy"
		if pickup {
			name = "pickup"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newSLCHarness(t, st.T0, nil, nil)
			draft := approvalDispatchDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/never-signed", 60))
			draft.MintAtPickup = pickup
			sum := h.seedApprovedRecord(t, draft, "ffffffffffff", 0)

			res, err := h.engine.RevokeRecord(sum.RecordHandle, st.Admin)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Revoked || res.NotLive || res.Effect != lc.RevokeEffectNothingSigned {
				t.Fatalf("RevokeRecord = %+v", res)
			}

			_, resp := h.claimSocket(t, st.ID(1), sum.PlanHash)
			if resp.Claim == nil || resp.Claim.Status != ap.ClaimMaterializationError || resp.Claim.Reason != ap.MintReasonRevoked || len(resp.Claim.Signatures) != 0 {
				t.Fatalf("claim after revoke = %+v", resp.Claim)
			}
			if h.signer.calls != 0 {
				t.Fatalf("signer seam recorded %d sign calls after pre-claim revoke, want 0", h.signer.calls)
			}
		})
	}
}

func TestSLCApprovalMinterSpecValidation(t *testing.T) {
	t.Parallel()
	service, draft := adapterTransfer(t, st.T0)
	cmdPlan := st.Freeze(st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/a", 60)), st.PrincipalA, st.T0, time.Hour)
	xferPlan, err := service.ApprovalFreezer(time.Hour).Freeze(context.Background(), draft, st.PrincipalA, "", st.T0, lc.ServerView{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		plan ap.ApprovalPlanV1
		spec ap.MintSpec
	}{
		{"zero-at", cmdPlan, ap.MintSpec{TTLs: []int{60}}},
		{"missing-ttl", cmdPlan, ap.MintSpec{At: st.T0}},
		{"extra-ttl", cmdPlan, ap.MintSpec{At: st.T0, TTLs: []int{60, 60}}},
		{"zero-ttl", cmdPlan, ap.MintSpec{At: st.T0, TTLs: []int{0}}},
		{"widening-ttl", cmdPlan, ap.MintSpec{At: st.T0, TTLs: []int{61}}},
		{"xfer-wrong-count", xferPlan, ap.MintSpec{At: st.T0, TTLs: []int{30}}},
		{"xfer-mismatched-ttls", xferPlan, ap.MintSpec{At: st.T0, TTLs: []int{30, 15}}},
		{"xfer-widening-ttl", xferPlan, ap.MintSpec{At: st.T0, TTLs: []int{38, 38}}},
		{"xfer-zero-ttl", xferPlan, ap.MintSpec{At: st.T0, TTLs: []int{0, 0}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := service.daemon.Signer.(*countingApprovalSigner).calls
			sigs, err := service.ApprovalMinter().Mint(context.Background(), tc.plan, tc.spec)
			var coded *ap.CodeError
			if !errors.As(err, &coded) || coded.Code != ap.CodeInvalidRequest || len(sigs) != 0 {
				t.Fatalf("Mint(%s) = (%v, %v), want invalid_request", tc.name, sigs, err)
			}
			if service.daemon.Signer.(*countingApprovalSigner).calls != before {
				t.Fatalf("invalid spec reached custody")
			}
		})
	}
}
