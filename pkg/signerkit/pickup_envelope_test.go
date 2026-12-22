package signerkit

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// v1Envelope is the envelope every released signer emits, built here without
// sigwire: the signature covers the bare JSON.
func v1Envelope(t *testing.T, key ed25519.PrivateKey, p sigwire.SigPayload) string {
	t.Helper()
	raw, err := json.Marshal(struct {
		Cmd    string `json:"cmd"`
		TS     int64  `json:"ts"`
		Exp    int64  `json:"exp"`
		Nonce  string `json:"nonce"`
		Host   string `json:"host,omitempty"`
		Reveal bool   `json:"reveal,omitempty"`
	}{p.Cmd, p.TS, p.Exp, p.Nonce, p.Host, p.Reveal})
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	return "SSHGATE_SIG:" + encoding.EncodeToString(ed25519.Sign(key, raw)) + ":" + encoding.EncodeToString(raw)
}

func signKeyset(t *testing.T, pub ed25519.PublicKey) *keyset.Keyset {
	t.Helper()
	keys, err := keyset.FromLegacyPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// claimTransferDraft is a transfer between two enrolled endpoints whose
// fingerprints the claim wire accepts.
func claimTransferDraft(t *testing.T) (*XferRegistry, ap.ApprovalDraft) {
	t.Helper()
	registry, err := LoadXferRegistry(filepath.Join(t.TempDir(), "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(alias, path string, seed byte) ap.TransferEndpoint {
		var box [32]byte
		box[0] = seed
		identity := make(ed25519.PublicKey, ed25519.PublicKeySize)
		identity[0] = seed + 10
		target := st.Route(alias)
		target.TrustedHostFingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(identity)
		if err := registry.Register(target.TrustedHostFingerprint, alias, xfer.BoxPublicText(&box), xfer.IDPublicText(identity)); err != nil {
			t.Fatal(err)
		}
		return ap.TransferEndpoint{Target: target, RegistryEntryDigest: target.Digest(), Path: path}
	}
	draft := st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("unused", 60))
	draft.Kind, draft.CommandJob = ap.KindTransfer, nil
	draft.Transfer = &ap.Transfer{Source: endpoint("web-1", "/etc/secret", 1), Destination: endpoint("db-1", "/srv/secret", 2),
		Mode: ap.TransferMode, SignatureTTLSeconds: 60}
	return registry, draft
}

// TestClaimEnvelopeVersionFollowsRecordAndCommand claims every kind of approved
// record over the signer socket and checks each envelope that comes back.
func TestClaimEnvelopeVersionFollowsRecordAndCommand(t *testing.T) {
	t.Parallel()
	admin := func(command string) st.StepSpec {
		return st.StepSpec{Route: ap.RouteSignedAdmin, Command: command, TTL: 60, Alias: "web-1"}
	}
	command, reveal := st.Write("touch /tmp/a", 60), st.Reveal("cat /etc/token")
	update, revoke := admin("SSHGATE_UPDATE "+strings.Repeat("a", 64)), admin("SSHGATE_REVOKE")
	const v1 = sigwire.Context("")
	for _, tc := range []struct {
		name   string
		steps  []st.StepSpec // none: a transfer
		pickup bool
		want   []sigwire.Context
	}{
		{"pickup-command", []st.StepSpec{command}, true, []sigwire.Context{sigwire.ContextExec}},
		{"pickup-reveal", []st.StepSpec{reveal}, true, []sigwire.Context{sigwire.ContextExec}},
		{"pickup-command-and-reveal", []st.StepSpec{command, reveal}, true, []sigwire.Context{sigwire.ContextExec, sigwire.ContextExec}},
		{"pickup-transfer", nil, true, []sigwire.Context{sigwire.ContextXfer, sigwire.ContextXfer}},
		{"pickup-update", []st.StepSpec{update}, true, []sigwire.Context{v1}},
		{"pickup-revoke", []st.StepSpec{revoke}, true, []sigwire.Context{v1}},
		{"legacy-command", []st.StepSpec{command}, false, []sigwire.Context{v1}},
		{"legacy-reveal", []st.StepSpec{reveal}, false, []sigwire.Context{v1}},
		{"legacy-transfer", nil, false, []sigwire.Context{v1, v1}},
		{"legacy-update", []st.StepSpec{update}, false, []sigwire.Context{v1}},
		{"legacy-revoke", []st.StepSpec{revoke}, false, []sigwire.Context{v1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var registry *XferRegistry
			var draft ap.ApprovalDraft
			if tc.steps == nil {
				registry, draft = claimTransferDraft(t)
			} else {
				draft = approvalDispatchDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, tc.steps...)
			}
			draft.MintAtPickup = tc.pickup
			h := newSLCHarness(t, st.T0, registry, nil)
			summary := h.seedApprovedRecord(t, draft, "aaaaaaaaaaaa", 0)

			record, err := h.store.Load(ap.RecordKey(h.principal, draft.RequestID))
			if err != nil {
				t.Fatal(err)
			}
			var want []sigwire.SigPayload
			if transfer := record.Payload.Plan.Transfer; transfer != nil {
				want = []sigwire.SigPayload{
					{Cmd: transfer.SendCommand, Host: transfer.Source.Target.TrustedHostFingerprint},
					{Cmd: transfer.RecvCommand, Host: transfer.Destination.Target.TrustedHostFingerprint},
				}
			} else {
				for _, step := range record.Payload.Plan.CommandJob.Steps {
					want = append(want, sigwire.SigPayload{Cmd: step.ExactCommand, Host: step.Target.TrustedHostFingerprint, Reveal: step.Route == ap.RouteSignedReveal})
				}
			}

			h.clock.Advance(10 * time.Second)
			_, resp := h.claimSocket(t, draft.RequestID, summary.PlanHash)
			if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != len(tc.want) {
				t.Fatalf("claim = %+v, want %d signatures", resp.Claim, len(tc.want))
			}
			signedAt := st.T0
			if tc.pickup {
				signedAt = st.T0.Add(10 * time.Second)
			}
			key, _ := goldenSignerKey()
			for i, envelope := range resp.Claim.Signatures {
				_, got, err := sigwire.DecodeSigned(envelope)
				if err != nil {
					t.Fatal(err)
				}
				expected := want[i]
				expected.TS, expected.Exp, expected.Nonce = signedAt.Unix(), signedAt.Unix()+60, got.Nonce
				if tc.want[i] != v1 {
					expected.V, expected.Ctx, expected.Kid = sigwire.EnvelopeV2, string(tc.want[i]), sigwire.KeyID(h.pub)
					if got.V == sigwire.EnvelopeV1 {
						t.Logf("envelope %d is v1: %+v", i, got)
						t.Fatal("MUTATION-EFFECT local-minter-ignores-pickup")
					}
				} else if legacy := v1Envelope(t, key, got); envelope != legacy {
					t.Fatalf("envelope %d is not the released v1 form:\n got %s\nwant %s", i, envelope, legacy)
				}
				if got != expected {
					t.Fatalf("envelope %d = %+v, want %+v", i, got, expected)
				}
				verified, err := gate.VerifyKeyset(envelope, signKeyset(t, h.pub), h.clock.Wall(), []string{expected.Host})
				if err != nil || verified != (gate.Verified{Cmd: expected.Cmd, Reveal: expected.Reveal}) {
					t.Fatalf("gate verified envelope %d as %+v, %v", i, verified, err)
				}
			}
		})
	}
}

func pickupPlans(t *testing.T) (*Service, map[string]ap.ApprovalPlanV1) {
	t.Helper()
	service, transferDraft := adapterTransfer(t, st.T0)
	transferDraft.MintAtPickup = true
	transfer, err := service.ApprovalFreezer(time.Hour).Freeze(context.Background(), transferDraft, st.PrincipalA, "", st.T0)
	if err != nil {
		t.Fatal(err)
	}
	commandDraft := st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/a", 60), st.Reveal("cat /etc/token"))
	commandDraft.MintAtPickup = true
	return service, map[string]ap.ApprovalPlanV1{
		"command":  st.Freeze(commandDraft, st.PrincipalA, st.T0, time.Hour),
		"transfer": transfer,
	}
}

func TestPickupKidFollowsRotation(t *testing.T) {
	t.Parallel()
	service, plans := pickupPlans(t)
	_, oldPub := goldenSignerKey()
	next, newPub := altSignerKey()
	mintedBy := func(plan ap.ApprovalPlanV1, pub ed25519.PublicKey) {
		t.Helper()
		envelopes, err := service.ApprovalMinter().Mint(context.Background(), plan, planMintSpec(plan, st.T0))
		if err != nil || len(envelopes) != 2 {
			t.Fatalf("mint = %d envelopes, %v", len(envelopes), err)
		}
		for _, envelope := range envelopes {
			_, payload, err := sigwire.DecodeSigned(envelope)
			if err != nil {
				t.Fatal(err)
			}
			if payload.Kid != sigwire.KeyID(pub) {
				t.Logf("kid = %q, want %q", payload.Kid, sigwire.KeyID(pub))
				t.Fatal("MUTATION-EFFECT kid-from-configured-key")
			}
			if _, err := gate.VerifyKeyset(envelope, signKeyset(t, pub), st.T0, []string{payload.Host}); err != nil {
				t.Fatalf("envelope does not verify under the key it names: %v", err)
			}
		}
	}
	for _, plan := range plans {
		mintedBy(plan, oldPub)
	}
	if err := service.RotateTo(next); err != nil {
		t.Fatal(err)
	}
	for _, plan := range plans {
		mintedBy(plan, newPub)
	}
}

// TestPickupKidNamesTheKeyThatSigned rotates while a signature is being made: the
// kid must not come from one key and the signature from the other.
func TestPickupKidNamesTheKeyThatSigned(t *testing.T) {
	t.Parallel()
	for name, sign := range map[string]func(*Service) (string, error){
		"local": func(s *Service) (string, error) {
			signatures, err := s.daemon.signAtV([]signRequestCmd{{Cmd: "id", TTLSec: 60, Host: "SHA256:x"}}, st.T0.Unix(), true)
			if err != nil {
				return "", err
			}
			return signatures[0].Sig, nil
		},
		"hosted": func(s *Service) (string, error) {
			signatures, err := s.SignApprovedV([]HostedSignCommand{{Cmd: "id", TTLSeconds: 60, HostKeyFP: "SHA256:x"}}, st.T0, true)
			if err != nil {
				return "", err
			}
			return signatures[0].Sig, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, pub := goldenSignerKey()
			next, _ := altSignerKey()
			blocked := newBlockingSigner(key)
			service, err := New(Config{Signer: blocked, Audit: NewAppendOnlySink(io.Discard)})
			if err != nil {
				t.Fatal(err)
			}
			var envelope string
			signed, rotated := make(chan error, 1), make(chan error, 1)
			go func() {
				var err error
				envelope, err = sign(service)
				signed <- err
			}()
			<-blocked.entered
			go func() { rotated <- service.RotateTo(next) }()
			select {
			case err := <-rotated:
				t.Fatalf("RotateTo returned during a signature: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			close(blocked.release)
			if err := <-signed; err != nil {
				t.Fatal(err)
			}
			if err := <-rotated; err != nil {
				t.Fatal(err)
			}
			if _, err := gate.VerifyKeyset(envelope, signKeyset(t, pub), st.T0, []string{"SHA256:x"}); err != nil {
				t.Fatalf("envelope does not verify under the key that signed: %v", err)
			}
		})
	}
}

func TestLockedSignerMintsNoPickupEnvelope(t *testing.T) {
	t.Parallel()
	service, plans := pickupPlans(t)
	if err := service.Lock("incident", Operator{ID: "op"}); err != nil {
		t.Fatal(err)
	}
	for name, plan := range plans {
		envelopes, err := service.ApprovalMinter().Mint(context.Background(), plan, planMintSpec(plan, st.T0))
		if !errors.Is(err, ErrLocked) || len(envelopes) != 0 {
			t.Fatalf("%s: mint under Lock = %v, %v; want ErrLocked", name, envelopes, err)
		}
	}
	if calls := service.daemon.Signer.(*countingApprovalSigner).calls; calls != 0 {
		t.Fatalf("locked signer made %d signatures", calls)
	}
}

// rsaPublicSigner reports a public key that cannot name an Ed25519 kid.
type rsaPublicSigner struct{ countingApprovalSigner }

func (*rsaPublicSigner) Public() crypto.PublicKey { return &rsa.PublicKey{} }

func TestPickupRefusesSignerWithoutEd25519PublicKey(t *testing.T) {
	t.Parallel()
	key, pub := goldenSignerKey()
	signer := &rsaPublicSigner{countingApprovalSigner{Signer: key}}
	daemon := &Daemon{Signer: signer}
	commands := []signRequestCmd{{Cmd: "id", TTLSec: 60, Host: "SHA256:x"}}

	if signatures, err := daemon.signAtV(commands, st.T0.Unix(), true); !errors.Is(err, ErrInvalidSignerPublicKey) || signatures != nil || signer.calls != 0 {
		t.Fatalf("pickup signing = %v, %v after %d calls; want ErrInvalidSignerPublicKey and none", signatures, err, signer.calls)
	}
	// The legacy path never needed the public key and must keep working.
	signatures, err := daemon.signAt(commands, st.T0.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.VerifyKeyset(signatures[0].Sig, signKeyset(t, pub), st.T0, []string{"SHA256:x"}); err != nil {
		t.Fatal(err)
	}
}
