package hosted

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

func adminStep(command string) statetest.StepSpec {
	return statetest.StepSpec{Route: ap.RouteSignedAdmin, Command: command, TTL: 60, Alias: "web-1"}
}

func hostedStepDraft(spec statetest.StepSpec, pickup bool) ap.ApprovalDraft {
	draft := statetest.JobDraft(statetest.ID(1), ap.CoordinatorExecutor, statetest.T0, spec)
	step := &draft.CommandJob.Steps[0]
	digest := sha256.Sum256([]byte(step.Target.ServerAlias))
	step.Target.TrustedHostFingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
	step.RegistryEntryDigest = step.Target.Digest()
	draft.MintAtPickup = pickup
	return draft
}

// approveAndClaim takes draft through submit, the human vote and the machine
// claim, all but the submit over HTTP.
func (f *slcHostedFixture) approveAndClaim(t *testing.T, draft ap.ApprovalDraft, beforeClaim func()) *aw.ClaimAnswer {
	t.Helper()
	if _, err := f.e.Submit(context.Background(), "client", "", draft); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.e.mutate(context.Background(), approvalKey(1), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	if w := f.voteWithCap(t, readApproval(t, f.db, 1).RecordHandle, "approve", 0); w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	f.flushRecord(t, 1)
	beforeClaim()
	return approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 1)).Claim
}

// TestHostedClaimEnvelopeVersionFollowsRecordAndCommand is the hosted half of
// signerkit's TestClaimEnvelopeVersionFollowsRecordAndCommand.
func TestHostedClaimEnvelopeVersionFollowsRecordAndCommand(t *testing.T) {
	t.Parallel()
	command := statetest.Write("touch /tmp/a", 60)
	update, revoke := adminStep("SSHGATE_UPDATE "+strings.Repeat("a", 64)), adminStep("SSHGATE_REVOKE")
	const v1 = sigwire.Context("")
	for _, tc := range []struct {
		name   string
		step   statetest.StepSpec
		pickup bool
		want   sigwire.Context
	}{
		{"pickup-command", command, true, sigwire.ContextExec},
		{"pickup-update", update, true, v1},
		{"pickup-revoke", revoke, true, v1},
		{"legacy-command", command, false, v1},
		{"legacy-update", update, false, v1},
		{"legacy-revoke", revoke, false, v1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSLCHostedFixture(t, false)
			key := f.useFreshKey(t)
			draft := hostedStepDraft(tc.step, tc.pickup)
			claim := f.approveAndClaim(t, draft, func() { f.clock.Advance(10 * time.Second) })
			if claim == nil || claim.Status != ap.ClaimSignatures || len(claim.Signatures) != 1 {
				t.Fatalf("claim = %+v", claim)
			}
			envelope := claim.Signatures[0]
			_, got, err := sigwire.DecodeSigned(envelope)
			if err != nil {
				t.Fatal(err)
			}
			host := draft.CommandJob.Steps[0].Target.TrustedHostFingerprint
			expected := sigwire.SigPayload{Cmd: tc.step.Command, Host: host, TS: claim.DecidedAt.Unix(), Nonce: got.Nonce}
			if tc.pickup {
				expected.TS = claim.SignedAt.Unix()
			}
			expected.Exp = expected.TS + 60
			if tc.want != v1 {
				if got.V == sigwire.EnvelopeV1 {
					t.Logf("envelope is v1: %+v", got)
					t.Fatal("MUTATION-EFFECT hosted-minter-ignores-pickup")
				}
				expected.V, expected.Ctx, expected.Kid, expected.User = sigwire.EnvelopeV2, string(tc.want), sigwire.KeyID(f.pub), "deploy"
			} else if legacy := releasedV1Envelope(t, key, got); envelope != legacy {
				t.Fatalf("envelope is not the released v1 form:\n got %s\nwant %s", envelope, legacy)
			}
			if got != expected {
				t.Fatalf("envelope = %+v, want %+v", got, expected)
			}
			keys, err := keyset.FromLegacyPubKey(f.pub)
			if err != nil {
				t.Fatal(err)
			}
			verified, err := gate.VerifyKeyset(envelope, keys, f.clock.Wall(), []string{host}, "deploy")
			if tc.name == "legacy-command" {
				if !errors.Is(err, gate.ErrOldEnvelope) {
					t.Fatalf("gate verified an old-style envelope as %+v, %v", verified, err)
				}
				return
			}
			if err != nil || verified != (gate.Verified{Cmd: tc.step.Command}) {
				t.Fatalf("gate verified %+v, %v", verified, err)
			}
		})
	}
}

// The hosted half of signerkit's TestPickupEnvelopeNamesTheAccount.
func TestPickupEnvelopeNamesTheAccount(t *testing.T) {
	t.Parallel()
	for _, pickup := range []bool{true, false} {
		f := newSLCHostedFixture(t, false)
		draft := hostedStepDraft(statetest.Write("touch /tmp/a", 60), pickup)
		step := &draft.CommandJob.Steps[0]
		account := "user@example.com" + strings.Repeat("x", sigwire.MaxUserLen-len("user@example.com"))
		step.Target.ResolvedUser = account
		step.RegistryEntryDigest = step.Target.Digest()
		claim := f.approveAndClaim(t, draft, func() {})
		if claim == nil || len(claim.Signatures) != 1 {
			t.Fatalf("claim = %+v", claim)
		}
		_, got, err := sigwire.DecodeSigned(claim.Signatures[0])
		if err != nil {
			t.Fatal(err)
		}
		if !pickup {
			account = ""
		}
		if got.User != account {
			t.Errorf("pickup %v: the envelope is for account %q, want %q", pickup, got.User, account)
		}
	}
}

// useFreshKey rotates the fixture's signer to a key the test holds.
func (f *slcHostedFixture) useFreshKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.core.RotateTo(key); err != nil {
		t.Fatal(err)
	}
	f.pub = pub
	return key
}

// releasedV1Envelope signs p's bare JSON, as every released signer does.
func releasedV1Envelope(t *testing.T, key ed25519.PrivateKey, p sigwire.SigPayload) string {
	t.Helper()
	raw, err := json.Marshal(struct {
		Cmd   string `json:"cmd"`
		TS    int64  `json:"ts"`
		Exp   int64  `json:"exp"`
		Nonce string `json:"nonce"`
		Host  string `json:"host"`
	}{p.Cmd, p.TS, p.Exp, p.Nonce, p.Host})
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	return "SSHGATE_SIG:" + encoding.EncodeToString(ed25519.Sign(key, raw)) + ":" + encoding.EncodeToString(raw)
}

func hostedPlan(draft ap.ApprovalDraft) ap.ApprovalPlanV1 {
	return statetest.Freeze(draft, "client", statetest.T0, time.Hour)
}

func TestHostedPickupKidFollowsRotation(t *testing.T) {
	t.Parallel()
	oldPub, oldKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: oldKey, Audit: signerkit.NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	plan := hostedPlan(hostedStepDraft(statetest.Write("touch /tmp/a", 60), true))
	mintedBy := func(pub ed25519.PublicKey) {
		t.Helper()
		envelopes, err := ApprovalV2Minter{Core: core}.Mint(context.Background(), plan, ap.MintSpec{At: statetest.T0, TTLs: []int{60}})
		if err != nil || len(envelopes) != 1 {
			t.Fatalf("mint = %d envelopes, %v", len(envelopes), err)
		}
		_, payload, err := sigwire.DecodeSigned(envelopes[0])
		if err != nil {
			t.Fatal(err)
		}
		if payload.Kid != sigwire.KeyID(pub) {
			t.Logf("kid = %q, want %q", payload.Kid, sigwire.KeyID(pub))
			t.Fatal("MUTATION-EFFECT kid-from-configured-key")
		}
		keys, err := keyset.FromLegacyPubKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gate.VerifyKeyset(envelopes[0], keys, statetest.T0, []string{payload.Host}, payload.User); err != nil {
			t.Fatalf("envelope does not verify under the key it names: %v", err)
		}
	}
	mintedBy(oldPub)
	if err := core.RotateTo(newKey); err != nil {
		t.Fatal(err)
	}
	mintedBy(newPub)
}

func TestHostedLockedSignerMintsNoPickupEnvelope(t *testing.T) {
	t.Parallel()
	f := newSLCHostedFixture(t, false)
	claim := f.approveAndClaim(t, hostedStepDraft(statetest.Write("touch /tmp/a", 60), true), func() {
		if err := f.core.Lock("incident", signerkit.Operator{ID: "op"}); err != nil {
			t.Fatal(err)
		}
	})
	if claim == nil || claim.Status != ap.ClaimMaterializationError || claim.Reason != ap.MintReasonSigningFailed || len(claim.Signatures) != 0 {
		t.Fatalf("claim from a locked signer = %+v", claim)
	}
}

// hostedTransferPlan is a valid pickup transfer, frozen by the core that owns the
// transfer registry.
func hostedTransferPlan(t *testing.T) ap.ApprovalPlanV1 {
	t.Helper()
	registry, err := signerkit.LoadXferRegistry(filepath.Join(t.TempDir(), "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(alias, path string, seed byte) ap.TransferEndpoint {
		var box [32]byte
		box[0] = seed
		identity := make(ed25519.PublicKey, ed25519.PublicKeySize)
		identity[0] = seed + 10
		target := statetest.Route(alias)
		if err := registry.Register(target.TrustedHostFingerprint, alias, xfer.BoxPublicText(&box), xfer.IDPublicText(identity)); err != nil {
			t.Fatal(err)
		}
		return ap.TransferEndpoint{Target: target, RegistryEntryDigest: target.Digest(), Path: path}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard), XferRegistry: registry})
	if err != nil {
		t.Fatal(err)
	}
	draft := hostedStepDraft(statetest.Write("unused", 60), true)
	draft.Kind, draft.CommandJob = ap.KindTransfer, nil
	draft.Transfer = &ap.Transfer{Source: endpoint("web-1", "/etc/secret", 1), Destination: endpoint("db-1", "/srv/secret", 2),
		Mode: ap.TransferMode, SignatureTTLSeconds: 60}
	plan, err := core.ApprovalFreezer(time.Hour).Freeze(context.Background(), draft, "client", "", statetest.T0, lifecycle.ServerView{})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	return plan
}

// TestHostedPickupRefusals: the hosted signer still mints no reveal and no
// transfer, and a core that cannot sign pickup records is never asked to sign one
// as v1.
func TestHostedPickupRefusals(t *testing.T) {
	t.Parallel()
	transferPlan := hostedTransferPlan(t)
	for name, tc := range map[string]struct {
		plan ap.ApprovalPlanV1
		want ap.Code
	}{
		"reveal":       {hostedPlan(hostedStepDraft(statetest.Reveal("cat /etc/token"), true)), ap.CodeInvalidRequest},
		"transfer":     {transferPlan, ap.CodeInvalidRequest},
		"v1-only-core": {hostedPlan(hostedStepDraft(statetest.Write("touch /tmp/a", 60), true)), ap.CodeLifecycleUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			core := &approvalMintCore{}
			envelopes, err := ApprovalV2Minter{Core: core}.Mint(context.Background(), tc.plan, ap.MintSpec{At: statetest.T0, TTLs: []int{60}})
			if len(envelopes) != 0 || core.calls != 0 {
				t.Fatalf("mint = %v after %d signing calls, want none", envelopes, core.calls)
			}
			requireApprovalCode(t, err, tc.want)
		})
	}
}

// TestHostedKeysetPickup claims a key set record over HTTP. A signer with its
// key files answers with a line that the host's gate accepts, and one without
// them signs nothing.
func TestHostedKeysetPickup(t *testing.T) {
	t.Parallel()
	keyPath := filepath.Join(t.TempDir(), "gate.key")
	if err := signerkit.GenerateKeyPair(keyPath, keyPath+".pub"); err != nil {
		t.Fatal(err)
	}
	files, err := signerkit.RotateKeyFiles(keyPath, keyPath+".pub", signerkit.RotateKeyNew)
	if err != nil {
		t.Fatal(err)
	}
	key, err := signerkit.LoadKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	change := ap.KeysetChange{From: []ed25519.PublicKey{files.Active}, To: []ed25519.PublicKey{files.Active, files.Other}}
	draft := hostedStepDraft(adminStep(change.String()), true)
	draft.Coordinator, draft.CommandJob.StopPolicy, draft.CommandJob.MaxOutputBytes = ap.CoordinatorInProcessSync, ap.StopNever, 0
	claimFrom := func(keyPath string) (*slcHostedFixture, *aw.ClaimAnswer) {
		core, err := signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard), SigningKeyPath: keyPath})
		if err != nil {
			t.Fatal(err)
		}
		f := newSLCHostedFixture(t, false)
		f.e.config.Minter = ApprovalV2Minter{Core: core}
		return f, f.approveAndClaim(t, draft, func() { f.clock.Advance(10 * time.Second) })
	}

	f, claim := claimFrom(keyPath)
	if claim == nil || claim.Status != ap.ClaimSignatures || len(claim.Signatures) != 1 {
		t.Fatalf("claim = %+v", claim)
	}
	update, err := keyset.ParseUpdateLine(claim.Signatures[0])
	if err != nil {
		t.Fatal(err)
	}
	current, err := keyset.FromLegacyPubKey(files.Active)
	if err != nil {
		t.Fatal(err)
	}
	target := draft.CommandJob.Steps[0].Target
	next, err := keyset.VerifyUpdate(current, update, f.clock.Wall(), []string{target.TrustedHostFingerprint}, target.ResolvedUser)
	if err != nil || next.Seq != 1 || len(next.Keys) != 2 || !next.Keys[1].Pub.Equal(files.Other) {
		t.Fatalf("key set = %+v, %v", next, err)
	}

	if _, claim := claimFrom(""); claim == nil || claim.Status != ap.ClaimMaterializationError || claim.Reason != ap.MintReasonSigningFailed || len(claim.Signatures) != 0 {
		t.Fatalf("claim without key files = %+v", claim)
	}
}
