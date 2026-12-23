package gate_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	v2TestNonce = "AAECAwQFBgcICQoLDA0ODw" // 22 base64url chars (16 bytes)
	otherHostFP = "SHA256:otherGateHostKeyFingerprintBBBBBBBBBBBBBBBBBBB"
	account     = "deploy" // the gate's, and the one v2Payload names
)

type keyPair struct {
	key  keyset.Key
	priv ed25519.PrivateKey
}

func makeKeyPair(t *testing.T, role keyset.Role) keyPair {
	t.Helper()
	pub, priv := genKey(t)
	k, err := keyset.NewKey(role, pub)
	if err != nil {
		t.Fatalf("keyset.NewKey(%s): %v", role, err)
	}
	return keyPair{key: k, priv: priv}
}

func makeThreeKeySet(t *testing.T) (*keyset.Keyset, keyPair, keyPair, keyPair) {
	t.Helper()
	sign1 := makeKeyPair(t, keyset.RoleSign)
	sign2 := makeKeyPair(t, keyset.RoleSign)
	lease1 := makeKeyPair(t, keyset.RoleLease)
	ks := &keyset.Keyset{
		Seq:  1,
		Keys: []keyset.Key{sign1.key, sign2.key, lease1.key},
	}
	return ks, sign1, sign2, lease1
}

// signedV2Line signs p over sigwire.SigningBytes(p) with priv and encodes it as
// a SSHGATE_SIG wire envelope.
func signedV2Line(t *testing.T, priv ed25519.PrivateKey, p sigwire.SigPayload) string {
	t.Helper()
	msg, err := sigwire.SigningBytes(p)
	if err != nil {
		t.Fatalf("sigwire.SigningBytes: %v", err)
	}
	sig := ed25519.Sign(priv, msg)
	line, err := sigwire.EncodeSigned(sig, p)
	if err != nil {
		t.Fatalf("sigwire.EncodeSigned: %v", err)
	}
	return line
}

func v2Payload(cmd string, ctx sigwire.Context, kid string, now time.Time) sigwire.SigPayload {
	return sigwire.SigPayload{
		Cmd:   cmd,
		TS:    now.Add(-5 * time.Second).Unix(),
		Exp:   now.Add(60 * time.Second).Unix(),
		Nonce: v2TestNonce,
		Host:  hostFP,
		V:     sigwire.EnvelopeV2,
		Ctx:   string(ctx),
		Kid:   kid,
		User:  account,
	}
}

func v1Payload(cmd string, now time.Time) sigwire.SigPayload {
	return sigwire.SigPayload{
		Cmd:   cmd,
		TS:    now.Add(-5 * time.Second).Unix(),
		Exp:   now.Add(60 * time.Second).Unix(),
		Nonce: "nonce-v1-keyset",
		Host:  hostFP,
	}
}

func TestVerifyKeyset_V1SignKeysAccepted(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, sign1, sign2, _ := makeThreeKeySet(t)

	t.Run("three_key_set_sign1", func(t *testing.T) {
		p := v1Payload("systemctl restart nginx", now)
		p.Reveal = true
		p.Net = true
		line := signedLine(t, sign1.priv, p) + " systemctl restart nginx"

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if err != nil {
			t.Fatalf("VerifyKeyset(v1, sign1) err = %v; want nil", err)
		}
		want := gate.Verified{Cmd: p.Cmd, Reveal: true, Net: true}
		if got != want {
			t.Fatalf("VerifyKeyset = %+v; want %+v", got, want)
		}
	})

	t.Run("three_key_set_sign2", func(t *testing.T) {
		p := v1Payload("SSHGATE_REVOKE", now)
		line := signedLine(t, sign2.priv, p)

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if err != nil {
			t.Fatalf("VerifyKeyset(v1, sign2) err = %v; want nil", err)
		}
		if got != (gate.Verified{Cmd: "SSHGATE_REVOKE"}) {
			t.Fatalf("VerifyKeyset = %+v; want Cmd=SSHGATE_REVOKE", got)
		}
	})

	t.Run("three_sign_keys_all_accepted", func(t *testing.T) {
		s1 := makeKeyPair(t, keyset.RoleSign)
		s2 := makeKeyPair(t, keyset.RoleSign)
		s3 := makeKeyPair(t, keyset.RoleSign)
		ks3 := &keyset.Keyset{Seq: 2, Keys: []keyset.Key{s1.key, s2.key, s3.key}}
		for i, kp := range []keyPair{s1, s2, s3} {
			p := v1Payload("SSHGATE_REVOKE", now)
			got, err := gate.VerifyKeyset(signedLine(t, kp.priv, p), ks3, now, hostAny, account)
			if err != nil {
				t.Fatalf("sign key %d: VerifyKeyset err = %v; want nil", i, err)
			}
			if got.Cmd != "SSHGATE_REVOKE" {
				t.Fatalf("sign key %d: got Cmd=%q; want SSHGATE_REVOKE", i, got.Cmd)
			}
		}
	})

	t.Run("four_key_set_three_sign_one_lease", func(t *testing.T) {
		s1 := makeKeyPair(t, keyset.RoleSign)
		s2 := makeKeyPair(t, keyset.RoleSign)
		s3 := makeKeyPair(t, keyset.RoleSign)
		l1 := makeKeyPair(t, keyset.RoleLease)
		ks4 := &keyset.Keyset{Seq: 3, Keys: []keyset.Key{s1.key, s2.key, s3.key, l1.key}}
		for i, kp := range []keyPair{s1, s2, s3} {
			p := v1Payload("SSHGATE_REVOKE", now)
			if _, err := gate.VerifyKeyset(signedLine(t, kp.priv, p), ks4, now, hostAny, account); err != nil {
				t.Fatalf("sign key %d: err = %v; want nil", i, err)
			}
		}
		p := v1Payload("SSHGATE_REVOKE", now)
		got, err := gate.VerifyKeyset(signedLine(t, l1.priv, p), ks4, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadSig) || got != (gate.Verified{}) {
			t.Fatalf("lease key in 4-key set: got=(%+v, %v); want (zero, ErrBadSig)", got, err)
		}
	})

	t.Run("legacy_single_key", func(t *testing.T) {
		pub, priv := genKey(t)
		legacyKS, err := keyset.FromLegacyPubKey(pub)
		if err != nil {
			t.Fatalf("FromLegacyPubKey: %v", err)
		}
		p := v1Payload("SSHGATE_REVOKE", now)
		got, err := gate.VerifyKeyset(signedLine(t, priv, p), legacyKS, now, hostAny, account)
		if err != nil {
			t.Fatalf("VerifyKeyset(legacy, v1) err = %v; want nil", err)
		}
		if got.Cmd != p.Cmd {
			t.Fatalf("got Cmd=%q; want %q", got.Cmd, p.Cmd)
		}
	})

	t.Run("v1_admin_verbs", func(t *testing.T) {
		for _, cmd := range []string{
			"SSHGATE_REVOKE",
			"SSHGATE_UPDATE " + strings.Repeat("a", 64),
		} {
			p := v1Payload(cmd, now)
			got, err := gate.VerifyKeyset(signedLine(t, sign1.priv, p), ks, now, hostAny, account)
			if err != nil {
				t.Fatalf("cmd=%q: VerifyKeyset(v1) err = %v; want nil", cmd, err)
			}
			if got.Cmd != cmd {
				t.Fatalf("cmd=%q: got Cmd=%q", cmd, got.Cmd)
			}
		}
	})

	t.Run("v1_commands_and_transfers_refused", func(t *testing.T) {
		for _, cmd := range []string{
			"df -h", "touch /tmp/a", "SSHGATE_X=1 reboot", "SSHGATE_REVOKE now", "SSHGATE_READ",
			"SSHGATE_XFER_SEND id box fp path", "SSHGATE_XFER_RECV id box fp path",
		} {
			for _, reveal := range []bool{false, true} {
				p := v1Payload(cmd, now)
				p.Reveal = reveal
				got, err := gate.VerifyKeyset(signedLine(t, sign1.priv, p), ks, now, hostAny, account)
				if !errors.Is(err, gate.ErrOldEnvelope) || got != (gate.Verified{}) {
					t.Errorf("cmd=%q reveal=%v: got=(%+v, %v); want (zero, ErrOldEnvelope)", cmd, reveal, got, err)
				}
			}
		}
	})

	t.Run("outside_key_refused", func(t *testing.T) {
		outside := makeKeyPair(t, keyset.RoleSign)
		p := v1Payload("SSHGATE_REVOKE", now)
		p.Reveal = true
		got, err := gate.VerifyKeyset(signedLine(t, outside.priv, p), ks, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadSig) || got != (gate.Verified{}) {
			t.Fatalf("outside key: got=(%+v, %v); want (zero, ErrBadSig)", got, err)
		}
	})

	t.Run("nil_keyset_refused", func(t *testing.T) {
		p := v1Payload("SSHGATE_REVOKE", now)
		p.Reveal = true
		got, err := gate.VerifyKeyset(signedLine(t, sign1.priv, p), nil, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadSig) || got != (gate.Verified{}) {
			t.Fatalf("nil keyset: got=(%+v, %v); want (zero, ErrBadSig)", got, err)
		}
	})
}

// TestVerifyKeyset_V1LeaseKeyRefused is a leaf test proving the v1 path never
// tries RoleLease keys from the keyset (kills the G5 v1-tries-lease mutant).
func TestVerifyKeyset_V1LeaseKeyRefused(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, _, _, lease1 := makeThreeKeySet(t)

	p := v1Payload("df -h", now)
	p.Reveal = true
	p.Net = true
	line := signedLine(t, lease1.priv, p)

	got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
	if !errors.Is(err, gate.ErrBadSig) {
		t.Logf("MUTATION-EFFECT gate-verify-keyset-v1-tries-lease-key")
		t.Fatalf("VerifyKeyset(v1 signed by lease key) err = %v (got=%+v); want ErrBadSig", err, got)
	}
	if got != (gate.Verified{}) {
		t.Logf("MUTATION-EFFECT gate-verify-keyset-v1-tries-lease-key")
		t.Fatalf("VerifyKeyset(v1 lease key) leaked %+v; want zero Verified", got)
	}
}

func TestVerifyKeyset_V2ValidByContext(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, sign1, sign2, _ := makeThreeKeySet(t)

	cases := []struct {
		name    string
		signer  keyPair
		cmd     string
		ctx     sigwire.Context
		reveal  bool
		net     bool
		trailer string
	}{
		{
			name:    "exec_sign1_with_flags_and_trailer",
			signer:  sign1,
			cmd:     "systemctl restart nginx",
			ctx:     sigwire.ContextExec,
			reveal:  true,
			net:     true,
			trailer: " systemctl restart nginx",
		},
		{
			name:   "exec_sign2",
			signer: sign2,
			cmd:    "df -h",
			ctx:    sigwire.ContextExec,
		},
		{
			name:   "admin_revoke",
			signer: sign1,
			cmd:    "SSHGATE_REVOKE",
			ctx:    sigwire.ContextAdmin,
		},
		{
			name:   "admin_update",
			signer: sign2,
			cmd:    "SSHGATE_UPDATE " + strings.Repeat("a", 64),
			ctx:    sigwire.ContextAdmin,
		},
		{
			name:   "xfer_send",
			signer: sign1,
			cmd:    "SSHGATE_XFER_SEND id box fp path",
			ctx:    sigwire.ContextXfer,
		},
		{
			name:   "xfer_recv",
			signer: sign2,
			cmd:    "SSHGATE_XFER_RECV id box fp path",
			ctx:    sigwire.ContextXfer,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := v2Payload(tc.cmd, tc.ctx, tc.signer.key.Kid, now)
			p.Reveal = tc.reveal
			p.Net = tc.net
			line := signedV2Line(t, tc.signer.priv, p) + tc.trailer

			got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
			if err != nil {
				t.Fatalf("VerifyKeyset err = %v; want nil", err)
			}
			want := gate.Verified{Cmd: tc.cmd, Reveal: tc.reveal, Net: tc.net}
			if got != want {
				t.Fatalf("VerifyKeyset = %+v; want %+v", got, want)
			}
		})
	}

	t.Run("legacy_single_key_accepts_v2", func(t *testing.T) {
		pub, priv := genKey(t)
		legacyKS, err := keyset.FromLegacyPubKey(pub)
		if err != nil {
			t.Fatalf("FromLegacyPubKey: %v", err)
		}
		p := v2Payload("id", sigwire.ContextExec, sigwire.KeyID(pub), now)
		got, err := gate.VerifyKeyset(signedV2Line(t, priv, p), legacyKS, now, hostAny, account)
		if err != nil {
			t.Fatalf("VerifyKeyset(legacy, v2) err = %v; want nil", err)
		}
		if got != (gate.Verified{Cmd: "id"}) {
			t.Fatalf("VerifyKeyset = %+v; want Cmd=id", got)
		}
	})
}

func TestVerifyKeyset_V2KidOnly(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, sign1, sign2, _ := makeThreeKeySet(t)
	outside := makeKeyPair(t, keyset.RoleSign)

	t.Run("wrong_sign_key_for_named_kid", func(t *testing.T) {
		// Payload names sign1's kid, but is signed by sign2 (another valid
		// RoleSign key in ks). v2 must verify against the named kid ONLY.
		p := v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)
		p.Reveal = true
		line := signedV2Line(t, sign2.priv, p)

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadSig) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrBadSig)", got, err)
		}
	})

	t.Run("unknown_kid_signed_by_known_key", func(t *testing.T) {
		p := v2Payload("df -h", sigwire.ContextExec, outside.key.Kid, now)
		p.Reveal = true
		line := signedV2Line(t, sign1.priv, p)

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if !errors.Is(err, gate.ErrUnknownKid) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrUnknownKid)", got, err)
		}
	})

	t.Run("unknown_kid_signed_by_outside_key", func(t *testing.T) {
		p := v2Payload("df -h", sigwire.ContextExec, outside.key.Kid, now)
		line := signedV2Line(t, outside.priv, p)

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if !errors.Is(err, gate.ErrUnknownKid) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrUnknownKid)", got, err)
		}
	})

	t.Run("nil_keyset_v2_returns_unknown_kid", func(t *testing.T) {
		p := v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)
		line := signedV2Line(t, sign1.priv, p)

		got, err := gate.VerifyKeyset(line, nil, now, hostAny, account)
		if !errors.Is(err, gate.ErrUnknownKid) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrUnknownKid)", got, err)
		}
	})

	t.Run("raw_json_signature_rejected_on_v2", func(t *testing.T) {
		// Signing raw JSON (v1 style) on a v2 payload must fail because
		// VerifyKeyset verifies domain-separated SigningBytes.
		p := v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)
		line := signedLine(t, sign1.priv, p)

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadSig) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrBadSig)", got, err)
		}
	})

	t.Run("tampered_reveal_rejected_on_v2", func(t *testing.T) {
		p := v2Payload("cat /etc/hostname", sigwire.ContextExec, sign1.key.Kid, now)
		msg, err := sigwire.SigningBytes(p)
		if err != nil {
			t.Fatalf("SigningBytes: %v", err)
		}
		sig := ed25519.Sign(sign1.priv, msg)
		tampered := p
		tampered.Reveal = true
		line, err := sigwire.EncodeSigned(sig, tampered)
		if err != nil {
			t.Fatalf("EncodeSigned: %v", err)
		}

		got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadSig) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrBadSig)", got, err)
		}
	})

	t.Run("defensive_kid_pub_mismatch_in_keyset", func(t *testing.T) {
		badKS := &keyset.Keyset{
			Seq: 1,
			Keys: []keyset.Key{{
				Kid:  sign1.key.Kid,
				Role: keyset.RoleSign,
				Pub:  sign2.key.Pub, // wrong pub for sign1.key.Kid
			}},
		}
		p := v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)
		line := signedV2Line(t, sign2.priv, p)

		got, err := gate.VerifyKeyset(line, badKS, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadFormat) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrBadFormat)", got, err)
		}
	})

	t.Run("defensive_keyset_exceeds_max_keys", func(t *testing.T) {
		k1 := makeKeyPair(t, keyset.RoleSign)
		k2 := makeKeyPair(t, keyset.RoleSign)
		k3 := makeKeyPair(t, keyset.RoleSign)
		k4 := makeKeyPair(t, keyset.RoleSign)
		k5 := makeKeyPair(t, keyset.RoleSign)
		overKS := &keyset.Keyset{
			Seq:  1,
			Keys: []keyset.Key{k1.key, k2.key, k3.key, k4.key, k5.key},
		}
		p := v2Payload("df -h", sigwire.ContextExec, k1.key.Kid, now)
		line := signedV2Line(t, k1.priv, p)

		got, err := gate.VerifyKeyset(line, overKS, now, hostAny, account)
		if !errors.Is(err, gate.ErrBadFormat) || got != (gate.Verified{}) {
			t.Fatalf("got=(%+v, %v); want (zero, ErrBadFormat)", got, err)
		}
	})
}

// TestVerifyKeyset_V2LeaseRoleRefused is a leaf test proving a RoleLease key's
// kid is refused with ErrContext on a v2 exec envelope (kills the G5 role-check
// mutant).
func TestVerifyKeyset_V2LeaseRoleRefused(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, _, _, lease1 := makeThreeKeySet(t)

	p := v2Payload("df -h", sigwire.ContextExec, lease1.key.Kid, now)
	p.Reveal = true
	p.Net = true
	line := signedV2Line(t, lease1.priv, p)

	got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
	if !errors.Is(err, gate.ErrContext) {
		t.Logf("MUTATION-EFFECT gate-verify-keyset-role-check-dropped")
		t.Fatalf("VerifyKeyset(v2 exec signed by lease key) err = %v (got=%+v); want ErrContext", err, got)
	}
	if got != (gate.Verified{}) {
		t.Logf("MUTATION-EFFECT gate-verify-keyset-role-check-dropped")
		t.Fatalf("VerifyKeyset(lease key) leaked %+v; want zero Verified", got)
	}
}

func TestVerifyKeyset_V2LeaseRoleRefusedAllContexts(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, _, _, lease1 := makeThreeKeySet(t)

	cases := []struct {
		name string
		cmd  string
		ctx  sigwire.Context
	}{
		{"admin_revoke", "SSHGATE_REVOKE", sigwire.ContextAdmin},
		{"admin_update", "SSHGATE_UPDATE " + strings.Repeat("c", 64), sigwire.ContextAdmin},
		{"xfer_send", "SSHGATE_XFER_SEND a b c", sigwire.ContextXfer},
		{"reserved_lease", "df -h", sigwire.ContextLease},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := v2Payload(tc.cmd, tc.ctx, lease1.key.Kid, now)
			p.Reveal = true
			line := signedV2Line(t, lease1.priv, p)

			got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
			if !errors.Is(err, gate.ErrContext) || got != (gate.Verified{}) {
				t.Fatalf("got=(%+v, %v); want (zero, ErrContext)", got, err)
			}
		})
	}
}

// TestVerifyKeyset_V2ContextMismatch covers every context/command mismatch and
// every disallowed context (lease, manifest, keyset) inside SSHGATE_SIG.
// Each mismatch subtest is a leaf that kills the G5 context-vs-command mutant.
func TestVerifyKeyset_V2ContextMismatch(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, sign1, _, lease1 := makeThreeKeySet(t)

	cases := []struct {
		name   string
		signer keyPair
		cmd    string
		ctx    sigwire.Context
		marker string
	}{
		{
			name:   "exec_on_update",
			signer: sign1,
			cmd:    "SSHGATE_UPDATE " + strings.Repeat("b", 64),
			ctx:    sigwire.ContextExec,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "admin_on_ls",
			signer: sign1,
			cmd:    "ls",
			ctx:    sigwire.ContextAdmin,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "xfer_on_revoke",
			signer: sign1,
			cmd:    "SSHGATE_REVOKE",
			ctx:    sigwire.ContextXfer,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "exec_on_revoke",
			signer: sign1,
			cmd:    "SSHGATE_REVOKE",
			ctx:    sigwire.ContextExec,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "exec_on_xfer",
			signer: sign1,
			cmd:    "SSHGATE_XFER_SEND a b c",
			ctx:    sigwire.ContextExec,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "admin_on_xfer",
			signer: sign1,
			cmd:    "SSHGATE_XFER_RECV a b c",
			ctx:    sigwire.ContextAdmin,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "xfer_on_ls",
			signer: sign1,
			cmd:    "ls",
			ctx:    sigwire.ContextXfer,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "unknown_sshgate_verb",
			signer: sign1,
			cmd:    "SSHGATE_FOO",
			ctx:    sigwire.ContextExec,
			marker: "gate-verify-keyset-ctx-cmd-check-dropped",
		},
		{
			name:   "reserved_lease_with_sign_key",
			signer: sign1,
			cmd:    "ls",
			ctx:    sigwire.ContextLease,
		},
		{
			name:   "reserved_lease_with_lease_key",
			signer: lease1,
			cmd:    "ls",
			ctx:    sigwire.ContextLease,
		},
		{
			name:   "reserved_manifest",
			signer: sign1,
			cmd:    "ls",
			ctx:    sigwire.ContextManifest,
		},
		{
			name:   "reserved_keyset",
			signer: sign1,
			cmd:    "ls",
			ctx:    sigwire.ContextKeyset,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := v2Payload(tc.cmd, tc.ctx, tc.signer.key.Kid, now)
			p.Reveal = true
			p.Net = true
			line := signedV2Line(t, tc.signer.priv, p)

			got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
			if !errors.Is(err, gate.ErrContext) {
				if tc.marker != "" {
					t.Logf("MUTATION-EFFECT %s", tc.marker)
				}
				t.Fatalf("VerifyKeyset(%s) err = %v (got=%+v); want ErrContext", tc.name, err, got)
			}
			if got != (gate.Verified{}) {
				if tc.marker != "" {
					t.Logf("MUTATION-EFFECT %s", tc.marker)
				}
				t.Fatalf("VerifyKeyset(%s) leaked %+v; want zero Verified", tc.name, got)
			}
		})
	}
}

// TestVerify_RejectsV2Envelope proves legacy gate.Verify (and gate.VerifySigned)
// explicitly refuses v2 envelopes as ErrBadFormat before any crypto (kills the
// G5 Verify V != 0 guard mutant).
func TestVerify_RejectsV2Envelope(t *testing.T) {
	t.Parallel()

	pub, priv := genKey(t)
	now := time.Unix(1_700_000_000, 0)
	p := v2Payload("systemctl restart nginx", sigwire.ContextExec, sigwire.KeyID(pub), now)
	p.Reveal = true
	p.Net = true

	t.Run("domain_signed_v2", func(t *testing.T) {
		line := signedV2Line(t, priv, p)
		got, err := gate.Verify(line, pub, now, hostAny)
		if !errors.Is(err, gate.ErrBadFormat) {
			t.Logf("MUTATION-EFFECT gate-verify-v1-accepts-v2")
			t.Fatalf("Verify(v2) err = %v (got=%+v); want ErrBadFormat", err, got)
		}
		if got != (gate.Verified{}) {
			t.Logf("MUTATION-EFFECT gate-verify-v1-accepts-v2")
			t.Fatalf("Verify(v2) leaked %+v; want zero Verified", got)
		}
	})

	t.Run("raw_json_signed_v2", func(t *testing.T) {
		// Even if someone signs the v2 payload's raw JSON bytes (v1 style),
		// gate.Verify must still refuse V != 0 as ErrBadFormat rather than
		// accepting the envelope.
		pb, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		sig := ed25519.Sign(priv, pb)
		line, err := sigwire.EncodeSigned(sig, p)
		if err != nil {
			t.Fatalf("EncodeSigned: %v", err)
		}

		got, err := gate.Verify(line, pub, now, hostAny)
		if !errors.Is(err, gate.ErrBadFormat) {
			t.Logf("MUTATION-EFFECT gate-verify-v1-accepts-v2")
			t.Fatalf("Verify(raw-JSON-signed v2) err = %v (got=%+v); want ErrBadFormat", err, got)
		}
		if got != (gate.Verified{}) {
			t.Logf("MUTATION-EFFECT gate-verify-v1-accepts-v2")
			t.Fatalf("Verify(raw-JSON-signed v2) leaked %+v; want zero Verified", got)
		}
	})

	t.Run("verify_signed_rejects_v2", func(t *testing.T) {
		line := signedV2Line(t, priv, p)
		inner, reveal, err := gate.VerifySigned(line, pub, now, hostAny)
		if !errors.Is(err, gate.ErrBadFormat) || inner != "" || reveal {
			t.Logf("MUTATION-EFFECT gate-verify-v1-accepts-v2")
			t.Fatalf("VerifySigned(v2) = (%q, %v, %v); want (\"\", false, ErrBadFormat)", inner, reveal, err)
		}
	})

	t.Run("refuses_before_crypto", func(t *testing.T) {
		// Passing nil pubkey proves Verify rejects V != 0 before touching
		// ed25519.Verify (which would panic on a nil/0-byte public key).
		line := signedV2Line(t, priv, p)
		got, err := gate.Verify(line, nil, now, hostAny)
		if !errors.Is(err, gate.ErrBadFormat) || got != (gate.Verified{}) {
			t.Fatalf("Verify(v2, nil pub) = (%+v, %v); want (zero, ErrBadFormat)", got, err)
		}
	})
}

func TestVerifyKeyset_HostCheckIsLast(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, sign1, sign2, lease1 := makeThreeKeySet(t)
	outside := makeKeyPair(t, keyset.RoleSign)

	mkV2WrongHost := func(cmd string, ctx sigwire.Context, kid string) sigwire.SigPayload {
		p := v2Payload(cmd, ctx, kid, now)
		p.Host = otherHostFP
		p.Reveal = true
		p.Net = true
		return p
	}

	cases := []struct {
		name    string
		line    string
		selfFPs []string
		wantErr error
	}{
		{
			name:    "bad_format_before_host",
			line:    "SSHGATE_SIG:bad:payload",
			selfFPs: hostAny,
			wantErr: gate.ErrBadFormat,
		},
		{
			name:    "unknown_kid_before_host",
			line:    signedV2Line(t, outside.priv, mkV2WrongHost("df -h", sigwire.ContextExec, outside.key.Kid)),
			selfFPs: hostAny,
			wantErr: gate.ErrUnknownKid,
		},
		{
			name:    "lease_role_before_host",
			line:    signedV2Line(t, lease1.priv, mkV2WrongHost("df -h", sigwire.ContextExec, lease1.key.Kid)),
			selfFPs: hostAny,
			wantErr: gate.ErrContext,
		},
		{
			name:    "context_mismatch_before_host",
			line:    signedV2Line(t, sign1.priv, mkV2WrongHost("ls", sigwire.ContextAdmin, sign1.key.Kid)),
			selfFPs: hostAny,
			wantErr: gate.ErrContext,
		},
		{
			name:    "v2_bad_sig_before_host",
			line:    signedV2Line(t, sign2.priv, mkV2WrongHost("df -h", sigwire.ContextExec, sign1.key.Kid)),
			selfFPs: hostAny,
			wantErr: gate.ErrBadSig,
		},
		{
			name: "v1_bad_sig_before_host",
			line: func() string {
				p := v1Payload("df -h", now)
				p.Host = otherHostFP
				return signedLine(t, outside.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrBadSig,
		},
		{
			name: "v1_lease_key_before_host",
			line: func() string {
				p := v1Payload("df -h", now)
				p.Host = otherHostFP
				return signedLine(t, lease1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrBadSig,
		},
		{
			name: "invalid_timestamps_before_host",
			line: func() string {
				p := mkV2WrongHost("df -h", sigwire.ContextExec, sign1.key.Kid)
				p.TS = 0
				p.Exp = now.Add(60 * time.Second).Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrBadFormat,
		},
		{
			name: "not_yet_valid_before_host",
			line: func() string {
				p := mkV2WrongHost("df -h", sigwire.ContextExec, sign1.key.Kid)
				p.TS = now.Add(31 * time.Second).Unix()
				p.Exp = now.Add(90 * time.Second).Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrNotYetValid,
		},
		{
			name: "expired_before_host",
			line: func() string {
				p := mkV2WrongHost("df -h", sigwire.ContextExec, sign1.key.Kid)
				p.TS = now.Add(-120 * time.Second).Unix()
				p.Exp = now.Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrExpired,
		},
		{
			name: "validity_too_long_before_host",
			line: func() string {
				p := mkV2WrongHost("df -h", sigwire.ContextExec, sign1.key.Kid)
				p.TS = now.Unix()
				p.Exp = now.Add(sigwire.MaxSigValidity + time.Second).Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrValidityTooLong,
		},
		{
			name: "v1_expired_before_host",
			line: func() string {
				p := v1Payload("df -h", now)
				p.Host = otherHostFP
				p.TS = now.Add(-120 * time.Second).Unix()
				p.Exp = now.Add(-1 * time.Second).Unix()
				return signedLine(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrExpired,
		},
		{
			name:    "valid_v2_wrong_host_returns_host_mismatch",
			line:    signedV2Line(t, sign1.priv, mkV2WrongHost("df -h", sigwire.ContextExec, sign1.key.Kid)),
			selfFPs: hostAny,
			wantErr: gate.ErrHostMismatch,
		},
		{
			name: "valid_v2_empty_host_returns_host_mismatch",
			line: func() string {
				p := v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)
				p.Host = ""
				p.Reveal = true
				return signedV2Line(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrHostMismatch,
		},
		{
			name:    "valid_v2_empty_self_fps_returns_host_mismatch",
			line:    signedV2Line(t, sign1.priv, v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)),
			selfFPs: nil,
			wantErr: gate.ErrHostMismatch,
		},
		{
			name: "valid_v1_wrong_host_returns_host_mismatch",
			line: func() string {
				p := v1Payload("df -h", now)
				p.Host = otherHostFP
				return signedLine(t, sign1.priv, p)
			}(),
			selfFPs: hostAny,
			wantErr: gate.ErrHostMismatch,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, err := gate.VerifyKeyset(tc.line, ks, now, tc.selfFPs, account)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyKeyset(%s) err = %v; want %v", tc.name, err, tc.wantErr)
			}
			if got != (gate.Verified{}) {
				t.Fatalf("VerifyKeyset(%s) leaked %+v; want zero Verified", tc.name, got)
			}
		})
	}
}

func TestVerifyKeyset_TimeBoundsAndOverflow(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	nowUnix := now.Unix()
	const maxInt64 = int64(9223372036854775807)

	ks, sign1, _, _ := makeThreeKeySet(t)

	cases := []struct {
		name    string
		ts, exp int64
		wantErr error
	}{
		{"ts_31s_ahead", nowUnix + 31, nowUnix + 91, gate.ErrNotYetValid},
		{"ts_30s_ahead_ok", nowUnix + 30, nowUnix + 330, nil},
		{"exp_equal_now", nowUnix - 60, nowUnix, gate.ErrExpired},
		{"exp_1s_ahead_ok", nowUnix - 299, nowUnix + 1, nil},
		{"window_exact_300s_ok", nowUnix, nowUnix + 300, nil},
		{"window_301s", nowUnix, nowUnix + 301, gate.ErrValidityTooLong},
		{"window_int64_ns_overflow", nowUnix, nowUnix + 9_300_000_000, gate.ErrValidityTooLong},
		{"exp_max_int64", nowUnix, maxInt64, gate.ErrValidityTooLong},
		{"ts_negative", -100, maxInt64, gate.ErrBadFormat},
		{"ts_zero", 0, nowUnix + 60, gate.ErrBadFormat},
		{"exp_equal_ts", nowUnix, nowUnix, gate.ErrBadFormat},
		{"exp_less_than_ts", nowUnix, nowUnix - 1, gate.ErrBadFormat},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now)
			p.TS = tc.ts
			p.Exp = tc.exp
			p.Reveal = true
			p.Net = true
			line := signedV2Line(t, sign1.priv, p)

			got, err := gate.VerifyKeyset(line, ks, now, hostAny, account)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("err = %v; want nil", err)
				}
				want := gate.Verified{Cmd: "df -h", Reveal: true, Net: true}
				if got != want {
					t.Fatalf("got = %+v; want %+v", got, want)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v; want %v", err, tc.wantErr)
			}
			if got != (gate.Verified{}) {
				t.Fatalf("failure leaked %+v; want zero Verified", got)
			}
		})
	}
}

func TestVerifyKeyset_EveryFailureReturnsZeroVerified(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	ks, sign1, sign2, lease1 := makeThreeKeySet(t)
	outside := makeKeyPair(t, keyset.RoleSign)

	withCaps := func(p sigwire.SigPayload) sigwire.SigPayload {
		p.Reveal = true
		p.Net = true
		return p
	}

	cases := []struct {
		name    string
		line    string
		wantErr error
	}{
		{
			name:    "bad_format",
			line:    "df -h",
			wantErr: gate.ErrBadFormat,
		},
		{
			name:    "unknown_kid",
			line:    signedV2Line(t, outside.priv, withCaps(v2Payload("df -h", sigwire.ContextExec, outside.key.Kid, now))),
			wantErr: gate.ErrUnknownKid,
		},
		{
			name:    "context_lease_role",
			line:    signedV2Line(t, lease1.priv, withCaps(v2Payload("df -h", sigwire.ContextExec, lease1.key.Kid, now))),
			wantErr: gate.ErrContext,
		},
		{
			name:    "context_cmd_mismatch",
			line:    signedV2Line(t, sign1.priv, withCaps(v2Payload("ls", sigwire.ContextAdmin, sign1.key.Kid, now))),
			wantErr: gate.ErrContext,
		},
		{
			name:    "context_reserved_manifest",
			line:    signedV2Line(t, sign1.priv, withCaps(v2Payload("ls", sigwire.ContextManifest, sign1.key.Kid, now))),
			wantErr: gate.ErrContext,
		},
		{
			name:    "v2_bad_sig",
			line:    signedV2Line(t, sign2.priv, withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))),
			wantErr: gate.ErrBadSig,
		},
		{
			name:    "v1_bad_sig",
			line:    signedLine(t, outside.priv, withCaps(v1Payload("df -h", now))),
			wantErr: gate.ErrBadSig,
		},
		{
			name:    "v1_lease_key",
			line:    signedLine(t, lease1.priv, withCaps(v1Payload("df -h", now))),
			wantErr: gate.ErrBadSig,
		},
		{
			name: "not_yet_valid",
			line: func() string {
				p := withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))
				p.TS = now.Add(45 * time.Second).Unix()
				p.Exp = now.Add(105 * time.Second).Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			wantErr: gate.ErrNotYetValid,
		},
		{
			name: "expired",
			line: func() string {
				p := withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))
				p.TS = now.Add(-120 * time.Second).Unix()
				p.Exp = now.Add(-1 * time.Second).Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			wantErr: gate.ErrExpired,
		},
		{
			name: "validity_too_long",
			line: func() string {
				p := withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))
				p.TS = now.Unix()
				p.Exp = now.Add(sigwire.MaxSigValidity + time.Second).Unix()
				return signedV2Line(t, sign1.priv, p)
			}(),
			wantErr: gate.ErrValidityTooLong,
		},
		{
			name: "host_mismatch",
			line: func() string {
				p := withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))
				p.Host = otherHostFP
				return signedV2Line(t, sign1.priv, p)
			}(),
			wantErr: gate.ErrHostMismatch,
		},
		{
			name: "account_mismatch",
			line: func() string {
				p := withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))
				p.User = "root"
				return signedV2Line(t, sign1.priv, p)
			}(),
			wantErr: gate.ErrAccountMismatch,
		},
		{
			name: "host_and_account_mismatch",
			line: func() string {
				p := withCaps(v2Payload("df -h", sigwire.ContextExec, sign1.key.Kid, now))
				p.Host, p.User = otherHostFP, "root"
				return signedV2Line(t, sign1.priv, p)
			}(),
			wantErr: gate.ErrHostMismatch,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, err := gate.VerifyKeyset(tc.line, ks, now, hostAny, account)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyKeyset(%s) err = %v; want %v", tc.name, err, tc.wantErr)
			}
			if got != (gate.Verified{}) {
				t.Fatalf("VerifyKeyset(%s) returned non-zero Verified %+v on error", tc.name, got)
			}
		})
	}
}

func TestG5ErrorSentinels(t *testing.T) {
	t.Parallel()

	sentinels := []error{
		gate.ErrUnknownKid,
		gate.ErrContext,
		gate.ErrReplay,
		gate.ErrLedgerFloor,
		gate.ErrLedgerFull,
		gate.ErrLedgerUnavailable,
	}
	for i, e := range sentinels {
		if e == nil {
			t.Fatalf("sentinel[%d] is nil", i)
		}
		m := e.Error()
		if m == "" {
			t.Errorf("sentinel[%d] has empty message", i)
			continue
		}
		if strings.ToLower(m[:1]) != m[:1] {
			t.Errorf("sentinel %q starts with uppercase", m)
		}
		if strings.HasSuffix(m, ".") {
			t.Errorf("sentinel %q ends with period", m)
		}
		for j := i + 1; j < len(sentinels); j++ {
			if errors.Is(e, sentinels[j]) {
				t.Errorf("sentinels %q and %q unexpectedly match", e, sentinels[j])
			}
		}
	}

	if gate.ErrReplay.Error() != sigwire.GateDenyReplay {
		t.Errorf("ErrReplay = %q; want %q", gate.ErrReplay.Error(), sigwire.GateDenyReplay)
	}
	if gate.ErrLedgerFloor.Error() != sigwire.GateDenyFloor {
		t.Errorf("ErrLedgerFloor = %q; want %q", gate.ErrLedgerFloor.Error(), sigwire.GateDenyFloor)
	}
}
