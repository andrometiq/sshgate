package keyset

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type testKeypair struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	kid  string
}

func makeTestKeypair(seedByte byte) testKeypair {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return testKeypair{
		priv: priv,
		pub:  pub,
		kid:  sigwire.KeyID(pub),
	}
}

func (kp testKeypair) key(role Role) Key {
	k, err := NewKey(role, kp.pub)
	if err != nil {
		panic(err)
	}
	return k
}

func (kp testKeypair) signKeyset(rawPayload []byte) UpdateSig {
	msg := sigwire.KeysetSigningBytes(rawPayload)
	return UpdateSig{
		Kid: kp.kid,
		Sig: ed25519.Sign(kp.priv, msg),
	}
}

const (
	testHostFP  = "SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZxyz"
	otherHostFP = "SHA256:9999999999999999999999999999999999999999999"
	testNonce   = "AAECAwQFBgcICQoLDA0ODw"
	testTS      = int64(1716100000)
	testExp     = int64(1716100060)
)

var (
	testNow     = time.Unix(testTS+10, 0)
	testSelfFPs = []string{testHostFP}
)

func signAndEncodeRaw(t *testing.T, raw []byte, signers ...testKeypair) string {
	t.Helper()
	sigs := make([]UpdateSig, 0, len(signers))
	for _, s := range signers {
		sigs = append(sigs, s.signKeyset(raw))
	}
	line, err := EncodeUpdateLine(raw, sigs)
	if err != nil {
		t.Fatalf("EncodeUpdateLine: %v", err)
	}
	return line
}

func marshalPayloadRaw(t *testing.T, p UpdatePayload) []byte {
	t.Helper()
	wire := wireUpdatePayload{
		V:          p.V,
		Host:       p.Host,
		PrevSeq:    p.PrevSeq,
		PrevDigest: p.PrevDigest,
		Seq:        p.Seq,
		TS:         p.TS,
		Exp:        p.Exp,
		Nonce:      p.Nonce,
		Keys:       keysToWire(p.Keys),
	}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func TestVerifyUpdate_Valid(t *testing.T) {
	t.Parallel()

	k1 := makeTestKeypair(1)
	k2 := makeTestKeypair(2)
	k3 := makeTestKeypair(3)
	l1 := makeTestKeypair(10)
	l2 := makeTestKeypair(11)

	legacyKS, err := FromLegacyPubKey(k1.pub)
	if err != nil {
		t.Fatalf("FromLegacyPubKey: %v", err)
	}
	legacyDigest, err := Digest(legacyKS)
	if err != nil {
		t.Fatalf("Digest(legacy): %v", err)
	}

	t.Run("init_same_key_from_legacy", func(t *testing.T) {
		raw, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    0,
			PrevDigest: legacyDigest,
			Seq:        1,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload: %v", err)
		}
		line := signAndEncodeRaw(t, raw, k1)
		u, err := ParseUpdateLine(line)
		if err != nil {
			t.Fatalf("ParseUpdateLine: %v", err)
		}
		next, err := VerifyUpdate(legacyKS, u, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate: %v", err)
		}
		if next.Seq != 1 || len(next.Keys) != 1 || next.Keys[0].Kid != k1.kid {
			t.Fatalf("unexpected next keyset: %+v", next)
		}
		canon, err := next.Canonical()
		if err != nil {
			t.Fatalf("Canonical: %v", err)
		}
		reparsed, format, err := Parse(canon)
		if err != nil || format != FormatKeyset || reparsed.Seq != 1 {
			t.Fatalf("round-trip Parse: ks=%+v fmt=%q err=%v", reparsed, format, err)
		}
	})

	t.Run("init_rotation_and_prune", func(t *testing.T) {
		// Step 1: legacy {k1} -> seq 1 {k1, k2}, signed by k1 (authority) and k2 (possession).
		raw1, err := BuildUpdatePayload(UpdatePayload{
			Host:       testHostFP, // V==0 defaults to UpdatePayloadVersion
			PrevSeq:    0,
			PrevDigest: legacyDigest,
			Seq:        1,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign), k2.key(RoleSign)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload(1): %v", err)
		}
		u1, err := ParseUpdateLine(signAndEncodeRaw(t, raw1, k1, k2))
		if err != nil {
			t.Fatalf("ParseUpdateLine(1): %v", err)
		}
		ks1, err := VerifyUpdate(legacyKS, u1, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate(1): %v", err)
		}
		if ks1.Seq != 1 || len(ks1.Keys) != 2 {
			t.Fatalf("unexpected ks1: %+v", ks1)
		}

		// Step 2 (prune): seq 1 {k1, k2} -> seq 2 {k2}, signed by k2 (authority).
		d1, err := Digest(ks1)
		if err != nil {
			t.Fatalf("Digest(ks1): %v", err)
		}
		raw2, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    1,
			PrevDigest: d1,
			Seq:        2,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k2.key(RoleSign)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload(2): %v", err)
		}
		u2, err := ParseUpdateLine(signAndEncodeRaw(t, raw2, k2))
		if err != nil {
			t.Fatalf("ParseUpdateLine(2): %v", err)
		}
		ks2, err := VerifyUpdate(ks1, u2, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate(2): %v", err)
		}
		if ks2.Seq != 2 || len(ks2.Keys) != 1 || ks2.Keys[0].Kid != k2.kid {
			t.Fatalf("unexpected ks2: %+v", ks2)
		}

		// Prune also accepts an extra valid signature from the removed key k1
		// (k1 is in cur ∪ new and k2 provides retained sign authority).
		u2Both, err := ParseUpdateLine(signAndEncodeRaw(t, raw2, k1, k2))
		if err != nil {
			t.Fatalf("ParseUpdateLine(2 both): %v", err)
		}
		if _, err := VerifyUpdate(ks1, u2Both, testNow, testSelfFPs); err != nil {
			t.Fatalf("VerifyUpdate(2 both): %v", err)
		}
	})

	t.Run("lease_add", func(t *testing.T) {
		ks1 := &Keyset{Seq: 1, Keys: []Key{k1.key(RoleSign)}}
		d1, err := Digest(ks1)
		if err != nil {
			t.Fatalf("Digest: %v", err)
		}
		raw, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    1,
			PrevDigest: d1,
			Seq:        2,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign), l1.key(RoleLease)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload: %v", err)
		}
		u, err := ParseUpdateLine(signAndEncodeRaw(t, raw, k1, l1))
		if err != nil {
			t.Fatalf("ParseUpdateLine: %v", err)
		}
		next, err := VerifyUpdate(ks1, u, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate(lease_add): %v", err)
		}
		gotLease, ok := next.Lookup(l1.kid)
		if !ok || gotLease.Role != RoleLease {
			t.Fatalf("Lookup(lease) = (%+v, %v)", gotLease, ok)
		}
		signKeys := next.SignKeys()
		if len(signKeys) != 1 || signKeys[0].Kid != k1.kid {
			t.Fatalf("SignKeys = %+v; want only k1", signKeys)
		}

		// Retain l1 while adding k3 (l1 already in cur, so no l1 sig needed).
		d2, _ := Digest(next)
		rawRetain, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    2,
			PrevDigest: d2,
			Seq:        3,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign), l1.key(RoleLease), k3.key(RoleSign)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload(retain lease): %v", err)
		}
		uRetain, err := ParseUpdateLine(signAndEncodeRaw(t, rawRetain, k1, k3))
		if err != nil {
			t.Fatalf("ParseUpdateLine(retain lease): %v", err)
		}
		ks3, err := VerifyUpdate(next, uRetain, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate(retain lease): %v", err)
		}

		// Prune l1 (signed by k1).
		d3, _ := Digest(ks3)
		rawPruneLease, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    3,
			PrevDigest: d3,
			Seq:        4,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign), k3.key(RoleSign)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload(prune lease): %v", err)
		}
		uPruneLease, err := ParseUpdateLine(signAndEncodeRaw(t, rawPruneLease, k1))
		if err != nil {
			t.Fatalf("ParseUpdateLine(prune lease): %v", err)
		}
		ks4, err := VerifyUpdate(ks3, uPruneLease, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate(prune lease): %v", err)
		}
		if _, ok := ks4.Lookup(l1.kid); ok {
			t.Fatalf("pruned lease key still present in ks4")
		}
	})

	t.Run("multi_add_four_keys", func(t *testing.T) {
		ks1 := &Keyset{Seq: 1, Keys: []Key{k1.key(RoleSign)}}
		d1, _ := Digest(ks1)
		raw, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    1,
			PrevDigest: d1,
			Seq:        2,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign), k3.key(RoleSign), l1.key(RoleLease), l2.key(RoleLease)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload: %v", err)
		}
		u, err := ParseUpdateLine(signAndEncodeRaw(t, raw, k1, k3, l1, l2))
		if err != nil {
			t.Fatalf("ParseUpdateLine: %v", err)
		}
		next, err := VerifyUpdate(ks1, u, testNow, testSelfFPs)
		if err != nil {
			t.Fatalf("VerifyUpdate: %v", err)
		}
		if len(next.Keys) != 4 || len(next.SignKeys()) != 2 {
			t.Fatalf("unexpected key counts: total=%d sign=%d", len(next.Keys), len(next.SignKeys()))
		}
	})

	t.Run("time_window_exact_boundaries", func(t *testing.T) {
		ks1 := &Keyset{Seq: 1, Keys: []Key{k1.key(RoleSign)}}
		d1, _ := Digest(ks1)
		raw, err := BuildUpdatePayload(UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    1,
			PrevDigest: d1,
			Seq:        2,
			TS:         testTS,
			Exp:        testTS + 300, // exact MaxSigValidity (300 s)
			Nonce:      testNonce,
			Keys:       []Key{k1.key(RoleSign)},
		})
		if err != nil {
			t.Fatalf("BuildUpdatePayload: %v", err)
		}
		u, err := ParseUpdateLine(signAndEncodeRaw(t, raw, k1))
		if err != nil {
			t.Fatalf("ParseUpdateLine: %v", err)
		}
		// Exact lower clock-skew boundary: now == ts - 30.
		if _, err := VerifyUpdate(ks1, u, time.Unix(testTS-30, 0), testSelfFPs); err != nil {
			t.Fatalf("now == ts-30 should succeed: %v", err)
		}
		// Exact upper expiry boundary: now == exp - 1.
		if _, err := VerifyUpdate(ks1, u, time.Unix(testTS+299, 0), testSelfFPs); err != nil {
			t.Fatalf("now == exp-1 should succeed: %v", err)
		}
	})
}

func TestVerifyUpdate_Refusals(t *testing.T) {
	t.Parallel()

	k1 := makeTestKeypair(21)
	k2 := makeTestKeypair(22)
	k3 := makeTestKeypair(23)
	l1 := makeTestKeypair(30)
	unknown := makeTestKeypair(99)

	curSeq2 := &Keyset{Seq: 2, Keys: []Key{k1.key(RoleSign), k2.key(RoleSign)}}
	curSeq2Digest, err := Digest(curSeq2)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	curWithLease := &Keyset{Seq: 2, Keys: []Key{k1.key(RoleSign), l1.key(RoleLease)}}
	curWithLeaseDigest, err := Digest(curWithLease)
	if err != nil {
		t.Fatalf("Digest(lease): %v", err)
	}

	basePayload := func(cur *Keyset, curDig string, newKeys []Key) UpdatePayload {
		return UpdatePayload{
			V:          UpdatePayloadVersion,
			Host:       testHostFP,
			PrevSeq:    cur.Seq,
			PrevDigest: curDig,
			Seq:        cur.Seq + 1,
			TS:         testTS,
			Exp:        testExp,
			Nonce:      testNonce,
			Keys:       newKeys,
		}
	}

	flipDigest := func(d string) string {
		if d[0] == 'a' {
			return "b" + d[1:]
		}
		return "a" + d[1:]
	}

	runRefusal := func(t *testing.T, cur *Keyset, raw []byte, sigs []UpdateSig, now time.Time, selfFPs []string, wantErr error, marker string) {
		t.Helper()
		line, err := EncodeUpdateLine(raw, sigs)
		if err != nil {
			t.Fatalf("EncodeUpdateLine: %v", err)
		}
		u, err := ParseUpdateLine(line)
		if err != nil {
			t.Fatalf("ParseUpdateLine: %v", err)
		}
		next, err := VerifyUpdate(cur, u, now, selfFPs)
		if err == nil {
			if marker != "" {
				t.Logf("MUTATION-EFFECT %s", marker)
			}
			t.Fatalf("VerifyUpdate succeeded with %+v; want error %v", next, wantErr)
		}
		if !errors.Is(err, wantErr) {
			if marker != "" {
				t.Logf("MUTATION-EFFECT %s", marker)
			}
			t.Fatalf("VerifyUpdate err = %v; want errors.Is(_, %v)", err, wantErr)
		}
	}

	t.Run("seq_lower", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.Seq = 1
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrSeqMismatch, "")
	})

	t.Run("seq_equal", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.Seq = 2
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrSeqMismatch, "")
	})

	t.Run("seq_plus_2", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.Seq = 4
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrSeqMismatch, "keyset-seq-gt-relaxed")
	})

	t.Run("wrong_prev_seq", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.PrevSeq = 1
		p.Seq = 2
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrSeqMismatch, "")
	})

	t.Run("wrong_prev_digest", func(t *testing.T) {
		p := basePayload(curSeq2, flipDigest(curSeq2Digest), []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrDigestMismatch, "keyset-digest-binding-dropped")
	})

	t.Run("wrong_host", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.Host = otherHostFP
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrHostMismatch, "")
	})

	t.Run("empty_self_fps", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, nil, ErrHostMismatch, "")
	})

	t.Run("expired_at_boundary", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, time.Unix(testExp, 0), testSelfFPs, ErrExpired, "")
	})

	t.Run("expired_past_boundary", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, time.Unix(testExp+10, 0), testSelfFPs, ErrExpired, "")
	})

	t.Run("not_yet_valid", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, time.Unix(testTS-31, 0), testSelfFPs, ErrNotYetValid, "")
	})

	t.Run("window_over_300s", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.Exp = testTS + 301
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrValidityTooLong, "")
	})

	t.Run("exp_equals_ts", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		p.Exp = testTS
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrBadFormat, "")
	})

	t.Run("missing_authority_only_added_key", func(t *testing.T) {
		// {k1, k2} -> {k3}: signed only by added key k3 (no retained authority).
		p := basePayload(curSeq2, curSeq2Digest, []Key{k3.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k3.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingAuthority, "")
	})

	t.Run("authority_only_from_unretained_key", func(t *testing.T) {
		// {k1, k2} -> {k2}: signed ONLY by k1, which is removed and not in new set.
		p := basePayload(curSeq2, curSeq2Digest, []Key{k2.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingAuthority, "keyset-authority-unretained")
	})

	t.Run("authority_unretained_swap_with_possession", func(t *testing.T) {
		// {k1, k2} -> {k3}: signed by k1 (not kept) and k3 (added). Must still fail authority.
		p := basePayload(curSeq2, curSeq2Digest, []Key{k3.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw), k3.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingAuthority, "keyset-authority-unretained")
	})

	t.Run("authority_only_from_lease_key", func(t *testing.T) {
		// {k1:sign, l1:lease} -> {k1:sign, l1:lease, k3:sign}: signed by l1 (lease, not sign) and k3.
		p := basePayload(curWithLease, curWithLeaseDigest, []Key{k1.key(RoleSign), l1.key(RoleLease), k3.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curWithLease, raw, []UpdateSig{l1.signKeyset(raw), k3.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingAuthority, "")
	})

	t.Run("missing_possession_added_sign_key", func(t *testing.T) {
		// {k1, k2} -> {k1, k2, k3}: signed only by k1; missing possession of k3.
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign), k2.key(RoleSign), k3.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingPossession, "keyset-possession-skipped")
	})

	t.Run("missing_possession_added_lease_key", func(t *testing.T) {
		// {k1, k2} -> {k1, k2, l1:lease}: signed only by k1; missing possession of l1.
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign), k2.key(RoleSign), l1.key(RoleLease)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingPossession, "keyset-possession-skipped")
	})

	t.Run("missing_possession_one_of_two_added", func(t *testing.T) {
		// {k1, k2} -> {k1, k2, k3, l1}: signed by k1 and k3; missing l1.
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign), k2.key(RoleSign), k3.key(RoleSign), l1.key(RoleLease)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw), k3.signKeyset(raw)}, testNow, testSelfFPs, ErrMissingPossession, "keyset-possession-skipped")
	})

	t.Run("role_change_sign_to_lease", func(t *testing.T) {
		// {k1:sign, k2:sign} -> {k1:sign, k2:lease}, signed by retained authority k1.
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign), k2.key(RoleLease)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrRoleChange, "keyset-role-change-dropped")
	})

	t.Run("role_change_lease_to_sign", func(t *testing.T) {
		// {k1:sign, l1:lease} -> {k1:sign, l1:sign}, signed by retained authority k1.
		p := basePayload(curWithLease, curWithLeaseDigest, []Key{k1.key(RoleSign), l1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curWithLease, raw, []UpdateSig{k1.signKeyset(raw)}, testNow, testSelfFPs, ErrRoleChange, "keyset-role-change-dropped")
	})

	t.Run("sig_by_unknown_kid", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw), unknown.signKeyset(raw)}, testNow, testSelfFPs, ErrUnknownKid, "")
	})

	t.Run("sig_over_exec_context_instead_of_keyset", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)

		// Frame with exec context instead of keyset context.
		var execMsg bytes.Buffer
		execMsg.WriteString("sshgate-sig\x00exec-v2\x00")
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(raw)))
		execMsg.Write(lenBuf[:])
		execMsg.Write(raw)

		badSig := UpdateSig{
			Kid: k1.kid,
			Sig: ed25519.Sign(k1.priv, execMsg.Bytes()),
		}
		runRefusal(t, curSeq2, raw, []UpdateSig{badSig}, testNow, testSelfFPs, ErrBadSig, "")
	})

	t.Run("sig_over_raw_json_without_domain", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		badSig := UpdateSig{
			Kid: k1.kid,
			Sig: ed25519.Sign(k1.priv, raw),
		}
		runRefusal(t, curSeq2, raw, []UpdateSig{badSig}, testNow, testSelfFPs, ErrBadSig, "")
	})

	t.Run("corrupted_extra_sig_refused", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		badK2 := k2.signKeyset(raw)
		badK2.Sig[0] ^= 0xff
		runRefusal(t, curSeq2, raw, []UpdateSig{k1.signKeyset(raw), badK2}, testNow, testSelfFPs, ErrBadSig, "")
	})

	t.Run("verify_direct_defensive_refusals", func(t *testing.T) {
		p := basePayload(curSeq2, curSeq2Digest, []Key{k1.key(RoleSign)})
		raw := marshalPayloadRaw(t, p)
		sig1 := k1.signKeyset(raw)

		// Nil cur keyset.
		if _, err := VerifyUpdate(nil, Update{RawPayload: raw, Payload: p, Sigs: []UpdateSig{sig1}}, testNow, testSelfFPs); !errors.Is(err, ErrBadFormat) {
			t.Fatalf("nil cur: err = %v; want ErrBadFormat", err)
		}

		// Duplicate kid passed directly to VerifyUpdate.
		if _, err := VerifyUpdate(curSeq2, Update{RawPayload: raw, Payload: p, Sigs: []UpdateSig{sig1, sig1}}, testNow, testSelfFPs); !errors.Is(err, ErrBadFormat) {
			t.Fatalf("duplicate kid in VerifyUpdate: err = %v; want ErrBadFormat", err)
		}

		// 9 signatures passed directly to VerifyUpdate.
		nineSigs := make([]UpdateSig, 9)
		for i := range nineSigs {
			nineSigs[i] = makeTestKeypair(byte(50 + i)).signKeyset(raw)
		}
		if _, err := VerifyUpdate(curSeq2, Update{RawPayload: raw, Payload: p, Sigs: nineSigs}, testNow, testSelfFPs); !errors.Is(err, ErrBadFormat) {
			t.Fatalf("9 sigs in VerifyUpdate: err = %v; want ErrBadFormat", err)
		}

		// Mismatch between u.Payload and u.RawPayload.
		tamperedPayload := p
		tamperedPayload.Keys = []Key{k2.key(RoleSign)}
		if _, err := VerifyUpdate(curSeq2, Update{RawPayload: raw, Payload: tamperedPayload, Sigs: []UpdateSig{sig1}}, testNow, testSelfFPs); !errors.Is(err, ErrBadFormat) {
			t.Fatalf("payload/raw mismatch: err = %v; want ErrBadFormat", err)
		}
	})
}

func TestParseUpdateLine_AndPayloadRefusals(t *testing.T) {
	t.Parallel()

	k1 := makeTestKeypair(41)
	ks0, err := FromLegacyPubKey(k1.pub)
	if err != nil {
		t.Fatalf("FromLegacyPubKey: %v", err)
	}
	d0, err := Digest(ks0)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	validRaw, err := BuildUpdatePayload(UpdatePayload{
		V:          UpdatePayloadVersion,
		Host:       testHostFP,
		PrevSeq:    0,
		PrevDigest: d0,
		Seq:        1,
		TS:         testTS,
		Exp:        testExp,
		Nonce:      testNonce,
		Keys:       []Key{k1.key(RoleSign)},
	})
	if err != nil {
		t.Fatalf("BuildUpdatePayload: %v", err)
	}
	validPayloadB64 := base64.RawURLEncoding.EncodeToString(validRaw)
	validSig := k1.signKeyset(validRaw)
	validSigB64 := base64.RawURLEncoding.EncodeToString(validSig.Sig)
	validSigTok := k1.kid + ":" + validSigB64

	// Build 9 distinct signature tokens.
	nineToks := make([]string, 9)
	for i := range nineToks {
		kp := makeTestKeypair(byte(60 + i))
		s := kp.signKeyset(validRaw)
		nineToks[i] = kp.kid + ":" + base64.RawURLEncoding.EncodeToString(s.Sig)
	}

	// Build an oversize line (> 8192 bytes) using padded valid JSON.
	oversizeJSON := string(validRaw) + strings.Repeat(" ", 6200)
	oversizeLine := UpdateVerbPrefix + base64.RawURLEncoding.EncodeToString([]byte(oversizeJSON)) + " " + validSigTok
	if len(oversizeLine) <= MaxUpdateLineBytes {
		t.Fatalf("test bug: oversizeLine len=%d", len(oversizeLine))
	}

	// Lines at the 8192-byte limit, padded with JSON whitespace so that only the
	// byte count separates them. Unpadded base64 cannot give a well-formed line of
	// exactly 8192 bytes, so the longest one is 8191 and the next is 8193.
	lineOfLen := func(want int) string {
		t.Helper()
		for pad := 0; pad < MaxUpdateLineBytes; pad++ {
			if len(UpdateVerbPrefix)+base64.RawURLEncoding.EncodedLen(len(validRaw)+pad)+1+len(validSigTok) == want {
				padded := string(validRaw) + strings.Repeat(" ", pad)
				return UpdateVerbPrefix + base64.RawURLEncoding.EncodeToString([]byte(padded)) + " " + validSigTok
			}
		}
		t.Fatalf("test bug: no update line of %d bytes", want)
		return ""
	}
	line8191, line8193 := lineOfLen(8191), lineOfLen(8193)

	for name, line := range map[string]string{
		"exact_8191_bytes": line8191,
		"eight_signatures": UpdateVerbPrefix + validPayloadB64 + " " + strings.Join(nineToks[:8], " "),
	} {
		t.Run("line_ok/"+name, func(t *testing.T) {
			if _, err := ParseUpdateLine(line); err != nil {
				t.Fatalf("ParseUpdateLine(%s): %v; want success", name, err)
			}
		})
	}

	// Non-canonical base64url signature (flip an unused trailing bit in the 86th char).
	nonCanonSig := make([]byte, ed25519.SignatureSize)
	nonCanonSigB64 := base64.RawURLEncoding.EncodeToString(nonCanonSig)
	// Last char of 64 zero bytes is 'A' (value 0); 'B' has trailing bit 1 set.
	nonCanonSigB64 = nonCanonSigB64[:len(nonCanonSigB64)-1] + "B"

	lineCases := []struct {
		name string
		line string
	}{
		{"wrong_verb", "SSHGATE_KEYSETX " + validPayloadB64 + " " + validSigTok},
		{"no_sigs", UpdateVerbPrefix + validPayloadB64},
		{"duplicate_kid", UpdateVerbPrefix + validPayloadB64 + " " + validSigTok + " " + validSigTok},
		{"nine_signatures", UpdateVerbPrefix + validPayloadB64 + " " + strings.Join(nineToks, " ")},
		{"oversize_line", oversizeLine},
		{"exact_8193_bytes", line8193},
		{"double_space", UpdateVerbPrefix + validPayloadB64 + "  " + validSigTok},
		{"trailing_space", UpdateVerbPrefix + validPayloadB64 + " " + validSigTok + " "},
		{"trailing_newline", UpdateVerbPrefix + validPayloadB64 + " " + validSigTok + "\n"},
		{"missing_colon", UpdateVerbPrefix + validPayloadB64 + " " + k1.kid + validSigB64},
		{"extra_colon", UpdateVerbPrefix + validPayloadB64 + " " + k1.kid + ":" + validSigB64 + ":x"},
		{"bad_kid_upper", UpdateVerbPrefix + validPayloadB64 + " " + strings.ToUpper(k1.kid) + ":" + validSigB64},
		{"bad_sig_len_63", UpdateVerbPrefix + validPayloadB64 + " " + k1.kid + ":" + base64.RawURLEncoding.EncodeToString(validSig.Sig[:63])},
		{"padded_sig_b64", UpdateVerbPrefix + validPayloadB64 + " " + k1.kid + ":" + base64.URLEncoding.EncodeToString(validSig.Sig)},
		{"non_canonical_sig_trailing_bits", UpdateVerbPrefix + validPayloadB64 + " " + k1.kid + ":" + nonCanonSigB64},
		{"padded_payload_b64", UpdateVerbPrefix + base64.URLEncoding.EncodeToString(validRaw) + " " + validSigTok},
	}

	for _, tc := range lineCases {
		t.Run("line/"+tc.name, func(t *testing.T) {
			if _, err := ParseUpdateLine(tc.line); err == nil {
				t.Fatalf("ParseUpdateLine(%s) succeeded; want error", tc.name)
			}
		})
	}

	// Verify the G3 golden JSON in src/sigwire/context_test.go parses cleanly.
	t.Run("payload/g3_golden_parses", func(t *testing.T) {
		const g3Golden = `{"v":1,"host":"SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZxyz","prev_seq":0,"prev_digest":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"ts":1716100000,"exp":1716100060,"nonce":"AAECAwQFBgcICQoLDA0ODw","keys":[{"kid":"93151626bd44c0d8","role":"sign","pub":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}]}`
		got, err := ParseUpdatePayload([]byte(g3Golden))
		if err != nil {
			t.Fatalf("ParseUpdatePayload(g3Golden): %v", err)
		}
		if got.V != 1 || got.PrevSeq != 0 || got.Seq != 1 || len(got.Keys) != 1 || got.Keys[0].Kid != wantLegacyKidGolden {
			t.Fatalf("unexpected parsed g3 golden: %+v", got)
		}
	})

	payloadCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"unknown_field", strings.Replace(string(validRaw), `"v":1,`, `"v":1,"extra":1,`, 1)},
		{"trailing_data", string(validRaw) + `{}`},
		{"duplicate_key", strings.Replace(string(validRaw), `"v":1,`, `"v":1,"v":1,`, 1)},
		{"long_s_keys_key", strings.TrimSuffix(string(validRaw), "}") + fmt.Sprintf(",\"key\u017f\":[%s]}", keyJSON("sign", k1.pub))},
		{"long_s_host_key", strings.Replace(string(validRaw), `"v":1,`, fmt.Sprintf("\"v\":1,\"ho\u017ft\":%q,", testHostFP), 1)},
		{"wrong_version", strings.Replace(string(validRaw), `"v":1,`, `"v":2,`, 1)},
		{"missing_prev_seq", strings.Replace(string(validRaw), `"prev_seq":0,`, ``, 1)},
		{"empty_host", strings.Replace(string(validRaw), testHostFP, ``, 1)},
		{"uppercase_prev_digest", strings.Replace(string(validRaw), d0, strings.ToUpper(d0), 1)},
		{"short_prev_digest", strings.Replace(string(validRaw), d0, d0[:63], 1)},
		{"seq_zero", strings.Replace(string(validRaw), `"seq":1,`, `"seq":0,`, 1)},
		{"seq_above_max", strings.Replace(string(validRaw), `"seq":1,`, fmt.Sprintf(`"seq":%d,`, MaxSeq+1), 1)},
		{"bad_nonce_short", strings.Replace(string(validRaw), testNonce, testNonce[:21], 1)},
		{"bad_nonce_padding", strings.Replace(string(validRaw), testNonce, testNonce[:21]+"=", 1)},
		{"zero_ts", strings.Replace(string(validRaw), fmt.Sprintf(`"ts":%d`, testTS), `"ts":0`, 1)},
		{"zero_exp", strings.Replace(string(validRaw), fmt.Sprintf(`"exp":%d`, testExp), `"exp":0`, 1)},
		{"zero_keys", fmt.Sprintf(`{"v":1,"host":%q,"prev_seq":0,"prev_digest":%q,"seq":1,"ts":%d,"exp":%d,"nonce":%q,"keys":[]}`,
			testHostFP, d0, testTS, testExp, testNonce)},
		{"no_sign_key", fmt.Sprintf(`{"v":1,"host":%q,"prev_seq":0,"prev_digest":%q,"seq":1,"ts":%d,"exp":%d,"nonce":%q,"keys":[%s]}`,
			testHostFP, d0, testTS, testExp, testNonce, keyJSON("lease", k1.pub))},
		{"unknown_role", fmt.Sprintf(`{"v":1,"host":%q,"prev_seq":0,"prev_digest":%q,"seq":1,"ts":%d,"exp":%d,"nonce":%q,"keys":[%s]}`,
			testHostFP, d0, testTS, testExp, testNonce, keyJSON("admin", k1.pub))},
		{"non_canonical_pub_in_update", fmt.Sprintf(`{"v":1,"host":%q,"prev_seq":0,"prev_digest":%q,"seq":1,"ts":%d,"exp":%d,"nonce":%q,"keys":[{"kid":%q,"role":"sign","pub":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyB="}]}`,
			testHostFP, d0, testTS, testExp, testNonce, wantLegacyKidGolden)},
	}

	for _, tc := range payloadCases {
		t.Run("payload/"+tc.name, func(t *testing.T) {
			if _, err := ParseUpdatePayload([]byte(tc.raw)); err == nil {
				t.Fatalf("ParseUpdatePayload(%s) succeeded; want error", tc.name)
			}
		})
	}
}

func TestBuildUpdatePayload_AndEncodeUpdateLine_Errors(t *testing.T) {
	t.Parallel()

	k1 := makeTestKeypair(71)
	ks0, _ := FromLegacyPubKey(k1.pub)
	d0, _ := Digest(ks0)

	validP := UpdatePayload{
		V:          UpdatePayloadVersion,
		Host:       testHostFP,
		PrevSeq:    0,
		PrevDigest: d0,
		Seq:        1,
		TS:         testTS,
		Exp:        testExp,
		Nonce:      testNonce,
		Keys:       []Key{k1.key(RoleSign)},
	}

	badVersion := validP
	badVersion.V = 2
	if _, err := BuildUpdatePayload(badVersion); err == nil {
		t.Fatal("BuildUpdatePayload accepted V=2")
	}

	badSeq := validP
	badSeq.Seq = 2
	if _, err := BuildUpdatePayload(badSeq); err == nil {
		t.Fatal("BuildUpdatePayload accepted seq != prev_seq+1")
	}

	badWindow := validP
	badWindow.Exp = validP.TS + 301
	if _, err := BuildUpdatePayload(badWindow); err == nil {
		t.Fatal("BuildUpdatePayload accepted window > 300s")
	}

	raw, err := BuildUpdatePayload(validP)
	if err != nil {
		t.Fatalf("BuildUpdatePayload(valid): %v", err)
	}
	sig := k1.signKeyset(raw)

	if _, err := EncodeUpdateLine(raw, nil); err == nil {
		t.Fatal("EncodeUpdateLine accepted 0 sigs")
	}
	if _, err := EncodeUpdateLine(raw, []UpdateSig{sig, sig}); err == nil {
		t.Fatal("EncodeUpdateLine accepted duplicate kid")
	}
	if _, err := EncodeUpdateLine(raw, []UpdateSig{{Kid: k1.kid, Sig: sig.Sig[:63]}}); err == nil {
		t.Fatal("EncodeUpdateLine accepted 63-byte sig")
	}
	if _, err := EncodeUpdateLine([]byte(`{"bad":true}`), []UpdateSig{sig}); err == nil {
		t.Fatal("EncodeUpdateLine accepted invalid payload")
	}
}
