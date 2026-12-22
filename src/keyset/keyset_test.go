package keyset

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Fixed synthetic keys and hand-computed goldens (no -update flag).
// fixedPub1 matches fixedV2Pub in src/sigwire/context_test.go (0x01..0x20).
var (
	fixedPub1 = makeFixedPub(1)
	fixedPub2 = makeFixedPub(33)
	fixedPub3 = makeFixedPub(65)
	fixedPub4 = makeFixedPub(97)
	fixedPub5 = makeFixedPub(129)
)

const (
	// wantLegacyKidGolden is hex(sha256("sshgate-sig\x00kid-v1\x00" || 0x01..0x20))[:16].
	wantLegacyKidGolden = "93151626bd44c0d8"

	// wantLegacyCanonicalGolden is the canonical keyset JSON for fixedPub1 at seq 0.
	wantLegacyCanonicalGolden = `{"format":"sshgate-keyset-v1","seq":0,"keys":[{"kid":"93151626bd44c0d8","role":"sign","pub":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}]}`

	// wantLegacyDigestGolden is hex(sha256("sshgate-keyset\x00digest-v1\x00" || wantLegacyCanonicalGolden)).
	wantLegacyDigestGolden = "a9cf2c367043884bfe768728b27de0bb40c1deeef7fd6cb5269927bae32d9dc0"
)

func makeFixedPub(start byte) ed25519.PublicKey {
	b := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func writeFileExactMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func keyJSON(role string, pub ed25519.PublicKey) string {
	return fmt.Sprintf(`{"kid":%q,"role":%q,"pub":%q}`,
		sigwire.KeyID(pub), role, base64.StdEncoding.EncodeToString(pub))
}

func docJSON(seq uint64, keys ...string) string {
	return fmt.Sprintf(`{"format":%q,"seq":%d,"keys":[%s]}`,
		DocumentFormat, seq, strings.Join(keys, ","))
}

func TestDigest_LegacyGolden(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rawPath := filepath.Join(dir, "raw.pub")
	writeFileExactMode(t, rawPath, fixedPub1, 0o644)

	pemPath := filepath.Join(dir, "pem.pub")
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "ED25519 PUBLIC KEY",
		Bytes: fixedPub1,
	})
	writeFileExactMode(t, pemPath, pemBytes, 0o644)

	fromLegacy, err := FromLegacyPubKey(fixedPub1)
	if err != nil {
		t.Fatalf("FromLegacyPubKey: %v", err)
	}
	fromRaw, rawFmt, err := Load(rawPath)
	if err != nil {
		t.Fatalf("Load(raw): %v", err)
	}
	if rawFmt != FormatLegacy {
		t.Fatalf("Load(raw) format = %q; want %q", rawFmt, FormatLegacy)
	}
	fromPEM, pemFmt, err := Load(pemPath)
	if err != nil {
		t.Fatalf("Load(pem): %v", err)
	}
	if pemFmt != FormatLegacy {
		t.Fatalf("Load(pem) format = %q; want %q", pemFmt, FormatLegacy)
	}

	for _, tc := range []struct {
		name string
		ks   *Keyset
	}{
		{"FromLegacyPubKey", fromLegacy},
		{"Load_raw", fromRaw},
		{"Load_pem", fromPEM},
	} {
		if tc.ks.Seq != 0 || len(tc.ks.Keys) != 1 || tc.ks.Keys[0].Kid != wantLegacyKidGolden || tc.ks.Keys[0].Role != RoleSign {
			t.Fatalf("%s: unexpected legacy keyset: %+v", tc.name, tc.ks)
		}
		canon, err := tc.ks.Canonical()
		if err != nil {
			t.Fatalf("%s: Canonical: %v", tc.name, err)
		}
		if string(canon) != wantLegacyCanonicalGolden {
			t.Fatalf("%s: Canonical drift:\n got  %s\n want %s", tc.name, canon, wantLegacyCanonicalGolden)
		}
		d1, err := Digest(tc.ks)
		if err != nil {
			t.Fatalf("%s: Digest(ks): %v", tc.name, err)
		}
		d2, err := tc.ks.Digest()
		if err != nil {
			t.Fatalf("%s: ks.Digest(): %v", tc.name, err)
		}
		if d1 != wantLegacyDigestGolden || d2 != wantLegacyDigestGolden {
			t.Fatalf("%s: Digest drift: fn=%q method=%q want=%q", tc.name, d1, d2, wantLegacyDigestGolden)
		}
	}

	// File order of keys is preserved by Canonical and reflected in Digest.
	k1, _ := NewKey(RoleSign, fixedPub1)
	k2, _ := NewKey(RoleLease, fixedPub2)
	ksAB := &Keyset{Seq: 1, Keys: []Key{k1, k2}}
	ksBA := &Keyset{Seq: 1, Keys: []Key{k2, k1}}
	dAB, err := Digest(ksAB)
	if err != nil {
		t.Fatalf("Digest(AB): %v", err)
	}
	dBA, err := Digest(ksBA)
	if err != nil {
		t.Fatalf("Digest(BA): %v", err)
	}
	if dAB == dBA {
		t.Fatalf("Digest ignored key order: both %q", dAB)
	}
}

func TestLoad_ValidFormatsAndAbsent(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	t.Run("absent_file_returns_nil_and_FormatAbsent", func(t *testing.T) {
		ks, format, err := Load(filepath.Join(dir, "does-not-exist.pub"))
		if err != nil {
			t.Fatalf("Load(absent): err = %v; want nil", err)
		}
		if ks != nil {
			t.Fatalf("Load(absent): ks = %+v; want nil", ks)
		}
		if format != FormatAbsent {
			t.Fatalf("Load(absent): format = %q; want %q", format, FormatAbsent)
		}
	})

	t.Run("legacy_raw_0644_and_0600", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o644, 0o600} {
			p := filepath.Join(dir, fmt.Sprintf("raw-%o.pub", mode))
			writeFileExactMode(t, p, fixedPub1, mode)
			ks, format, err := Load(p)
			if err != nil {
				t.Fatalf("Load(%o): %v", mode, err)
			}
			if format != FormatLegacy || ks.Seq != 0 || len(ks.Keys) != 1 || !bytes.Equal(ks.Keys[0].Pub, fixedPub1) {
				t.Fatalf("Load(%o): got (%+v, %q)", mode, ks, format)
			}
		}
	})

	t.Run("legacy_pem", func(t *testing.T) {
		p := filepath.Join(dir, "legacy.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "ED25519 PUBLIC KEY", Bytes: fixedPub2})
		writeFileExactMode(t, p, pemBytes, 0o644)
		ks, format, err := Load(p)
		if err != nil {
			t.Fatalf("Load(pem): %v", err)
		}
		if format != FormatLegacy || ks.Seq != 0 || len(ks.Keys) != 1 || !bytes.Equal(ks.Keys[0].Pub, fixedPub2) {
			t.Fatalf("Load(pem): got (%+v, %q)", ks, format)
		}
	})

	t.Run("keyset_json_one_to_four_keys_and_max_seq", func(t *testing.T) {
		doc := docJSON(MaxSeq,
			keyJSON("sign", fixedPub1),
			keyJSON("lease", fixedPub2),
			keyJSON("sign", fixedPub3),
			keyJSON("lease", fixedPub4),
		) + "\n"
		p := filepath.Join(dir, "keyset.pub")
		writeFileExactMode(t, p, []byte(doc), 0o644)

		ks, format, err := Load(p)
		if err != nil {
			t.Fatalf("Load(keyset): %v", err)
		}
		if format != FormatKeyset {
			t.Fatalf("format = %q; want %q", format, FormatKeyset)
		}
		if ks.Seq != MaxSeq {
			t.Fatalf("Seq = %d; want %d", ks.Seq, MaxSeq)
		}
		if len(ks.Keys) != 4 {
			t.Fatalf("len(Keys) = %d; want 4", len(ks.Keys))
		}
		wantOrder := []struct {
			pub  ed25519.PublicKey
			role Role
		}{
			{fixedPub1, RoleSign},
			{fixedPub2, RoleLease},
			{fixedPub3, RoleSign},
			{fixedPub4, RoleLease},
		}
		for i, w := range wantOrder {
			if ks.Keys[i].Role != w.role || !bytes.Equal(ks.Keys[i].Pub, w.pub) || ks.Keys[i].Kid != sigwire.KeyID(w.pub) {
				t.Fatalf("Keys[%d] = %+v; want role=%q pub=%x", i, ks.Keys[i], w.role, w.pub)
			}
		}
	})

	t.Run("keyset_json_exact_4096_bytes_accepted", func(t *testing.T) {
		base := docJSON(1, keyJSON("sign", fixedPub1))
		padded := base + strings.Repeat(" ", MaxKeysetBytes-len(base))
		if len(padded) != MaxKeysetBytes {
			t.Fatalf("test bug: len=%d", len(padded))
		}
		ks, format, err := Parse([]byte(padded))
		if err != nil {
			t.Fatalf("Parse(4096 bytes): %v", err)
		}
		if format != FormatKeyset || ks.Seq != 1 {
			t.Fatalf("got (%+v, %q)", ks, format)
		}
	})
}

func TestLoad_InsecureModeAndNonRegular(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	doc := []byte(docJSON(1, keyJSON("sign", fixedPub1)))

	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		t.Run(fmt.Sprintf("insecure_mode_%04o", mode), func(t *testing.T) {
			p := filepath.Join(dir, fmt.Sprintf("bad-%o.pub", mode))
			writeFileExactMode(t, p, doc, mode)
			if _, _, err := Load(p); err == nil {
				t.Fatalf("Load accepted insecure mode %#o; want error", mode)
			}
		})
	}

	t.Run("directory_refused", func(t *testing.T) {
		sub := filepath.Join(dir, "as-dir")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if _, _, err := Load(sub); err == nil {
			t.Fatalf("Load accepted directory; want error")
		}
	})

	t.Run("fifo_refused_without_blocking", func(t *testing.T) {
		fifo := filepath.Join(dir, "as-fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		if _, _, err := Load(fifo); err == nil {
			t.Fatalf("Load accepted FIFO; want error")
		}
	})
}

func TestParse_InvalidDocuments(t *testing.T) {
	t.Parallel()

	validDoc := docJSON(1, keyJSON("sign", fixedPub1))
	pemShort := pem.EncodeToMemory(&pem.Block{Type: "ED25519 PUBLIC KEY", Bytes: fixedPub1[:31]})
	pemLong := pem.EncodeToMemory(&pem.Block{Type: "ED25519 PUBLIC KEY", Bytes: append(append([]byte{}, fixedPub1...), 0)})

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"raw_31_bytes", fixedPub1[:31]},
		{"raw_33_bytes", append(append([]byte{}, fixedPub1...), 0)},
		{"pem_31_bytes", pemShort},
		{"pem_33_bytes", pemLong},
		{"oversize_4097_bytes", []byte(validDoc + strings.Repeat(" ", MaxKeysetBytes+1-len(validDoc)))},
		{"zero_keys", []byte(docJSON(1))},
		{"five_keys", []byte(docJSON(1,
			keyJSON("sign", fixedPub1),
			keyJSON("sign", fixedPub2),
			keyJSON("sign", fixedPub3),
			keyJSON("lease", fixedPub4),
			keyJSON("lease", fixedPub5),
		))},
		{"null_keys", []byte(`{"format":"sshgate-keyset-v1","seq":1,"keys":null}`)},
		{"missing_keys", []byte(`{"format":"sshgate-keyset-v1","seq":1}`)},
		{"null_key_entry", []byte(`{"format":"sshgate-keyset-v1","seq":1,"keys":[null]}`)},
		{"no_sign_key_one_lease", []byte(docJSON(1, keyJSON("lease", fixedPub1)))},
		{"no_sign_key_two_leases", []byte(docJSON(1, keyJSON("lease", fixedPub1), keyJSON("lease", fixedPub2)))},
		{"unknown_role_admin", []byte(docJSON(1, keyJSON("admin", fixedPub1)))},
		{"unknown_role_empty", []byte(docJSON(1, keyJSON("", fixedPub1)))},
		{"unknown_role_uppercase", []byte(docJSON(1, keyJSON("SIGN", fixedPub1)))},
		{"unknown_role_with_valid_sign", []byte(docJSON(1, keyJSON("sign", fixedPub1), keyJSON("bogus", fixedPub2)))},
		{"kid_mismatch", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"keys":[{"kid":%q,"role":"sign","pub":%q}]}`,
			sigwire.KeyID(fixedPub2), base64.StdEncoding.EncodeToString(fixedPub1)))},
		{"kid_uppercase", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"keys":[{"kid":%q,"role":"sign","pub":%q}]}`,
			strings.ToUpper(sigwire.KeyID(fixedPub1)), base64.StdEncoding.EncodeToString(fixedPub1)))},
		{"kid_short", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"keys":[{"kid":%q,"role":"sign","pub":%q}]}`,
			sigwire.KeyID(fixedPub1)[:15], base64.StdEncoding.EncodeToString(fixedPub1)))},
		{"kid_empty", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"keys":[{"kid":"","role":"sign","pub":%q}]}`,
			base64.StdEncoding.EncodeToString(fixedPub1)))},
		{"duplicate_pub_same_role", []byte(docJSON(1, keyJSON("sign", fixedPub1), keyJSON("sign", fixedPub1)))},
		{"duplicate_pub_different_role", []byte(docJSON(1, keyJSON("sign", fixedPub1), keyJSON("lease", fixedPub1)))},
		{"trailing_object", []byte(validDoc + `{}`)},
		{"trailing_null", []byte(validDoc + ` null`)},
		{"trailing_junk", []byte(validDoc + ` junk`)},
		{"trailing_comma", []byte(validDoc + `,`)},
		{"unknown_doc_field", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"extra":true,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"unknown_key_field", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"keys":[{"kid":%q,"role":"sign","pub":%q,"extra":1}]}`,
			sigwire.KeyID(fixedPub1), base64.StdEncoding.EncodeToString(fixedPub1)))},
		{"wrong_format", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v2","seq":1,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"missing_format", []byte(fmt.Sprintf(`{"seq":1,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"seq_zero", []byte(docJSON(0, keyJSON("sign", fixedPub1)))},
		{"seq_negative", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":-1,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"seq_above_max", []byte(docJSON(MaxSeq+1, keyJSON("sign", fixedPub1)))},
		{"seq_missing", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"seq_null", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":null,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"seq_float", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1.5,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"duplicate_json_key", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"seq":2,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"long_s_seq_key", []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"\u017feq":7,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"long_s_keys_key", []byte(fmt.Sprintf("{\"format\":\"sshgate-keyset-v1\",\"seq\":1,\"keys\":[%s],\"key\u017f\":[%s]}", keyJSON("sign", fixedPub1), keyJSON("sign", fixedPub1)))},
		{"case_folded_json_key", []byte(fmt.Sprintf(`{"Format":"sshgate-keyset-v1","seq":1,"keys":[%s]}`, keyJSON("sign", fixedPub1)))},
		{"top_level_null", []byte(`null`)},
		{"top_level_array", []byte(`[]`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks, format, err := Parse(tc.data)
			if err == nil {
				t.Fatalf("MUTATION-EFFECT keyset-parse-accepts-bad-document\nParse(%s) succeeded with (%+v, %q); want error", tc.name, ks, format)
			}
			if !errors.Is(err, ErrBadFormat) {
				t.Fatalf("Parse(%s) err = %v; want wrapping ErrBadFormat", tc.name, err)
			}
		})
	}
}

func TestParse_NonCanonicalBase64(t *testing.T) {
	t.Parallel()

	// Canonical standard base64 of fixedPub1 (0x01..0x20) is:
	//   "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	// The 43rd char 'A' has 2 unused low bits; 'B', 'C', and 'D' decode to
	// the exact same 32 bytes under non-strict base64.StdEncoding.
	canonB64 := base64.StdEncoding.EncodeToString(fixedPub1)
	if canonB64 != "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=" {
		t.Fatalf("unexpected test vector: %q", canonB64)
	}
	// A key whose standard base64 contains '+' and '/' so URL-safe variant differs.
	plusSlashPub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range plusSlashPub {
		plusSlashPub[i] = 0xfb
	}
	urlSafeAlt := base64.URLEncoding.EncodeToString(plusSlashPub)

	makeDoc := func(kid, pubB64 string) []byte {
		return []byte(fmt.Sprintf(`{"format":"sshgate-keyset-v1","seq":1,"keys":[{"kid":%q,"role":"sign","pub":%q}]}`, kid, pubB64))
	}

	cases := []struct {
		name           string
		doc            []byte
		mutationMarker string
	}{
		{
			name:           "trailing_bits_B",
			doc:            makeDoc(wantLegacyKidGolden, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyB="),
			mutationMarker: "keyset-canonical-b64-dropped",
		},
		{
			name:           "trailing_bits_C",
			doc:            makeDoc(wantLegacyKidGolden, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyC="),
			mutationMarker: "keyset-canonical-b64-dropped",
		},
		{
			name:           "trailing_bits_D",
			doc:            makeDoc(wantLegacyKidGolden, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyD="),
			mutationMarker: "keyset-canonical-b64-dropped",
		},
		{
			name:           "embedded_newline",
			doc:            makeDoc(wantLegacyKidGolden, "AQIDBAUGBwgJCgsMDQ4P\nEBESExQVFhcYGRobHB0eHyA="),
			mutationMarker: "keyset-canonical-b64-dropped",
		},
		{
			name:           "embedded_cr",
			doc:            makeDoc(wantLegacyKidGolden, "AQIDBAUGBwgJCgsMDQ4P\rEBESExQVFhcYGRobHB0eHyA="),
			mutationMarker: "keyset-canonical-b64-dropped",
		},
		{
			name: "missing_padding",
			doc:  makeDoc(wantLegacyKidGolden, strings.TrimRight(canonB64, "=")),
		},
		{
			name: "extra_padding",
			doc:  makeDoc(wantLegacyKidGolden, canonB64+"="),
		},
		{
			name: "urlsafe_alphabet",
			doc:  makeDoc(sigwire.KeyID(plusSlashPub), urlSafeAlt),
		},
		{
			name: "decoded_31_bytes",
			doc:  makeDoc(wantLegacyKidGolden, base64.StdEncoding.EncodeToString(fixedPub1[:31])),
		},
		{
			name: "decoded_33_bytes",
			doc:  makeDoc(wantLegacyKidGolden, base64.StdEncoding.EncodeToString(append(append([]byte{}, fixedPub1...), 0))),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Parse(tc.doc); err == nil {
				if tc.mutationMarker != "" {
					t.Logf("MUTATION-EFFECT %s", tc.mutationMarker)
				}
				t.Fatalf("Parse accepted non-canonical base64 (%s); want error", tc.name)
			}
		})
	}
}

func TestLookupAndSignKeys(t *testing.T) {
	t.Parallel()

	k1, err := NewKey(RoleSign, fixedPub1)
	if err != nil {
		t.Fatalf("NewKey(1): %v", err)
	}
	k2, err := NewKey(RoleLease, fixedPub2)
	if err != nil {
		t.Fatalf("NewKey(2): %v", err)
	}
	k3, err := NewKey(RoleSign, fixedPub3)
	if err != nil {
		t.Fatalf("NewKey(3): %v", err)
	}
	ks := &Keyset{Seq: 2, Keys: []Key{k1, k2, k3}}

	// Lookup hits all keys and returns defensive copies.
	got1, ok := ks.Lookup(k1.Kid)
	if !ok || got1.Role != RoleSign || !bytes.Equal(got1.Pub, fixedPub1) {
		t.Fatalf("Lookup(k1) = (%+v, %v)", got1, ok)
	}
	got1.Pub[0] ^= 0xff
	if !bytes.Equal(ks.Keys[0].Pub, fixedPub1) {
		t.Fatalf("Lookup returned aliased Pub slice")
	}

	got2, ok := ks.Lookup(k2.Kid)
	if !ok || got2.Role != RoleLease || !bytes.Equal(got2.Pub, fixedPub2) {
		t.Fatalf("Lookup(k2) = (%+v, %v)", got2, ok)
	}

	if _, ok := ks.Lookup(sigwire.KeyID(fixedPub4)); ok {
		t.Fatalf("Lookup found absent kid")
	}
	if _, ok := ks.Lookup("not-a-kid"); ok {
		t.Fatalf("Lookup accepted malformed kid")
	}
	var nilKS *Keyset
	if _, ok := nilKS.Lookup(k1.Kid); ok {
		t.Fatalf("nil Keyset.Lookup returned ok")
	}
	if nilKS.SignKeys() != nil {
		t.Fatalf("nil Keyset.SignKeys returned non-nil")
	}

	// SignKeys returns only RoleSign keys in file order, never RoleLease.
	signKeys := ks.SignKeys()
	if len(signKeys) != 2 {
		t.Fatalf("len(SignKeys) = %d; want 2", len(signKeys))
	}
	if signKeys[0].Kid != k1.Kid || signKeys[1].Kid != k3.Kid {
		t.Fatalf("SignKeys order = [%s, %s]; want [%s, %s]", signKeys[0].Kid, signKeys[1].Kid, k1.Kid, k3.Kid)
	}
	signKeys[0].Pub[0] ^= 0xff
	if !bytes.Equal(ks.Keys[0].Pub, fixedPub1) {
		t.Fatalf("SignKeys returned aliased Pub slice")
	}
}

func TestCanonicalAndDigest_FailClosedOnInvalid(t *testing.T) {
	t.Parallel()

	k1, _ := NewKey(RoleSign, fixedPub1)
	k2, _ := NewKey(RoleSign, fixedPub2)
	lease1, _ := NewKey(RoleLease, fixedPub1)

	badSets := []struct {
		name string
		ks   *Keyset
	}{
		{"nil", nil},
		{"empty_keys", &Keyset{Seq: 1}},
		{"legacy_seq0_two_keys", &Keyset{Seq: 0, Keys: []Key{k1, k2}}},
		{"legacy_seq0_lease_key", &Keyset{Seq: 0, Keys: []Key{lease1}}},
		{"seq_above_max", &Keyset{Seq: MaxSeq + 1, Keys: []Key{k1}}},
		{"lease_only_seq1", &Keyset{Seq: 1, Keys: []Key{lease1}}},
		{"mismatched_kid", &Keyset{Seq: 1, Keys: []Key{{Kid: k2.Kid, Role: RoleSign, Pub: fixedPub1}}}},
		{"bad_pub_len", &Keyset{Seq: 1, Keys: []Key{{Kid: k1.Kid, Role: RoleSign, Pub: fixedPub1[:16]}}}},
	}
	for _, tc := range badSets {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.ks.Canonical(); err == nil {
				t.Fatalf("Canonical(%s) succeeded; want error", tc.name)
			}
			if _, err := Digest(tc.ks); err == nil {
				t.Fatalf("Digest(%s) succeeded; want error", tc.name)
			}
		})
	}
}
