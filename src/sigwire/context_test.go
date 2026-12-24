package sigwire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// Fixed synthetic test inputs for the v2 and keyset goldens.
// All expected literals below are hand-verified independently of the Go
// encoder; there is intentionally no -update flag.
var (
	// fixedV2Pub is the 32-byte key 0x01, 0x02, ..., 0x20.
	// Base64 (std): AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
	fixedV2Pub = func() ed25519.PublicKey {
		b := make(ed25519.PublicKey, ed25519.PublicKeySize)
		for i := range b {
			b[i] = byte(i + 1)
		}
		return b
	}()

	// fixedV2Payload is the canonical v2 exec payload whose exact wire
	// envelope and signing bytes are pinned below.
	// Nonce "AAECAwQFBgcICQoLDA0ODw" is RawURLEncoding of 0x00..0x0f (16 bytes).
	fixedV2Payload = SigPayload{
		Cmd:   "systemctl restart nginx",
		TS:    1716100000,
		Exp:   1716100060,
		Nonce: "AAECAwQFBgcICQoLDA0ODw",
		Host:  "SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZxyz",
		V:     EnvelopeV2,
		Ctx:   string(ContextExec),
		Kid:   wantKeyIDGolden,
		User:  "deploy",
	}
)

const (
	// wantKeyIDGolden is hex(sha256("sshgate-sig\x00kid-v1\x00" || 0x01..0x20))[:16].
	wantKeyIDGolden = "93151626bd44c0d8"

	// wantV2ExecGolden is EncodeSigned(fixedSig, fixedV2Payload):
	//   JSON (215 bytes, 0xd7):
	//     {"cmd":"systemctl restart nginx","ts":1716100000,"exp":1716100060,"nonce":"AAECAwQFBgcICQoLDA0ODw","host":"SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZxyz","v":2,"ctx":"exec","kid":"93151626bd44c0d8","user":"deploy"}
	wantV2ExecGolden = "SSHGATE_SIG:" +
		"AAcOFRwjKjE4P0ZNVFtiaXB3foWMk5qhqK-2vcTL0tng5-71_AMKERgfJi00O0JJUFdeZWxzeoGIj5adpKuyuQ" +
		":" +
		"eyJjbWQiOiJzeXN0ZW1jdGwgcmVzdGFydCBuZ2lueCIsInRzIjoxNzE2MTAwMDAwLCJleHAiOjE3MTYxMDAwNjAsIm5vbmNlIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EdyIsImhvc3QiOiJTSEEyNTY6YWJjZGVmR0hJSmtsbW5vMTIzNDU2Nzg5MFBRUlNUVVZXWFlaeHl6IiwidiI6MiwiY3R4IjoiZXhlYyIsImtpZCI6IjkzMTUxNjI2YmQ0NGMwZDgiLCJ1c2VyIjoiZGVwbG95In0"

	// wantV2ExecSigningBytes is:
	//   "sshgate-sig\x00exec-v2\x00" || u64be(215 = 0x00d7) || json(fixedV2Payload)
	wantV2ExecSigningBytes = "sshgate-sig\x00exec-v2\x00" +
		"\x00\x00\x00\x00\x00\x00\x00\xd7" +
		`{"cmd":"systemctl restart nginx","ts":1716100000,"exp":1716100060,"nonce":"AAECAwQFBgcICQoLDA0ODw","host":"SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZxyz","v":2,"ctx":"exec","kid":"93151626bd44c0d8","user":"deploy"}`

	// fixedKeysetPayloadJSON is a representative 350-byte (0x015e) SSHGATE_KEYSET
	// update payload JSON document.
	fixedKeysetPayloadJSON = `{"v":1,"host":"SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZxyz","user":"deploy","prev_seq":0,"prev_digest":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"ts":1716100000,"exp":1716100060,"nonce":"AAECAwQFBgcICQoLDA0ODw","keys":[{"kid":"93151626bd44c0d8","role":"sign","pub":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="}]}`

	// wantKeysetSigningBytes is:
	//   "sshgate-sig\x00keyset-v2\x00" || u64be(350 = 0x015e) || fixedKeysetPayloadJSON
	wantKeysetSigningBytes = "sshgate-sig\x00keyset-v2\x00" +
		"\x00\x00\x00\x00\x00\x00\x01\x5e" +
		fixedKeysetPayloadJSON
)

func TestKeyID_GoldenAndInvalidLengths(t *testing.T) {
	t.Parallel()

	if got := KeyID(fixedV2Pub); got != wantKeyIDGolden {
		t.Fatalf("KeyID(fixedV2Pub) = %q; want %q", got, wantKeyIDGolden)
	}
	if !ValidKeyID(wantKeyIDGolden) {
		t.Fatalf("ValidKeyID(%q) = false; want true", wantKeyIDGolden)
	}

	for _, bad := range []ed25519.PublicKey{nil, {}, make(ed25519.PublicKey, 31), make(ed25519.PublicKey, 33)} {
		if got := KeyID(bad); got != "" {
			t.Errorf("KeyID(len=%d) = %q; want empty string", len(bad), got)
		}
	}
}

func TestV2ExecEnvelope_Golden(t *testing.T) {
	t.Parallel()

	got, err := EncodeSigned(fixedSig, fixedV2Payload)
	if err != nil {
		t.Fatalf("EncodeSigned(fixedV2Payload): %v", err)
	}
	if got != wantV2ExecGolden {
		t.Fatalf("v2 exec golden drift:\n got  %q\n want %q", got, wantV2ExecGolden)
	}

	gotSig, gotPayload, err := DecodeSigned(wantV2ExecGolden)
	if err != nil {
		t.Fatalf("DecodeSigned(wantV2ExecGolden): %v", err)
	}
	if !bytes.Equal(gotSig, fixedSig) {
		t.Fatalf("decoded sig mismatch")
	}
	if gotPayload != fixedV2Payload {
		t.Fatalf("decoded v2 payload mismatch:\n got  %+v\n want %+v", gotPayload, fixedV2Payload)
	}

	gotSB, err := SigningBytes(fixedV2Payload)
	if err != nil {
		t.Fatalf("SigningBytes(fixedV2Payload): %v", err)
	}
	if string(gotSB) != wantV2ExecSigningBytes {
		t.Fatalf("v2 exec SigningBytes golden drift:\n got  %q\n want %q", string(gotSB), wantV2ExecSigningBytes)
	}
}

func TestKeysetSigningBytes_Golden(t *testing.T) {
	t.Parallel()

	got := KeysetSigningBytes([]byte(fixedKeysetPayloadJSON))
	if string(got) != wantKeysetSigningBytes {
		t.Fatalf("KeysetSigningBytes golden drift:\n got  %q\n want %q", string(got), wantKeysetSigningBytes)
	}
}

// TestV1GoldensUnchanged pins that every existing v1 golden (plain, net,
// reveal+net) re-encodes byte-identically and emits none of the v2 fields.
func TestV1GoldensUnchanged(t *testing.T) {
	t.Parallel()

	netPayload := fixedPayload
	netPayload.Net = true
	revealNetPayload := fixedPayload
	revealNetPayload.Reveal = true
	revealNetPayload.Net = true

	cases := []struct {
		name    string
		payload SigPayload
		want    string
	}{
		{"plain", fixedPayload, wantGolden},
		{"net", netPayload, wantNetGolden},
		{"reveal_net", revealNetPayload, wantRevealNetGolden},
	}
	for _, tc := range cases {
		got, err := EncodeSigned(fixedSig, tc.payload)
		if err != nil {
			t.Fatalf("%s: EncodeSigned: %v", tc.name, err)
		}
		if got != tc.want {
			t.Logf("MUTATION-EFFECT sigwire-v-no-omitempty")
			t.Fatalf("%s: v1 golden changed:\n got  %q\n want %q", tc.name, got, tc.want)
		}
		raw, err := json.Marshal(tc.payload)
		if err != nil {
			t.Fatalf("%s: json.Marshal: %v", tc.name, err)
		}
		for _, field := range []string{`"v"`, `"ctx"`, `"kid"`} {
			if bytes.Contains(raw, []byte(field)) {
				t.Logf("MUTATION-EFFECT sigwire-v-no-omitempty")
				t.Fatalf("%s: v1 JSON leaked %s: %s", tc.name, field, raw)
			}
		}
	}
}

func TestSigningBytes_V1EqualsJSONMarshal(t *testing.T) {
	t.Parallel()

	cases := []SigPayload{
		fixedPayload,
		{Cmd: "cat /etc/hosts", TS: 100, Exp: 160, Nonce: "n1", Host: "SHA256:host", Reveal: true},
		{Cmd: "curl https://example.com", TS: 100, Exp: 160, Nonce: "n2", Host: "SHA256:host", Net: true},
	}
	for _, p := range cases {
		got, err := SigningBytes(p)
		if err != nil {
			t.Fatalf("SigningBytes(%+v): %v", p, err)
		}
		want, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("SigningBytes(v1) != json.Marshal:\n got  %s\n want %s", got, want)
		}
		if len(got) == 0 || got[0] != '{' {
			t.Errorf("v1 SigningBytes must start with '{'; got %q", got)
		}
	}
}

func TestSigningBytes_V2StartsWithDomain(t *testing.T) {
	t.Parallel()

	for _, ctx := range []Context{ContextExec, ContextAdmin, ContextXfer} {
		p := fixedV2Payload
		p.Ctx = string(ctx)
		got, err := SigningBytes(p)
		if err != nil {
			t.Fatalf("SigningBytes(ctx=%s): %v", ctx, err)
		}
		wantPrefix := "sshgate-sig\x00" + string(ctx) + "-v2\x00"
		if !bytes.HasPrefix(got, []byte(wantPrefix)) {
			t.Errorf("ctx=%s: SigningBytes = %q; want prefix %q", ctx, got, wantPrefix)
		}
		if got[0] != 's' {
			t.Errorf("ctx=%s: first byte = %q; want 's'", ctx, got[0])
		}
		if bytes.HasPrefix(got, []byte("sshgate-policy\x00")) {
			t.Errorf("ctx=%s: v2 SigningBytes collides with policy domain prefix", ctx)
		}
		pb, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		wantTail := make([]byte, 8+len(pb))
		binary.BigEndian.PutUint64(wantTail[:8], uint64(len(pb)))
		copy(wantTail[8:], pb)
		if !bytes.Equal(got[len(wantPrefix):], wantTail) {
			t.Errorf("ctx=%s: length+payload tail mismatch", ctx)
		}
	}
}

// independentFrame computes the spec's v2 domain framing directly so the
// cross-context test catches any mutation that drops or hardcodes ctx inside
// SigningBytes / domainSigningBytes.
func independentFrame(ctx Context, payload []byte) []byte {
	prefix := "sshgate-sig\x00" + string(ctx) + "-v2\x00"
	out := make([]byte, 0, len(prefix)+8+len(payload))
	out = append(out, prefix...)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(payload)))
	out = append(out, lenBuf[:]...)
	out = append(out, payload...)
	return out
}

// TestSigningBytes_CrossContextRejected proves that a v2 signature made for
// one context never verifies under another context (exec vs xfer, admin,
// keyset, and raw v1 JSON) and that SigningBytes actually embeds payload.Ctx
// in the cryptographic domain tag.
func TestSigningBytes_CrossContextRejected(t *testing.T) {
	t.Parallel()

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	kid := KeyID(pub)

	base := fixedV2Payload
	base.Kid = kid

	// 1. Message signed for exec must verify under exec and fail under xfer,
	//    admin, keyset, and raw JSON.
	execPayload := base
	execPayload.Ctx = string(ContextExec)
	execMsg, err := SigningBytes(execPayload)
	if err != nil {
		t.Fatalf("SigningBytes(exec): %v", err)
	}
	execJSON, err := json.Marshal(execPayload)
	if err != nil {
		t.Fatalf("json.Marshal(exec): %v", err)
	}
	execSig := ed25519.Sign(priv, execMsg)

	if !ed25519.Verify(pub, independentFrame(ContextExec, execJSON), execSig) {
		t.Logf("MUTATION-EFFECT sigwire-signing-bytes-ignores-ctx")
		t.Fatalf("exec signature did not verify against independently framed exec domain")
	}

	// Same payload bytes framed under xfer, admin, keyset, and raw v1 JSON.
	for _, other := range []struct {
		name string
		msg  []byte
	}{
		{"xfer_framed", independentFrame(ContextXfer, execJSON)},
		{"admin_framed", independentFrame(ContextAdmin, execJSON)},
		{"keyset_bytes", KeysetSigningBytes(execJSON)},
		{"keyset_framed", independentFrame(ContextKeyset, execJSON)},
		{"raw_v1_json", execJSON},
	} {
		if ed25519.Verify(pub, other.msg, execSig) {
			t.Logf("MUTATION-EFFECT sigwire-signing-bytes-ignores-ctx")
			t.Fatalf("exec signature verified under %s", other.name)
		}
	}

	// SigningBytes for payloads carrying other contexts must also reject execSig.
	for _, otherCtx := range []Context{ContextXfer, ContextAdmin, ContextKeyset} {
		otherP := base
		otherP.Ctx = string(otherCtx)
		otherMsg, err := SigningBytes(otherP)
		if err != nil {
			t.Fatalf("SigningBytes(%s): %v", otherCtx, err)
		}
		if ed25519.Verify(pub, otherMsg, execSig) {
			t.Logf("MUTATION-EFFECT sigwire-signing-bytes-ignores-ctx")
			t.Fatalf("exec signature verified over SigningBytes(%s)", otherCtx)
		}
	}

	// 2. Also sign xfer and admin payloads and verify each against its own
	//    independently framed domain (catches a mutant that hardcodes "exec").
	for _, ctx := range []Context{ContextXfer, ContextAdmin} {
		p := base
		p.Ctx = string(ctx)
		msg, err := SigningBytes(p)
		if err != nil {
			t.Fatalf("SigningBytes(%s): %v", ctx, err)
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("json.Marshal(%s): %v", ctx, err)
		}
		sig := ed25519.Sign(priv, msg)
		if !ed25519.Verify(pub, independentFrame(ctx, raw), sig) {
			t.Logf("MUTATION-EFFECT sigwire-signing-bytes-ignores-ctx")
			t.Fatalf("%s signature did not verify against independently framed %s domain", ctx, ctx)
		}
		if ed25519.Verify(pub, independentFrame(ContextExec, raw), sig) {
			t.Logf("MUTATION-EFFECT sigwire-signing-bytes-ignores-ctx")
			t.Fatalf("%s signature verified against exec domain", ctx)
		}
	}
}

func TestDecodeSigned_V2RefusalsAndValidContexts(t *testing.T) {
	t.Parallel()

	sigB64 := sigEncoding.EncodeToString(fixedSig)
	wrap := func(rawJSON string) string {
		return "SSHGATE_SIG:" + sigB64 + ":" + sigEncoding.EncodeToString([]byte(rawJSON))
	}

	const (
		goodNonce = "AAECAwQFBgcICQoLDA0ODw"
		goodKid   = "93151626bd44c0d8"
	)

	refusals := []struct {
		name string
		json string
	}{
		{"v_1", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":1,"ctx":"exec","kid":"` + goodKid + `"}`},
		{"v_3", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":3,"ctx":"exec","kid":"` + goodKid + `"}`},
		{"v_negative", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":-1,"ctx":"exec","kid":"` + goodKid + `"}`},
		{"v1_with_ctx", `{"cmd":"ls","ts":1,"exp":2,"nonce":"n","ctx":"exec"}`},
		{"v1_explicit_zero_with_ctx", `{"cmd":"ls","ts":1,"exp":2,"nonce":"n","v":0,"ctx":"exec"}`},
		{"v1_with_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"n","kid":"` + goodKid + `"}`},
		{"v1_explicit_zero_with_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"n","v":0,"kid":"` + goodKid + `"}`},
		{"v2_empty_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"exec"}`},
		{"v2_short_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"exec","kid":"0123456789abcde"}`},
		{"v2_long_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"exec","kid":"0123456789abcdef0"}`},
		{"v2_uppercase_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"exec","kid":"93151626BD44C0D8"}`},
		{"v2_nonhex_kid", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"exec","kid":"93151626bd44c0dg"}`},
		{"v2_empty_ctx", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","kid":"` + goodKid + `"}`},
		{"v2_unknown_ctx", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"bogus","kid":"` + goodKid + `"}`},
		{"v2_uppercase_ctx", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"EXEC","kid":"` + goodKid + `"}`},
		{"v2_ctx_with_suffix", `{"cmd":"ls","ts":1,"exp":2,"nonce":"` + goodNonce + `","v":2,"user":"deploy","ctx":"exec-v2","kid":"` + goodKid + `"}`},
		{"v2_empty_nonce", `{"cmd":"ls","ts":1,"exp":2,"nonce":"","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_short_nonce_21", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0OD","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_long_nonce_23", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0ODwA","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_nonce_plus", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0OD+","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_nonce_slash", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0OD/","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_nonce_padding", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0OD=","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_nonce_space", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0OD ","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
		{"v2_nonce_newline", `{"cmd":"ls","ts":1,"exp":2,"nonce":"AAECAwQFBgcICQoLDA0OD\n","v":2,"user":"deploy","ctx":"exec","kid":"` + goodKid + `"}`},
	}

	for _, tc := range refusals {
		tc := tc
		t.Run("refuse_"+tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := DecodeSigned(wrap(tc.json)); err == nil {
				t.Errorf("DecodeSigned(%s) succeeded; want refusal", tc.json)
			}
			// SigningBytes enforces the same shape rules.
			var p SigPayload
			if err := json.Unmarshal([]byte(tc.json), &p); err != nil {
				t.Fatalf("unmarshal test fixture: %v", err)
			}
			if _, err := SigningBytes(p); err == nil {
				t.Errorf("SigningBytes(%+v) succeeded; want refusal", p)
			}
		})
	}

	// Valid v2 payloads for every context in the context table, including '-'
	// and '_' characters in the 22-char base64url nonce.
	const urlSafeNonce = "AB-CD_ef0123456789-_Aw"
	for _, ctx := range []Context{ContextExec, ContextAdmin, ContextXfer, ContextKeyset, ContextLease, ContextManifest} {
		ctx := ctx
		t.Run("accept_ctx_"+string(ctx), func(t *testing.T) {
			t.Parallel()
			want := SigPayload{
				Cmd:   "ls",
				TS:    1,
				Exp:   61,
				Nonce: urlSafeNonce,
				V:     EnvelopeV2,
				Ctx:   string(ctx),
				Kid:   goodKid,
				User:  "deploy",
			}
			env, err := EncodeSigned(fixedSig, want)
			if err != nil {
				t.Fatalf("EncodeSigned: %v", err)
			}
			_, got, err := DecodeSigned(env)
			if err != nil {
				t.Fatalf("DecodeSigned: %v", err)
			}
			if got != want {
				t.Errorf("round-trip mismatch:\n got  %+v\n want %+v", got, want)
			}
		})
	}
}

// TestV2RequiresUser: without an account, one signature would run on every
// account of a host that trusts its key. Every signer, client and gate refuses
// such a payload in the same place.
func TestV2RequiresUser(t *testing.T) {
	t.Parallel()

	p := fixedV2Payload
	p.User = ""
	if _, err := SigningBytes(p); err == nil || !strings.Contains(err.Error(), "invalid v2 user") {
		t.Errorf("SigningBytes(v2 without user) = %v; want a refusal", err)
	}
	wire, err := EncodeSigned(fixedSig, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeSigned(wire); err == nil || !strings.Contains(err.Error(), "invalid v2 user") {
		t.Errorf("DecodeSigned(v2 without user) = %v; want a refusal", err)
	}
}

// Only v2 names an account, and only one that needs no escaping.
func TestV1RefusesUser(t *testing.T) {
	t.Parallel()

	envelope := func(t *testing.T, p SigPayload) string {
		t.Helper()
		wire, err := EncodeSigned(fixedSig, p)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	v1 := fixedPayload
	v1.User = "deploy"
	if _, err := SigningBytes(v1); err == nil || !strings.Contains(err.Error(), "v1 payload must not carry user") {
		t.Errorf("SigningBytes(v1 with user) = %v; want a refusal", err)
	}
	if _, _, err := DecodeSigned(envelope(t, v1)); err == nil || !strings.Contains(err.Error(), "v1 payload must not carry user") {
		t.Errorf("DecodeSigned(v1 with user) = %v; want a refusal", err)
	}

	for user, want := range map[string]bool{
		"deploy": true, "user@example.com": true, "x": true, "svc-1.prod_a": true, strings.Repeat("a", MaxUserLen): true,
		strings.Repeat("a", MaxUserLen+1): false, "two words": false, "tab\there": false, "new\nline": false, `DOMAIN\user`: false,
		`"quoted"`: false, "<b>": false, "a&b": false, "caf\u00e9": false, "del\x7f": false,
	} {
		p := fixedV2Payload
		p.User = user
		_, err := SigningBytes(p)
		_, decoded, decodeErr := DecodeSigned(envelope(t, p))
		if (err == nil) != want || (decodeErr == nil) != want {
			t.Errorf("v2 user %q: SigningBytes %v, DecodeSigned %v; want accepted %v", user, err, decodeErr, want)
		}
		if want && decoded != p {
			t.Errorf("v2 user %q decoded as %+v", user, decoded)
		}
	}
}

func TestContextFor(t *testing.T) {
	t.Parallel()

	// Pin our duplicated transfer prefix against xferwire.VerbPrefix.
	if xferVerbPrefix != xferwire.VerbPrefix {
		t.Fatalf("xferVerbPrefix = %q; want xferwire.VerbPrefix = %q", xferVerbPrefix, xferwire.VerbPrefix)
	}

	cases := []struct {
		name    string
		cmd     string
		wantCtx Context
		wantOK  bool
	}{
		{"plain_read", "ls -la", ContextExec, true},
		{"plain_write", "systemctl restart nginx", ContextExec, true},
		{"mention_reserved_in_arg", "echo SSHGATE_REVOKE", ContextExec, true},
		{"leading_space_before_reserved", " SSHGATE_REVOKE", ContextExec, true},
		{"revoke_exact", "SSHGATE_REVOKE", ContextAdmin, true},
		{"update_with_hash", "SSHGATE_UPDATE 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", ContextAdmin, true},
		{"xfer_send", "SSHGATE_XFER_SEND a b c d", ContextXfer, true},
		{"xfer_recv", "SSHGATE_XFER_RECV a b c d e f", ContextXfer, true},
		{"updatex_refused", "SSHGATE_UPDATEX", "", false},
		{"update_no_space_refused", "SSHGATE_UPDATE", "", false},
		{"revoke_with_arg_refused", "SSHGATE_REVOKE now", "", false},
		{"revoke_trailing_space_refused", "SSHGATE_REVOKE ", "", false},
		{"unknown_sshgate_foo", "SSHGATE_FOO", "", false},
		{"keyset_verb_refused", "SSHGATE_KEYSET payload sig", "", false},
		{"keyset_status_refused", "SSHGATE_KEYSET_STATUS", "", false},
		{"read_envelope_refused", EnvelopeConfinedNet + "curl https://example.com", "", false},
		{"bare_reserved_prefix", "SSHGATE_", "", false},
		{"empty_cmd_refused", "", "", false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotCtx, gotOK := ContextFor(tc.cmd)
			if gotCtx != tc.wantCtx || gotOK != tc.wantOK {
				t.Errorf("ContextFor(%q) = (%q, %v); want (%q, %v)", tc.cmd, gotCtx, gotOK, tc.wantCtx, tc.wantOK)
			}
		})
	}
}

func TestExpectedEnvelope(t *testing.T) {
	t.Parallel()

	const (
		execCmd   = "systemctl restart nginx"
		xferSend  = "SSHGATE_XFER_SEND a b c d"
		xferRecv  = "SSHGATE_XFER_RECV a b c d e f"
		updateCmd = "SSHGATE_UPDATE 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		revokeCmd = "SSHGATE_REVOKE"
	)

	cases := []struct {
		name    string
		cmd     string
		pickup  bool
		wantV   int
		wantCtx Context
		marker  string
	}{
		{"pickup_exec", execCmd, true, EnvelopeV2, ContextExec, "sigwire-expected-envelope-pickup-exec"},
		{"pickup_xfer_send", xferSend, true, EnvelopeV2, ContextXfer, "sigwire-expected-envelope-pickup-xfer"},
		{"pickup_xfer_recv", xferRecv, true, EnvelopeV2, ContextXfer, "sigwire-expected-envelope-pickup-xfer"},
		{"pickup_update", updateCmd, true, EnvelopeV1, "", "sigwire-expected-envelope-update-v2"},
		{"pickup_revoke", revokeCmd, true, EnvelopeV1, "", "sigwire-expected-envelope-revoke-v2"},
		{"pickup_unknown_reserved", "SSHGATE_FOO", true, EnvelopeV1, "", "sigwire-expected-envelope-reserved"},
		{"pickup_updatex", "SSHGATE_UPDATEX", true, EnvelopeV1, "", "sigwire-expected-envelope-reserved"},
		{"pickup_empty", "", true, EnvelopeV1, "", "sigwire-expected-envelope-reserved"},
		{"legacy_exec", execCmd, false, EnvelopeV1, "", "sigwire-expected-envelope-legacy-nonv1"},
		{"legacy_xfer_send", xferSend, false, EnvelopeV1, "", "sigwire-expected-envelope-legacy-nonv1"},
		{"legacy_update", updateCmd, false, EnvelopeV1, "", "sigwire-expected-envelope-legacy-nonv1"},
		{"legacy_revoke", revokeCmd, false, EnvelopeV1, "", "sigwire-expected-envelope-legacy-nonv1"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotV, gotCtx := ExpectedEnvelope(tc.cmd, tc.pickup)
			if gotV != tc.wantV || gotCtx != tc.wantCtx {
				t.Logf("MUTATION-EFFECT %s", tc.marker)
				t.Fatalf("ExpectedEnvelope(%q, pickup=%v) = (%d, %q); want (%d, %q)",
					tc.cmd, tc.pickup, gotV, gotCtx, tc.wantV, tc.wantCtx)
			}
		})
	}
}

func TestOldStrictDecoderRejectsV2(t *testing.T) {
	t.Parallel()

	// v1SigPayload (defined in payload_net_test.go) is the pre-Net strict
	// decoder; v020SigPayload adds Net (matching the v0.2.0 gate).
	type v020SigPayload struct {
		Cmd    string `json:"cmd"`
		TS     int64  `json:"ts"`
		Exp    int64  `json:"exp"`
		Nonce  string `json:"nonce"`
		Host   string `json:"host,omitempty"`
		Reveal bool   `json:"reveal,omitempty"`
		Net    bool   `json:"net,omitempty"`
	}

	raw, err := json.Marshal(fixedV2Payload)
	if err != nil {
		t.Fatalf("json.Marshal(fixedV2Payload): %v", err)
	}

	t.Run("v1SigPayload_rejects_v2", func(t *testing.T) {
		t.Parallel()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var old v1SigPayload
		err := dec.Decode(&old)
		if err == nil {
			t.Fatalf("v1SigPayload accepted v2 payload %s", raw)
		}
		if !strings.Contains(err.Error(), OldStrictDecodeV2) {
			t.Errorf("v1SigPayload error = %q; want substring %q", err, OldStrictDecodeV2)
		}
	})

	t.Run("v020SigPayload_rejects_v2", func(t *testing.T) {
		t.Parallel()
		p := fixedV2Payload
		p.Net = true
		rawNet, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		dec := json.NewDecoder(bytes.NewReader(rawNet))
		dec.DisallowUnknownFields()
		var old v020SigPayload
		err = dec.Decode(&old)
		if err == nil {
			t.Fatalf("v020SigPayload accepted v2 payload %s", rawNet)
		}
		if !strings.Contains(err.Error(), OldStrictDecodeV2) {
			t.Errorf("v020SigPayload error = %q; want substring %q", err, OldStrictDecodeV2)
		}
	})
}

func TestV2WireConstants(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		got  string
		want string
	}{
		{"OldStrictDecodeV2", OldStrictDecodeV2, `unknown field "v"`},
		{"GateDenyReplay", GateDenyReplay, "signature already used"},
		{"GateDenyFloor", GateDenyFloor, "signature predates a ledger reset"},
		{"ContextExec", string(ContextExec), "exec"},
		{"ContextAdmin", string(ContextAdmin), "admin"},
		{"ContextXfer", string(ContextXfer), "xfer"},
		{"ContextKeyset", string(ContextKeyset), "keyset"},
		{"ContextLease", string(ContextLease), "lease"},
		{"ContextLeaseUse", string(ContextLeaseUse), "lease-use"},
		{"ContextManifest", string(ContextManifest), "manifest"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %q; want %q", tc.name, tc.got, tc.want)
		}
	}
}
