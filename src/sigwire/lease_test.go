package sigwire

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	leaseHost = "SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZ+/abcde"
	leaseIat  = int64(1766600000)
	leaseCut  = int64(1766500000)
)

func leaseKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = first
	return ed25519.NewKeyFromSeed(seed)
}

var (
	leaseSigner = leaseKey(1)
	leaseHolder = leaseKey(2)
)

func publicOf(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

func testLease() Lease {
	return Lease{V: 1, Host: leaseHost, User: "deploy", By: "laptop", Pub: publicOf(leaseHolder),
		IssuedAt: leaseIat, Exp: leaseIat + 900, Cut: leaseCut}
}

// framed is the signed form, written out here and not taken from the code.
func framed(context, payload, rest string) []byte {
	out := binary.BigEndian.AppendUint64([]byte("sshgate-sig\x00"+context+"-v2\x00"), uint64(len(payload)))
	return append(append(out, payload...), rest...)
}

// leaseLine makes a line from any payload, with a correct signature of both keys.
func leaseLine(signer, holder ed25519.PrivateKey, payload, command string) string {
	b64 := base64.RawURLEncoding.EncodeToString
	return "SSHGATE_LEASE:" + b64([]byte(payload)) + "." + b64(ed25519.Sign(signer, framed("lease", payload, ""))) +
		"." + b64(ed25519.Sign(holder, framed("lease-use", payload, command))) + " " + command
}

func leaseJSON(t testing.TB, l Lease) string {
	t.Helper()
	payload, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// verifyAt is what a gate with leaseSigner's key does with line at a time.
func verifyAt(line string, at int64) (Lease, error) {
	lease, command := CutLease(line)
	return VerifyLease(lease, command, []ed25519.PublicKey{publicOf(leaseKey(9)), publicOf(leaseSigner)},
		[]string{"SHA256:other", leaseHost}, "deploy", time.Unix(at, 0))
}

func wantRefusal(t *testing.T, line string, at int64, want string) {
	t.Helper()
	got, err := verifyAt(line, at)
	if err == nil || err.Error() != want {
		t.Errorf("MUTATION-EFFECT lease-not-refused\nerror %v; want %q", err, want)
	}
	if !reflect.DeepEqual(got, Lease{}) {
		t.Errorf("a refusal returned the lease %+v", got)
	}
}

func TestLeaseRoundTrip(t *testing.T) {
	t.Parallel()
	const command = "df -h  | grep 'x y'\necho .: "
	for name, cut := range map[string]int64{"a cut": leaseCut, "no cut": 0} {
		want := testLease()
		want.Cut = cut
		given := want
		given.V = 0
		lease, err := IssueLease(leaseSigner, given)
		if err != nil {
			t.Fatal(err)
		}
		line, err := BindLease(lease, leaseHolder, command)
		if err != nil {
			t.Fatal(err)
		}
		if wire := leaseLine(leaseSigner, leaseHolder, leaseJSON(t, want), command); line != wire {
			t.Fatalf("%s: the line is\n%s\nwant\n%s", name, line, wire)
		}
		if sent, cutOff := CutLease(line); cutOff != command || strings.ContainsAny(sent, " '\"\\$`+/=") {
			t.Fatalf("%s: cut into %q and %q", name, sent, cutOff)
		}
		got, err := verifyAt(line, leaseIat)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %+v, %v; want %+v", name, got, err, want)
		}
	}
}

// TestLeasePayload pins the bytes that are signed.
func TestLeasePayload(t *testing.T) {
	t.Parallel()
	const golden = `{"v":1,"host":"SHA256:abcdefGHIJklmno1234567890PQRSTUVWXYZ+/abcde","user":"deploy","by":"laptop",` +
		`"pub":"a3nFfmoJUjkoLASBjpYRLz8DpAAbqXpWTCOFKj8epfw=","iat":1766600000,"exp":1766600900,"cut":1766500000}`
	if got := leaseJSON(t, testLease()); got != golden {
		t.Fatalf("payload\n%s\nwant\n%s", got, golden)
	}
	without := testLease()
	without.Cut = 0
	if got := leaseJSON(t, without); strings.Contains(got, "cut") {
		t.Fatalf("a signer that never revoked sends a cut: %s", got)
	}
}

func TestLeaseRefusals(t *testing.T) {
	t.Parallel()
	const command = "df -h"
	good := leaseJSON(t, testLease())
	change := func(f func(*Lease)) string {
		l := testLease()
		f(&l)
		return leaseLine(leaseSigner, leaseHolder, leaseJSON(t, l), command)
	}
	signedAs := func(payload string) string { return leaseLine(leaseSigner, leaseHolder, payload, command) }
	line := signedAs(good)
	lease, _ := CutLease(line)
	parts := strings.Split(lease, ".")
	join := func(parts ...string) string { return leasePrefix + strings.Join(parts, ".") + " " + command }

	cases := []struct{ name, line, want string }{
		{"no lease", command, GateDenyLeaseMissing},
		{"other host", change(func(l *Lease) { l.Host = "SHA256:third" }), GateDenyLeaseHost},
		{"other account", change(func(l *Lease) { l.User = "root" }), GateDenyLeaseAccount},
		{"other signer key", leaseLine(leaseKey(3), leaseHolder, good, command), GateDenyLeaseKey},
		{"other holder key", leaseLine(leaseSigner, leaseKey(3), good, command), GateDenyLeaseUse},
		{"other command", line + " /", GateDenyLeaseUse},
		{"command shortened", strings.TrimSuffix(line, "h"), GateDenyLeaseUse},
		{"changed payload", join(parts[0][:20]+"A"+parts[0][21:], parts[1], parts[2]), GateDenyLeaseKey},
		{"changed signature", join(parts[0], "AAAA"+parts[1][4:], parts[2]), GateDenyLeaseKey},
		{"signer's signature twice", join(parts[0], parts[1], parts[1]), GateDenyLeaseUse},
		{"no signature of the holder", join(parts[0], parts[1]), GateDenyLeaseInvalid},
		{"a fourth part", join(parts[0], parts[1], parts[2], "AAAA"), GateDenyLeaseInvalid},
		{"not base64", join(parts[0], parts[1], "!"), GateDenyLeaseInvalid},
		{"unknown field", signedAs(strings.TrimSuffix(good, "}") + `,"all":true}`), GateDenyLeaseInvalid},
		{"repeated field", signedAs(`{"v":1,` + good[1:]), GateDenyLeaseInvalid},
		{"data behind it", signedAs(good + "{}"), GateDenyLeaseInvalid},
		{"no JSON", signedAs("null"), GateDenyLeaseInvalid},
		{"other version", change(func(l *Lease) { l.V = 2 }), GateDenyLeaseInvalid},
		{"no account", change(func(l *Lease) { l.User = "" }), GateDenyLeaseInvalid},
		{"no machine", change(func(l *Lease) { l.By = "" }), GateDenyLeaseInvalid},
		{"machine name too long", change(func(l *Lease) { l.By = strings.Repeat("b", 129) }), GateDenyLeaseInvalid},
		{"no holder key", change(func(l *Lease) { l.Pub = nil }), GateDenyLeaseInvalid},
		{"short holder key", change(func(l *Lease) { l.Pub = l.Pub[:31] }), GateDenyLeaseInvalid},
		{"901 seconds", change(func(l *Lease) { l.Exp++ }), GateDenyLeaseInvalid},
		{"ends as it starts", change(func(l *Lease) { l.Exp = l.IssuedAt }), GateDenyLeaseInvalid},
		{"length overflows", change(func(l *Lease) { l.IssuedAt, l.Exp, l.Cut = -1<<63, 1<<62, 0 }), GateDenyLeaseInvalid},
		{"not newer than its own cut", change(func(l *Lease) { l.Cut = l.IssuedAt }), GateDenyLeaseInvalid},
		{"negative cut", change(func(l *Lease) { l.Cut = -1 }), GateDenyLeaseInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wantRefusal(t, tc.line, leaseIat, tc.want)
		})
	}
	keys := []ed25519.PublicKey{publicOf(leaseSigner)}
	for name, gate := range map[string]struct {
		keys          []ed25519.PublicKey
		account, want string
	}{
		"account unknown to the gate": {keys, "", GateDenyLeaseAccount},
		"no key":                      {nil, "deploy", GateDenyLeaseKey},
		"damaged key":                 {[]ed25519.PublicKey{keys[0][:5]}, "deploy", GateDenyLeaseKey},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyLease(lease, command, gate.keys, []string{leaseHost}, gate.account, time.Unix(leaseIat, 0)); err == nil || err.Error() != gate.want {
				t.Errorf("error %v; want %q", err, gate.want)
			}
		})
	}
}

// The gate accepts iat - 300 <= now < exp, and its text names every time.
func TestLeaseClock(t *testing.T) {
	t.Parallel()
	line := leaseLine(leaseSigner, leaseHolder, leaseJSON(t, testLease()), "df -h")
	for _, at := range []int64{leaseIat - 300, leaseIat + 899} {
		if _, err := verifyAt(line, at); err != nil {
			t.Errorf("at iat%+d: %v", at-leaseIat, err)
		}
	}
	const text = "read lease refused: it is good from 2025-12-24 18:13:20 to 2025-12-24 18:28:20 UTC, and this server's clock says %s UTC: the lease is old, or the clock of the signer or of this server is wrong"
	wantRefusal(t, line, leaseIat-301, strings.Replace(text, "%s", "2025-12-24 18:08:19", 1))
	wantRefusal(t, line, leaseIat+900, strings.Replace(text, "%s", "2025-12-24 18:28:20", 1))
}

func TestIssueLeaseRefusesWhatNoGateAccepts(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(*Lease){
		"host":          func(l *Lease) { l.Host = "" },
		"account":       func(l *Lease) { l.User = "two words" },
		"machine":       func(l *Lease) { l.By = "" },
		"holder key":    func(l *Lease) { l.Pub = nil },
		"901 seconds":   func(l *Lease) { l.Exp++ },
		"not after cut": func(l *Lease) { l.Cut = l.IssuedAt },
	} {
		l := testLease()
		f(&l)
		if got, err := IssueLease(leaseSigner, l); err == nil || got != "" {
			t.Errorf("%s: issued %q, %v", name, got, err)
		}
	}
}

// One key signs in all contexts here, so only the context keeps them apart.
func TestLeaseAndWriteSignaturesDoNotMix(t *testing.T) {
	t.Parallel()
	const command = "df -h"
	b64 := base64.RawURLEncoding.EncodeToString
	payload := leaseJSON(t, testLease())
	use := b64(ed25519.Sign(leaseHolder, framed("lease-use", payload, command)))
	for _, context := range []string{"exec", "admin", "xfer", "keyset", "lease-use"} {
		signature := b64(ed25519.Sign(leaseSigner, framed(context, payload, "")))
		wantRefusal(t, leasePrefix+b64([]byte(payload))+"."+signature+"."+use+" "+command, leaseIat, GateDenyLeaseKey)
	}
	for _, context := range []string{"exec", "lease"} {
		signature := b64(ed25519.Sign(leaseHolder, framed(context, payload, command)))
		lease := strings.Split(leaseLine(leaseSigner, leaseHolder, payload, command), ".")
		wantRefusal(t, lease[0]+"."+lease[1]+"."+signature+" "+command, leaseIat, GateDenyLeaseUse)
	}

	lease, err := IssueLease(leaseSigner, testLease())
	if err != nil {
		t.Fatal(err)
	}
	_, signature, _ := strings.Cut(lease, ".")
	if _, _, err := DecodeSigned("SSHGATE_SIG:" + signature + ":" + b64([]byte(payload))); err == nil {
		t.Error("a lease was read as a signed write")
	}
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	for _, context := range []Context{ContextExec, ContextAdmin, ContextXfer, ContextKeyset, ContextLeaseUse} {
		if ed25519.Verify(publicOf(leaseSigner), domainSigningBytes(context, []byte(payload)), raw) {
			t.Errorf("the signature of a lease is good in the context %s", context)
		}
	}
	if ContextLeaseUse.Valid() {
		t.Error("a signed write can name the context of the lease holder")
	}
}

func TestLeaseLargestSize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		user, by int
		want     int
	}{{6, 6, 456}, {64, 128, 696}} {
		l := testLease()
		l.User, l.By = strings.Repeat("u", tc.user), strings.Repeat("b", tc.by)
		lease, err := IssueLease(leaseSigner, l)
		if err != nil {
			t.Fatal(err)
		}
		line, err := BindLease(lease, leaseHolder, "id")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.IndexByte(line, ' '); got != tc.want {
			t.Errorf("account of %d and machine of %d bytes: prefix of %d characters; want %d", tc.user, tc.by, got, tc.want)
		}
		sent, command := CutLease(line)
		if _, err := VerifyLease(sent, command, []ed25519.PublicKey{publicOf(leaseSigner)}, []string{leaseHost}, l.User, time.Unix(leaseIat, 0)); err != nil {
			t.Error(err)
		}
	}
}

func TestBindLeaseRefusesOtherAnswers(t *testing.T) {
	t.Parallel()
	signature := strings.Repeat("A", 86)
	if _, err := BindLease("AAAA."+signature, leaseHolder, "df -h"); err != nil {
		t.Fatal(err) // else the rows below show nothing
	}
	for _, answer := range []string{"abc rm.AAAA", "AAAA.AA rm -rf /", "AAAA.AAAA.AAAA",
		"", ".", "AAAA", "AAAA.AAAA", "." + signature, "AAAA\nreboot." + signature, "AAAA." + signature + "\n"} {
		if got, err := BindLease(answer, leaseHolder, "df -h"); err == nil || got != "" {
			t.Errorf("%q became %q, %v", answer, got, err)
		}
	}
}

func TestCutLease(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ line, lease, command string }{
		{"df -h", "", "df -h"},
		{"", "", ""},
		{"SSHGATE_LEASE:a.b.c df  -h ", "a.b.c", "df  -h "},
		{"SSHGATE_LEASE:a.b.c  df", "a.b.c", " df"},
		{"SSHGATE_LEASE:a SSHGATE_LEASE:b df", "a", "SSHGATE_LEASE:b df"},
		{" SSHGATE_LEASE:a df", "", " SSHGATE_LEASE:a df"},
		// These stay whole, so the gate refuses them as an unknown command.
		{"SSHGATE_LEASE:a.b.c", "", "SSHGATE_LEASE:a.b.c"},
		{"SSHGATE_LEASE:a.b.c ", "", "SSHGATE_LEASE:a.b.c "},
		{"SSHGATE_LEASE: df", "", "SSHGATE_LEASE: df"},
	} {
		if lease, command := CutLease(tc.line); lease != tc.lease || command != tc.command {
			t.Errorf("CutLease(%q) = %q, %q; want %q, %q", tc.line, lease, command, tc.lease, tc.command)
		}
	}
}

func TestLeaseTexts(t *testing.T) {
	t.Parallel()
	for _, text := range []string{GateDenyLeaseMissing, GateDenyLeaseFile, GateDenyLeaseInvalid, GateDenyLeaseKey, GateDenyLeaseUse,
		GateDenyLeaseHost, GateDenyLeaseAccount, GateDenyLeaseCut, gateDenyLeaseClock} {
		if !strings.HasPrefix(text, "read lease refused: ") {
			t.Errorf("%q does not start as a refusal of a lease", text)
		}
	}
	if GateLeaseEnded != "read stopped: its lease ended; run long jobs as an approved write into a file and read that" {
		t.Errorf("GateLeaseEnded = %q", GateLeaseEnded)
	}
}

// FuzzLease feeds a payload that the signer signed, and a line that he did not.
func FuzzLease(f *testing.F) {
	good := leaseJSON(f, testLease())
	f.Add(good, leaseLine(leaseSigner, leaseHolder, good, "df -h"))
	f.Add("{}", "SSHGATE_LEASE:.. x")
	f.Add(`{"v":1,"pub":null}`, "SSHGATE_LEASE:a.b df")
	f.Fuzz(func(t *testing.T, payload, line string) {
		if l, err := verifyAt(leaseLine(leaseSigner, leaseHolder, payload, "df -h"), leaseIat); err == nil && (!l.valid() || leaseJSON(t, l) != payload) {
			t.Errorf("accepted the payload %q as %+v", payload, l)
		}
		lease, command := CutLease(line)
		if back := leasePrefix + lease + " " + command; lease == "" && command != line || lease != "" && back != line {
			t.Errorf("%q was cut into %q and %q", line, lease, command)
		}
		if l, err := verifyAt(line, leaseIat); err == nil && (command != "df -h" || leaseJSON(t, l) != good) {
			t.Errorf("accepted the line %q", line)
		}
	})
}
