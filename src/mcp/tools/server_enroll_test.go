package tools

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/redact"
	"github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

func publicLine(t *testing.T, key any) string {
	t.Helper()
	public, err := cryptossh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(public))) + " root@web-1\n"
}

// rsaPublic is a public key of this size with a random modulus.
func rsaPublic(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
	if err != nil {
		t.Fatal(err)
	}
	return &rsa.PublicKey{N: n.SetBit(n.SetBit(n, bits-1, 1), 0, 1), E: 65537}
}

func hostKeyLines(t *testing.T) map[string]string {
	t.Helper()
	edwards, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]string{"ed25519": publicLine(t, edwards)}
	for name, curve := range map[string]elliptic.Curve{"ecdsa-256": elliptic.P256(), "ecdsa-384": elliptic.P384(), "ecdsa-521": elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		lines[name] = publicLine(t, &key.PublicKey)
	}
	for _, bits := range []int{2048, 3072, 4096} {
		lines[fmt.Sprintf("rsa-%d", bits)] = publicLine(t, rsaPublic(t, bits))
	}
	return lines
}

// Every gate must run the command without a signature and leave the keys whole.
func TestHostKeyReadIsARead(t *testing.T) {
	t.Parallel()
	if got := classify.Classify(sigwire.HostKeysCommand); got != classify.KindRead {
		t.Fatalf("%q is classified %v", sigwire.HostKeysCommand, got)
	}
	if classify.Classify("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub") == classify.KindRead {
		t.Error("ssh-keygen is a read now: a card could show what the server prints for its own console")
	}
	salt := [32]byte{1}
	for range 50 {
		for name, line := range hostKeyLines(t) {
			var out strings.Builder
			w := redact.NewWriter(&out, salt, rules.Combined())
			for _, half := range []string{line[:len(line)/2], line[len(line)/2:]} {
				if _, err := io.WriteString(w, half); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if out.String() != line {
				t.Fatalf("the redactor changed a key of type %s: %s", name, out.String())
			}
		}
	}
}

func TestHostKeysFromOutput(t *testing.T) {
	t.Parallel()
	const (
		noKey       = "it showed no host key (exit 2)"
		other       = "it doesn't show the host key that this machine knows it by. Signed commands fail there too. If its sshd uses a HostKey from another folder, copy that .pub file to /etc/ssh/ssh_host_extra_key.pub on its own console"
		certificate = "it is known here by a host certificate, which can't be compared on a card"
	)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := cryptossh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certified := &cryptossh.Certificate{Key: madeHostKey("a"), CertType: cryptossh.HostCert}
	if err := certified.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	certLine := string(cryptossh.MarshalAuthorizedKey(certified))
	small := func(n int64) *big.Int { return big.NewInt(n) }
	old, err := cryptossh.NewPublicKey(&dsa.PublicKey{Parameters: dsa.Parameters{P: new(big.Int).SetBit(small(1), 1023, 1), Q: new(big.Int).SetBit(small(1), 159, 1), G: small(3)}, Y: small(5)})
	if err != nil {
		t.Fatal(err)
	}
	dssLine, dss := string(cryptossh.MarshalAuthorizedKey(old)), hostkey.Fingerprint(old)
	if _, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(dssLine)); err != nil {
		t.Fatal(err) // else it would be left out as garbage
	}

	long := publicLine(t, rsaPublic(t, 8192))
	var cut strings.Builder
	w := redact.NewWriter(&cut, [32]byte{1}, rules.Combined())
	_, _ = io.WriteString(w, long+madeKeyLines("a"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	longKey, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(long))
	if err != nil {
		t.Fatal(err)
	}
	longPrint := hostkey.Fingerprint(longKey)
	if !strings.Contains(cut.String(), redact.MarkerPrefix) {
		t.Fatal("the redactor no longer cuts a long RSA key, so this test shows nothing")
	}

	a, b := madeFingerprint("a"), madeFingerprint("b")
	var nine []string
	for i := range 9 {
		nine = append(nine, fmt.Sprint(i))
	}
	for _, c := range []struct {
		name, out, stored string
		exit              int
		want              []string
		cause             string
	}{
		{"one", madeKeyLines("a"), a, 0, []string{a}, ""},
		{"two, one twice", madeKeyLines("a", "b", "a"), a, 0, []string{a, b}, ""},
		{"exit 2 with a key", madeKeyLines("a"), a, 2, []string{a}, ""},
		{"garbage around it", "\x00\xff\n# no key\nssh-ed25519 AAAA\n" + madeKeyLines("a") + "ssh-ed25519", a, 0, []string{a}, ""},
		{"a type that OpenSSH 10.6 adds", "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAAEAAAAAA== root@host\n" + madeKeyLines("a"), a, 0, []string{a}, ""},
		{"nothing", "", a, 2, nil, noKey},
		{"only garbage", "Permission denied\n", a, 2, nil, noKey},
		{"another key", madeKeyLines("b"), a, 0, nil, other},
		{"a certificate beside the key", certLine + madeKeyLines("a"), a, 0, []string{a}, ""},
		{"known by its certificate", certLine + madeKeyLines("a"), hostkey.Fingerprint(certified), 0, nil, certificate},
		{"DSA left out", dssLine + madeKeyLines("a"), a, 0, []string{a}, ""},
		{"known by its DSA key", dssLine + madeKeyLines("a"), dss, 0, []string{a, dss}, ""},
		{"cut, another one stored", cut.String(), a, 0, []string{a}, ""},
		{"cut, that one stored", cut.String(), longPrint, 0, []string{a, longPrint}, ""},
		{"eight", madeKeyLines(nine[:8]...), madeFingerprint("0"), 0, nil, ""},
		{"nine", madeKeyLines(nine...), madeFingerprint("0"), 0, nil, "it has more than 8 host keys"},
	} {
		slices.Sort(c.want)
		got, cause := hostKeysFromOutput([]byte(c.out), c.stored, c.exit)
		if c.name == "eight" {
			c.want = got
			if len(got) != 8 {
				t.Errorf("eight: %d keys", len(got))
			}
		}
		if !slices.Equal(got, c.want) || cause != c.cause {
			t.Errorf("%s: %v, %q; want %v, %q", c.name, got, cause, c.want, c.cause)
		}
		if !slices.IsSorted(got) {
			t.Errorf("%s: not sorted", c.name)
		}
	}
}

// A server can send without end: the read stops and the server is not asked for.
func TestHostKeyReadIsBounded(t *testing.T) {
	t.Parallel()
	endless := fleetHost{alias: "web-1", shows: func() (string, int, error) { return strings.Repeat("x", 1<<20), 0, nil }}
	f := newEnrollFleet(t, endless)
	f.wantRun("enroll web-1", 1, nil, `web-1: not done: unreachable: "it answered the check with more than 65536 bytes"`)
}

// Each row of the table in the client spec 2.2, in both columns.
func TestEnrollPicksServers(t *testing.T) {
	t.Parallel()
	web := fleetHost{alias: "web-1", keys: []string{"web-1", "web-1b"}}
	same := listedAs("web-1", "deploy", "web-1", "web-1b")
	fewer := listedAs("web-1", "deploy", "web-1")
	prod := at(listedAs("production", "deploy", "web-1", "web-1b"), "web-1.example.net")
	const taken = "not done: the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll web-1. If not, give this one another name in servers.json, then run: sshgate servers enroll <the new name>"
	const replaces = "to enroll, 2 host keys. The list has another server or account under this name: the card replaces that one. If that one is still in use, tap Deny and give this one another name in servers.json"
	const both = "not done: it is on the list as front-1, and the list has another server as web-1. Rename one of them"
	for _, c := range []struct {
		name         string
		list         []ap.ServerEntry
		plain, named []string // the cards
		plainText    string
		namedText    string
		listed       string // after a card for the server without its name
	}{
		{"listed", []ap.ServerEntry{same}, nil, nil, "on the list", "on the list", "web-1"},
		{"details", []ap.ServerEntry{at(same, "203.0.113.9")}, nil, []string{"web-1"}, "on the list, with another address or read-only setting", "to enroll, 2 host keys", "web-1"},
		{"not listed", nil, []string{"web-1"}, []string{"web-1"}, "to enroll, 2 host keys", "to enroll, 2 host keys", "web-1"},
		{"differs", []ap.ServerEntry{fewer}, []string{"web-1"}, []string{"web-1"}, "to enroll, 2 host keys", "to enroll, 2 host keys", "web-1"},
		{"another name", []ap.ServerEntry{prod}, nil, []string{"web-1"}, "on the list as production", "to enroll, 2 host keys", "production"},
		{"another name, differs", []ap.ServerEntry{at(listedAs("production", "deploy", "web-1"), "web-1.example.net")}, []string{"production"}, []string{"web-1"},
			"to enroll under its name on the list, production, 2 host keys", "to enroll, 2 host keys", "production"},
		{"name taken by a server", []ap.ServerEntry{listedAs("web-1", "deploy", "other")}, nil, []string{"web-1"}, taken, replaces, "web-1"},
		{"name taken by an account", []ap.ServerEntry{listedAs("web-1", "root", "web-1", "web-1b")}, nil, []string{"web-1"}, taken, replaces, "web-1"},
		{"listed, name taken", []ap.ServerEntry{listedAs("front-1", "deploy", "web-1"), listedAs("web-1", "deploy", "other")}, nil, nil, both, both, "front-1 web-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, named := range []bool{false, true} {
				f := newEnrollFleet(t, web)
				f.signer.has(true, c.list...)
				command, cards, text := "enroll", c.plain, c.plainText
				if named {
					command, cards, text = "enroll web-1", c.named, c.namedText
				}
				exit := 0
				if strings.HasPrefix(text, "not done") {
					exit = 1
				}
				f.signer.drafts = nil
				words := strings.Fields(command)
				got, out := f.run(words[0], words[1:]...)
				if sent := f.signer.cardNames(); got != exit || !slices.Equal(sent, cards) {
					if !named && len(cards) == 0 && len(sent) > 0 && strings.HasPrefix(c.name, "name taken") {
						t.Fatalf("MUTATION-EFFECT client-taken-name-sent-unnamed\n%s: exit %d, cards %q; want %d, %q; printed:\n%s", command, got, sent, exit, cards, out)
					}
					t.Errorf("%s: exit %d, cards %q; want %d, %q; printed:\n%s", command, got, sent, exit, cards, out)
				}
				wantTexts(t, out, []string{"  web-1: " + text + "\n"})
				if want := c.listed; !named && f.signer.names() != want {
					t.Errorf("list %s; want %s", f.signer.names(), want)
				}
				if named && len(cards) == 1 && (f.signer.names() != "web-1" || !slices.Equal(f.signer.list.Entries[0].Fingerprints, same.Fingerprints)) {
					t.Errorf("list %+v after the card for web-1", f.signer.list.Entries)
				}
				if f.reads != 1 {
					t.Errorf("%d reads for one server", f.reads)
				}
			}
		})
	}
}

// Each reason that a server is not on a card, word for word.
func TestEnrollLeavesOut(t *testing.T) {
	t.Parallel()
	nine := []string{"web-1", "2", "3", "4", "5", "6", "7", "8", "9"}
	for text, hosts := range map[string][]fleetHost{
		`unreachable: "dial tcp: i/o timeout"`:                                             {{alias: "web-1", down: true}},
		"it showed no host key (exit 2)":                                                   {{alias: "web-1", shows: func() (string, int, error) { return "", 2, nil }}},
		"no host key is stored for it. Remove it from servers.json, then run: sshgate add": {{alias: "web-1", stored: "none"}},
		"it doesn't show the host key that this machine knows it by. Signed commands fail there too. If its sshd uses a HostKey from another folder, copy that .pub file to /etc/ssh/ssh_host_extra_key.pub on its own console": {{alias: "web-1", stored: madeFingerprint("other")}},
		"it has more than 8 host keys": {{alias: "web-1", keys: nine}},
		"its entry in servers.json can't be used: account must be 1..64 plain ASCII bytes":                    {{alias: "web-1", account: "a b"}},
		"its entry in servers.json can't be used: fingerprints must each be SHA256: and 43 base64 characters": {{alias: "web-1", stored: "SHA256:x"}},
	} {
		f := newEnrollFleet(t, append(hosts, fleetHost{alias: "good"})...)
		f.signer.has(true)
		f.wantRun("enroll", 1, []string{"good"}, "  web-1: not done: "+text+"\n", "On the signer's list now: good\n", "Not enrolled yet: web-1\n")
	}
	for _, alias := range []string{"web-", "-", "web 1"} {
		f := newEnrollFleet(t, fleetHost{alias: alias, host: "web-1"}, fleetHost{alias: "good"})
		f.signer.has(true)
		name := alias
		if alias != "web-" {
			name = fmt.Sprintf("%q", alias)
		}
		out := f.wantRun("enroll", 1, []string{"good"}, "  "+name+": not done: its name can't be on the list: only letters, digits and . _ @ - : with a letter or digit at both ends. Rename it\n")
		if f.reads != 1 {
			t.Errorf("asked %s for its keys, though no card can have it:\n%s", alias, out)
		}
	}
	// A server that is out of reach can be on the list all the same.
	f := newEnrollFleet(t, fleetHost{alias: "web-1", down: true}, fleetHost{alias: "db-9", down: true})
	f.signer.has(true, listedAs("web-1", "deploy", "web-1"))
	f.wantRun("enroll", 1, nil, `  web-1: on the list, but not compared: unreachable: "dial tcp: i/o timeout"`, "Not enrolled yet: db-9\n")
	f.wantRun("enroll web-1", 0, nil, "!Not enrolled yet")
	// But its name there can't be changed then, which is what this command is for.
	f = newEnrollFleet(t, fleetHost{alias: "web-1", down: true})
	f.signer.has(true, listedAs("front", "deploy", "web-1"))
	f.wantRun("enroll", 0, nil, `  web-1: on the list as front, but not compared: unreachable: "dial tcp: i/o timeout"`)
	f.wantRun("enroll web-1", 1, nil, `  web-1: not done: it is still on the list as front, and the name can't be changed now: unreachable: "dial tcp: i/o timeout"`)
	// Without one name that the list could have there is nothing to ask.
	f = newEnrollFleet(t, fleetHost{alias: "web-1", stored: "none"})
	f.wantRun("enroll", 1, nil, "no host key is stored", "!Checks")
	if len(f.signer.calls) != 0 {
		t.Errorf("asked the signer %v", f.signer.calls)
	}
}

// Two names for one server are found in all of servers.json, however many cards
// lie between them.
func TestEnrollDuplicateAcrossCards(t *testing.T) {
	t.Parallel()
	const text = "a-1 and z-1 have the same host key and account. One server: remove one name. Two: each needs its own host keys"
	hosts := append(manyHosts(40), fleetHost{alias: "a-1", keys: []string{"one", "two"}}, fleetHost{alias: "z-1", keys: []string{"two", "one"}})
	f := newEnrollFleet(t, hosts...)
	f.signer.has(true)
	out := f.wantRun("enroll", 1, []string{enrollNamesOf(manyHosts(32)), "s32 s33 s34 s35 s36 s37 s38 s39"},
		"  a-1: not done: "+text+"\n", "  z-1: not done: "+text+"\n", "Not enrolled yet: a-1, z-1\n")
	if strings.Count(out, "Reading") != 1 {
		t.Errorf("printed:\n%s", out)
	}
	// By name too, though the other one isn't asked then: its stored key shows it.
	f.wantRun("enroll a-1", 1, nil, "  a-1: not done: it shows the host key that this machine knows z-1 by. One server: remove one name. Two: this one may be posing as z-1\n")

	// One key with two accounts is two servers.
	f = newEnrollFleet(t, fleetHost{alias: "a-1", keys: []string{"one"}}, fleetHost{alias: "z-1", account: "root", keys: []string{"one"}})
	f.signer.has(true)
	f.wantRun("enroll", 0, []string{"a-1 z-1"})

	// Names that the list can't tell apart.
	f = newEnrollFleet(t, fleetHost{alias: "Web-1"}, fleetHost{alias: "web-1", host: "h2"}, fleetHost{alias: "db-1"})
	f.signer.has(true)
	f.wantRun("enroll", 1, []string{"db-1"}, "  Web-1: not done: Web-1 and web-1 would be one name on the list. Rename one of them\n", "  web-1: not done: Web-1 and web-1 would be")
}

func enrollNamesOf(hosts []fleetHost) string {
	var names []string
	for _, h := range hosts {
		names = append(names, h.alias)
	}
	return strings.Join(names, " ")
}

func TestEnrollOlderSigner(t *testing.T) {
	t.Parallel()
	refused := func(code ap.Code, message string) error { return &aw.WireError{Code: code, Message: message} }
	for name, c := range map[string]struct {
		err  error
		text string
	}{
		"older local":     {fmt.Errorf("x: %w", aw.ErrSignerIncompatible), "The signer is older than v0.4 and keeps no server list. Update the signer, then run this command again.\n"},
		"older hosted":    {refused(ap.CodeSignerIncompatible, "x"), "The signer server is older than v0.4 and keeps no server list. Update the signer server, then run this command again.\n"},
		"login":           {refused(ap.CodeNotFound, "x"), "This login isn't allowed to use the signer."},
		"no store":        {refused(ap.CodeLifecycleUnavailable, "x"), "The signer runs without its approval store"},
		"unusable list":   {refused(ap.CodeInvalidRequest, ap.RefuseListUnusable().Error()), "the signer can't read its server list, so it signs nothing. A person must repair it there.\n"},
		"anything else":   {errors.New("some\x1b cause"), "The signer did not say which servers are on its list: some  cause. Check the signer, then run this command again.\n"},
		"too few answers": {nil, "The signer did not say which servers are on its list: it left some of them out."},
	} {
		for _, command := range []string{"enroll", "enroll web-1", "check"} {
			f := newEnrollFleet(t, fleetHosts("web-1")...)
			f.ceremony.Lookup = func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) { return aw.ServerLookup{}, c.err }
			if out := f.wantRun(command, 1, nil, c.text, "!Checks", "!not done"); strings.ContainsRune(out, '\x1b') {
				t.Errorf("%s: printed %q", name, out)
			}
		}
	}
}

func TestEnrollBatches(t *testing.T) {
	t.Parallel()
	for n, sizes := range map[int][]int{1: {1}, 32: {32}, 33: {32, 1}, 65: {32, 32, 1}} {
		f := newEnrollFleet(t, manyHosts(n)...)
		code, out := f.run("enroll")
		var got []int
		for i, card := range f.signer.cards {
			got = append(got, len(card.Servers))
			wantTexts(t, out, []string{fmt.Sprintf("Asking for approval, card %d of %d: ", i+1, len(sizes))})
		}
		if code != 0 || !slices.Equal(got, sizes) || len(f.signer.list.Entries) != n || !f.signer.list.On {
			t.Errorf("%d servers: exit %d, cards %v, %d on the list, checks %v", n, code, got, len(f.signer.list.Entries), f.signer.list.On)
		}
		for _, asked := range f.signer.asked {
			if len(asked) > ap.MaxEnrollServers {
				t.Errorf("asked about %d servers at once", len(asked))
			}
		}
	}
}

func TestEnrollHalvesLargeCard(t *testing.T) {
	t.Parallel()
	const limit = "the card needs 5000 bytes; a card holds 4096"
	fits := func(f *enrollFleet, most int, never string) {
		f.signer.answer = func(kind string, n int) error {
			if kind != "Submit" {
				return nil
			}
			lines := f.signer.next.EnrollServers.Servers
			if len(lines) > most || slices.ContainsFunc(lines, func(l ap.EnrollServer) bool { return l.Name == never }) {
				return &ap.CodeError{Code: ap.CodeRequestTooLarge, Msg: limit}
			}
			return nil
		}
	}
	f := newEnrollFleet(t, manyHosts(33)...)
	fits(f, 10, "")
	f.wantRun("enroll", 0, []string{enrollNamesOf(manyHosts(8)), "s08 s09 s10 s11 s12 s13 s14 s15", "s16 s17 s18 s19 s20 s21 s22 s23", "s24 s25 s26 s27 s28 s29 s30 s31 s32 +on"},
		"The signer can't show so many servers on one card. Asking for fewer at a time.\nThis turns checks on.\nAsking for approval, card 1 of 5", "card 2 of 5", "card 3 of 5", "card 4 of 4")
	// A server that is too large alone holds back nobody else.
	f = newEnrollFleet(t, fleetHosts("a", "b", "c")...)
	fits(f, 32, "c")
	f.wantRun("enroll", 1, []string{"a", "b", "a +on"}, "  c: not done: ", limit, "After it these get no signature until you enroll them: c\n", "Checks are on", "Not enrolled yet: c\n")
}

// Checks may turn on only when every card before is saved: else the servers on
// the later cards lose their signatures.
func TestTurnOnOnlyOnLastCard(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, manyHosts(70)...)
	f.run("enroll")
	marked := false
	for i, card := range f.signer.cards {
		if card.TurnOn != (i == 2) {
			if !marked {
				marked = true
				t.Log("MUTATION-EFFECT client-turn-on-before-last-card")
			}
			t.Errorf("card %d of %d turns checks on: %v", i+1, len(f.signer.cards), card.TurnOn)
		}
	}
	f = newEnrollFleet(t, manyHosts(70)...)
	f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
		if n == 2 {
			return declineCard
		}
		return approveCard
	}
	if code, out := f.run("enroll"); code != 1 || f.signer.list.On || len(f.signer.list.Entries) != 32 {
		t.Errorf("exit %d, checks %v, %d servers after the second card was declined:\n%s", code, f.signer.list.On, len(f.signer.list.Entries), out)
	}
	// With checks on already no card needs to say it.
	f = newEnrollFleet(t, fleetHosts("web-1")...)
	f.signer.has(true)
	f.wantRun("enroll", 0, []string{"web-1"}, "!This turns checks on")
}

func TestTurnOnNamesUncovered(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "db-9", down: true}, fleetHost{alias: "db-8", down: true, readOnly: true}, fleetHost{alias: "ok"},
		fleetHost{alias: "moved"}, fleetHost{alias: "seen", down: true}, fleetHost{alias: "taken"}, fleetHost{alias: "web-", host: "x"})
	f.signer.has(false, listedAs("front", "deploy", "moved"), listedAs("moved", "deploy", "other"), listedAs("seen", "deploy", "seen"), listedAs("taken", "root", "other"))
	f.wantRun("enroll", 1, []string{"ok +on"}, "This turns checks on. After it these get no signature until you enroll them: db-9, moved, taken, web-\nAsking for approval")

	f = newEnrollFleet(t, fleetHosts("a", "b")...)
	f.wantRun("enroll", 0, []string{"a b +on"}, "This turns checks on.\nAsking for approval")
}

// A run after a lost last card turns checks on though nothing else is to do.
func TestTurnOnWithoutLines(t *testing.T) {
	t.Parallel()
	moved := at(listedAs("a", "deploy", "a"), "203.0.113.9")
	f := newEnrollFleet(t, fleetHosts("a", "b", "c")...)
	f.signer.has(false, moved, listedAs("b", "deploy", "b"), listedAs("c", "deploy", "c"))
	f.wantRun("enroll", 0, []string{"b +on"}, "This turns checks on.\n", "Checks are on: ")
	if !f.signer.list.On {
		t.Error("checks are still off")
	}
	// The unreachable one can't be compared, so it can't go on a card.
	f = newEnrollFleet(t, fleetHost{alias: "a", down: true}, fleetHost{alias: "b"})
	f.signer.has(false, listedAs("a", "deploy", "a"), at(listedAs("prod", "deploy", "b"), "b.example.net"))
	got, out := f.run("enroll")
	if got != 1 || len(f.signer.cards) != 0 {
		t.Errorf("MUTATION-EFFECT client-enroll-exits-zero-checks-off\nenroll: exit %d, cards %q; want 1, []:\n%s", got, f.signer.cardNames(), out)
	}
	wantTexts(t, out, []string{"No server can go on a card.\nChecks are still off.", "!This turns checks on"})
	if f.signer.list.On {
		t.Error("checks are on")
	}
}

func TestNamesLeaveRuleAlone(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHosts("a", "b")...)
	f.wantRun("enroll a", 0, []string{"a"}, "On the signer's list now: a\nChecks are still off. To enroll the rest and turn them on: sshgate servers enroll\n", "!This turns checks on")
	f.wantRun("enroll a b", 0, []string{"b"}, "Checks are still off.")
	f.wantRun("enroll a a b", 0, nil)
	if f.signer.list.On {
		t.Error("checks are on")
	}
}

func TestEnrollValidity(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHosts("a")...)
	f.run("enroll")
	d := f.signer.drafts[0]
	if d.RequestedValiditySeconds == nil || *d.RequestedValiditySeconds != 3600 || d.Rationale != ap.EnrollRationaleText || d.ExecutorClaimTokenHash != "" || d.Coordinator != "" || d.MintAtPickup {
		t.Errorf("draft %+v", d)
	}
	f = newEnrollFleet(t, fleetHosts("a")...)
	f.signer.person = func(int, ap.EnrollServers) cardVerdict { return ignoreCard }
	start := f.clock.Wall()
	f.wantRun("enroll", 1, []string{"a +on"}, "Waiting until "+start.Add(time.Hour).Local().Format("15:04")+".", "Nothing from this card was saved: it expired before anyone approved it.")
	if waited := f.clock.Wall().Sub(start); waited < time.Hour || waited > time.Hour+2*enrollSlack {
		t.Errorf("waited %v; want about the hour that the card is open", waited)
	}
}

func TestEnrollEndings(t *testing.T) {
	t.Parallel()
	for verdict, text := range map[cardVerdict]string{
		declineCard:    "it was declined.",
		ignoreCard:     "it expired before anyone approved it.",
		approveStale:   "the signer's list changed after the card was made.",
		approveUnsaved: "the signer could not save the list.",
		approveRestart: "the signer restarted.",
	} {
		f := newEnrollFleet(t, fleetHosts("a")...)
		f.signer.person = func(int, ap.EnrollServers) cardVerdict { return verdict }
		f.wantRun("enroll", 1, []string{"a +on"}, "Nothing from this card was saved: "+text+"\n", "Checks are still off. To go on: sshgate servers enroll\n", "!"+enrollUnknownEnd, "!On the signer's list now")
		if calls := f.signer.calls; calls[len(calls)-1] != "ServerLookup" || !slices.Equal(calls[len(calls)-2:len(calls)-1], []string{"Wait"}) {
			t.Errorf("%s: calls %v; want the list asked after the card", text, calls)
		}
	}
	// A refusal at the submit is the signer's own text, without its name.
	f := newEnrollFleet(t, fleetHosts("a")...)
	f.signer.answer = func(kind string, _ int) error {
		if kind == "Submit" {
			return &ap.Refusal{Name: ap.RefusalEnroll, Text: "the signer's list can't hold more than 1000 servers. Remove some first."}
		}
		return nil
	}
	f.wantRun("enroll", 1, nil, "Nothing from this card was saved: the signer's list can't hold more than 1000 servers. Remove some first.\n", "!enroll_refused")
	// An outcome that comes late is no lost answer.
	f = newEnrollFleet(t, fleetHosts("a")...)
	f.signer.person = func(int, ap.EnrollServers) cardVerdict { return approveSlowly }
	f.wantRun("enroll", 0, []string{"a +on"}, "On the signer's list now: a\nChecks are on: ")
}

// If nobody knows how a card ended, the text must not say that nothing was
// saved. The list's own answer counts, if there is one.
func TestEnrollLostAnswer(t *testing.T) {
	t.Parallel()
	gone := func(f *enrollFleet, from string) {
		dead := false
		f.signer.answer = func(kind string, _ int) error {
			if dead = dead || kind == from; dead {
				return errDrop
			}
			return nil
		}
	}
	for _, from := range []string{"Submit", "Wait"} {
		f := newEnrollFleet(t, fleetHosts("a")...)
		f.signer.person = func(int, ap.EnrollServers) cardVerdict { return ignoreCard }
		gone(f, from)
		f.wantRun("enroll", 1, []string{"a +on"}, enrollUnknownEnd+"\n", "The signer did not say which servers are on its list: ", "The signer's list was not read after the last card.", "!Nothing from this card was saved")
	}
	// The answers are lost, but the list shows that the card was approved.
	f := newEnrollFleet(t, fleetHosts("a")...)
	f.signer.answer = func(kind string, _ int) error {
		if kind == "Wait" || kind == "Get" {
			return errDrop
		}
		return nil
	}
	f.wantRun("enroll", 0, []string{"a +on"}, "On the signer's list now: a\n", "Checks are on: ", "!did not arrive")

	// Ctrl-C ends the wait, not the card.
	f = newEnrollFleet(t, fleetHosts("a")...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.signer.answer = func(kind string, _ int) error {
		if kind == "Wait" {
			cancel()
		}
		return nil
	}
	f.signer.person = func(int, ap.EnrollServers) cardVerdict { return ignoreCard }
	if code := ServersCommand(ctx, f.ceremony, "enroll", nil); code != 1 {
		t.Errorf("exit %d after Ctrl-C", code)
	}
	wantTexts(t, f.out.String(), []string{"You can stop this command: the card stays open, and an approval still counts.\n", enrollUnknownEnd + "\n", "The signer's list was not read after the last card.", "!Nothing from this card"})

	// The card is saved, but the signer can't say so.
	f = newEnrollFleet(t, fleetHosts("a")...)
	f.signer.answer = func(kind string, n int) error {
		if kind == "ServerLookup" && n > 1 {
			return errDrop
		}
		return nil
	}
	f.wantRun("enroll", 1, []string{"a +on"}, "The signer did not say which servers are on its list: ", "!Nothing from this card", "!On the signer's list now")
}

// "Approved" is not "saved": without an outcome nothing is claimed.
func TestEnrollApprovedWithoutOutcome(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, manyHosts(33)...)
	f.signer.person = func(int, ap.EnrollServers) cardVerdict { return approveNoResult }
	start := f.clock.Wall()
	f.wantRun("enroll", 1, []string{enrollNamesOf(manyHosts(32))}, enrollUnknownEnd+"\n", "Checks are still off.", "!On the signer's list now", "!Nothing from this card")
	if waited := f.clock.Wall().Sub(start); waited < 30*time.Second || waited > time.Minute {
		t.Errorf("waited %v for the outcome; want about 30 s", waited)
	}
}

// Somebody who declined must not be asked again by the same command.
func TestEnrollStopsAfterDeclinedCard(t *testing.T) {
	t.Parallel()
	for _, verdict := range []cardVerdict{declineCard, ignoreCard, approveUnsaved, approveNoResult} {
		f := newEnrollFleet(t, manyHosts(70)...)
		f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
			if n == 2 {
				return verdict
			}
			return approveCard
		}
		if code, out := f.run("enroll"); code != 1 || len(f.signer.cards) != 2 || len(f.signer.list.Entries) != 32 || f.signer.list.On {
			t.Errorf("verdict %d: exit %d, %d cards, %d listed, checks %v:\n%s", verdict, code, len(f.signer.cards), len(f.signer.list.Entries), f.signer.list.On, out)
		}
	}
}

func TestEnrollRunAgainGoesOn(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, manyHosts(40)...)
	f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
		if n == 2 {
			return declineCard
		}
		return approveCard
	}
	const rest = "s32 s33 s34 s35 s36 s37 s38 s39 +on"
	f.wantRun("enroll", 1, []string{enrollNamesOf(manyHosts(32)), rest}, "Checks are still off. To go on: sshgate servers enroll\n")
	f.wantRun("enroll", 0, []string{rest}, "Checks are on: ")
	f.wantRun("enroll", 0, nil, "s00: on the list\n", "Checks are on: ")
}

func TestServersOutputGolden(t *testing.T) {
	t.Parallel()
	keys := func(name string) []string { return []string{name, name + "b", name + "c"} }
	f := newEnrollFleet(t, fleetHost{alias: "db-1", keys: keys("db-1")}, fleetHost{alias: "db-9", down: true}, fleetHost{alias: "web-2", keys: keys("web-2")})
	until := f.clock.Wall().Add(time.Hour).Local().Format("15:04")
	want := `Reading the host keys of 3 servers...
  db-1: to enroll, 3 host keys
  db-9: not done: unreachable: "dial tcp: i/o timeout"
  web-2: to enroll, 3 host keys
This turns checks on. After it these get no signature until you enroll them: db-9
Asking for approval, card 1 of 1: db-1, web-2
Before you approve, compare the host keys on the card with each server's own console. Waiting until ` + until + `.
You can stop this command: the card stays open, and an approval still counts.
On the signer's list now: db-1, web-2
Checks are on: a server that is not on the list gets no signature. Not enrolled yet: db-9
Run "sshgate servers enroll" on every other machine and login that uses this signer.
`
	if code, out := f.run("enroll"); code != 1 || out != want {
		t.Errorf("exit %d, printed:\n%s\nwant 1:\n%s", code, out, want)
	}
	// The spec shows people this output, so the two must not part.
	spec, err := os.ReadFile("../../../docs/plans/v0.4/server-list-spec-client.md")
	if err != nil {
		t.Fatal(err)
	}
	if shown := strings.Replace(want, until, "15:04", 1); !strings.Contains(string(spec), "```\n"+shown+"```\n") {
		t.Errorf("section 2.5 of the client spec doesn't show this output:\n%s", shown)
	}
}

func TestServersExitCodes(t *testing.T) {
	t.Parallel()
	hosts := []fleetHost{{alias: "a"}, {alias: "b", down: true}}
	listed := []ap.ServerEntry{listedAs("a", "deploy", "a"), listedAs("b", "deploy", "b")}
	for _, c := range []struct {
		command string
		on      bool
		list    []ap.ServerEntry
		exit    int
	}{
		{"enroll", false, nil, 1},
		{"enroll", true, listed, 0},
		{"enroll", false, listed, 0},
		{"enroll a", false, nil, 0},
		{"enroll a", true, nil, 0},
		{"enroll b", true, nil, 1},
		{"check a", false, listed, 0},
		{"check", false, listed[:1], 1},
		{"check a", true, nil, 1},
		{"check a", true, []ap.ServerEntry{listedAs("a", "deploy", "a", "b")}, 1},
		{"check a", true, []ap.ServerEntry{at(listedAs("a", "deploy", "a"), "h")}, 0},
		{"check b", true, listed, 1},
		{"remove a", true, listed, 2},
	} {
		f := newEnrollFleet(t, hosts...)
		f.signer.has(c.on, c.list...)
		words := strings.Fields(c.command)
		if got, out := f.run(words[0], words[1:]...); got != c.exit {
			t.Errorf("%s, checks %v, %d listed: exit %d; want %d:\n%s", c.command, c.on, len(c.list), got, c.exit, out)
		}
	}
	// All are listed, but checks are off: only for the whole run is that not done.
	f := newEnrollFleet(t, hosts[0])
	f.signer.has(false, listed[0])
	f.wantRun("check a", 0, nil)
	f.wantRun("check", 1, nil)

	f = newEnrollFleet(t, hosts...)
	for _, command := range []string{"enroll a nope", "check nope"} {
		f.wantRun(command, 1, nil, `unknown server "nope": it is not in `)
	}
	empty := newEnrollFleet(t)
	empty.wantRun("enroll", 1, nil, "No server is registered in ")
	if f.reads+empty.reads != 0 || len(f.signer.calls)+len(empty.signer.calls) != 0 {
		t.Error("asked a server or the signer first")
	}
}

// Terminal and card come from one machine: comparing them would prove nothing,
// so the terminal shows no fingerprint, and nothing that a server wrote.
func TestServersPrintsNoFingerprint(t *testing.T) {
	t.Parallel()
	bad := func() (string, int, error) { return "SHA256:evil \x1b[2J approve this\n", 0, nil }
	f := newEnrollFleet(t, fleetHost{alias: "a"}, fleetHost{alias: "b", shows: bad}, fleetHost{alias: "c", stored: madeFingerprint("other")},
		fleetHost{alias: "d", shows: func() (string, int, error) { return "", -1, errors.New("handshake: \x1b[2J evil\nline") }})
	for _, command := range []string{"enroll", "check", "enroll a"} {
		words := strings.Fields(command)
		_, out := f.run(words[0], words[1:]...)
		if regexp.MustCompile(`SHA256|evil \x1b|approve this|\x1b`).MatchString(out) {
			t.Errorf("%s printed:\n%q", command, out)
		}
		if command != "enroll a" {
			wantTexts(t, out, []string{`d: `, `unreachable: "handshake:  [2J evil line"`})
		}
	}
}

func TestServersCheck(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, append(fleetHosts("addr", "changed", "fine", "front", "gone", "new", "other", "taken"),
		fleetHost{alias: "far", down: true}, fleetHost{alias: "web-", host: "x"})...)
	f.signer.has(true, at(listedAs("addr", "deploy", "addr"), "203.0.113.9"), listedAs("changed", "deploy", "changed", "x"), listedAs("fine", "deploy", "fine"),
		listedAs("far", "deploy", "far"), at(listedAs("production", "deploy", "front"), "front.example.net"), listedAs("taken", "deploy", "y"))
	f.wantRun("check", 1, nil,
		"  addr: on the list, with another address or read-only setting\n",
		"  changed: on the list, but changed\n",
		"  far: on the list, but not compared: unreachable: \"dial tcp: i/o timeout\"\n    read lease: unknown\n",
		"  fine: on the list\n    read lease: off\n",
		"  front: on the list as production\n",
		"  gone: NOT on the list\n",
		"  new: NOT on the list\n",
		"  taken: the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll taken. If not, give this one another name in servers.json, then run: sshgate servers enroll <the new name>\n",
		"  web-: its name can't be on the list",
		"Checks are on: a server that is not on the list gets no signature. Not enrolled yet: gone, new, other, taken, web-\n",
		"To enroll what is missing or changed: sshgate servers enroll changed gone new other\n")

	// By its own name it would be renamed, so the command names nobody.
	f = newEnrollFleet(t, fleetHosts("front")...)
	f.signer.has(true, listedAs("production", "deploy", "front", "x"))
	f.wantRun("check front", 1, nil, "  front: on the list as production, but changed\n", "sshgate servers enroll\n", "!enroll front")

	f = newEnrollFleet(t, fleetHosts("a")...)
	f.signer.has(false, listedAs("a", "deploy", "a"))
	f.wantRun("check", 1, nil, "  a: on the list\n", "Checks are off: the signer signs for any server name.\n", "To enroll every server and turn checks on: sshgate servers enroll\n")
	for _, call := range f.signer.calls {
		if call != "ServerLookup" {
			t.Errorf("check sent %s", call)
		}
	}
}

// A second login knows the same servers in its own way. Only what the list
// doesn't have needs a card, and no name is taken from the first login.
func TestSecondLogin(t *testing.T) {
	t.Parallel()
	first := newEnrollFleet(t, fleetHosts("db", "front", "web")...)
	first.wantRun("enroll", 0, []string{"db front web +on"})
	before := slices.Clone(first.signer.list.Entries)
	second := newLogin(t, first.signer,
		fleetHost{alias: "db"},
		fleetHost{alias: "db-new", keys: []string{"fresh"}},
		fleetHost{alias: "frontend", keys: []string{"front"}},
		fleetHost{alias: "web", keys: []string{"another web"}, host: "w2"})
	second.wantRun("enroll", 1, []string{"db-new"}, "  db: on the list\n", "  db-new: to enroll", "  frontend: on the list as front\n", "  web: not done: the list has another server or account under this name.")
	for _, e := range before {
		if !slices.ContainsFunc(first.signer.list.Entries, func(now ap.ServerEntry) bool {
			return now.Name == e.Name && slices.Equal(now.Fingerprints, e.Fingerprints)
		}) {
			t.Errorf("the first login lost %s", e.Name)
		}
	}
	third := newLogin(t, first.signer, fleetHost{alias: "db", host: "10.0.0.7"})
	third.wantRun("enroll", 0, nil, "  db: on the list, with another address or read-only setting\n")
}

func ownKeys(alias string) AddedServer {
	seed := sha256.Sum256([]byte("transfer keys " + alias))
	return AddedServer{Alias: alias, BoxPub: xfer.BoxPublicText(&seed), IDPub: xfer.IDPublicText(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))}
}

// Each row of the table in the client spec 3.1. The keys of a new server come
// only with a fresh add; a recovery or a repair has none.
func TestAddEndings(t *testing.T) {
	t.Parallel()
	web := listedAs("web-1", "deploy", "web-1")
	prod := at(listedAs("production", "deploy", "web-1"), "web-1.example.net")
	for _, c := range []struct {
		name  string
		setup func(f *enrollFleet)
		cards []string
		fresh AddedEnding // with new transfer keys
		texts []string
	}{
		{"unreachable signer", func(f *enrollFleet) { f.signer.answer = func(string, int) error { return errDrop } }, nil, AddedNotDone,
			[]string{"The signer's list was not read: ", "To enroll it later: sshgate servers enroll web-1\n"}},
		{"no signer", func(f *enrollFleet) { f.ceremony.Lookup = noListSigner(t) }, nil, AddedNotDone,
			[]string{"The signer's list was not read: the signer can't be reached\n", "sshgate servers enroll web-1\n"}},
		{"older", func(f *enrollFleet) {
			f.ceremony.Lookup = func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) {
				return aw.ServerLookup{}, aw.ErrSignerIncompatible
			}
		}, nil, AddedRegisterKeys, []string{"!signer's list"}},
		{"checks off", func(*enrollFleet) {}, []string{"web-1 +on"}, AddedDone, []string{"This turns checks on.\n", "On the signer's list now: web-1\n", "Checks are on: ", enrollElsewhere}},
		{"checks on", func(f *enrollFleet) { f.signer.has(true) }, []string{"web-1"}, AddedDone, []string{"On the signer's list now: web-1\n", "!" + enrollElsewhere, "!Checks stay off"}},
		{"checks on, name taken", func(f *enrollFleet) { f.signer.has(true, listedAs("web-1", "deploy", "old")) }, []string{"web-1"}, AddedDone, []string{"On the signer's list now: web-1\n"}},
		{"listed", func(f *enrollFleet) { f.signer.has(true, web) }, nil, AddedRegisterKeys, []string{"web-1 is already on the signer's list\n"}},
		{"listed, checks off", func(f *enrollFleet) { f.signer.has(false, web) }, nil, AddedRegisterKeys, []string{"web-1 is already on the signer's list\n"}},
		{"listed as another", func(f *enrollFleet) { f.signer.has(true, prod) }, nil, AddedRegisterKeys, []string{"web-1 is already on the signer's list as production\n"}},
		{"listed as another with other host keys", func(f *enrollFleet) { f.signer.has(true, listedAs("production", "deploy", "web-1", "x")) }, []string{"production"}, AddedDone,
			[]string{"to enroll under its name on the list, production", "On the signer's list now: web-1 as production\n"}},
		{"name and server listed apart", func(f *enrollFleet) { f.signer.has(true, prod, listedAs("web-1", "deploy", "old")) }, nil, AddedRegisterKeys,
			[]string{"No card goes out for web-1: it is on the list as production, and the list has another server as web-1. Rename one of them\nTo enroll it later: sshgate servers enroll\n"}},
		{"can't be read, checks on", func(f *enrollFleet) { f.signer.has(true); f.register(fleetHost{alias: "web-1", down: true}) }, nil, AddedNotDone,
			[]string{`Not on the signer's list: unreachable: "dial tcp: i/o timeout"`, "To enroll it later"}},
		{"can't be read, checks off", func(f *enrollFleet) { f.register(fleetHost{alias: "web-1", down: true}) }, nil, AddedRegisterKeys,
			[]string{`Not on the signer's list: unreachable: "dial tcp: i/o timeout"`, "sshgate servers enroll web-1\n"}},
	} {
		for _, keys := range []bool{true, false} {
			f := newEnrollFleet(t, fleetHosts("web-1")...)
			c.setup(f)
			added, want := AddedServer{Alias: "web-1"}, AddedDone
			if keys {
				added, want = ownKeys("web-1"), c.fresh
			}
			got, out := f.add(added)
			if keys && got != want || !keys && got == AddedRegisterKeys || !slices.Equal(f.signer.cardNames(), c.cards) {
				t.Errorf("%s, new keys %v: ending %d, cards %q; want %d, %q:\n%s", c.name, keys, got, f.signer.cardNames(), want, c.cards, out)
			}
			wantTexts(t, out, c.texts)
			if len(c.cards) == 1 {
				line := f.signer.cards[0].Servers[0]
				if keys != (line.BoxPub != "") || keys && (line.BoxPub != added.BoxPub || f.signer.xfer[serverlist.XferSlot{Fingerprint: madeFingerprint("web-1"), Account: "deploy"}].IDPub != added.IDPub) {
					t.Errorf("%s, new keys %v: the card has %q, the signer keeps %+v", c.name, keys, line.BoxPub, f.signer.xfer)
				}
			}
		}
	}
	// The name that `sshgate add` takes and the list doesn't.
	f := newEnrollFleet(t, fleetHosts("web-")...)
	if got, out := f.add(ownKeys("web-")); got != AddedRegisterKeys || len(f.signer.calls) != 0 || !strings.Contains(out, "Not on the signer's list: its name can't be on the list") {
		t.Errorf("ending %d, calls %v:\n%s", got, f.signer.calls, out)
	}
}

func noListSigner(t *testing.T) func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) {
	s := &listSigner{socket: t.TempDir() + "/none"}
	return s.client().ServerLookup
}

func TestAddReadOnlyAsksNothing(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "web-1", readOnly: true}, fleetHost{alias: "db-1"})
	got, out := f.add(AddedServer{Alias: "web-1"})
	if got != AddedDone || len(f.signer.calls) != 0 || f.reads != 0 || !strings.HasSuffix(out, "sshgate servers enroll web-1\n") {
		t.Errorf("ending %d, signer calls %v, %d reads:\n%s", got, f.signer.calls, f.reads, out)
	}
}

// Adding one server must not stop another.
func TestAddTurnsOnOnlyIfAllCovered(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "db-9", down: true}, fleetHost{alias: "ro", down: true, readOnly: true}, fleetHost{alias: "ok"}, fleetHost{alias: "web-1"})
	got, out := f.add(ownKeys("web-1"))
	if got != AddedDone || !slices.Equal(f.signer.cardNames(), []string{"web-1 ok"}) || f.signer.list.On {
		t.Errorf("ending %d, cards %q, checks %v:\n%s", got, f.signer.cardNames(), f.signer.list.On, out)
	}
	wantTexts(t, out, []string{"On the signer's list now: web-1, ok\n", "Not on the signer's list: db-9\nChecks stay off. To turn them on, run: sshgate servers enroll\n", "!This turns checks on"})

	f = newEnrollFleet(t, fleetHost{alias: "ro", down: true, readOnly: true}, fleetHost{alias: "ok"}, fleetHost{alias: "web-1"})
	if got, out := f.add(ownKeys("web-1")); got != AddedDone || !f.signer.list.On || !slices.Equal(f.signer.cardNames(), []string{"web-1 ok +on"}) {
		t.Errorf("ending %d, cards %q, checks %v:\n%s", got, f.signer.cardNames(), f.signer.list.On, out)
	}
}

// Six servers were added before v0.4. The seventh brings them all, with one tap.
func TestAddFirstEnrollmentCoversAll(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHosts("a", "b", "c", "d", "e", "f", "web-1")...)
	got, out := f.add(ownKeys("web-1"))
	if got != AddedDone || !slices.Equal(f.signer.cardNames(), []string{"web-1 a b c d e f +on"}) || !f.signer.list.On || len(f.signer.xfer) != 1 {
		t.Errorf("ending %d, cards %q, checks %v, %d transfer keys:\n%s", got, f.signer.cardNames(), f.signer.list.On, len(f.signer.xfer), out)
	}
}

func TestAddCardLostKeepsServer(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		for verdict, text := range map[cardVerdict]string{declineCard: "Nothing from this card was saved: it was declined.", approveNoResult: enrollUnknownEnd} {
			f := newEnrollFleet(t, fleetHosts("web-1")...)
			f.signer.has(on)
			f.signer.person = func(int, ap.EnrollServers) cardVerdict { return verdict }
			got, out := f.add(ownKeys("web-1"))
			if _, there := f.ceremony.Runner.Servers.Get("web-1"); got != AddedNotDone || !there || len(f.signer.cards) != 1 {
				t.Errorf("checks %v: ending %d, registered %v, %d cards", on, got, there, len(f.signer.cards))
			}
			later := "To enroll it later: first run the xfer-register command below, then sshgate servers enroll web-1\n"
			if on {
				later = "To enroll it later, run the xfer-register command below: its card has the new transfer keys\n"
			}
			wantTexts(t, out, []string{text, later})
		}
	}
}

func TestAddFallsBackOnOlderSigner(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{"local": aw.ErrSignerIncompatible, "hosted": &aw.WireError{Code: ap.CodeSignerIncompatible, Message: "x"}} {
		f := newEnrollFleet(t, fleetHosts("web-1", "db-1")...)
		f.ceremony.Lookup = func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) { return aw.ServerLookup{}, err }
		if got, out := f.add(ownKeys("web-1")); got != AddedRegisterKeys || len(f.signer.calls) != 0 || strings.Contains(out, "list") {
			t.Errorf("%s: ending %d, calls %v:\n%s", name, got, f.signer.calls, out)
		}
		if got, _ := f.add(AddedServer{Alias: "web-1"}); got != AddedDone {
			t.Errorf("%s without new keys: ending %d", name, got)
		}
	}
}

// A signer without transfer keys refuses a card that brings some.
func TestAddHostedKeepsKeysOut(t *testing.T) {
	t.Parallel()
	for _, verdict := range []cardVerdict{approveCard, declineCard} {
		f := newEnrollFleet(t, fleetHosts("web-1")...)
		f.signer.xfer = nil
		f.signer.person = func(int, ap.EnrollServers) cardVerdict { return verdict }
		got, out := f.add(ownKeys("web-1"))
		if got != AddedDone || !slices.Equal(f.signer.cardNames(), []string{"web-1 +on"}) || f.signer.cards[0].Servers[0].BoxPub != "" {
			t.Errorf("ending %d, cards %+v:\n%s", got, f.signer.cards, out)
		}
		wantTexts(t, out, []string{"This signer keeps no transfer keys, so no transfers with web-1 are possible.\n"})
	}
}

// What `sshgate add` stores is what the list is asked about.
func TestEnrollLineIsTheRegistryEntry(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "ro", readOnly: true, keys: []string{"k2", "k1"}})
	f.run("enroll")
	entry, _ := f.ceremony.Runner.Servers.Get("ro")
	want := ap.ServerEntry{Name: "ro", Account: entry.User, ReadOnly: true, Host: entry.Host, Port: entry.Port, Fingerprints: listedAs("ro", "", "k1", "k2").Fingerprints}
	if got := f.signer.list.Entries[0]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("listed %+v; want %+v", got, want)
	}
}
