package approvalreview

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

const (
	zeroBox = "sshgate-xfer-box-x25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	zeroID  = "sshgate-xfer-id-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

// hostKey is a fingerprint that differs per name.
func hostKey(name string) string {
	sum := sha256.Sum256([]byte("host key " + name))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func zeroKey() string { return "SHA256:" + strings.Repeat("A", 43) }

func xferPair(label string) serverlist.XferKeys {
	key := func(kind string) string {
		sum := sha256.Sum256([]byte(kind + label))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	return serverlist.XferKeys{Label: label, BoxPub: "sshgate-xfer-box-x25519 " + key("box"), IDPub: "sshgate-xfer-id-ed25519 " + key("id")}
}

func entry(name, account string, keys ...string) approvalplan.ServerEntry {
	slices.Sort(keys)
	return approvalplan.ServerEntry{Name: name, Account: account, Host: "203.0.113.7", Port: 22, Fingerprints: keys}
}

func listOf(on bool, entries ...approvalplan.ServerEntry) serverlist.List {
	slices.SortFunc(entries, func(a, b approvalplan.ServerEntry) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return serverlist.List{On: on, Entries: entries}
}

func lines(entries ...approvalplan.ServerEntry) approvalplan.EnrollServers {
	var out approvalplan.EnrollServers
	for _, e := range entries {
		out.Servers = append(out.Servers, approvalplan.EnrollServer{ServerEntry: e})
	}
	return out
}

func turnOn(e approvalplan.EnrollServers) approvalplan.EnrollServers {
	e.TurnOn = true
	return e
}

type keyring map[serverlist.XferSlot]serverlist.XferKeys

func (k keyring) lookup(fp, account string) (serverlist.XferKeys, bool) {
	pair, ok := k[slot(fp, account)]
	return pair, ok
}

func slot(fp, account string) serverlist.XferSlot {
	return serverlist.XferSlot{Fingerprint: fp, Account: account}
}

// enrollPlan is what a signer with list l freezes from req.
func enrollPlan(t testing.TB, l serverlist.List, req approvalplan.EnrollServers, keys keyring, recent []serverlist.Target, open []serverlist.OpenRecord) approvalplan.ApprovalPlanV1 {
	t.Helper()
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	card, _, err := serverlist.Enroll(l, req, keys.lookup, recent, open)
	if err != nil {
		t.Fatal(err)
	}
	return cardPlan(t, card)
}

func cardPlan(t testing.TB, card approvalplan.EnrollServers) approvalplan.ApprovalPlanV1 {
	t.Helper()
	p := loadPlan(t, "register-key")
	p.Kind, p.RegisterTransferKey, p.EnrollServers = approvalplan.KindEnrollServers, nil, &card
	p.Rationale = approvalplan.EnrollRationaleText
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return p
}

func unusedAssist() Assist {
	return Assist{State: approvalplan.AssistUnavailable, Reason: "not used for enrollment"}
}

// TestEnrollCardTexts compares the two example cards with the words of the
// spec. The second has fewer names than a signer would show before "and 2 more",
// so it is made by hand.
func TestEnrollCardTexts(t *testing.T) {
	t.Parallel()
	one := lines(entry("web-1", "deploy", zeroKey()))
	one.Servers[0].BoxPub, one.Servers[0].IDPub = zeroBox, zeroID
	plan := enrollPlan(t, listOf(true), one, nil, nil, nil)
	want := `ENROLL 1 SERVER on your signer's list:
NEW: web-1 · deploy@203.0.113.7:22
SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Check the host keys. On the server's own console, not over SSH, run:
grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
The output must show exactly this 1 key. If it is missing, or there is another one, tap Deny.
Only lines that end in (RSA), (ECDSA) or (ED25519) count. Others, such as (MLDSA44-ED25519), (DSA) or CERT, count only if their key is above.
ADDS transfer keys for web-1:
sshgate-xfer-box-x25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
sshgate-xfer-id-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
On the same console, as deploy, run: ~/.sshgate-gate/gate genkeys
It must print exactly these two keys. If not, tap Deny.`
	r := render(t, mustSnapshot(t, plan), unusedAssist())
	if got := strings.Join(r.view.Headlines, "\n"); got != want {
		t.Errorf("one server:\n%s\nwant:\n%s", got, want)
	}
	for name, text := range map[string]string{"card": r.ready, "preparing card": r.preparing} {
		if !strings.HasPrefix(text, want+"\n"+cardTitle) || !strings.HasSuffix(text, "\n\nENROLL 1 SERVER on your signer's list.") {
			t.Errorf("the %s doesn't open and end with the enrollment:\n%s", name, text)
		}
		if !strings.Contains(text, "Approve covers every server line.") || strings.Contains(text, "displayed command") {
			t.Errorf("the %s speaks of commands:\n%s", name, text)
		}
	}

	was := entry("production", "deploy", hostKey("old"))
	readOnly := entry("web-1", "deploy", hostKey("web-1"))
	readOnly.ReadOnly = true
	several := turnOn(lines(entry("production", "deploy", hostKey("new")), entry("db-1", "root", hostKey("db-1")), readOnly, entry("cache-1", "deploy", hostKey("cache-1"))))
	for i, effect := range []approvalplan.EnrollEffect{
		{Changes: []string{approvalplan.ChangeHostKey}, Was: &was}, {Changes: []string{approvalplan.ChangeNew}},
		{Changes: []string{approvalplan.ChangeNew}}, {Changes: []string{approvalplan.ChangeSame}},
	} {
		several.Servers[i].Effect = &effect
	}
	several.Checks, several.StopsWorking, several.StopsMore = approvalplan.ChecksTurnsOn, []string{"old-db", "test"}, 2
	several.EndsGrants, several.EndsRequests, several.EndsNames = 1, 2, []string{"web-1", "db-1"}
	want = `ENROLL 4 SERVERS on your signer's list:
⚠️ DIFFERENT HOST KEY: production (deploy). It was reinstalled, or this is another server with the same name, or something is posing as it.
NEW: db-1 (root), web-1 (deploy, read-only)
NO CHANGE: cache-1
Check the keys in each server's part. On each server's own console, not over SSH, run:
grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
The output must show exactly the keys in that server's part, no more and no fewer. If not, tap Deny.
CHECKS TURN ON with this approval. After it, a server that is not on your list gets no signature.
⚠️ These will stop working until you enroll them: "old-db", "test" and 2 more.
⚠️ ENDS 1 live grant and 2 open requests: web-1, db-1.`
	d := detail{warnings: 1, names: 3}
	if got := strings.Join(enrollLines(&several, d), "\n"); got != want {
		t.Errorf("several servers:\n%s\nwant:\n%s", got, want)
	}
	want = `ENROLL 4 SERVERS on your signer's list:
⚠️ DIFFERENT HOST KEY: production (deploy). It was reinstalled, or this is another server with the same name, or something is posing as it.`
	if got := strings.Join(enrollClosing(&several, d), "\n"); got != want {
		t.Errorf("last lines:\n%s\nwant:\n%s", got, want)
	}
	if got := enrollLabel(&several); got != "✓ DIFFERENT HOST KEY, CHECKS ON: enroll 4 servers" {
		t.Errorf("MUTATION-EFFECT enroll-button-hides-host-key\nbutton %q", got)
	}
}

// enrollChanges is every change of a line: what the signer knew, what the
// client sent, and the words for it.
func enrollChanges() []struct {
	name   string
	list   []approvalplan.ServerEntry
	line   approvalplan.EnrollServer
	keys   keyring
	want   string
	button string
} {
	a, b, c := hostKey("a"), hostKey("b"), hostKey("c")
	line := func(e approvalplan.ServerEntry) approvalplan.EnrollServer {
		return approvalplan.EnrollServer{ServerEntry: e}
	}
	readOnly, moved := entry("web-1", "deploy", a), entry("web-1", "deploy", a)
	readOnly.ReadOnly, moved.Host = true, "203.0.113.9"
	brings := line(entry("web-1", "deploy", a))
	brings.BoxPub, brings.IDPub = zeroBox, zeroID
	web := []approvalplan.ServerEntry{entry("web-1", "deploy", a)}
	const warn, plain = "✓ CHECK THE WARNINGS: enroll ", "✓ Enroll "
	return []struct {
		name   string
		list   []approvalplan.ServerEntry
		line   approvalplan.EnrollServer
		keys   keyring
		want   string
		button string
	}{
		{"host-key", web, line(entry("web-1", "deploy", b)), nil,
			"⚠️ DIFFERENT HOST KEY: web-1 (deploy). It was reinstalled, or this is another server with the same name, or something is posing as it.", "✓ DIFFERENT HOST KEY: enroll web-1"},
		{"renamed", web, line(entry("front-1", "deploy", a)), nil,
			"⚠️ RENAMED: web-1 becomes front-1. If these are two machines, tap Deny: each needs its own host keys.", warn + "front-1"},
		{"host-keys", []approvalplan.ServerEntry{entry("web-1", "deploy", a, b)}, line(entry("web-1", "deploy", a, c)), nil,
			"⚠️ HOST KEYS CHANGED: web-1. 1 added, 1 removed.", warn + "web-1"},
		{"same-key", []approvalplan.ServerEntry{entry("production", "deploy", a)}, line(entry("web-1", "root", a)), nil,
			"⚠️ SAME HOST KEY as production: web-1 (root). One machine, two accounts?", warn + "web-1"},
		{"looks-like", web, line(entry("web-l", "deploy", b)), nil,
			"⚠️ LOOKS LIKE web-1: web-l (deploy). Check the spelling.", warn + "web-l"},
		{"xfer-label", web, line(entry("front-1", "deploy", a)), keyring{slot(a, ""): xferPair("web-1")},
			`⚠️ USES transfer keys registered earlier as "web-1": front-1.`, warn + "front-1"},
		{"xfer-replaces", web, brings, keyring{slot(a, "deploy"): xferPair("web-1")},
			"⚠️ REPLACES the transfer keys of web-1.", warn + "web-1"},
		{"xfer-adds", web, brings, nil, "⚠️ ADDS transfer keys for web-1.", warn + "web-1"},
		{"xfer-drops", nil, line(entry("web-1", "deploy", a, b)), keyring{slot(a, "deploy"): xferPair("web-1"), slot(b, "deploy"): xferPair("other")},
			"⚠️ DROPS the transfer keys of web-1: the signer has different pairs for it. Then run: sshgate xfer-rotate web-1", warn + "web-1"},
		{"account", web, line(entry("web-1", "root", a)), nil, "OTHER ACCOUNT: web-1 was deploy, becomes root.", plain + "web-1"},
		{"now-writes", []approvalplan.ServerEntry{readOnly}, line(entry("web-1", "deploy", a)), nil,
			"NOW TAKES WRITES: web-1 (deploy) was read-only.", plain + "web-1"},
		{"now-read-only", web, line(readOnly), nil, "NOW READ-ONLY: web-1 (deploy) took writes.", plain + "web-1"},
		{"address", web, line(moved), nil, "NEW ADDRESS: web-1 is now at 203.0.113.9:22.", plain + "web-1"},
		{"xfer-uses", nil, line(entry("web-1", "deploy", a)), keyring{slot(a, ""): xferPair("web-1")},
			"USES the transfer keys registered earlier for web-1.", plain + "web-1"},
		{"xfer-uses-listed", web, line(entry("web-1", "deploy", a)), keyring{slot(a, ""): xferPair("web-1")},
			"⚠️ USES the transfer keys registered earlier for web-1.", warn + "web-1"},
		{"xfer-forgets", web, line(entry("web-1", "root", a)), keyring{slot(a, ""): xferPair("web-1")},
			`Other transfer keys, registered earlier as "web-1" without an account, are deleted.`, plain + "web-1"},
		{"xfer-unused", nil, line(entry("web-1", "deploy", a)), keyring{slot(a, ""): xferPair("old one")},
			`web-1 gets no transfer keys from this card: those registered earlier as "old?one" are not taken over. To send files to or from it, run: sshgate xfer-rotate web-1`, plain + "web-1"},
	}
}

// onlyInPart are the changes that warn of nothing and that a card with several
// servers leaves to the server's part.
var onlyInPart = []string{"xfer-forgets", "xfer-unused"}

// TestEnrollCardGolden: each change has its line on the card of one server and
// of several, in its part and on the hosted view, and what can be an attack is
// at the end and on the button too.
func TestEnrollCardGolden(t *testing.T) {
	t.Parallel()
	for _, c := range enrollChanges() {
		t.Run(c.name, func(t *testing.T) {
			req := approvalplan.EnrollServers{Servers: []approvalplan.EnrollServer{c.line}}
			r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, c.list...), req, c.keys, nil, nil)), unusedAssist())
			checkGolden(t, "enroll-"+c.name, r.golden())
			checkTelegramShape(t, r)
			req.Servers = append(req.Servers, lines(entry("db-7", "deploy", hostKey("db-7"))).Servers...)
			both := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, c.list...), req, c.keys, nil, nil)), unusedAssist())
			checkTelegramShape(t, both)
			for name, got := range map[string][]string{
				"card": strings.Split(r.ready, "\n"), "hosted view": r.view.Headlines,
				"card of two": strings.Split(both.ready, "\n"), "part of two": both.view.Items[0].Notes,
			} {
				if slices.Contains(got, c.want) == (name == "card of two" && slices.Contains(onlyInPart, c.name)) {
					t.Errorf("the %s has or lacks %q:\n%s", name, c.want, strings.Join(got, "\n"))
				}
			}
			warns := strings.HasPrefix(c.want, "⚠️")
			for _, view := range []View{r.view, both.view} {
				if slices.Contains(view.Closing, c.want) != warns {
					t.Errorf("last lines %q", view.Closing)
				}
			}
			if r.view.ApproveLabel != c.button {
				t.Errorf("button %q, want %q", r.view.ApproveLabel, c.button)
			}
			if want := strings.TrimSuffix(c.button, c.line.Name) + "2 servers"; both.view.ApproveLabel != want {
				t.Errorf("button %q, want %q", both.view.ApproveLabel, want)
			}
		})
	}
}

// TestEnrollCardSeveral is the golden of the card that turns the checks on.
func TestEnrollCardSeveral(t *testing.T) {
	t.Parallel()
	readOnly := entry("web-1", "deploy", hostKey("web-1"))
	readOnly.ReadOnly = true
	added := lines(entry("backup-1", "deploy", hostKey("backup-1"))).Servers[0]
	added.BoxPub, added.IDPub = zeroBox, zeroID
	req := turnOn(lines(entry("cache-1", "deploy", hostKey("cache-1")), entry("db-1", "root", hostKey("db-1")), readOnly, entry("production", "deploy", hostKey("new"))))
	req.Servers = append(req.Servers, added)
	list := listOf(false, entry("production", "deploy", hostKey("old")), entry("cache-1", "deploy", hostKey("cache-1")))
	var recent []serverlist.Target
	for i := range 12 {
		name := fmt.Sprintf("old-%d", i+1)
		recent = append(recent, serverlist.Target{Step: 1, Name: name, Account: "deploy", Fingerprint: hostKey(name)})
	}
	grant := serverlist.Target{Name: "web-1", Account: "deploy", Fingerprint: hostKey("web-1")}
	job := serverlist.Target{Step: 1, Name: "db-1", Account: "root", Fingerprint: hostKey("db-1")}
	open := []serverlist.OpenRecord{{Grant: true, Targets: []serverlist.Target{grant}}, {Targets: []serverlist.Target{job}}, {Targets: []serverlist.Target{job}}}
	r := render(t, mustSnapshot(t, enrollPlan(t, list, req, nil, recent, open)), unusedAssist())
	checkGolden(t, "enroll-several", r.golden())
	checkTelegramShape(t, r)
	for _, want := range []string{
		"ADDS transfer keys for backup-1.",
		"NEW: db-1 (root), web-1 (deploy, read-only), backup-1 (deploy)",
		"NO CHANGE: cache-1",
		`⚠️ These will stop working until you enroll them: "old-1", "old-2", "old-3", "old-4", "old-5", "old-6", "old-7", "old-8", "old-9", "old-10" and 2 more.`,
		"⚠️ ENDS 1 live grant and 2 open requests: web-1, db-1.",
	} {
		if !slices.Contains(r.view.Headlines, want) {
			t.Errorf("the card lacks %q", want)
		}
	}
	// A card without turn_on says that nothing is checked after it.
	r = render(t, mustSnapshot(t, enrollPlan(t, listOf(false), lines(entry("web-1", "deploy", hostKey("web-1"))), nil, nil, nil)), unusedAssist())
	if h := r.view.Headlines; h[len(h)-1] != "Checks stay OFF after this card." || r.view.ApproveLabel != "✓ Enroll web-1" {
		t.Errorf("rule stays off: %q, button %q", h, r.view.ApproveLabel)
	}
	r = render(t, mustSnapshot(t, enrollPlan(t, listOf(false), turnOn(lines(entry("web-1", "deploy", hostKey("web-1")))), nil, nil, nil)), unusedAssist())
	if r.view.ApproveLabel != "✓ CHECKS ON: enroll web-1" {
		t.Errorf("button %q", r.view.ApproveLabel)
	}
}

func TestEnrollEndsLine(t *testing.T) {
	t.Parallel()
	for want, e := range map[string]approvalplan.EnrollServers{
		"":                                 {},
		"⚠️ ENDS 2 live grants: web-1.":    {EndsGrants: 2, EndsNames: []string{"web-1"}},
		`⚠️ ENDS 1 open request: "web,1".`: {EndsRequests: 1, EndsNames: []string{"web,1"}},
		"⚠️ ENDS 1 live grant.":            {EndsGrants: 1},
		"⚠️ ENDS 9 live grants: web-1 and 3 more.": {EndsGrants: 9, EndsNames: []string{"web-1"}, EndsMore: 3},
	} {
		if got := endsLine(&e); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// TestEnrollWarningsAgreeWithTheRules: the card warns of a line exactly if the
// rules call it suspicious.
func TestEnrollWarningsAgreeWithTheRules(t *testing.T) {
	t.Parallel()
	seen := map[bool]int{}
	for _, c := range enrollChanges() {
		card := enrollPlan(t, listOf(true, c.list...), approvalplan.EnrollServers{Servers: []approvalplan.EnrollServer{c.line}}, c.keys, nil, nil).EnrollServers
		suspicious := serverlist.Suspicious(*card.Servers[0].Effect)
		seen[suspicious]++
		if got := len(enrollWarnings(card)) > 0; got != suspicious {
			t.Errorf("%s: the card warns: %v, the rules: %v", c.name, got, suspicious)
		}
	}
	if seen[true] < 8 || seen[false] < 5 {
		t.Fatalf("too few cases: %v", seen)
	}
}

// TestEnrollCardShowsTransferKeys: whatever keys an approval saves are on the
// card or in the part, whole and with their check; others never are.
func TestEnrollCardShowsTransferKeys(t *testing.T) {
	t.Parallel()
	shown := 0
	for _, c := range enrollChanges() {
		card := enrollPlan(t, listOf(true, c.list...), approvalplan.EnrollServers{Servers: []approvalplan.EnrollServer{c.line}}, c.keys, nil, nil).EnrollServers
		block := serverBlock(card.Servers[0])
		at := slices.Index(block, "On the same console, as "+c.line.Account+", run: ~/.sshgate-gate/gate genkeys")
		effect := card.Servers[0].Effect
		var head, box, id string
		orElse := "."
		switch effect.XferKeys {
		case approvalplan.XferAdds, approvalplan.XferReplaces:
			head, box, id = "New transfer keys for web-1:", zeroBox, zeroID
			if effect.XferKeys == approvalplan.XferAdds {
				head = "ADDS transfer keys for web-1:"
			}
		case approvalplan.XferUses:
			head, box, id = "Transfer keys of "+c.line.Name+":", xferPair("web-1").BoxPub, xferPair("web-1").IDPub
			orElse = " and run: sshgate xfer-rotate " + c.line.Name
		default:
			if at >= 0 || strings.Contains(strings.Join(block, "\n"), "sshgate-xfer-") {
				t.Errorf("%s: keys on the card:\n%s", c.name, strings.Join(block, "\n"))
			}
			continue
		}
		shown++
		if at < 3 || !slices.Equal(block[at-3:], []string{head, box, id, block[at], "It must print exactly these two keys. If not, tap Deny" + orElse}) {
			t.Errorf("%s: want the keys and their check last:\n%s", c.name, strings.Join(block, "\n"))
		}
	}
	if shown != 5 {
		t.Fatalf("%d cards with keys", shown)
	}
}

func TestEnrollCardRemovedKeys(t *testing.T) {
	t.Parallel()
	a, b, c := hostKey("a"), hostKey("b"), hostKey("c")
	was, now := entry("web-1", "deploy", a, b), entry("web-1", "deploy", a, c)
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, was), lines(now), nil, nil, nil)), unusedAssist())
	head := strings.Join(r.view.Headlines, "\n")
	must, mustNot, ok := strings.Cut(head, "\nREMOVED. These must NOT be in the output. If one is, tap Deny:\n")
	if !ok || mustNot != b || !strings.Contains(must, "\n"+strings.Join(now.Fingerprints, "\n")+"\n") || strings.Contains(must, b) ||
		!strings.Contains(must, "The output must show exactly these 2 keys. If one is missing, or there is another one, tap Deny.") {
		t.Errorf("MUTATION-EFFECT card-hides-removed-keys\nremoved key:\n%s", head)
	}
	// Adding a key removes none, and a server with another key has no old one to look for.
	for _, now := range []approvalplan.ServerEntry{entry("web-1", "deploy", a, b, c), entry("web-1", "deploy", c)} {
		r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true, was), lines(now), nil, nil, nil)), unusedAssist())
		if strings.Contains(r.ready, "REMOVED") {
			t.Errorf("no key was removed:\n%s", r.ready)
		}
	}
}

// TestEnrollStrangeRoute: an account or a host can't look like a part of the
// card's own sentence, or like a second server.
func TestEnrollStrangeRoute(t *testing.T) {
	t.Parallel()
	first, second := entry("web-1", "root),web-2(root", hostKey("a")), entry("web-3", "deploy,read-only", hostKey("b"))
	first.Host, second.Host = "2001:db8::1", "h(x)"
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(true), lines(first, second), nil, nil, nil)), unusedAssist())
	for _, want := range []string{
		`NEW: web-1 ("root),web-2(root"), web-3 ("deploy,read-only")`,
		`NEW: web-1 · "root),web-2(root"@[2001:db8::1]:22`, `NEW: web-3 · "deploy,read-only"@"h(x)":22`,
	} {
		if !strings.Contains(strings.Join(append(r.parts, r.ready), "\n"), "\n"+want+"\n") {
			t.Errorf("no line %q in\n%s", want, strings.Join(r.parts, "\n"))
		}
	}
}

func TestEnrollCardRefusals(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(*approvalplan.EnrollServer)
		field  string
	}{
		"@ in a host":         {func(l *approvalplan.EnrollServer) { l.Host = "corp@h" }, ".host"},
		"a secret as account": {func(l *approvalplan.EnrollServer) { l.Account = "PASSWORD=hunter2secret" }, ".account"},
		"no real fingerprint": {func(l *approvalplan.EnrollServer) {
			l.Fingerprints = []string{"SHA256:" + strings.Repeat("A", 42) + "B"}
		}, ".fingerprints"},
		"no box key": {func(l *approvalplan.EnrollServer) { l.BoxPub, l.IDPub = zeroID, zeroID }, ".box_pub"},
		"no ID key":  {func(l *approvalplan.EnrollServer) { l.BoxPub, l.IDPub = zeroBox, "sshgate-xfer-id-ed25519 AAAA" }, ".id_pub"},
		"another form of a key": {func(l *approvalplan.EnrollServer) {
			l.BoxPub, l.IDPub = strings.Replace(zeroBox, "A=", "B=", 1), zeroID
		}, ".box_pub"},
	} {
		req := lines(entry("web-1", "deploy", hostKey("a")))
		c.change(&req.Servers[0])
		_, err := BuildSnapshot(enrollPlan(t, listOf(true), req, nil, nil, nil), saltPointer(), testRules)
		if !IsUnrenderable(err) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		assertRefusalField(t, err, "enroll_servers.servers[0]"+c.field)
	}
}

// longName is the i-th of names that all have the full length and that nobody
// takes for each other.
func longName(i int) string { return fmt.Sprintf("s%02d", i) + strings.Repeat("n", 61) }

func longEntry(i, keys int) approvalplan.ServerEntry {
	fps := make([]string, keys)
	for k := range fps {
		fps[k] = hostKey(fmt.Sprintf("%d/%d", i, k))
	}
	e := entry(longName(i), strings.Repeat("u", approvalplan.MaxUserBytes), fps...)
	e.Host, e.Port = strings.Repeat("h", approvalplan.MaxHostBytes), 65535
	return e
}

// TestEnrollCardLimit measures the largest cards: names of new servers are cut
// to fit, a line with a change never is, and one too many is refused.
func TestEnrollCardLimit(t *testing.T) {
	t.Parallel()
	var recent []serverlist.Target
	var open []serverlist.OpenRecord
	for i := range 40 {
		target := serverlist.Target{Name: strings.Repeat("o", 62) + fmt.Sprintf("%02d", i), Account: "a", Fingerprint: hostKey(fmt.Sprint("gone", i))}
		recent = append(recent, target)
		open = append(open, serverlist.OpenRecord{Grant: i%2 == 0, Targets: []serverlist.Target{target}})
	}

	// A first run: the most servers, everything at its longest.
	req := approvalplan.EnrollServers{TurnOn: true}
	for i := range approvalplan.MaxEnrollServers {
		line := approvalplan.EnrollServer{ServerEntry: longEntry(i, approvalplan.MaxServerKeys)}
		pair := xferPair(fmt.Sprint(i))
		line.BoxPub, line.IDPub = pair.BoxPub, pair.IDPub
		req.Servers = append(req.Servers, line)
	}
	if _, err := BuildSnapshot(enrollPlan(t, listOf(false), req, nil, recent, open), saltPointer(), testRules); !isTooLarge(err) {
		t.Errorf("32 lines that add keys, with the longest names: %v", err)
	}
	for i := range req.Servers {
		req.Servers[i].BoxPub, req.Servers[i].IDPub = "", ""
	}
	r := render(t, mustSnapshot(t, enrollPlan(t, listOf(false), req, nil, recent, open)), unusedAssist())
	checkTelegramShape(t, r)
	if !strings.Contains(r.ready, " more, see the parts\n") {
		t.Errorf("the names are not cut:\n%s", r.ready)
	}
	all := strings.Join(r.parts, "\n")
	for _, line := range req.Servers {
		if !strings.Contains(all, "\nNEW: "+entryLine(line)+"\n"+strings.Join(line.Fingerprints, "\n")+"\n") {
			t.Fatalf("no part shows %s whole", line.Name)
		}
	}
	t.Logf("32 new servers: %d parts, card %d bytes, snapshot %d bytes", len(r.parts), len(r.ready), len(r.snapshotRaw))

	// Lines that warn: as many as fit, then no more.
	last := 0
	for n := 1; n <= approvalplan.MaxEnrollServers; n++ {
		var old []approvalplan.ServerEntry
		var req approvalplan.EnrollServers
		for i := range n {
			old = append(old, longEntry(i, 1))
			line := longEntry(i, 1)
			line.Fingerprints = []string{hostKey(fmt.Sprint("other", i))}
			req.Servers = append(req.Servers, approvalplan.EnrollServer{ServerEntry: line})
		}
		s, err := BuildSnapshot(enrollPlan(t, listOf(true, old...), req, nil, nil, nil), saltPointer(), testRules)
		if isTooLarge(err) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		last = n
		r = render(t, s, unusedAssist())
		checkTelegramShape(t, r)
		if got := strings.Count(strings.Join(r.view.Headlines, "\n"), "⚠️ DIFFERENT HOST KEY: "); got != n {
			t.Fatalf("%d of %d warnings on the card", got, n)
		}
		repeated := strings.Count(strings.Join(r.view.Closing, "\n"), "⚠️ DIFFERENT HOST KEY: ")
		rest := strings.Contains(r.view.Closing[len(r.view.Closing)-1], "more warning")
		if repeated != n && !rest || repeated == n && rest {
			t.Fatalf("%d warnings, last lines %q", n, r.view.Closing)
		}
	}
	if last < 8 || last == approvalplan.MaxEnrollServers {
		t.Fatalf("the largest card with warnings has %d", last)
	}
	t.Logf("%d lines with the longest warning: card %d bytes", last, len(r.ready))
}

func TestEnrollQuietNamesAreCutLast(t *testing.T) {
	t.Parallel()
	list := listOf(true, entry("x1", "a", hostKey("x1")), entry("x2", "a", hostKey("x2")))
	card := enrollPlan(t, list, lines(entry("x1", "a", hostKey("x1")), entry("x3", "b", hostKey("x3")), entry("x4", "b", hostKey("x4")), entry("x2", "a", hostKey("x2"))), nil, nil, nil).EnrollServers
	for shown, want := range []string{
		"NEW: 2 servers, see the parts|NO CHANGE: 2 servers, see the parts",
		"NEW: x3 (b) and 1 more, see the parts|NO CHANGE: 2 servers, see the parts",
		"NEW: x3 (b), x4 (b)|NO CHANGE: 2 servers, see the parts",
		"NEW: x3 (b), x4 (b)|NO CHANGE: x1 and 1 more, see the parts",
		"NEW: x3 (b), x4 (b)|NO CHANGE: x1, x2",
	} {
		if got := strings.Join(quietLines(card, shown), "|"); got != want {
			t.Errorf("%d names: %q, want %q", shown, got, want)
		}
	}
}

// TestEnrollSnapshotMustBeACard: a stored enrollment that contradicts itself is
// never shown.
func TestEnrollSnapshotMustBeACard(t *testing.T) {
	t.Parallel()
	good := mustSnapshot(t, enrollPlan(t, listOf(true), lines(entry("web-1", "deploy", hostKey("a"))), nil, nil, nil))
	for name, edit := range map[string]func(*ReviewSnapshot){
		"as it is":       func(*ReviewSnapshot) {},
		"no effect":      func(s *ReviewSnapshot) { s.Enroll.Servers[0].Effect = nil },
		"no line":        func(s *ReviewSnapshot) { s.Enroll.Servers = nil },
		"another kind":   func(s *ReviewSnapshot) { s.Kind = approvalplan.KindRegisterTransferKey },
		"legacy":         func(s *ReviewSnapshot) { s.Legacy, s.PlanHash = true, "" },
		"with a check":   func(s *ReviewSnapshot) { s.Check = checkOf(checkedAs("web-1")) },
		"second payload": func(s *ReviewSnapshot) { s.Register = &Register{} },
	} {
		s := good
		e := *good.Enroll
		e.Servers = slices.Clone(e.Servers)
		s.Enroll = &e
		edit(&s)
		raw, err := approvalplan.Canonical(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeSnapshot(json.RawMessage(raw)); (err == nil) != (name == "as it is") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
