package serverlist

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
)

func target(step int, name, account string, key int) Target {
	return Target{Step: step, Name: name, Account: account, Fingerprint: fp(key)}
}

func byKey(t Target) Target   { t.ByFingerprint = true; return t }
func removal(t Target) Target { t.ByFingerprint, t.RemovesGate = true, true; return t }

func mustLookup(t testing.TB, l List, targets ...Target) *ap.ServerCheck {
	t.Helper()
	check, err := Lookup(l, targets)
	if err != nil || check == nil {
		t.Fatalf("Lookup = %+v, %v", check, err)
	}
	return check
}

// Not even a damaged entry matches a request without a host key.
func TestEmptyFingerprintNeverMatches(t *testing.T) {
	t.Parallel()
	l := List{On: true, Entries: []ap.ServerEntry{{Name: "web", Account: "deploy", Fingerprints: []string{""}}}}
	_, err := Lookup(l, []Target{{Step: 1, Name: "db", Account: "deploy"}})
	wantRefusal(t, err, ap.RefusalNotEnrolled)
}

// Each row of the plan's table "What the signer does with a request".
func TestLookupTable(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("production", "deploy", 1, 2), server("staging", "deploy", 3), readOnly(server("mirror", "deploy", 4)))
	for _, c := range []struct {
		name    string
		target  Target
		want    ap.CheckedServer
		refusal string
	}{
		{"listed", target(1, "production", "deploy", 1), ap.CheckedServer{Step: 1, Names: []string{"production"}}, ""},
		{"by its other host key", target(1, "production", "deploy", 2), ap.CheckedServer{Step: 1, Names: []string{"production"}}, ""},
		{"in another case", target(1, "PRODUCTION", "deploy", 1), ap.CheckedServer{Step: 1, Names: []string{"production"}}, ""},
		{"read-only", target(1, "mirror", "deploy", 4), ap.CheckedServer{Step: 1, Names: []string{"mirror"}, ReadOnly: true}, ""},
		{"under another name", target(1, "prod", "deploy", 1), ap.CheckedServer{Step: 1, Names: []string{"production"}, CalledAs: "prod"}, ""},
		{"under a strange name", target(1, "prod\n\u212a", "deploy", 1), ap.CheckedServer{Step: 1, Names: []string{"production"}, CalledAs: "prod????"}, ""},
		{"without a name", target(1, "", "deploy", 1), ap.CheckedServer{Step: 1, Names: []string{"production"}}, ""},
		{"name of another server", target(1, "staging", "deploy", 1), ap.CheckedServer{}, ap.RefusalNameMismatch},
		{"name of another server in another case", target(1, "Staging", "deploy", 1), ap.CheckedServer{}, ap.RefusalNameMismatch},
		{"unlisted under a listed name", target(1, "staging", "deploy", 9), ap.CheckedServer{}, ap.RefusalNameMismatch},
		{"unlisted", target(1, "db", "deploy", 9), ap.CheckedServer{}, ap.RefusalNotEnrolled},
		{"another account", target(1, "production-root", "root", 1), ap.CheckedServer{}, ap.RefusalNotEnrolled},
		{"account in another case", target(1, "prod", "Deploy", 1), ap.CheckedServer{}, ap.RefusalNotEnrolled},
		{"no host key", Target{Step: 1, Name: "db", Account: "deploy"}, ap.CheckedServer{}, ap.RefusalNotEnrolled},
		{"no host key by key", Target{Step: 1, Name: "db", ByFingerprint: true}, ap.CheckedServer{}, ap.RefusalNotEnrolled},
		{"unlisted removal", removal(target(1, "old-web", "deploy", 9)), ap.CheckedServer{Step: 1, Names: []string{}, CalledAs: "old-web"}, ""},
		{"listed removal", removal(target(1, "production", "deploy", 1)), ap.CheckedServer{Step: 1, Names: []string{"production"}}, ""},
	} {
		check, err := Lookup(l, []Target{c.target})
		if c.refusal != "" {
			if check != nil {
				t.Errorf("%s: a refusal must come without a check", c.name)
			}
			t.Run(c.name, func(t *testing.T) { wantRefusal(t, err, c.refusal) })
			continue
		}
		if err != nil || !reflect.DeepEqual(check.Targets, []ap.CheckedServer{c.want}) || !ap.ValidSHA256Hex(check.Digest) {
			t.Errorf("%s: Lookup = %+v, %v; want %+v", c.name, check, err, c.want)
		}
		if check, err := Lookup(off(l), []Target{c.target}); check != nil || err != nil {
			t.Errorf("%s: with the rule off Lookup = %+v, %v", c.name, check, err)
		}
	}
}

func TestLookupV1MatchesFingerprintAlone(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("production", "deploy", 1), readOnly(server("production-root", "root", 1, 2)), server("web", "deploy", 3))
	for _, c := range []struct {
		target   Target
		names    []string
		calledAs string
	}{
		{byKey(target(1, "production", "deploy", 1)), []string{"production", "production-root"}, ""},
		{byKey(target(1, "production-root", "nobody", 1)), []string{"production", "production-root"}, ""},
		{byKey(target(1, "staging", "nobody", 1)), []string{"production", "production-root"}, "staging"},
		{byKey(target(1, "x", "deploy", 2)), []string{"production-root"}, "x"},
		{removal(target(1, "old", "nobody", 1)), []string{"production", "production-root"}, "old"},
	} {
		got := mustLookup(t, l, c.target).Targets[0]
		if !slices.Equal(got.Names, c.names) || got.CalledAs != c.calledAs || !got.ReadOnly {
			t.Errorf("%+v: got %+v, want %v called %q, read-only", c.target, got, c.names, c.calledAs)
		}
	}
	// With the account in the signature, the same unknown account is refused.
	_, err := Lookup(l, []Target{target(1, "staging", "nobody", 1)})
	if err == nil {
		t.Fatal("MUTATION-EFFECT lookup-ignores-account\nunknown account accepted on a listed host key")
	}
	wantRefusal(t, err, ap.RefusalNotEnrolled)
	_, err = Lookup(l, []Target{byKey(target(1, "web", "deploy", 1))})
	wantRefusal(t, err, ap.RefusalNameMismatch)
}

// The signature of an older transfer names no account, but the signer picks the
// transfer keys by it. So the account must be listed all the same.
func TestLookupTransferNeedsItsAccount(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("web", "deploy", 1), server("web-root", "root", 1), server("db", "root", 2))
	for _, byFingerprint := range []bool{true, false} {
		for _, c := range []struct{ name, account, refusal string }{
			{"web", "deploy", ""},
			{"web-root", "root", ""},
			{"new", "root", ""},
			{"web", "www", ap.RefusalNameMismatch},
			{"db", "www", ap.RefusalNameMismatch},
			{"new", "www", ap.RefusalNotEnrolled},
		} {
			end := target(1, c.name, c.account, 1)
			end.ByFingerprint, end.TransferKeys = byFingerprint, true
			_, err := Lookup(l, []Target{end})
			if c.refusal != "" {
				wantRefusal(t, err, c.refusal)
				if card, _, err := Enroll(off(l), turnOn(request(l.Entries[0])), nil, []Target{end}, nil); err != nil || len(card.Misnamed)+len(card.StopsWorking) != 1 {
					t.Errorf("%s (%s): misnamed %q, stops %q, %v", c.name, c.account, card.Misnamed, card.StopsWorking, err)
				}
			} else if err != nil {
				t.Errorf("%s (%s): %v", c.name, c.account, err)
			}
		}
	}
	// The account leaves the list while the request is open.
	end := target(1, "web", "deploy", 1)
	end.ByFingerprint, end.TransferKeys = true, true
	check := mustLookup(t, l, end)
	without, _ := Remove(l, "web")
	wantRefusal(t, Holds(without, check, []Target{end}), ap.RefusalListChanged)
}

func TestLookupMismatchBeatsRemoval(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("production", "deploy", 1), server("web", "deploy", 2))
	for name, target := range map[string]Target{
		"unlisted server": removal(target(1, "web", "deploy", 9)),
		"listed server":   removal(target(1, "web", "deploy", 1)),
		"no host key":     removal(Target{Step: 1, Name: "web"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Lookup(l, []Target{target})
			if err == nil {
				t.Fatalf("MUTATION-EFFECT mismatch-skipped-for-removal\nremoval %s accepted despite name mismatch", name)
			}
			wantRefusal(t, err, ap.RefusalNameMismatch)
		})
	}
}

func TestLookupNamesEveryFailure(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("production", "deploy", 1), server("staging", "deploy", 2), server("web", "deploy", 3))
	unlisted := func(names ...string) (out []Target) {
		for i, n := range names {
			out = append(out, target(i+1, n, "deploy", 50+i))
		}
		return out
	}
	const enroll = " on the signer's list. A person, not the agent, must run: sshgate servers enroll"
	for _, c := range []struct {
		name    string
		targets []Target
		want    string
	}{
		{"one", unlisted("db-2"), "server_not_enrolled: db-2 is not" + enroll + " db-2"},
		{"two and a listed one", append(unlisted("db-2", "db-3"), target(3, "web", "deploy", 3)), "server_not_enrolled: db-2, db-3 are not" + enroll + " db-2 db-3"},
		{"one server twice", append(unlisted("db-2"), target(2, "db-2", "deploy", 50)), "server_not_enrolled: db-2 is not" + enroll + " db-2"},
		{"outside the grammar", unlisted("db-2", "x;$(id)"), "server_not_enrolled: db-2, command 2 are not" + enroll},
		{"a grant outside the grammar", []Target{{Name: "a,b", Account: "deploy", Fingerprint: fp(9)}}, "server_not_enrolled: this server is not" + enroll},
		{"mismatch", []Target{target(1, "staging", "deploy", 1)},
			"server_name_mismatch: staging is another server on the signer's list. A person must check it. Don't try other names."},
		{"two mismatches", []Target{target(1, "staging", "deploy", 1), target(2, "web", "deploy", 1)},
			"server_name_mismatch: staging, web are other servers on the signer's list. A person must check it. Don't try other names."},
		{"mismatch comes first", append(unlisted("db-2"), target(2, "staging", "deploy", 1)),
			"server_name_mismatch: staging is another server on the signer's list, db-2 is not on it. A person must check it. Don't try other names."},
		{"no target at all", nil, "server_not_enrolled: this server is not" + enroll},
	} {
		_, err := Lookup(l, c.targets)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s:\n got %v\nwant %s", c.name, err, c.want)
		}
	}
}

func TestRefusalTextFits(t *testing.T) {
	t.Parallel()
	if ap.MaxRefusalBytes != approvalwire.MaxMessageLen {
		t.Errorf("MaxRefusalBytes is %d, the wire takes %d", ap.MaxRefusalBytes, approvalwire.MaxMessageLen)
	}
	long := func(i int) string { return fmt.Sprintf("%02d%s", i, strings.Repeat("n", 62)) }
	var unlisted, mismatched []Target
	var entries []ap.ServerEntry
	for i := range ap.MaxSteps {
		unlisted = append(unlisted, target(i+1, long(i), "deploy", 100+i))
		mismatched = append(mismatched, target(i+1, long(i), "deploy", 100+i))
		entries = append(entries, server(long(i), "deploy", 200+i))
	}
	_, err := Lookup(List{On: true}, unlisted)
	msg := wantRefusal(t, err, ap.RefusalNotEnrolled)
	if !strings.HasPrefix(msg, "server_not_enrolled: "+long(0)+", "+long(1)) || !strings.Contains(msg, " and 27 more are not on") ||
		!strings.HasSuffix(msg, "must run: sshgate servers enroll") {
		t.Errorf("got %q", msg)
	}
	_, err = Lookup(listOf(t, entries...), mismatched)
	msg = wantRefusal(t, err, ap.RefusalNameMismatch)
	if !strings.Contains(msg, long(4)+" and 27 more are other servers") {
		t.Errorf("got %q", msg)
	}
	_, err = Lookup(listOf(t, entries[:20]...), mismatched)
	msg = wantRefusal(t, err, ap.RefusalNameMismatch)
	if !strings.Contains(msg, " and 15 more are other servers on the signer's list, 12 more are not on it.") {
		t.Errorf("got %q", msg)
	}
}

func route(name, user string, key int) ap.RouteSnapshot {
	return ap.RouteSnapshot{ServerAlias: name, ResolvedHost: "203.0.113.7", ResolvedPort: 22, ResolvedUser: user, TrustedHostFingerprint: fp(key)}
}

func keysetCommand() string {
	key := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	return "SSHGATE_KEYSET seq=0 from=" + key("a") + " to=" + key("a") + "," + key("b")
}

func TestTargets(t *testing.T) {
	t.Parallel()
	update := "SSHGATE_UPDATE " + strings.Repeat("a", 64)
	step := func(ordinal int, r ap.Route, command string) ap.Step {
		return ap.Step{Ordinal: ordinal, Route: r, Target: route("web", "deploy", 1), ExactCommand: command}
	}
	job := func(steps ...ap.Step) *ap.CommandJob { return &ap.CommandJob{Steps: steps} }
	want := func(ordinal int, byFingerprint, removes bool) Target {
		return Target{Step: ordinal, Name: "web", Account: "deploy", Fingerprint: fp(1), ByFingerprint: byFingerprint, RemovesGate: removes}
	}
	end := func(ordinal int, name, account string, key int, byFingerprint bool) Target {
		return Target{Step: ordinal, Name: name, Account: account, Fingerprint: fp(key), ByFingerprint: byFingerprint, TransferKeys: true}
	}
	grant := func(user string) *ap.StandingGrant {
		return &ap.StandingGrant{Alias: "web", TrustedHostFingerprint: fp(1), ResolvedUser: user}
	}
	transfer := &ap.Transfer{
		Source:      ap.TransferEndpoint{Target: route("web", "deploy", 1)},
		Destination: ap.TransferEndpoint{Target: route("db", "root", 2)},
	}
	marked := false
	for _, c := range []struct {
		name     string
		job      *ap.CommandJob
		grant    *ap.StandingGrant
		transfer *ap.Transfer
		pickup   bool
		want     []Target
	}{
		{"write at pickup", job(step(1, ap.RouteSignedWrite, "touch a")), nil, nil, true, []Target{want(1, false, false)}},
		{"write without pickup", job(step(1, ap.RouteSignedWrite, "touch a")), nil, nil, false, []Target{want(1, true, false)}},
		{"reveal at pickup", job(step(1, ap.RouteSignedReveal, "cat a")), nil, nil, true, []Target{want(1, false, false)}},
		{"reads are no targets", job(step(1, ap.RouteUnsignedRead, "cat a"), step(2, ap.RouteSignedWrite, "touch a"), step(3, ap.RouteUnsignedRead, "cat b")),
			nil, nil, true, []Target{want(2, false, false)}},
		{"update at pickup", job(step(1, ap.RouteSignedAdmin, update)), nil, nil, true, []Target{want(1, true, false)}},
		{"removal at pickup", job(step(1, ap.RouteSignedAdmin, "SSHGATE_REVOKE")), nil, nil, true, []Target{want(1, true, true)}},
		{"removal without pickup", job(step(1, ap.RouteSignedAdmin, "SSHGATE_REVOKE")), nil, nil, false, []Target{want(1, true, true)}},
		{"almost a removal", job(step(1, ap.RouteSignedWrite, "SSHGATE_REVOKE ")), nil, nil, true, []Target{want(1, true, false)}},
		{"key set change", job(step(1, ap.RouteSignedAdmin, keysetCommand())), nil, nil, true, []Target{want(1, false, false)}},
		{"grant for an account", nil, grant("deploy"), nil, false, []Target{want(0, false, false)}},
		{"grant without an account", nil, grant(""), nil, true, []Target{{Name: "web", Fingerprint: fp(1), ByFingerprint: true}}},
		{"transfer at pickup", nil, nil, transfer, true, []Target{end(1, "web", "deploy", 1, false), end(2, "db", "root", 2, false)}},
		{"transfer without pickup", nil, nil, transfer, false, []Target{end(1, "web", "deploy", 1, true), end(2, "db", "root", 2, true)}},
		{"nothing", nil, nil, nil, true, nil},
	} {
		if got := Targets(c.job, c.grant, c.transfer, c.pickup); !slices.Equal(got, c.want) {
			if c.transfer != nil && len(got) == 1 && !marked {
				marked = true
				t.Log("MUTATION-EFFECT transfer-skips-destination")
			}
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestOlderSignTakesNetOnly(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("web", "deploy", 1))
	in := func(command string, net bool) ap.LegacySignInput {
		return ap.LegacySignInput{Server: "web", HostFingerprint: fp(1), Command: command, Net: net}
	}
	read, write, remove := in("curl example.test", true), in("touch a", false), in("SSHGATE_REVOKE", false)
	got, err := SignTargets(l, []ap.LegacySignInput{read})
	want := []Target{{Step: 1, Name: "web", Fingerprint: fp(1), ByFingerprint: true}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("network read: %+v, %v", got, err)
	}
	for name, inputs := range map[string][]ap.LegacySignInput{
		"write": {write}, "removal": {remove}, "write after a network read": {read, write},
	} {
		t.Run(name, func(t *testing.T) {
			targets, err := SignTargets(l, inputs)
			if err == nil {
				t.Fatalf("MUTATION-EFFECT older-sign-allows-write\n%s accepted: %+v", name, targets)
			}
			wantRefusal(t, err, ap.RefusalClientTooOld)
			if targets != nil {
				t.Error("a refusal must come without targets")
			}
		})
	}
	got, err = SignTargets(off(l), []ap.LegacySignInput{write, remove})
	want = []Target{
		{Step: 1, Name: "web", Fingerprint: fp(1), ByFingerprint: true},
		{Step: 2, Name: "web", Fingerprint: fp(1), ByFingerprint: true, RemovesGate: true},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("rule off: %+v, %v", got, err)
	}
}

// The digest is stored in plans: its input is fixed. The two values come from
// sha256sum over the bytes that the spec describes.
func TestServerCheckDigestGolden(t *testing.T) {
	t.Parallel()
	entry := server("web-1", "deploy")
	entry.Fingerprints = []string{"SHA256:" + strings.Repeat("A", 43)}
	l := listOf(t, entry)
	check := mustLookup(t, l,
		Target{Step: 1, Name: "web-1", Account: "deploy", Fingerprint: entry.Fingerprints[0]},
		removal(target(2, "old", "deploy", 9)))
	if want := "b0a222b407e4a16a3f70889b53a74578a35fb0109ff30174fec16b0c567611a6"; check.Digest != want {
		t.Errorf("digest is %s, want %s", check.Digest, want)
	}
}

func TestHoldsAfterEachChange(t *testing.T) {
	t.Parallel()
	web, root, db := server("web", "deploy", 1, 2), server("web-root", "root", 1, 2), server("db", "root", 3)
	base := listOf(t, web, root, db)
	with := func(entries ...ap.ServerEntry) List { return listOf(t, entries...) }
	for _, c := range []struct {
		name                     string
		after                    List
		account, anyone, removed bool // still holds: a target with the account, one without, an unlisted removal
	}{
		{"nothing", with(web, root, db), true, true, true},
		{"renamed", with(server("front", "deploy", 1, 2), root, db), false, false, true},
		{"name in another case", with(server("Web", "deploy", 1, 2), root, db), false, false, true},
		{"other account", with(server("web", "www", 1, 2), root, db), false, false, true},
		{"now read-only", with(readOnly(web), root, db), false, false, true},
		{"host key added", with(server("web", "deploy", 1, 2, 4), root, db), false, false, true},
		{"unused host key removed", with(server("web", "deploy", 1), root, db), false, false, true},
		{"used host key removed", with(server("web", "deploy", 2), root, db), false, false, true},
		{"removed", with(root, db), false, false, true},
		{"the other account changed", with(web, server("web-admin", "root", 1, 2), db), true, false, true},
		{"the other account removed", with(web, db), true, false, true},
		{"another server changed", with(web, root, server("db", "root", 5)), true, true, true},
		{"another server removed", with(web, root), true, true, true},
		{"another server added", with(web, root, db, server("new", "deploy", 6)), true, true, true},
		{"the unlisted server enrolled", with(web, root, db, server("late", "deploy", 9)), true, true, false},
		{"the client's name for it enrolled", with(web, root, db, server("old", "deploy", 7)), true, true, false},
		{"rule off", off(base), false, false, false},
	} {
		for kind, k := range map[string]struct {
			target Target
			want   bool
		}{
			"account": {target(1, "web", "deploy", 1), c.account},
			"anyone":  {byKey(target(1, "web", "deploy", 1)), c.anyone},
			"removal": {removal(target(1, "old", "deploy", 9)), c.removed},
		} {
			err := Holds(c.after, mustLookup(t, base, k.target), []Target{k.target})
			if (err == nil) != k.want {
				t.Errorf("%s, %s: Holds = %v", c.name, kind, err)
			}
			if err != nil {
				wantRefusal(t, err, ap.RefusalListChanged)
			}
		}
	}
	// The name under which the client asked goes to another server.
	alias := target(1, "staging", "deploy", 1)
	if err := Holds(with(web, root, db, server("staging", "deploy", 8)), mustLookup(t, base, alias), []Target{alias}); err == nil {
		t.Error("a card that said \"calls it staging\" must not hold once staging is another server")
	}
}

func TestHoldsAddressChangeKeepsApproval(t *testing.T) {
	t.Parallel()
	web, target := server("web", "deploy", 1), target(1, "web", "deploy", 1)
	check := mustLookup(t, listOf(t, web), target)
	if err := Holds(listOf(t, at(web, "198.51.100.9", 2222)), check, []Target{target}); err != nil {
		t.Errorf("a new address must not end an approval: %v", err)
	}
}

func TestHoldsRuleTurnedOn(t *testing.T) {
	t.Parallel()
	l, targets := listOf(t, server("web", "deploy", 1)), []Target{target(1, "web", "deploy", 1)}
	if err := Holds(off(l), nil, targets); err != nil {
		t.Errorf("a request without a check must hold while the rule is off: %v", err)
	}
	if err := Holds(l, nil, targets); err == nil {
		t.Fatal("MUTATION-EFFECT holds-ignores-turn-on\nunchecked request still held after rule turned on")
	} else {
		wantRefusal(t, err, ap.RefusalListChanged)
	}
	wantRefusal(t, Holds(off(l), mustLookup(t, l, targets...), targets), ap.RefusalListChanged)
	wantRefusal(t, Holds(l, nil, nil), ap.RefusalListChanged)
}

// A removed server gets no signature: nothing approved for it holds, and
// nothing new is allowed but the removal of its gate.
func TestNoSignatureAfterRemoval(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("db", "root", 2), server("web", "deploy", 1))
	after, _ := Remove(l, "web")
	job := &ap.CommandJob{Steps: []ap.Step{{Ordinal: 1, Route: ap.RouteSignedWrite, Target: route("web", "deploy", 1), ExactCommand: "touch a"}}}
	grant := &ap.StandingGrant{Alias: "web", TrustedHostFingerprint: fp(1), ResolvedUser: "deploy"}
	transfer := &ap.Transfer{Source: ap.TransferEndpoint{Target: route("db", "root", 2)}, Destination: ap.TransferEndpoint{Target: route("web", "deploy", 1)}}
	for name, targets := range map[string][]Target{
		"job": Targets(job, nil, nil, true), "older job": Targets(job, nil, nil, false),
		"grant": Targets(nil, grant, nil, false), "transfer": Targets(nil, nil, transfer, true),
	} {
		t.Run(name, func(t *testing.T) {
			wantRefusal(t, Holds(after, mustLookup(t, l, targets...), targets), ap.RefusalListChanged)
			_, err := Lookup(after, targets)
			wantRefusal(t, err, ap.RefusalNotEnrolled)
		})
	}
}
