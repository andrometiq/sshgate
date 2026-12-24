package tools

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func (f *enrollFleet) plan(alias, login string) (XferRoute, error) {
	f.out.Reset()
	return PlanXferKeys(context.Background(), f.ceremony, alias, login)
}

// A route that needs no card: which account and name go to the signer, or why
// nothing does. The server is asked nothing.
func TestPlanXferKeys(t *testing.T) {
	t.Parallel()
	web := listedAs("web-1", "deploy", "web-1")
	webRoot := listedAs("web-1-root", "root", "web-1")
	production := listedAs("production", "deploy", "web-1")
	for _, c := range []struct {
		name           string
		on             bool
		list           []ap.ServerEntry
		login          string
		account, label string
		listed         string
		refused        string
	}{
		{name: "listed", on: true, list: []ap.ServerEntry{web}, account: "deploy", label: "web-1", listed: "web-1"},
		{name: "listed under another name", on: true, list: []ap.ServerEntry{production}, account: "deploy", label: "web-1", listed: "production"},
		{name: "listed, checks off", list: []ap.ServerEntry{web}, account: "deploy", label: "web-1", listed: "web-1"},
		{name: "not listed, checks off", account: "deploy", label: "web-1"},
		{name: "the name is another server's", on: true, list: []ap.ServerEntry{production, listedAs("web-1", "deploy", "other")}, refused: "Rename one of them"},
		{name: "the name is another server's, checks off", list: []ap.ServerEntry{production, listedAs("web-1", "deploy", "other")}, account: "deploy", label: "web-1", listed: "production"},
		{name: "the same login spelled out", on: true, list: []ap.ServerEntry{web}, login: "deploy", account: "deploy", label: "web-1", listed: "web-1"},
		{name: "another login, listed", on: true, list: []ap.ServerEntry{web, webRoot}, login: "root", account: "root", label: "web-1-root", listed: "web-1-root"},
		{name: "another login, listed, checks off", list: []ap.ServerEntry{webRoot}, login: "root", account: "root", label: "web-1-root", listed: "web-1-root"},
		{name: "another login, not listed", on: true, list: []ap.ServerEntry{web}, login: "root", refused: "add root's login under its own name first"},
		{name: "another login, not listed, checks off", login: "root", refused: "add root's login under its own name first"},
		{name: "another login, listed with another host key", on: true, list: []ap.ServerEntry{listedAs("web-1-root", "root", "other")}, login: "root", refused: "add root's login under its own name first"},
		{name: "a login that no list can have", login: "ro ot", refused: `the account "ro ot"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newEnrollFleet(t, fleetHosts("web-1")...)
			f.signer.has(c.on, c.list...)
			route, err := f.plan("web-1", c.login)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("%+v, %v; want %q", route, err, c.refused)
				}
			} else if err != nil || route.Account != c.account || route.Label != c.label || route.Listed != c.listed || route.Enroll != nil {
				t.Fatalf("%+v, %v", route, err)
			}
			if f.reads != 0 || len(f.signer.drafts) != 0 {
				t.Errorf("%d servers read, cards %q", f.reads, f.signer.cardNames())
			}
		})
	}

	f := newEnrollFleet(t, fleetHost{alias: "ro", readOnly: true}, fleetHost{alias: "my server", host: "mine.example.net"}, fleetHost{alias: "web-1"})
	if _, err := f.plan("ro", ""); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("a read-only server: %v", err)
	}
	if _, err := f.plan("nobody", ""); err == nil {
		t.Error("a server that is not in servers.json was planned for")
	}
	// The list can't have this name, but nobody checks it.
	if route, err := f.plan("my server", ""); err != nil || route.Label != "my server" || route.Account != "deploy" {
		t.Errorf("%+v, %v", route, err)
	}
	f.signer.has(true, web)
	if _, err := f.plan("my server", ""); err == nil || !strings.Contains(err.Error(), "its name can't be on the list") {
		t.Errorf("a name that the list can't have: %v", err)
	}
	// servers.json has the other login already, so adding it would be refused.
	two := newEnrollFleet(t, fleetHost{alias: "web-1"}, fleetHost{alias: "web-1-root", account: "root", keys: []string{"web-1"}})
	two.signer.has(true, web)
	if _, err := two.plan("web-1", "root"); err == nil || !strings.Contains(err.Error(), "so run: sshgate xfer-rotate web-1-root") {
		t.Errorf("another login with a name of its own: %v", err)
	}
	f.signer.xfer = nil
	if _, err := f.plan("web-1", ""); err == nil || !strings.Contains(err.Error(), "keeps no transfer keys") {
		t.Errorf("a signer without transfer keys: %v", err)
	}
}

// Only a signer that doesn't know the question gets keys without an account.
func TestXferRegisterOlderSigner(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHosts("web-1")...)
	var answer error
	f.ceremony.Lookup = func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) { return aw.ServerLookup{}, answer }
	answer = aw.ErrSignerIncompatible
	if route, err := f.plan("web-1", ""); err != nil || route.Account != "" || route.Label != "web-1" || route.Enroll != nil {
		t.Errorf("%+v, %v", route, err)
	}
	if _, err := f.plan("web-1", "root"); err == nil || !strings.Contains(err.Error(), "add root's login under its own name first") {
		t.Errorf("another login: %v", err)
	}
	// The signer here is new, and forwards to a server that is older. That one can
	// never take the keys.
	answer = &aw.WireError{Code: ap.CodeSignerIncompatible}
	if route, err := f.plan("web-1", ""); err == nil || !strings.Contains(err.Error(), "The signer server is older than v0.4") {
		t.Errorf("an older signer server: %+v, %v", route, err)
	}
	for _, answer = range []error{signpkg.ErrUnreachable, signpkg.ErrSignerPermission, errors.New("broken"), nil} {
		if route, err := f.plan("web-1", ""); err == nil {
			t.Errorf("%v: %+v", answer, route)
		}
	}
}

// While checks are on, the keys of a server that the list lacks go on the card
// that enrolls it, whatever the list has it by. After it one pair is there under
// every host key, and the server can be registered again.
func TestXferRegisterUnlistedEnrolls(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		keys    []string // that the server shows, the stored one first
		list    []ap.ServerEntry
		warning string
	}{
		{"not listed", []string{"web-1"}, nil, ""},
		{"a host key that the list lacks", []string{"new", "old"}, []ap.ServerEntry{listedAs("web-1", "deploy", "old")}, "HOST KEYS CHANGED: web-1"},
		{"and under another name", []string{"new", "old"}, []ap.ServerEntry{listedAs("production", "deploy", "old")}, "RENAMED: production becomes web-1"},
		{"installed again", []string{"new"}, []ap.ServerEntry{listedAs("web-1", "deploy", "old")}, "DIFFERENT HOST KEY"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newEnrollFleet(t, fleetHost{alias: "web-1", keys: c.keys}, fleetHost{alias: "db"})
			f.signer.has(true, append(slices.Clone(c.list), listedAs("db", "deploy", "db"))...)
			f.signer.keep("old", "deploy", "web-1", ownKeys("old"))
			route, err := f.plan("web-1", "")
			if err != nil || route.Enroll == nil || len(f.signer.drafts) != 0 {
				t.Fatalf("%+v, %v, cards %q:\n%s", route, err, f.signer.cardNames(), &f.out)
			}
			keys := ownKeys("web-1")
			if !route.Enroll(context.Background(), keys.BoxPub, keys.IDPub) || !slices.Equal(f.signer.cardNames(), []string{"web-1"}) {
				t.Fatalf("cards %q:\n%s", f.signer.cardNames(), &f.out)
			}
			if c.warning != "" && !strings.Contains(strings.Join(f.signer.warnings[0], "\n"), c.warning) {
				t.Errorf("the card warns %q", f.signer.warnings[0])
			}
			for _, key := range c.keys {
				slot := serverlist.XferSlot{Fingerprint: madeFingerprint(key), Account: "deploy"}
				if got := f.signer.xfer[slot]; got.BoxPub != keys.BoxPub || got.IDPub != keys.IDPub {
					t.Errorf("under %s: %+v", key, got)
				}
			}
			if route, err := f.plan("web-1", ""); err != nil || route.Enroll != nil || route.Account != "deploy" {
				t.Errorf("once more: %+v, %v", route, err)
			}
		})
	}

	// No card can go out, or none is saved.
	f := newEnrollFleet(t, fleetHost{alias: "web-1", keys: []string{"new", "a", "b"}}, fleetHost{alias: "off", down: true}, fleetHost{alias: "ok"})
	f.signer.has(true, listedAs("a", "deploy", "a"), listedAs("b", "deploy", "b"))
	for alias, want := range map[string]string{"web-1": "take all but one off the list", "off": "unreachable"} {
		if route, err := f.plan(alias, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %+v, %v; want %q", alias, route, err, want)
		}
	}
	f.signer.person = func(int, ap.EnrollServers) cardVerdict { return declineCard }
	route, err := f.plan("ok", "")
	if err != nil || route.Enroll == nil {
		t.Fatal(route, err)
	}
	if keys := ownKeys("ok"); route.Enroll(context.Background(), keys.BoxPub, keys.IDPub) || len(f.signer.xfer) != 0 {
		t.Errorf("a declined card counts:\n%s", &f.out)
	}
	wantTexts(t, f.out.String(), []string{"Nothing from this card was saved: it was declined."})
}

// A revoked server is added again with new transfer keys, and nobody answers
// the card of `sshgate add`. The signer still has the old pair, and a card of
// `servers enroll` can only show that one: the command that `sshgate add` names
// must bring the new pair, whether or not somebody approves the other card.
func TestAddedAgainAfterRevokeWithALapsedCard(t *testing.T) {
	t.Parallel()
	old, fresh := ownKeys("before the revoke"), ownKeys("web-1")
	slot := serverlist.XferSlot{Fingerprint: madeFingerprint("web-1"), Account: "deploy"}
	for _, between := range []string{"", "declined", "approved"} {
		f := newEnrollFleet(t, fleetHosts("web-1", "db")...)
		f.signer.has(true, listedAs("web-1", "deploy", "web-1"), listedAs("db", "deploy", "db"))
		f.signer.keep("web-1", "deploy", "web-1", old)
		f.signer.drop("web-1") // the person who revoked it took it off the list

		f.signer.person = func(int, ap.EnrollServers) cardVerdict { return ignoreCard }
		ending, out := f.add(fresh)
		if ending != AddedNotDone || f.signer.cards[0].Servers[0].BoxPub != fresh.BoxPub {
			t.Fatalf("add: ending %d, cards %+v:\n%s", ending, f.signer.cards, out)
		}
		if strings.Contains(out, "servers enroll web-1") || !strings.Contains(out, "To enroll it later, run the xfer-register command below") {
			t.Errorf("MUTATION-EFFECT lapsed-card-advice: add names the command whose card has the old keys:\n%s", out)
		}
		if between != "" {
			f.signer.person = func(int, ap.EnrollServers) cardVerdict {
				return map[string]cardVerdict{"declined": declineCard, "approved": approveCard}[between]
			}
			f.run("enroll", "web-1")
			if effect := f.signer.cards[1].Servers[0].Effect; effect.UsesBoxPub != old.BoxPub {
				t.Errorf("servers enroll, %s: %+v; want the pair that the signer has", between, effect)
			}
		}
		f.signer.person = nil
		route, err := f.plan("web-1", "")
		if err != nil {
			t.Fatalf("%q: xfer-register is refused: %v", between, err)
		}
		if between == "approved" { // on the list now, so a registration will do
			if route.Enroll != nil || route.Listed != "web-1" || route.Account != "deploy" {
				t.Errorf("approved: %+v", route)
			}
			continue
		}
		if route.Enroll == nil || !route.Enroll(context.Background(), fresh.BoxPub, fresh.IDPub) {
			t.Fatalf("%q: no card was saved:\n%s", between, &f.out)
		}
		if got := f.signer.xfer[slot]; got.BoxPub != fresh.BoxPub || got.IDPub != fresh.IDPub || f.signer.names() != "db web-1" {
			t.Errorf("%q: the signer keeps %+v, list %q; want the new pair", between, got, f.signer.names())
		}
	}
}
