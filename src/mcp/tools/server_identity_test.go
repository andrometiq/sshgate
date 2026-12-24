package tools

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// Only the key that the SSH handshake has shown says who a server is. What else
// it prints can be another server's key, so that alone neither puts it on the
// list nor gets a card out: a person has to name the server, and the signer's
// card then says what happens to the listed one.
func TestPrintedKeysDecideNothing(t *testing.T) {
	t.Parallel()
	evil := fleetHost{alias: "evil", keys: []string{"evil", "production"}}
	production := listedAs("production", "deploy", "production")
	posing := func(listed, alias string) string {
		return "it shows a host key that the list has for " + listed + ", but this machine knows it by another one. It may be posing as " + listed +
			". Only if the two are one server, run this, and compare the card with " + listed + "'s own console: sshgate servers enroll " + alias
	}
	several := func(names string) string {
		return "it shows host keys that the list has for " + names + ". It may be posing as one of them. If all are one server, take all but one off the list: /servers in Telegram, or the servers page"
	}
	for _, c := range []struct {
		name     string
		host     fleetHost
		list     []ap.ServerEntry
		left     string // no card goes out without the server's name
		named    string // "" if naming it doesn't help
		warnings []string
		after    []ap.ServerEntry
		signed   bool // the signer signs for it already
	}{
		{"another server's key", evil, []ap.ServerEntry{production}, posing("production", "evil"),
			"to enroll, 2 host keys. The list has production with some of them: the card changes that server and renames it",
			[]string{"⚠️ RENAMED: production becomes evil. If these are two machines, tap Deny: each needs its own host keys.", "⚠️ HOST KEYS CHANGED: evil. 1 added, 0 removed."},
			[]ap.ServerEntry{at(listedAs("evil", "deploy", "evil", "production"), "evil.example.net")}, false},
		{"another server's key and name", fleetHost{alias: "production", keys: []string{"evil", "production"}}, []ap.ServerEntry{production}, posing("production", "production"),
			"to enroll, 2 host keys. The list has production with some of them: the card changes that server",
			[]string{"⚠️ HOST KEYS CHANGED: production. 1 added, 0 removed."},
			[]ap.ServerEntry{listedAs("production", "deploy", "evil", "production")}, false},
		{"keys of two servers", fleetHost{alias: "evil", keys: []string{"evil", "production", "db"}}, []ap.ServerEntry{production, listedAs("db", "deploy", "db")},
			several("db and production"), "", nil, nil, false},
		{"listed, with another server's key", evil, []ap.ServerEntry{production, listedAs("evil", "deploy", "evil")},
			several("evil and production"), "", nil, nil, true},
		{"listed by another name, with another server's key", evil, []ap.ServerEntry{production, listedAs("front", "deploy", "evil")},
			several("front and production"), "", nil, nil, true},
		{"its name is a third server's", evil, []ap.ServerEntry{production, listedAs("evil", "deploy", "old")},
			"it shows a host key that the list has for production, and the list has another server as evil. It may be posing as production. If the two are one server, call it production in servers.json too", "", nil, nil, false},
	} {
		for _, command := range []string{"enroll", "enroll " + c.host.alias, "check"} {
			f := newEnrollFleet(t, c.host)
			f.signer.has(true, c.list...)
			before := slices.Clone(f.signer.list.Entries)
			if command == "enroll "+c.host.alias && c.named != "" {
				f.wantRun(command, 0, []string{c.host.alias}, "  "+c.host.alias+": "+c.named+"\n", "On the signer's list now: "+c.host.alias+"\n")
				if got := f.signer.warnings; len(got) != 1 || !slices.Equal(got[0], c.warnings) {
					t.Errorf("%s: the card warns %q; want %q", c.name, got, c.warnings)
				}
				wantEntries(t, c.name, f.signer.list.Entries, c.after)
				f.wantRun("enroll", 0, nil, "  "+c.host.alias+": on the list\n")
				continue
			}
			text := "  " + c.host.alias + ": not done: " + c.left + "\n"
			if command == "check" {
				text = "  " + c.host.alias + ": " + c.left + "\n"
			}
			unlisted := "Not enrolled yet: " + c.host.alias + "\n"
			if c.signed {
				unlisted = "!Not enrolled yet"
			}
			f.signer.drafts = nil
			words := strings.Fields(command)
			got, out := f.run(words[0], words[1:]...)
			if sent := f.signer.cardNames(); got != 1 || len(sent) != 0 {
				if command == "enroll" && len(sent) > 0 {
					t.Fatalf("MUTATION-EFFECT client-printed-key-claims-listed\n%s: exit %d, cards %q; want 1, []; printed:\n%s", command, got, sent, out)
				}
				t.Errorf("%s: exit %d, cards %q; want 1, []; printed:\n%s", command, got, sent, out)
			}
			wantTexts(t, out, []string{text, unlisted, "!To enroll what is missing"})
			wantEntries(t, c.name, f.signer.list.Entries, before)
		}
		f := newEnrollFleet(t, c.host)
		f.signer.has(true, c.list...)
		ending, out := f.add(ownKeys(c.host.alias))
		want, text := AddedNotDone, "Not on the signer's list: "+c.left+"\n"
		if c.signed {
			want, text = AddedRegisterKeys, "No card goes out for "+c.host.alias+": "+c.left+"\n"
		}
		if ending != want || len(f.signer.cards) != 0 {
			t.Errorf("%s: add ends with %d and %d cards; want %d and none", c.name, ending, len(f.signer.cards), want)
		}
		wantTexts(t, out, []string{text})
		if n := strings.Count(out, "sshgate servers enroll "+c.host.alias+"\n"); n > 1 {
			t.Errorf("%s: names the command %d times:\n%s", c.name, n, out)
		}
	}
	// The list knows it by a key that this machine doesn't use.
	f := newEnrollFleet(t, fleetHost{alias: "web-1", keys: []string{"rsa", "ed25519"}})
	f.signer.has(true, listedAs("web-1", "deploy", "ed25519"))
	f.wantRun("enroll", 1, nil, "  web-1: not done: "+posing("web-1", "web-1")+"\n")
	f.wantRun("enroll web-1", 0, []string{"web-1"})
	f.wantRun("enroll", 0, nil, "  web-1: on the list\n")
	wantEntries(t, "honest", f.signer.list.Entries, []ap.ServerEntry{listedAs("web-1", "deploy", "rsa", "ed25519")})
	// Under another account the signer sees it as a server of its own, and warns.
	f = newEnrollFleet(t, fleetHost{alias: "evil", account: "root", keys: []string{"evil", "production"}})
	f.signer.has(true, production)
	f.wantRun("enroll", 0, []string{"evil"})
	if got := f.signer.warnings; len(got) != 1 || !slices.Equal(got[0], []string{"⚠️ SAME HOST KEY as production: evil (root). One machine, two accounts?"}) {
		t.Errorf("the card warns %q", got)
	}
}

func wantEntries(t *testing.T, name string, got, want []ap.ServerEntry) {
	t.Helper()
	same := func(a, b ap.ServerEntry) bool {
		return a.Name == b.Name && a.Account == b.Account && a.Host == b.Host && slices.Equal(a.Fingerprints, b.Fingerprints)
	}
	if !slices.EqualFunc(got, want, same) {
		t.Errorf("%s: list %+v; want %+v", name, got, want)
	}
}

// A server that prints the key of another one in servers.json doesn't hold that
// one back.
func TestPrintedKeyBlocksNobodyElse(t *testing.T) {
	t.Parallel()
	const posing = "  evil: not done: it shows the host key that this machine knows production by. One server: remove one name. Two: this one may be posing as production\n"
	evil := fleetHost{alias: "evil", keys: []string{"evil", "production", "production-b"}}
	production := fleetHost{alias: "production", keys: []string{"production", "production-b"}}
	f := newEnrollFleet(t, evil, production)
	f.signer.has(true)
	f.wantRun("enroll", 1, []string{"production"}, posing, "  production: to enroll, 2 host keys\n", "Not enrolled yet: evil\n")

	// The first new server is added, and evil must not get its place.
	f = newEnrollFleet(t, evil, production)
	ending, out := f.add(ownKeys("production"))
	if ending != AddedDone || !slices.Equal(f.signer.cardNames(), []string{"production"}) || f.signer.list.On {
		t.Errorf("ending %d, cards %q, checks %v:\n%s", ending, f.signer.cardNames(), f.signer.list.On, out)
	}
	wantTexts(t, out, []string{posing, "Not on the signer's list: evil\nChecks stay off."})

	// Neither is known by the key that both show, so nothing tells whose it is.
	f = newEnrollFleet(t, fleetHost{alias: "a", keys: []string{"one", "both"}}, fleetHost{alias: "b", keys: []string{"two", "both"}})
	f.signer.has(true)
	const text = ": not done: a and b show the same host key, but this machine knows neither by it. One server: remove one name. Two: each needs its own host keys\n"
	f.wantRun("enroll", 1, nil, "  a"+text, "  b"+text)
}

// Checks turn on at the end of `sshgate add` only if the signer goes on signing
// for every server in use.
func TestAddLeavesNoServerBehind(t *testing.T) {
	t.Parallel()
	tooLarge := func(name string) func(*enrollFleet) {
		return func(f *enrollFleet) {
			f.signer.answer = func(kind string, _ int) error {
				if kind == "Submit" && slices.ContainsFunc(f.signer.next.EnrollServers.Servers, func(l ap.EnrollServer) bool { return l.Name == name }) {
					return &ap.CodeError{Code: ap.CodeRequestTooLarge, Msg: "too large"}
				}
				return nil
			}
		}
	}
	for _, c := range []struct {
		name  string
		hosts []fleetHost
		list  []ap.ServerEntry
		setup func(*enrollFleet)
		cards []string
		on    bool
		texts []string
	}{
		{"it only prints a listed server's key", []fleetHost{{alias: "evil", keys: []string{"evil", "production"}}, {alias: "production"}}, []ap.ServerEntry{listedAs("production", "deploy", "production")}, nil,
			[]string{"web-1"}, false, []string{"Not on the signer's list: evil\nChecks stay off."}},
		{"the new server is too large", fleetHosts("ok"), nil, tooLarge("web-1"), nil, false,
			[]string{"Not on the signer's list: ", "too large\nTo enroll it later: sshgate servers enroll web-1\n"}},
		{"another one is too large", fleetHosts("ok"), nil, tooLarge("ok"), []string{"web-1"}, false, []string{"Not on the signer's list: ok\nChecks stay off."}},
		{"a read-only one is too large", []fleetHost{{alias: "ro", readOnly: true}}, nil, tooLarge("ro"), []string{"web-1", "web-1 +on"}, true, []string{"Checks are on: "}},
		{"it takes the entry of another server", fleetHosts("x"), []ap.ServerEntry{listedAs("web-1", "deploy", "x")}, nil,
			[]string{"web-1", "x +on"}, true, []string{"  x: on the list as web-1\n", "This has changed:\n  x: to enroll, 1 host key\n", "Checks are on: "}},
		{"a server is added meanwhile", manyHosts(33), nil, func(f *enrollFleet) {
			f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
				if n == 1 {
					f.register(fleetHost{alias: "late"})
				}
				return approveCard
			}
		}, []string{"web-1 " + enrollNamesOf(manyHosts(31)), "late s31 s32 +on"}, true, []string{"This has changed:\n  late: to enroll, 1 host key\n", "Checks are on: "}},
		{"another card takes one off the list", manyHosts(33), nil, func(f *enrollFleet) {
			f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
				if n == 2 {
					f.signer.drop("s00")
				}
				return approveCard
			}
		}, []string{"web-1 " + enrollNamesOf(manyHosts(31)), "s31 s32 +on"}, true, []string{"Checks are on: ", "Not enrolled yet: s00\n"}},
	} {
		f := newEnrollFleet(t, append(c.hosts, fleetHost{alias: "web-1"})...)
		f.signer.has(false, c.list...)
		if c.setup != nil {
			c.setup(f)
		}
		_, out := f.add(ownKeys("web-1"))
		if !slices.Equal(f.signer.cardNames(), c.cards) || f.signer.list.On != c.on {
			t.Errorf("%s: cards %q, checks %v; want %q, %v:\n%s", c.name, f.signer.cardNames(), f.signer.list.On, c.cards, c.on, out)
		}
		wantTexts(t, out, c.texts)
	}
}

// What the signer's list says is told only as it was read after the last card.
func TestStateIsReadAfterTheLastCard(t *testing.T) {
	t.Parallel()
	const unread = "The signer's list was not read after the last card. To see what it says now: sshgate servers check\n"
	for _, on := range []bool{false, true} {
		for _, stop := range []bool{false, true} { // the person stops the command
			start := func() (*enrollFleet, context.Context) {
				f := newEnrollFleet(t, fleetHosts("a", "b")...)
				f.signer.has(on, listedAs("b", "deploy", "b"))
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				submitted := false
				f.signer.answer = func(kind string, _ int) error {
					submitted = submitted || kind == "Submit"
					switch {
					case stop && kind == "Wait":
						cancel()
					case !stop && submitted && kind == "ServerLookup":
						return errDrop
					}
					return nil
				}
				return f, ctx
			}
			none := []string{unread, "!Checks", "!Not enrolled yet", "!Not on the signer's list", "!On the signer's list now", "!To enroll it later"}
			f, ctx := start()
			if code := ServersCommand(ctx, f.ceremony, "enroll", nil); code != 1 {
				t.Errorf("checks %v, stopped %v: exit %d", on, stop, code)
			}
			wantTexts(t, f.out.String(), none)
			f, ctx = start()
			if ending := EnrollAddedServer(ctx, f.ceremony, ownKeys("a")); ending != AddedNotDone {
				t.Errorf("checks %v, stopped %v: ending %d", on, stop, ending)
			}
			wantTexts(t, f.out.String(), append(none, "!run this command again"))
		}
	}
	// A server of an earlier card is off the list by now.
	f := newEnrollFleet(t, manyHosts(33)...)
	f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
		if n == 2 {
			f.signer.drop("s00")
		}
		return approveCard
	}
	f.wantRun("enroll", 1, []string{enrollNamesOf(manyHosts(32)), "s32 +on"}, "Checks are on: ", "Not enrolled yet: s00\n")

	// Only the first half of the list was read.
	f = newEnrollFleet(t, manyHosts(33)...)
	f.signer.answer = func(kind string, n int) error {
		if kind == "ServerLookup" && n >= 4 {
			return errDrop
		}
		return nil
	}
	f.wantRun("enroll", 1, []string{enrollNamesOf(manyHosts(32))}, unread, "!does not show that", "!On the signer's list now", "!Checks are")

	// The signer's word and its list don't agree.
	f = newEnrollFleet(t, fleetHosts("a")...)
	f.ceremony.Lookup = func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) {
		return aw.ServerLookup{Servers: make([]aw.ServerState, 1)}, nil
	}
	f.wantRun("enroll", 1, []string{"a +on"}, "The signer says that it saved this card, but its list does not show that. To see what it says: sshgate servers check\n", "Checks are still off.")
}

// If a card asked to turn checks on and the signer's list read afterward still
// has checks off, settle must report the disagreement and stop.
func TestSettleChecksTurnOnAfterCard(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHosts("a")...)
	f.signer.has(false, listedAs("a", "deploy", "a"))
	f.ceremony.Lookup = func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error) {
		return aw.ServerLookup{Checks: false, Servers: []aw.ServerState{{Listed: true}}}, nil
	}
	code, out := f.run("enroll")
	const want = "The signer says that it saved this card, but its list does not show that. To see what it says: sshgate servers check"
	if !strings.Contains(out, want) {
		t.Fatalf("MUTATION-EFFECT client-settle-ignores-checks-off\nexit %d, output:\n%s", code, out)
	}
	if code != 1 {
		t.Errorf("exit %d; want 1:\n%s", code, out)
	}
}

// A card can be open for an hour. What others do meanwhile counts for the next
// one, whether the first look had it or not.
func TestEachCardIsPlannedAnew(t *testing.T) {
	t.Parallel()
	first32, posing := enrollNamesOf(manyHosts(32)), fleetHost{alias: "z-evil", keys: []string{"z-evil", "production"}}
	during := func(card int, change func(*enrollFleet)) func(*enrollFleet) {
		return func(f *enrollFleet) {
			f.signer.person = func(n int, _ ap.EnrollServers) cardVerdict {
				if n == card {
					change(f)
				}
				return approveCard
			}
		}
	}
	other := func(card int, entries ...ap.ServerEntry) func(*enrollFleet) {
		return during(card, func(f *enrollFleet) {
			for _, e := range entries {
				f.signer.add(e)
			}
		})
	}
	reading := func(f *enrollFleet) {
		var once sync.Once
		f.shows["b.example.net"] = func() (string, int, error) {
			once.Do(func() { f.register(fleetHost{alias: "a-new"}) })
			return madeKeyLines("b"), 0, nil
		}
	}
	const posed = "This has changed:\n  z-evil: not done: it shows a host key that the list has for production, but this machine knows it by another one."
	const gone = "not done: it was on a card of this run already, and the list has changed since\n"
	for _, c := range []struct {
		name   string
		hosts  []fleetHost
		list   []ap.ServerEntry
		on     bool
		setup  func(*enrollFleet)
		add    string // sshgate add for this one, else sshgate servers enroll
		result int    // the exit code or the ending
		cards  []string
		texts  []string
	}{
		{"newcomers that sort first", manyHosts(65), nil, false, during(1, func(f *enrollFleet) {
			f.register(fleetHost{alias: "a-late1"})
			f.register(fleetHost{alias: "a-late2"})
		}), "", 0, []string{first32, "a-late1 a-late2 " + strings.TrimPrefix(enrollNamesOf(manyHosts(62)), first32+" "), "s62 s63 s64 +on"},
			[]string{"This has changed:\n  a-late1: to enroll, 1 host key\n  a-late2: to enroll, 1 host key\n", "card 2 of 3", "!does not show that"}},
		{"a newcomer while host keys are read", fleetHosts("b", "c", "d"), nil, false, reading, "", 0, []string{"a-new b c d +on"},
			[]string{"  a-new: to enroll, 1 host key\n", "This turns checks on.\n", "!This has changed"}},
		{"the same at the end of add", fleetHosts("b", "c", "d"), nil, false, reading, "c", int(AddedDone), []string{"c a-new b d +on"},
			[]string{"Checks are on: ", "!Not enrolled yet"}},
		{"a newcomer while the last card is open", fleetHosts("b", "c", "d"), nil, false, during(1, func(f *enrollFleet) { f.register(fleetHost{alias: "a-new"}) }),
			"", 0, []string{"b c d +on", "a-new"}, []string{"On the signer's list now: b, c, d\n", "On the signer's list now: a-new\nChecks are on: ", "!Not enrolled yet"}},
		{"another login enrolls the newcomer", manyHosts(33), nil, false, during(1, func(f *enrollFleet) {
			f.register(fleetHost{alias: "late"})
			f.signer.add(listedAs("late", "deploy", "late"))
		}), "s00", int(AddedDone), []string{first32, "s32 +on"}, []string{"  late: on the list\n", "Checks are on: ", "!Not on the signer's list"}},
		{"another login enrolls the server that is copied", append(manyHosts(32), posing), nil, false, other(1, listedAs("production", "deploy", "production")),
			"", 1, []string{first32, "s00 +on"}, []string{posed, "This turns checks on. After it these get no signature until you enroll them: z-evil\n", "Not enrolled yet: z-evil\n"}},
		{"it is copied at the end of add", append(manyHosts(32), posing), nil, false, other(1, listedAs("production", "deploy", "production")),
			"s00", int(AddedDone), []string{first32}, []string{posed, "Not on the signer's list: z-evil\nChecks stay off."}},
		{"another login takes the name", manyHosts(33), nil, false, other(1, listedAs("s32", "deploy", "other")),
			"", 1, []string{first32, "s00 +on"}, []string{"This has changed:\n  s32: not done: the list has another server or account under this name."}},
		{"another login enrolls it by another name", manyHosts(33), nil, false, other(1, listedAs("prod-32", "deploy", "s32")),
			"", 0, []string{first32, "s00 +on"}, []string{"This has changed:\n  s32: on the list as prod-32\n", "Checks are on: "}},
		{"the other account of a machine comes along", slices.Concat([]fleetHost{{alias: "a-deploy", keys: []string{"box"}}}, manyHosts(31), []fleetHost{{alias: "z-root", account: "root", keys: []string{"box"}}, {alias: "zz"}}),
			[]ap.ServerEntry{listedAs("z-root", "root", "box")}, true, func(f *enrollFleet) {
				old := ownKeys("old")
				f.signer.xfer[madeFingerprint("box")] = serverlist.XferKeys{Label: "a-deploy", BoxPub: old.BoxPub, IDPub: old.IDPub}
			}, "", 0, []string{"a-deploy z-root " + enrollNamesOf(manyHosts(30)), "s30 zz"}, []string{"  z-root: to enroll, 1 host key\n", "!This has changed", "!Nothing from this card"}},
		{"the new server is taken off the list", append(manyHosts(32), fleetHost{alias: "web-1"}), nil, false, during(2, func(f *enrollFleet) { f.signer.drop("web-1") }),
			"web-1", int(AddedNotDone), []string{"web-1 " + enrollNamesOf(manyHosts(31)), "s31 +on"},
			[]string{"This has changed:\n  web-1: " + gone, "Not enrolled yet: web-1\n", "To enroll it later: sshgate servers enroll web-1\n"}},
		{"its name goes to another server", []fleetHost{{alias: "web-1", keys: []string{"web-1", "web-1b"}}}, []ap.ServerEntry{listedAs("production", "deploy", "web-1")}, true, other(1, listedAs("web-1", "deploy", "other")),
			"", 1, []string{"production"}, []string{"On the signer's list now: web-1 as production\nThis has changed:\n  web-1: not done: it is on the list as production, and the list has another server as web-1.", "Not enrolled yet: web-1\n"}},
		{"a server leaves servers.json", manyHosts(33), nil, false, during(1, func(f *enrollFleet) { _ = f.ceremony.Runner.Servers.Remove("s32") }),
			"", 0, []string{first32, "s00 +on"}, []string{"This has changed:\n  s32: no longer in servers.json\n", "Checks are on: "}},
		{"the new server leaves it", fleetHosts("web-1"), nil, true, during(1, func(f *enrollFleet) { _ = f.ceremony.Runner.Servers.Remove("web-1") }),
			"web-1", int(AddedDone), []string{"web-1"}, []string{"!To enroll it later", "!does not show that"}},
		{"a server is registered again with another key", manyHosts(2), nil, true, during(1, func(f *enrollFleet) {
			_ = f.ceremony.Runner.Servers.Remove("s01")
			f.register(fleetHost{alias: "s01", keys: []string{"new"}})
		}), "", 1, []string{"s00 s01"}, []string{"On the signer's list now: s00\nThis has changed:\n  s01: not done: the list has another server", "Not enrolled yet: s01\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newEnrollFleet(t, c.hosts...)
			f.signer.has(c.on, c.list...)
			c.setup(f)
			var got int
			var out string
			if c.add != "" {
				ending, text := f.add(ownKeys(c.add))
				got, out = int(ending), text
			} else {
				got, out = f.run("enroll")
			}
			if cards := f.signer.cardNames(); got != c.result || !slices.Equal(cards, c.cards) {
				t.Errorf("result %d, cards %q; want %d, %q:\n%s", got, cards, c.result, c.cards, out)
			}
			wantTexts(t, out, c.texts)
			seen := map[string]bool{}
			for _, card := range f.signer.cards {
				for _, line := range card.Servers {
					if seen[line.Name] && !(card.TurnOn && len(card.Servers) == 1) {
						t.Errorf("%s was on two cards", line.Name)
					}
					seen[line.Name] = true
				}
			}
		})
	}
}

// The transfer keys go out once. Others that came since must stay.
func TestAddSendsTransferKeysOnce(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "ro", readOnly: true}, fleetHost{alias: "web-1"})
	rotated := ownKeys("rotated")
	f.signer.answer = func(kind string, _ int) error {
		if kind != "Submit" || f.signer.next.EnrollServers.Servers[0].Name != "ro" && len(f.signer.next.EnrollServers.Servers) == 1 {
			return nil
		}
		if len(f.signer.cards) == 1 {
			f.signer.xfer[madeFingerprint("web-1")] = serverlist.XferKeys{Label: "web-1", BoxPub: rotated.BoxPub, IDPub: rotated.IDPub}
		}
		return &ap.CodeError{Code: ap.CodeRequestTooLarge, Msg: "too large"}
	}
	ending, out := f.add(ownKeys("web-1"))
	if ending != AddedDone || !slices.Equal(f.signer.cardNames(), []string{"web-1", "web-1 +on"}) {
		t.Fatalf("ending %d, cards %q:\n%s", ending, f.signer.cardNames(), out)
	}
	if line := f.signer.cards[1].Servers[0]; line.BoxPub != "" || line.Effect.XferKeys != "" || f.signer.xfer[madeFingerprint("web-1")].BoxPub != rotated.BoxPub {
		t.Errorf("the second card has %+v, the signer keeps %+v", line, f.signer.xfer)
	}
}

// One server that no card can hold costs the person few cards more.
func TestTooLargeServerSplitsLittle(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, manyHosts(32)...)
	f.signer.answer = func(kind string, _ int) error {
		if kind == "Submit" && slices.ContainsFunc(f.signer.next.EnrollServers.Servers, func(l ap.EnrollServer) bool { return l.Name == "s05" }) {
			return &ap.CodeError{Code: ap.CodeRequestTooLarge, Msg: "too large"}
		}
		return nil
	}
	f.wantRun("enroll", 1, []string{"s00 s01 s02 s03", "s04", strings.TrimPrefix(enrollNamesOf(manyHosts(32)), "s00 s01 s02 s03 s04 s05 ") + " +on"},
		"This has changed:\n  s05: not done: ", "Checks are on: ", "Not enrolled yet: s05\n")
}

func TestAddNamesTheRightCommand(t *testing.T) {
	t.Parallel()
	// By its own name it would be renamed.
	f := newEnrollFleet(t, fleetHosts("web-1")...)
	f.signer.has(true, listedAs("production", "deploy", "web-1", "x"))
	f.signer.person = func(int, ap.EnrollServers) cardVerdict { return declineCard }
	_, out := f.add(ownKeys("web-1"))
	wantTexts(t, out, []string{"it was declined.\n", "To enroll it later: sshgate servers enroll\n"})
	// No command helps before it has another name.
	f = newEnrollFleet(t, fleetHosts("web-")...)
	_, out = f.add(ownKeys("web-"))
	wantTexts(t, out, []string{"its name can't be on the list", "!To enroll it later"})
}

// A signer that keeps no transfer keys takes none later either.
func TestAddHostedSecondQuestionFails(t *testing.T) {
	t.Parallel()
	for _, keeps := range []bool{false, true} {
		f := newEnrollFleet(t, fleetHosts("web-1", "db-1")...)
		want := AddedNotDone
		if !keeps {
			f.signer.xfer, want = nil, AddedDone
		}
		f.signer.answer = func(kind string, n int) error {
			if kind == "ServerLookup" && n == 2 {
				return errDrop
			}
			return nil
		}
		if got, out := f.add(ownKeys("web-1")); got != want || len(f.signer.cards) != 0 {
			t.Errorf("keeps keys %v: ending %d, %d cards; want %d, none:\n%s", keeps, got, len(f.signer.cards), want, out)
		}
	}
}

// The list folds only A to Z, and a name that it can't have takes none.
func TestEnrollNamesFoldLikeTheList(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "web-\u212a", host: "h1"}, fleetHost{alias: "web-k", host: "h2"})
	f.signer.has(true)
	f.wantRun("enroll", 1, []string{"web-k"}, "  web-k: to enroll, 1 host key\n", "On the signer's list now: web-k\n")
}

// A servers.json that can't be used says nothing about which servers there are.
func TestUnusableServersFileStopsTheRun(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(path string) error{
		"not readable":        func(path string) error { return os.Chmod(path, 0) },
		"writable by others":  func(path string) error { return os.Chmod(path, 0o666) },
		"not a list any more": func(path string) error { return os.WriteFile(path, []byte("{corrupt"), 0o600) },
	} {
		for _, add := range []bool{false, true} {
			t.Run(fmt.Sprint(name, add), func(t *testing.T) {
				t.Parallel()
				if os.Geteuid() == 0 && name == "not readable" {
					t.Skip("root reads every file")
				}
				f := newEnrollFleet(t, manyHosts(33)...)
				f.signer.person = func(int, ap.EnrollServers) cardVerdict {
					if err := spoil(f.ceremony.Runner.Servers.Path()); err != nil {
						t.Error(err)
					}
					return approveCard
				}
				var got int
				var out string
				if add {
					ending, text := f.add(ownKeys("s00"))
					got, out = int(ending), text
				} else {
					got, out = f.run("enroll")
				}
				if len(f.signer.cards) != 1 || f.signer.list.On || got == 0 {
					t.Errorf("result %d, cards %q, checks %v:\n%s", got, f.signer.cardNames(), f.signer.list.On, out)
				}
				wantTexts(t, out, []string{"servers.json can't be used: ", "!The signer did not say", "!Checks are"})
			})
		}
	}
}

// Keys of a card that nobody approved aren't at the signer, whatever became of
// the server meanwhile.
func TestDeclinedKeysAreNotDone(t *testing.T) {
	t.Parallel()
	for _, verdict := range []cardVerdict{declineCard, approveNoResult} {
		f := newEnrollFleet(t, fleetHosts("web-1")...)
		f.signer.has(true)
		f.signer.person = func(int, ap.EnrollServers) cardVerdict {
			_ = f.ceremony.Runner.Servers.Remove("web-1")
			return verdict
		}
		if got, out := f.add(ownKeys("web-1")); got != AddedNotDone {
			t.Errorf("verdict %d: ending %d, want %d:\n%s", verdict, got, AddedNotDone, out)
		}
	}
}

// What nobody is asked about turns nothing on.
func TestTurnOnIsSaidOnlyWithItsCard(t *testing.T) {
	t.Parallel()
	tooLarge := func(f *enrollFleet, names ...string) {
		f.signer.answer = func(kind string, _ int) error {
			if kind == "Submit" && slices.ContainsFunc(f.signer.next.EnrollServers.Servers, func(l ap.EnrollServer) bool { return slices.Contains(names, l.Name) }) {
				return &ap.CodeError{Code: ap.CodeRequestTooLarge, Msg: "too large"}
			}
			return nil
		}
	}
	f := newEnrollFleet(t, fleetHosts("ok", "web-1")...)
	tooLarge(f, "ok")
	_, out := f.add(ownKeys("web-1"))
	wantTexts(t, out, []string{"!This turns checks on", "Checks stay off."})
	f = newEnrollFleet(t, fleetHosts("a", "b")...)
	f.signer.has(false, listedAs("a", "deploy", "a"), listedAs("b", "deploy", "b"))
	tooLarge(f, "a", "b")
	f.wantRun("enroll", 1, nil, "!This turns checks on", "No server can go on a card.\n")
	tooLarge(f, "a")
	f.wantRun("enroll", 0, []string{"b +on"}, "This turns checks on.\n", "Checks are on: ")
}

// The signer has one pair of transfer keys for all accounts of a machine.
func TestAccountsOfOneMachineShareACard(t *testing.T) {
	t.Parallel()
	machines := func(n int, accounts ...string) (hosts []fleetHost) {
		for _, account := range accounts {
			for i := range n {
				hosts = append(hosts, fleetHost{alias: fmt.Sprintf("%s-%02d", account, i), account: account, host: fmt.Sprintf("m%02d", i), keys: []string{fmt.Sprintf("m%02d", i)}})
			}
		}
		return hosts
	}
	for _, c := range []struct {
		name     string
		hosts    []fleetHost
		most     int // lines that the signer can show
		together bool
	}{
		{"cut at the maximum", machines(20, "deploy", "root"), 32, true},
		{"halved", machines(10, "deploy", "root"), 11, true},
		{"halved with three", machines(5, "deploy", "root", "www"), 4, true},
		{"one machine is too much", machines(3, "deploy", "root", "www"), 2, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newEnrollFleet(t, c.hosts...)
			for _, h := range c.hosts { // root was added last
				if h.account == "root" {
					stored := ownKeys(h.alias)
					f.signer.xfer[madeFingerprint(h.keys[0])] = serverlist.XferKeys{Label: h.alias, BoxPub: stored.BoxPub, IDPub: stored.IDPub}
				}
			}
			f.signer.answer = func(kind string, _ int) error {
				if kind == "Submit" && len(f.signer.next.EnrollServers.Servers) > c.most {
					return &ap.CodeError{Code: ap.CodeRequestTooLarge, Msg: "too large"}
				}
				return nil
			}
			code, out := f.run("enroll")
			if code != 0 || !f.signer.list.On || len(f.signer.list.Entries) != len(c.hosts) {
				t.Fatalf("exit %d, checks %v, %d listed:\n%s", code, f.signer.list.On, len(f.signer.list.Entries), out)
			}
			cardOf := map[string]int{}
			for i, card := range f.signer.cards {
				for _, line := range card.Servers {
					if before, ok := cardOf[line.Host]; ok && before != i && c.together {
						t.Errorf("%s is on cards %d and %d: %q", line.Host, before+1, i+1, f.signer.cardNames())
					}
					cardOf[line.Host] = i
					// A check of root's keys as deploy fails, so an honest person would have to decline.
					if c.together && line.Effect.XferLabel != "" {
						t.Errorf("card %d shows the keys of %s as those of %s", i+1, line.Effect.XferLabel, line.Name)
					}
				}
			}
		})
	}
}

// If the keys of a machine are stored under a name that no account has any more,
// the signer can't tell whose they are. What it advises then must lead to an end.
func TestKeysOfNobodyKnownAreClaimedAlone(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "web", keys: []string{"box"}}, fleetHost{alias: "web-root", account: "root", keys: []string{"box"}}, fleetHost{alias: "db"})
	stored := ownKeys("web")
	f.signer.xfer[madeFingerprint("box")] = serverlist.XferKeys{Label: "old", BoxPub: stored.BoxPub, IDPub: stored.IDPub}
	f.wantRun("enroll", 1, []string{"db web web-root +on"}, "web, web-root have the same host key, and the signer can't tell whose transfer keys it has for it. Enroll only the one they belong to, then the other.", "Checks are still off.")
	if code, out := f.run("enroll", "web"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	f.wantRun("enroll", 0, []string{"db web-root +on"}, "Checks are on: ")
	if got := f.signer.xfer[madeFingerprint("box")]; got.Label != "web" || got.BoxPub != stored.BoxPub {
		t.Errorf("the signer keeps %+v", got)
	}
}
