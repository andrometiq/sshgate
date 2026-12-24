package serverlist

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

func request(entries ...ap.ServerEntry) ap.EnrollServers {
	var req ap.EnrollServers
	for _, e := range entries {
		req.Servers = append(req.Servers, ap.EnrollServer{ServerEntry: e})
	}
	return req
}

func turnOn(req ap.EnrollServers) ap.EnrollServers { req.TurnOn = true; return req }

func pair(label string, n int) XferKeys {
	return XferKeys{Label: label, BoxPub: fmt.Sprintf("box k%d", n), IDPub: fmt.Sprintf("id k%d", n)}
}

func withKeys(req ap.EnrollServers, line, n int) ap.EnrollServers {
	req.Servers = slices.Clone(req.Servers)
	req.Servers[line].BoxPub, req.Servers[line].IDPub = pair("", n).BoxPub, pair("", n).IDPub
	return req
}

// store is a transfer key registry by fingerprint.
type store map[string]XferKeys

func (s store) keys(fingerprint string) (XferKeys, bool) { k, ok := s[fingerprint]; return k, ok }

// save does to s what an approval of card does, in the words of core 2.7.
func (s store) save(card ap.EnrollServers) {
	for _, line := range card.Servers {
		for _, f := range line.Fingerprints {
			switch line.Effect.XferKeys {
			case ap.XferAdds, ap.XferReplaces:
				s[f] = XferKeys{line.Name, line.BoxPub, line.IDPub}
			case ap.XferUses:
				s[f] = XferKeys{line.Name, line.Effect.UsesBoxPub, line.Effect.UsesIDPub}
				if line.Effect.XferFrom != "" {
					s[f] = XferKeys{line.Effect.XferFrom, line.Effect.UsesBoxPub, line.Effect.UsesIDPub}
				}
			case ap.XferDrops:
				delete(s, f)
			}
		}
	}
}

func mustEnroll(t testing.TB, l List, req ap.EnrollServers, keys Keys) (ap.EnrollServers, List) {
	t.Helper()
	card, after, err := Enroll(l, req, keys, nil, nil)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if err := after.Validate(); err != nil {
		t.Fatalf("the new list is not valid: %v", err)
	}
	return card, after
}

func names(l List) (out []string) {
	for _, e := range l.Entries {
		out = append(out, e.Name)
	}
	return out
}

// Each row of the table in core 1.4.
func TestEnrollChanges(t *testing.T) {
	t.Parallel()
	web, ro, db := server("web", "deploy", 1, 2), readOnly(server("ro", "deploy", 3)), server("db", "root", 4)
	l := listOf(t, web, ro, db)
	for _, c := range []struct {
		name       string
		line       ap.ServerEntry
		changes    []string
		was        *ap.ServerEntry
		suspicious bool
		names      []string
	}{
		{"new", server("api", "deploy", 9), []string{"new"}, nil, false, []string{"api", "db", "ro", "web"}},
		{"host keys", server("web", "deploy", 2, 9), []string{"host_keys"}, &web, true, []string{"db", "ro", "web"}},
		{"takes writes", server("ro", "deploy", 3), []string{"now_writes"}, &ro, false, []string{"db", "ro", "web"}},
		{"read-only", readOnly(web), []string{"now_read_only"}, &web, false, []string{"db", "ro", "web"}},
		{"address", at(web, "198.51.100.9", 22), []string{"address"}, &web, false, []string{"db", "ro", "web"}},
		{"port", at(web, web.Host, 2222), []string{"address"}, &web, false, []string{"db", "ro", "web"}},
		{"several", readOnly(at(server("web", "deploy", 1), "198.51.100.9", 22)), []string{"host_keys", "now_read_only", "address"}, &web, true, []string{"db", "ro", "web"}},
		{"renamed", server("front", "deploy", 1, 2), []string{"renamed"}, &web, true, []string{"db", "front", "ro"}},
		{"renamed and more", server("front", "deploy", 2), []string{"renamed", "host_keys"}, &web, true, []string{"db", "front", "ro"}},
		{"account", server("web", "root", 1, 2), []string{"account"}, &web, false, []string{"db", "ro", "web"}},
		{"account and host keys", server("web", "root", 1), []string{"host_keys", "account"}, &web, true, []string{"db", "ro", "web"}},
		{"host key", server("web", "deploy", 9), []string{"host_key"}, &web, true, []string{"db", "ro", "web"}},
		{"host key, account and more", readOnly(at(server("web", "root", 9), "h", 1)), []string{"host_key", "account", "now_read_only", "address"}, &web, true, []string{"db", "ro", "web"}},
	} {
		card, after := mustEnroll(t, l, request(c.line), nil)
		want := &ap.EnrollEffect{Changes: c.changes, Was: c.was}
		if got := card.Servers[0].Effect; !reflect.DeepEqual(got, want) || Suspicious(*got) != c.suspicious {
			t.Errorf("%s: effect %+v, suspicious %v; want %+v, %v", c.name, got, Suspicious(*got), want, c.suspicious)
		}
		if card.Checks != ap.ChecksOn || !slices.Equal(names(after), c.names) {
			t.Errorf("%s: checks %q, list %v; want %v", c.name, card.Checks, names(after), c.names)
		}
		if i := slices.Index(names(after), c.line.Name); !reflect.DeepEqual(after.Entries[i], c.line) {
			t.Errorf("%s: listed as %+v", c.name, after.Entries[i])
		}
	}

	t.Run("same", func(t *testing.T) {
		card, after := mustEnroll(t, off(l), turnOn(request(server("WEB", "deploy", 1, 2))), nil)
		if got := card.Servers[0]; got.Name != "web" || !reflect.DeepEqual(got.Effect, &ap.EnrollEffect{Changes: []string{"same"}}) {
			t.Errorf("got %+v, effect %+v", got, got.Effect)
		}
		if card.Checks != ap.ChecksTurnsOn || !after.On || !reflect.DeepEqual(after.Entries, l.Entries) {
			t.Errorf("checks %q, list %+v", card.Checks, after)
		}
	})
	t.Run("key and name of two entries", func(t *testing.T) {
		_, _, err := Enroll(l, request(server("db", "deploy", 1)), nil, nil, nil)
		if msg := wantRefusal(t, err, ap.RefusalEnroll); msg != "enroll_refused: db is on the signer's list as web, and db is another server there. Rename one of them." {
			t.Error(msg)
		}
	})
	t.Run("shares and looks", func(t *testing.T) {
		card, _ := mustEnroll(t, l, request(server("we-b", "root", 1), server("x", "www", 1), server("y", "www", 9)), nil)
		a, b, c := card.Servers[0].Effect, card.Servers[1].Effect, card.Servers[2].Effect
		if !slices.Equal(a.SharesKeyWith, []string{"web", "x"}) || !slices.Equal(a.LooksLike, []string{"web"}) || !Suspicious(*a) {
			t.Errorf("MUTATION-EFFECT enroll-skips-same-card-warnings\nfirst line: %+v", a)
		}
		if !slices.Equal(b.SharesKeyWith, []string{"web", "we-b"}) || b.LooksLike != nil || !Suspicious(*b) {
			t.Errorf("second line: %+v", b)
		}
		if c.SharesKeyWith != nil || Suspicious(*c) {
			t.Errorf("third line: %+v", c)
		}
	})
	t.Run("stays off", func(t *testing.T) {
		card, after := mustEnroll(t, List{}, request(web), nil)
		if card.Checks != ap.ChecksStaysOff || after.On {
			t.Errorf("checks %q, on %v", card.Checks, after.On)
		}
	})
}

func splits(a, b string) string {
	return a + ", " + b + " share only some host keys, so " + b + " would not have the same transfer keys under all of its own. " +
		"One machine: enroll both together. Two machines: each needs its own host keys."
}

func TestEnrollLineConflicts(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("web", "deploy", 1), server("db", "deploy", 2), server("api", "root", 3))
	many := List{On: true}
	for i := range MaxEntries {
		many.Entries = append(many.Entries, server(fmt.Sprintf("s%05d", i), "deploy", 1000+i))
	}
	noBox := withKeys(request(server("new", "deploy", 9)), 0, 1)
	noBox.Servers[0].BoxPub = ""
	tooMany := request()
	for i := range ap.MaxEnrollServers + 1 {
		tooMany.Servers = append(tooMany.Servers, ap.EnrollServer{ServerEntry: server(fmt.Sprintf("n%d", i), "deploy", 100+i)})
	}
	none := store{}.keys
	for _, c := range []struct {
		name string
		l    List
		req  ap.EnrollServers
		keys Keys
		want string
	}{
		{"name twice", l, request(server("new", "deploy", 8), server("NEW", "root", 9)), none, "new is the name of two lines."},
		{"same host key and account", l, request(server("a", "deploy", 7, 8), server("b", "deploy", 8, 9)), none, "a, b have the same host key and account. Give one its own host keys, or enroll only one."},
		{"by key and by name", l, request(server("front", "deploy", 1), server("web", "deploy", 9)), none, "front, web change the same server on the signer's list."},
		{"by name and by key", l, request(server("web", "root", 9), server("front", "deploy", 1)), none, "web, front change the same server on the signer's list."},
		{"two entries by key", l, request(server("new", "deploy", 1, 2)), none, "new has host keys of two servers on the signer's list, db and web."},
		{"swapped names", l, request(server("db", "deploy", 1), server("web", "deploy", 2)), none, "db is on the signer's list as web, and db is another server there."},
		{"list full", many, request(server("new", "deploy", 9)), none, "the signer's list can't hold more than 1024 servers."},
		{"no line", l, turnOn(request()), none, "a card holds 1 to 32 servers."},
		{"33 lines", l, tooMany, none, "a card holds 1 to 32 servers."},
		{"bad entry", l, request(server("a", "deploy", 9), server("evil; rm", "deploy", 8)), none, "line 2 is not a valid server."},
		{"half a key pair", l, noBox, none, "line 1 is not a valid server."},
		{"keys for a read-only server", l, withKeys(request(readOnly(server("new", "deploy", 9))), 0, 1), none, "line 1 is not a valid server."},
		{"keys, but the signer keeps none", l, withKeys(request(server("new", "deploy", 9)), 0, 1), nil, "new comes with transfer keys, and this signer keeps none."},
		{"different keys for one host key", l, withKeys(withKeys(request(server("a", "deploy", 9), server("b", "root", 9)), 0, 1), 1, 2), none,
			"a, b have the same host key but different transfer keys. Enroll only one."},
		{"one line replaces half of the other's keys", listOf(t, server("r", "root", 1, 2)),
			withKeys(request(at(server("r", "root", 1, 2), "h", 2222), server("w", "deploy", 1)), 1, 2),
			store{fp(1): pair("r", 1), fp(2): pair("r", 1)}.keys, splits("w", "r")},
		{"one line drops half of the other's keys", listOf(t, server("r", "root", 1, 2)),
			request(at(server("r", "root", 1, 2), "h", 2222), server("w", "deploy", 2, 3)),
			store{fp(1): pair("r", 1), fp(2): pair("r", 1), fp(3): pair("w", 2)}.keys, splits("w", "r")},
		{"one line gives keys to half of the other", List{}, withKeys(request(server("w", "deploy", 1), server("r", "root", 1, 2)), 0, 1), none, splits("w", "r")},
		{"one line brings, the other drops", List{}, withKeys(request(server("w", "deploy", 1), server("r", "root", 1)), 0, 1),
			nil, "w comes with transfer keys, and this signer keeps none."},
		{"one line uses what the other drops", List{}, request(server("w", "deploy", 1), server("r", "root", 1, 2)),
			store{fp(1): pair("w", 1), fp(2): pair("r", 2)}.keys, "w, r have the same host key but different transfer keys. Enroll only one."},
		{"keys that could be of either", List{}, request(server("w", "deploy", 1), server("r", "root", 1)),
			store{fp(1): pair("staging", 1)}.keys, "w, r have the same host key, and the signer can't tell whose transfer keys it has for it. Enroll only the one they belong to, then the other."},
		{"keys of an account that is listed without that host key", listOf(t, server("r", "root", 1)), request(server("w", "deploy", 1, 2)),
			store{fp(2): pair("r", 1)}.keys, "r, w share only some host keys, so the signer can't tell whose transfer keys it has. One machine: enroll both together."},
		{"a pair for a third server", listOf(t, server("r", "root", 1), server("third", "www", 2)), request(server("w", "deploy", 1, 2)),
			store{fp(1): pair("r", 1)}.keys, "r, w share only some host keys, so third would get the transfer keys of a server with which it shares none. One machine: enroll both together."},
		{"replaces half of the keys of a server that is not on the card", listOf(t, server("r", "root", 1, 2)),
			withKeys(request(server("w", "deploy", 1)), 0, 2), store{fp(1): pair("r", 1), fp(2): pair("r", 1)}.keys, splits("w", "r")},
		{"drops half of them", listOf(t, server("r", "root", 1, 2)), request(server("w", "deploy", 2, 3)),
			store{fp(1): pair("r", 1), fp(2): pair("r", 1), fp(3): pair("w", 2)}.keys, splits("w", "r")},
		{"gives it keys under half of its host keys", listOf(t, server("r", "root", 1, 2)),
			withKeys(request(server("w", "deploy", 1)), 0, 1), none, splits("w", "r")},
	} {
		t.Run(c.name, func(t *testing.T) {
			card, after, err := Enroll(c.l, c.req, c.keys, nil, nil)
			if err == nil && strings.Contains(c.want, "would not have the same transfer keys") {
				t.Fatalf("MUTATION-EFFECT keys-allows-split-on-other-server\naccepted split transfer keys for %s", c.name)
			}
			if msg := wantRefusal(t, err, ap.RefusalEnroll); !strings.HasPrefix(msg, "enroll_refused: "+c.want) {
				t.Errorf("got %q, want %q", msg, c.want)
			}
			if !reflect.DeepEqual(card, ap.EnrollServers{}) || !reflect.DeepEqual(after, List{}) {
				t.Error("a refusal must come without a card and without a list")
			}
		})
	}
	// Replacing an entry of a full list is fine, and the largest card too.
	mustEnroll(t, many, request(server("s00000", "deploy", 9)), none)
	tooMany.Servers = tooMany.Servers[:ap.MaxEnrollServers]
	mustEnroll(t, l, tooMany, none)
	// Two pairs from before stay, as long as the card doesn't touch them.
	mustEnroll(t, listOf(t, server("r", "root", 1, 2)), withKeys(request(server("w", "deploy", 3)), 0, 1), store{fp(1): pair("r", 1), fp(2): pair("r", 2)}.keys)
	// The same transfer keys for both accounts of a machine are no conflict.
	mustEnroll(t, l, withKeys(withKeys(request(server("a", "deploy", 9), server("b", "root", 9)), 0, 1), 1, 1), none)

	broken := List{On: true, Entries: []ap.ServerEntry{server("x", "deploy", 5), server("a", "deploy", 5)}}
	_, _, err := Enroll(broken, request(server("new", "deploy", 9)), none, nil, nil)
	wantRefusal(t, err, ap.RefusalListUnusable)
}

func TestEnrollNothingToDo(t *testing.T) {
	t.Parallel()
	web, db := server("web", "deploy", 1), server("db", "root", 2)
	l := listOf(t, web, db)
	refused := func(name string, l List, req ap.EnrollServers, keys Keys) {
		t.Run(name, func(t *testing.T) {
			_, _, err := Enroll(l, req, keys, nil, nil)
			if msg := wantRefusal(t, err, ap.RefusalEnroll); !strings.Contains(msg, " on the signer's list exactly like this already.") {
				t.Error(msg)
			}
		})
	}
	settled := store{fp(1): pair("web", 1)}
	refused("rule on", l, request(web, db), nil)
	refused("rule off and stays off", off(l), request(web), nil)
	refused("rule is on already", l, turnOn(request(web)), nil)
	refused("transfer keys are settled", l, request(web), settled.keys)
	mustEnroll(t, off(l), turnOn(request(web)), nil)
	mustEnroll(t, l, request(web, server("new", "deploy", 3)), nil)
	mustEnroll(t, l, request(web), store{fp(1): pair("staging", 1)}.keys)
	mustEnroll(t, l, withKeys(request(web), 0, 1), store{}.keys)
}

// A clone with a listed machine's host key and account looks like a rename. Its
// card must be suspicious, and both together are refused.
func TestEnrollClone(t *testing.T) {
	t.Parallel()
	web := server("web", "deploy", 1, 2)
	l := listOf(t, web)
	clone := at(server("web-2", "deploy", 1, 2), "198.51.100.9", 22)
	card, after := mustEnroll(t, l, request(clone), nil)
	e := card.Servers[0].Effect
	if !slices.Equal(e.Changes, []string{"renamed", "address"}) || !reflect.DeepEqual(e.Was, &web) || !Suspicious(*e) || !slices.Equal(names(after), []string{"web-2"}) {
		t.Errorf("clone: %+v, list %v", e, names(after))
	}
	for _, l := range []List{l, {On: true}} {
		_, _, err := Enroll(l, request(web, clone), nil, nil, nil)
		if msg := wantRefusal(t, err, ap.RefusalEnroll); !strings.Contains(msg, "web, web-2 have the same host key and account") {
			t.Error(msg)
		}
	}
}

func TestEnrollTurnOnNamesWhatStops(t *testing.T) {
	t.Parallel()
	recent := []Target{
		target(1, "old-db", "root", 50),
		target(1, "web", "deploy", 1),
		target(1, "test\n", "deploy", 51),
		target(2, "older-name", "root", 50),
		target(1, "old-db", "deploy", 50),
		removal(target(1, "gone", "deploy", 52)),
		byKey(target(1, "called-web", "nobody", 1)),
		target(1, "web-root", "nobody", 1),
	}
	card, _, err := Enroll(List{}, turnOn(request(server("web", "deploy", 1))), nil, recent, nil)
	if want := []string{"old-db", "test?", "old-db", "web-root"}; err != nil || !slices.Equal(card.StopsWorking, want) || card.StopsMore != 0 {
		t.Errorf("stops %q and %d more (%v), want %q", card.StopsWorking, card.StopsMore, err, want)
	}
	for name, req := range map[string]ap.EnrollServers{"stays off": request(server("web", "deploy", 1)), "on already": turnOn(request(server("web", "deploy", 1)))} {
		card, _, err := Enroll(List{On: name == "on already"}, req, nil, recent, nil)
		if err != nil || card.StopsWorking != nil {
			t.Errorf("%s: stops %q (%v)", name, card.StopsWorking, err)
		}
	}
	recent = nil
	for i := range 13 {
		recent = append(recent, target(1, fmt.Sprintf("s%d", i), "root", 100+i))
	}
	card, _, _ = Enroll(List{}, turnOn(request(server("web", "deploy", 1))), nil, recent, nil)
	if card.Misnamed != nil {
		t.Errorf("misnamed %q", card.Misnamed)
	}
	if len(card.StopsWorking) != 10 || card.StopsWorking[0] != "s0" || card.StopsWorking[9] != "s9" || card.StopsMore != 3 {
		t.Errorf("stops %q and %d more", card.StopsWorking, card.StopsMore)
	}
}

// A name that the new list has for another server stops a request too, and the
// removal of a gate as well. Enrolling doesn't help there.
func TestEnrollTurnOnNamesWhatIsMisnamed(t *testing.T) {
	t.Parallel()
	web, db := server("web", "deploy", 1), server("db", "deploy", 2)
	recent := []Target{
		target(1, "web", "deploy", 2),
		target(1, "WEB", "deploy", 50),
		target(1, "db", "deploy", 2),
		removal(target(1, "db", "deploy", 51)),
		target(1, "other", "deploy", 1),
		target(1, "gone", "deploy", 50),
	}
	card, after, err := Enroll(List{}, turnOn(request(web, db)), nil, recent, nil)
	if err != nil || !slices.Equal(card.Misnamed, []string{"web", "db"}) || card.MisnamedMore != 0 || !slices.Equal(card.StopsWorking, []string{"gone"}) {
		t.Errorf("MUTATION-EFFECT enroll-stops-misses-misnamed\nmisnamed %q, stops %q (%v)", card.Misnamed, card.StopsWorking, err)
	}
	// The card says it of exactly the requests that are refused from then on.
	for i, refused := range []bool{true, true, false, true, false, true} {
		if _, err := Lookup(after, recent[i:i+1]); (err != nil) != refused {
			t.Errorf("request %d: %v", i, err)
		}
	}
	var req ap.EnrollServers
	recent = nil
	for i := range 12 {
		name := fmt.Sprintf("s%d", i)
		req.Servers = append(req.Servers, ap.EnrollServer{ServerEntry: server(name, "deploy", 100+i)})
		recent = append(recent, target(1, name, "deploy", 101+i))
	}
	if card, _, err = Enroll(List{}, turnOn(req), nil, recent, nil); err != nil || len(card.Misnamed) != 10 || card.MisnamedMore != 2 {
		t.Errorf("misnamed %q and %d more (%v)", card.Misnamed, card.MisnamedMore, err)
	}
	if card, _, err = Enroll(List{On: true}, turnOn(req), nil, recent, nil); err != nil || card.Misnamed != nil {
		t.Errorf("checks are on already: misnamed %q (%v)", card.Misnamed, err)
	}
}

func TestEnrollSaysWhatEnds(t *testing.T) {
	t.Parallel()
	web, db := server("web", "deploy", 1), server("db", "root", 2)
	l := listOf(t, web, db)
	open := func(l List, grant bool, targets ...Target) OpenRecord {
		check, err := Lookup(l, targets)
		if err != nil {
			t.Fatal(err)
		}
		return OpenRecord{Grant: grant, Check: check, Targets: targets}
	}
	onWeb, onDB := target(1, "web", "deploy", 1), target(1, "called", "root", 2)
	marked := false
	for _, c := range []struct {
		name             string
		l                List
		req              ap.EnrollServers
		open             []OpenRecord
		grants, requests int
		names            []string
	}{
		{"turn-on ends all", off(l), turnOn(request(web)),
			[]OpenRecord{open(off(l), true, onWeb), open(off(l), false, onDB), open(off(l), false, target(1, "x y", "root", 9))},
			1, 2, []string{"web", "db", "x?y"}},
		{"a change ends its own", l, request(readOnly(web)),
			[]OpenRecord{open(l, true, onWeb), open(l, true, onDB), open(l, false, onWeb), open(l, false, onDB)}, 1, 1, []string{"web"}},
		{"a rename shows the old name", l, request(server("front", "deploy", 1)), []OpenRecord{open(l, false, onWeb)}, 0, 1, []string{"web"}},
		{"none", l, request(server("new", "deploy", 7)), []OpenRecord{open(l, true, onWeb), open(l, false, onDB)}, 0, 0, nil},
		{"the rule stays off", off(l), request(readOnly(web)), []OpenRecord{open(off(l), true, onWeb)}, 0, 0, nil},
	} {
		card, _, err := Enroll(c.l, c.req, nil, nil, c.open)
		if err != nil || card.EndsGrants != c.grants || card.EndsRequests != c.requests || !slices.Equal(card.EndsNames, c.names) {
			if !marked {
				marked = true
				t.Log("MUTATION-EFFECT enroll-ends-checks-old-list")
			}
			t.Errorf("%s: ends %d grants, %d requests, %q (%v)", c.name, card.EndsGrants, card.EndsRequests, card.EndsNames, err)
		}
	}
	var many []OpenRecord
	for i := range 12 {
		many = append(many, open(off(l), false, target(1, fmt.Sprintf("s%d", i), "root", 100+i)))
	}
	card, _, _ := Enroll(off(l), turnOn(request(web)), nil, nil, many)
	if card.EndsRequests != 12 || len(card.EndsNames) != 10 || card.EndsMore != 2 {
		t.Errorf("ends %d requests, %q and %d more", card.EndsRequests, card.EndsNames, card.EndsMore)
	}
}

// Each row of the table in core 2.7.
func TestEnrollTransferKeyEffects(t *testing.T) {
	t.Parallel()
	web, root := server("web", "deploy", 1, 2), server("web-root", "root", 1, 2)
	listed := listOf(t, web, root)
	bare, brings := request(web), withKeys(request(web), 0, 1)
	uses := func(label string) ap.EnrollEffect {
		return ap.EnrollEffect{XferKeys: "uses", XferLabel: label, UsesBoxPub: pair("", 1).BoxPub, UsesIDPub: pair("", 1).IDPub}
	}
	from := func(name string) ap.EnrollEffect { e := uses(""); e.XferFrom = name; return e }
	reaches := func(e ap.EnrollEffect, names ...string) ap.EnrollEffect { e.XferServers = names; return e }
	dropsOld := func(others ...string) ap.EnrollEffect {
		return ap.EnrollEffect{XferKeys: "drops", XferOldAccount: true, XferServers: others}
	}
	for _, c := range []struct {
		name       string
		l          List
		req        ap.EnrollServers
		there      store
		want       ap.EnrollEffect
		suspicious bool
	}{
		{"brings keys, none there", List{}, brings, store{}, ap.EnrollEffect{XferKeys: "adds"}, false},
		{"brings the same keys", List{}, brings, store{fp(1): pair("staging", 1)}, ap.EnrollEffect{XferKeys: "adds"}, false},
		{"brings other keys", List{}, brings, store{fp(1): pair("web", 1), fp(2): pair("web", 2)}, ap.EnrollEffect{XferKeys: "replaces"}, true},
		{"none", List{}, bare, store{fp(9): pair("web", 1)}, ap.EnrollEffect{}, false},
		{"one pair under its name", List{}, bare, store{fp(1): pair("WEB", 1)}, uses(""), false},
		{"one pair under another label", List{}, bare, store{fp(1): pair("web", 1), fp(2): pair("staging", 1)}, uses("staging"), true},
		{"one pair under a strange label", List{}, bare, store{fp(1): pair("a\nb", 1)}, uses("a?b"), true},
		{"one pair without a label", List{}, bare, store{fp(1): pair("", 1)}, uses("?"), true},
		{"different pairs", List{}, bare, store{fp(1): pair("web", 1), fp(2): pair("web", 2)}, ap.EnrollEffect{XferKeys: "drops"}, true},
		{"different identity keys only", List{}, bare, store{fp(1): pair("web", 1), fp(2): {"web", pair("", 1).BoxPub, "id k2"}}, ap.EnrollEffect{XferKeys: "drops"}, true},
		{"listed and settled", listed, bare, store{fp(1): pair("web", 1), fp(2): pair("web", 1)}, ap.EnrollEffect{}, false},
		{"settled under the other account's name", listed, bare, store{fp(1): pair("web-root", 1), fp(2): pair("web", 1)}, ap.EnrollEffect{}, false},
		{"listed, one host key without keys", listed, bare, store{fp(1): pair("web", 1)}, reaches(uses(""), "web-root"), true},
		{"not listed, one host key without keys", List{}, bare, store{fp(1): pair("web", 1)}, uses(""), false},
		{"listed, and brings the first keys", listed, brings, store{}, reaches(ap.EnrollEffect{XferKeys: "adds"}, "web-root"), true},
		{"more host keys", listOf(t, server("web", "deploy", 1)), bare, store{fp(1): pair("web", 1)}, uses(""), true},
		{"of another account that is listed", listOf(t, root), bare, store{fp(1): pair("web-root", 1), fp(2): pair("WEB-ROOT", 1)}, ap.EnrollEffect{}, false},
		{"of another account that is listed, one host key without keys", listOf(t, root), bare, store{fp(2): pair("web-root", 1)}, reaches(from("web-root"), "web-root"), true},
		{"of another account with fewer host keys", listOf(t, server("web-root", "root", 1)), bare, store{fp(1): pair("web-root", 1)}, from("web-root"), true},
		{"of another account, and brings its own", listOf(t, root), brings, store{fp(1): pair("web-root", 2), fp(2): pair("web-root", 2)}, reaches(ap.EnrollEffect{XferKeys: "replaces"}, "web-root"), true},
		{"listed, under another label", listed, bare, store{fp(1): pair("staging", 1), fp(2): pair("staging", 1)}, uses("staging"), true},
		{"settled, but not listed", List{}, bare, store{fp(1): pair("web", 1), fp(2): pair("web", 1)}, uses(""), false},
		{"renamed", listed, request(server("front", "deploy", 1, 2)), store{fp(1): pair("web", 1), fp(2): pair("web", 1)}, uses("web"), true},
		{"other account", listOf(t, server("web", "old", 1)), bare, store{fp(1): pair("WEB", 1)}, dropsOld(), true},
		{"other account, a second one is listed", listOf(t, server("web", "old", 1, 2), root), bare, store{fp(1): pair("web", 1), fp(2): pair("web", 1)}, dropsOld("web-root"), true},
		{"other account, and brings its keys", listOf(t, server("web", "old", 1)), brings, store{fp(1): pair("web", 2)}, ap.EnrollEffect{XferKeys: "replaces"}, true},
		{"other account, no keys there", listOf(t, server("web", "old", 1)), bare, store{}, ap.EnrollEffect{}, false},
		{"other account, different pairs", listOf(t, server("web", "old", 1)), bare, store{fp(1): pair("web", 1), fp(2): pair("web", 2)}, ap.EnrollEffect{XferKeys: "drops"}, true},
		{"other account, keys of the second one", listOf(t, server("web", "old", 1, 2), root), bare, store{fp(1): pair("web-root", 1), fp(2): pair("web-root", 1)}, ap.EnrollEffect{}, false},
		{"other account, keys under a third name", listOf(t, server("web", "old", 1)), bare, store{fp(1): pair("staging", 1)}, uses("staging"), true},
		{"other account on another machine", listOf(t, server("web", "old", 3)), bare, store{fp(1): pair("web", 1)}, uses(""), true},
	} {
		l := c.l
		l.On = false
		card, after, err := Enroll(l, turnOn(c.req), c.there.keys, nil, nil)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		e := *card.Servers[0].Effect
		got := ap.EnrollEffect{XferKeys: e.XferKeys, XferLabel: e.XferLabel, XferFrom: e.XferFrom, UsesBoxPub: e.UsesBoxPub, UsesIDPub: e.UsesIDPub, XferServers: e.XferServers, XferOldAccount: e.XferOldAccount}
		alone := got // without what else is suspicious in the line
		if alone.Changes = []string{ap.ChangeSame}; e.Changes[0] == ap.ChangeNew {
			alone.Changes[0] = ap.ChangeNew
		}
		if !reflect.DeepEqual(got, c.want) || Suspicious(alone) != c.suspicious {
			t.Errorf("%s: %+v, suspicious %v", c.name, got, Suspicious(alone))
		}
		// What is saved is settled: the signer doesn't ask for it again.
		c.there.save(card)
		if _, _, _, differs, _ := Answer(after, c.there.keys, card.Servers[0].ServerEntry); differs {
			t.Errorf("%s: still differs after the approval", c.name)
		}
	}
	card, _ := mustEnroll(t, List{}, bare, nil)
	if card.Servers[0].Effect.XferKeys != "" {
		t.Error("a signer that keeps no transfer keys must show no effect on them")
	}
}

// Keys registered under another label while the rule was off show up in the
// lookup, and on the card. Two accounts of one machine settle.
func TestLookupSeesTransferKeys(t *testing.T) {
	t.Parallel()
	web, root := server("web", "deploy", 1, 2), server("web-root", "root", 1, 2)
	there := store{}
	_, l := mustEnroll(t, List{}, request(web, root), there.keys)
	differs := func(e ap.ServerEntry) bool { _, _, _, d, _ := Answer(l, there.keys, e); return d }
	if differs(web) || differs(root) {
		t.Fatal("nothing is registered yet")
	}
	there[fp(1)] = pair("staging", 1)
	if !differs(web) || !differs(root) {
		t.Fatal("keys under another label must count as a difference")
	}
	// They belong to one of the two, and a person has to say which.
	_, _, err := Enroll(l, turnOn(request(web, root)), there.keys, nil, nil)
	wantRefusal(t, err, ap.RefusalEnroll)
	card, l := mustEnroll(t, l, turnOn(request(web)), there.keys)
	if e := card.Servers[0].Effect; e.XferKeys != "uses" || e.XferLabel != "staging" {
		t.Errorf("web: %+v", e)
	}
	there.save(card)
	if _, _, _, d, _ := Answer(l, there.keys, web); d {
		t.Error("web still differs")
	}
	if _, _, _, d, _ := Answer(l, there.keys, root); d {
		t.Error("web-root still differs")
	}
}

func TestAnswer(t *testing.T) {
	t.Parallel()
	web := server("web", "deploy", 1, 2)
	l := listOf(t, web, server("db", "deploy", 3), readOnly(server("ro", "deploy", 4)))
	type answer struct {
		listed                      bool
		listedAs                    string
		nameTaken, differs, details bool
	}
	marked := false
	for _, c := range []struct {
		name string
		e    ap.ServerEntry
		want answer
	}{
		{"unlisted", server("new", "deploy", 9), answer{}},
		{"unlisted, name taken", server("web", "deploy", 9), answer{nameTaken: true}},
		{"other account, name taken", server("WEB", "root", 1), answer{nameTaken: true}},
		{"as listed", web, answer{listed: true}},
		{"other case", server("WEB", "deploy", 1, 2), answer{listed: true}},
		{"another address", at(web, "h", 22), answer{listed: true, details: true}},
		{"host keys", server("web", "deploy", 1), answer{listed: true, differs: true}},
		{"host keys and another address", at(server("web", "deploy", 1), "h", 22), answer{listed: true, differs: true, details: true}},
		{"now read-only", readOnly(web), answer{listed: true, details: true}},
		{"now takes writes", server("ro", "deploy", 4), answer{listed: true, details: true}},
		{"another address and read-only", readOnly(at(web, "h", 22)), answer{listed: true, details: true}},
		{"other name", server("front", "deploy", 1, 2), answer{listed: true, listedAs: "web"}},
		{"name of another server", server("db", "deploy", 1, 2), answer{listed: true, listedAs: "web", nameTaken: true}},
		{"host keys of two servers", server("db", "deploy", 1, 2, 3), answer{listed: true, differs: true}},
	} {
		var got answer
		got.listed, got.listedAs, got.nameTaken, got.differs, got.details = Answer(l, nil, c.e)
		if got != c.want {
			if c.want.differs && !got.differs && !marked {
				marked = true
				t.Log("MUTATION-EFFECT answer-hides-key-change")
			}
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		if got, _, _, _, _ := Answer(off(l), nil, c.e); got != c.want.listed {
			t.Errorf("%s: the answer must not depend on the rule", c.name)
		}
	}
}

func TestSameEffect(t *testing.T) {
	t.Parallel()
	web := server("web", "deploy", 1)
	l := off(listOf(t, server("db", "root", 2)))
	card, after := mustEnroll(t, l, turnOn(withKeys(request(web), 0, 1)), store{}.keys)
	again := func(l List, keys Keys, recent []Target, open []OpenRecord) ap.EnrollServers {
		now, _, err := Enroll(l, card, keys, recent, open)
		if err != nil {
			t.Fatal(err)
		}
		return now
	}
	hints := again(l, store{}.keys, []Target{target(1, "x", "root", 9)}, []OpenRecord{{Targets: []Target{target(1, "x", "root", 9)}}})
	if hints.StopsWorking == nil || hints.EndsRequests != 1 || !SameEffect(card, hints) {
		t.Errorf("what stops and ends is only a hint: %+v", hints)
	}
	renamed, _ := Remove(l, "db")
	for name, now := range map[string]ap.EnrollServers{
		"rule turned on meanwhile":  again(List{On: true, Entries: l.Entries}, store{}.keys, nil, nil),
		"enrolled meanwhile":        again(List{Entries: after.Entries}, store{}.keys, nil, nil),
		"other keys registered":     again(l, store{fp(1): pair("web", 2)}.keys, nil, nil),
		"another account meanwhile": again(listAdd(renamed, server("other", "root", 1)), store{}.keys, nil, nil),
	} {
		if SameEffect(card, now) {
			if name == "rule turned on meanwhile" {
				t.Log("MUTATION-EFFECT same-effect-ignores-checks")
			}
			t.Errorf("%s: must not count as the same", name)
		}
	}
}

func listAdd(l List, e ap.ServerEntry) List {
	l.Entries = append(slices.Clone(l.Entries), e)
	sortByName(l.Entries)
	return l
}

// The card is stored and the new list goes into memory: neither may reach into
// the list that is still in force, or into the request.
func TestEnrollCopies(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("db", "root", 2), server("web", "deploy", 1))
	req := request(server("front", "deploy", 1))
	card, after := mustEnroll(t, l, req, nil)
	card.Servers[0].Effect.Was.Fingerprints[0] = "changed"
	card.Servers[0].Fingerprints[0] = "changed"
	if l.Validate() != nil || after.Validate() != nil || req.Servers[0].Validate() != nil {
		t.Error("a change of the card reached another value")
	}
	after.Entries[0].Fingerprints[0], after.Entries[1].Fingerprints[0] = "changed", "changed"
	if l.Validate() != nil || req.Servers[0].Validate() != nil {
		t.Error("a change of the new list reached another value")
	}
}

// The signer's fields in a request are never trusted: they are worked out
// again.
func TestEnrollIgnoresSignerFields(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("web", "deploy", 1))
	req := request(server("web", "deploy", 9))
	req.Checks, req.StopsWorking, req.StopsMore, req.EndsGrants, req.EndsRequests, req.EndsNames = ap.ChecksStaysOff, []string{"x"}, 1, 2, 3, []string{"y"}
	req.Servers[0].Effect = &ap.EnrollEffect{Changes: []string{ap.ChangeSame}}
	got, _ := mustEnroll(t, l, req, nil)
	want, _ := mustEnroll(t, l, request(server("web", "deploy", 9)), nil)
	if !reflect.DeepEqual(got, want) || !slices.Equal(got.Servers[0].Effect.Changes, []string{"host_key"}) {
		t.Errorf("MUTATION-EFFECT enroll-hides-different-host-key\ngot %+v, want %+v", got, want)
	}
}

// A second account on a machine comes with keys while the first line brings
// none: with the same host keys that is one result, and an ordinary "add".
func TestEnrollSecondAccountBringsKeys(t *testing.T) {
	t.Parallel()
	root := server("r", "root", 1, 2)
	for name, c := range map[string]struct {
		l     List
		there store
	}{
		"no keys yet":            {List{}, store{}},
		"other keys, and listed": {listOf(t, root), store{fp(1): pair("r", 1), fp(2): pair("r", 1)}},
	} {
		there := c.there
		req := withKeys(request(root, server("w", "deploy", 1, 2)), 1, 2)
		card, after, err := Enroll(c.l, req, there.keys, nil, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		there.save(card)
		for _, line := range card.Servers {
			if _, _, _, differs, _ := Answer(after, there.keys, line.ServerEntry); differs {
				t.Errorf("%s: %s still differs after the approval", name, line.Name)
			}
		}
	}
}

// After an account change nothing is left of the old account's keys, and once
// the new account's are registered there is nothing to ask for.
func TestEnrollOtherAccountDropsTheOldKeys(t *testing.T) {
	t.Parallel()
	other := pair("other", 3)
	there := store{fp(1): pair("web", 1), fp(2): pair("web", 1), fp(9): other}
	now := server("web", "www", 1, 2)
	card, after := mustEnroll(t, listOf(t, server("web", "deploy", 1, 2)), request(now), there.keys)
	if got, want := SavedKeys(card), (map[string]XferKeys{fp(1): {}, fp(2): {}}); !reflect.DeepEqual(got, want) {
		t.Errorf("MUTATION-EFFECT keys-account-change-keeps-old\nsaves %v, want %v", got, want)
	}
	there.save(card)
	if want := (store{fp(9): other}); !reflect.DeepEqual(there, want) {
		t.Errorf("left are %v, want %v", there, want)
	}
	there[fp(1)], there[fp(2)] = pair("web", 2), pair("web", 2)
	if _, _, _, differs, _ := Answer(after, there.keys, now); differs {
		t.Error("the new account's own keys differ")
	}
}

// A line that takes another account's keys saves them under that account's name,
// also for a host key that the account doesn't have. A third server with that
// host key stays settled: its keys are the same.
func TestEnrollLeavesAThirdServerSettled(t *testing.T) {
	t.Parallel()
	w, n := server("w", "deploy", 2, 3), server("n", "www", 1, 3, 4)
	l := listOf(t, server("r", "root", 1, 2), w)
	there := store{fp(1): pair("r", 1), fp(2): pair("w", 1), fp(3): pair("w", 1)}
	card, after := mustEnroll(t, l, request(n), there.keys)
	there.save(card)
	if got := there[fp(3)]; got != pair("r", 1) {
		t.Fatalf("n's card leaves %+v: the test proves nothing", got)
	}
	for _, e := range after.Entries {
		if _, _, _, differs, _ := Answer(after, there.keys, e); differs {
			t.Errorf("%s differs after the card for n", e.Name)
		}
		_, _, err := Enroll(after, request(e), there.keys, nil, nil)
		if msg := wantRefusal(t, err, ap.RefusalEnroll); !strings.Contains(msg, "exactly like this already") {
			t.Errorf("%s: %s", e.Name, msg)
		}
	}
	// A name that nobody on the list has still needs a check.
	there[fp(3)] = pair("staging", 1)
	if _, _, _, differs, _ := Answer(after, there.keys, w); !differs {
		t.Error("w is settled with keys under a third name")
	}
}
