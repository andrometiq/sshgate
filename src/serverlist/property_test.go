package serverlist

import (
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// The pools are small, so that names, host keys and accounts collide often.
var (
	poolNames    = []string{"web-1", "WEB-1", "web1", "web-l", "db", "Db", "staging", "production", "front"}
	poolStrange  = []string{"", "web-1\n", "db;x", "db.", "\u212a", "staging production"}
	poolAccounts = []string{"deploy", "root", "Deploy"}
)

const (
	poolKeys = 7
	rounds   = 15000
)

func pick(r *rand.Rand, from []string) string { return from[r.IntN(len(from))] }

func randomEntry(r *rand.Rand) ap.ServerEntry {
	keys := make([]int, 1+r.IntN(3))
	for i := range keys {
		keys[i] = r.IntN(poolKeys)
	}
	slices.Sort(keys)
	e := server(pick(r, poolNames), pick(r, poolAccounts), slices.Compact(keys)...)
	e.ReadOnly = r.IntN(4) == 0
	e.Port = 22 + r.IntN(2)
	return e
}

// randomList adds random entries as long as the list stays valid.
func randomList(r *rand.Rand) List {
	l := List{On: r.IntN(4) != 0}
	for range r.IntN(8) {
		if next := listAdd(l, randomEntry(r)); next.Validate() == nil {
			l = next
		}
	}
	return l
}

func randomTargets(r *rand.Rand, l List) []Target {
	out := make([]Target, 1+r.IntN(3))
	for i := range out {
		t := Target{Step: i + 1, Name: pick(r, poolNames), Account: pick(r, poolAccounts), Fingerprint: fp(r.IntN(poolKeys))}
		// Half of the targets name a server as it is listed.
		if len(l.Entries) > 0 && r.IntN(2) == 0 {
			e := l.Entries[r.IntN(len(l.Entries))]
			t.Name, t.Account, t.Fingerprint = e.Name, e.Account, e.Fingerprints[r.IntN(len(e.Fingerprints))]
		}
		switch r.IntN(10) {
		case 0:
			t.Name = pick(r, poolStrange)
		case 1:
			t.Fingerprint = ""
		}
		t.ByFingerprint = r.IntN(3) == 0
		t.RemovesGate = r.IntN(6) == 0
		t.TransferKeys = !t.RemovesGate && r.IntN(4) == 0
		out[i] = t
	}
	return out
}

func randomRequest(r *rand.Rand, l List) ap.EnrollServers {
	var req ap.EnrollServers
	for range 1 + r.IntN(3) {
		e := randomEntry(r)
		// Often a listed server, with one thing changed.
		if len(l.Entries) > 0 && r.IntN(2) == 0 {
			was := e
			e = clone(l.Entries[r.IntN(len(l.Entries))])
			switch r.IntN(6) {
			case 0:
				e.Name = was.Name
			case 1:
				e.Account = was.Account
			case 2:
				e.Fingerprints = was.Fingerprints
			case 3:
				e.ReadOnly = !e.ReadOnly
			case 4:
				e.Port++
			}
		}
		line := ap.EnrollServer{ServerEntry: e}
		if !e.ReadOnly && r.IntN(4) == 0 {
			k := pair("", r.IntN(2))
			line.BoxPub, line.IDPub = k.BoxPub, k.IDPub
		}
		req.Servers = append(req.Servers, line)
	}
	req.TurnOn = r.IntN(3) == 0
	return req
}

// randomStore has some pairs of accounts and some without. Half of them belong
// to a server on the list.
func randomStore(r *rand.Rand, l List) store {
	s := store{}
	for range r.IntN(16) {
		slot, name := of(pick(r, poolAccounts), r.IntN(poolKeys)), pick(r, append(poolNames, poolStrange...))
		if len(l.Entries) > 0 && r.IntN(2) == 0 {
			e := l.Entries[r.IntN(len(l.Entries))]
			slot, name = XferSlot{e.Fingerprints[r.IntN(len(e.Fingerprints))], e.Account}, e.Name
		}
		if r.IntN(2) == 0 {
			slot.Account = ""
		}
		s[slot] = pair(name, r.IntN(2))
	}
	return s
}

// The oracles below say the rules again, in the plainest way, and share no code
// with the package but the types.

func oracleMatches(l List, t Target) (out []ap.ServerEntry) {
	for _, e := range l.Entries {
		for _, f := range e.Fingerprints {
			if f == t.Fingerprint && (t.ByFingerprint || e.Account == t.Account) {
				out = append(out, e)
			}
		}
	}
	return out
}

// oracleRefuses says why a target is refused, or "". The pools' names are ASCII
// or belong to no entry, so EqualFold only has to be kept from the Kelvin sign,
// which it equates with k.
func oracleRefuses(l List, t Target) string {
	matching := oracleMatches(l, t)
	if t.TransferKeys && !slices.ContainsFunc(matching, func(e ap.ServerEntry) bool { return e.Account == t.Account }) {
		matching = nil
	}
	isMatch := func(e ap.ServerEntry) bool {
		return slices.ContainsFunc(matching, func(m ap.ServerEntry) bool { return m.Name == e.Name })
	}
	for _, e := range l.Entries {
		if t.Name != "\u212a" && strings.EqualFold(e.Name, t.Name) && !isMatch(e) {
			return ap.RefusalNameMismatch
		}
	}
	if len(matching) == 0 && !t.RemovesGate {
		return ap.RefusalNotEnrolled
	}
	return ""
}

func oracleShown(l List, targets []Target) []string {
	var out []string
	for _, t := range targets {
		for _, e := range oracleMatches(l, t) {
			writes := "writes"
			if e.ReadOnly {
				writes = "reads"
			}
			out = append(out, strings.Join(append([]string{e.Name, e.Account, writes}, e.Fingerprints...), " "))
		}
		out = append(out, "next target")
	}
	return out
}

func snapshot(l List) List {
	out := List{On: l.On}
	for _, e := range l.Entries {
		out.Entries = append(out.Entries, clone(e))
	}
	return out
}

func atLeast(t *testing.T, counts map[string]int, least int, keys ...string) {
	t.Helper()
	t.Logf("cases: %v", counts)
	for _, k := range keys {
		if counts[k] < least {
			t.Errorf("only %d cases of %q: the test proves too little", counts[k], k)
		}
	}
}

// Whatever Lookup allows names every entry that the signature is good for, and
// a name that differs from all of them; everything else is refused.
func TestPropertyLookupNamesEveryMatch(t *testing.T) {
	t.Parallel()
	r, counts := rand.New(rand.NewPCG(1, 2)), map[string]int{}
	for range rounds {
		l := randomList(r)
		targets := randomTargets(r, l)
		check, err := Lookup(l, targets)
		if !l.On {
			counts["off"]++
			if check != nil || err != nil {
				t.Fatalf("rule off: %+v, %v", check, err)
			}
			continue
		}
		want := ""
		for _, target := range targets {
			switch why := oracleRefuses(l, target); {
			case why == "":
			case want != ap.RefusalNameMismatch:
				want = why
			}
		}
		if want != "" {
			counts[want]++
			var refusal *ap.Refusal
			if check != nil || !errors.As(err, &refusal) || refusal.Name != want {
				t.Fatalf("list %+v\ntargets %+v\ngot %+v, %v; want %s", l, targets, check, err, want)
			}
			for _, target := range targets {
				if oracleRefuses(l, target) != "" && ap.ValidServerName(target.Name) && !strings.Contains(refusal.Text, target.Name) {
					t.Fatalf("%q does not name %s", refusal.Text, target.Name)
				}
			}
			continue
		}
		if err != nil || len(check.Targets) != len(targets) {
			t.Fatalf("list %+v\ntargets %+v\ngot %+v, %v", l, targets, check, err)
		}
		for i, target := range targets {
			var names []string
			readOnly, known := false, false
			for _, e := range oracleMatches(l, target) {
				names = append(names, e.Name)
				readOnly = readOnly || e.ReadOnly
				known = known || strings.EqualFold(e.Name, target.Name)
			}
			got := check.Targets[i]
			if !slices.Equal(got.Names, names) || got.ReadOnly != readOnly || got.Step != target.Step {
				t.Fatalf("list %+v\ntarget %+v\ngot %+v, want names %q", l, target, got, names)
			}
			if (got.CalledAs != "") != (!known && target.Name != "") {
				t.Fatalf("target %+v, names %q: called as %q", target, names, got.CalledAs)
			}
			switch {
			case len(names) == 0:
				counts["removal"]++
				if !target.RemovesGate {
					t.Fatalf("list %+v\ntarget %+v allowed without a name", l, target)
				}
			case len(names) > 1:
				counts["several names"]++
			case got.CalledAs != "":
				counts["called as"]++
			}
		}
		counts["allowed"]++
	}
	atLeast(t, counts, rounds/100, "off", ap.RefusalNameMismatch, ap.RefusalNotEnrolled, "removal", "several names", "called as", "allowed")
}

// After any accepted change the list is valid, every entry that is gone was on
// the card, and an approval applies exactly what the card showed. For the
// transfer keys see checkXferKeys.
func TestPropertyListStaysValid(t *testing.T) {
	t.Parallel()
	r, counts := rand.New(rand.NewPCG(3, 4)), map[string]int{}
	l := randomList(r)
	there := randomStore(r, l)
	for i := range rounds {
		if i%4 == 0 {
			l = randomList(r)
			there = randomStore(r, l)
		}
		before := snapshot(l)
		if r.IntN(4) == 0 {
			name := pick(r, poolNames)
			after, found := Remove(l, name)
			lost := slices.ContainsFunc(l.Entries, func(e ap.ServerEntry) bool { return strings.EqualFold(e.Name, name) })
			if err := after.Validate(); err != nil || found != lost || after.On != l.On ||
				slices.ContainsFunc(after.Entries, func(e ap.ServerEntry) bool { return strings.EqualFold(e.Name, name) }) ||
				(found && len(after.Entries) != len(l.Entries)-1) || !reflect.DeepEqual(l, before) {
				t.Fatalf("Remove(%s) of %+v = %+v, %v (%v)", name, l, after, found, err)
			}
			counts["removed"]++
			l = after
			continue
		}

		req := randomRequest(r, l)
		card, after, err := Enroll(l, req, there.keys, nil, nil)
		if !reflect.DeepEqual(l, before) {
			t.Fatalf("Enroll changed the list it was given: %+v, was %+v", l, before)
		}
		checkLineOrder(t, r, l, req, there, card, err)
		if err != nil {
			wantRefusal(t, err, ap.RefusalEnroll)
			counts["refused"]++
			continue
		}
		counts["enrolled"]++
		if err := after.Validate(); err != nil {
			t.Fatalf("list %+v\nrequest %+v\nleaves %+v: %v", l, req, after, err)
		}
		if after.On != (l.On || req.TurnOn) || len(card.Servers) != len(req.Servers) {
			t.Fatalf("list on %v, turn on %v: %+v", l.On, req.TurnOn, after)
		}

		// The new list is the old one without what the card replaces, plus its lines.
		want := map[string]ap.ServerEntry{}
		for _, e := range l.Entries {
			want[strings.ToLower(e.Name)] = e
		}
		for _, line := range card.Servers {
			if was := line.Effect.Was; was != nil {
				if !reflect.DeepEqual(want[strings.ToLower(was.Name)], *was) {
					t.Fatalf("%s: was %+v is not on the list", line.Name, *was)
				}
				delete(want, strings.ToLower(was.Name))
			} else if e, known := want[strings.ToLower(line.Name)]; known != (line.Effect.Changes[0] == ap.ChangeSame) || (known && !reflect.DeepEqual(e, line.ServerEntry)) {
				t.Fatalf("%s: %+v hides the entry %+v", line.Name, line.Effect, e)
			}
		}
		for _, line := range card.Servers {
			want[strings.ToLower(line.Name)] = line.ServerEntry
		}
		if len(want) != len(after.Entries) {
			t.Fatalf("list %+v\ncard %+v\nleaves %+v", l, card, after)
		}
		for _, e := range after.Entries {
			if !reflect.DeepEqual(want[strings.ToLower(e.Name)], e) {
				t.Fatalf("%s is on the list as %+v, want %+v", e.Name, e, want[strings.ToLower(e.Name)])
			}
		}

		// A known name that goes to a server with none of its host keys, and a
		// host key under two accounts, are never left out.
		for i, line := range card.Servers {
			for _, e := range l.Entries {
				if strings.EqualFold(e.Name, line.Name) && !oracleShare(e, line.ServerEntry) && !slices.Contains(line.Effect.Changes, ap.ChangeHostKey) {
					t.Fatalf("%s: %+v doesn't say that the host key is another one", line.Name, line.Effect)
				}
			}
			for _, e := range after.Entries {
				shares := e.Account != line.Account && oracleShare(e, line.ServerEntry)
				if shares && !slices.Contains(line.Effect.SharesKeyWith, e.Name) {
					t.Fatalf("line %d, %s: %+v doesn't say that it shares a key with %s", i, line.Name, line.Effect, e.Name)
				}
			}
		}

		// Worked out again on the card itself, it is the same.
		again, afterAgain, err := Enroll(l, card, there.keys, nil, nil)
		if err != nil || !SameEffect(card, again) || !reflect.DeepEqual(after, afterAgain) {
			t.Fatalf("list %+v\ncard %+v\nagain %+v, %v", l, card, again, err)
		}
		was := maps.Clone(there)
		there.save(card)
		checkXferKeys(t, counts, l, after, card, was, there)
		// Once applied, the client learns that there is nothing left to do.
		for _, line := range card.Servers {
			listed, listedAs, taken, differs, details := Answer(after, there.keys, line.ServerEntry)
			if !listed || listedAs != "" || taken || details || differs {
				t.Fatalf("%s after its approval: %v, %q, %v, %v, %v\nlist %+v\ncard %s\nkeys %v\nthen %v", line.Name, listed, listedAs, taken, differs, details, l, asJSON(t, card), was, there)
			}
		}
		// Nor does a card that changes no entry make work for the servers that were
		// on the list.
		if !slices.ContainsFunc(card.Servers, func(line ap.EnrollServer) bool { return line.Effect.Was != nil }) {
			for _, e := range l.Entries {
				_, _, _, before, _ := Answer(l, was.keys, e)
				if _, _, _, differs, _ := Answer(after, there.keys, e); differs && !before {
					t.Fatalf("%s differs since a card that only adds servers\nlist %+v\ncard %s\nkeys %v\nthen %v", e.Name, l, asJSON(t, card), was, there)
				}
			}
		}
		l = after
	}
	atLeast(t, counts, rounds/50, "removed", "refused", "enrolled", ap.XferAdds, ap.XferReplaces, ap.XferUses, "settled", "forgets")
	atLeast(t, counts, rounds/200, ap.XferDrops, "forgets another account's", "only a hint")
}

// checkLineOrder: a card says and leaves the same in whatever order its lines
// come.
func checkLineOrder(t *testing.T, r *rand.Rand, l List, req ap.EnrollServers, there store, card ap.EnrollServers, err error) {
	t.Helper()
	shuffled := req
	shuffled.Servers = slices.Clone(req.Servers)
	r.Shuffle(len(shuffled.Servers), func(i, j int) {
		shuffled.Servers[i], shuffled.Servers[j] = shuffled.Servers[j], shuffled.Servers[i]
	})
	other, _, errOther := Enroll(l, shuffled, there.keys, nil, nil)
	if (err == nil) != (errOther == nil) {
		t.Fatalf("list %+v\nkeys %v\nrequest %s: %v\nin another order %s: %v", l, there, asJSON(t, req), err, asJSON(t, shuffled), errOther)
	}
	type says struct {
		Lines map[string]ap.EnrollEffect
		Then  store
	}
	then := func(card ap.EnrollServers) says {
		out := says{map[string]ap.EnrollEffect{}, maps.Clone(there)}
		out.Then.save(card)
		for _, line := range card.Servers {
			e := *line.Effect
			e.SharesKeyWith, e.LooksLike = slices.Sorted(slices.Values(e.SharesKeyWith)), slices.Sorted(slices.Values(e.LooksLike))
			out.Lines[line.Name] = e
		}
		return out
	}
	if a, b := then(card), then(other); !reflect.DeepEqual(a, b) {
		t.Fatalf("list %+v\nkeys %v\nthe card says %+v\nin another order %+v", l, there, a, b)
	}
}

// All accounts of a machine can be enrolled on one card, or in any order one
// after the other, whatever the list and the store knew of its host keys. Both
// ways end with the same list and the same pair for each account.
func TestPropertyOneMachineCanBeEnrolled(t *testing.T) {
	t.Parallel()
	r, counts := rand.New(rand.NewPCG(7, 8)), map[string]int{}
	accounts := []string{"deploy", "root", "www"}
	for range rounds {
		n, keys := 1+r.IntN(len(accounts)), 1+r.IntN(3)
		machine, l, there := make([]ap.ServerEntry, n), List{On: true}, store{}
		for i := range machine {
			machine[i] = server("server-"+strconv.Itoa(i), accounts[i], seq(keys)...)
			if r.IntN(2) == 0 {
				known := machine[i]
				known.Fingerprints = known.Fingerprints[:1+r.IntN(keys)]
				if r.IntN(3) == 0 {
					known.Account = "old-" + accounts[i]
				}
				l = listAdd(l, known)
			}
		}
		for _, f := range machine[0].Fingerprints {
			if r.IntN(3) > 0 {
				there[XferSlot{f, ""}] = pair("server-"+strconv.Itoa(r.IntN(len(accounts))), r.IntN(2))
			}
			for _, e := range machine {
				if r.IntN(4) == 0 {
					there[XferSlot{f, e.Account}] = pair(e.Name, r.IntN(2))
				}
			}
		}
		enroll := func(l List, there store, lines ...ap.ServerEntry) (List, store) {
			card, after, err := Enroll(l, request(lines...), there.keys, nil, nil)
			if err != nil {
				if !strings.Contains(err.Error(), "exactly like this already") {
					t.Fatalf("list %+v\nkeys %v\n%+v: %v", l, there, lines, err)
				}
				counts["nothing to do"]++
				return l, there
			}
			there = maps.Clone(there)
			there.save(card)
			return after, there
		}
		own := func(s store) store {
			s = maps.Clone(s)
			maps.DeleteFunc(s, func(slot XferSlot, _ XferKeys) bool { return slot.Account == "" })
			return s
		}
		together, keysTogether := enroll(l, there, machine...)
		one, keysOne := l, there
		for _, i := range r.Perm(n) {
			one, keysOne = enroll(one, keysOne, machine[i])
		}
		if !reflect.DeepEqual(together, one) || !reflect.DeepEqual(own(keysTogether), own(keysOne)) {
			t.Fatalf("list %+v\nkeys %v\ntogether %+v, %v\none by one %+v, %v", l, there, together, keysTogether, one, keysOne)
		}
		if len(own(keysOne)) > 0 {
			counts["with keys"]++
		}
	}
	atLeast(t, counts, rounds/50, "nothing to do", "with keys")
}

// An honest person works through the servers of some machines with the three
// commands that there are, and denies each card whose transfer keys aren't
// those that the gate prints. Whatever the signer had before, every server gets
// onto the list, and one xfer-rotate gives it the pair of its gate.
//
// Two texts ask for something else and are left out: two servers that the list
// has under each other's names, and one that it has twice.
func TestPropertyNobodyGetsStuck(t *testing.T) {
	t.Parallel()
	r, counts := rand.New(rand.NewPCG(9, 10)), map[string]int{}
	type login struct {
		entry ap.ServerEntry // as the server is now
		known int            // the host key that the laptop has
		gate  int            // the pair that the gate prints
	}
	for range rounds {
		l := randomList(r)
		there := randomStore(r, l)
		l.On = r.IntN(2) == 0
		// Two machines, each with some host keys and up to two accounts.
		var logins []*login
		pairs := 10
		newPair := func() int { pairs++; return pairs }
		for m, all := range [][]int{{0, 1, 2}, {3, 4}} {
			for i, account := range poolAccounts[:1+r.IntN(2)] {
				names := []string{"web-1", "db", "production", "front"}
				logins = append(logins, &login{server(names[2*m+i], account, all...), all[r.IntN(len(all))], newPair()})
			}
		}
		stuck := func(format string, args ...any) {
			t.Helper()
			t.Fatalf(format+"\nlist %+v\nkeys %v", append(args, l, there)...)
		}
		// card enrolls one server. keys says that the line has those of the gate. It
		// returns false if the text asks for something else.
		var card func(s *login, keys bool) bool
		rotate := func(s *login) bool {
			// The client asks the lookup before it changes the keys of the gate.
			s.gate = newPair()
			k := pair("", s.gate)
			got, err := Register(l, ap.RegisterTransferKey{HostFingerprint: fp(s.known), Account: s.entry.Account, Label: s.entry.Name, BoxPub: k.BoxPub, IDPub: k.IDPub}, there.keys, false)
			if err != nil {
				counts["rotate with a card"]++
				return card(s, true)
			}
			counts["rotate"]++
			for slot, k := range got.Saved() {
				if there[slot] = k; k == (XferKeys{}) {
					delete(there, slot)
				}
			}
			return true
		}
		card = func(s *login, keys bool) bool {
			req := request(s.entry)
			if keys {
				req = withKeys(req, 0, s.gate)
			}
			req.TurnOn = r.IntN(2) == 0
			got, after, err := Enroll(l, req, there.keys, nil, nil)
			switch {
			case err == nil:
			case strings.Contains(err.Error(), "exactly like this already"):
				return true
			case strings.Contains(err.Error(), "Rename one of them") || strings.Contains(err.Error(), "Remove one of them first"):
				counts["asks for something else"]++
				return false
			default:
				stuck("%s: %v", s.entry.Name, err)
			}
			if e := got.Servers[0].Effect; e.XferKeys == ap.XferUses && e.UsesBoxPub != pair("", s.gate).BoxPub {
				counts["denied"]++ // the card says: tap Deny and run xfer-rotate
				return rotate(s) && card(s, false)
			}
			there.save(got)
			l = after
			return true
		}
		enrolled := func(s *login) bool {
			listed, _, _, differs, _ := Answer(l, there.keys, s.entry)
			return listed && !differs
		}
		done := true
		for _, i := range r.Perm(len(logins)) {
			if r.IntN(3) == 0 {
				done = done && rotate(logins[i])
			}
			done = done && card(logins[i], false)
			if !done {
				break
			}
		}
		if !done {
			continue
		}
		for _, s := range logins {
			if !enrolled(s) {
				stuck("%s is not on the list", s.entry.Name)
			}
		}
		for _, i := range r.Perm(len(logins)) {
			if !rotate(logins[i]) {
				stuck("%s can't rotate", logins[i].entry.Name)
			}
		}
		for _, s := range logins {
			for _, f := range s.entry.Fingerprints {
				if k, _ := there.keys(f, s.entry.Account); !k.samePair(pair("", s.gate)) {
					stuck("%s has %v, its gate prints %d", s.entry.Name, k, s.gate)
				}
			}
		}
		counts["all done"]++
	}
	atLeast(t, counts, rounds/10, "all done", "rotate")
	atLeast(t, counts, rounds/100, "denied", "rotate with a card", "asks for something else")
}

func seq(n int) (out []int) {
	for i := range n {
		out = append(out, i)
	}
	return out
}

// checkXferKeys compares the transfer keys before and after a card.
//
//   - Each line's server ends with one pair under all its host keys, or with
//     none. One that is read-only keeps what it had.
//   - No other pair changes, except those without an account that are this
//     server's, or that of the entry which the line replaces with another
//     account.
//   - The card names each pair that goes, and other keys for a server that was
//     on the list need a second look.
func checkXferKeys(t *testing.T, counts map[string]int, l, after List, card ap.EnrollServers, was, now store) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\nlist %+v\ncard %s\nkeys %v\nthen %v", append(args, l, asJSON(t, card), was, now)...)
	}
	mayChange := map[XferSlot]bool{}
	for _, line := range card.Servers {
		e := line.Effect
		// Without a "was" nothing in the entry changes, or there is none.
		replaced := e.Was
		if e.Changes[0] == ap.ChangeSame {
			replaced = &line.ServerEntry
		}
		first := now[XferSlot{line.Fingerprints[0], line.Account}]
		var covered, gone []XferKeys
		for _, f := range line.Fingerprints {
			own, without := XferSlot{f, line.Account}, XferSlot{f, ""}
			if line.ReadOnly {
				if e.XferKeys != "" || e.XferForgets != nil || e.XferUnused != "" {
					fail("%s is read-only, and the card has %+v", line.Name, e)
				}
				continue
			}
			if !now[own].samePair(first) {
				fail("%s ends with two pairs", line.Name)
			}
			mayChange[own] = e.XferKeys != ""
			label := was[without].Label
			ofListed := slices.ContainsFunc(l.Entries, func(o ap.ServerEntry) bool {
				return slices.Contains(o.Fingerprints, f) && strings.EqualFold(o.Name, label)
			})
			mine := !ofListed && strings.EqualFold(label, line.Name)
			ofReplaced := ofListed && replaced != nil && strings.EqualFold(replaced.Name, label)
			if _, there := was[without]; there && (mine || ofReplaced) {
				mayChange[without] = true
				if ofReplaced && replaced.Account != line.Account {
					counts["forgets another account's"]++
				}
				if _, left := now[without]; left {
					fail("%s leaves the earlier pair under %s", line.Name, f)
				}
				gone = append(gone, was[without])
				counts["forgets"]++
			}
			if k, there := was[own]; there {
				covered = append(covered, k)
			}
		}
		if line.ReadOnly {
			continue
		}
		counts[e.XferKeys]++
		if e.XferKeys == "" && len(covered) > 0 {
			counts["settled"]++
		}
		if e.XferUnused != "" {
			counts["only a hint"]++
			if _, has := now[XferSlot{line.Fingerprints[0], line.Account}]; has {
				fail("%s has transfer keys, and the card says that it gets none", line.Name)
			}
		}
		listed := e.Changes[0] != ap.ChangeNew
		if e.XferKeys != "" && listed && !Suspicious(*e) {
			fail("the keys of %s change without a second look", line.Name)
		}
		// What the line's own text on its keys is about: the ones it has, or those
		// registered earlier if it has none.
		changes := slices.ContainsFunc(covered, func(k XferKeys) bool { return !k.samePair(first) })
		if changes && e.XferKeys != ap.XferReplaces && e.XferKeys != ap.XferDrops {
			fail("own keys of %s go, and the card doesn't say so", line.Name)
		}
		for _, k := range gone {
			if !k.samePair(first) && e.XferForgetsLabel == "" && (e.XferKeys != ap.XferReplaces && e.XferKeys != ap.XferDrops || len(covered) > 0) &&
				!slices.ContainsFunc(covered, k.samePair) {
				fail("the earlier keys of %s go, and the card doesn't say so", line.Name)
			}
		}
	}
	for _, slots := range []store{was, now} {
		for slot := range slots {
			if was[slot] != now[slot] && !mayChange[slot] {
				fail("the keys of %v change", slot)
			}
		}
	}
	saves := SavedKeys(card)
	for slot := range mayChange {
		if k, saved := saves[slot]; saved && now[slot] != k || !saved && now[slot] != was[slot] {
			fail("SavedKeys says %v for %v", saves[slot], slot)
		}
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func oracleShare(a, b ap.ServerEntry) bool {
	for _, x := range a.Fingerprints {
		for _, y := range b.Fingerprints {
			if x == y {
				return true
			}
		}
	}
	return false
}

// An approval ends exactly when the entries it was shown for changed in name,
// account, read_only or host keys, or when the client's name for one of them
// has become another server's.
func TestPropertyHoldsUntilAMatchChanges(t *testing.T) {
	t.Parallel()
	r, counts := rand.New(rand.NewPCG(5, 6)), map[string]int{}
	for range rounds {
		l := randomList(r)
		targets := randomTargets(r, l)
		check, err := Lookup(l, targets)
		if err != nil {
			continue
		}
		after := snapshot(l)
		switch r.IntN(6) {
		case 0:
			after, _ = Remove(l, pick(r, poolNames))
		case 1:
			after.On = !l.On
		case 2:
			e := randomEntry(r)
			e.Name = targets[0].Name
			if _, next, err := Enroll(l, request(e), nil, nil, nil); err == nil {
				after = next
			}
		default:
			if _, next, err := Enroll(l, randomRequest(r, l), nil, nil, nil); err == nil {
				after = next
			}
		}

		changed := !slices.Equal(oracleShown(l, targets), oracleShown(after, targets))
		taken := slices.ContainsFunc(targets, func(t Target) bool { return oracleRefuses(after, t) == ap.RefusalNameMismatch })
		var want bool
		switch {
		case !l.On && !after.On:
			want = true
			counts["off, holds"]++
		case l.On != after.On:
			counts["switched"]++
		case changed:
			counts["changed"]++
		case taken:
			counts["name taken"]++
		default:
			want = true
			counts["holds"]++
			if !reflect.DeepEqual(l, after) {
				counts["holds on another list"]++
			}
		}
		if err := Holds(after, check, targets); (err == nil) != want {
			t.Fatalf("list %+v\nafter %+v\ntargets %+v\nHolds = %v, want %v", l, after, targets, err, want)
		} else if err != nil {
			wantRefusal(t, err, ap.RefusalListChanged)
		}
	}
	atLeast(t, counts, 50, "off, holds", "switched", "changed", "name taken", "holds", "holds on another list")
}
