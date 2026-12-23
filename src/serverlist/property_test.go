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

func randomStore(r *rand.Rand) store {
	s := store{}
	for range r.IntN(4) {
		s[fp(r.IntN(poolKeys))] = pair(pick(r, append(poolNames, poolStrange...)), r.IntN(2))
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
	l, there := randomList(r), randomStore(r)
	for i := range rounds {
		if i%20 == 0 {
			l, there = randomList(r), randomStore(r)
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
		// Once applied, the client learns that there is nothing left to do. The
		// exception can't come from real gates: one account brings the very keys
		// that another one has already, under the name of no server with that host
		// key.
		for _, line := range card.Servers {
			listed, listedAs, taken, differs, details := Answer(after, there.keys, line.ServerEntry)
			if differs && line.Effect.XferKeys == "" && slices.ContainsFunc(line.Fingerprints, func(f string) bool {
				k, ok := there[f]
				return ok && !slices.ContainsFunc(after.Entries, func(e ap.ServerEntry) bool {
					return strings.EqualFold(e.Name, k.Label) && slices.Contains(e.Fingerprints, f)
				}) &&
					slices.ContainsFunc(card.Servers, func(o ap.EnrollServer) bool { return o.BoxPub == k.BoxPub && o.IDPub == k.IDPub })
			}) {
				counts["brought keys of no known server"]++
				continue
			}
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
	atLeast(t, counts, rounds/50, "removed", "refused", "enrolled", "changed by its line", "claimed", "left to another account")
	atLeast(t, counts, rounds/200, "changed by another line, on the card", "changed by another line, not on the card", "split and not touched", "taken from another account")
	atLeast(t, counts, rounds/200, "other account, old keys dropped", "other account, brings its keys")
}

func pairOf(k XferKeys) XferKeys { k.Label = ""; return k }

// checkLineOrder: a card says and leaves the same in whatever order its lines
// come. Only this may differ: which of several lines that leave the same keys
// names a server that gets them, and whose name such keys are saved under.
func checkLineOrder(t *testing.T, r *rand.Rand, l List, req ap.EnrollServers, there store, card ap.EnrollServers, err error) {
	t.Helper()
	shuffled := req
	shuffled.Servers = slices.Clone(req.Servers)
	r.Shuffle(len(shuffled.Servers), func(i, j int) {
		shuffled.Servers[i], shuffled.Servers[j] = shuffled.Servers[j], shuffled.Servers[i]
	})
	other, _, errOther := Enroll(l, shuffled, there.keys, nil, nil)
	if (err == nil) != (errOther == nil) {
		// Two gates never have the same pair. If it is stored under two names, two
		// lines can take it from different servers, and the last one decides.
		names := map[XferKeys][]string{}
		for _, k := range there {
			names[pairOf(k)] = append(names[pairOf(k)], strings.ToLower(k.Label))
		}
		for _, of := range names {
			slices.Sort(of)
			if len(slices.Compact(of)) > 1 {
				return
			}
		}
		t.Fatalf("list %+v\nkeys %v\nrequest %s: %v\nin another order %s: %v", l, there, asJSON(t, req), err, asJSON(t, shuffled), errOther)
	}
	type says struct {
		Lines map[string]ap.EnrollEffect
		Named []string
		Then  store
	}
	of := func(card ap.EnrollServers) says {
		out := says{map[string]ap.EnrollEffect{}, nil, maps.Clone(there)}
		out.Then.save(card)
		for _, line := range card.Servers {
			e := *line.Effect
			out.Named = append(out.Named, e.XferServers...)
			if e.XferFrom != "" {
				out.Named = append(out.Named, line.Name)
				e.XferKeys, e.XferFrom, e.UsesBoxPub, e.UsesIDPub = "", "", "", ""
			}
			e.SharesKeyWith, e.LooksLike, e.XferServers = slices.Sorted(slices.Values(e.SharesKeyWith)), slices.Sorted(slices.Values(e.LooksLike)), nil
			out.Lines[line.Name] = e
		}
		for f, k := range out.Then {
			out.Then[f] = pairOf(k)
		}
		slices.Sort(out.Named)
		out.Named = slices.Compact(out.Named)
		return out
	}
	if a, b := of(card), of(other); !reflect.DeepEqual(a, b) {
		t.Fatalf("list %+v\nkeys %v\nthe card says %+v\nin another order %+v", l, there, a, b)
	}
}

// All accounts of a machine can be enrolled on one card, whatever the list and
// the store knew of its host keys, and a person who runs genkeys where the card
// says so finds the keys that it shows. A card for one account alone can show
// another's keys only if the signer doesn't know that account, and says as what
// they were registered. If that one is enrolled first, the keys are right.
func TestPropertyOneMachineCanBeEnrolled(t *testing.T) {
	t.Parallel()
	r, counts := rand.New(rand.NewPCG(7, 8)), map[string]int{}
	accounts := []string{"deploy", "root", "www"}
	for range rounds {
		// Account i is server-i, and its gate has pair i. Some servers had another
		// account when they were enrolled, whose gate has pair 10+i.
		n, keys := 1+r.IntN(len(accounts)), 1+r.IntN(3)
		machine, l, there := make([]ap.ServerEntry, n), List{On: true}, store{}
		gate := seq(n)
		for i := range machine {
			machine[i] = server("server-"+strconv.Itoa(i), accounts[i], seq(keys)...)
			if r.IntN(2) == 0 {
				known := machine[i]
				known.Fingerprints = known.Fingerprints[:1+r.IntN(keys)]
				if r.IntN(3) == 0 {
					known.Account = "old-" + accounts[i]
					gate[i] += 10
				}
				l = listAdd(l, known)
			}
		}
		for _, f := range machine[0].Fingerprints {
			if i := r.IntN(n + 1); i < n {
				there[f] = pair(machine[i].Name, gate[i])
			}
		}
		at := func(name string) int {
			return slices.IndexFunc(machine, func(e ap.ServerEntry) bool { return e.Name == name })
		}
		var check func(ap.EnrollServers) bool
		check = func(req ap.EnrollServers) bool {
			card, after, err := Enroll(l, req, there.keys, nil, nil)
			if err != nil {
				return strings.Contains(err.Error(), "exactly like this already")
			}
			for _, line := range card.Servers {
				e := line.Effect
				if e.XferOldAccount {
					counts["keys of an old account"]++
				}
				if !claims(line) || e.UsesBoxPub == pair("", at(line.Name)).BoxPub {
					continue
				}
				if e.XferLabel == "" || slices.Contains(names(after), e.XferLabel) {
					t.Fatalf("list %+v\nkeys %v\nthe card shows other keys for %s than its gate: %s", l, there, line.Name, asJSON(t, card))
				}
				counts["keys of an account that the signer doesn't know"]++
				first, next, err := Enroll(l, request(machine[at(e.XferLabel)]), there.keys, nil, nil)
				if err != nil || first.Servers[0].Effect.XferLabel != "" {
					t.Fatalf("list %+v\nkeys %v\n%s can't go first: %+v, %v", l, there, e.XferLabel, first, err)
				}
				there.save(first)
				l = next
				return check(req)
			}
			return true
		}
		if !check(request(machine...)) {
			t.Fatalf("list %+v\nkeys %v\nthe whole machine is refused", l, there)
		}
		one := r.IntN(n)
		switch {
		case !check(request(machine[one])):
			counts["one alone refused"]++
		case !check(withKeys(request(machine[one]), 0, one)):
			counts["one with its keys refused"]++
		default:
			counts["one alone"]++
		}
	}
	t.Logf("cases: %v", counts)
	atLeast(t, counts, rounds/2, "one alone")
	atLeast(t, counts, rounds/100, "keys of an account that the signer doesn't know", "keys of an old account")
}

func seq(n int) (out []int) {
	for i := range n {
		out = append(out, i)
	}
	return out
}

// checkXferKeys compares the transfer keys under every host key of the new list
// before and after a card.
//
//   - A pair changes only if the card names the server, and only named ones
//     change by another line than their own.
//   - A change for a server that was on the list needs a second look.
//   - No server ends with two pairs, unless it had them and the card doesn't
//     touch it.
//   - A person is asked to check a pair only on the account that it can belong
//     to, and one pair only on one account.
func checkXferKeys(t *testing.T, counts map[string]int, l, after List, card ap.EnrollServers, was, now store) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\nlist %+v\ncard %s\nkeys %v\nthen %v", append(args, l, asJSON(t, card), was, now)...)
	}
	for _, e := range after.Entries {
		var own *ap.EnrollEffect
		var others []ap.EnrollEffect
		for _, line := range card.Servers {
			if line.Name == e.Name {
				own = line.Effect
			} else if slices.Contains(line.Effect.XferServers, e.Name) {
				others = append(others, *line.Effect)
			}
		}
		changed, pairs := false, map[[2]string]bool{}
		for _, f := range e.Fingerprints {
			changed = changed || !was[f].samePair(now[f])
			pairs[[2]string{now[f].BoxPub, now[f].IDPub}] = true
		}
		byItself := own != nil && own.XferKeys != ""
		if changed && !byItself && len(others) == 0 {
			fail("the keys of %s change, and the card doesn't say so", e.Name)
		}
		if len(others) > 0 && (!changed || byItself) {
			fail("the card says that another line changes the keys of %s", e.Name)
		}
		listed := slices.ContainsFunc(l.Entries, func(o ap.ServerEntry) bool { return o.Name == e.Name })
		second := byItself && Suspicious(*own) || slices.ContainsFunc(others, Suspicious)
		if changed && listed && !second {
			fail("the keys of %s change without a second look", e.Name)
		}
		if len(pairs) > 1 && (changed || own != nil) {
			fail("%s ends with two pairs", e.Name)
		}
		switch {
		case len(pairs) > 1:
			counts["split and not touched"]++
		case changed && byItself:
			counts["changed by its line"]++
		case changed && own != nil:
			counts["changed by another line, on the card"]++
		case changed:
			counts["changed by another line, not on the card"]++
		}
	}

	names := func(e ap.ServerEntry, f, label string) bool {
		return slices.Contains(e.Fingerprints, f) && strings.EqualFold(e.Name, label)
	}
	claimed := map[string]string{}
	for _, line := range card.Servers {
		var owners []string // of the stored pair, by its labels
		for _, f := range line.Fingerprints {
			k, ok := was[f]
			if !ok {
				continue
			}
			for _, e := range after.Entries {
				if names(e, f, k.Label) {
					owners = append(owners, e.Name)
				}
			}
			// A renamed server's keys still have its old name.
			for _, o := range card.Servers {
				if before := o.Effect.Was; before != nil && !slices.Contains(owners, o.Name) {
					renamed := o.ServerEntry
					renamed.Name = before.Name
					if names(renamed, f, k.Label) {
						owners = append(owners, o.Name)
					}
				}
			}
		}
		mine := slices.Contains(owners, line.Name)
		if before := line.Effect.Was; before != nil && before.Account != line.Account && oracleShare(*before, line.ServerEntry) {
			// Its own name on a pair means the old account.
			old := line.Effect.XferOldAccount
			switch {
			case line.BoxPub != "":
				counts["other account, brings its keys"]++
			case old:
				counts["other account, old keys dropped"]++
			}
			if old && !mine {
				fail("the card says that the old account of %s had keys", line.Name)
			}
			// Unless a line brings keys for it, those are the card's.
			for _, f := range line.Fingerprints {
				if strings.EqualFold(was[f].Label, line.Name) && now[f].samePair(was[f]) && !broughtFor(card, line) {
					fail("%s keeps the keys of its old account", line.Name)
				}
			}
		} else if line.Effect.XferOldAccount {
			fail("%s has no old account", line.Name)
		}
		for _, f := range line.Fingerprints {
			if _, left := now[f]; left && line.Effect.XferKeys == ap.XferDrops {
				fail("%s still has keys under %s", line.Name, f)
			}
		}
		switch e := line.Effect; {
		case e.XferKeys == ap.XferUses && e.XferFrom == "":
			counts["claimed"]++
			if len(owners) > 0 && !mine {
				fail("%s claims the keys of %s", line.Name, owners)
			}
			for _, f := range line.Fingerprints {
				if other := claimed[f]; other != "" {
					fail("%s and %s claim the same keys", other, line.Name)
				}
				claimed[f] = line.Name
			}
		case e.XferKeys == ap.XferUses:
			counts["taken from another account"]++
			if !slices.Contains(owners, e.XferFrom) || mine {
				fail("%s takes keys from %s, but they belong to %s", line.Name, e.XferFrom, owners)
			}
		case e.XferKeys == "" && len(owners) > 0 && !mine:
			counts["left to another account"]++
		}
	}
	saves := SavedKeys(card)
	for f, k := range saves {
		if now[f] != k {
			fail("SavedKeys leaves %+v under %s", k, f)
		}
	}
	for f := range was {
		if _, saved := saves[f]; !saved && now[f] != was[f] {
			fail("SavedKeys leaves out %s", f)
		}
		dropped := slices.ContainsFunc(card.Servers, func(line ap.EnrollServer) bool {
			return line.Effect.XferKeys == ap.XferDrops && slices.Contains(line.Fingerprints, f)
		})
		if saves[f] == (XferKeys{}) && dropped != (now[f] == XferKeys{}) {
			fail("the keys under %s: dropped %v, left %+v", f, dropped, now[f])
		}
	}
}

// broughtFor reports whether a line of the card brings keys for a host key of
// this one.
func broughtFor(card ap.EnrollServers, line ap.EnrollServer) bool {
	return slices.ContainsFunc(card.Servers, func(o ap.EnrollServer) bool {
		return o.BoxPub != "" && oracleShare(o.ServerEntry, line.ServerEntry)
	})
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
