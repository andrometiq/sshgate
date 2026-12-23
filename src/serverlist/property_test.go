package serverlist

import (
	"errors"
	"math/rand/v2"
	"reflect"
	"slices"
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
// the card, and an approval applies exactly what the card showed.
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
		// Once applied, the client learns that there is nothing left to do.
		there.save(card)
		onCard := func(name string) bool {
			return slices.ContainsFunc(card.Servers, func(s ap.EnrollServer) bool { return s.Name == name })
		}
		for _, line := range card.Servers {
			// Another account that isn't on the card can know only some of the
			// host keys. The next run asks for it.
			alone := !slices.ContainsFunc(line.Effect.SharesKeyWith, func(n string) bool { return !onCard(n) })
			listed, listedAs, taken, differs, details := Answer(after, there.keys, line.ServerEntry)
			if !listed || listedAs != "" || taken || details || (differs && alone) {
				t.Fatalf("%s after its approval: %v, %q, %v, %v, %v\nkeys %v", line.Name, listed, listedAs, taken, differs, details, there)
			}
		}
		l = after
	}
	atLeast(t, counts, rounds/50, "removed", "refused", "enrolled")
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
