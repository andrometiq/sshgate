package serverlist

import (
	"bytes"
	"fmt"
	"slices"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// XferKeys are the transfer keys that the signer keeps for one host key.
type XferKeys struct{ Label, BoxPub, IDPub string }

func (k XferKeys) samePair(o XferKeys) bool { return k.BoxPub == o.BoxPub && k.IDPub == o.IDPub }

// Keys looks up the transfer keys of a host key. A nil Keys means that this
// signer keeps none.
type Keys func(fingerprint string) (XferKeys, bool)

// OpenRecord is a request or a live grant that a change of the list can end.
type OpenRecord struct {
	Grant   bool
	Check   *ap.ServerCheck
	Targets []Target
}

// Enroll works out what an enrollment changes. card is req with every field of
// the signer filled in, after is the list that an approval leaves. It reads only
// what the client sets in req, so at the tap it runs on the card itself.
// recent holds the targets of approved requests, newest first. What stops
// working and what ends are hints for the reader.
func Enroll(l List, req ap.EnrollServers, keys Keys, recent []Target, open []OpenRecord) (card ap.EnrollServers, after List, err error) {
	card, replaced, refusal := place(l, req, keys)
	if refusal != nil {
		return ap.EnrollServers{}, List{}, refusal
	}

	after = List{On: l.On || req.TurnOn}
	for i, e := range l.Entries {
		if !slices.Contains(replaced, i) {
			after.Entries = append(after.Entries, clone(e))
		}
	}
	for _, line := range card.Servers {
		after.Entries = append(after.Entries, clone(line.ServerEntry))
	}
	sortByName(after.Entries)
	if len(after.Entries) > MaxEntries {
		return ap.EnrollServers{}, List{}, refuseEnroll("the signer's list can't hold more than %d servers. Remove some first.", MaxEntries)
	}
	if after.Validate() != nil {
		// Only a list that was not valid before gets here.
		return ap.EnrollServers{}, List{}, ap.RefuseListUnusable()
	}

	changes := !l.On && req.TurnOn
	for i := range card.Servers {
		line := &card.Servers[i]
		line.Effect = effect(l, after, card.Servers, i, replaced[i], keys)
		changes = changes || line.Effect.XferKeys != "" || line.Effect.Changes[0] != ap.ChangeSame
	}
	if !changes {
		return ap.EnrollServers{}, List{}, refuseLines(card.Servers, func(names, are string) string {
			return names + are + " on the signer's list exactly like this already. There is nothing to approve."
		})
	}
	if refusal := oneResultPerKey(card.Servers, keys); refusal != nil {
		return ap.EnrollServers{}, List{}, refusal
	}

	switch {
	case l.On:
		card.Checks = ap.ChecksOn
	case req.TurnOn:
		card.Checks = ap.ChecksTurnsOn
		card.StopsWorking, card.StopsMore, card.Misnamed, card.MisnamedMore = stops(after, recent)
	default:
		card.Checks = ap.ChecksStaysOff
	}
	card.EndsGrants, card.EndsRequests, card.EndsNames, card.EndsMore = ends(l, after, open)
	return card, after, nil
}

// place checks the lines and finds the entry that each one replaces: its index
// on the list, or -1. No two lines and no two entries claim one server.
func place(l List, req ap.EnrollServers, keys Keys) (card ap.EnrollServers, replaced []int, refusal *ap.Refusal) {
	if n := len(req.Servers); n < 1 || n > ap.MaxEnrollServers {
		return card, nil, refuseEnroll("a card holds 1 to %d servers.", ap.MaxEnrollServers)
	}
	card.TurnOn = req.TurnOn
	for i, in := range req.Servers {
		if in.Validate() != nil {
			return card, nil, refuseEnroll("line %d is not a valid server.", i+1)
		}
		if keys == nil && in.BoxPub != "" {
			return card, nil, refuseEnroll("%s comes with transfer keys, and this signer keeps none. Enroll it without them.", in.Name)
		}
		card.Servers = append(card.Servers, ap.EnrollServer{ServerEntry: clone(in.ServerEntry), BoxPub: in.BoxPub, IDPub: in.IDPub})
	}
	for i, a := range card.Servers {
		for _, b := range card.Servers[:i] {
			if sameName(a.Name, b.Name) {
				return card, nil, refuseEnroll("%s is the name of two lines. Each server needs its own name.", b.Name)
			}
			if a.Account == b.Account && shareKey(a.ServerEntry, b.ServerEntry) {
				return card, nil, refuseEnroll("%s, %s have the same host key and account. Give one its own host keys, or enroll only one.", b.Name, a.Name)
			}
		}
	}
	for i := range card.Servers {
		line := &card.Servers[i]
		byKey, byName := find(l, line.ServerEntry)
		if len(byKey) > 1 {
			return card, nil, refuseEnroll("%s has host keys of two servers on the signer's list, %s and %s. Remove one of them first.",
				line.Name, l.Entries[byKey[0]].Name, l.Entries[byKey[1]].Name)
		}
		old := byName
		if len(byKey) == 1 {
			old = byKey[0]
			if byName >= 0 && byName != old {
				return card, nil, refuseEnroll("%s is on the signer's list as %s, and %s is another server there. Rename one of them.",
					line.Name, l.Entries[old].Name, l.Entries[byName].Name)
			}
		}
		if other := slices.Index(replaced, old); old >= 0 && other >= 0 {
			return card, nil, refuseEnroll("%s, %s change the same server on the signer's list. Enroll only one.", card.Servers[other].Name, line.Name)
		}
		if byName >= 0 {
			// A name is kept as it was enrolled, so another case is no change.
			line.Name = l.Entries[byName].Name
		}
		replaced = append(replaced, old)
	}
	return card, replaced, nil
}

// find returns the entries that share a host key and the account with e, and
// the one with its name, or -1.
func find(l List, e ap.ServerEntry) (byKey []int, byName int) {
	byName = -1
	for i, old := range l.Entries {
		if old.Account == e.Account && shareKey(old, e) {
			byKey = append(byKey, i)
		}
		if sameName(old.Name, e.Name) {
			byName = i
		}
	}
	return byKey, byName
}

// effect describes line i, which replaces entry old of l, or none (-1).
func effect(l, after List, lines []ap.EnrollServer, i, old int, keys Keys) *ap.EnrollEffect {
	line := lines[i]
	var e ap.EnrollEffect
	listed := false
	if old < 0 {
		e.Changes = []string{ap.ChangeNew}
	} else {
		was := clone(l.Entries[old])
		listed = was.Account == line.Account && shareKey(was, line.ServerEntry)
		if e.Changes = changes(was, line.ServerEntry); len(e.Changes) == 0 {
			e.Changes = []string{ap.ChangeSame}
		} else {
			e.Was = &was
		}
	}
	compare := func(o ap.ServerEntry) {
		if o.Account != line.Account && shareKey(o, line.ServerEntry) {
			e.SharesKeyWith = addName(e.SharesKeyWith, o.Name)
		}
		if looksLike(o.Name, line.Name) {
			e.LooksLike = addName(e.LooksLike, o.Name)
		}
	}
	for j, o := range l.Entries {
		if j != old {
			compare(o)
		}
	}
	for j, o := range lines {
		if j != i {
			compare(o.ServerEntry)
		}
	}
	xferEffect(&e, after, line, listed, keys)
	return &e
}

// changes lists the differences between an entry and its replacement, in the
// order of the constants.
func changes(was, now ap.ServerEntry) []string {
	var out []string
	add := func(differs bool, change string) {
		if differs {
			out = append(out, change)
		}
	}
	kept := shareKey(was, now)
	add(!kept, ap.ChangeHostKey)
	add(!sameName(was.Name, now.Name), ap.ChangeRenamed)
	add(kept && !slices.Equal(was.Fingerprints, now.Fingerprints), ap.ChangeHostKeys)
	add(was.Account != now.Account, ap.ChangeAccount)
	add(was.ReadOnly && !now.ReadOnly, ap.ChangeNowWrites)
	add(!was.ReadOnly && now.ReadOnly, ap.ChangeNowReadOnly)
	add(was.Host != now.Host || was.Port != now.Port, ap.ChangeAddress)
	return out
}

// xferEffect says what an approval does to the transfer keys of line. All host
// keys of a server must hold the same keys, under a name that l has for them:
// else a second host key could carry somebody else's keys, or old ones. listed
// says that the line's server was on the list before.
func xferEffect(e *ap.EnrollEffect, l List, line ap.EnrollServer, listed bool, keys Keys) {
	if keys == nil {
		return
	}
	var found []XferKeys
	settled := listed // every host key has keys, under the name of an entry that has it
	for _, fp := range line.Fingerprints {
		k, ok := keys(fp)
		if ok {
			found = append(found, k)
		}
		settled = settled && ok && hasName(matches(l, Target{Fingerprint: fp, ByFingerprint: true}), k.Label)
	}
	differs := func(pair XferKeys) bool {
		return slices.ContainsFunc(found, func(k XferKeys) bool { return !k.samePair(pair) })
	}
	switch {
	case line.BoxPub != "":
		e.XferKeys = ap.XferAdds
		if differs(XferKeys{BoxPub: line.BoxPub, IDPub: line.IDPub}) {
			e.XferKeys = ap.XferReplaces
		}
	case len(found) == 0:
	case differs(found[0]):
		e.XferKeys = ap.XferDrops
	case !settled:
		e.XferKeys, e.UsesBoxPub, e.UsesIDPub = ap.XferUses, found[0].BoxPub, found[0].IDPub
		for _, k := range found {
			if !sameName(k.Label, line.Name) {
				// An empty label must not read as the line's own name.
				if e.XferLabel = ap.CalledAs(k.Label); e.XferLabel == "" {
					e.XferLabel = "?"
				}
				break
			}
		}
	}
}

// oneResultPerKey refuses a card on which two accounts of one machine leave
// different transfer keys under a shared host key: only one of them can be
// saved, and the card would be wrong about the other. The same goes for a line
// without an effect of its own, if another line changes only some of its host
// keys.
func oneResultPerKey(lines []ap.EnrollServer, keys Keys) *ap.Refusal {
	if keys == nil {
		return nil
	}
	type result struct {
		XferKeys
		line string
	}
	results := map[string]result{}
	refuse := func(a, b string) *ap.Refusal {
		return refuseEnroll("%s, %s have the same host key but different transfer keys. Enroll only one.", a, b)
	}
	for _, line := range lines {
		r := result{line: line.Name}
		switch line.Effect.XferKeys {
		case "":
			continue
		case ap.XferAdds, ap.XferReplaces:
			r.BoxPub, r.IDPub = line.BoxPub, line.IDPub
		case ap.XferUses:
			r.BoxPub, r.IDPub = line.Effect.UsesBoxPub, line.Effect.UsesIDPub
		}
		for _, fp := range line.Fingerprints {
			if other, ok := results[fp]; ok && !other.samePair(r.XferKeys) {
				return refuse(other.line, r.line)
			}
			results[fp] = r
		}
	}
	for _, line := range lines {
		if line.Effect.XferKeys != "" {
			continue // every host key of it gets the same result
		}
		var one *XferKeys
		changedBy := ""
		for _, fp := range line.Fingerprints {
			now, _ := keys(fp)
			if r, ok := results[fp]; ok {
				now, changedBy = r.XferKeys, r.line
			}
			if one == nil {
				one = &now
			} else if !one.samePair(now) && changedBy != "" {
				return refuse(changedBy, line.Name)
			}
		}
	}
	return nil
}

// stops names the servers of recent requests that the list doesn't have, one
// place per host key and account, and the names that the requests use for
// another server than the list does. Enrolling helps only the first.
func stops(after List, recent []Target) (names []string, more int, misnamed []string, misnamedMore int) {
	type server struct{ fingerprint, account string }
	seen, seenName := map[server]bool{}, map[string]bool{}
	for _, t := range recent {
		s, entries := server{t.Fingerprint, t.Account}, matches(after, t)
		switch {
		case takenByAnother(after, t.Name, entries):
			if name := lower(t.Name); !seenName[name] {
				seenName[name] = true
				misnamed, misnamedMore = shown(misnamed, misnamedMore, ap.CalledAs(t.Name))
			}
		// The removal of a gate stays allowed.
		case !t.RemovesGate && !seen[s] && len(entries) == 0:
			seen[s] = true
			names, more = shown(names, more, ap.CalledAs(t.Name))
		}
	}
	return names, more, misnamed, misnamedMore
}

// shown adds a name to those on the card, or counts it if they are full.
func shown(names []string, more int, name string) ([]string, int) {
	if len(names) == ap.MaxEnrollNames {
		return names, more + 1
	}
	return append(names, name), more
}

// ends counts the open records that no longer hold once the list is after, and
// names their servers: by the list's names, or by the client's if it has none.
func ends(l, after List, open []OpenRecord) (grants, requests int, names []string, more int) {
	for _, r := range open {
		if Holds(after, r.Check, r.Targets) == nil {
			continue
		}
		if r.Grant {
			grants++
		} else {
			requests++
		}
		for _, t := range r.Targets {
			entries := matches(l, t)
			if len(entries) == 0 {
				entries = matches(after, t)
			}
			for _, e := range entries {
				names = addName(names, e.Name)
			}
			if len(entries) == 0 {
				names = addName(names, ap.CalledAs(t.Name))
			}
		}
	}
	room := min(len(names), ap.MaxEnrollNames)
	return grants, requests, names[:room], len(names) - room
}

// Answer says how the list knows a server that a client describes. differs and
// details are about the listed server only: about a name that belongs to
// another server it says no more than that. details is another address or
// another read-only setting: neither allows anything, and two machines can
// rightly know one server differently.
func Answer(l List, keys Keys, e ap.ServerEntry) (listed bool, listedAs string, nameTaken, differs, details bool) {
	byKey, byName := find(l, e)
	nameTaken = byName >= 0 && !slices.Contains(byKey, byName)
	if len(byKey) == 0 {
		return false, "", nameTaken, false, false
	}
	old := l.Entries[byKey[0]]
	if byName >= 0 && !nameTaken {
		old = l.Entries[byName]
	} else {
		listedAs = old.Name
	}
	// Judged under the listed name: another name is no reason for a card.
	e.Name = old.Name
	differs = len(byKey) > 1
	for _, change := range changes(old, e) {
		switch change {
		case ap.ChangeAddress, ap.ChangeNowWrites, ap.ChangeNowReadOnly:
			details = true
		default:
			differs = true
		}
	}
	var xfer ap.EnrollEffect
	xferEffect(&xfer, l, ap.EnrollServer{ServerEntry: e}, true, keys)
	return true, listedAs, nameTaken, differs || xfer.XferKeys != "", details
}

// SameEffect reports whether an enrollment worked out again still changes what
// its card showed. What stops working and what ends may differ.
func SameEffect(card, now ap.EnrollServers) bool {
	type decided struct {
		Servers []ap.EnrollServer
		TurnOn  bool
		Checks  string
	}
	a, errA := ap.Canonical(decided{card.Servers, card.TurnOn, card.Checks})
	b, errB := ap.Canonical(decided{now.Servers, now.TurnOn, now.Checks})
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// Suspicious reports whether a line can be an attack and needs a second look.
// Other transfer keys for a known server are one: whoever holds them could read
// what is sent to it.
func Suspicious(e ap.EnrollEffect) bool {
	return slices.Contains(e.Changes, ap.ChangeHostKey) || slices.Contains(e.Changes, ap.ChangeRenamed) ||
		slices.Contains(e.Changes, ap.ChangeHostKeys) || len(e.SharesKeyWith) > 0 || len(e.LooksLike) > 0 ||
		(e.XferKeys == ap.XferUses && e.XferLabel != "") || e.XferKeys == ap.XferReplaces || e.XferKeys == ap.XferDrops
}

// refuseEnroll's args are numbers and names that ValidServerName accepts. With
// at most three names the message is short enough.
func refuseEnroll(format string, args ...any) *ap.Refusal {
	return &ap.Refusal{Name: ap.RefusalEnroll, Text: fmt.Sprintf(format, args...)}
}

func refuseLines(lines []ap.EnrollServer, text func(names, are string) string) *ap.Refusal {
	names := make([]string, len(lines))
	for i, line := range lines {
		names[i] = line.Name
	}
	return fitted(ap.RefusalEnroll, len(names), func(shown int) string {
		return text(first(names, shown), plural(len(names), " is", " are"))
	})
}
