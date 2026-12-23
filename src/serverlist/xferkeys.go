package serverlist

import (
	"cmp"
	"maps"
	"slices"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// XferKeys are the transfer keys that the signer keeps for one host key.
type XferKeys struct{ Label, BoxPub, IDPub string }

func (k XferKeys) samePair(o XferKeys) bool { return k.BoxPub == o.BoxPub && k.IDPub == o.IDPub }

// Keys looks up the transfer keys of a host key. A nil Keys means that this
// signer keeps none.
type Keys func(fingerprint string) (XferKeys, bool)

// SavedKeys is what an approval of card saves: the transfer keys of each host
// key in the map, or none any more if the value is zero.
func SavedKeys(card ap.EnrollServers) map[string]XferKeys {
	out := map[string]XferKeys{}
	for _, line := range card.Servers {
		if line.Effect == nil || line.Effect.XferKeys == "" {
			continue
		}
		for _, fp := range line.Fingerprints {
			out[fp] = leaves(line)
		}
	}
	return out
}

// leaves is what a line with an effect on transfer keys leaves under each of
// its host keys.
func leaves(line ap.EnrollServer) XferKeys {
	switch e := line.Effect; e.XferKeys {
	case ap.XferAdds, ap.XferReplaces:
		return XferKeys{line.Name, line.BoxPub, line.IDPub}
	case ap.XferUses:
		return XferKeys{cmp.Or(e.XferFrom, line.Name), e.UsesBoxPub, e.UsesIDPub}
	}
	return XferKeys{}
}

// claims reports whether a line uses a stored pair as its own. A person checks
// the pair on its account.
func claims(line ap.EnrollServer) bool {
	return line.Effect.XferKeys == ap.XferUses && line.Effect.XferFrom == ""
}

// xferCard works out what an approval of lines does to the transfer keys.
//
// The signer keeps one pair per host key, but each account's gate has its own.
// So a pair belongs to one server, and no other account of that machine claims
// it. All host keys of a server must hold the same pair: else one of them could
// carry somebody else's keys, or old ones.
type xferCard struct {
	after  List // the list that an approval leaves
	lines  []ap.EnrollServer
	before []ap.ServerEntry // the entry that each line replaces, or a zero one
	keys   Keys
	by     map[string]int // the line that leaves something under a host key
}

func (x xferCard) stored(fp string) XferKeys {
	if k, ok := x.keys(fp); ok {
		return k
	}
	return XferKeys{}
}

// left is what an approval leaves under a host key.
func (x xferCard) left(fp string) XferKeys {
	if i, ok := x.by[fp]; ok {
		return leaves(x.lines[i])
	}
	return x.stored(fp)
}

// fill sets the effect of each line. The lines that bring keys go first, and
// those that only follow another account of their machine last.
func (x xferCard) fill() *ap.Refusal {
	for i, line := range x.lines {
		if line.BoxPub == "" {
			continue
		}
		line.Effect.XferKeys = ap.XferAdds
		for _, fp := range line.Fingerprints {
			if k, ok := x.keys(fp); ok && !k.samePair(leaves(line)) {
				line.Effect.XferKeys = ap.XferReplaces
			}
		}
		if refusal := x.save(i); refusal != nil {
			return refusal
		}
	}
	brought, from := maps.Clone(x.by), make([]string, len(x.lines))
	for i, line := range x.lines {
		if line.BoxPub != "" || slices.ContainsFunc(line.Fingerprints, func(fp string) bool { _, ok := brought[fp]; return ok }) {
			continue
		}
		var refusal *ap.Refusal
		if from[i], refusal = x.useStored(i); refusal == nil && from[i] == "" {
			refusal = x.save(i)
		}
		if refusal != nil {
			return refusal
		}
	}
	for i, line := range x.lines {
		first := x.left(line.Fingerprints[0])
		if from[i] == "" || !slices.ContainsFunc(line.Fingerprints, func(fp string) bool { return !x.left(fp).samePair(first) }) {
			continue
		}
		x.use(i)
		line.Effect.XferFrom = from[i]
		if refusal := x.save(i); refusal != nil {
			return refusal
		}
	}
	return nil
}

// useStored sets the effect of a line whose host keys get no keys from the
// card. If what is stored belongs to another server, it only returns its name.
func (x xferCard) useStored(i int) (from string, refusal *ap.Refusal) {
	line := x.lines[i]
	var found []XferKeys
	own, unclear := false, "" // unclear: an account of this machine that is listed without the host key
	same := shareKey(x.before[i], line.ServerEntry)
	// Settled: it was on the list, and each host key has keys, under its name or
	// that of another account of its machine.
	settled := same && x.before[i].Account == line.Account
	for _, fp := range line.Fingerprints {
		k, ok := x.keys(fp)
		if !ok {
			settled = false
			continue
		}
		found = append(found, k)
		switch owner := x.owner(fp, k.Label); {
		case owner == "" && x.shareKey(k.Label, line.ServerEntry):
			unclear = k.Label
		case owner == "":
			settled = false
		case owner == line.Name:
			own = true
			settled = settled && sameName(k.Label, line.Name)
		case from == "":
			from = owner
		}
	}
	switch {
	case len(found) == 0:
		return "", nil
	case slices.ContainsFunc(found, func(k XferKeys) bool { return !k.samePair(found[0]) }):
		line.Effect.XferKeys = ap.XferDrops
		return "", nil
	case own && same && x.before[i].Account != line.Account:
		// The list had the name for the old account, so the pair can be that one's.
		line.Effect.XferKeys, line.Effect.XferOldAccount = ap.XferDrops, true
		return "", nil
	case from != "" && !own:
		return from, nil
	case unclear != "" && !own:
		return "", refuseSomeKeys(unclear, line.Name, "the signer can't tell whose transfer keys it has")
	case settled:
		return "", nil
	}
	x.use(i)
	for _, k := range found {
		if !sameName(k.Label, line.Name) {
			// An empty label must not read as the line's own name.
			line.Effect.XferLabel = cmp.Or(ap.CalledAs(k.Label), "?")
			break
		}
	}
	return "", nil
}

// use makes line i put the one pair that its host keys have under all of them.
func (x xferCard) use(i int) {
	e := x.lines[i].Effect
	for _, fp := range x.lines[i].Fingerprints {
		if k, ok := x.keys(fp); ok {
			e.XferKeys, e.UsesBoxPub, e.UsesIDPub = ap.XferUses, k.BoxPub, k.IDPub
			return
		}
	}
}

// owner is the server on the new list that the keys of a host key belong to, or
// "". One that is renamed on this card is still known by its old name.
func (x xferCard) owner(fp, label string) string {
	for _, e := range matches(x.after, Target{Fingerprint: fp, ByFingerprint: true}) {
		if sameName(e.Name, label) {
			return e.Name
		}
	}
	for i, line := range x.lines {
		if was := x.before[i].Name; was != "" && sameName(was, label) && hasKey(line.ServerEntry, fp) {
			return line.Name
		}
	}
	return ""
}

// save notes what line i leaves under its host keys. Two lines must leave the
// same pair under one host key, and only one of them can claim it: the signer
// doesn't know which of two accounts it belongs to.
func (x xferCard) save(i int) *ap.Refusal {
	line := x.lines[i]
	if line.Effect.XferKeys == "" {
		return nil
	}
	for _, fp := range line.Fingerprints {
		if j, ok := x.by[fp]; ok {
			switch other := x.lines[j]; {
			case !leaves(other).samePair(leaves(line)):
				return refuseEnroll("%s, %s have the same host key but different transfer keys. Enroll only one.", other.Name, line.Name)
			case claims(other) && claims(line):
				return refuseEnroll("%s, %s have the same host key, and the signer can't tell whose transfer keys it has for it. "+
					"Enroll only the one they belong to, then the other.", other.Name, line.Name)
			}
		}
		x.by[fp] = i
	}
	return nil
}

// nameServers names each server of the new list whose pair changes by another
// line than its own. It refuses the card if a server on it, or one whose pair
// it changes, would not have one pair under all its host keys, or would get the
// pair of a server with which it shares none.
func (x xferCard) nameServers() *ap.Refusal {
	for _, e := range x.after.Entries {
		at := slices.IndexFunc(x.lines, func(line ap.EnrollServer) bool { return line.Name == e.Name })
		cause, changed, split := -1, false, false
		for _, fp := range e.Fingerprints {
			split = split || !x.left(fp).samePair(x.left(e.Fingerprints[0]))
			by, ok := x.by[fp]
			if !ok || by == at {
				continue
			}
			cause = by
			if from := x.lines[by].Effect.XferFrom; from != "" && !x.shareKey(from, e) {
				return refuseSomeKeys(from, x.lines[by].Name, e.Name+" would get the transfer keys of a server with which it shares none")
			}
			if x.left(fp).samePair(x.stored(fp)) {
				continue
			}
			changed = true
			// Its own line, if that has an effect, says the same.
			if at < 0 || x.lines[at].Effect.XferKeys == "" {
				effect := x.lines[by].Effect
				effect.XferServers = addName(effect.XferServers, e.Name)
			}
		}
		if cause >= 0 && split && (changed || at >= 0) {
			return refuseSomeKeys(x.lines[cause].Name, e.Name, e.Name+" would not have the same transfer keys under all of its own")
		}
	}
	return nil
}

// shareKey reports whether the server with that name shares a host key with e.
func (x xferCard) shareKey(name string, e ap.ServerEntry) bool {
	return slices.ContainsFunc(x.after.Entries, func(o ap.ServerEntry) bool { return sameName(o.Name, name) && shareKey(o, e) })
}

func refuseSomeKeys(a, b, why string) *ap.Refusal {
	return refuseEnroll("%s, %s share only some host keys, so %s. One machine: enroll both together. Two machines: each needs its own host keys.", a, b, why)
}
