package serverlist

import (
	"cmp"
	"slices"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// XferKeys are the transfer keys that the signer keeps for one gate.
type XferKeys struct{ Label, BoxPub, IDPub string }

func (k XferKeys) samePair(o XferKeys) bool { return k.BoxPub == o.BoxPub && k.IDPub == o.IDPub }

// Keys looks up the transfer keys of a host key and an account. An empty
// account asks for the pair that was registered without one. A nil Keys means
// that this signer keeps none.
type Keys func(fingerprint, account string) (XferKeys, bool)

// XferSlot is where one pair is kept.
type XferSlot struct{ Fingerprint, Account string }

// SavedKeys is what an approval of card saves: the transfer keys of each slot
// in the map, or none any more if the value is zero.
func SavedKeys(card ap.EnrollServers) map[XferSlot]XferKeys {
	out := map[XferSlot]XferKeys{}
	for _, line := range card.Servers {
		if line.Effect != nil {
			savedKeys(out, line)
		}
	}
	return out
}

func savedKeys(out map[XferSlot]XferKeys, line ap.EnrollServer) {
	var left XferKeys
	switch e := line.Effect; e.XferKeys {
	case ap.XferAdds, ap.XferReplaces:
		left = XferKeys{line.Name, line.BoxPub, line.IDPub}
	case ap.XferUses:
		left = XferKeys{line.Name, e.UsesBoxPub, e.UsesIDPub}
	}
	for _, fp := range line.Effect.XferForgets {
		out[XferSlot{fp, ""}] = XferKeys{}
	}
	if line.Effect.XferKeys != "" {
		for _, fp := range line.Fingerprints {
			out[XferSlot{fp, line.Account}] = left
		}
	}
}

// xferEffect sets what a line does to the transfer keys. l is the list before
// the card and was the entry that the line replaces, or a zero one. It returns
// the pairs that are replaced or deleted.
//
// Each account's gate has its own pair, so the line only ever touches those of
// its own account, and those without an account that are this server's.
func xferEffect(l List, was ap.ServerEntry, line ap.EnrollServer, keys Keys) (gone []XferKeys) {
	if line.ReadOnly {
		return nil
	}
	e := line.Effect
	var own, earlier, others []XferKeys // others: of the entry that the line replaces with another account
	for _, fp := range line.Fingerprints {
		if k, ok := keys(fp, line.Account); ok {
			own = append(own, k)
		}
		k, ok := keys(fp, "")
		if !ok || line.Account == "" {
			continue
		}
		switch mine, replaced := isEarlier(l, was, line, fp, k.Label); {
		case mine:
			earlier = append(earlier, k)
		case replaced:
			others = append(others, k)
		default:
			continue
		}
		e.XferForgets = append(e.XferForgets, fp)
	}
	taken := own
	if len(own) == 0 {
		taken = earlier
	}
	var left XferKeys
	settled := len(own) == len(line.Fingerprints) && was.Account == line.Account && !was.ReadOnly && shareKey(was, line.ServerEntry)
	different := func(from XferKeys) bool {
		return slices.ContainsFunc(taken, func(k XferKeys) bool { return !k.samePair(from) })
	}
	switch {
	case line.BoxPub != "":
		left = XferKeys{BoxPub: line.BoxPub, IDPub: line.IDPub}
		e.XferKeys = ap.XferAdds
		if different(left) {
			e.XferKeys = ap.XferReplaces
		}
	case len(taken) == 0:
	case different(taken[0]):
		e.XferKeys = ap.XferDrops
	case settled:
		left = taken[0]
	default:
		left = taken[0]
		e.XferKeys, e.UsesBoxPub, e.UsesIDPub = ap.XferUses, left.BoxPub, left.IDPub
		if len(own) == 0 && !sameName(left.Label, line.Name) {
			e.XferLabel = left.Label // the old name: no other label makes it this server's
		}
	}
	for i, k := range slices.Concat(taken, earlier, others) {
		if k.samePair(left) || slices.ContainsFunc(gone, k.samePair) {
			continue
		}
		gone = append(gone, k)
		if i >= len(taken) && e.XferForgetsLabel == "" {
			e.XferForgetsLabel = shownLabel(k.Label)
		}
	}
	return gone
}

// isEarlier says whose pair without an account the signer has under a host key
// of the line: this server's own, or that of the entry which the line replaces
// with another account. A label that is the name of a listed server of that
// host key means that server, whatever the line is called.
func isEarlier(l List, was ap.ServerEntry, line ap.EnrollServer, fp, label string) (mine, replaced bool) {
	if !labelListed(l, fp, label) {
		return sameName(label, line.Name), false
	}
	if !sameName(was.Name, label) {
		return false, false
	}
	return was.Account == line.Account, was.Account != line.Account
}

func labelListed(l List, fp, label string) bool {
	return slices.ContainsFunc(l.Entries, func(e ap.ServerEntry) bool { return hasKey(e, fp) && sameName(e.Name, label) })
}

// unusedKeys is the label of a pair that a person may take for the line's, and
// that belongs to nobody, or "".
func unusedKeys(l List, lines []ap.EnrollServer, line ap.EnrollServer, keys Keys) string {
	if line.ReadOnly || line.Effect.XferKeys != "" && line.Effect.XferKeys != ap.XferDrops {
		return ""
	}
	for _, fp := range line.Fingerprints {
		if _, own := keys(fp, line.Account); own && line.Effect.XferKeys == "" {
			return ""
		}
	}
	for _, fp := range line.Fingerprints {
		k, ok := keys(fp, "")
		if ok && !labelListed(l, fp, k.Label) && !slices.ContainsFunc(lines, func(o ap.EnrollServer) bool { return sameName(o.Name, k.Label) }) {
			return shownLabel(k.Label)
		}
	}
	return ""
}

// shownLabel is a stored label on a card. An empty one must not leave a gap
// that reads as something else.
func shownLabel(label string) string { return cmp.Or(ap.CalledAs(label), "?") }

// Registration is what a request to register transfer keys saves. Its line has
// no account if the request names none.
type Registration struct {
	Line ap.EnrollServer
	// Label names the server whose pair is replaced, or is empty.
	Label string
	gone  []XferKeys
}

// Register works out what an approval of r saves. accountKnown says that the
// signer knows an account for r's host key, from the list or from its keys: then
// it never guesses which one a request means that names none.
func Register(l List, r ap.RegisterTransferKey, keys Keys, accountKnown bool) (Registration, error) {
	if r.Account == "" && (l.On || accountKnown) {
		return Registration{}, ap.RefuseClientTooOld()
	}
	target := Target{Name: r.Label, Account: r.Account, Fingerprint: r.HostFingerprint}
	if _, err := Lookup(l, []Target{target}); err != nil {
		return Registration{}, err
	}
	line := ap.EnrollServer{BoxPub: r.BoxPub, IDPub: r.IDPub, Effect: &ap.EnrollEffect{}}
	line.Name, line.Account, line.Fingerprints = r.Label, r.Account, []string{r.HostFingerprint}
	var was ap.ServerEntry
	if entries := matches(l, target); len(entries) == 1 {
		was = clone(entries[0])
		line.Name, line.Fingerprints = was.Name, was.Fingerprints
	}
	out := Registration{Line: line, gone: xferEffect(l, was, line, keys)}
	if line.Effect.XferKeys == ap.XferReplaces {
		out.Label = line.Name
		if r.Account == "" {
			k, _ := keys(r.HostFingerprint, "")
			out.Label = shownLabel(k.Label)
		}
	}
	return out, nil
}

// Saved is what an approval of the registration saves, as SavedKeys has it.
func (r Registration) Saved() map[XferSlot]XferKeys {
	return SavedKeys(ap.EnrollServers{Servers: []ap.EnrollServer{r.Line}})
}

// Same reports whether two registrations save the same in place of the same.
func (r Registration) Same(o Registration) bool {
	card := func(r Registration) ap.EnrollServers {
		return ap.EnrollServers{Servers: []ap.EnrollServer{r.Line}}
	}
	return SameEffect(card(r), card(o)) && r.Label == o.Label && slices.EqualFunc(r.gone, o.gone, XferKeys.samePair)
}
