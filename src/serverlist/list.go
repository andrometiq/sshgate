// Package serverlist holds the rules of the signer's own server list: which
// server a request is for, whether it may be signed, what an enrollment changes
// and whether an earlier answer still holds.
//
// It is pure: no clock, no files, no state. The signers keep the list and call
// these rules under their own lock or transaction. A person decides by the
// names that come out of here, so a rule that is unsure refuses.
package serverlist

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// MaxEntries bounds a list.
const MaxEntries = 1024

// List is the signer's server list. While On is false the signer checks no
// server name. Entries are sorted by lower-case name.
type List struct {
	On      bool
	Entries []ap.ServerEntry
}

// Validate checks each entry, the order, and that a name, and a host key with
// an account, are in one entry only. Its error is for the signer's log.
func (l List) Validate() error {
	if len(l.Entries) > MaxEntries {
		return fmt.Errorf("serverlist: %d servers; maximum is %d", len(l.Entries), MaxEntries)
	}
	type key struct{ fingerprint, account string }
	owner := map[key]string{}
	for i, e := range l.Entries {
		if err := e.Validate(); err != nil {
			return fmt.Errorf("serverlist: server %d: %w", i+1, err)
		}
		if i > 0 && lower(l.Entries[i-1].Name) >= lower(e.Name) {
			return fmt.Errorf("serverlist: %s and %s are out of order or one name", l.Entries[i-1].Name, e.Name)
		}
		for _, fp := range e.Fingerprints {
			k := key{fp, e.Account}
			if other, taken := owner[k]; taken {
				return fmt.Errorf("serverlist: %s and %s share a host key and the account", other, e.Name)
			}
			owner[k] = e.Name
		}
	}
	return nil
}

// NameOf is the name of the entry with that host key and account, or "".
func NameOf(l List, fingerprint, account string) string {
	for _, e := range matches(l, Target{Fingerprint: fingerprint, Account: account}) {
		return e.Name
	}
	return ""
}

// HasHostKey reports whether any entry has that host key.
func HasHostKey(l List, fingerprint string) bool {
	return slices.ContainsFunc(l.Entries, func(e ap.ServerEntry) bool { return hasKey(e, fingerprint) })
}

// Remove takes the entry with that name off the list. The rule stays as it is.
func Remove(l List, name string) (after List, found bool) {
	after = List{On: l.On}
	for _, e := range l.Entries {
		if sameName(e.Name, name) {
			found = true
			continue
		}
		after.Entries = append(after.Entries, clone(e))
	}
	return after, found
}

func clone(e ap.ServerEntry) ap.ServerEntry {
	e.Fingerprints = slices.Clone(e.Fingerprints)
	return e
}

func hasKey(e ap.ServerEntry, fingerprint string) bool {
	return fingerprint != "" && slices.Contains(e.Fingerprints, fingerprint)
}

func shareKey(a, b ap.ServerEntry) bool {
	return slices.ContainsFunc(a.Fingerprints, func(fp string) bool { return hasKey(b, fp) })
}

func sortByName(entries []ap.ServerEntry) {
	slices.SortFunc(entries, func(a, b ap.ServerEntry) int { return cmp.Compare(lower(a.Name), lower(b.Name)) })
}

// lower maps only A-Z. strings.ToLower would also map letters outside ASCII
// onto ASCII ones (the Kelvin sign onto k), and a client's name can hold any
// bytes.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func sameName(a, b string) bool { return lower(a) == lower(b) }

var foldBytes = strings.NewReplacer(
	".", "", "_", "", "@", "", "-", "", ":", "",
	"0", "o", "1", "l", "i", "l", "5", "s", "8", "b", "2", "z")

// looksLike reports whether two different names can be taken for each other.
func looksLike(a, b string) bool { return !sameName(a, b) && fold(a) == fold(b) }

func fold(name string) string {
	s := foldBytes.Replace(lower(name))
	s = strings.ReplaceAll(s, "rn", "m")
	return strings.ReplaceAll(s, "vv", "w")
}

// addName adds a name that isn't among names yet.
func addName(names []string, name string) []string {
	if slices.ContainsFunc(names, func(n string) bool { return sameName(n, name) }) {
		return names
	}
	return append(names, name)
}
