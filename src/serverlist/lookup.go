package serverlist

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// removeGate is the one command that may be signed for a server that isn't on
// the list: it only takes SSHGate off that server.
const removeGate = "SSHGATE_REVOKE"

// Target is one server that a request wants a signature for. The name, the
// account and the host key are what the client says.
type Target struct {
	Step          int // the step's ordinal, 1 and 2 for a transfer's ends, 0 for a grant or a key registration
	Name          string
	Account       string
	Fingerprint   string
	ByFingerprint bool // the signature names no account, so every account of that host key counts
	RemovesGate   bool
	TransferKeys  bool // the signer picks the transfer keys by the account, so it must be listed
}

// Targets lists what a v2 request wants signed. An unsigned read is no target.
func Targets(job *ap.CommandJob, grant *ap.StandingGrant, transfer *ap.Transfer, pickup bool) []Target {
	var out []Target
	if job != nil {
		for _, s := range job.Steps {
			if s.Route.Signed() {
				out = append(out, routeTarget(s.Ordinal, s.Target, s.ExactCommand, pickup))
			}
		}
	}
	if grant != nil {
		out = append(out, Target{
			Name: grant.Alias, Account: grant.ResolvedUser, Fingerprint: grant.TrustedHostFingerprint,
			ByFingerprint: grant.ResolvedUser == "",
		})
	}
	if transfer != nil {
		// The signer builds the legs after this check, so the verb stands for them.
		for i, end := range []ap.TransferEndpoint{transfer.Source, transfer.Destination} {
			t := routeTarget(i+1, end.Target, ap.TransferVerbPrefix, pickup)
			t.TransferKeys = true
			out = append(out, t)
		}
	}
	return out
}

func routeTarget(step int, r ap.RouteSnapshot, command string, pickup bool) Target {
	return Target{
		Step: step, Name: r.ServerAlias, Account: r.ResolvedUser, Fingerprint: r.TrustedHostFingerprint,
		ByFingerprint: !namesAccount(command, pickup), RemovesGate: command == removeGate,
	}
}

// namesAccount reports whether the signature for command names the account it
// is for. A key set change has no envelope: its own payload names the account.
func namesAccount(command string, pickup bool) bool {
	if _, keyset := ap.ParseKeysetChange(command); keyset {
		return true
	}
	version, _ := sigwire.ExpectedEnvelope(command, pickup)
	return version == sigwire.EnvelopeV2
}

// SignTargets lists what an older sign request wants signed. While the rule is
// on it takes only network reads, the one thing that a client since v0.2.0
// still sends there.
func SignTargets(l List, in []ap.LegacySignInput) ([]Target, error) {
	out := make([]Target, len(in))
	for i, c := range in {
		if l.On && !c.Net {
			return nil, ap.RefuseClientTooOld()
		}
		out[i] = Target{
			Step: i + 1, Name: c.Server, Fingerprint: c.HostFingerprint,
			ByFingerprint: true, RemovesGate: c.Command == removeGate,
		}
	}
	return out, nil
}

// Lookup says which listed servers the targets are, or refuses the whole
// request. It returns nil, nil only while the rule is off. A request without a
// target has nothing to check and is refused.
func Lookup(l List, targets []Target) (*ap.ServerCheck, error) {
	if !l.On {
		return nil, nil
	}
	check := &ap.ServerCheck{Targets: make([]ap.CheckedServer, 0, len(targets))}
	matched := make([][]ap.ServerEntry, 0, len(targets))
	var mismatched, unlisted []string
	for _, t := range targets {
		entries := matches(l, t)
		switch otherName, missing := misses(l, t, entries); {
		case otherName:
			mismatched = addLabel(mismatched, label(t))
		case missing:
			unlisted = addLabel(unlisted, label(t))
		}
		check.Targets = append(check.Targets, checked(t, entries))
		matched = append(matched, entries)
	}
	if len(targets) == 0 {
		unlisted = []string{label(Target{})}
	}
	if len(mismatched)+len(unlisted) > 0 {
		return nil, refuseTargets(mismatched, unlisted)
	}
	check.Digest = digest(matched)
	return check, nil
}

// Holds reports whether the list still says what the card showed. A request
// without a check dates from when the rule was off and holds only while it is.
func Holds(l List, was *ap.ServerCheck, targets []Target) error {
	now, err := Lookup(l, targets)
	if err != nil || (was == nil) != (now == nil) || (was != nil && was.Digest != now.Digest) {
		return ap.RefuseListChanged()
	}
	return nil
}

// matches returns the entries that the target's signature would be good for, in
// list order.
func matches(l List, t Target) []ap.ServerEntry {
	var out []ap.ServerEntry
	for _, e := range l.Entries {
		if hasKey(e, t.Fingerprint) && (t.ByFingerprint || e.Account == t.Account) {
			out = append(out, e)
		}
	}
	return out
}

// misses says why the list refuses a target with these entries, if it does: its
// name is another server's there, or the list doesn't have it. The removal of a
// gate stays allowed for a server that isn't listed.
func misses(l List, t Target, entries []ap.ServerEntry) (otherName, unlisted bool) {
	if t.TransferKeys && !slices.ContainsFunc(entries, func(e ap.ServerEntry) bool { return e.Account == t.Account }) {
		entries = nil
	}
	otherName = takenByAnother(l, t.Name, entries)
	return otherName, !otherName && len(entries) == 0 && !t.RemovesGate
}

// takenByAnother reports whether name belongs to an entry that is none of
// entries.
func takenByAnother(l List, name string, entries []ap.ServerEntry) bool {
	return hasName(l.Entries, name) && !hasName(entries, name)
}

func hasName(entries []ap.ServerEntry, name string) bool {
	for _, e := range entries {
		if sameName(e.Name, name) {
			return true
		}
	}
	return false
}

func checked(t Target, entries []ap.ServerEntry) ap.CheckedServer {
	c := ap.CheckedServer{Step: t.Step, Names: make([]string, 0, len(entries))}
	for _, e := range entries {
		c.Names = append(c.Names, e.Name)
		c.ReadOnly = c.ReadOnly || e.ReadOnly
	}
	if !hasName(entries, t.Name) {
		c.CalledAs = ap.CalledAs(t.Name)
	}
	return c
}

// digest covers what the matching entries allow, per target. The address
// allows nothing, so a new one ends no approval.
func digest(matched [][]ap.ServerEntry) string {
	type entry struct {
		Name         string   `json:"name"`
		Account      string   `json:"account"`
		ReadOnly     bool     `json:"read_only"`
		Fingerprints []string `json:"fingerprints"`
	}
	all := make([][]entry, len(matched))
	for i, entries := range matched {
		all[i] = make([]entry, len(entries))
		for j, e := range entries {
			all[i][j] = entry{e.Name, e.Account, e.ReadOnly, e.Fingerprints}
		}
	}
	body, err := ap.Canonical(all)
	if err != nil {
		panic("serverlist: strings and booleans always encode: " + err.Error())
	}
	sum := sha256.Sum256(append([]byte("sshgate-server-check-v1\x00"), body...))
	return hex.EncodeToString(sum[:])
}

// label is how a refusal names a target. A name outside the list's grammar
// never gets into the text.
func label(t Target) string {
	switch {
	case ap.ValidServerName(t.Name):
		return t.Name
	case t.Step > 0:
		return fmt.Sprintf("command %d", t.Step)
	}
	return "this server"
}

// addLabel keeps names that differ only in case apart: the enroll command
// repeats the client's own spelling.
func addLabel(labels []string, label string) []string {
	for _, l := range labels {
		if l == label {
			return labels
		}
	}
	return append(labels, label)
}

func refuseTargets(mismatched, unlisted []string) *ap.Refusal {
	if len(mismatched) == 0 {
		return refuseUnlisted(unlisted)
	}
	return fitted(ap.RefusalNameMismatch, len(mismatched)+len(unlisted), func(shown int) string {
		text := first(mismatched, shown) + plural(len(mismatched), " is another server", " are other servers") + " on the signer's list"
		if len(unlisted) > 0 {
			text += ", " + first(unlisted, shown-len(mismatched)) + plural(len(unlisted), " is", " are") + " not on it"
		}
		return text + ". A person must check it. Don't try other names."
	})
}

func refuseUnlisted(unlisted []string) *ap.Refusal {
	text := func(shown int, command string) string {
		return first(unlisted, shown) + plural(len(unlisted), " is", " are") +
			" not on the signer's list. A person, not the agent, must run: " + command
	}
	// The command either names every server or none: without names it goes
	// through all servers and says for each what is in the way.
	const enroll = "sshgate servers enroll"
	complete := true
	for _, l := range unlisted {
		complete = complete && ap.ValidServerName(l)
	}
	if complete {
		r := &ap.Refusal{Name: ap.RefusalNotEnrolled, Text: text(len(unlisted), enroll+" "+strings.Join(unlisted, " "))}
		if len(r.Error()) <= ap.MaxRefusalBytes {
			return r
		}
	}
	return fitted(ap.RefusalNotEnrolled, len(unlisted), func(shown int) string { return text(shown, enroll) })
}

// fitted shows as many of n labels as the refusal can hold, at least one.
func fitted(name string, n int, text func(shown int) string) *ap.Refusal {
	for shown := n; ; shown-- {
		r := &ap.Refusal{Name: name, Text: text(shown)}
		if shown <= 1 || len(r.Error()) <= ap.MaxRefusalBytes {
			return r
		}
	}
}

// first joins the first labels and counts the others.
func first(labels []string, shown int) string {
	shown = max(0, min(shown, len(labels)))
	rest := fmt.Sprintf("%d more", len(labels)-shown)
	switch shown {
	case len(labels):
		return strings.Join(labels, ", ")
	case 0:
		return rest
	}
	return strings.Join(labels[:shown], ", ") + " and " + rest
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
