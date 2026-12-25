package approvalreview

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Bounds of the lines that name a card's servers. The full names are always in
// the first lines or in the parts.
const (
	// maxCallsLines is how many differing names a card shows one by one.
	maxCallsLines = 3
	// closingNamesBytes is how much of a list of names the last lines repeat.
	closingNamesBytes = 160
	// buttonNameBytes cuts one name on a button, the cut mark included.
	buttonNameBytes = 24
	// surroundingBytes is kept free on every card: a surface adds its record and
	// pickup lines to the headlines, and an edited card names its older handle.
	surroundingBytes = 250
)

const (
	keyListCommand   = "grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -"
	lineNamesOff     = "SERVER NAMES NOT CHECKED."
	lineReadNoTarget = "Server name not checked (unsigned read)"
	removeGate       = approvalplan.AdminVerbPrefix + "REVOKE"
)

var errServersDontFit = errors.New("approvalreview: the server check doesn't fit the request")

// detail says how much of the lists that may be cut a card shows.
type detail struct {
	calls    int // differing names, in the first and again in the last lines
	warnings int // warnings of an enrollment that the last lines repeat
	names    int // names of an enrollment's new and unchanged servers
	hidden   int // unchecked names missing in the first line

	short bool // the last lines only count several servers
}

// setLines writes the first and the last lines of a view. What may be cut is
// cut only as far as the card needs it. If it doesn't fit even then, the
// freeze refuses the request. The rest of v is set already.
func setLines(v *View, s ReviewSnapshot) {
	room := adviceRoom(s)
	show := func(d detail) bool {
		v.Headlines, v.Closing = headlines(s, d), closing(s, d)
		return checkCard(*v, room) == nil
	}
	var all detail
	if s.Enroll != nil {
		all.warnings, all.names = len(enrollWarnings(s.Enroll)), len(enrollQuiet(s.Enroll))
	} else {
		all.calls = min(maxCallsLines, len(callsLines(s)))
	}
	if show(all) {
		return
	}
	d := all
	if s.Enroll == nil {
		for !show(d) && d.calls > 0 {
			d.calls--
		}
		// The names on the list stay whole; only the client's may go.
		if s.Check == nil {
			for n := len(calledNames(s)); !show(d) && d.hidden < n-1; {
				d.hidden++
			}
		} else if !show(d) {
			d.short = true
			show(d)
		}
		return
	}
	// A repeated warning stands on top too, a name that is cut nowhere else.
	for !show(d) && d.warnings > 0 {
		d.warnings--
	}
	for !show(d) && d.names > 0 {
		d.names--
	}
}

func closing(s ReviewSnapshot, d detail) []string {
	if s.Enroll != nil {
		return enrollClosing(s.Enroll, d)
	}
	return serverLines(s, d, closingNamesBytes)
}

// serverLines names the servers of a request. On top (cut is 0) every name is
// whole and an unlisted server comes with what to do about it.
func serverLines(s ReviewSnapshot, d detail, cut int) []string {
	if s.Grant != nil && !s.Grant.AutoSigns {
		return nil // An older grant signs nothing.
	}
	if s.Check == nil {
		return []string{uncheckedLine(calledNames(s), d, cut)}
	}
	targets := s.Check.Targets
	if len(targets[0].Names) == 0 {
		lines := []string{unlistedLine(targets[0])}
		if cut == 0 {
			lines = append(lines, unlistedHelp(s.Steps[0].Target.Fingerprint, targets[0].CalledAs)...)
		}
		return lines
	}
	var line string
	switch names := listedNames(s.Check); {
	case s.Transfer != nil:
		line = "FROM: " + cutNames(targets[0].Names, cut) + "   TO: " + cutNames(targets[1].Names, cut)
	case oneServer(s.Check):
		line = "SERVER: " + cutNames(names, cut)
	case d.short && cut > 0:
		line = fmt.Sprintf("SERVERS (%d): see the top.", len(names))
	default:
		line = fmt.Sprintf("SERVERS (%d): %s", len(names), cutNames(names, cut))
	}
	calls := callsLines(s)
	lines := append([]string{line}, calls[:min(d.calls, len(calls))]...)
	switch rest := len(calls) - d.calls; {
	case rest <= 0:
	case rest == 1:
		lines = append(lines, "⚠️ and 1 more name differs, see the parts.")
	case d.calls == 0:
		lines = append(lines, fmt.Sprintf("⚠️ %d names differ, see the parts.", rest))
	default:
		lines = append(lines, fmt.Sprintf("⚠️ and %d more names differ, see the parts.", rest))
	}
	return lines
}

func uncheckedLine(called []string, d detail, cut int) string {
	quoted := make([]string, len(called))
	for i, name := range called {
		quoted[i] = `"` + name + `"`
	}
	switch len(quoted) {
	case 0:
		return lineNamesOff
	case 1:
		return lineNamesOff + " The requesting machine calls it " + quoted[0] + "."
	}
	names := cutNames(quoted, cut)
	if cut == 0 && d.hidden > 0 {
		names = fmt.Sprintf("%s and %d more, see the parts", strings.Join(quoted[:len(quoted)-d.hidden], ", "), d.hidden)
	}
	return lineNamesOff + " The requesting machine calls them " + names + "."
}

func unlistedLine(t approvalplan.CheckedServer) string {
	return "⚠️ NOT ON YOUR LIST. The requesting machine calls it \"" + t.CalledAs + `".`
}

func unlistedHelp(fingerprint, called string) []string {
	// The client's name gets into this sentence only in the form of a list
	// name: no other can be read as part of the sentence.
	console := called + "'s"
	if !approvalplan.ValidServerName(called) {
		console = "that server's"
	}
	return []string{
		"This only removes the SSHGate gate from that server. Its host key:",
		fingerprint,
		"It may be a server on your list, under a key your list doesn't know. On " + console + " own console, not over SSH, run:",
		keyListCommand,
		"If this key is not in the output, tap Deny.",
	}
}

// callsLines is one line for each name of the client's that the list doesn't
// have for that server.
func callsLines(s ReviewSnapshot) []string {
	if s.Check == nil || len(s.Check.Targets[0].Names) == 0 {
		return nil
	}
	one := s.Transfer == nil && oneServer(s.Check)
	var lines []string
	for _, t := range s.Check.Targets {
		if t.CalledAs == "" {
			continue
		}
		line := callsIt(t)
		if !one {
			line = "⚠️ The requesting machine calls " + cutNames(t.Names, closingNamesBytes) + ` "` + t.CalledAs + `".`
		}
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	return lines
}

func callsIt(t approvalplan.CheckedServer) string {
	return `⚠️ The requesting machine calls it "` + t.CalledAs + `".`
}

// oneServer reports whether every target is the same server, or the same
// accounts of one machine if the signature names none.
func oneServer(c *approvalplan.ServerCheck) bool {
	return !slices.ContainsFunc(c.Targets, func(t approvalplan.CheckedServer) bool {
		return !slices.Equal(t.Names, c.Targets[0].Names)
	})
}

// listedNames is each name of a check once, in the order of the request.
func listedNames(c *approvalplan.ServerCheck) []string {
	var out []string
	for _, t := range c.Targets {
		for _, name := range t.Names {
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// calledNames is what the client calls the servers it wants a signature for.
func calledNames(s ReviewSnapshot) []string {
	var out []string
	add := func(alias string) {
		if name := calledAs(alias); name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	switch {
	case s.Steps != nil:
		for _, step := range s.Steps {
			if step.Route.Signed() {
				add(step.Target.Alias)
			}
		}
	case s.Grant != nil:
		add(s.Grant.Alias)
	case s.Transfer != nil:
		for _, end := range []TransferEnd{s.Transfer.Source, s.Transfer.Destination} {
			if end.Target != nil {
				add(end.Target.Alias)
			}
		}
	case s.Register != nil:
		add(s.Register.Label)
	}
	return out
}

// calledAs gives a stored alias the form of approvalplan.CalledAs. The alias is
// escaped already, and an escape stands for one character that a name can't
// hold.
func calledAs(alias string) string {
	var b strings.Builder
	for len(alias) > 0 {
		n := tokenLen(alias)
		if n > 1 {
			b.WriteByte('?')
		} else {
			b.WriteByte(alias[0])
		}
		alias = alias[n:]
	}
	return approvalplan.CalledAs(b.String())
}

// cutNames joins names. With a limit it stops there and counts the rest, but
// always shows the first one.
func cutNames(names []string, limit int) string {
	all := strings.Join(names, ", ")
	if limit == 0 || len(all) <= limit || len(names) < 2 {
		return all
	}
	shown := len(names) - 1
	for shown > 1 && len(strings.Join(names[:shown], ", ")) > limit {
		shown--
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}

func buttonName(name string) string {
	if len(name) <= buttonNameBytes {
		return name
	}
	return name[:buttonNameBytes-len("…")] + "…"
}

// buttonNames is one server on a button: its first name, and how many other
// accounts of that machine the signature is good for.
func buttonNames(names []string) string {
	if len(names) == 1 {
		return buttonName(names[0])
	}
	return fmt.Sprintf("%s and %d more", buttonName(names[0]), len(names)-1)
}

// approveServers is the Approve button of a request whose servers are checked.
func approveServers(s ReviewSnapshot) string {
	targets := s.Check.Targets
	approve := approvalplan.GlyphCheck + " Approve "
	switch {
	case len(targets[0].Names) == 0:
		return approvalplan.GlyphCheck + " NOT ON YOUR LIST: remove the gate"
	case s.Transfer != nil:
		approve += buttonNames(targets[0].Names) + " → " + buttonNames(targets[1].Names)
	case oneServer(s.Check):
		approve += "on " + buttonNames(targets[0].Names)
	default:
		approve += fmt.Sprintf("on %d servers", len(listedNames(s.Check)))
	}
	return approve + ApproveSuffix(s)
}

// checked is what the signer's list says about one target, or nil.
func (s ReviewSnapshot) checked(step int) *approvalplan.CheckedServer {
	if s.Check == nil {
		return nil
	}
	i := slices.IndexFunc(s.Check.Targets, func(t approvalplan.CheckedServer) bool { return t.Step == step })
	if i < 0 {
		return nil
	}
	return &s.Check.Targets[i]
}

// nameOr is the list's name for a checked server, and else the one that a card
// without a check shows. Our own sentences never use the client's name for a
// server that the list knows.
func nameOr(t *approvalplan.CheckedServer, unchecked string) string {
	if t == nil || len(t.Names) == 0 {
		return unchecked
	}
	return strings.Join(t.Names, ", ")
}

// serverNotes is what the parts say about one checked server.
func serverNotes(t *approvalplan.CheckedServer) []string {
	switch {
	case t == nil:
		return nil
	case len(t.Names) == 0:
		return []string{unlistedLine(*t)}
	}
	notes := []string{"Server on your list: " + strings.Join(t.Names, ", ")}
	if t.CalledAs != "" {
		notes = append(notes, callsIt(*t))
	}
	switch {
	case t.ReadOnly && len(t.Names) == 1:
		notes = append(notes, "Your list has "+t.Names[0]+" as read-only.")
	case t.ReadOnly:
		notes = append(notes, "Your list has one of them as read-only.")
	}
	return notes
}

// check takes over the signer's lookup. Its names pass the same test as every
// other identity on a card.
func (b *builder) check(c *approvalplan.ServerCheck) *approvalplan.ServerCheck {
	if c == nil {
		return nil
	}
	for i, t := range c.Targets {
		field := fmt.Sprintf("server_check.targets[%d]", i)
		for _, name := range t.Names {
			b.identity(field+".names", name)
		}
		b.identity(field+".called_as", t.CalledAs)
	}
	return c
}

// validServers checks the signer's own facts about the servers against the
// request they are for: the lines above rely on them.
func (s ReviewSnapshot) validServers() bool {
	if !s.RegisterEffect.valid(s.Register != nil) {
		return false
	}
	if s.Transfer != nil {
		for _, end := range []TransferEnd{s.Transfer.Source, s.Transfer.Destination} {
			if !approvalplan.ValidKeyNote(end.KeyNote) || end.KeyNote == approvalplan.KeyNotListed && end.Target == nil {
				return false
			}
		}
	}
	if s.Enroll != nil {
		return s.Check == nil && !s.Legacy && s.Enroll.ValidateCard() == nil
	}
	if s.Check == nil {
		return true
	}
	steps, removes := []int{0}, false
	switch {
	case s.Grant != nil && !s.Grant.AutoSigns:
		return false
	case s.Transfer != nil:
		steps = []int{1, 2}
	case s.Steps != nil:
		steps = nil
		for _, step := range s.Steps {
			if step.Route.Signed() {
				steps = append(steps, step.Ordinal)
			}
		}
		removes = len(s.Steps) == 1 && renderDisplay(s.Steps[0].Command) == removeGate
	}
	return len(steps) > 0 && s.Check.Validate(steps, removes) == nil
}
