package tools

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/redact"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// This file is the work of the human-only `sshgate servers` command and of the
// last step of `sshgate add`: they propose servers for the list of the signer. A
// person approves each card. No MCP tool may reach it (TestNoToolSubmitsEnroll).
// It stores nothing: each run asks the servers and the signer again, and after
// each card it reads servers.json and the signer's list anew.

const (
	maxHostKeyText = 64 << 10
	// enrollSlack is how long the signer may take to settle a card: to save the
	// list after an approval, or to end a request that has expired.
	enrollSlack = 30 * time.Second

	enrollUnknownEnd = "The signer's answer did not arrive. If the card is still open, it can still be approved, and then it counts."
	enrollUnread     = "The signer's list was not read after the last card. To see what it says now: sshgate servers check"
	enrollElsewhere  = `Run "sshgate servers enroll" on every other machine and login that uses this signer.`
)

// ServersCeremony is what one `sshgate servers` or `sshgate add` command works
// with. Runner needs Servers, Phased and Approvals.
type ServersCeremony struct {
	Runner *Runner
	Out    io.Writer
	Lookup func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error)
	// check also tells the signer which keys the servers accept. A gate names
	// them by id only, so this takes the signer's keys to check its answer.
	SigningKeys func(context.Context) (SigningKeys, error)
	Report      func(context.Context, []aw.ServerReport) (stored []bool, err error)
	// LeaseCommand asks the signer for one lease, and waits for Enter on In.
	Lease func(ctx context.Context, account, fingerprint, pub string) (aw.ReadLease, error)
	In    io.Reader
}

// AddedServer is a server that `sshgate add` has just registered. The keys are
// its transfer keys, if they are new.
type AddedServer struct{ Alias, BoxPub, IDPub string }

// AddedEnding tells `sshgate add` what is left to do about the transfer keys.
type AddedEnding int

const (
	AddedDone         AddedEnding = iota // nothing
	AddedRegisterKeys                    // send them with the older request
	AddedNotDone                         // the server isn't on the list, so the signer takes no keys for it
)

// enrollHost is one server as the last look at servers.json and at the signer's
// list shows it. It is made anew for each look.
type enrollHost struct {
	alias  string
	name   string // alias, safe to print
	entry  registry.Entry
	line   ap.EnrollServer // what a card says about it
	asks   bool            // the signer can be asked about it
	cause  string          // why its host keys are not known
	down   bool            // it gave no answer when asked for them
	state  aw.ServerState  // Listed, ListedAs and NameTaken are about the stored host key alone
	claims []string        // listed servers, by name, that have another key which h prints

	// One of these, once it is placed:
	send   bool   // it goes on a card
	left   string // why it doesn't, though it should
	listed string // how the list has it

	lease     string // for check: whether its reads need one
	leaseFine bool
}

// serverID is what a server is known by here. Registered again it is another.
type serverID struct {
	alias, account, host, fingerprint string
	port                              int
	readOnly                          bool
}

func (h *enrollHost) id() serverID {
	return serverID{h.alias, h.entry.User, h.entry.Host, h.entry.Fingerprint, h.entry.Port, h.entry.ReadOnly}
}

type hostKeys struct {
	fingerprints []string
	cause        string // why there are none
	down         bool   // no answer at all
}

// enrolled reports whether the signer signs for h by this name.
func (h *enrollHost) enrolled() bool { return h.state.Listed && !h.state.NameTaken }

// listedName is the name that the list has for h, if it has h.
func (h *enrollHost) listedName() string { return cmp.Or(h.state.ListedAs, h.alias) }

type enrollRun struct {
	ServersCeremony
	names []string    // the servers that this command is about; none: all, and the last card turns checks on
	named bool        // the person chose them for enroll
	added AddedServer // the one that sshgate add has just registered

	// What the last look showed.
	all       []*enrollHost // every server in servers.json, by alias
	hosts     []*enrollHost // those of this command, the added one first
	known     bool          // the signer has answered
	on        bool          // it checks server names
	keepsKeys bool          // it keeps transfer keys

	// What can't change any more in this run.
	keys     map[serverID]hostKeys
	saved    map[string]bool   // servers, by alias, that were on a saved card
	tooLarge map[string]string // servers that no card can hold, and why
	said     map[string]string // the last line about each server
	warned   string            // the last line about what turning checks on does
	cards    int               // that a person was asked about
	carried  bool              // one of them only turned checks on
	most     int               // servers on the next card
	fewer    bool              // the person knows that cards hold fewer than they could
}

// ServersCommand runs `sshgate servers enroll` or `check` for the named
// servers, or for all, and returns its exit code.
func ServersCommand(ctx context.Context, ceremony ServersCeremony, verb string, names []string) int {
	c := newEnrollRun(ceremony)
	if verb != "enroll" && verb != "check" {
		c.tell("unknown servers command %q", verb)
		return 2
	}
	registered := c.Runner.Servers.List()
	for _, name := range names {
		if _, ok := registered[name]; !ok {
			c.tell("unknown server %.40q: it is not in %s", name, c.Runner.Servers.Path())
			return 1
		}
	}
	if len(registered) == 0 {
		c.tell("No server is registered in %s. If you expected some, check that path.", c.Runner.Servers.Path())
		return 1
	}
	c.names = names
	if verb == "check" {
		return c.checkServers(ctx)
	}
	c.named = len(names) > 0
	return c.enrollServers(ctx)
}

func newEnrollRun(ceremony ServersCeremony) *enrollRun {
	return &enrollRun{ServersCeremony: ceremony, most: ap.MaxEnrollServers,
		keys: map[serverID]hostKeys{}, saved: map[string]bool{}, tooLarge: map[string]string{}, said: map[string]string{}}
}

func newEnrollHost(alias string, entry registry.Entry) *enrollHost {
	h := &enrollHost{alias: alias, name: alias, entry: entry, line: ap.EnrollServer{ServerEntry: ap.ServerEntry{
		Name: alias, Account: entry.User, ReadOnly: entry.ReadOnly, Host: entry.Host, Port: entry.Port, Fingerprints: []string{entry.Fingerprint}}}}
	if !aliasPattern.MatchString(alias) && !ap.ValidServerName(alias) {
		h.name = fmt.Sprintf("%.40q", alias)
	}
	// One name that the list can't have would refuse a whole question.
	err := h.line.Validate()
	h.asks = err == nil
	switch {
	case !ap.ValidServerName(alias):
		h.cause = "its name can't be on the list: only letters, digits and . _ @ - : with a letter or digit at both ends. Rename it"
	case entry.Fingerprint == "":
		h.cause = "no host key is stored for it. Remove it from servers.json, then run: sshgate add"
	case err != nil:
		h.cause = "its entry in servers.json can't be used: " + fieldError(err)
	}
	return h
}

// nameTaken says what is wrong if the list has another server under h's name.
func (h *enrollHost) nameTaken() string {
	switch {
	case !h.state.NameTaken:
		return ""
	case h.state.Listed:
		return fmt.Sprintf("it is on the list as %s, and the list has another server as %s. Rename one of them", h.state.ListedAs, h.name)
	}
	return "the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll " + h.name +
		". If not, give this one another name in servers.json, then run: sshgate servers enroll <the new name>"
}

// claimed says why no card goes out for a server that prints the host key of
// another server on the list, or "". A person may ask for a card by h's name if
// the signer takes one: it then says what becomes of the listed server.
func (h *enrollHost) claimed(named bool) string {
	names := h.claims
	if h.state.Listed {
		names = append([]string{h.listedName()}, names...)
	}
	switch {
	case len(h.claims) == 0:
		return ""
	case len(names) > 1:
		return "it shows host keys that the list has for " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] +
			". It may be posing as one of them. If all are one server, take all but one off the list: /servers in Telegram, or the servers page"
	case names[0] != h.alias && h.state.NameTaken:
		return fmt.Sprintf("it shows a host key that the list has for %[1]s, and the list has another server as %[2]s. It may be posing as %[1]s. If the two are one server, call it %[1]s in servers.json too", names[0], h.name)
	case !named:
		return fmt.Sprintf("it shows a host key that the list has for %[1]s, but this machine knows it by another one. It may be posing as %[1]s. Only if the two are one server, run this, and compare the card with %[1]s's own console: sshgate servers enroll %[2]s", names[0], h.name)
	}
	return ""
}

// replaces is the listed server whose entry a card for h replaces, or "".
func (h *enrollHost) replaces() string {
	switch {
	case len(h.claims) > 0:
		return h.claims[0]
	case h.state.Listed:
		return h.listedName()
	case h.state.NameTaken:
		return h.alias
	}
	return ""
}

// fieldError is the part of a local refusal that says which field is wrong.
func fieldError(err error) string {
	if ce := (*ap.CodeError)(nil); errors.As(err, &ce) {
		return capability.BoundError(ce.Field + " " + ce.Msg)
	}
	return capability.BoundError(err.Error())
}

func (c *enrollRun) adding() bool { return c.added.Alias != "" }

func (c *enrollRun) turnsOn() bool { return len(c.names) == 0 }

func (c *enrollRun) tell(format string, args ...any) { fmt.Fprintf(c.Out, format+"\n", args...) }

// host is a server of this command as the last look showed it, or nil.
func (c *enrollRun) host(alias string) *enrollHost {
	if i := slices.IndexFunc(c.hosts, func(h *enrollHost) bool { return h.alias == alias }); i >= 0 {
		return c.hosts[i]
	}
	return nil
}

func enrollNames(hosts []*enrollHost, sep string, which func(*enrollHost) bool) string {
	var names []string
	for _, h := range hosts {
		if which == nil || which(h) {
			names = append(names, h.name)
		}
	}
	return strings.Join(names, sep)
}

func counted(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

// look reads servers.json and asks the signer about every server of this
// command. A server that can't be read is asked about by the key that this
// machine knows: the person must hear if it would get no signature.
func (c *enrollRun) look(ctx context.Context) error {
	c.known = false
	for again := true; again; { // reading host keys takes a while, and somebody may add a server meanwhile
		// List alone would go on with what it read before.
		if err := c.Runner.Servers.Load(); err != nil {
			return &serversFileError{err}
		}
		again = c.readServers(ctx)
	}
	return c.askList(ctx, c.hosts)
}

// serversFileError is why servers.json can't be used. The signer has no part in
// it.
type serversFileError struct{ err error }

func (e *serversFileError) Error() string {
	return "servers.json can't be used: " + capability.BoundError(e.err.Error())
}

// readServers reads servers.json, and the host keys that this run doesn't have
// yet. It reports whether there were any: then it must run again.
func (c *enrollRun) readServers(ctx context.Context) bool {
	c.all, c.hosts = nil, nil
	for alias, entry := range c.Runner.Servers.List() {
		c.all = append(c.all, newEnrollHost(alias, entry))
	}
	slices.SortFunc(c.all, func(a, b *enrollHost) int { return strings.Compare(a.alias, b.alias) })
	var unread []*enrollHost
	for _, h := range c.all {
		if len(c.names) > 0 && !slices.Contains(c.names, h.alias) {
			continue
		}
		if h.alias == c.added.Alias {
			c.hosts = slices.Insert(c.hosts, 0, h)
		} else {
			c.hosts = append(c.hosts, h)
		}
		if read, ok := c.keys[h.id()]; ok {
			h.line.Fingerprints, h.cause, h.down = read.fingerprints, read.cause, read.down
		} else if h.cause == "" {
			unread = append(unread, h)
		}
	}
	if len(unread) == 0 {
		return false
	}
	c.tell("Reading the host keys of %s...", counted(len(unread), "server"))
	probeEach(unread, func(h *enrollHost) {
		out, exit, err := askGate(ctx, c.Runner.Phased, h.entry, sigwire.HostKeysCommand, maxHostKeyText)
		if err != nil {
			h.cause, h.down = unreachableText(err), true
			return
		}
		var shown []string
		if shown, h.cause = hostKeysFromOutput(out, h.entry.Fingerprint, exit); h.cause == "" {
			h.line.Fingerprints = shown
		}
	})
	for _, h := range unread {
		c.keys[h.id()] = hostKeys{h.line.Fingerprints, h.cause, h.down}
	}
	return true
}

// hostKeysFromOutput finds the fingerprints that a card can show in what
// sigwire.HostKeysCommand wrote, or says why there are none. stored is the host
// key that the SSH handshake has shown.
func hostKeysFromOutput(out []byte, stored string, exit int) (fingerprints []string, cause string) {
	certified := false
	for line := range bytes.Lines(out) {
		key, _, _, _, err := cryptossh.ParseAuthorizedKey(line)
		if err != nil {
			continue
		}
		fingerprint := hostkey.Fingerprint(key)
		if _, ok := key.(*cryptossh.Certificate); ok {
			// ssh-keygen prints another fingerprint for it than the gate uses.
			certified = certified || fingerprint == stored
			continue
		}
		if key.Type() == "ssh-dss" && fingerprint != stored {
			continue // a new ssh-keygen skips it
		}
		fingerprints = append(fingerprints, fingerprint)
	}
	if bytes.Contains(out, []byte(redact.MarkerPrefix)) {
		// The gate cut a long key out of the answer, perhaps this one.
		fingerprints = append(fingerprints, stored)
	}
	slices.Sort(fingerprints)
	fingerprints = slices.Compact(fingerprints)
	switch {
	case certified:
		return nil, "it is known here by a host certificate, which can't be compared on a card"
	case len(fingerprints) == 0:
		return nil, fmt.Sprintf("it showed no host key (exit %d)", exit)
	case !slices.Contains(fingerprints, stored):
		return nil, "it doesn't show the host key that this machine knows it by. Signed commands fail there too. If its sshd uses a HostKey from another folder, copy that .pub file to /etc/ssh/ssh_host_extra_key.pub on its own console"
	case len(fingerprints) > ap.MaxServerKeys:
		return nil, fmt.Sprintf("it has more than %d host keys", ap.MaxServerKeys)
	}
	return fingerprints, ""
}

// askList asks the signer what its list says about hosts, as a card would
// describe them. A server can print any key, also another server's, so if it
// prints several and they aren't exactly those of one listed server, each is
// asked about alone: only the stored one says who the server is.
func (c *enrollRun) askList(ctx context.Context, hosts []*enrollHost) error {
	type question struct {
		h   *enrollHost
		key string // "" for all
	}
	ask := func(questions []question) error {
		for batch := range slices.Chunk(questions, ap.MaxEnrollServers) {
			queries := make([]aw.ServerQuery, len(batch))
			for i, q := range batch {
				queries[i] = aw.ServerQuery(q.h.line.ServerEntry)
				if q.key != "" {
					queries[i].Fingerprints = []string{q.key}
				}
			}
			answer, err := c.Lookup(ctx, queries)
			if err == nil && len(answer.Servers) != len(batch) {
				err = errors.New("it left some of them out")
			}
			if err != nil {
				return err
			}
			c.known, c.on, c.keepsKeys = true, answer.Checks, answer.TransferKeys
			for i, q := range batch {
				q.h.answered(q.key, answer.Servers[i])
			}
		}
		return nil
	}
	var whole, single []question
	for _, h := range hosts {
		if h.asks {
			whole = append(whole, question{h, ""})
		}
	}
	if err := ask(whole); err != nil {
		return err
	}
	for _, q := range whole {
		if h := q.h; h.state.Listed && h.state.Differs && len(h.line.Fingerprints) > 1 {
			h.state.Listed, h.state.ListedAs = false, ""
			for _, key := range h.line.Fingerprints {
				single = append(single, question{h, key})
			}
		}
	}
	if err := ask(single); err != nil {
		return err
	}
	for _, h := range hosts {
		if !h.state.Listed {
			h.state.Differs, h.state.Details = false, false
		}
		own := h.listedName()
		slices.Sort(h.claims)
		h.claims = slices.DeleteFunc(slices.Compact(h.claims), func(name string) bool { return h.state.Listed && name == own })
	}
	return nil
}

// answered takes in what the list says about h with all its keys, or with one.
func (h *enrollHost) answered(key string, s aw.ServerState) {
	switch {
	case key == "":
		h.state, h.claims = s, nil
	case key == h.entry.Fingerprint:
		h.state.Listed, h.state.ListedAs, h.state.NameTaken = s.Listed, s.ListedAs, s.NameTaken
	case s.Listed:
		h.claims = append(h.claims, cmp.Or(s.ListedAs, h.alias))
	}
}

// place decides for each server whether it goes on a card. Without its name on
// the command line a server neither takes another server's name nor gives up
// its own: a second login may know both by other names.
func (c *enrollRun) place() {
	for _, h := range c.hosts {
		s, saved, added := h.state, c.saved[h.alias], h.alias == c.added.Alias
		named, as := c.named && !saved, ""
		if s.ListedAs != "" {
			as = " as " + s.ListedAs
		}
		switch {
		case h.cause != "" && h.enrolled() && named && as != "" && !added:
			h.left = "it is still on the list" + as + ", and the name can't be changed now: " + h.cause
		case h.cause != "" && h.enrolled():
			h.listed = "on the list" + as + ", but not compared: " + h.cause
		case h.cause != "":
			h.left = h.cause
		case h.claimed(named) != "":
			h.left = h.claimed(named)
		case s.NameTaken && (s.Listed || saved || !named && !added):
			h.left = h.nameTaken()
		case s.Listed && !s.Differs && !(named && (as != "" || s.Details)):
			h.listed = "on the list" + as
			if s.Details && as == "" {
				h.listed = "on the list, with another address or read-only setting"
			}
		case saved:
			h.left = "it was on a card of this run already, and the list has changed since"
		case c.tooLarge[h.alias] != "":
			h.left = c.tooLarge[h.alias]
		default:
			h.send = true
			if s.Listed && !named {
				h.line.Name = h.listedName()
			}
			if added && c.keepsKeys {
				h.line.BoxPub, h.line.IDPub = c.added.BoxPub, c.added.IDPub
			}
		}
	}
	// On two cards the second name for one server would read as a rename.
	clash := map[*enrollHost]string{}
	for _, h := range c.hosts {
		for _, o := range c.all {
			if h == o || !h.send || clash[h] != "" {
				continue
			}
			first, second := h, o
			if o.alias < h.alias {
				first, second = o, h
			}
			switch why := sameServer(h, o); {
			case why != "":
				clash[h] = fmt.Sprintf(why, first.name, second.name, o.name)
			case ap.ValidServerName(o.alias) && strings.EqualFold(h.alias, o.alias), o.send && strings.EqualFold(h.line.Name, o.line.Name):
				clash[h] = fmt.Sprintf("%s and %s would be one name on the list. Rename one of them", first.name, second.name)
			}
		}
	}
	for h, why := range clash {
		h.send, h.left = false, why
	}
}

// sameServer says, as a format for both names and o's, why h can't go on a card
// beside o, or "". Neither has to be the server whose key it prints, so a key
// that only h prints is held against h alone.
func sameServer(h, o *enrollHost) string {
	if h.entry.User != o.entry.User || h.entry.Fingerprint == "" || o.entry.Fingerprint == "" {
		return ""
	}
	shows := func(a *enrollHost, key string) bool {
		return key == a.entry.Fingerprint || slices.Contains(a.line.Fingerprints, key)
	}
	hShows, oShows := shows(h, o.entry.Fingerprint), shows(o, h.entry.Fingerprint)
	switch {
	case hShows && oShows:
		return "%[1]s and %[2]s have the same host key and account. One server: remove one name. Two: each needs its own host keys"
	case hShows:
		return "it shows the host key that this machine knows %[3]s by. One server: remove one name. Two: this one may be posing as %[3]s"
	case !oShows && slices.ContainsFunc(h.line.Fingerprints, func(key string) bool { return shows(o, key) }):
		return "%[1]s and %[2]s show the same host key, but this machine knows neither by it. One server: remove one name. Two: each needs its own host keys"
	}
	return ""
}

// placeText says what becomes of h.
func (h *enrollHost) placeText() string {
	switch {
	case h.left != "":
		return "not done: " + h.left
	case !h.send:
		return h.listed
	}
	text, keys := "to enroll, ", counted(len(h.line.Fingerprints), "host key")
	if h.line.Name != h.alias {
		text = "to enroll under its name on the list, " + h.line.Name + ", "
	}
	if len(h.claims) > 0 {
		keys += ". The list has " + h.claims[0] + " with some of them: the card changes that server"
		if h.claims[0] != h.alias {
			keys += " and renames it"
		}
	}
	if h.state.NameTaken && !slices.Contains(h.claims, h.line.Name) {
		keys += ". The list has another server or account under this name: the card replaces that one. If that one is still in use, tap Deny and give this one another name in servers.json"
	}
	return text + keys
}

// sayPlaces prints a line about each server, and later only what is new. What a
// saved card did is no news.
func (c *enrollRun) sayPlaces() {
	var lines []string
	add := func(name, text string) { lines = append(lines, "  "+name+": "+text) }
	first := len(c.said) == 0
	for _, h := range c.hosts {
		text := h.placeText()
		if c.said[h.alias] != text && !(c.saved[h.alias] && h.listed != "") {
			add(h.name, text)
		}
		c.said[h.alias] = text
	}
	for _, alias := range slices.Sorted(maps.Keys(c.said)) {
		if c.host(alias) == nil {
			add(newEnrollHost(alias, registry.Entry{}).name, "no longer in servers.json")
			delete(c.said, alias)
		}
	}
	if len(lines) > 0 && !first {
		c.tell("This has changed:")
	}
	for _, line := range lines {
		c.tell("%s", line)
	}
}

func (c *enrollRun) enrollServers(ctx context.Context) int {
	err := c.sendCards(ctx)
	switch {
	case err != nil && c.cards == 0:
		c.tell("%s", listRefusal(err))
		return 1
	case !c.known && c.cards == 0:
		return 1 // not one server that the list could have
	case err != nil || !c.known:
		c.tell(enrollUnread)
		return 1
	case c.on:
		c.sayChecksOn(!c.named)
	case c.named:
		c.tell("Checks are still off. To enroll the rest and turn them on: sshgate servers enroll")
	default:
		c.tell("Checks are still off. To go on: sshgate servers enroll")
	}
	todo := slices.ContainsFunc(c.hosts, func(h *enrollHost) bool { return h.listed == "" })
	return exitUnless(!todo && (c.named || c.on))
}

func (c *enrollRun) sayChecksOn(everyLogin bool) {
	text := "Checks are on: a server that is not on the list gets no signature."
	if names := enrollNames(c.hosts, ", ", func(h *enrollHost) bool { return !h.enrolled() }); names != "" {
		text += " Not enrolled yet: " + names
	}
	c.tell("%s", text)
	if everyLogin {
		c.tell(enrollElsewhere)
	}
}

// uncovered lists the servers that get no signature once the servers to send are
// saved and checks are on, though this machine asks for some. A read-only server
// gets none anyway.
func (c *enrollRun) uncovered() []*enrollHost {
	return slices.DeleteFunc(slices.Clone(c.hosts), func(h *enrollHost) bool {
		dropped := slices.ContainsFunc(c.hosts, func(o *enrollHost) bool {
			return o != h && o.send && strings.EqualFold(o.replaces(), h.listedName()) &&
				(o.entry.User != h.entry.User || !slices.Contains(o.line.Fingerprints, h.entry.Fingerprint))
		})
		return h.entry.ReadOnly || h.send || h.enrolled() && !dropped
	})
}

func (c *enrollRun) turnOnText() string {
	if names := enrollNames(c.uncovered(), ", ", nil); names != "" {
		return "This turns checks on. After it these get no signature until you enroll them: " + names
	}
	return "This turns checks on."
}

// enrollCard is one card: servers to send, or one that is listed already and
// only carries the turn of the checks.
type enrollCard struct {
	hosts  []*enrollHost
	left   int // cards after it
	turnOn bool
}

// sendCards asks for one card after the other, until nothing is left to send or
// a card is not saved. A card can be open for an hour, so each turn of the loop
// looks at servers.json and at the list again and decides from that alone. Each
// server goes on one saved card at most. The error says why the list could not
// be read.
func (c *enrollRun) sendCards(ctx context.Context) error {
	var card *enrollCard
	var end cardEnd
	for {
		goOn, err := true, c.look(ctx)
		if card != nil {
			goOn = c.settle(card, end, err)
		}
		switch {
		case err != nil && c.cards > 0 && c.adding() && !errors.As(err, new(*serversFileError)):
			c.tell("The signer did not say which servers are on its list: %s", addedCause(err))
		case err != nil && c.cards > 0:
			c.tell("%s", listRefusal(err))
		}
		if err != nil {
			return err
		}
		c.place()
		if !goOn {
			return nil
		}
		c.sayPlaces()
		if card = c.nextCard(); card == nil {
			return nil
		}
		end = c.askForCard(ctx, card)
		switch {
		case end.kind == cardNotAsked:
			c.tell("No approval was asked for: %s", end.text)
			return nil
		case end.kind == cardUnknown && ctx.Err() != nil:
			c.tell(enrollUnknownEnd)
			return ctx.Err()
		case end.kind == cardTooLarge:
			c.shrink(card, end.text)
			card = nil
		}
	}
}

// shrink answers a card that was too large, which nobody has seen: the next one
// holds half as many servers. One that is too large alone is left out.
func (c *enrollRun) shrink(card *enrollCard, why string) {
	n := len(card.hosts)
	if n == 1 {
		c.tooLarge[card.hosts[0].alias] = why
		c.most = ap.MaxEnrollServers
		return
	}
	if !c.fewer {
		c.fewer = true
		c.tell("The signer can't show so many servers on one card. Asking for fewer at a time.")
	}
	c.most = n / 2
}

// nextCard is the card to ask for now, or nil. Earlier than on the last one,
// checks would take their signatures from the servers on the cards after it.
// sshgate add turns them on only if no server in use loses its own, and asks for
// no other server if the new one can't go on a card.
func (c *enrollRun) nextCard() *enrollCard {
	if !c.known {
		return nil
	}
	if added := c.host(c.added.Alias); c.adding() && !c.saved[c.added.Alias] && (added == nil || !added.send) {
		return nil
	}
	send := slices.DeleteFunc(slices.Clone(c.hosts), func(h *enrollHost) bool { return !h.send })
	hosts := send[:min(c.most, len(send))]
	rest := send[len(hosts):]
	card := &enrollCard{hosts: hosts, turnOn: c.turnsOn() && !c.on && len(rest) == 0 && (!c.adding() || len(c.uncovered()) == 0)}
	if len(hosts) > 0 {
		card.left = (len(rest) + c.most - 1) / c.most
		return card
	}
	if !card.turnOn || c.carried {
		return nil
	}
	carrier := c.carrier()
	if carrier == nil {
		c.tell("No server can go on a card.")
		return nil
	}
	card.hosts = []*enrollHost{carrier}
	return card
}

// carrier is a server that is on the list already and can go on a card that
// only turns checks on.
func (c *enrollRun) carrier() *enrollHost {
	var found *enrollHost
	for _, h := range c.hosts {
		if h.cause == "" && h.listed != "" && h.state.ListedAs == "" && c.tooLarge[h.alias] == "" && (found == nil || found.state.Details && !h.state.Details) {
			found = h
		}
	}
	return found
}

type cardEnd struct {
	kind cardEndKind
	text string // why, for the last three
}

type cardEndKind int

const (
	cardUnknown  cardEndKind = iota // it may still be approved
	cardSaved                       // the signer says so
	cardNotSaved                    // it ended
	cardNotAsked                    // it can't be asked for
	cardTooLarge
)

// askForCard asks for one approval and waits until it is settled or can't be
// approved any more. It prints nothing about a card that is too large.
func (c *enrollRun) askForCard(ctx context.Context, card *enrollCard) cardEnd {
	lines := make([]ap.EnrollServer, len(card.hosts))
	for i, h := range card.hosts {
		lines[i] = h.line
	}
	job, _, err := c.Runner.newSyncJob("", func(o jobplan.DraftOptions) (ap.ApprovalDraft, error) {
		return jobplan.BuildEnrollServers(o, lines, card.turnOn)
	})
	if err != nil {
		var ce *ap.CodeError
		if errors.As(err, &ce) && ce.Code == ap.CodeRequestTooLarge {
			return cardEnd{cardTooLarge, fieldError(err)}
		}
		return cardEnd{cardNotAsked, fieldError(err)}
	}
	res, taken := job.submit(ctx)
	var refused cardEnd
	if !taken {
		if refused = refusedCardEnd(res); refused.kind == cardTooLarge {
			return refused
		}
	}
	if text := c.turnOnText(); c.turnsOn() && !c.on && (card.turnOn || !c.adding()) && text != c.warned {
		c.tell("%s", text)
		c.warned = text
	}
	c.cards++
	c.tell("Asking for approval, card %d of %d: %s", c.cards, c.cards+card.left, enrollNames(card.hosts, ", ", nil))
	if !taken {
		return refused
	}
	expires := job.summary.RequestExpiresAt
	c.tell("Before you approve, compare the host keys on the card with each server's own console. Waiting until %s.", expires.Local().Format("15:04"))
	c.tell("You can stop this command: the card stays open, and an approval still counts.")
	now := job.now()
	if _, ok := job.wait(ctx, ap.Acquire(now, expires.Add(enrollSlack), expires.Sub(now.Wall)+enrollSlack)); !ok {
		return decidedCardEnd(job.summary)
	}
	// The signer saves the list right after the decision.
	saveEnd := ap.Acquire(job.now(), job.now().Wall.Add(enrollSlack), enrollSlack)
	var backoff syncBackoff
	for job.summary.Enrollment == nil && !saveEnd.Passed(job.now()) {
		if s, err := c.Runner.Approvals.Get(ctx, job.draft.RequestID); err == nil && s.Enrollment != nil {
			job.summary = s
			break
		}
		if job.sleep(ctx, backoff.next()) != nil {
			break
		}
	}
	return decidedCardEnd(job.summary)
}

// refusedCardEnd is the end of a card that the signer did not take.
func refusedCardEnd(res syncResult) cardEnd {
	var wire *aw.WireError
	switch {
	case errors.Is(res.err, signpkg.ErrVerdictUnknown), errors.Is(res.err, context.Canceled):
		return cardEnd{kind: cardUnknown}
	case errors.As(res.err, &wire) && wire.Code == ap.CodeRequestTooLarge:
		return cardEnd{cardTooLarge, capability.BoundError(wire.Message)}
	case errors.As(res.err, &wire) && refusalSentence(wire.Message) != wire.Message:
		return cardEnd{cardNotSaved, capability.BoundError(refusalSentence(wire.Message))}
	}
	return cardEnd{cardNotSaved, keysetApprovalEnding(res)}
}

// decidedCardEnd is the end of a card that the signer took.
func decidedCardEnd(s ap.Summary) cardEnd {
	switch s.ApprovalStatus {
	case ap.ApprovalDenied:
		return cardEnd{cardNotSaved, "it was declined."}
	case ap.ApprovalExpired:
		return cardEnd{cardNotSaved, "it expired before anyone approved it."}
	case ap.ApprovalCanceled:
		return cardEnd{cardNotSaved, "it was canceled."}
	case ap.ApprovalError:
		return cardEnd{cardNotSaved, "the signer could not ask anyone for it."}
	}
	if s.ApprovalStatus != ap.ApprovalApproved || s.Enrollment == nil {
		return cardEnd{kind: cardUnknown}
	}
	if s.Enrollment.State == ap.EnrollApplied {
		return cardEnd{kind: cardSaved}
	}
	switch s.Enrollment.Reason {
	case ap.EnrollListChanged:
		return cardEnd{cardNotSaved, "the signer's list changed after the card was made."}
	case ap.EnrollWriteFailed:
		return cardEnd{cardNotSaved, "the signer could not save the list."}
	}
	return cardEnd{cardNotSaved, "the signer restarted."}
}

// settle prints what became of a card, and reports whether the next one may go
// out. What the list says now is the result, the card's end only gives the
// reason. After a card that somebody declined none may.
func (c *enrollRun) settle(card *enrollCard, end cardEnd, err error) bool {
	shown := err == nil && (!card.turnOn || c.on)
	var now []string
	for _, was := range card.hosts {
		h := c.host(was.alias)
		switch {
		case err != nil:
		case h == nil || h.id() != was.id(): // gone from servers.json, so nobody asked the list
			shown = shown && end.kind == cardSaved
			c.saved[was.alias] = c.saved[was.alias] || was.send && end.kind == cardSaved
		case !h.state.Listed || !strings.EqualFold(h.listedName(), was.line.Name) || h.state.Differs || h.state.Details:
			shown = false
		case was.send && end.kind != cardNotSaved:
			c.saved[h.alias] = true
			if was.line.Name != h.alias {
				now = append(now, h.name+" as "+was.line.Name)
			} else {
				now = append(now, h.name)
			}
		}
	}
	if len(now) > 0 {
		c.tell("On the signer's list now: %s", strings.Join(now, ", "))
	}
	c.most = min(2*c.most, ap.MaxEnrollServers)
	switch {
	case end.kind == cardNotSaved:
		c.tell("Nothing from this card was saved: %s", end.text)
	case shown:
		c.carried = c.carried || !card.hosts[0].send
		return true
	case end.kind == cardUnknown:
		c.tell(enrollUnknownEnd)
	case err == nil && c.known:
		c.tell("The signer says that it saved this card, but its list does not show that. To see what it says: sshgate servers check")
	}
	return false
}

// checkServers prints what the list says about each server, and whether its reads
// need a lease. It asks for no approval.
func (c *enrollRun) checkServers(ctx context.Context) int {
	if err := c.look(ctx); err != nil {
		c.tell("%s", listRefusal(err))
		return 1
	}
	c.place()
	probeEach(c.hosts, func(h *enrollHost) {
		if h.lease = "unknown"; h.asks && !h.down {
			h.lease, h.leaseFine = c.leaseWord(ctx, h)
		}
	})
	named := len(c.names) > 0
	todo, rename, send := false, false, false
	for _, h := range c.hosts {
		text := h.listed
		switch {
		case h.left != "":
			text = h.left
		case h.send && h.state.ListedAs != "":
			text, rename = "on the list as "+h.state.ListedAs+", but changed", true
		case h.send && h.state.Listed:
			text = "on the list, but changed"
		case h.send:
			text = "NOT on the list"
		}
		todo, send = todo || text != h.listed || h.cause != "" || !h.leaseFine, send || h.send
		c.tell("  %s: %s\n    read lease: %s", h.name, text, h.lease)
	}
	if !c.known {
		return 1
	}
	c.reportKeys(ctx)
	if c.on {
		c.sayChecksOn(false)
	} else {
		c.tell("Checks are off: the signer signs for any server name.")
	}
	switch {
	case !c.on && !named:
		c.tell("To enroll every server and turn checks on: sshgate servers enroll")
	case rename: // by its name it would be renamed
		c.tell("To enroll what is missing or changed: sshgate servers enroll")
	case send:
		c.tell("To enroll what is missing or changed: sshgate servers enroll %s", enrollNames(c.hosts, " ", func(h *enrollHost) bool { return h.send }))
	}
	return exitUnless(!todo && (named || c.on))
}

// reportKeys asks the listed servers of this command that take writes which
// signing keys they accept, and tells the signer.
func (c *enrollRun) reportKeys(ctx context.Context) {
	if c.SigningKeys == nil || c.Report == nil {
		return
	}
	run := &keysetRun{KeysetCeremony: KeysetCeremony{Runner: c.Runner, Report: c.Report, Out: c.Out}}
	var ask []*keysetHost
	for _, h := range c.hosts {
		if h.entry.ReadOnly {
			continue
		}
		host := &keysetHost{name: h.name, alias: h.alias, entry: h.entry}
		run.hosts = append(run.hosts, host)
		if h.cause == "" && h.state.Listed { // it can be reached, and the signer takes a report on it
			ask = append(ask, host)
		}
	}
	if len(ask) > 0 {
		var err error
		run.answer, err = c.SigningKeys(ctx)
		cause := ""
		switch {
		case errors.Is(err, aw.ErrSignerIncompatible):
			return
		case wireCode(err, ap.CodeInvalidRequest):
			cause = "it doesn't know the file of its signing key"
		case err != nil:
			cause = keyReportCause(err)
		case run.answer.Unusable:
			cause = "it can't read its key file"
		case run.answer.Restart:
			cause = "it has a new key on disk but still signs with the old one. Restart it first"
		default:
			if err := run.readSignerAnswer(); err != nil {
				cause = "its answer about its keys makes no sense: " + err.Error()
			}
		}
		if cause != "" {
			c.tell("The signer took no key ids: %s.", cause)
			return
		}
		run.probeKeysets(ctx, ask)
	}
	run.reportKeys(ctx)
}

// listRefusal says why the signer did not answer about its list, and what to do.
func listRefusal(err error) string {
	var wire *aw.WireError
	isWire := errors.As(err, &wire)
	switch {
	case errors.As(err, new(*serversFileError)):
		return err.Error()
	case errors.Is(err, aw.ErrSignerIncompatible) && isWire:
		// The forwarder on this machine answered: it knows the request.
		return "The signer server is older than v0.4 and keeps no server list. Update the signer server, then run this command again."
	case errors.Is(err, aw.ErrSignerIncompatible):
		return "The signer is older than v0.4 and keeps no server list. Update the signer, then run this command again."
	case isWire && refusalSentence(wire.Message) != wire.Message:
		return capability.BoundError(refusalSentence(wire.Message))
	}
	if text := signerAccessRefusal(err); text != "" {
		return text
	}
	return "The signer did not say which servers are on its list: " + capability.BoundError(err.Error()) + ". Check the signer, then run this command again."
}

// EnrollAddedServer is the last step of `sshgate add`: it asks for the approval
// that puts the new server and its transfer keys on the signer's list. While
// checks are off it asks for every other server of servers.json too, so that
// the first new server turns them on. It prints what became of the list; the
// server stays registered whatever that is.
func EnrollAddedServer(ctx context.Context, ceremony ServersCeremony, added AddedServer) AddedEnding {
	c := newEnrollRun(ceremony)
	c.added, c.names = added, []string{added.Alias}
	entry, ok := c.Runner.Servers.Get(added.Alias)
	if !ok {
		c.tell("The signer's list was not read: %.40q is not in %s", added.Alias, c.Runner.Servers.Path())
		return AddedNotDone
	}
	h := newEnrollHost(added.Alias, entry)
	if entry.ReadOnly {
		c.tell("A read-only server needs no signature. To put it on the signer's list too: sshgate servers enroll %s", h.name)
		return AddedDone
	}
	// register is the ending when the signer takes the keys without a card,
	// notDone the one when it doesn't, or when a person declined: the older
	// request would ask again.
	register, notDone := AddedDone, AddedNotDone
	if added.BoxPub != "" {
		register = AddedRegisterKeys
	}
	if !h.asks {
		c.tell("Not on the signer's list: %s", h.cause)
		return register
	}
	err := c.look(ctx)
	if errors.Is(err, aw.ErrSignerIncompatible) {
		return register
	}
	if err == nil {
		if added.BoxPub != "" && !c.keepsKeys {
			c.tell("This signer keeps no transfer keys, so no transfers with %s are possible.", h.name)
			register, notDone = AddedDone, AddedDone
		}
		c.place()
		if now := c.host(added.Alias); now != nil && now.send {
			if !c.on {
				c.names = nil
			}
			err = c.sendCards(ctx)
		}
	}

	now := c.host(added.Alias)
	if now != nil {
		h = now
	}
	later := func(what, cause string) {
		if cause != "" {
			c.tell("%s: %s", what, cause)
		}
		switch command := "sshgate servers enroll"; {
		case strings.HasSuffix(cause, command+" "+h.name):
		case h.state.ListedAs != "" || len(h.claims) > 0: // by its own name it would be renamed
			c.tell("To enroll it later: %s", command)
		case added.BoxPub != "" && c.keepsKeys && c.on && !h.state.Listed:
			// The signer may still have the keys of an earlier install, and the card
			// of servers enroll would show those.
			c.tell("To enroll it later, run the xfer-register command below: its card has the new transfer keys")
		case added.BoxPub != "" && c.keepsKeys && c.cards > 0 && !h.state.Listed: // the same, but no card comes with checks off
			c.tell("To enroll it later: first run the xfer-register command below, then %s %s", command, h.name)
		default:
			c.tell("To enroll it later: %s %s", command, h.name)
		}
	}
	switch {
	case err != nil && c.cards == 0:
		later("The signer's list was not read", addedCause(err))
		return notDone
	case c.cards == 0 && now == nil:
		c.tell("%s is no longer in %s", h.name, c.Runner.Servers.Path())
		return notDone
	case err != nil || !c.known:
		c.tell(enrollUnread)
		if c.saved[h.alias] {
			return AddedDone
		}
		return notDone
	case c.cards == 0 && h.listed != "":
		c.tell("%s is already %s", h.name, strings.Replace(h.listed, "the list", "the signer's list", 1))
		return register
	case c.cards == 0 && h.left != "" && h.state.Listed:
		later("No card goes out for "+h.name, h.left)
		return register
	case c.cards == 0 && h.left != "":
		later("Not on the signer's list", h.left)
		if !c.on {
			return register // the older request is not checked against the list
		}
		return notDone
	case c.on && c.turnsOn():
		c.sayChecksOn(true)
	case !c.on:
		if open := enrollNames(c.hosts, ", ", func(o *enrollHost) bool { return !o.entry.ReadOnly && !o.enrolled() }); open != "" {
			c.tell("Not on the signer's list: %s", open)
		}
		c.tell("Checks stay off. To turn them on, run: sshgate servers enroll")
	}
	switch {
	case now != nil && h.listed == "":
		later("", "")
	case c.saved[h.alias]:
		return AddedDone
	}
	return notDone
}

// addedCause is why the signer did not answer, for a command that has done its
// own work: "run this command again" would be wrong advice there.
func addedCause(err error) string {
	var wire *aw.WireError
	switch {
	case errors.Is(err, signpkg.ErrUnreachable):
		return "the signer can't be reached"
	case errors.Is(err, signpkg.ErrSignerPermission):
		return "your login may not use the signer's socket. Log out and in again after joining the group sshgatesigner"
	case errors.As(err, &wire):
		return capability.BoundError(refusalSentence(wire.Message))
	}
	return capability.BoundError(err.Error())
}
