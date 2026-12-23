package tools

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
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
)

// This file is the work of the human-only `sshgate servers` command and of the
// last step of `sshgate add`: they propose servers for the list of the signer. A
// person approves each card. No MCP tool may reach it (TestNoToolSubmitsEnroll).
// It stores nothing: each run asks the servers and the signer again.

const (
	// hostKeyCommand shows the keys for which the gate accepts a signature. It
	// is a read for the classifier, also of older gates.
	hostKeyCommand = "grep -h . " + hostkey.DefaultHostKeyGlob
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

type enrollHost struct {
	alias  string
	name   string // alias, safe to print
	entry  registry.Entry
	named  bool            // the person named this server
	line   ap.EnrollServer // what a card says about it
	asks   bool            // the signer can be asked about it
	cause  string          // why its host keys are not known
	state  aw.ServerState  // Listed, ListedAs and NameTaken are about the stored host key alone
	claims []string        // listed servers, by name, that have another key which h prints
	added  bool            // sshgate add has just registered it, and it isn't listed
	send   bool            // it goes on a card
	left   string          // why it doesn't, though it should
	listed string          // how the list has it
}

// enrolled reports whether the signer signs for h by this name.
func (h *enrollHost) enrolled() bool { return h.state.Listed && !h.state.NameTaken }

// listedName is the name that the list has for h, if it has h.
func (h *enrollHost) listedName() string { return cmp.Or(h.state.ListedAs, h.line.Name) }

// settled reports whether a card for h would change nothing.
func (h *enrollHost) settled() bool {
	return h.enrolled() && h.state.ListedAs == "" && !h.state.Differs && !h.state.Details
}

type enrollRun struct {
	ServersCeremony
	all       []*enrollHost // every server in servers.json, by alias
	hosts     []*enrollHost // those that this command is about
	adding    bool          // this is the end of sshgate add
	known     bool          // the signer has answered, and no card went out since
	on        bool          // it checks server names
	keepsKeys bool          // it keeps transfer keys
}

// ServersCommand runs `sshgate servers enroll` or `check` for the named
// servers, or for all, and returns its exit code.
func ServersCommand(ctx context.Context, ceremony ServersCeremony, verb string, names []string) int {
	c := newEnrollRun(ceremony)
	if verb != "enroll" && verb != "check" {
		c.tell("unknown servers command %q", verb)
		return 2
	}
	for _, name := range names {
		h := c.enrollHost(name)
		if h == nil {
			c.tell("unknown server %.40q: it is not in %s", name, c.Runner.Servers.Path())
			return 1
		}
		h.named = true
	}
	c.hosts = c.all
	if len(names) > 0 {
		c.hosts = slices.DeleteFunc(slices.Clone(c.all), func(h *enrollHost) bool { return !h.named })
	}
	if len(c.hosts) == 0 {
		c.tell("No server is registered in %s. If you expected some, check that path.", c.Runner.Servers.Path())
		return 1
	}
	if err := c.lookAtServers(ctx, c.hosts); err != nil {
		c.tell("%s", listRefusal(err))
		return 1
	}
	if verb == "check" {
		return c.checkServers(len(names) > 0)
	}
	return c.enrollServers(ctx, len(names) > 0)
}

func newEnrollRun(ceremony ServersCeremony) *enrollRun {
	c := &enrollRun{ServersCeremony: ceremony}
	for alias, entry := range c.Runner.Servers.List() {
		c.all = append(c.all, newEnrollHost(alias, entry))
	}
	slices.SortFunc(c.all, func(a, b *enrollHost) int { return strings.Compare(a.alias, b.alias) })
	return c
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
	return "the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll " + h.name
}

// claimed says why no card goes out for a server that prints the host key of
// another server on the list, or "". A person may ask for a card by h's name if
// the signer takes one: it then says what becomes of the listed server.
func (h *enrollHost) claimed() string {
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
	case names[0] != h.line.Name && h.state.NameTaken:
		return fmt.Sprintf("it shows a host key that the list has for %[1]s, and the list has another server as %[2]s. It may be posing as %[1]s. If the two are one server, call it %[1]s in servers.json too", names[0], h.name)
	case !h.named:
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
		return h.line.Name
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

func (c *enrollRun) tell(format string, args ...any) { fmt.Fprintf(c.Out, format+"\n", args...) }

func (c *enrollRun) enrollHost(alias string) *enrollHost {
	if i := slices.IndexFunc(c.all, func(h *enrollHost) bool { return h.alias == alias }); i >= 0 {
		return c.all[i]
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

// lookAtServers reads the host keys of hosts and asks the signer about them. A
// server that can't be read is asked about by the key that this machine knows:
// the person must hear if it would get no signature.
func (c *enrollRun) lookAtServers(ctx context.Context, hosts []*enrollHost) error {
	ask := slices.DeleteFunc(slices.Clone(hosts), func(h *enrollHost) bool { return h.cause != "" })
	if len(ask) > 0 {
		c.tell("Reading the host keys of %s...", counted(len(ask), "server"))
	}
	probeEach(ask, func(h *enrollHost) {
		out, exit, err := askGate(ctx, c.Runner.Phased, h.entry, hostKeyCommand, maxHostKeyText)
		if err != nil {
			h.cause = fmt.Sprintf("unreachable: %.200q", capability.BoundError(err.Error()))
			return
		}
		var keys []string
		if keys, h.cause = hostKeysFromOutput(out, h.entry.Fingerprint, exit); h.cause == "" {
			h.line.Fingerprints = keys
		}
	})
	return c.askList(ctx, hosts)
}

// hostKeysFromOutput finds the fingerprints that a card can show in what
// hostKeyCommand wrote, or says why there are none. stored is the host key that
// the SSH handshake has shown.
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
		return nil, "it doesn't show the host key that this machine knows it by. Signed commands fail there too"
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
		h.claims = append(h.claims, cmp.Or(s.ListedAs, h.line.Name))
	}
}

// placeServers decides for each host whether it goes on a card. Without its
// name on the command line a server neither takes another server's name nor
// gives up its own: a second login may know both by other names.
func (c *enrollRun) placeServers(hosts []*enrollHost) {
	for _, h := range hosts {
		s := h.state
		as := ""
		if s.ListedAs != "" {
			as = " as " + s.ListedAs
		}
		switch {
		case h.cause != "" && h.enrolled():
			h.listed = "on the list" + as + ", but not compared: " + h.cause
		case h.cause != "":
			h.left = h.cause
		case h.claimed() != "":
			h.left = h.claimed()
		case s.NameTaken && (s.Listed || !h.named && !h.added):
			h.left = h.nameTaken()
		case !s.Listed || h.named && !h.settled():
			h.send = true
		case s.Differs:
			h.send = true
			if s.ListedAs != "" {
				h.line.Name = s.ListedAs
			}
		case s.ListedAs != "":
			h.listed = "on the list" + as
		case s.Details:
			h.listed = "on the list, with another address or read-only setting"
		default:
			h.listed = "on the list"
		}
	}
	// On two cards the second name for one server would read as a rename.
	clash := map[*enrollHost]string{}
	for _, h := range hosts {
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

func (c *enrollRun) printPlaces(hosts []*enrollHost) {
	for _, h := range hosts {
		keys := counted(len(h.line.Fingerprints), "host key")
		if len(h.claims) > 0 {
			keys += ". The list has " + h.claims[0] + " with some of them: the card changes that server"
			if h.claims[0] != h.line.Name {
				keys += " and renames it"
			}
		}
		switch {
		case h.send && h.line.Name != h.alias:
			c.tell("  %s: to enroll under its name on the list, %s, %s", h.name, h.line.Name, keys)
		case h.send:
			c.tell("  %s: to enroll, %s", h.name, keys)
		case h.left != "":
			c.tell("  %s: not done: %s", h.name, h.left)
		default:
			c.tell("  %s: %s", h.name, h.listed)
		}
	}
}

func (c *enrollRun) enrollServers(ctx context.Context, named bool) int {
	c.placeServers(c.hosts)
	c.printPlaces(c.hosts)
	if !c.known {
		return 1 // not one server that the list could have
	}
	c.sendCards(ctx, !named)
	switch {
	case !c.known:
		c.tell(enrollUnread)
		return 1
	case c.on:
		c.sayChecksOn(!named)
	case named:
		c.tell("Checks are still off. To enroll the rest and turn them on: sshgate servers enroll")
	default:
		c.tell("Checks are still off. To go on: sshgate servers enroll")
	}
	todo := slices.ContainsFunc(c.hosts, func(h *enrollHost) bool { return h.send || h.left != "" || !h.enrolled() })
	return exitUnless(!todo && (named || c.on))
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

// uncovered lists the servers that get no signature once the cards are saved
// and checks are on, though this machine asks for some. A read-only server gets
// none anyway.
func (c *enrollRun) uncovered() []*enrollHost {
	return slices.DeleteFunc(slices.Clone(c.all), func(h *enrollHost) bool {
		dropped := slices.ContainsFunc(c.all, func(o *enrollHost) bool {
			return o != h && o.send && strings.EqualFold(o.replaces(), h.listedName()) &&
				(o.entry.User != h.entry.User || !slices.Contains(o.line.Fingerprints, h.entry.Fingerprint))
		})
		return h.entry.ReadOnly || h.send || h.enrolled() && !dropped
	})
}

// findNewcomers adds the servers that were registered since the last look: a
// card can be open for an hour. One that the signer doesn't know, or doesn't
// answer about, counts as uncovered.
func (c *enrollRun) findNewcomers(ctx context.Context) {
	var found []*enrollHost
	for alias, entry := range c.Runner.Servers.List() {
		if !slices.ContainsFunc(c.all, func(h *enrollHost) bool {
			return h.alias == alias && h.entry.User == entry.User && h.entry.Fingerprint == entry.Fingerprint && h.entry.ReadOnly == entry.ReadOnly
		}) {
			found = append(found, newEnrollHost(alias, entry))
		}
	}
	if len(found) > 0 {
		_ = c.askList(ctx, found)
		c.all = append(c.all, found...)
		slices.SortStableFunc(c.all, func(a, b *enrollHost) int { return strings.Compare(a.alias, b.alias) })
	}
}

func (c *enrollRun) turnOnText() string {
	if names := enrollNames(c.uncovered(), ", ", nil); names != "" {
		return "This turns checks on. After it these get no signature until you enroll them: " + names
	}
	return "This turns checks on."
}

// sendCards asks for one approval per card, until one is not saved. With turnOn
// the last card also turns checks on: earlier, the servers on the cards after it
// would lose their signatures. sshgate add turns them on only if no server in
// use loses its own.
func (c *enrollRun) sendCards(ctx context.Context, turnOn bool) {
	var queue [][]*enrollHost
	send := slices.DeleteFunc(slices.Clone(c.hosts), func(h *enrollHost) bool { return !h.send })
	for batch := range slices.Chunk(send, ap.MaxEnrollServers) {
		queue = append(queue, batch)
	}
	warned := ""
	for saved := 0; ; {
		if turnOn && !c.on {
			c.findNewcomers(ctx)
		}
		turnsOn := turnOn && !c.on && (!c.adding || len(queue) < 2 && len(c.uncovered()) == 0)
		if turnsOn && len(queue) == 0 {
			if carrier := c.carrier(); carrier != nil {
				queue = append(queue, []*enrollHost{carrier})
			} else {
				c.tell("No server can go on a card.")
			}
		}
		if len(queue) == 0 {
			return
		}
		if text := c.turnOnText(); turnsOn && text != warned {
			c.tell("%s", text)
			warned = text
		}
		batch, last := queue[0], len(queue) == 1
		c.tell("Asking for approval, card %d of %d: %s", saved+1, saved+len(queue), enrollNames(batch, ", ", nil))
		turnsOn = turnsOn && last
		end := c.askForCard(ctx, batch, turnsOn)
		queue = queue[1:]
		if end.kind == cardTooLarge {
			// Nobody has seen this card.
			if half := len(batch) / 2; half > 0 {
				c.tell("The signer can't show so many servers on one card. Asking for them on two.")
				queue = slices.Insert(queue, 0, batch[:half], batch[half:])
				continue
			}
			if batch[0].send {
				batch[0].send, batch[0].left = false, end.text
				c.printPlaces(batch)
				continue
			}
			c.tell("No server can go on a card.")
			return
		}
		if !c.settleCard(ctx, batch, turnsOn, end) || last {
			return
		}
		saved++
	}
}

// carrier is a server that is on the list already and can go on a card that
// only turns checks on.
func (c *enrollRun) carrier() *enrollHost {
	var found *enrollHost
	for _, h := range c.hosts {
		if h.cause == "" && h.left == "" && h.enrolled() && h.state.ListedAs == "" && (found == nil || found.state.Details && !h.state.Details) {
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
// approved any more.
func (c *enrollRun) askForCard(ctx context.Context, batch []*enrollHost, turnOn bool) cardEnd {
	lines := make([]ap.EnrollServer, len(batch))
	for i, h := range batch {
		lines[i] = h.line
	}
	job, _, err := c.Runner.newSyncJob("", func(o jobplan.DraftOptions) (ap.ApprovalDraft, error) {
		return jobplan.BuildEnrollServers(o, lines, turnOn)
	})
	if err != nil {
		var ce *ap.CodeError
		if errors.As(err, &ce) && ce.Code == ap.CodeRequestTooLarge {
			return cardEnd{cardTooLarge, fieldError(err)}
		}
		return cardEnd{cardNotAsked, fieldError(err)}
	}
	if res, ok := job.submit(ctx); !ok {
		return refusedCardEnd(res)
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

// settleCard asks the list about all servers of this run, as a card can also
// change what the list has for others: its answer is the result, and the card's
// end only gives the reason. It reports whether the next card may go out. After
// a card that somebody declined none may.
func (c *enrollRun) settleCard(ctx context.Context, batch []*enrollHost, turnOn bool, end cardEnd) bool {
	if end.kind == cardNotAsked {
		c.tell("No approval was asked for: %s", end.text)
		return false
	}
	c.known = false
	if ctx.Err() != nil && end.kind == cardUnknown {
		c.tell(enrollUnknownEnd)
		return false
	}
	err := c.askList(ctx, c.hosts)
	c.known = err == nil
	saved := err == nil && (!turnOn || c.on)
	var now []*enrollHost
	for _, h := range batch {
		switch {
		case err != nil || !h.settled():
			saved = false
		case h.send:
			h.send, h.listed = false, "on the list"
			now = append(now, h)
		}
	}
	if len(now) > 0 {
		c.tell("On the signer's list now: %s", enrollNames(now, ", ", nil))
	}
	switch {
	case end.kind == cardNotSaved:
		c.tell("Nothing from this card was saved: %s", end.text)
	case saved:
		return true
	case end.kind == cardUnknown:
		c.tell(enrollUnknownEnd)
	case err == nil:
		c.tell("The signer says that it saved this card, but its list does not show that. To see what it says: sshgate servers check")
	}
	switch {
	case err != nil && c.adding:
		c.tell("The signer did not say which servers are on its list: %s", addedCause(err))
	case err != nil:
		c.tell("%s", listRefusal(err))
	}
	return false
}

// checkServers prints what the list says about each server. It asks for no
// approval.
func (c *enrollRun) checkServers(named bool) int {
	for _, h := range c.hosts {
		h.named = false // a rename is for enroll to offer, not to demand
	}
	c.placeServers(c.hosts)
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
		todo, send = todo || text != h.listed || h.cause != "", send || h.send
		c.tell("  %s: %s", h.name, text)
	}
	if !c.known {
		return 1
	}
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

// listRefusal says why the signer did not answer about its list, and what to do.
func listRefusal(err error) string {
	var wire *aw.WireError
	isWire := errors.As(err, &wire)
	switch {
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
	c.adding = true
	h := c.enrollHost(added.Alias)
	if h == nil {
		c.tell("The signer's list was not read: %.40q is not in %s", added.Alias, c.Runner.Servers.Path())
		return AddedNotDone
	}
	if h.entry.ReadOnly {
		c.tell("A read-only server needs no signature. To put it on the signer's list too: sshgate servers enroll %s", h.name)
		return AddedDone
	}
	const enroll = "sshgate servers enroll "
	forLater := func() {
		if h.state.ListedAs != "" || h.line.Name != h.alias || len(h.claims) > 0 {
			c.tell("To enroll it later: sshgate servers enroll") // by its own name it would be renamed
		} else {
			c.tell("To enroll it later: %s", enroll+h.name)
		}
	}
	later := func(what, cause string) {
		c.tell("%s: %s", what, cause)
		if h.asks && !strings.HasSuffix(cause, enroll+h.name) {
			forLater()
		}
	}
	const unread, unlisted = "The signer's list was not read", "Not on the signer's list"
	register, missed := AddedDone, AddedNotDone
	if added.BoxPub != "" {
		register = AddedRegisterKeys
	}
	if !h.asks {
		later(unlisted, h.cause)
		return register
	}
	err := c.lookAtServers(ctx, []*enrollHost{h})
	switch {
	case errors.Is(err, aw.ErrSignerIncompatible):
		return register
	case err != nil:
		later(unread, addedCause(err))
		return missed
	}
	if added.BoxPub != "" && c.keepsKeys {
		h.line.BoxPub, h.line.IDPub = added.BoxPub, added.IDPub
	} else if added.BoxPub != "" {
		c.tell("This signer keeps no transfer keys, so no transfers with %s are possible.", h.name)
		register, missed = AddedDone, AddedDone
	}
	if !c.on {
		missed = register // the older request is not checked against the list
	}
	// notAsked is the ending without a card: a signer that just gave no answer,
	// or a person who declined, isn't asked again by the older request.
	notAsked := func() AddedEnding {
		if missed == AddedRegisterKeys {
			return AddedNotDone
		}
		return missed
	}
	leftOut := func() AddedEnding {
		if h.state.Listed {
			later("No card goes out for "+h.name, h.left)
			return register
		}
		later(unlisted, h.left)
		return missed
	}
	h.added = !h.state.Listed
	c.hosts = []*enrollHost{h}
	c.placeServers(c.hosts)
	switch {
	case h.listed != "":
		c.tell("%s is already %s", h.name, strings.Replace(h.listed, "the list", "the signer's list", 1))
		return register
	case h.left != "":
		return leftOut()
	}
	if !c.on {
		others := slices.DeleteFunc(slices.Clone(c.all), func(o *enrollHost) bool { return o == h })
		if err := c.lookAtServers(ctx, others); err != nil {
			later(unread, addedCause(err))
			return notAsked()
		}
		c.hosts = append(c.hosts, others...)
		c.placeServers(c.hosts)
	}
	c.printPlaces(c.hosts)
	if h.left != "" { // the others' keys can show that it is one of them
		return leftOut()
	}
	wasOn := c.on
	c.sendCards(ctx, true)
	switch {
	case !c.known:
		c.tell(enrollUnread)
	case c.on && !wasOn:
		c.sayChecksOn(true)
	case !c.on:
		if open := enrollNames(c.all, ", ", func(o *enrollHost) bool { return !o.entry.ReadOnly && !o.enrolled() }); open != "" {
			c.tell("Not on the signer's list: %s", open)
		}
		c.tell("Checks stay off. To turn them on, run: sshgate servers enroll")
	}
	if !h.send && h.left == "" {
		return AddedDone
	}
	if c.known {
		forLater()
	}
	return notAsked()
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
