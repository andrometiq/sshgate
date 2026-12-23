package tools

import (
	"bytes"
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
	state  aw.ServerState
	send   bool   // it goes on a card
	left   string // why it doesn't, though it should
	listed string // how the list has it
}

// enrolled reports whether the signer signs for h by this name.
func (h *enrollHost) enrolled() bool { return h.state.Listed && !h.state.NameTaken }

// settled reports whether a card for h would change nothing.
func (h *enrollHost) settled() bool {
	return h.enrolled() && h.state.ListedAs == "" && !h.state.Differs && !h.state.Details
}

type enrollRun struct {
	ServersCeremony
	all       []*enrollHost // every server in servers.json, by alias
	hosts     []*enrollHost // those that this command is about
	known     bool          // the signer has answered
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
// describe them.
func (c *enrollRun) askList(ctx context.Context, hosts []*enrollHost) error {
	hosts = slices.DeleteFunc(slices.Clone(hosts), func(h *enrollHost) bool { return !h.asks })
	for batch := range slices.Chunk(hosts, ap.MaxEnrollServers) {
		questions := make([]aw.ServerQuery, len(batch))
		for i, h := range batch {
			questions[i] = aw.ServerQuery(h.line.ServerEntry)
		}
		answer, err := c.Lookup(ctx, questions)
		if err == nil && len(answer.Servers) != len(batch) {
			err = errors.New("it left some of them out")
		}
		if err != nil {
			return err
		}
		c.known, c.on, c.keepsKeys = true, answer.Checks, answer.TransferKeys
		for i, h := range batch {
			h.state = answer.Servers[i]
		}
	}
	return nil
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
		case s.NameTaken && (s.Listed || !h.named):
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
			switch {
			case h.entry.User == o.entry.User && sharesHostKey(h, o):
				clash[h] = fmt.Sprintf("%s and %s have the same host key and account. One server: remove one name. Two: each needs its own host keys", first.name, second.name)
			case strings.EqualFold(h.alias, o.alias), o.send && strings.EqualFold(h.line.Name, o.line.Name):
				clash[h] = fmt.Sprintf("%s and %s would be one name on the list. Rename one of them", first.name, second.name)
			}
		}
	}
	for h, why := range clash {
		h.send, h.left = false, why
	}
}

func sharesHostKey(a, b *enrollHost) bool {
	keys := func(h *enrollHost) []string {
		if h.entry.Fingerprint == "" {
			return nil
		}
		return append(slices.Clone(h.line.Fingerprints), h.entry.Fingerprint)
	}
	return slices.ContainsFunc(keys(a), func(key string) bool { return slices.Contains(keys(b), key) })
}

func (c *enrollRun) printPlaces(hosts []*enrollHost) {
	for _, h := range hosts {
		keys := counted(len(h.line.Fingerprints), "host key")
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
	turnOn := !named && !c.on
	c.sendCards(ctx, turnOn)
	switch {
	case c.on:
		c.sayChecksOn(!named)
	case named:
		c.tell("Checks are still off. To enroll the rest and turn them on: sshgate servers enroll")
	default:
		c.tell("Checks are still off. To go on: sshgate servers enroll")
	}
	todo := slices.ContainsFunc(c.hosts, func(h *enrollHost) bool { return h.send || h.left != "" })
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

// uncovered lists the servers that get no signature once checks are on, though
// this machine asks for some. A read-only server gets none anyway.
func (c *enrollRun) uncovered() []*enrollHost {
	return slices.DeleteFunc(slices.Clone(c.all), func(h *enrollHost) bool { return h.entry.ReadOnly || h.enrolled() || h.send })
}

func (c *enrollRun) turnOnText() string {
	if names := enrollNames(c.uncovered(), ", ", nil); names != "" {
		return "This turns checks on. After it these get no signature until you enroll them: " + names
	}
	return "This turns checks on."
}

// sendCards asks for one approval per card, until one is not saved. With turnOn
// the last card also turns checks on: earlier, the servers on the cards after it
// would lose their signatures.
func (c *enrollRun) sendCards(ctx context.Context, turnOn bool) {
	var queue [][]*enrollHost
	send := slices.DeleteFunc(slices.Clone(c.hosts), func(h *enrollHost) bool { return !h.send })
	for batch := range slices.Chunk(send, ap.MaxEnrollServers) {
		queue = append(queue, batch)
	}
	warned := ""
	for saved := 0; ; {
		if turnOn && len(queue) == 0 {
			if carrier := c.carrier(); carrier != nil {
				queue = append(queue, []*enrollHost{carrier})
			} else {
				c.tell("No server can go on a card.")
			}
		}
		if len(queue) == 0 {
			return
		}
		if text := c.turnOnText(); turnOn && text != warned {
			c.tell("%s", text)
			warned = text
		}
		batch, last := queue[0], len(queue) == 1
		c.tell("Asking for approval, card %d of %d: %s", saved+1, saved+len(queue), enrollNames(batch, ", ", nil))
		end := c.askForCard(ctx, batch, turnOn && last)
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
		if !c.settleCard(ctx, batch, turnOn && last, end) || last {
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

// settleCard asks the list about the servers of a card: its answer is the
// result, and the card's end only gives the reason. It reports whether the next
// card may go out. After a card that somebody declined none may.
func (c *enrollRun) settleCard(ctx context.Context, batch []*enrollHost, turnOn bool, end cardEnd) bool {
	if end.kind == cardNotAsked {
		c.tell("No approval was asked for: %s", end.text)
		return false
	}
	if ctx.Err() != nil && end.kind == cardUnknown {
		c.tell(enrollUnknownEnd)
		return false
	}
	err := c.askList(ctx, batch)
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
		c.tell("The signer says that it saved this card, but its list does not show that. Run this command again.")
	}
	if err != nil {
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
	h := c.enrollHost(added.Alias)
	if h == nil {
		c.tell("Not on the signer's list: %.40q is not in %s", added.Alias, c.Runner.Servers.Path())
		return AddedNotDone
	}
	if h.entry.ReadOnly {
		c.tell("A read-only server needs no signature. To put it on the signer's list too: sshgate servers enroll %s", h.name)
		return AddedDone
	}
	later := func(cause string) {
		c.tell("Not on the signer's list: %s", cause)
		c.tell("To enroll it later: sshgate servers enroll %s", h.name)
	}
	register, missed := AddedDone, AddedNotDone
	if added.BoxPub != "" {
		register = AddedRegisterKeys
	}
	if !h.asks {
		later(h.cause)
		return register
	}
	err := c.lookAtServers(ctx, []*enrollHost{h})
	switch {
	case errors.Is(err, aw.ErrSignerIncompatible):
		return register
	case err != nil:
		later(addedCause(err))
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
	h.named = !h.state.Listed
	c.hosts = []*enrollHost{h}
	c.placeServers(c.hosts)
	switch {
	case h.listed != "":
		c.tell("%s is already %s", h.name, strings.Replace(h.listed, "the list", "the signer's list", 1))
		return register
	case h.left != "":
		later(h.left)
		if h.state.Listed {
			return register
		}
		return missed
	}
	turnOn := false
	if !c.on {
		others := slices.DeleteFunc(slices.Clone(c.all), func(o *enrollHost) bool { return o == h })
		if err := c.lookAtServers(ctx, others); err != nil {
			later(addedCause(err))
			return AddedNotDone
		}
		c.hosts = append(c.hosts, others...)
		c.placeServers(c.hosts)
		turnOn = !c.on && len(c.uncovered()) == 0
	}
	c.printPlaces(c.hosts)
	if h.left != "" { // the others' keys can show that it is one of them
		later(h.left)
		return missed
	}
	open := enrollNames(c.uncovered(), ", ", nil)
	wasOn := c.on
	c.sendCards(ctx, turnOn)
	switch {
	case c.on && !wasOn:
		c.sayChecksOn(true)
	case !c.on && open != "":
		c.tell("Not on the signer's list: %s", open)
		fallthrough
	case !c.on:
		c.tell("Checks stay off. To turn them on, run: sshgate servers enroll")
	}
	if h.send || h.left != "" {
		c.tell("To enroll it later: sshgate servers enroll %s", h.name)
		if missed == AddedRegisterKeys {
			return AddedNotDone
		}
		return missed
	}
	return AddedDone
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
