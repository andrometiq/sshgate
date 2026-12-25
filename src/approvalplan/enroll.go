package approvalplan

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Bounds of one enrollment card and of one server list entry.
const (
	MaxEnrollServers   = 32
	MaxServerKeys      = 8
	MaxServerNameBytes = 64
	// MaxEnrollNames bounds each list of names that only informs the reader:
	// StopsWorking, Misnamed and EndsNames.
	MaxEnrollNames = 10
	// MaxCardNames bounds the other server names on one card, all lines or
	// targets together, so that the record keeps its room to grow.
	MaxCardNames = 256
	// MaxRefusalBytes mirrors approvalwire.MaxMessageLen: a refusal travels as
	// the message of a wire error.
	MaxRefusalBytes = 512
)

// EnrollRationaleText is the one reason an enrollment can have: no text of an
// agent gets onto its card.
const EnrollRationaleText = "Server enrollment requested via sshgate CLI"

// EventEnroll is the outbox event of EnrollDone.
const EventEnroll = "enroll"

// ServerEntry is one server account on the signer's own list. The address
// allows nothing; it is the one seen at enrollment.
type ServerEntry struct {
	Name         string   `json:"name"`
	Account      string   `json:"account"`
	ReadOnly     bool     `json:"read_only"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	Fingerprints []string `json:"fingerprints"`
}

// ValidServerName reports whether s can be a name on the signer's list. It is
// part of a command that a person copies, and it ends in a letter or digit
// because "staging." would read as "staging" at the end of a sentence.
func ValidServerName(s string) bool {
	return len(s) <= MaxServerNameBytes && ValidOperatorID(s) && isAlnum(s[len(s)-1])
}

// Validate checks every bound of the entry.
func (e ServerEntry) Validate() error {
	if !ValidServerName(e.Name) {
		return invalid("name", "must be 1..%d letters, digits, '.', '_', '@', '-' or ':', with a letter or digit at both ends", MaxServerNameBytes)
	}
	if !ValidServerAccount(e.Account) {
		return invalid("account", "must be 1..%d plain ASCII bytes", MaxUserBytes)
	}
	if !isRouteToken(e.Host, MaxHostBytes) {
		return invalid("host", "must be 1..%d plain ASCII bytes", MaxHostBytes)
	}
	if e.Port < 1 || e.Port > 65535 {
		return invalid("port", "%d is outside 1..65535", e.Port)
	}
	if len(e.Fingerprints) < 1 || len(e.Fingerprints) > MaxServerKeys {
		return invalid("fingerprints", "%d host keys; must be 1..%d", len(e.Fingerprints), MaxServerKeys)
	}
	for i, fp := range e.Fingerprints {
		if !ValidListFingerprint(fp) {
			return invalid("fingerprints", "must each be SHA256: and 43 base64 characters")
		}
		if i > 0 && e.Fingerprints[i-1] >= fp {
			return invalid("fingerprints", "must be sorted, without repeats")
		}
	}
	return nil
}

// ValidServerAccount reports whether s can be the account of a server.
func ValidServerAccount(s string) bool { return isRouteToken(s, MaxUserBytes) }

// ValidListFingerprint is stricter than ValidFingerprint: a person compares a
// listed fingerprint with what ssh-keygen prints, so it has exactly that form.
func ValidListFingerprint(s string) bool {
	digest, ok := strings.CutPrefix(s, fingerprintPrefix)
	return ok && len(digest) == base64.RawStdEncoding.EncodedLen(32) &&
		allBytes(digest, func(c byte) bool { return isAlnum(c) || c == '+' || c == '/' })
}

// EnrollServer is one line of an enrollment: the entry, the transfer keys that
// the client may send with it, and what the signer says the line changes.
type EnrollServer struct {
	ServerEntry
	BoxPub string        `json:"box_pub,omitempty"`
	IDPub  string        `json:"id_pub,omitempty"`
	Effect *EnrollEffect `json:"effect,omitempty"`
}

// Validate checks what the client sends. Without it the embedded entry's
// method would answer for the line and leave the transfer keys unchecked.
func (s EnrollServer) Validate() error {
	if err := s.ServerEntry.Validate(); err != nil {
		return err
	}
	if s.BoxPub == "" && s.IDPub == "" {
		return nil
	}
	if s.ReadOnly {
		return invalid("box_pub", "a read-only server takes no transfer keys")
	}
	if !validKeyText(s.BoxPub) {
		return invalid("box_pub", "must come with id_pub, as a '<tag> <base64>' line of at most %d bytes", MaxPublicKeyBytes)
	}
	if !validKeyText(s.IDPub) {
		return invalid("id_pub", "must come with box_pub, as a '<tag> <base64>' line of at most %d bytes", MaxPublicKeyBytes)
	}
	return nil
}

// EnrollServers is an enrollment. The client sets Servers, BoxPub, IDPub and
// TurnOn; the signer works out the rest.
type EnrollServers struct {
	Servers      []EnrollServer `json:"servers"`
	TurnOn       bool           `json:"turn_on,omitempty"`
	Checks       string         `json:"checks,omitempty"`
	StopsWorking []string       `json:"stops_working,omitempty"`
	StopsMore    int            `json:"stops_more,omitempty"`
	EndsGrants   int            `json:"ends_grants,omitempty"`
	EndsRequests int            `json:"ends_requests,omitempty"`
	EndsNames    []string       `json:"ends_names,omitempty"`
	EndsMore     int            `json:"ends_more,omitempty"`
	// Misnamed are names in recent requests that the list has for another
	// server.
	Misnamed     []string `json:"misnamed,omitempty"`
	MisnamedMore int      `json:"misnamed_more,omitempty"`
}

// validateEnrollRequest refuses what would put an agent's words or a signature
// into an enrollment.
func validateEnrollRequest(kind Kind, rationale string, mintAtPickup bool) error {
	if kind != KindEnrollServers {
		return nil
	}
	if rationale != EnrollRationaleText {
		return invalid("reason", "must be %q for kind %q", EnrollRationaleText, kind)
	}
	if mintAtPickup {
		return invalid("mint_at_pickup", "is not allowed for kind %q", kind)
	}
	return nil
}

// validate checks a draft's enrollment or, if frozen, the signer's card. That
// no two lines contradict each other is serverlist.Enroll's rule.
func (e *EnrollServers) validate(frozen bool) error {
	if len(e.Servers) < 1 {
		return invalid("servers", "at least one server is required")
	}
	if len(e.Servers) > MaxEnrollServers {
		return codeErr(CodeRequestTooLarge, "servers", "%d servers; maximum is %d", len(e.Servers), MaxEnrollServers)
	}
	names := 0
	for i, line := range e.Servers {
		field := fmt.Sprintf("servers[%d]", i)
		if err := line.Validate(); err != nil {
			return within(field, err)
		}
		if frozen != (line.Effect != nil) {
			return within(field, invalid("effect", "comes from the signer, with every line of a card"))
		}
		if frozen {
			if err := line.Effect.validate(line); err != nil {
				return within(field+".effect", err)
			}
			names += len(line.Effect.SharesKeyWith) + len(line.Effect.LooksLike)
		}
	}
	if names > MaxCardNames {
		return codeErr(CodeRequestTooLarge, "servers", "%d other names; maximum is %d", names, MaxCardNames)
	}
	if !frozen {
		if e.Checks != "" || len(e.StopsWorking) > 0 || e.StopsMore != 0 || len(e.Misnamed) > 0 || e.MisnamedMore != 0 ||
			e.EndsGrants != 0 || e.EndsRequests != 0 || len(e.EndsNames) > 0 || e.EndsMore != 0 {
			return invalid("", "only the signer says what an enrollment does")
		}
		return nil
	}
	return e.validateHints()
}

// ValidateCard checks an enrollment with everything that the signer worked out.
func (e *EnrollServers) ValidateCard() error { return e.validate(true) }

func (e *EnrollServers) validateHints() error {
	switch {
	case e.Checks != ChecksOn && (e.Checks != ChecksTurnsOn || !e.TurnOn) && (e.Checks != ChecksStaysOff || e.TurnOn):
		return invalid("checks", "%q doesn't fit turn_on", e.Checks)
	case len(e.StopsWorking) > 0 && e.Checks != ChecksTurnsOn || !validShownNames(e.StopsWorking):
		return invalid("stops_working", "must be at most %d names, on the card that turns the checks on", MaxEnrollNames)
	case e.StopsMore < 0 || e.StopsMore > 0 && len(e.StopsWorking) < MaxEnrollNames:
		return invalid("stops_more", "counts what stops_working has no room for")
	case len(e.Misnamed) > 0 && e.Checks != ChecksTurnsOn || !validShownNames(e.Misnamed):
		return invalid("misnamed", "must be at most %d names, on the card that turns the checks on", MaxEnrollNames)
	case e.MisnamedMore < 0 || e.MisnamedMore > 0 && len(e.Misnamed) < MaxEnrollNames:
		return invalid("misnamed_more", "counts what misnamed has no room for")
	case e.EndsMore < 0 || e.EndsMore > 0 && len(e.EndsNames) < MaxEnrollNames:
		return invalid("ends_more", "counts what ends_names has no room for")
	case e.EndsGrants < 0 || e.EndsRequests < 0 || len(e.EndsNames) > 0 && e.EndsGrants == 0 && e.EndsRequests == 0 || !validShownNames(e.EndsNames):
		return invalid("ends_names", "must be at most %d names of the servers whose grants or requests end", MaxEnrollNames)
	}
	return nil
}

// validShownNames accepts the form of CalledAs: a server that isn't on the list
// has only the client's name.
func validShownNames(names []string) bool {
	return len(names) <= MaxEnrollNames && !slices.ContainsFunc(names, func(n string) bool { return !isRouteToken(n, MaxAliasBytes) })
}

func validListNames(names []string) bool {
	return !slices.ContainsFunc(names, func(n string) bool { return !ValidServerName(n) })
}

// changeOrder is the order in which a line carries its changes.
var changeOrder = []string{
	ChangeNew, ChangeSame, ChangeHostKey, ChangeRenamed, ChangeHostKeys,
	ChangeAccount, ChangeNowWrites, ChangeNowReadOnly, ChangeAddress,
}

func (e *EnrollEffect) validate(line EnrollServer) error {
	last := -1
	for _, change := range e.Changes {
		at := slices.Index(changeOrder, change)
		if at <= last {
			return invalid("changes", "must be known changes, each once, in their fixed order")
		}
		last = at
	}
	if len(e.Changes) == 0 {
		return invalid("changes", "must say what the line changes")
	}
	whole := e.Changes[0] == ChangeNew || e.Changes[0] == ChangeSame
	if whole && len(e.Changes) > 1 {
		return invalid("changes", "%s goes with no other change", e.Changes[0])
	}
	if whole != (e.Was == nil) {
		return invalid("was", "must be there exactly if an entry is replaced and something in it changes")
	}
	if e.Was != nil {
		if err := e.Was.Validate(); err != nil {
			return within("was", err)
		}
	}
	if !validListNames(e.SharesKeyWith) {
		return invalid("shares_key_with", "must be names on the list")
	}
	if !validListNames(e.LooksLike) {
		return invalid("looks_like", "must be names on the list")
	}
	return e.validateXfer(line)
}

func (e *EnrollEffect) validateXfer(line EnrollServer) error {
	fits := false
	switch e.XferKeys {
	case XferAdds, XferReplaces:
		fits = line.BoxPub != ""
	case "":
		fits = line.BoxPub == ""
	case XferUses, XferDrops:
		fits = line.BoxPub == "" && !line.ReadOnly
	}
	uses := e.XferKeys == XferUses
	switch {
	case !fits:
		return invalid("xfer_keys", "%q doesn't fit the line and its transfer keys", e.XferKeys)
	case uses && (!validKeyText(e.UsesBoxPub) || !validKeyText(e.UsesIDPub)), !uses && (e.UsesBoxPub != "" || e.UsesIDPub != ""):
		return invalid("uses_box_pub", "the pair of keys must be there exactly for %q", XferUses)
	case e.XferLabel != "" && (!uses || !isRouteToken(e.XferLabel, MaxAliasBytes) || !slices.Contains(e.Changes, ChangeRenamed) || !strings.EqualFold(e.XferLabel, e.Was.Name)):
		return invalid("xfer_label", "must be the server's old name, only for %q on a line that renames it", XferUses)
	case line.ReadOnly && (len(e.XferForgets) > 0 || e.XferUnused != ""):
		return invalid("xfer_forgets", "a read-only server changes no transfer keys")
	case !inOrder(e.XferForgets, line.Fingerprints):
		return invalid("xfer_forgets", "must be host keys of the line, in its order")
	case e.XferForgetsLabel != "" && (len(e.XferForgets) == 0 || !isRouteToken(e.XferForgetsLabel, MaxAliasBytes)):
		return invalid("xfer_forgets_label", "must be 1..%d plain ASCII bytes, and only with xfer_forgets", MaxAliasBytes)
	case e.XferUnused != "" && (e.XferKeys != "" && e.XferKeys != XferDrops || !isRouteToken(e.XferUnused, MaxAliasBytes)):
		return invalid("xfer_unused", "must be 1..%d plain ASCII bytes, and only for a server without transfer keys", MaxAliasBytes)
	}
	return nil
}

// inOrder reports whether each of some is in all, once and in the same order.
func inOrder(some, all []string) bool {
	for _, s := range some {
		at := slices.Index(all, s)
		if at < 0 {
			return false
		}
		all = all[at+1:]
	}
	return true
}

// askedAs is the card without what the signer worked out. A line may carry the
// list's spelling of its name, so another case than in the draft is no change.
func (e EnrollServers) askedAs(draft EnrollServers) EnrollServers {
	asked := EnrollServers{Servers: slices.Clone(e.Servers), TurnOn: e.TurnOn}
	for i := range asked.Servers {
		line := &asked.Servers[i]
		line.Effect = nil
		if i < len(draft.Servers) && strings.EqualFold(line.Name, draft.Servers[i].Name) {
			line.Name = draft.Servers[i].Name
		}
	}
	return asked
}

// sameEnrollment reports whether card is the signer's card for draft.
func sameEnrollment(card, draft EnrollServers) bool {
	a, errA := Canonical(card.askedAs(draft))
	b, errB := Canonical(draft)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

func cloneEntry(e ServerEntry) ServerEntry {
	e.Fingerprints = slices.Clone(e.Fingerprints)
	return e
}

func cloneEnrollment(e EnrollServers) EnrollServers {
	e.StopsWorking, e.Misnamed, e.EndsNames = slices.Clone(e.StopsWorking), slices.Clone(e.Misnamed), slices.Clone(e.EndsNames)
	e.Servers = slices.Clone(e.Servers)
	for i := range e.Servers {
		line := &e.Servers[i]
		line.ServerEntry = cloneEntry(line.ServerEntry)
		if line.Effect == nil {
			continue
		}
		effect := *line.Effect
		effect.Changes, effect.SharesKeyWith = slices.Clone(effect.Changes), slices.Clone(effect.SharesKeyWith)
		effect.LooksLike, effect.XferForgets = slices.Clone(effect.LooksLike), slices.Clone(effect.XferForgets)
		if effect.Was != nil {
			was := cloneEntry(*effect.Was)
			effect.Was = &was
		}
		line.Effect = &effect
	}
	return e
}

// Values of EnrollServers.Checks: the rule is on already, this card turns it
// on, or it stays off.
const (
	ChecksOn       = "on"
	ChecksTurnsOn  = "turns_on"
	ChecksStaysOff = "stays_off"
)

// EnrollEffect is what one line changes on the list and on the transfer keys.
type EnrollEffect struct {
	Changes       []string     `json:"changes"`
	Was           *ServerEntry `json:"was,omitempty"` // the replaced entry, unless nothing in it changes
	SharesKeyWith []string     `json:"shares_key_with,omitempty"`
	LooksLike     []string     `json:"looks_like,omitempty"`
	XferKeys      string       `json:"xfer_keys,omitempty"`
	// XferLabel is the server's old name, if this line renames it and the used
	// keys were registered under that name.
	XferLabel  string `json:"xfer_label,omitempty"`
	UsesBoxPub string `json:"uses_box_pub,omitempty"`
	UsesIDPub  string `json:"uses_id_pub,omitempty"`
	// XferForgets are the host keys of the line under which the signer deletes
	// the pair that was registered without an account.
	XferForgets []string `json:"xfer_forgets,omitempty"`
	// XferForgetsLabel is set if one of these pairs is another than those that
	// XferKeys is about: the name that it was registered under.
	XferForgetsLabel string `json:"xfer_forgets_label,omitempty"`
	// XferUnused is a hint for a server that has no transfer keys after the
	// approval: the name of a pair of its host key that belongs to nobody.
	XferUnused string `json:"xfer_unused,omitempty"`
}

// Values of EnrollEffect.Changes, in the order in which a line carries them.
const (
	ChangeNew         = "new"
	ChangeSame        = "same"
	ChangeHostKey     = "host_key" // no host key of the replaced entry is left
	ChangeRenamed     = "renamed"
	ChangeHostKeys    = "host_keys" // some were added or removed
	ChangeAccount     = "account"
	ChangeNowWrites   = "now_writes"
	ChangeNowReadOnly = "now_read_only"
	ChangeAddress     = "address"
)

// Values of EnrollEffect.XferKeys.
const (
	XferAdds     = "adds"
	XferReplaces = "replaces"
	XferUses     = "uses"
	XferDrops    = "drops"
)

// CheckedServer is what a card shows for one target of a request. Names are
// the list's; it is empty only for the removal of a gate that isn't listed.
type CheckedServer struct {
	Step     int      `json:"step"`
	Names    []string `json:"names"`
	CalledAs string   `json:"called_as,omitempty"` // the client's name, if it is none of Names
	ReadOnly bool     `json:"read_only,omitempty"` // the list has one of Names as read-only
}

// ServerCheck is what the signer's list said about a request when its card was
// made. Digest covers the matching entries, not only what is shown.
type ServerCheck struct {
	Targets []CheckedServer `json:"targets"`
	Digest  string          `json:"digest"`
}

// Values of EnrollOutcome.State and, for a failure, of its Reason.
const (
	EnrollApplied = "applied"
	EnrollFailed  = "failed"

	EnrollListChanged = "list_changed" // the list no longer fits the card
	EnrollWriteFailed = "write_failed" // the signer couldn't save the list
	EnrollRestart     = "restart"      // the signer stopped before it saved the list
)

// Display states of an approved enrollment, the last one while it has no outcome.
const (
	StateEnrollApplied     = "enroll_applied"
	StateEnrollListChanged = "enroll_list_changed"
	StateEnrollWriteFailed = "enroll_write_failed"
	StateEnrollRestart     = "enroll_restart"
	StateEnrollNoOutcome   = "enroll_no_outcome"
)

// StateCanceledListChanged is the display state of a request that a change of
// the server list ended before anybody decided.
const StateCanceledListChanged = "canceled_list_changed"

// EnrollOutcome is what became of an approved enrollment: the approval alone
// changes nothing on the list.
type EnrollOutcome struct {
	State  string    `json:"state"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// Validate checks the outcome's vocabulary and its time.
func (o EnrollOutcome) Validate() error {
	switch {
	case o.State == EnrollApplied && o.Reason == "":
	case o.State == EnrollFailed && (o.Reason == EnrollListChanged || o.Reason == EnrollWriteFailed || o.Reason == EnrollRestart):
	default:
		return invalid("state", "must be applied, or failed with a known reason")
	}
	return validRecordStamp("at", o.At)
}

func (o EnrollOutcome) displayState() string {
	switch {
	case o.State == EnrollApplied:
		return StateEnrollApplied
	case o.Reason == EnrollListChanged:
		return StateEnrollListChanged
	case o.Reason == EnrollWriteFailed:
		return StateEnrollWriteFailed
	}
	return StateEnrollRestart
}

// EnrollDone commits the outcome of an approved enrollment. Reason says why it
// was not applied.
type EnrollDone struct {
	Applied bool
	Reason  string
}

// validate checks the check against the plan it is for: one target per server
// that the plan wants a signature for, each with its names on the list.
func (c *ServerCheck) validate(p ApprovalPlanV1) error {
	steps, removes := []int{0}, false
	switch {
	case p.EnrollServers != nil:
		return invalid("", "is not allowed for kind %q", p.Kind)
	case p.Transfer != nil:
		steps = []int{1, 2}
	case p.CommandJob != nil:
		steps = nil
		for _, s := range p.CommandJob.Steps {
			if s.Route.Signed() {
				steps = append(steps, s.Ordinal)
			}
		}
		// A removal is its job's only step.
		removes = p.CommandJob.Steps[0].ExactCommand == adminRevoke
	}
	return c.Validate(steps, removes)
}

// Validate checks a check with one target for each of steps. removes says that
// the request is the removal of a gate.
func (c *ServerCheck) Validate(steps []int, removes bool) error {
	if !slices.EqualFunc(c.Targets, steps, func(t CheckedServer, step int) bool { return t.Step == step }) {
		return invalid("targets", "must be the servers that need a signature, in order")
	}
	names := 0
	for i, t := range c.Targets {
		field := fmt.Sprintf("targets[%d]", i)
		if len(t.Names) == 0 && !removes {
			return within(field, invalid("names", "only the removal of a gate may be for an unlisted server"))
		}
		if !validListNames(t.Names) {
			return within(field, invalid("names", "must be names on the list"))
		}
		if t.CalledAs != "" && !isRouteToken(t.CalledAs, MaxAliasBytes) {
			return within(field, invalid("called_as", "must be at most %d plain ASCII bytes", MaxAliasBytes))
		}
		names += len(t.Names)
	}
	if names > MaxCardNames {
		return codeErr(CodeRequestTooLarge, "targets", "%d names; maximum is %d", names, MaxCardNames)
	}
	if !ValidSHA256Hex(c.Digest) {
		return invalid("digest", "must be 64 lowercase hex")
	}
	return nil
}

// CalledAs is the form in which a card repeats a name that the client chose. An
// older request can carry any bytes as a name, so each byte that an alias can't
// hold becomes '?', and the rest after MaxAliasBytes is cut.
func CalledAs(raw string) string {
	out := []byte(raw[:min(len(raw), MaxAliasBytes)])
	for i, c := range out {
		if !isPlainByte(c) {
			out[i] = '?'
		}
	}
	return string(out)
}

// Names of the refusals that come from the signer's server list, of the one for
// a read lease while the person has stopped reads, of those of an agent's
// request, and of the one for standing instructions that no AI can check.
const (
	RefusalNotEnrolled    = "server_not_enrolled"
	RefusalNameMismatch   = "server_name_mismatch"
	RefusalListChanged    = "server_list_changed"
	RefusalListUnusable   = "server_list_unusable"
	RefusalClientTooOld   = "client_too_old"
	RefusalEnroll         = "enroll_refused"
	RefusalReadsStopped   = "reads_stopped"
	RefusalServerReadOnly = "server_read_only"
	RefusalRequestSecret  = "request_secret"
	RefusalRequestLimit   = "request_limit"
	RefusalNoAICheck      = "ai_check_unavailable"
)

var refusalNames = []string{
	RefusalNotEnrolled, RefusalNameMismatch, RefusalListChanged,
	RefusalListUnusable, RefusalClientTooOld, RefusalEnroll, RefusalReadsStopped,
	RefusalServerReadOnly, RefusalRequestSecret, RefusalRequestLimit, RefusalNoAICheck,
}

// Refusal is the one error whose text may leave the signer. Its message is
// "<name>: <text>", one line of at most MaxRefusalBytes, and the only request
// text in it is names that ValidServerName accepts. An older client doesn't
// know the name, so on the wire it is an invalid_request.
type Refusal struct {
	Name, Text string
}

func (r *Refusal) Error() string { return r.Name + ": " + r.Text }

// Unwrap gives the refusal its wire code.
func (r *Refusal) Unwrap() error {
	return &CodeError{Code: CodeInvalidRequest, Msg: r.Error()}
}

// RefuseListChanged ends a request whose card the list has overtaken.
func RefuseListChanged() *Refusal {
	return &Refusal{RefusalListChanged, "the signer's list changed after this request was made. Nothing was signed. Ask again."}
}

// RefuseListUnusable answers every request while the list can't be read.
func RefuseListUnusable() *Refusal {
	return &Refusal{RefusalListUnusable, "the signer can't read its server list, so it signs nothing. A person must repair it there."}
}

// RefuseClientTooOld answers an older request that names no account and that no
// current client sends.
func RefuseClientTooOld() *Refusal {
	return &Refusal{RefusalClientTooOld, "this client is too old for the signer's server list. Nothing was signed. A person must update it."}
}

// RefuseReadsStopped answers a request for a read lease after "Stop reads".
func RefuseReadsStopped() *Refusal {
	return &Refusal{RefusalReadsStopped, "the user stopped reads at the signer. Only they can allow them again."}
}

// RefuseNoAICheck answers a grant with instructions at a signer without an AI
// provider. It doesn't propose to ask without them: that is the person's choice.
func RefuseNoAICheck() *Refusal {
	return &Refusal{RefusalNoAICheck, "this signer has no AI provider, so it can't check standing instructions. Ask the user."}
}

// ParseRefusal finds the refusal's name in a message. It accepts only a message
// that starts with the name: with anything in front of it, the text could be a
// quote from somebody else.
func ParseRefusal(message string) (name string, ok bool) {
	name, text, ok := strings.Cut(message, ": ")
	if !ok || text == "" || !slices.Contains(refusalNames, name) {
		return "", false
	}
	return name, true
}
