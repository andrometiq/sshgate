package approvalplan

import (
	"encoding/base64"
	"slices"
	"strings"
)

// Bounds of one enrollment card and of one server list entry.
const (
	MaxEnrollServers   = 32
	MaxServerKeys      = 8
	MaxServerNameBytes = 64
	// MaxEnrollNames bounds each list of names that only informs the reader:
	// StopsWorking and EndsNames.
	MaxEnrollNames = 10
	// MaxRefusalBytes mirrors approvalwire.MaxMessageLen: a refusal travels as
	// the message of a wire error.
	MaxRefusalBytes = 512
)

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
	if !isRouteToken(e.Account, MaxUserBytes) {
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
		if !validListFingerprint(fp) {
			return invalid("fingerprints", "must each be SHA256: and 43 base64 characters")
		}
		if i > 0 && e.Fingerprints[i-1] >= fp {
			return invalid("fingerprints", "must be sorted, without repeats")
		}
	}
	return nil
}

// validListFingerprint is stricter than ValidFingerprint: a person compares a
// listed fingerprint with what ssh-keygen prints, so it has exactly that form.
func validListFingerprint(s string) bool {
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
	// XferLabel is set only if the used keys were registered under another
	// label than the line's name.
	XferLabel  string `json:"xfer_label,omitempty"`
	UsesBoxPub string `json:"uses_box_pub,omitempty"`
	UsesIDPub  string `json:"uses_id_pub,omitempty"`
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

// Names of the refusals that come from the signer's server list.
const (
	RefusalNotEnrolled  = "server_not_enrolled"
	RefusalNameMismatch = "server_name_mismatch"
	RefusalListChanged  = "server_list_changed"
	RefusalListUnusable = "server_list_unusable"
	RefusalClientTooOld = "client_too_old"
	RefusalEnroll       = "enroll_refused"
)

var refusalNames = []string{
	RefusalNotEnrolled, RefusalNameMismatch, RefusalListChanged,
	RefusalListUnusable, RefusalClientTooOld, RefusalEnroll,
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
