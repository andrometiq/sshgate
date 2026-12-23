package approvalplan

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
)

// KeysetVerb is the gate's key set update verb.
const KeysetVerb = AdminVerbPrefix + "KEYSET"

const (
	keysetSeqPrefix = KeysetVerb + " seq="
	keysetFromMark  = " from="
	keysetToMark    = " to="

	// maxKeysetKeys mirrors keyset.MaxKeys, and maxKeysetSeq is one below
	// keyset.MaxSeq: the update carries the next number (src/keyset/keyset.go).
	maxKeysetKeys        = 4
	maxKeysetSeq  uint64 = 1<<53 - 1
)

// KeysetChange is one host's signing key change: the current sequence number,
// the current keys in file order and the next ones. To is From with one key
// added at the end, or with one key removed.
type KeysetChange struct {
	Seq      uint64
	From, To []ed25519.PublicKey
}

// ParseKeysetChange parses
// "SSHGATE_KEYSET seq=<n> from=<pub>[,<pub>] to=<pub>[,<pub>]". It is true only
// if String gives command back, so every byte of an accepted command is fixed
// grammar, a decimal or a public key.
func ParseKeysetChange(command string) (KeysetChange, bool) {
	rest, ok := strings.CutPrefix(command, keysetSeqPrefix)
	if !ok {
		return KeysetChange{}, false
	}
	seqText, rest, hasFrom := strings.Cut(rest, keysetFromMark)
	fromText, toText, hasTo := strings.Cut(rest, keysetToMark)
	seq, err := strconv.ParseUint(seqText, 10, 64)
	from, to := strings.Split(fromText, ","), strings.Split(toText, ",")
	if !hasFrom || !hasTo || err != nil || seq > maxKeysetSeq || (seq == 0 && len(from) != 1) || !oneKeyChanged(from, to) {
		return KeysetChange{}, false
	}
	change := KeysetChange{Seq: seq, From: keysetKeys(from), To: keysetKeys(to)}
	if change.From == nil || change.To == nil || change.String() != command {
		return KeysetChange{}, false
	}
	return change, true
}

// oneKeyChanged compares key texts, which are canonical once String has given
// the command back.
func oneKeyChanged(from, to []string) bool {
	longer := from
	if len(to) > len(from) {
		longer = to
	}
	if len(longer) > maxKeysetKeys || len(slices.Compact(slices.Sorted(slices.Values(longer)))) != len(longer) {
		return false
	}
	switch len(to) - len(from) {
	case 1:
		return slices.Equal(to[:len(from)], from)
	case -1:
		return slices.Equal(to, slices.DeleteFunc(slices.Clone(from), func(k string) bool { return !slices.Contains(to, k) }))
	}
	return false
}

// keysetKeys decodes keys, or gives nil if one is not a 32-byte key.
func keysetKeys(fields []string) []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, len(fields))
	for i, field := range fields {
		key, err := base64.StdEncoding.DecodeString(field)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil
		}
		keys[i] = key
	}
	return keys
}

// String is the change's one command form.
func (c KeysetChange) String() string {
	return keysetSeqPrefix + strconv.FormatUint(c.Seq, 10) + keysetFromMark + joinKeysetKeys(c.From) + keysetToMark + joinKeysetKeys(c.To)
}

// Changed is the one key that the change adds or removes.
func (c KeysetChange) Changed() (key ed25519.PublicKey, added bool) {
	if len(c.To) > len(c.From) {
		return c.To[len(c.To)-1], true
	}
	for i, k := range c.From {
		if i == len(c.To) || !bytes.Equal(k, c.To[i]) {
			return k, false
		}
	}
	return nil, false
}

// SameDecision reports whether both changes add, or both remove, the same key
// and leave their host with the same key set, so that one headline describes
// both.
func (c KeysetChange) SameDecision(other KeysetChange) bool {
	key, added := c.Changed()
	otherKey, otherAdded := other.Changed()
	return added == otherAdded && bytes.Equal(key, otherKey) && joinKeysetKeys(c.To) == joinKeysetKeys(other.To)
}

func joinKeysetKeys(keys []ed25519.PublicKey) string {
	fields := make([]string, len(keys))
	for i, key := range keys {
		fields[i] = base64.StdEncoding.EncodeToString(key)
	}
	return strings.Join(fields, ",")
}

func isKeysetCommand(command string) bool {
	_, ok := ParseKeysetChange(command)
	return ok
}

// ValidKeysetLine reports whether s has the form of a signed key set update,
// "SSHGATE_KEYSET <b64url payload> <kid>:<b64url sig>[ <kid>:<b64url sig>]",
// the complete line a gate reads (src/keyset/update.go EncodeUpdateLine). It
// checks no signature.
func ValidKeysetLine(s string) bool {
	const kidLen, sigLen = 16, 86
	fields := strings.SplitN(s, " ", 5)
	if len(fields) < 3 || len(fields) > 4 || fields[0] != KeysetVerb || fields[1] == "" || !allBytes(fields[1], isBase64URLByte) {
		return false
	}
	for _, f := range fields[2:] {
		if len(f) != kidLen+1+sigLen || !isLowerHex(f[:kidLen], kidLen) || f[kidLen] != ':' || !allBytes(f[kidLen+1:], isBase64URLByte) {
			return false
		}
	}
	return true
}
