package sigwire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Envelope version values carried in SigPayload.V.
const (
	// EnvelopeV1 is the legacy (v1) envelope version, omitted on the wire.
	EnvelopeV1 = 0
	// EnvelopeV2 is the domain-separated v2 envelope version introduced in v0.4.
	EnvelopeV2 = 2
)

// KeyIDLen is the exact length in lowercase hexadecimal characters of a
// derived key identifier (64 bits / 8 bytes of SHA-256).
const KeyIDLen = 16

// V2NonceLen is the exact length in unpadded URL-safe base64 characters of a
// v2 envelope nonce (16 raw bytes = 128 bits).
const V2NonceLen = 22

// MaxUserLen is the longest account name a v2 envelope carries.
const MaxUserLen = 64

// Context names the cryptographic domain of a v2 SSHGATE_SIG envelope or a
// keyset update signature. Signatures made for one context never verify under
// another.
type Context string

const (
	// ContextExec signs ordinary (non-SSHGATE_*) commands inside v2 SSHGATE_SIG.
	ContextExec Context = "exec"
	// ContextAdmin signs SSHGATE_REVOKE and SSHGATE_UPDATE inside v2 SSHGATE_SIG.
	ContextAdmin Context = "admin"
	// ContextXfer signs SSHGATE_XFER_* transfer legs inside v2 SSHGATE_SIG.
	ContextXfer Context = "xfer"
	// ContextKeyset signs SSHGATE_KEYSET update payloads (never SSHGATE_SIG).
	ContextKeyset Context = "keyset"
	// ContextLease signs read leases (refused inside SSHGATE_SIG).
	ContextLease Context = "lease"
	// ContextLeaseUse signs one command by the holder of a lease; not Valid in a v2 payload.
	ContextLeaseUse Context = "lease-use"
	// ContextManifest is reserved for signed manifests (refused inside SSHGATE_SIG).
	ContextManifest Context = "manifest"
)

const (
	sigDomainPrefix = "sshgate-sig\x00"
	sigDomainSuffix = "-v2\x00"
	keyIDDomain     = "sshgate-sig\x00kid-v1\x00"

	reservedCmdPrefix = "SSHGATE_"
	revokeVerb        = "SSHGATE_REVOKE"
	updateVerbPrefix  = "SSHGATE_UPDATE "
	// xferVerbPrefix duplicates xferwire.VerbPrefix because sigwire cannot
	// import xferwire (which imports xfer). context_test.go pins equality.
	xferVerbPrefix = "SSHGATE_XFER_"
)

// Valid reports whether c is one of the contexts that a v2 payload can name.
func (c Context) Valid() bool {
	switch c {
	case ContextExec, ContextAdmin, ContextXfer, ContextKeyset, ContextLease, ContextManifest:
		return true
	default:
		return false
	}
}

// ValidKeyID reports whether kid is a well-formed derived key identifier:
// exactly 16 lowercase hexadecimal characters.
func ValidKeyID(kid string) bool {
	if len(kid) != KeyIDLen {
		return false
	}
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidNonce reports whether nonce is a well-formed v2 envelope nonce:
// exactly 22 unpadded URL-safe base64 characters ([A-Za-z0-9_-]), representing
// 16 raw bytes.
func ValidNonce(nonce string) bool {
	if len(nonce) != V2NonceLen {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// ValidUser reports whether user is a well-formed account name: 1 to 64
// printable ASCII bytes without space, '"', '\\', '<', '>' or '&', so JSON
// never escapes it. approvalplan applies the same rule to a route's user.
func ValidUser(user string) bool {
	if user == "" || len(user) > MaxUserLen {
		return false
	}
	for i := 0; i < len(user); i++ {
		c := user[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte(`"\<>&`, c) >= 0 {
			return false
		}
	}
	return true
}

// KeyID derives the 16-character lowercase hex key identifier for an Ed25519
// public key: hex(sha256("sshgate-sig\x00kid-v1\x00" || pub))[:16].
//
// Returns "" if pub is not an exact 32-byte Ed25519 public key so an invalid
// or empty key can never produce a well-formed key ID.
func KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	buf := make([]byte, 0, len(keyIDDomain)+ed25519.PublicKeySize)
	buf = append(buf, keyIDDomain...)
	buf = append(buf, pub...)
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:8])
}

// ContextFor derives the SSHGATE_SIG signing context for inner command cmd:
//   - exactly "SSHGATE_REVOKE" or prefix "SSHGATE_UPDATE " -> (ContextAdmin, true)
//   - prefix "SSHGATE_XFER_" -> (ContextXfer, true)
//   - any other "SSHGATE_" prefix (or empty cmd) -> ("", false)
//   - anything else -> (ContextExec, true)
func ContextFor(cmd string) (Context, bool) {
	if cmd == "" {
		return "", false
	}
	if cmd == revokeVerb || strings.HasPrefix(cmd, updateVerbPrefix) {
		return ContextAdmin, true
	}
	if strings.HasPrefix(cmd, xferVerbPrefix) {
		return ContextXfer, true
	}
	if strings.HasPrefix(cmd, reservedCmdPrefix) {
		return "", false
	}
	return ContextExec, true
}

// ExpectedEnvelope returns the envelope version and signing context expected
// for cmd on a pickup (v0.4 MintAtPickup) vs. legacy path:
//   - pickup exec and xfer steps -> (2, ContextExec) or (2, ContextXfer)
//   - admin verbs (SSHGATE_UPDATE, SSHGATE_REVOKE) -> (0, "") on every path
//   - non-pickup / legacy paths -> (0, "")
func ExpectedEnvelope(cmd string, pickup bool) (int, Context) {
	if !pickup {
		return EnvelopeV1, ""
	}
	ctx, ok := ContextFor(cmd)
	if !ok {
		return EnvelopeV1, ""
	}
	switch ctx {
	case ContextExec, ContextXfer:
		return EnvelopeV2, ctx
	default:
		return EnvelopeV1, ""
	}
}

// SigningBytes returns the exact bytes signed by the signer and verified by
// the gate for payload p.
//
// For v1 payloads (V == 0, empty Ctx, Kid and User), SigningBytes returns the raw
// json.Marshal(p) bytes (starting with '{'), byte-identical to legacy signing.
//
// For v2 payloads (V == 2, valid Ctx, 16-char lowercase hex Kid, and 22-char
// base64url Nonce), SigningBytes returns the domain-separated framing:
//
//	"sshgate-sig\x00" || ctx || "-v2\x00" || u64be(len(p)) || p
//
// where p = json.Marshal(payload) includes v, ctx, kid and user.
func SigningBytes(p SigPayload) ([]byte, error) {
	if err := validatePayload(p); err != nil {
		return nil, err
	}
	pb, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}
	if p.V == EnvelopeV1 {
		return pb, nil
	}
	return domainSigningBytes(Context(p.Ctx), pb), nil
}

// KeysetSigningBytes returns the domain-separated bytes signed for a
// SSHGATE_KEYSET update payload under the keyset context:
//
//	"sshgate-sig\x00keyset-v2\x00" || u64be(len(payload)) || payload
func KeysetSigningBytes(payload []byte) []byte {
	return domainSigningBytes(ContextKeyset, payload)
}

func domainSigningBytes(ctx Context, payload []byte) []byte {
	out := make([]byte, 0, len(sigDomainPrefix)+len(ctx)+len(sigDomainSuffix)+8+len(payload))
	out = append(out, sigDomainPrefix...)
	out = append(out, ctx...)
	out = append(out, sigDomainSuffix...)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(payload)))
	out = append(out, lenBuf[:]...)
	out = append(out, payload...)
	return out
}

func validatePayload(p SigPayload) error {
	if p.Cmd == "" {
		return errors.New("payload missing required field: cmd")
	}
	switch p.V {
	case EnvelopeV1:
		if p.Ctx != "" {
			return errors.New("v1 payload must not carry ctx")
		}
		if p.Kid != "" {
			return errors.New("v1 payload must not carry kid")
		}
		if p.User != "" {
			return errors.New("v1 payload must not carry user")
		}
		return nil
	case EnvelopeV2:
		if !Context(p.Ctx).Valid() {
			return errors.New("invalid v2 signing context")
		}
		if !ValidKeyID(p.Kid) {
			return errors.New("invalid v2 key id: want 16 lowercase hex chars")
		}
		if !ValidNonce(p.Nonce) {
			return fmt.Errorf("invalid v2 nonce: want %d base64url chars", V2NonceLen)
		}
		if !ValidUser(p.User) {
			return errors.New("invalid v2 user")
		}
		return nil
	default:
		return fmt.Errorf("unsupported payload version %d", p.V)
	}
}
