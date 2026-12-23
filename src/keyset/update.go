package keyset

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	// UpdateVerb is the wire command verb for signed keyset updates.
	UpdateVerb = "SSHGATE_KEYSET"
	// UpdateVerbPrefix is the literal space-delimited prefix of a
	// SSHGATE_KEYSET line.
	UpdateVerbPrefix = "SSHGATE_KEYSET "
	// StatusVerb is the unsigned status probe verb.
	StatusVerb = "SSHGATE_KEYSET_STATUS"

	// UpdatePayloadVersion is the required "v" field of a SSHGATE_KEYSET
	// update payload.
	UpdatePayloadVersion = 1

	// MaxUpdateLineBytes is the maximum permitted byte length of a
	// SSHGATE_KEYSET line.
	MaxUpdateLineBytes = 8192

	// MaxUpdateSigs is the maximum permitted number of <kid>:<sig> tokens on a
	// SSHGATE_KEYSET line.
	MaxUpdateSigs = 8
)

// UpdatePayload is the parsed JSON payload of a SSHGATE_KEYSET update.
type UpdatePayload struct {
	V          int
	Host       string
	User       string // the account on Host whose gate.pub is replaced
	PrevSeq    uint64
	PrevDigest string
	Seq        uint64
	TS         int64
	Exp        int64
	Nonce      string
	Keys       []Key
}

// UpdateSig is one <kid>:<b64url(sig)> entry carried on a SSHGATE_KEYSET line.
type UpdateSig struct {
	Kid string
	Sig []byte
}

// Update is a parsed SSHGATE_KEYSET line ready for VerifyUpdate.
// RawPayload holds the exact decoded JSON bytes covered by every signature
// under sigwire.KeysetSigningBytes.
type Update struct {
	RawPayload []byte
	Payload    UpdatePayload
	Sigs       []UpdateSig
}

type wireUpdatePayload struct {
	V          int       `json:"v"`
	Host       string    `json:"host"`
	User       string    `json:"user"`
	PrevSeq    uint64    `json:"prev_seq"`
	PrevDigest string    `json:"prev_digest"`
	Seq        uint64    `json:"seq"`
	TS         int64     `json:"ts"`
	Exp        int64     `json:"exp"`
	Nonce      string    `json:"nonce"`
	Keys       []wireKey `json:"keys"`
}

type rawUpdatePayload struct {
	V          *int      `json:"v"`
	Host       *string   `json:"host"`
	User       *string   `json:"user"`
	PrevSeq    *uint64   `json:"prev_seq"`
	PrevDigest *string   `json:"prev_digest"`
	Seq        *uint64   `json:"seq"`
	TS         *int64    `json:"ts"`
	Exp        *int64    `json:"exp"`
	Nonce      *string   `json:"nonce"`
	Keys       *[]rawKey `json:"keys"`
}

// ParseUpdatePayload strictly parses and structurally validates raw JSON bytes
// of a SSHGATE_KEYSET update payload.
//
// Relative checks against the host's current keyset (prev_seq == cur.Seq,
// prev_digest == Digest(cur), seq == prev_seq + 1, time bounds, host and
// account binding, fixed roles, and signatures) are performed by VerifyUpdate.
func ParseUpdatePayload(raw []byte) (UpdatePayload, error) {
	if len(raw) == 0 {
		return UpdatePayload{}, fmt.Errorf("%w: empty update payload", ErrBadFormat)
	}
	if len(raw) > MaxUpdateLineBytes {
		return UpdatePayload{}, fmt.Errorf("%w: update payload is %d bytes, max %d", ErrBadFormat, len(raw), MaxUpdateLineBytes)
	}

	var r rawUpdatePayload
	if err := decodeStrictJSONObject(raw, &r); err != nil {
		return UpdatePayload{}, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	if r.V == nil || *r.V != UpdatePayloadVersion {
		return UpdatePayload{}, fmt.Errorf("%w: unsupported update payload version (want %d)", ErrBadFormat, UpdatePayloadVersion)
	}
	if r.Host == nil || *r.Host == "" {
		return UpdatePayload{}, fmt.Errorf("%w: missing or empty host", ErrBadFormat)
	}
	if r.User == nil || !sigwire.ValidUser(*r.User) {
		return UpdatePayload{}, fmt.Errorf("%w: missing or invalid user", ErrBadFormat)
	}
	if r.PrevSeq == nil || *r.PrevSeq > MaxSeq {
		return UpdatePayload{}, fmt.Errorf("%w: missing or out-of-range prev_seq", ErrBadFormat)
	}
	if r.PrevDigest == nil || !validDigestHex(*r.PrevDigest) {
		return UpdatePayload{}, fmt.Errorf("%w: prev_digest must be %d lowercase hex chars", ErrBadFormat, DigestHexLen)
	}
	if r.Seq == nil || *r.Seq < 1 || *r.Seq > MaxSeq {
		return UpdatePayload{}, fmt.Errorf("%w: seq must be in 1..%d", ErrBadFormat, MaxSeq)
	}
	if r.TS == nil || r.Exp == nil || *r.TS <= 0 || *r.Exp <= 0 {
		return UpdatePayload{}, fmt.Errorf("%w: ts and exp must be positive unix timestamps", ErrBadFormat)
	}
	if r.Nonce == nil || !sigwire.ValidNonce(*r.Nonce) {
		return UpdatePayload{}, fmt.Errorf("%w: invalid nonce (want %d base64url chars)", ErrBadFormat, sigwire.V2NonceLen)
	}
	if r.Keys == nil {
		return UpdatePayload{}, fmt.Errorf("%w: missing keys", ErrBadFormat)
	}
	keys, err := parseRawKeys(*r.Keys)
	if err != nil {
		return UpdatePayload{}, err
	}

	return UpdatePayload{
		V:          *r.V,
		Host:       *r.Host,
		User:       *r.User,
		PrevSeq:    *r.PrevSeq,
		PrevDigest: *r.PrevDigest,
		Seq:        *r.Seq,
		TS:         *r.TS,
		Exp:        *r.Exp,
		Nonce:      *r.Nonce,
		Keys:       keys,
	}, nil
}

// ParseUpdateLine strictly parses a single-line SSHGATE_KEYSET command:
//
//	SSHGATE_KEYSET <b64url(update payload)> <kid>:<b64url(sig)>[ <kid>:<b64url(sig)>]...
//
// It enforces the 8192-byte line limit, 1..8 signatures, canonical unpadded
// base64url encoding, valid 16-hex kids, no duplicate kids, 64-byte signatures,
// and strict payload JSON parsing. It does not verify signatures.
func ParseUpdateLine(line string) (Update, error) {
	if len(line) > MaxUpdateLineBytes {
		return Update{}, fmt.Errorf("%w: update line is %d bytes, max %d", ErrBadFormat, len(line), MaxUpdateLineBytes)
	}
	if !strings.HasPrefix(line, UpdateVerbPrefix) {
		return Update{}, fmt.Errorf("%w: missing %q prefix", ErrBadFormat, UpdateVerbPrefix)
	}
	rest := line[len(UpdateVerbPrefix):]
	tokens := strings.Split(rest, " ")
	if len(tokens) < 2 {
		return Update{}, fmt.Errorf("%w: expected payload and at least one signature", ErrBadFormat)
	}
	sigTokens := tokens[1:]
	if len(sigTokens) > MaxUpdateSigs {
		return Update{}, fmt.Errorf("%w: got %d signatures, max %d", ErrBadFormat, len(sigTokens), MaxUpdateSigs)
	}

	rawPayload, err := decodeCanonicalB64URL(tokens[0])
	if err != nil {
		return Update{}, fmt.Errorf("%w: decode update payload: %v", ErrBadFormat, err)
	}
	payload, err := ParseUpdatePayload(rawPayload)
	if err != nil {
		return Update{}, err
	}

	sigs := make([]UpdateSig, 0, len(sigTokens))
	seenKids := make(map[string]struct{}, len(sigTokens))
	for i, tok := range sigTokens {
		kid, sigB64, ok := strings.Cut(tok, ":")
		if !ok || strings.ContainsRune(sigB64, ':') {
			return Update{}, fmt.Errorf("%w: sig[%d] must be <kid>:<b64url(sig)>", ErrBadFormat, i)
		}
		if !sigwire.ValidKeyID(kid) {
			return Update{}, fmt.Errorf("%w: sig[%d] has invalid kid %q", ErrBadFormat, i, kid)
		}
		if _, dup := seenKids[kid]; dup {
			return Update{}, fmt.Errorf("%w: duplicate signature kid %q", ErrBadFormat, kid)
		}
		seenKids[kid] = struct{}{}

		sigBytes, err := decodeCanonicalB64URL(sigB64)
		if err != nil {
			return Update{}, fmt.Errorf("%w: sig[%d] base64url: %v", ErrBadFormat, i, err)
		}
		if len(sigBytes) != ed25519.SignatureSize {
			return Update{}, fmt.Errorf("%w: sig[%d] is %d bytes, want %d", ErrBadFormat, i, len(sigBytes), ed25519.SignatureSize)
		}
		sigs = append(sigs, UpdateSig{
			Kid: kid,
			Sig: sigBytes,
		})
	}

	return Update{
		RawPayload: rawPayload,
		Payload:    payload,
		Sigs:       sigs,
	}, nil
}

// VerifyUpdate verifies u against the current keyset cur, gate clock now, this
// host's own SSH host-key fingerprints selfFPs, and account, the login name the
// gate runs as, returning the validated next Keyset on success.
//
// Enforcement summary (§3.3):
//   - cur must be a valid non-nil keyset (legacy Seq 0 or versioned Seq >= 1).
//   - u.RawPayload must parse strictly and match u.Payload.
//   - u.Sigs must contain 1..8 well-formed, unique-kid signatures.
//   - Every signature must verify over sigwire.KeysetSigningBytes(u.RawPayload)
//     against a key in cur ∪ new (unknown kid or bad signature fails closed).
//   - Authority: at least one valid signature from a RoleSign key present in
//     BOTH cur and new.
//   - Possession: a valid signature from EVERY key in new that is not in cur
//     (regardless of role).
//   - Fixed roles: any key present in both cur and new must keep its role.
//   - State binding: prev_seq == cur.Seq, prev_digest == Digest(cur), and
//     seq == prev_seq + 1 <= MaxSeq.
//   - Time window: ts - 30s <= now < exp and exp - ts <= 300s.
//   - Host binding (after the rest): payload.Host matches one of selfFPs.
//   - Account binding (last): payload.User equals account. An empty account
//     matches no update.
func VerifyUpdate(cur *Keyset, u Update, now time.Time, selfFPs []string, account string) (*Keyset, error) {
	curDigest, err := Digest(cur)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid current keyset: %v", ErrBadFormat, err)
	}

	parsed, err := ParseUpdatePayload(u.RawPayload)
	if err != nil {
		return nil, err
	}
	if !updatePayloadsEqual(parsed, u.Payload) {
		return nil, fmt.Errorf("%w: parsed payload does not match raw payload bytes", ErrBadFormat)
	}
	p := parsed

	if len(u.Sigs) < 1 || len(u.Sigs) > MaxUpdateSigs {
		return nil, fmt.Errorf("%w: got %d signatures, want 1..%d", ErrBadFormat, len(u.Sigs), MaxUpdateSigs)
	}

	// Build lookup maps for cur, new, and cur ∪ new.
	curByKid := make(map[string]Key, len(cur.Keys))
	for _, k := range cur.Keys {
		curByKid[k.Kid] = k
	}
	newByKid := make(map[string]Key, len(p.Keys))
	unionByKid := make(map[string]Key, len(cur.Keys)+len(p.Keys))
	for kid, k := range curByKid {
		unionByKid[kid] = k
	}
	for _, k := range p.Keys {
		newByKid[k.Kid] = k
		if existing, inCur := curByKid[k.Kid]; inCur {
			if !bytes.Equal(existing.Pub, k.Pub) {
				return nil, fmt.Errorf("%w: kid %q collides with different public key", ErrBadFormat, k.Kid)
			}
		} else {
			unionByKid[k.Kid] = k
		}
	}

	// Validate signature shape and verify every signature over the keyset
	// signing context against cur ∪ new.
	signingMsg := sigwire.KeysetSigningBytes(u.RawPayload)
	verifiedKids := make(map[string]struct{}, len(u.Sigs))
	for i, s := range u.Sigs {
		if !sigwire.ValidKeyID(s.Kid) {
			return nil, fmt.Errorf("%w: sig[%d] has invalid kid %q", ErrBadFormat, i, s.Kid)
		}
		if _, dup := verifiedKids[s.Kid]; dup {
			return nil, fmt.Errorf("%w: duplicate signature kid %q", ErrBadFormat, s.Kid)
		}
		if len(s.Sig) != ed25519.SignatureSize {
			return nil, fmt.Errorf("%w: sig[%d] is %d bytes, want %d", ErrBadFormat, i, len(s.Sig), ed25519.SignatureSize)
		}
		key, ok := unionByKid[s.Kid]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnknownKid, s.Kid)
		}
		if !ed25519.Verify(key.Pub, signingMsg, s.Sig) {
			return nil, fmt.Errorf("%w: kid %s", ErrBadSig, s.Kid)
		}
		verifiedKids[s.Kid] = struct{}{}
	}

	// Fixed roles: any key present in both cur and new must keep its role.
	for kid, newKey := range newByKid {
		if curKey, inCur := curByKid[kid]; inCur {
			if curKey.Role != newKey.Role {
				return nil, fmt.Errorf("%w: kid %s changed role from %q to %q", ErrRoleChange, kid, curKey.Role, newKey.Role)
			}
		}
	}

	// Authority: at least one valid signature from a RoleSign key present in
	// BOTH cur and new. A key cannot authorise a set it is not kept in.
	hasAuthority := false
	for kid := range verifiedKids {
		curKey, inCur := curByKid[kid]
		newKey, inNew := newByKid[kid]
		if inCur && inNew && curKey.Role == RoleSign && newKey.Role == RoleSign {
			hasAuthority = true
			break
		}
	}
	if !hasAuthority {
		return nil, ErrMissingAuthority
	}

	// Possession: every key in new that is not in cur must have a valid
	// signature, regardless of role.
	for _, k := range p.Keys {
		if _, inCur := curByKid[k.Kid]; !inCur {
			if _, ok := verifiedKids[k.Kid]; !ok {
				return nil, fmt.Errorf("%w: kid %s", ErrMissingPossession, k.Kid)
			}
		}
	}

	// State binding: prev_seq, prev_digest, and exact +1 monotonic seq.
	if p.PrevSeq != cur.Seq {
		return nil, fmt.Errorf("%w: prev_seq %d != current seq %d", ErrSeqMismatch, p.PrevSeq, cur.Seq)
	}
	if subtle.ConstantTimeCompare([]byte(p.PrevDigest), []byte(curDigest)) != 1 {
		return nil, ErrDigestMismatch
	}
	if p.Seq != p.PrevSeq+1 || p.Seq > MaxSeq {
		return nil, fmt.Errorf("%w: seq %d != prev_seq+1 (%d)", ErrSeqMismatch, p.Seq, p.PrevSeq+1)
	}

	// Time window (matches gate.Verify): ts - 30s <= now < exp and
	// exp - ts <= 300s.
	if p.TS <= 0 || p.Exp <= 0 || p.Exp <= p.TS {
		return nil, fmt.Errorf("%w: invalid ts/exp window", ErrBadFormat)
	}
	nowUnix := now.Unix()
	if nowUnix < p.TS-int64(sigwire.MaxClockSkew/time.Second) {
		return nil, ErrNotYetValid
	}
	if nowUnix >= p.Exp {
		return nil, ErrExpired
	}
	if p.Exp-p.TS > int64(sigwire.MaxSigValidity/time.Second) {
		return nil, ErrValidityTooLong
	}

	// Host and account binding (last, after signature, state, and time checks).
	if p.Host == "" || !containsFP(selfFPs, p.Host) {
		return nil, ErrHostMismatch
	}
	if p.User != account {
		return nil, ErrAccountMismatch
	}

	return &Keyset{
		Seq:  p.Seq,
		Keys: cloneKeys(p.Keys),
	}, nil
}

// BuildUpdatePayload validates p and marshals it into the canonical compact
// JSON payload bytes ready to be signed under sigwire.KeysetSigningBytes.
// If p.V is 0, it defaults to UpdatePayloadVersion (1).
func BuildUpdatePayload(p UpdatePayload) ([]byte, error) {
	v := p.V
	if v == 0 {
		v = UpdatePayloadVersion
	}
	if v != UpdatePayloadVersion {
		return nil, fmt.Errorf("%w: unsupported update payload version %d", ErrBadFormat, v)
	}
	if p.Host == "" {
		return nil, fmt.Errorf("%w: empty host", ErrBadFormat)
	}
	if !sigwire.ValidUser(p.User) {
		return nil, fmt.Errorf("%w: invalid user", ErrBadFormat)
	}
	if p.PrevSeq > MaxSeq {
		return nil, fmt.Errorf("%w: prev_seq %d exceeds max %d", ErrBadFormat, p.PrevSeq, MaxSeq)
	}
	if !validDigestHex(p.PrevDigest) {
		return nil, fmt.Errorf("%w: prev_digest must be %d lowercase hex chars", ErrBadFormat, DigestHexLen)
	}
	if p.Seq < 1 || p.Seq > MaxSeq || p.Seq != p.PrevSeq+1 {
		return nil, fmt.Errorf("%w: seq %d must equal prev_seq+1 (%d) and be <= %d", ErrSeqMismatch, p.Seq, p.PrevSeq+1, MaxSeq)
	}
	if p.TS <= 0 || p.Exp <= p.TS {
		return nil, fmt.Errorf("%w: invalid ts/exp window", ErrBadFormat)
	}
	if p.Exp-p.TS > int64(sigwire.MaxSigValidity/time.Second) {
		return nil, ErrValidityTooLong
	}
	if !sigwire.ValidNonce(p.Nonce) {
		return nil, fmt.Errorf("%w: invalid nonce (want %d base64url chars)", ErrBadFormat, sigwire.V2NonceLen)
	}
	if err := validateKeys(p.Keys); err != nil {
		return nil, err
	}

	wire := wireUpdatePayload{
		V:          v,
		Host:       p.Host,
		User:       p.User,
		PrevSeq:    p.PrevSeq,
		PrevDigest: p.PrevDigest,
		Seq:        p.Seq,
		TS:         p.TS,
		Exp:        p.Exp,
		Nonce:      p.Nonce,
		Keys:       keysToWire(p.Keys),
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("keyset: marshal update payload: %w", err)
	}
	if len(b) > MaxUpdateLineBytes {
		return nil, fmt.Errorf("%w: encoded update payload is %d bytes, max %d", ErrBadFormat, len(b), MaxUpdateLineBytes)
	}
	return b, nil
}

// EncodeUpdateLine encodes a validated raw update payload and its signatures
// into the single-line SSHGATE_KEYSET wire command.
func EncodeUpdateLine(rawPayload []byte, sigs []UpdateSig) (string, error) {
	if _, err := ParseUpdatePayload(rawPayload); err != nil {
		return "", err
	}
	if len(sigs) < 1 || len(sigs) > MaxUpdateSigs {
		return "", fmt.Errorf("%w: got %d signatures, want 1..%d", ErrBadFormat, len(sigs), MaxUpdateSigs)
	}

	var b strings.Builder
	b.WriteString(UpdateVerbPrefix)
	b.WriteString(base64.RawURLEncoding.EncodeToString(rawPayload))

	seenKids := make(map[string]struct{}, len(sigs))
	for i, s := range sigs {
		if !sigwire.ValidKeyID(s.Kid) {
			return "", fmt.Errorf("%w: sig[%d] has invalid kid %q", ErrBadFormat, i, s.Kid)
		}
		if _, dup := seenKids[s.Kid]; dup {
			return "", fmt.Errorf("%w: duplicate signature kid %q", ErrBadFormat, s.Kid)
		}
		seenKids[s.Kid] = struct{}{}
		if len(s.Sig) != ed25519.SignatureSize {
			return "", fmt.Errorf("%w: sig[%d] is %d bytes, want %d", ErrBadFormat, i, len(s.Sig), ed25519.SignatureSize)
		}
		b.WriteByte(' ')
		b.WriteString(s.Kid)
		b.WriteByte(':')
		b.WriteString(base64.RawURLEncoding.EncodeToString(s.Sig))
	}

	line := b.String()
	if len(line) > MaxUpdateLineBytes {
		return "", fmt.Errorf("%w: encoded update line is %d bytes, max %d", ErrBadFormat, len(line), MaxUpdateLineBytes)
	}
	return line, nil
}

func decodeCanonicalB64URL(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64url field")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(raw) != s {
		return nil, errors.New("not canonical unpadded base64url")
	}
	return raw, nil
}

func validDigestHex(s string) bool {
	if len(s) != DigestHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func containsFP(fps []string, want string) bool {
	for _, fp := range fps {
		if fp == want {
			return true
		}
	}
	return false
}

func updatePayloadsEqual(a, b UpdatePayload) bool {
	if a.V != b.V ||
		a.Host != b.Host ||
		a.User != b.User ||
		a.PrevSeq != b.PrevSeq ||
		a.PrevDigest != b.PrevDigest ||
		a.Seq != b.Seq ||
		a.TS != b.TS ||
		a.Exp != b.Exp ||
		a.Nonce != b.Nonce ||
		len(a.Keys) != len(b.Keys) {
		return false
	}
	for i := range a.Keys {
		if a.Keys[i].Kid != b.Keys[i].Kid ||
			a.Keys[i].Role != b.Keys[i].Role ||
			!bytes.Equal(a.Keys[i].Pub, b.Keys[i].Pub) {
			return false
		}
	}
	return true
}
