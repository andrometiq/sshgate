// Package keyset implements SSHGate's versioned Ed25519 key set document,
// legacy single-key compatibility, deterministic canonicalization and digest
// calculation, and signed SSHGATE_KEYSET update parsing and verification.
//
// This package is pure (stdlib + sigwire only) so it is safe in the gate,
// signer, MCP, and executor dependency closures.
package keyset

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	// DocumentFormat is the format discriminator for versioned keyset JSON
	// documents stored in gate.pub.
	DocumentFormat = "sshgate-keyset-v1"

	// MaxKeysetBytes is the maximum permitted byte length of a keyset JSON
	// document on disk or passed to Parse.
	MaxKeysetBytes = 4096

	// maxLoadReadBytes caps file reads in Load before format detection so an
	// oversized file cannot cause unbounded memory allocation.
	maxLoadReadBytes = 64 * 1024

	// MinKeys and MaxKeys bound the number of keys in a valid keyset.
	MinKeys = 1
	MaxKeys = 4

	// MaxSeq is the maximum valid keyset sequence number (2^53, the exact
	// IEEE-754 integer bound).
	MaxSeq uint64 = 1 << 53

	// DigestHexLen is the exact length of a hex-encoded SHA-256 keyset digest.
	DigestHexLen = 64

	digestDomain = "sshgate-keyset\x00digest-v1\x00"
)

// Format identifies the on-disk representation of gate.pub.
type Format string

const (
	// FormatAbsent means gate.pub does not exist (Tier-1 read-only host).
	FormatAbsent Format = "absent"
	// FormatLegacy means gate.pub is a legacy single Ed25519 key (raw 32 bytes
	// or PEM), represented in memory as Seq 0 with one RoleSign key.
	FormatLegacy Format = "legacy"
	// FormatKeyset means gate.pub is a versioned sshgate-keyset-v1 JSON document.
	FormatKeyset Format = "keyset"
)

// Role identifies the authorized usage of a key within a keyset.
type Role string

const (
	// RoleSign authorizes signing commands, transfers, admin verbs, and
	// keyset update authority.
	RoleSign Role = "sign"
	// RoleLease is reserved for read-lease verification (slice 4). In v0.4
	// slice 2, lease keys verify no SSHGATE_SIG envelope and never provide
	// keyset-update authority, though they still prove possession when added.
	RoleLease Role = "lease"
)

// Valid reports whether r is one of the defined keyset roles.
func (r Role) Valid() bool {
	return r == RoleSign || r == RoleLease
}

// Sentinel errors returned by parsing, loading, and update verification.
var (
	ErrBadFormat         = errors.New("keyset: bad format")
	ErrBadSig            = errors.New("keyset: signature verification failed")
	ErrUnknownKid        = errors.New("keyset: unknown key id")
	ErrMissingAuthority  = errors.New("keyset: missing authority signature from retained sign key")
	ErrMissingPossession = errors.New("keyset: missing possession signature from added key")
	ErrSeqMismatch       = errors.New("keyset: sequence number mismatch")
	ErrDigestMismatch    = errors.New("keyset: previous digest mismatch")
	ErrRoleChange        = errors.New("keyset: key role cannot change")
	ErrNotYetValid       = errors.New("keyset: update not yet valid")
	ErrExpired           = errors.New("keyset: update expired")
	ErrValidityTooLong   = errors.New("keyset: update validity window too long")
	ErrHostMismatch      = errors.New("keyset: host fingerprint mismatch")
	ErrAccountMismatch   = errors.New("keyset: account mismatch")
)

// Key is one Ed25519 key entry in a Keyset.
type Key struct {
	Kid  string
	Role Role
	Pub  ed25519.PublicKey
}

// NewKey constructs a validated Key with its derived Kid and a defensive copy
// of pub.
func NewKey(role Role, pub ed25519.PublicKey) (Key, error) {
	if !role.Valid() {
		return Key{}, fmt.Errorf("%w: unknown role %q", ErrBadFormat, role)
	}
	if len(pub) != ed25519.PublicKeySize {
		return Key{}, fmt.Errorf("%w: pubkey is %d bytes, want %d", ErrBadFormat, len(pub), ed25519.PublicKeySize)
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, pub)
	return Key{
		Kid:  sigwire.KeyID(cp),
		Role: role,
		Pub:  cp,
	}, nil
}

// Keyset is a validated versioned set of Ed25519 public keys.
// A legacy single-key gate.pub has Seq == 0 and a single RoleSign key; a
// versioned keyset document has 1 <= Seq <= MaxSeq and 1..4 keys.
type Keyset struct {
	Seq  uint64
	Keys []Key
}

// FromLegacyPubKey wraps a single raw 32-byte Ed25519 public key as a legacy
// (Seq 0) Keyset with one RoleSign key.
func FromLegacyPubKey(pub ed25519.PublicKey) (*Keyset, error) {
	k, err := NewKey(RoleSign, pub)
	if err != nil {
		return nil, err
	}
	return &Keyset{
		Seq:  0,
		Keys: []Key{k},
	}, nil
}

// wireKeysetDoc is the canonical JSON wire representation of a keyset document.
// Field order is part of the canonical encoding and digest specification.
type wireKeysetDoc struct {
	Format string    `json:"format"`
	Seq    uint64    `json:"seq"`
	Keys   []wireKey `json:"keys"`
}

type wireKey struct {
	Kid  string `json:"kid"`
	Role string `json:"role"`
	Pub  string `json:"pub"`
}

type rawKeysetDoc struct {
	Format *string   `json:"format"`
	Seq    *uint64   `json:"seq"`
	Keys   *[]rawKey `json:"keys"`
}

type rawKey struct {
	Kid  *string `json:"kid"`
	Role *string `json:"role"`
	Pub  *string `json:"pub"`
}

// Load reads and parses gate.pub from path.
//
// Detection order matches §3.3:
//  1. Absence check (returns nil, FormatAbsent, nil for Tier-1 read-only mode)
//     and regular-file + permission check (rejects group/world write bits 0o022).
//  2. PEM-encoded 32-byte Ed25519 key (FormatLegacy, Seq 0).
//  3. Raw 32-byte Ed25519 key (FormatLegacy, Seq 0).
//  4. Versioned keyset JSON document (FormatKeyset, 1 <= Seq <= MaxSeq).
//
// Anything else returns a non-nil error.
func Load(path string) (*Keyset, Format, error) {
	data, err := readKeyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, FormatAbsent, nil
	}
	if err != nil {
		return nil, "", err
	}
	return Parse(data)
}

// readKeyFile reads a file that decides what a gate runs: a regular file that
// neither its group nor others can write.
func readKeyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("keyset: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrBadFormat, path)
	}
	if mode := info.Mode().Perm(); mode&0o022 != 0 {
		return nil, fmt.Errorf("keyset: %s has insecure mode %#o (group/world write must be off)", path, mode)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("keyset: open %s: %w", path, err)
	}
	defer f.Close()

	// Re-check file type and mode on the opened descriptor to avoid TOCTOU
	// between os.Stat and os.Open.
	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("keyset: fstat %s: %w", path, err)
	}
	if !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrBadFormat, path)
	}
	if mode := finfo.Mode().Perm(); mode&0o022 != 0 {
		return nil, fmt.Errorf("keyset: %s has insecure mode %#o (group/world write must be off)", path, mode)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxLoadReadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("keyset: read %s: %w", path, err)
	}
	if len(data) > maxLoadReadBytes {
		return nil, fmt.Errorf("%w: %s exceeds maximum readable size", ErrBadFormat, path)
	}
	return data, nil
}

// Parse detects and parses gate.pub bytes in order: PEM, exact 32-byte raw
// Ed25519 key, or strict keyset JSON (<= MaxKeysetBytes).
func Parse(data []byte) (*Keyset, Format, error) {
	// 1. PEM form (matches legacy gate.LoadPubKey detection order).
	if block, _ := pem.Decode(data); block != nil {
		if len(block.Bytes) != ed25519.PublicKeySize {
			return nil, "", fmt.Errorf("%w: pubkey PEM body is %d bytes, want %d", ErrBadFormat, len(block.Bytes), ed25519.PublicKeySize)
		}
		ks, err := FromLegacyPubKey(block.Bytes)
		if err != nil {
			return nil, "", err
		}
		return ks, FormatLegacy, nil
	}

	// 2. Raw 32-byte Ed25519 public key.
	if len(data) == ed25519.PublicKeySize {
		ks, err := FromLegacyPubKey(data)
		if err != nil {
			return nil, "", err
		}
		return ks, FormatLegacy, nil
	}

	// 3. Versioned keyset JSON document.
	if len(data) == 0 {
		return nil, "", fmt.Errorf("%w: empty keyset", ErrBadFormat)
	}
	if len(data) > MaxKeysetBytes {
		return nil, "", fmt.Errorf("%w: keyset document is %d bytes, max %d", ErrBadFormat, len(data), MaxKeysetBytes)
	}

	var raw rawKeysetDoc
	if err := decodeStrictJSONObject(data, &raw); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	if raw.Format == nil || *raw.Format != DocumentFormat {
		return nil, "", fmt.Errorf("%w: unsupported format (want %q)", ErrBadFormat, DocumentFormat)
	}
	if raw.Seq == nil || *raw.Seq < 1 || *raw.Seq > MaxSeq {
		return nil, "", fmt.Errorf("%w: seq must be in 1..%d", ErrBadFormat, MaxSeq)
	}
	if raw.Keys == nil {
		return nil, "", fmt.Errorf("%w: missing keys", ErrBadFormat)
	}
	keys, err := parseRawKeys(*raw.Keys)
	if err != nil {
		return nil, "", err
	}
	return &Keyset{
		Seq:  *raw.Seq,
		Keys: keys,
	}, FormatKeyset, nil
}

// Canonical returns the deterministic JSON encoding of ks with keys in file
// order. For a legacy single-key keyset (Seq 0), Canonical returns
// {"format":"sshgate-keyset-v1","seq":0,"keys":[{"kid":...,"role":"sign","pub":...}]}.
func (ks *Keyset) Canonical() ([]byte, error) {
	if err := validateKeyset(ks, true); err != nil {
		return nil, err
	}
	doc := wireKeysetDoc{
		Format: DocumentFormat,
		Seq:    ks.Seq,
		Keys:   keysToWire(ks.Keys),
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("keyset: marshal canonical: %w", err)
	}
	return b, nil
}

// Digest returns hex(sha256("sshgate-keyset\x00digest-v1\x00" || Canonical(ks))).
func Digest(ks *Keyset) (string, error) {
	canon, err := ks.Canonical()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(digestDomain))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Digest returns Digest(ks).
func (ks *Keyset) Digest() (string, error) {
	return Digest(ks)
}

// Lookup finds the key with derived identifier kid in ks. It returns a
// defensive copy of the Key so callers cannot mutate ks.
func (ks *Keyset) Lookup(kid string) (Key, bool) {
	if ks == nil || !sigwire.ValidKeyID(kid) {
		return Key{}, false
	}
	for _, k := range ks.Keys {
		if k.Kid == kid {
			return cloneKey(k), true
		}
	}
	return Key{}, false
}

// SignKeys returns defensive copies of all keys in ks with RoleSign, in file
// order. Lease keys are never returned.
func (ks *Keyset) SignKeys() []Key {
	if ks == nil {
		return nil
	}
	out := make([]Key, 0, len(ks.Keys))
	for _, k := range ks.Keys {
		if k.Role == RoleSign {
			out = append(out, cloneKey(k))
		}
	}
	return out
}

func cloneKey(k Key) Key {
	cp := make(ed25519.PublicKey, len(k.Pub))
	copy(cp, k.Pub)
	return Key{
		Kid:  k.Kid,
		Role: k.Role,
		Pub:  cp,
	}
}

func cloneKeys(keys []Key) []Key {
	out := make([]Key, len(keys))
	for i, k := range keys {
		out[i] = cloneKey(k)
	}
	return out
}

func keysToWire(keys []Key) []wireKey {
	out := make([]wireKey, len(keys))
	for i, k := range keys {
		out[i] = wireKey{
			Kid:  k.Kid,
			Role: string(k.Role),
			Pub:  base64.StdEncoding.EncodeToString(k.Pub),
		}
	}
	return out
}

func parseRawKeys(rawKeys []rawKey) ([]Key, error) {
	if len(rawKeys) < MinKeys || len(rawKeys) > MaxKeys {
		return nil, fmt.Errorf("%w: keyset must have %d..%d keys, got %d", ErrBadFormat, MinKeys, MaxKeys, len(rawKeys))
	}
	keys := make([]Key, 0, len(rawKeys))
	for i, rk := range rawKeys {
		if rk.Kid == nil || rk.Role == nil || rk.Pub == nil {
			return nil, fmt.Errorf("%w: key[%d] missing required field", ErrBadFormat, i)
		}
		role := Role(*rk.Role)
		if !role.Valid() {
			return nil, fmt.Errorf("%w: key[%d] has unknown role %q", ErrBadFormat, i, *rk.Role)
		}
		pub, err := decodeCanonicalPub(*rk.Pub)
		if err != nil {
			return nil, fmt.Errorf("%w: key[%d]: %v", ErrBadFormat, i, err)
		}
		wantKid := sigwire.KeyID(pub)
		if *rk.Kid != wantKid {
			return nil, fmt.Errorf("%w: key[%d] kid %q does not match derived kid %q", ErrBadFormat, i, *rk.Kid, wantKid)
		}
		keys = append(keys, Key{
			Kid:  wantKid,
			Role: role,
			Pub:  pub,
		})
	}
	if err := validateKeys(keys); err != nil {
		return nil, err
	}
	return keys, nil
}

func validateKeyset(ks *Keyset, allowLegacySeq0 bool) error {
	if ks == nil {
		return fmt.Errorf("%w: nil keyset", ErrBadFormat)
	}
	if ks.Seq == 0 {
		if !allowLegacySeq0 {
			return fmt.Errorf("%w: seq must be in 1..%d", ErrBadFormat, MaxSeq)
		}
		if len(ks.Keys) != 1 || ks.Keys[0].Role != RoleSign {
			return fmt.Errorf("%w: legacy seq 0 keyset must have exactly one sign key", ErrBadFormat)
		}
	} else if ks.Seq > MaxSeq {
		return fmt.Errorf("%w: seq %d exceeds max %d", ErrBadFormat, ks.Seq, MaxSeq)
	}
	return validateKeys(ks.Keys)
}

func validateKeys(keys []Key) error {
	if len(keys) < MinKeys || len(keys) > MaxKeys {
		return fmt.Errorf("%w: keyset must have %d..%d keys, got %d", ErrBadFormat, MinKeys, MaxKeys, len(keys))
	}
	seenKids := make(map[string]struct{}, len(keys))
	seenPubs := make(map[[ed25519.PublicKeySize]byte]struct{}, len(keys))
	signCount := 0
	for i, k := range keys {
		if !k.Role.Valid() {
			return fmt.Errorf("%w: key[%d] has unknown role %q", ErrBadFormat, i, k.Role)
		}
		if len(k.Pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: key[%d] pub is %d bytes, want %d", ErrBadFormat, i, len(k.Pub), ed25519.PublicKeySize)
		}
		if isLowOrder(k.Pub) {
			return fmt.Errorf("%w: key[%d] is a low-order point", ErrBadFormat, i)
		}
		wantKid := sigwire.KeyID(k.Pub)
		if k.Kid != wantKid {
			return fmt.Errorf("%w: key[%d] kid mismatch", ErrBadFormat, i)
		}
		if _, dup := seenKids[k.Kid]; dup {
			return fmt.Errorf("%w: duplicate kid %q", ErrBadFormat, k.Kid)
		}
		seenKids[k.Kid] = struct{}{}

		var pubArr [ed25519.PublicKeySize]byte
		copy(pubArr[:], k.Pub)
		if _, dup := seenPubs[pubArr]; dup {
			return fmt.Errorf("%w: duplicate public key", ErrBadFormat)
		}
		seenPubs[pubArr] = struct{}{}

		if k.Role == RoleSign {
			signCount++
		}
	}
	if signCount == 0 {
		return fmt.Errorf("%w: keyset must contain at least one sign key", ErrBadFormat)
	}
	return nil
}

// lowOrderPoints holds, in hex and with the sign bit cleared, every encoding of
// the eight points whose order divides 8. Anyone can make a signature that
// verifies under such a key, so it proves neither authority nor possession.
var lowOrderPoints = []string{
	strings.Repeat("00", 32),                                           // order 4
	"01" + strings.Repeat("00", 31),                                    // order 1
	"ec" + strings.Repeat("ff", 30) + "7f",                             // order 2
	"ed" + strings.Repeat("ff", 30) + "7f",                             // order 4, y = p
	"ee" + strings.Repeat("ff", 30) + "7f",                             // order 1, y = p + 1
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
}

// isLowOrder reports whether the 32-byte key pub is a low-order point.
func isLowOrder(pub ed25519.PublicKey) bool {
	y := bytes.Clone(pub)
	y[31] &= 0x7f
	return slices.Contains(lowOrderPoints, hex.EncodeToString(y))
}

// decodeCanonicalPub decodes a canonical standard base64 32-byte Ed25519
// public key. It rejects non-zero trailing bits, missing or extra padding,
// embedded newlines, URL-safe characters, and wrong decoded lengths.
func decodeCanonicalPub(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode pub base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pub decoded to %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	if base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errors.New("pub is not canonical standard base64")
	}
	return ed25519.PublicKey(raw), nil
}

// decodeStrictJSONObject decodes exactly one JSON object into dst. It refuses
// non-object top-level values, duplicate keys, keys outside [a-z_]
// (case-folded spellings), unknown fields, and any trailing data after the JSON object.
func decodeStrictJSONObject(data []byte, dst any) error {
	if err := checkStrictJSONObject(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := requireJSONEOF(dec); err != nil {
		return err
	}
	return nil
}

func checkStrictJSONObject(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		return errors.New("top-level JSON value must be an object")
	}
	if err := walkJSONObject(dec); err != nil {
		return err
	}
	return requireJSONEOF(dec)
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return walkJSONObject(dec)
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func walkJSONObject(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("JSON object key is not a string")
		}
		if !plainJSONKey(key) {
			return fmt.Errorf("JSON key %q is not plain lowercase ASCII", key)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}
		if err := walkJSONValue(dec); err != nil {
			return err
		}
	}
	end, err := dec.Token()
	if err != nil {
		return err
	}
	if end != json.Delim('}') {
		return errors.New("unterminated JSON object")
	}
	return nil
}

// plainJSONKey reports whether key uses only [a-z_], which covers every field
// name in this package. encoding/json matches field names by Unicode case
// folding, so "key\u017f" would otherwise overwrite "keys" while looking like a
// different key to the duplicate check.
func plainJSONKey(key string) bool {
	for i := 0; i < len(key); i++ {
		if c := key[i]; c != '_' && (c < 'a' || c > 'z') {
			return false
		}
	}
	return key != ""
}

func requireJSONEOF(dec *json.Decoder) error {
	_, err := dec.Token()
	if !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing data after JSON document")
		}
		return fmt.Errorf("trailing data after JSON document: %w", err)
	}
	return nil
}
