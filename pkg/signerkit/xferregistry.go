package signerkit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// XferRegistry is the signer's per-server box→box transfer key registry. It is
// the trust anchor for the whole feature: when the signer builds a transfer's
// two signed legs it sources the recipient's box public key and the sender's
// identity public key ONLY from here — NEVER from the MCP request. A rogue
// agent therefore cannot inject its own key: an unregistered fingerprint fails
// the lookup, and a registered fingerprint yields the key a HUMAN registered
// (registration is always-prompt, human-only — see daemon.handleRegisterXferKey).
//
// Because it is a trust anchor, a group/other-accessible registry file is a
// rogue-key-injection surface (MITM). LoadXferRegistry refuses any file with a
// group/other bit set (mask 0o077), exactly like LoadKey does for the master
// private key, and Register persists at mode 0600.
//
// Keyed by host-key fingerprint ("SHA256:…") — the same string every signed
// payload's Host already carries.
type XferRegistry struct {
	mu      sync.RWMutex
	path    string
	version int
	servers map[string]xferEntry
	write   func(path string, data []byte, mode os.FileMode) error // nil: atomicWrite; tests make it fail
}

// xferEntry is one registered server's transfer material, stored in the
// canonical xfer.PublicText form so it round-trips through
// xfer.ParseBoxPublicText / ParseIDPublicText.
type xferEntry struct {
	label   string
	boxPub  string // canonical "sshgate-xfer-box-x25519 <stdb64>"
	idPub   string // canonical "sshgate-xfer-id-ed25519 <stdb64>"
	addedAt string
}

// xferRegistryFile is the on-disk JSON shape. version is for forward-compat;
// added_at is audit metadata.
type xferRegistryFile struct {
	Version int                        `json:"version"`
	Servers map[string]xferEntryOnDisk `json:"servers"`
}

type xferEntryOnDisk struct {
	Label   string `json:"label"`
	BoxPub  string `json:"box_pub"`
	IDPub   string `json:"id_pub"`
	AddedAt string `json:"added_at"`
}

const xferRegistryVersion = 1

// LoadXferRegistry loads the registry at path. A MISSING file is an EMPTY
// registry (mirrors registry.Servers' missing-file-is-empty), so a daemon whose
// operator has not registered any transfer peer still starts and simply refuses
// every transfer at the lookup step. If the file is present, its permission
// bits are checked BEFORE any read: a group/other bit (mask 0o077) is refused —
// the registry is a trust anchor and a group-writable registry is a rogue-key
// injection surface. The path is retained so Register can persist beside it.
func LoadXferRegistry(path string) (*XferRegistry, error) {
	reg := &XferRegistry{
		path:    path,
		version: xferRegistryVersion,
		servers: make(map[string]xferEntry),
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return reg, nil
		}
		return nil, fmt.Errorf("stat xfer registry: %w", err)
	}
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return nil, fmt.Errorf("xfer registry %s has insecure mode %#o (group/other bits must be off)", path, mode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read xfer registry: %w", err)
	}
	var f xferRegistryFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse xfer registry: %w", err)
	}
	if f.Version != 0 {
		reg.version = f.Version
	}
	for fp, e := range f.Servers {
		// Validate stored key material on load: a corrupt/tampered entry is a
		// hard startup error rather than a silent bad trust anchor.
		if _, err := xfer.ParseBoxPublicText(e.BoxPub); err != nil {
			return nil, fmt.Errorf("xfer registry entry %s: box key: %w", fp, err)
		}
		if _, err := xfer.ParseIDPublicText(e.IDPub); err != nil {
			return nil, fmt.Errorf("xfer registry entry %s: id key: %w", fp, err)
		}
		reg.servers[fp] = xferEntry{label: e.Label, boxPub: e.BoxPub, idPub: e.IDPub, addedAt: e.AddedAt}
	}
	return reg, nil
}

// Lookup returns the registered box + id public keys and display label for the
// given host fingerprint. It parses the stored canonical text on read and fails
// CLOSED (ok=false) on a missing entry OR an unparseable stored key — a
// half-broken trust anchor never yields a usable key. Concurrency-safe.
func (r *XferRegistry) Lookup(fp string) (boxPub *[32]byte, idPub ed25519.PublicKey, label string, ok bool) {
	r.mu.RLock()
	e, exists := r.servers[fp]
	r.mu.RUnlock()
	if !exists {
		return nil, nil, "", false
	}
	bp, err := xfer.ParseBoxPublicText(e.boxPub)
	if err != nil {
		return nil, nil, "", false
	}
	ip, err := xfer.ParseIDPublicText(e.idPub)
	if err != nil {
		return nil, nil, "", false
	}
	return bp, ip, e.label, true
}

// Register inserts or overwrites the entry for fp and persists the whole
// registry atomically at mode 0600. Both keys are validated (canonical
// PublicText form) BEFORE any mutation, so a malformed key never lands.
// Overwrite is allowed — a re-provision / key rotation — because every Register
// is human-approved upstream (handleRegisterXferKey routes through an
// always-prompt backend and calls Register ONLY on StatusApproved), so an
// overwrite is an authorised rotation, not a silent takeover.
func (r *XferRegistry) Register(fp, label, boxText, idText string) error {
	return r.RegisterAll([]XferEntry{{Fingerprint: fp, Label: label, BoxPub: boxText, IDPub: idText}}, nil)
}

// XferEntry is the transfer keys to save for one host key.
type XferEntry struct{ Fingerprint, Label, BoxPub, IDPub string }

// RegisterAll saves set and removes the host keys in drop, in one write. The
// keys in use change only once the file has: an unsaved key would be gone after
// a restart, and what a person approved must not work without having been saved.
// After an uncertain write the new keys are in use, as the new file is in place.
func (r *XferRegistry) RegisterAll(set []XferEntry, drop []string) error {
	return r.registerAll(set, drop, func(serverlist.Keys) error { return nil })
}

// registerAll is RegisterAll if holds still agrees with the keys in use. No
// other write can come between that look and this one.
func (r *XferRegistry) registerAll(set []XferEntry, drop []string, holds func(serverlist.Keys) error) error {
	for _, e := range set {
		if e.Fingerprint == "" {
			return errors.New("register: empty host fingerprint")
		}
		if _, err := xfer.ParseBoxPublicText(e.BoxPub); err != nil {
			return fmt.Errorf("register: box key: %w", err)
		}
		if _, err := xfer.ParseIDPublicText(e.IDPub); err != nil {
			return fmt.Errorf("register: id key: %w", err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := holds(r.keysLocked); err != nil {
		return err
	}
	servers := make(map[string]xferEntry, len(r.servers)+len(set))
	maps.Copy(servers, r.servers)
	for _, fp := range drop {
		delete(servers, fp)
	}
	addedAt := time.Now().UTC().Format(time.RFC3339)
	for _, e := range set {
		servers[e.Fingerprint] = xferEntry{label: e.Label, boxPub: e.BoxPub, idPub: e.IDPub, addedAt: addedAt}
	}
	err := r.persistLocked(servers)
	var uncertain *uncertainWriteError
	if err == nil || errors.As(err, &uncertain) {
		r.servers = servers
	}
	return err
}

// persistLocked writes servers as the registry file, atomically and at 0600.
// Caller must hold r.mu.
func (r *XferRegistry) persistLocked(servers map[string]xferEntry) error {
	f := xferRegistryFile{
		Version: r.version,
		Servers: make(map[string]xferEntryOnDisk, len(servers)),
	}
	for fp, e := range servers {
		f.Servers[fp] = xferEntryOnDisk{
			Label:   e.label,
			BoxPub:  e.boxPub,
			IDPub:   e.idPub,
			AddedAt: e.addedAt,
		}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal xfer registry: %w", err)
	}
	write := r.write
	if write == nil {
		write = atomicWrite
	}
	if err := write(r.path, data, 0o600); err != nil {
		return fmt.Errorf("write xfer registry: %w", err)
	}
	return nil
}

// XferKeySnapshot is a detached, validated enrollment and its canonical digest.
type XferKeySnapshot struct {
	Label       string
	BoxPub      string
	IDPub       string
	AddedAt     string
	EntryDigest string
}

// Snapshot fails closed on an absent or malformed enrollment. Its digest covers
// all stored entry fields, including the enrollment time and both public keys.
func (r *XferRegistry) Snapshot(fp string) (XferKeySnapshot, error) {
	if r == nil {
		return XferKeySnapshot{}, errors.New("transfer registry unavailable")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshotLocked(fp)
}

func (r *XferRegistry) snapshotLocked(fp string) (XferKeySnapshot, error) {
	e, ok := r.servers[fp]
	if !ok {
		return XferKeySnapshot{}, errors.New("server not registered for transfer")
	}
	if _, err := xfer.ParseBoxPublicText(e.boxPub); err != nil {
		return XferKeySnapshot{}, err
	}
	if _, err := xfer.ParseIDPublicText(e.idPub); err != nil {
		return XferKeySnapshot{}, err
	}
	raw, err := json.Marshal(xferEntryOnDisk{Label: e.label, BoxPub: e.boxPub, IDPub: e.idPub, AddedAt: e.addedAt})
	if err != nil {
		return XferKeySnapshot{}, err
	}
	digest := sha256.Sum256(raw)
	return XferKeySnapshot{Label: e.label, BoxPub: e.boxPub, IDPub: e.idPub, AddedAt: e.addedAt, EntryDigest: hex.EncodeToString(digest[:])}, nil
}
