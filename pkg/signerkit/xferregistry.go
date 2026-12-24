package signerkit

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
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
// A pair belongs to a host key ("SHA256:…", the same string every signed
// payload's Host already carries) and to an account, as each account of a
// machine has its own gate. servers holds the pairs that were registered
// without an account.
type XferRegistry struct {
	mu       sync.RWMutex
	path     string
	version  int
	servers  map[string]xferEntry
	accounts map[serverlist.XferSlot]xferEntry
	write    func(path string, data []byte, mode os.FileMode) error // nil: atomicWrite; tests make it fail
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
	Version  int                        `json:"version"`
	Servers  map[string]xferEntryOnDisk `json:"servers"`
	Accounts []xferAccountOnDisk        `json:"accounts,omitempty"`
}

type xferAccountOnDisk struct {
	Fingerprint string `json:"fingerprint"`
	Account     string `json:"account"`
	xferEntryOnDisk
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
		path:     path,
		version:  xferRegistryVersion,
		servers:  make(map[string]xferEntry),
		accounts: make(map[serverlist.XferSlot]xferEntry),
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
	// A corrupt or tampered entry is a hard startup error rather than a silent
	// bad trust anchor.
	for fp, e := range f.Servers {
		if err := validXferKeys(e.BoxPub, e.IDPub); err != nil {
			return nil, fmt.Errorf("xfer registry entry %s: %w", fp, err)
		}
		reg.servers[fp] = xferEntry{label: e.Label, boxPub: e.BoxPub, idPub: e.IDPub, addedAt: e.AddedAt}
	}
	for _, e := range f.Accounts {
		slot := serverlist.XferSlot{Fingerprint: e.Fingerprint, Account: e.Account}
		if !ap.ValidServerAccount(e.Account) {
			return nil, fmt.Errorf("xfer registry entry %s: invalid account %q", e.Fingerprint, e.Account)
		}
		if _, repeated := reg.accounts[slot]; repeated {
			return nil, fmt.Errorf("xfer registry entry %s: account %s is there twice", e.Fingerprint, e.Account)
		}
		if err := validXferKeys(e.BoxPub, e.IDPub); err != nil {
			return nil, fmt.Errorf("xfer registry entry %s, account %s: %w", e.Fingerprint, e.Account, err)
		}
		reg.accounts[slot] = xferEntry{label: e.Label, boxPub: e.BoxPub, idPub: e.IDPub, addedAt: e.AddedAt}
	}
	return reg, nil
}

func validXferKeys(box, id string) error {
	if _, err := xfer.ParseBoxPublicText(box); err != nil {
		return fmt.Errorf("box key: %w", err)
	}
	if _, err := xfer.ParseIDPublicText(id); err != nil {
		return fmt.Errorf("id key: %w", err)
	}
	return nil
}

// Lookup returns the box + id public keys and display label registered for the
// given host fingerprint without an account. It parses the stored canonical text on read and fails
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

// Register inserts or overwrites the entry for fp without an account and persists the whole
// registry atomically at mode 0600. Both keys are validated (canonical
// PublicText form) BEFORE any mutation, so a malformed key never lands.
// Overwrite is allowed — a re-provision / key rotation — because every Register
// is human-approved upstream (handleRegisterXferKey routes through an
// always-prompt backend and calls Register ONLY on StatusApproved), so an
// overwrite is an authorised rotation, not a silent takeover.
func (r *XferRegistry) Register(fp, label, boxText, idText string) error {
	return r.change(func() (map[serverlist.XferSlot]serverlist.XferKeys, error) {
		return map[serverlist.XferSlot]serverlist.XferKeys{{Fingerprint: fp}: {Label: label, BoxPub: boxText, IDPub: idText}}, nil
	})
}

// change saves what work returns, in one write: the pair of each slot, or none
// any more if the value is zero. work sees the keys in use, with r.mu held, and
// no other change can come between that look and the write.
//
// The keys in use change only once the file has: an unsaved key would be gone
// after a restart, and what a person approved must not work without having been
// saved. After an uncertain write the new keys are in use, as the new file is in
// place.
func (r *XferRegistry) change(work func() (map[serverlist.XferSlot]serverlist.XferKeys, error)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	saves, err := work()
	if err != nil || len(saves) == 0 {
		return err
	}
	servers, accounts := maps.Clone(r.servers), maps.Clone(r.accounts)
	addedAt := time.Now().UTC().Format(time.RFC3339)
	for slot, keys := range saves {
		if slot.Fingerprint == "" {
			return errors.New("register: empty host fingerprint")
		}
		if keys == (serverlist.XferKeys{}) {
			if delete(accounts, slot); slot.Account == "" {
				delete(servers, slot.Fingerprint)
			}
			continue
		}
		if err := validXferKeys(keys.BoxPub, keys.IDPub); err != nil {
			return fmt.Errorf("register: %w", err)
		}
		e := xferEntry{label: keys.Label, boxPub: keys.BoxPub, idPub: keys.IDPub, addedAt: addedAt}
		if slot.Account == "" {
			servers[slot.Fingerprint] = e
		} else {
			accounts[slot] = e
		}
	}
	err = r.persistLocked(servers, accounts)
	var uncertain *uncertainWriteError
	if err == nil || errors.As(err, &uncertain) {
		r.servers, r.accounts = servers, accounts
	}
	return err
}

func (e xferEntry) onDisk() xferEntryOnDisk {
	return xferEntryOnDisk{Label: e.label, BoxPub: e.boxPub, IDPub: e.idPub, AddedAt: e.addedAt}
}

// persistLocked writes both lists as the registry file, atomically and at 0600.
// Caller must hold r.mu.
func (r *XferRegistry) persistLocked(servers map[string]xferEntry, accounts map[serverlist.XferSlot]xferEntry) error {
	f := xferRegistryFile{
		Version: r.version,
		Servers: make(map[string]xferEntryOnDisk, len(servers)),
	}
	for fp, e := range servers {
		f.Servers[fp] = e.onDisk()
	}
	for slot, e := range accounts {
		f.Accounts = append(f.Accounts, xferAccountOnDisk{slot.Fingerprint, slot.Account, e.onDisk()})
	}
	slices.SortFunc(f.Accounts, func(a, b xferAccountOnDisk) int {
		return cmp.Or(cmp.Compare(a.Fingerprint, b.Fingerprint), cmp.Compare(a.Account, b.Account))
	})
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

// keys looks up transfer keys for the server list. It is nil without a
// registry.
func (r *XferRegistry) keys() serverlist.Keys {
	if r == nil {
		return nil
	}
	return func(fingerprint, account string) (serverlist.XferKeys, bool) {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return r.keysLocked(fingerprint, account)
	}
}

func (r *XferRegistry) keysLocked(fingerprint, account string) (serverlist.XferKeys, bool) {
	e, ok := r.entryLocked(fingerprint, account)
	return serverlist.XferKeys{Label: e.label, BoxPub: e.boxPub, IDPub: e.idPub}, ok
}

func (r *XferRegistry) entryLocked(fingerprint, account string) (xferEntry, bool) {
	if account == "" {
		e, ok := r.servers[fingerprint]
		return e, ok
	}
	e, ok := r.accounts[serverlist.XferSlot{Fingerprint: fingerprint, Account: account}]
	return e, ok
}

// accountKnownLocked reports whether a request that names no account for the
// host key is refused.
func (r *XferRegistry) accountKnownLocked(l serverlist.List, fingerprint string) bool {
	for slot := range r.accounts {
		if slot.Fingerprint == fingerprint {
			return true
		}
	}
	return serverlist.HasHostKey(l, fingerprint)
}

// XferKeySnapshot is a detached, validated enrollment and its canonical digest.
// Label is the name that a card shows, and Note an ap.TransferEndpoint.KeyNote.
type XferKeySnapshot struct {
	Label       string
	Note        string
	BoxPub      string
	IDPub       string
	AddedAt     string
	EntryDigest string
}

// Snapshot is the pair that was registered for a host key without an account.
func (r *XferRegistry) Snapshot(fp string) (XferKeySnapshot, error) {
	if r == nil {
		return XferKeySnapshot{}, errors.New("transfer registry unavailable")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshotLocked(serverlist.List{}, fp, "")
}

// pickLocked is the pair that a request uses for one end of a transfer, which
// names its account. The freeze, the digests and the claim all ask it, so that
// what was approved is what is signed. checked says that the signer checked the
// server names of this request: then only the account's own pair will do.
func (r *XferRegistry) pickLocked(l serverlist.List, end ap.RouteSnapshot, checked bool) (XferKeySnapshot, error) {
	fp, account := end.TrustedHostFingerprint, end.ResolvedUser
	if _, own := r.entryLocked(fp, account); !own && !checked {
		account = ""
	}
	return r.snapshotLocked(l, fp, account)
}

// pickBothLocked is pickLocked for both ends, with an error for each.
func (r *XferRegistry) pickBothLocked(l serverlist.List, t ap.Transfer, checked bool) (source, destination XferKeySnapshot, sourceErr, destinationErr error) {
	source, sourceErr = r.pickLocked(l, t.Source.Target, checked)
	destination, destinationErr = r.pickLocked(l, t.Destination.Target, checked)
	return source, destination, sourceErr, destinationErr
}

// snapshotLocked fails closed on an absent or malformed pair. The digest covers
// all stored fields, including the time and both public keys. For a pair with an
// account it also covers the account, and what the card calls the key.
func (r *XferRegistry) snapshotLocked(l serverlist.List, fp, account string) (XferKeySnapshot, error) {
	e, ok := r.entryLocked(fp, account)
	if !ok {
		return XferKeySnapshot{}, errors.New("server not registered for transfer")
	}
	if err := validXferKeys(e.boxPub, e.idPub); err != nil {
		return XferKeySnapshot{}, err
	}
	out := XferKeySnapshot{Label: e.label, BoxPub: e.boxPub, IDPub: e.idPub, AddedAt: e.addedAt}
	var covered any = e.onDisk()
	if account == "" {
		if len(l.Entries) > 0 {
			out.Note = ap.KeyNoAccount
		}
	} else {
		if name := serverlist.NameOf(l, fp, account); name != "" {
			out.Label = name
		} else {
			out.Note = ap.KeyNotListed
		}
		e.label = out.Label
		covered = struct {
			Account string `json:"account"`
			Note    string `json:"note"`
			xferEntryOnDisk
		}{account, out.Note, e.onDisk()}
	}
	raw, err := json.Marshal(covered)
	if err != nil {
		return XferKeySnapshot{}, err
	}
	digest := sha256.Sum256(raw)
	out.EntryDigest = hex.EncodeToString(digest[:])
	return out, nil
}
