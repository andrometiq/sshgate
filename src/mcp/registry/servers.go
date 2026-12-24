package registry

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
)

// warnw is the sink for non-fatal warnings (the deprecated-wrapper notice in
// Load and the best-effort reload-failure notices in reloadIfChanged). It
// defaults to os.Stderr; tests swap it for a buffer to assert warn-once
// behaviour. Unexported on purpose. Not safe to swap concurrently with code
// that writes to it — tests that swap it must not run in parallel with each
// other or with stderr-capturing tests.
var warnw io.Writer = os.Stderr

// ErrAliasExists is returned by InsertNew when the alias is already present on
// disk inside the writer transaction.
var ErrAliasExists = errors.New("registry: alias already registered")

// CapUpdateDisposition reports the exact transactional outcome of
// UpdateCapability.
type CapUpdateDisposition string

const (
	CapUpdated             CapUpdateDisposition = "updated"
	CapStaleIdentity       CapUpdateDisposition = "stale_identity"
	CapStaleObservation    CapUpdateDisposition = "stale_observation"
	CapTimestampRegression CapUpdateDisposition = "timestamp_regression"
)

// InsertOutcome separates a confirmed registration commit from a definitely
// uncommitted error and a post-rename uncertain outcome (where the caller must
// NOT assume remote rollback is safe).
type InsertOutcome struct {
	Committed bool
	Uncertain bool
}

// Entry is the on-disk record for one server alias. AddedAt is
// persisted in JSON so the audit log can correlate "when was this
// alias registered" with the approval timeline.
//
// Entry remains comparable (HostCapability is a pointer) so legacy
// {"servers":{}} wrapper detection via e == (Entry{}) keeps working.
type Entry struct {
	Host    string    `json:"host"`
	Port    int       `json:"port"`
	User    string    `json:"user"`
	AddedAt time.Time `json:"added_at"`
	// ReadOnly records that the alias was added in tier-1 read-only
	// mode (no gate.pub pushed, no signer). Writes to a ReadOnly
	// server are denied at the gate, so the run/run_batch paths
	// short-circuit before soliciting a wasted Telegram approval.
	ReadOnly bool `json:"read_only,omitempty"`
	// Fingerprint is the target's TOFU-pinned SSH host-key fingerprint
	// (OpenSSH "SHA256:..." form), recorded by provisioning.
	Fingerprint string `json:"fingerprint,omitempty"`
	// HostCapability stores the most recent complete timestamped SSHGATE_JAIL
	// observation (nil / omitted when never observed or unavailable on disk).
	HostCapability *capability.Snapshot `json:"host_capability,omitempty"`
	// RegistrationID is a random 128-bit hex incarnation token minted on
	// InsertNew/Add so replacement registrations within the same second remain
	// distinct. Omitted on legacy pre-Phase-5 entries.
	RegistrationID string `json:"registration_id,omitempty"`
	// CapabilityRev is the monotonic CAS token incremented on each committed
	// UpdateCapability (0 = no observation yet; 1 when inserted with snapshot).
	CapabilityRev uint64 `json:"capability_rev,omitempty"`
}

// Clone returns a deep copy of e so callers cannot alias HostCapability or its
// LabelClauseUnmet slice.
func (e Entry) Clone() Entry {
	cp := e
	cp.HostCapability = e.HostCapability.Clone()
	return cp
}

// UnmarshalJSON decodes Entry while tolerating a corrupt, wrong-typed, or
// incomplete host_capability field by normalizing it to nil (unknown) without
// discarding valid server identity. Malformed JSON for the entry itself or
// invalid core identity fields still return an error.
func (e *Entry) UnmarshalJSON(data []byte) error {
	var raw struct {
		Host           string          `json:"host"`
		Port           int             `json:"port"`
		User           string          `json:"user"`
		AddedAt        time.Time       `json:"added_at"`
		ReadOnly       bool            `json:"read_only,omitempty"`
		Fingerprint    string          `json:"fingerprint,omitempty"`
		HostCapability json.RawMessage `json:"host_capability,omitempty"`
		RegistrationID string          `json:"registration_id,omitempty"`
		CapabilityRev  uint64          `json:"capability_rev,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	snap := capability.ParseStoredSnapshot(raw.HostCapability)
	*e = Entry{
		Host:           raw.Host,
		Port:           raw.Port,
		User:           raw.User,
		AddedAt:        raw.AddedAt,
		ReadOnly:       raw.ReadOnly,
		Fingerprint:    raw.Fingerprint,
		HostCapability: snap,
		RegistrationID: raw.RegistrationID,
		CapabilityRev:  raw.CapabilityRev,
	}
	return nil
}

// RegistrationIdentity identifies one specific registration of an alias across
// probes so a delayed probe can never attach to a deleted or replaced host.
type RegistrationIdentity struct {
	Host           string
	Port           int
	User           string
	Fingerprint    string
	ReadOnly       bool
	AddedAt        time.Time
	RegistrationID string
}

// IdentityOf captures the immutable registration identity of e before probing.
func IdentityOf(e Entry) RegistrationIdentity {
	return RegistrationIdentity{
		Host:           e.Host,
		Port:           e.Port,
		User:           e.User,
		Fingerprint:    e.Fingerprint,
		ReadOnly:       e.ReadOnly,
		AddedAt:        e.AddedAt,
		RegistrationID: e.RegistrationID,
	}
}

// Matches reports whether cur is the exact same registration incarnation as id.
func (id RegistrationIdentity) Matches(cur Entry) bool {
	return id.Host == cur.Host &&
		id.Port == cur.Port &&
		id.User == cur.User &&
		id.Fingerprint == cur.Fingerprint &&
		id.ReadOnly == cur.ReadOnly &&
		id.AddedAt.Equal(cur.AddedAt) &&
		id.RegistrationID == cur.RegistrationID
}

// Servers is the alias → Entry map backed by the file at Path. All
// methods are safe for concurrent calls. A missing file is treated as
// an empty registry; the first Add/InsertNew creates it with mode 0o600.
type Servers struct {
	path string

	// writeMu serializes in-process transactional mutations (acquired before
	// the cross-process sibling flock and before s.mu). Never held across SSH.
	writeMu sync.Mutex

	mu   sync.Mutex
	data map[string]Entry
	// pubGen increments on every published state (commit or reload) so an
	// older delayed reload read can never overwrite newer committed state.
	pubGen uint64
	// lastHash is the sha256 of the file BODY as it was last SEEN by a reload
	// or commit. hasHash distinguishes "never observed" from "observed".
	// filePresent records whether the file existed at the last observation.
	lastHash    [sha256.Size]byte
	hasHash     bool
	filePresent bool

	// Test hooks (nil in production).
	beforeReloadPublish func()
	postRenameHook      func() error
}

// New opens the registry at path. It performs the permission check
// (per daemon.md §5.2 — refuses any group- or world-write bit) and
// loads existing contents. A missing file is not an error; the data
// map is initialised empty.
func New(path string) (*Servers, error) {
	s := &Servers{path: path, data: make(map[string]Entry)}
	if err := s.Load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the backing servers.json file path.
func (s *Servers) Path() string { return s.path }

// shouldPublish reports whether a reload that started at startGen may still
// publish over the current publication generation curGen.
func shouldPublish(curGen, startGen uint64) bool {
	return curGen == startGen
}

// Load re-reads the file at Path into memory. Callers normally do not
// invoke this directly — New does it on construction — but tests rely
// on it.
//
// Load returns nil if the file does not exist (empty registry). It
// returns an error if the file is group- or world-writable, or if the
// JSON is malformed. A delayed Load whose start generation was superseded
// by a newer commit returns nil without overwriting the newer state.
func (s *Servers) Load() error {
	s.mu.Lock()
	startGen := s.pubGen
	s.mu.Unlock()

	loaded, bodyHash, present, legacyWarn, err := readAndParseRegistryFile(s.path)
	if s.beforeReloadPublish != nil {
		s.beforeReloadPublish()
	}
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !shouldPublish(s.pubGen, startGen) {
		return nil
	}
	if legacyWarn {
		fmt.Fprintf(warnw, "sshgate: registry %s uses the deprecated wrapped {\"servers\":...} format; treating as empty — convert it to a bare alias→server map (see docs/install-step-by-step.md)\n", s.path)
	}
	s.data = deepCloneMap(loaded)
	s.recordHashLocked(bodyHash, present)
	s.pubGen++
	return nil
}

// readAndParseRegistryFile reads, permission-checks, and decodes path through
// a single open file descriptor without touching any in-memory Servers state.
func readAndParseRegistryFile(path string) (map[string]Entry, [sha256.Size]byte, bool, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return make(map[string]Entry), [sha256.Size]byte{}, false, false, nil
	}
	if err != nil {
		return nil, [sha256.Size]byte{}, false, false, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, [sha256.Size]byte{}, true, false, fmt.Errorf("stat %s: %w", path, err)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return nil, [sha256.Size]byte{}, true, false, fmt.Errorf("registry %s has insecure mode %#o (group/world writable)", path, perm)
	}
	body, err := io.ReadAll(f)
	if err != nil {
		return nil, [sha256.Size]byte{}, true, false, fmt.Errorf("read %s: %w", path, err)
	}
	bodyHash := sha256.Sum256(body)
	loaded, legacyWarn, err := parseRegistryBody(path, body)
	if err != nil {
		return nil, bodyHash, true, false, err
	}
	return loaded, bodyHash, true, legacyWarn, nil
}

func parseRegistryBody(path string, body []byte) (map[string]Entry, bool, error) {
	if len(body) == 0 {
		return make(map[string]Entry), false, nil
	}
	var loaded map[string]Entry
	if err := json.Unmarshal(body, &loaded); err != nil {
		return nil, false, fmt.Errorf("unmarshal %s: %w", path, err)
	}
	if loaded == nil {
		loaded = make(map[string]Entry)
	}

	// Legacy {"servers":...} wrapper detection.
	if len(loaded) == 1 {
		if e, ok := loaded["servers"]; ok && e == (Entry{}) {
			var top map[string]json.RawMessage
			if err := json.Unmarshal(body, &top); err != nil {
				return nil, false, fmt.Errorf("unmarshal %s: %w", path, err)
			}
			var inner map[string]json.RawMessage
			if err := json.Unmarshal(top["servers"], &inner); err != nil {
				return nil, false, fmt.Errorf("unmarshal %s: %w", path, err)
			}
			if len(inner) == 0 {
				return make(map[string]Entry), true, nil
			}
			sortedKeys := make([]string, 0, len(inner))
			for k := range inner {
				sortedKeys = append(sortedKeys, k)
			}
			sort.Strings(sortedKeys)
			return nil, false, fmt.Errorf("registry %s uses the unsupported wrapped {\"servers\":...} format; %d server(s) (%s) would be silently dropped — convert it to a bare alias→server map (see docs/install-step-by-step.md)", path, len(inner), strings.Join(sortedKeys, ", "))
		}
	}
	return loaded, false, nil
}

// recordHashLocked stamps the identity of the file version most recently SEEN.
// The caller must already hold s.mu.
func (s *Servers) recordHashLocked(hash [sha256.Size]byte, present bool) {
	s.lastHash = hash
	s.hasHash = true
	s.filePresent = present
}

// reloadIfChanged re-reads the file if its CONTENT has changed on disk since
// the last version we saw. All publication and hash updates go through s.pubGen
// so a delayed read (success, failure, or missing file) can never overwrite a
// newer committed state.
func (s *Servers) reloadIfChanged() {
	s.mu.Lock()
	startGen := s.pubGen
	hasHash := s.hasHash
	wasPresent := s.filePresent
	curHash := s.lastHash
	s.mu.Unlock()

	f, openErr := os.Open(s.path)
	if errors.Is(openErr, fs.ErrNotExist) {
		if !hasHash || wasPresent {
			if s.beforeReloadPublish != nil {
				s.beforeReloadPublish()
			}
			s.mu.Lock()
			if shouldPublish(s.pubGen, startGen) {
				s.data = make(map[string]Entry)
				s.recordHashLocked([sha256.Size]byte{}, false)
				s.pubGen++
			}
			s.mu.Unlock()
		}
		return
	}
	if openErr != nil {
		fmt.Fprintf(warnw, "sshgate: registry %s read failed (%v); keeping last-known servers\n", s.path, openErr)
		return
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		fmt.Fprintf(warnw, "sshgate: registry %s read failed (%v); keeping last-known servers\n", s.path, statErr)
		return
	}
	body, readErr := io.ReadAll(f)
	_ = f.Close()
	if readErr != nil {
		fmt.Fprintf(warnw, "sshgate: registry %s read failed (%v); keeping last-known servers\n", s.path, readErr)
		return
	}

	bodyHash := sha256.Sum256(body)
	if hasHash && wasPresent && bodyHash == curHash {
		return
	}

	var loaded map[string]Entry
	var legacyWarn bool
	var parseErr error
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		parseErr = fmt.Errorf("registry %s has insecure mode %#o (group/world writable)", s.path, perm)
	} else {
		loaded, legacyWarn, parseErr = parseRegistryBody(s.path, body)
	}

	if s.beforeReloadPublish != nil {
		s.beforeReloadPublish()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !shouldPublish(s.pubGen, startGen) {
		return
	}
	if parseErr != nil {
		if s.hasHash && s.filePresent && s.lastHash == bodyHash {
			return
		}
		s.recordHashLocked(bodyHash, true)
		s.pubGen++
		fmt.Fprintf(warnw, "sshgate: registry %s reload failed (%v); keeping last-known servers\n", s.path, parseErr)
		return
	}
	if legacyWarn {
		fmt.Fprintf(warnw, "sshgate: registry %s uses the deprecated wrapped {\"servers\":...} format; treating as empty — convert it to a bare alias→server map (see docs/install-step-by-step.md)\n", s.path)
	}
	s.data = deepCloneMap(loaded)
	s.recordHashLocked(bodyHash, true)
	s.pubGen++
}

// Get returns a deep copy of the entry for alias, or false if not registered.
func (s *Servers) Get(alias string) (Entry, bool) {
	s.reloadIfChanged()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.data[alias]
	if !ok {
		return Entry{}, false
	}
	return e.Clone(), true
}

// List returns a deep copy of the registry. Mutating the returned map or any
// entry's HostCapability snapshot does not affect the Servers state.
func (s *Servers) List() map[string]Entry {
	s.reloadIfChanged()
	s.mu.Lock()
	defer s.mu.Unlock()
	return deepCloneMap(s.data)
}

// AliasOf returns the name of the server that takes writes with that host key
// and login, or "". If there are several, it is the first by name.
func (s *Servers) AliasOf(fingerprint, user string) string {
	first := ""
	for alias, e := range s.List() {
		if e.Fingerprint == fingerprint && e.User == user && !e.ReadOnly && (first == "" || alias < first) {
			first = alias
		}
	}
	return first
}

func newRegistrationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("registry: generate registration id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func prepareInsertedEntry(e Entry) (Entry, error) {
	cp := e.Clone()
	cp.HostCapability = cp.HostCapability.Normalize()
	if cp.HostCapability != nil {
		cp.CapabilityRev = 1
	} else {
		cp.CapabilityRev = 0
	}
	id, err := newRegistrationID()
	if err != nil {
		return Entry{}, err
	}
	cp.RegistrationID = id
	return cp, nil
}

// loadBaseForWrite reads and validates the authoritative on-disk registry
// under the writer lock so concurrent writers never overwrite one another's
// entries from stale memory, and corrupt/insecure disk state fails the write.
func (s *Servers) loadBaseForWrite() (map[string]Entry, error) {
	disk, _, _, _, err := readAndParseRegistryFile(s.path)
	if err != nil {
		return nil, err
	}
	return disk, nil
}

func aliasExistsInWrite(base map[string]Entry, alias string) bool {
	_, exists := base[alias]
	return exists
}

func registrationIdentityMatches(id RegistrationIdentity, cur Entry) bool {
	return id.Matches(cur)
}

func priorObservationMatches(curRev, priorRev uint64) bool {
	return curRev == priorRev
}

// Add inserts or replaces alias with e inside the cross-process writer lock,
// reloading authoritative disk state before persisting atomically.
func (s *Servers) Add(alias string, e Entry) error {
	if alias == "" {
		return errors.New("registry: alias is empty")
	}
	prepared, err := prepareInsertedEntry(e)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	unlock, err := s.acquireFileLock()
	if err != nil {
		return err
	}
	defer unlock()

	base, err := s.loadBaseForWrite()
	if err != nil {
		return err
	}
	base[alias] = prepared
	bodyHash, outcome, err := s.persist(base)
	if err != nil {
		if outcome.Uncertain {
			s.invalidateCache()
		}
		return err
	}
	s.publishCommitted(base, bodyHash)
	return nil
}

// InsertNew inserts alias only if it does not already exist on disk inside the
// writer transaction. On conflict it returns ErrAliasExists with
// InsertOutcome{Committed: false, Uncertain: false} and preserves the winning
// registration intact.
func (s *Servers) InsertNew(alias string, e Entry) (InsertOutcome, error) {
	if alias == "" {
		return InsertOutcome{}, errors.New("registry: alias is empty")
	}
	prepared, err := prepareInsertedEntry(e)
	if err != nil {
		return InsertOutcome{}, err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	unlock, err := s.acquireFileLock()
	if err != nil {
		return InsertOutcome{}, err
	}
	defer unlock()

	base, err := s.loadBaseForWrite()
	if err != nil {
		return InsertOutcome{}, err
	}
	if aliasExistsInWrite(base, alias) {
		return InsertOutcome{}, fmt.Errorf("%w: %q", ErrAliasExists, alias)
	}
	base[alias] = prepared
	bodyHash, outcome, err := s.persist(base)
	if err != nil {
		if outcome.Uncertain {
			s.invalidateCache()
		}
		return outcome, err
	}
	s.publishCommitted(base, bodyHash)
	return InsertOutcome{Committed: true}, nil
}

// Remove deletes alias inside the cross-process writer lock, reloading
// authoritative disk state so concurrent additions are never lost.
func (s *Servers) Remove(alias string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	unlock, err := s.acquireFileLock()
	if err != nil {
		return err
	}
	defer unlock()

	base, err := s.loadBaseForWrite()
	if err != nil {
		return err
	}
	if _, ok := base[alias]; !ok {
		return fmt.Errorf("registry: unknown alias %q", alias)
	}
	delete(base, alias)
	bodyHash, outcome, err := s.persist(base)
	if err != nil {
		if outcome.Uncertain {
			s.invalidateCache()
		}
		return err
	}
	s.publishCommitted(base, bodyHash)
	return nil
}

// UpdateCapability conditionally persists a complete HostCapability snapshot
// for alias iff the on-disk registration still matches id, its observation
// token still matches priorRev, and snap.ProbedAt does not regress prior
// ProbedAt. Never runs SSH while holding locks.
func (s *Servers) UpdateCapability(alias string, id RegistrationIdentity, priorRev uint64, snap *capability.Snapshot) (CapUpdateDisposition, error) {
	if alias == "" {
		return "", errors.New("registry: alias is empty")
	}
	norm := snap.Normalize()
	if norm == nil {
		return "", errors.New("registry: incomplete host capability snapshot")
	}
	newTime, ok := norm.ProbedTime()
	if !ok {
		return "", errors.New("registry: invalid snapshot probed_at")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	unlock, err := s.acquireFileLock()
	if err != nil {
		return "", err
	}
	defer unlock()

	base, err := s.loadBaseForWrite()
	if err != nil {
		return "", err
	}
	cur, ok := base[alias]
	if !ok || !registrationIdentityMatches(id, cur) {
		return CapStaleIdentity, nil
	}
	if !priorObservationMatches(cur.CapabilityRev, priorRev) {
		return CapStaleObservation, nil
	}
	if cur.HostCapability != nil {
		if oldTime, ok := cur.HostCapability.ProbedTime(); ok && newTime.Before(oldTime) {
			return CapTimestampRegression, nil
		}
	}
	cur.HostCapability = norm
	cur.CapabilityRev++
	base[alias] = cur

	bodyHash, outcome, err := s.persist(base)
	if err != nil {
		if outcome.Uncertain {
			s.invalidateCache()
		}
		return "", err
	}
	s.publishCommitted(base, bodyHash)
	return CapUpdated, nil
}

func (s *Servers) publishCommitted(m map[string]Entry, bodyHash [sha256.Size]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = deepCloneMap(m)
	s.recordHashLocked(bodyHash, true)
	s.pubGen++
}

func (s *Servers) invalidateCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hasHash = false
	s.pubGen++
}

func deepCloneMap(src map[string]Entry) map[string]Entry {
	out := make(map[string]Entry, len(src))
	for k, v := range src {
		out[k] = v.Clone()
	}
	return out
}

// persist atomically rewrites Path with the contents of m via tmp + fsync +
// rename + fsync(parent). Failures before rename return InsertOutcome{}
// (definitely not committed); failures after rename return Uncertain:true.
func (s *Servers) persist(m map[string]Entry) ([sha256.Size]byte, InsertOutcome, error) {
	var zeroHash [sha256.Size]byte
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return zeroHash, InsertOutcome{}, fmt.Errorf("marshal: %w", err)
	}
	bodyHash := sha256.Sum256(body)

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return zeroHash, InsertOutcome{}, fmt.Errorf("mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".servers.*.tmp")
	if err != nil {
		return zeroHash, InsertOutcome{}, fmt.Errorf("create tmp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		cleanup()
		return zeroHash, InsertOutcome{}, fmt.Errorf("write tmp: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return zeroHash, InsertOutcome{}, fmt.Errorf("chmod tmp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return zeroHash, InsertOutcome{}, fmt.Errorf("fsync tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return zeroHash, InsertOutcome{}, fmt.Errorf("close tmp: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		cleanup()
		return zeroHash, InsertOutcome{}, fmt.Errorf("rename: %w", err)
	}
	// Rename landed; any failure from here onward is an uncertain commit.
	if s.postRenameHook != nil {
		if err := s.postRenameHook(); err != nil {
			return bodyHash, InsertOutcome{Uncertain: true}, fmt.Errorf("post-rename sync: %w", err)
		}
	}
	if dirF, err := os.Open(dir); err == nil {
		syncErr := dirF.Sync()
		_ = dirF.Close()
		if syncErr != nil {
			// Best-effort fsync on some filesystems (e.g. certain virtual FS) may
			// return EINVAL; ignore EINVAL while surfacing genuine I/O errors.
			if !errors.Is(syncErr, syscall.EINVAL) && !errors.Is(syncErr, fs.ErrInvalid) {
				return bodyHash, InsertOutcome{Uncertain: true}, fmt.Errorf("fsync parent dir: %w", syncErr)
			}
		}
	}
	return bodyHash, InsertOutcome{Committed: true}, nil
}

// Snapshot copies the registry route into the approval contract.
func Snapshot(alias string, entry Entry) approvalplan.RouteSnapshot {
	return approvalplan.RouteSnapshot{
		ServerAlias: alias, ResolvedHost: entry.Host, ResolvedPort: entry.Port,
		ResolvedUser: entry.User, TrustedHostFingerprint: entry.Fingerprint,
		ReadOnly: entry.ReadOnly, AddedAt: entry.AddedAt.UTC(),
	}
}

// ReadCurrent reads one current file version without consulting or updating the cache.
func (s *Servers) ReadCurrent(alias string) (approvalplan.RouteSnapshot, string, error) {
	var zero approvalplan.RouteSnapshot
	file, err := os.Open(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return zero, "", errors.New("alias not found")
	}
	if err != nil {
		return zero, "", errors.New("registry unreadable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return zero, "", errors.New("registry unreadable")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return zero, "", errors.New("registry has insecure mode")
	}
	body, err := io.ReadAll(file)
	if err != nil {
		return zero, "", errors.New("registry unreadable")
	}
	if len(body) == 0 {
		return zero, "", errors.New("alias not found")
	}
	var loaded map[string]Entry
	if err := json.Unmarshal(body, &loaded); err != nil {
		return zero, "", errors.New("registry malformed")
	}
	if entry, ok := loaded["servers"]; len(loaded) == 1 && ok && entry == (Entry{}) {
		var top map[string]json.RawMessage
		var inner map[string]json.RawMessage
		if json.Unmarshal(body, &top) != nil || json.Unmarshal(top["servers"], &inner) != nil {
			return zero, "", errors.New("registry malformed")
		}
		if len(inner) != 0 {
			return zero, "", errors.New("registry uses unsupported wrapped format")
		}
		return zero, "", errors.New("alias not found")
	}
	entry, ok := loaded[alias]
	if !ok {
		return zero, "", errors.New("alias not found")
	}
	snapshot := Snapshot(alias, entry)
	return snapshot, snapshot.Digest(), nil
}
