package lifecycle

import (
	"cmp"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Deny-all and cancel snapshot bounds (E75): memory only, discarded at
// confirm, expiry, Discard or a new generation. The lifetime is on the elapsed
// clock only: no wall reading refuses a deny-all or cancel (spec :1005, :1079).
const (
	SnapshotTTL         = 5 * time.Minute
	SnapshotsPerAdmin   = 16
	SnapshotsTotal      = 64
	RevokeSnapshotLimit = 20
)

var (
	// ErrSnapshotExpired is the one answer for a confirmation that cannot run:
	// unknown, expired, already confirmed, discarded, another admin's, or a
	// wrong challenge (§1.3 item 24). Nothing is canceled. Confirm returns it
	// wrapped in a *RefusedConfirm that names the reason for the audit line.
	ErrSnapshotExpired = errors.New("snapshot expired — send the command again")
	// ErrSnapshotOverflow refuses a deny-all whose list cannot be shown in
	// full (R-Q4); no snapshot is kept.
	ErrSnapshotOverflow = errors.New("too many pending requests to list in full")
	// ErrNothingPending: no v2 record is pending; no snapshot is kept.
	ErrNothingPending = errors.New("nothing pending")
	// ErrAlreadyResolved: /cancel named a record that is no longer pending
	// (spec :1011, :1187); no snapshot is kept.
	ErrAlreadyResolved = errors.New("already resolved")
	// ErrNothingLive: no approved v2 record is live; no revoke snapshot is kept.
	ErrNothingLive = errors.New("nothing live")
)

// Why a confirmation was refused. The user is answered ErrSnapshotExpired in
// every case; the reason is for the adapter's audit line only.
const (
	RefusedUnknown        = "unknown" // never taken, consumed, discarded, evicted or invalidated
	RefusedExpired        = "expired"
	RefusedWrongAdmin     = "wrong_admin"
	RefusedWrongChallenge = "wrong_challenge"
	RefusedItemUsed       = "item_used"
)

// RefusedConfirm is a refused confirmation. Its text is ErrSnapshotExpired's,
// and errors.Is(err, ErrSnapshotExpired) holds.
type RefusedConfirm struct{ Reason string }

func (r *RefusedConfirm) Error() string { return ErrSnapshotExpired.Error() }
func (r *RefusedConfirm) Unwrap() error { return ErrSnapshotExpired }

// PendingRecord is one v2 record pending after Clock, as an operator surface
// lists it: its View (record handle, plan hash, kind, times) and its redacted
// reason, which the adapter neutralizes before display (E65).
type PendingRecord struct {
	Summary ap.Summary
	Reason  string
	key     string
}

// Pending lists every principal's v2 records that are pending after Clock,
// oldest first; operators are not principals (SA-6.6 carve-out). It reads the
// published cut and never waits for the writer. The live cap bounds the list.
func (e *Engine) Pending() ([]PendingRecord, error) {
	p := &e.published
	p.mu.RLock()
	if err := p.availabilityLocked(); err != nil {
		p.mu.RUnlock()
		return nil, err
	}
	candidates := make([]publishedRecord, 0)
	for key, record := range p.records {
		if record.Header.Decision == nil {
			candidates = append(candidates, publishedRecord{key, record, p.grants[key]})
		}
	}
	p.mu.RUnlock()
	now := e.now()
	out := make([]PendingRecord, 0, len(candidates))
	for _, c := range candidates {
		rec, _ := ap.Clock(*c.record, now, p.epoch)
		if rec.Header.Decision == nil {
			out = append(out, PendingRecord{ap.View(rec, now, p.epoch, p.settings, c.grantLive), rec.Header.RationaleRedacted, c.key})
		}
	}
	slices.SortFunc(out, func(a, b PendingRecord) int {
		return cmp.Or(a.Summary.CreatedAt.Compare(b.Summary.CreatedAt), strings.Compare(a.key, b.key))
	})
	if err := e.Availability(); err != nil {
		return nil, err
	}
	return out, nil
}

// Snapshots holds the deny-all and cancel snapshots (SA-3, E75): each an
// immutable item list and a random confirmation challenge, owned by the admin
// who took it. The stable ApprovalRuntime owns one and calls Invalidate when it
// publishes a new generation (gap ruling #29).
type Snapshots struct {
	mu   sync.Mutex
	seq  uint64
	open map[string]*snapshot
}

type snapshotKind uint8

const (
	snapshotKindCancel snapshotKind = iota
	snapshotKindRevoke
	snapshotKindRemoveServer
)

type revokeItem struct {
	key      string
	handle   string
	consumed bool
}

type snapshot struct {
	kind            snapshotKind
	admin, chalHash string
	engine          *Engine       // items run only on the generation they came from
	deadline        time.Duration // on the engine's elapsed clock
	seq             uint64
	items           []PendingRecord
	revokeItems     map[string]*revokeItem
	server          ap.ServerEntry // as it was shown
}

func (snap *snapshot) expired() bool { return snap.engine.now().Elapsed >= snap.deadline }

// Snapshot is what the adapter renders: every item with its record handle,
// under one v:x:<ID>:<Challenge> confirmation (E47).
type Snapshot struct {
	ID, Challenge string
	Items         []PendingRecord
}

// RevokeSnapshot is what /live renders (v0.4 §3.4): up to limit live records
// (at most RevokeSnapshotLimit) under one multi-use challenge, where each item
// can be consumed once via v:k:<ID>:<RecordHandle>:<Challenge>.
type RevokeSnapshot struct {
	ID, Challenge string
	Items         []ap.Live
	Total         int
}

func NewSnapshots() *Snapshots { return &Snapshots{open: make(map[string]*snapshot)} }

// DenyAll snapshots every pending v2 record of e's generation (R-Q4: v1
// requests are never items). It refuses, keeping nothing, when more than limit
// are pending, so the list is always shown in full.
func (s *Snapshots) DenyAll(e *Engine, admin string, limit int) (Snapshot, error) {
	items, err := e.Pending()
	switch {
	case err != nil:
		return Snapshot{}, err
	case len(items) == 0:
		return Snapshot{}, ErrNothingPending
	case len(items) > limit:
		return Snapshot{}, ErrSnapshotOverflow
	}
	return s.add(e, admin, items)
}

// Cancel is /cancel's single-item snapshot of the record a handle names. A
// record that exists but is no longer pending answers ErrAlreadyResolved.
func (s *Snapshots) Cancel(e *Engine, admin, handle string) (Snapshot, error) {
	e.mu.Lock()
	err := e.availabilityLocked()
	var key string
	if err == nil {
		key, err = e.projections.handles.resolve(handle)
	}
	e.mu.Unlock()
	if err != nil {
		return Snapshot{}, err
	}
	items, err := e.Pending()
	if err != nil {
		return Snapshot{}, err
	}
	i := slices.IndexFunc(items, func(r PendingRecord) bool { return r.key == key })
	if i < 0 {
		return Snapshot{}, ErrAlreadyResolved
	}
	return s.add(e, admin, items[i:i+1])
}

// Revoke snapshots up to limit (capped at RevokeSnapshotLimit) currently live
// approved records of e's generation for multi-use, per-item revocation
// (v0.4 §3.4, R11). It returns ErrNothingLive without storing a snapshot when
// nothing is live, and counts as one snapshot toward SnapshotsPerAdmin.
func (s *Snapshots) Revoke(e *Engine, admin string, limit int) (RevokeSnapshot, error) {
	if !ap.ValidOperatorID(admin) {
		return RevokeSnapshot{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "admin", Msg: "is not an operator ID"}
	}
	if limit <= 0 {
		return RevokeSnapshot{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "limit", Msg: "must be positive"}
	}
	if limit > RevokeSnapshotLimit {
		limit = RevokeSnapshotLimit
	}
	all, err := e.listLive()
	if err != nil {
		return RevokeSnapshot{}, err
	}
	if len(all) == 0 {
		return RevokeSnapshot{}, ErrNothingLive
	}
	shown := all
	if len(shown) > limit {
		shown = shown[:limit]
	}
	items := make([]ap.Live, len(shown))
	revokeItems := make(map[string]*revokeItem, len(shown))
	for i, entry := range shown {
		items[i] = entry.live
		h := entry.live.RecordHandle
		if _, dup := revokeItems[h]; dup {
			revokeItems[h] = nil // fail closed on ambiguous handle collision
		} else {
			revokeItems[h] = &revokeItem{key: entry.key, handle: h}
		}
	}
	id, challenge, err := s.insert(e, admin, &snapshot{
		kind:        snapshotKindRevoke,
		revokeItems: revokeItems,
	})
	if err != nil {
		return RevokeSnapshot{}, err
	}
	return RevokeSnapshot{ID: id, Challenge: challenge, Items: items, Total: len(all)}, nil
}

// RemoveServer holds a listed server as it was shown, for one confirmation that
// removes it.
func (s *Snapshots) RemoveServer(e *Engine, admin string, shown ap.ServerEntry) (id, challenge string, err error) {
	if !ap.ValidOperatorID(admin) {
		return "", "", &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "admin", Msg: "is not an operator ID"}
	}
	shown.Fingerprints = slices.Clone(shown.Fingerprints)
	return s.insert(e, admin, &snapshot{kind: snapshotKindRemoveServer, server: shown})
}

// ConfirmRemoveServer consumes the admin's snapshot and removes its server, if
// it is still as it was shown. Errors besides a *RefusedConfirm are
// Engine.RemoveServer's.
func (s *Snapshots) ConfirmRemoveServer(admin, id, challenge string) (ListChange, error) {
	s.mu.Lock()
	snap, err := s.confirmLocked(snapshotKindRemoveServer, admin, id, challenge)
	if err != nil {
		s.mu.Unlock()
		return ListChange{}, err
	}
	delete(s.open, id)
	s.mu.Unlock()
	return snap.engine.RemoveServer(snap.server, admin)
}

func (s *Snapshots) add(e *Engine, admin string, items []PendingRecord) (Snapshot, error) {
	if !ap.ValidOperatorID(admin) {
		return Snapshot{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "admin", Msg: "is not an operator ID"}
	}
	cloned := slices.Clone(items)
	id, challenge, err := s.insert(e, admin, &snapshot{
		kind:  snapshotKindCancel,
		items: cloned,
	})
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{ID: id, Challenge: challenge, Items: slices.Clone(cloned)}, nil
}

func (s *Snapshots) insert(e *Engine, admin string, entry *snapshot) (string, string, error) {
	id, err := ap.NewCardHandle(rand.Reader)
	if err != nil {
		return "", "", err
	}
	challenge, err := ap.NewChallenge(rand.Reader)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A generation is stopped before its successor is published and Invalidate
	// runs, so checking here, under s.mu, keeps a snapshot taken from a stopped
	// generation from being stored after the Invalidate.
	if err := e.Availability(); err != nil {
		return "", "", err
	}
	if s.open[id] != nil {
		return "", "", errors.New("lifecycle: snapshot ID collision")
	}
	// Expired snapshots go first; a full set then loses the admin's oldest,
	// and a full map the oldest of all.
	var oldest, adminOldest string
	held := 0
	for other, snap := range s.open {
		if snap.expired() {
			delete(s.open, other)
			continue
		}
		if oldest == "" || snap.seq < s.open[oldest].seq {
			oldest = other
		}
		if snap.admin == admin {
			held++
			if adminOldest == "" || snap.seq < s.open[adminOldest].seq {
				adminOldest = other
			}
		}
	}
	switch {
	case held >= SnapshotsPerAdmin:
		delete(s.open, adminOldest)
	case len(s.open) >= SnapshotsTotal:
		delete(s.open, oldest)
	}
	s.seq++
	entry.admin = admin
	entry.chalHash = ap.ChallengeHash(challenge)
	entry.engine = e
	entry.deadline = e.now().Elapsed + SnapshotTTL
	entry.seq = s.seq
	s.open[id] = entry
	return id, challenge, nil
}

// Discard drops the admin's snapshot, for one the adapter does not show.
func (s *Snapshots) Discard(admin, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap := s.open[id]; snap != nil && snap.admin == admin {
		delete(s.open, id)
	}
}

// Invalidate discards every snapshot: a new generation was published.
func (s *Snapshots) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.open)
}

// ItemOutcome is one confirmed item's result (gap ruling #29). An item whose
// commit may have landed is never reported as not canceled.
type ItemOutcome string

const (
	// ItemCanceled: the AdminCancel commit is confirmed.
	ItemCanceled ItemOutcome = "canceled"
	// ItemNotAttempted: nothing was written; Reason says why.
	ItemNotAttempted ItemOutcome = "not_attempted"
	// ItemUnknown: the commit may have landed ("outcome unknown — check /pending").
	ItemUnknown ItemOutcome = "unknown"
)

// Reasons an item was not attempted. Local commits are never busy (E21).
const (
	ItemResolved    = "resolved"     // no longer pending, or gone
	ItemPlanChanged = "plan_changed" // plan_hash differs from the snapshot's
	ItemRecovering  = "recovering"   // the snapshot's generation stopped
)

// ItemResult reports one item by its record handle.
type ItemResult struct {
	Handle  string
	Outcome ItemOutcome
	Reason  string
}

// confirmLocked returns the admin's snapshot for a confirmation. A refusal
// consumes nothing but a snapshot that has expired.
func (s *Snapshots) confirmLocked(kind snapshotKind, admin, id, challenge string) (*snapshot, error) {
	snap := s.open[id]
	switch {
	case snap == nil || snap.kind != kind:
		return nil, &RefusedConfirm{RefusedUnknown}
	case snap.expired():
		delete(s.open, id)
		return nil, &RefusedConfirm{RefusedExpired}
	case snap.admin != admin:
		return nil, &RefusedConfirm{RefusedWrongAdmin}
	case subtle.ConstantTimeCompare([]byte(ap.ChallengeHash(challenge)), []byte(snap.chalHash)) != 1:
		return nil, &RefusedConfirm{RefusedWrongChallenge}
	}
	return snap, nil
}

// Confirm consumes the admin's snapshot and applies each item, in list order,
// as its own AdminCancel commit bound to the item's record key and plan hash,
// on the generation the snapshot came from. A refusal consumes nothing.
func (s *Snapshots) Confirm(admin, id, challenge string) ([]ItemResult, error) {
	s.mu.Lock()
	snap, err := s.confirmLocked(snapshotKindCancel, admin, id, challenge)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	delete(s.open, id)
	s.mu.Unlock()
	results := make([]ItemResult, 0, len(snap.items))
	for _, item := range snap.items {
		results = append(results, snap.engine.cancelItem(admin, item))
	}
	return results, nil
}

// ConfirmRevoke consumes one item of the admin's multi-use revoke snapshot and
// commits Revoke{By: admin} on the snapshot's generation (v0.4 §3.4, R11).
// Other items in the snapshot remain valid until consumed or the snapshot
// expires. A refused confirm (unknown, expired, wrong admin or challenge,
// used item) or a failed revoke consumes nothing; a completed revoke
// (including a not_live answer) consumes the item.
func (s *Snapshots) ConfirmRevoke(admin, id, handle, challenge string) (RevokeResult, error) {
	s.mu.Lock()
	snap, err := s.confirmLocked(snapshotKindRevoke, admin, id, challenge)
	if err != nil {
		s.mu.Unlock()
		return RevokeResult{}, err
	}
	item, ok := snap.revokeItems[handle]
	if !ok || item == nil {
		s.mu.Unlock()
		return RevokeResult{}, &RefusedConfirm{RefusedUnknown}
	}
	if item.consumed {
		s.mu.Unlock()
		return RevokeResult{}, &RefusedConfirm{RefusedItemUsed}
	}
	item.consumed = true
	engine, key := snap.engine, item.key
	s.mu.Unlock()
	res, err := engine.revokeKey(key, admin)
	if err != nil {
		s.mu.Lock()
		if s.open[id] == snap {
			item.consumed = false
		}
		s.mu.Unlock()
		return RevokeResult{}, err
	}
	return res, nil
}

// cancelItem judges one item under the writer lock, so availability cannot
// change between the check and the commit.
func (e *Engine) cancelItem(admin string, item PendingRecord) ItemResult {
	result := ItemResult{Handle: item.Summary.RecordHandle, Outcome: ItemNotAttempted}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.availabilityLocked() != nil {
		result.Reason = ItemRecovering
		return result
	}
	answer, err := e.mutateLocked(item.key, ap.AdminCancel{Admin: admin, PlanHash: item.Summary.PlanHash})
	var coded *ap.CodeError
	errors.As(err, &coded)
	switch {
	case err == nil && answer.Reason == "" && answer.Changed:
		result.Outcome = ItemCanceled
	case err == nil && answer.Reason == "already_resolved", coded != nil && coded.Code == ap.CodeNotFound:
		result.Reason = ItemResolved
	case coded != nil && coded.Code == ap.CodeConflict:
		result.Reason = ItemPlanChanged
	default:
		result.Outcome = ItemUnknown
	}
	return result
}
