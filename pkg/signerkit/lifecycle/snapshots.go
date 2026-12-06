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
	SnapshotTTL       = 5 * time.Minute
	SnapshotsPerAdmin = 16
	SnapshotsTotal    = 64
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
)

// Why a confirmation was refused. The user is answered ErrSnapshotExpired in
// every case; the reason is for the adapter's audit line only.
const (
	RefusedUnknown        = "unknown" // never taken, consumed, discarded, evicted or invalidated
	RefusedExpired        = "expired"
	RefusedWrongAdmin     = "wrong_admin"
	RefusedWrongChallenge = "wrong_challenge"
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

type snapshot struct {
	admin, chalHash string
	engine          *Engine       // items run only on the generation they came from
	deadline        time.Duration // on the engine's elapsed clock
	seq             uint64
	items           []PendingRecord
}

func (snap *snapshot) expired() bool { return snap.engine.now().Elapsed >= snap.deadline }

// Snapshot is what the adapter renders: every item with its record handle,
// under one v:x:<ID>:<Challenge> confirmation (E47).
type Snapshot struct {
	ID, Challenge string
	Items         []PendingRecord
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

func (s *Snapshots) add(e *Engine, admin string, items []PendingRecord) (Snapshot, error) {
	if !ap.ValidOperatorID(admin) {
		return Snapshot{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "admin", Msg: "is not an operator ID"}
	}
	id, err := ap.NewCardHandle(rand.Reader)
	if err != nil {
		return Snapshot{}, err
	}
	challenge, err := ap.NewChallenge(rand.Reader)
	if err != nil {
		return Snapshot{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A generation is stopped before its successor is published and Invalidate
	// runs, so checking here, under s.mu, keeps a snapshot taken from a stopped
	// generation from being stored after the Invalidate.
	if err := e.Availability(); err != nil {
		return Snapshot{}, err
	}
	if s.open[id] != nil {
		return Snapshot{}, errors.New("lifecycle: snapshot ID collision")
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
	items = slices.Clone(items)
	s.open[id] = &snapshot{admin, ap.ChallengeHash(challenge), e, e.now().Elapsed + SnapshotTTL, s.seq, items}
	return Snapshot{ID: id, Challenge: challenge, Items: slices.Clone(items)}, nil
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

// Confirm consumes the admin's snapshot and applies each item, in list order,
// as its own AdminCancel commit bound to the item's record key and plan hash,
// on the generation the snapshot came from. A refusal consumes nothing.
func (s *Snapshots) Confirm(admin, id, challenge string) ([]ItemResult, error) {
	s.mu.Lock()
	snap := s.open[id]
	switch {
	case snap == nil:
		s.mu.Unlock()
		return nil, &RefusedConfirm{RefusedUnknown}
	case snap.expired():
		delete(s.open, id)
		s.mu.Unlock()
		return nil, &RefusedConfirm{RefusedExpired}
	case snap.admin != admin:
		s.mu.Unlock()
		return nil, &RefusedConfirm{RefusedWrongAdmin}
	case subtle.ConstantTimeCompare([]byte(ap.ChallengeHash(challenge)), []byte(snap.chalHash)) != 1:
		s.mu.Unlock()
		return nil, &RefusedConfirm{RefusedWrongChallenge}
	}
	delete(s.open, id)
	s.mu.Unlock()
	results := make([]ItemResult, 0, len(snap.items))
	for _, item := range snap.items {
		results = append(results, snap.engine.cancelItem(admin, item))
	}
	return results, nil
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
