package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const otherAdmin = "telegram:43"

// submitJobAs then lets a second pass, so oldest-first order is submit order
// (equal created_at falls back to the record key, a hash).
func submitJobAs(t *testing.T, e *Engine, principal string, id int) ap.Summary {
	t.Helper()
	sum, err := e.Submit(context.Background(), principal, st.JobDraft(st.ID(id), ap.CoordinatorExecutor, e.config.Clock.Wall(), st.Write("touch /tmp/example", 60)))
	if err != nil {
		t.Fatal(err)
	}
	e.config.Clock.(*elapsedtest.Fake).Advance(time.Second)
	return sum
}

func handles(items []PendingRecord) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.Summary.RecordHandle
	}
	return out
}

func decisionOf(t *testing.T, store Store, principal string, id int) *ap.Decision {
	t.Helper()
	rec, err := store.Load(ap.RecordKey(principal, st.ID(id)))
	if err != nil {
		t.Fatal(err)
	}
	return rec.Header.Decision
}

func wantResults(t *testing.T, got []ItemResult, want ...ItemResult) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("results:\n got %+v\nwant %+v", got, want)
	}
}

func canceled(h string) ItemResult { return ItemResult{Handle: h, Outcome: ItemCanceled} }
func skipped(h, reason string) ItemResult {
	return ItemResult{Handle: h, Outcome: ItemNotAttempted, Reason: reason}
}

func TestSnapshotExcludesLaterArrivals(t *testing.T) {
	e, _, store, _ := engineFixture(t)
	second := submitJobAs(t, e, st.PrincipalA, 2)
	first := submitJobAs(t, e, st.PrincipalA, 1)
	s := NewSnapshots()
	snap, err := s.DenyAll(e, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := handles(snap.Items); !reflect.DeepEqual(got, []string{second.RecordHandle, first.RecordHandle}) {
		t.Fatalf("items not oldest first: %v", got)
	}
	if snap.Items[0].Reason == "" || snap.Items[0].Summary.PlanHash != second.PlanHash {
		t.Fatalf("item lacks its reason or plan hash: %+v", snap.Items[0])
	}
	submitJobAs(t, e, st.PrincipalA, 3)
	results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wantResults(t, results, canceled(second.RecordHandle), canceled(first.RecordHandle))
	for _, id := range []int{1, 2} {
		if d := decisionOf(t, store, st.PrincipalA, id); d == nil || d.Status != ap.ApprovalCanceled || d.DecidedBy != st.Admin {
			t.Fatalf("record %d: %+v", id, d)
		}
	}
	if d := decisionOf(t, store, st.PrincipalA, 3); d != nil {
		t.Fatalf("later arrival decided: %+v", d)
	}
}

func TestSnapshotConfirmIsOwnerOnlyAndSingleUse(t *testing.T) {
	e, _, store, _ := engineFixture(t)
	sum := submitJobAs(t, e, st.PrincipalA, 1)
	s := NewSnapshots()
	snap, err := s.DenyAll(e, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "0000000000000000"
	if wrong == snap.Challenge {
		wrong = "1111111111111111"
	}
	commits := store.commits
	for name, try := range map[string][3]string{
		"other admin":     {otherAdmin, snap.ID, snap.Challenge},
		"wrong challenge": {st.Admin, snap.ID, wrong},
		"unknown id":      {st.Admin, "aaaaaaaaaaaa", snap.Challenge},
	} {
		if _, err := s.Confirm(try[0], try[1], try[2]); !errors.Is(err, ErrSnapshotExpired) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if store.commits != commits {
		t.Fatal("refused confirmation wrote")
	}
	results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
	if err != nil {
		t.Fatal("a refused confirmation consumed the owner's snapshot:", err)
	}
	wantResults(t, results, canceled(sum.RecordHandle))
	commits = store.commits
	if _, err := s.Confirm(st.Admin, snap.ID, snap.Challenge); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("replay: %v", err)
	}
	if store.commits != commits {
		t.Fatal("replay wrote")
	}
}

func TestSnapshotExpiresAfterFiveMinutesOnEitherClock(t *testing.T) {
	// A wall step back cannot stretch the elapsed half, and a wall step
	// forward ends it without elapsed time.
	for name, move := range map[string]func(advance, step func(time.Duration)){
		"both clocks":          func(advance, _ func(time.Duration)) { advance(SnapshotTTL) },
		"wall stepped back":    func(advance, step func(time.Duration)) { step(-time.Hour); advance(SnapshotTTL) },
		"wall stepped forward": func(_, step func(time.Duration)) { step(SnapshotTTL) },
	} {
		t.Run(name, func(t *testing.T) {
			e, clock, store, _ := engineFixture(t)
			submitJobAs(t, e, st.PrincipalA, 1)
			s := NewSnapshots()
			snap, err := s.DenyAll(e, st.Admin, 10)
			if err != nil {
				t.Fatal(err)
			}
			move(clock.Advance, clock.StepWall)
			if _, err := s.Confirm(st.Admin, snap.ID, snap.Challenge); !errors.Is(err, ErrSnapshotExpired) {
				t.Fatalf("stale snapshot confirmed: %v", err)
			}
			if d := decisionOf(t, store, st.PrincipalA, 1); d != nil {
				t.Fatalf("stale snapshot canceled: %+v", d)
			}
		})
	}
	t.Run("just inside", func(t *testing.T) {
		e, clock, _, _ := engineFixture(t)
		sum := submitJobAs(t, e, st.PrincipalA, 1)
		s := NewSnapshots()
		snap, err := s.DenyAll(e, st.Admin, 10)
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(SnapshotTTL - time.Nanosecond)
		results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		wantResults(t, results, canceled(sum.RecordHandle))
	})
}

// A record resolved between snapshot and confirmation is skipped and reported,
// including one Clock expires inside the confirmation's own commit.
func TestSnapshotSkipsAndReportsResolvedOrChangedItems(t *testing.T) {
	e, clock, store, _ := engineFixture(t)
	expiring := submitJobAs(t, e, st.PrincipalA, 2)
	clock.Advance(time.Hour - 2*time.Minute)
	voted := submitJobAs(t, e, st.PrincipalA, 1)
	changed := submitJobAs(t, e, st.PrincipalA, 3)
	open := submitJobAs(t, e, st.PrincipalA, 4)
	s := NewSnapshots()
	snap, err := s.DenyAll(e, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	voteApprove(t, e, 1)
	s.open[snap.ID].items[2].Summary.PlanHash = strings.Repeat("0", 64)
	clock.Advance(3 * time.Minute) // record 2 expires; nothing has ticked
	if pending, err := e.Pending(); err != nil || !reflect.DeepEqual(handles(pending), []string{changed.RecordHandle, open.RecordHandle}) {
		t.Fatalf("pending after Clock: %v %v", handles(pending), err)
	}
	results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wantResults(t, results,
		skipped(expiring.RecordHandle, ItemResolved),
		skipped(voted.RecordHandle, ItemResolved),
		skipped(changed.RecordHandle, ItemPlanChanged),
		canceled(open.RecordHandle))
	for id, want := range map[int]ap.ApprovalStatus{1: ap.ApprovalApproved, 2: ap.ApprovalExpired, 4: ap.ApprovalCanceled} {
		if d := decisionOf(t, store, st.PrincipalA, id); d == nil || d.Status != want {
			t.Fatalf("record %d: %+v, want %s", id, d, want)
		}
	}
	if d := decisionOf(t, store, st.PrincipalA, 3); d != nil {
		t.Fatalf("plan-changed record decided: %+v", d)
	}
}

func TestSnapshotItemsAreRecordKeysAcrossPrincipals(t *testing.T) {
	e, _, store, _ := engineFixture(t)
	a := submitJobAs(t, e, st.PrincipalA, 1)
	b := submitJobAs(t, e, st.PrincipalB, 1)
	if a.RecordHandle == b.RecordHandle {
		t.Fatal("one handle for two records")
	}
	pending, err := e.Pending()
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending: %v %v", handles(pending), err)
	}
	s := NewSnapshots()
	snap, err := s.Cancel(e, st.Admin, b.RecordHandle)
	if err != nil {
		t.Fatal(err)
	}
	if got := handles(snap.Items); !reflect.DeepEqual(got, []string{b.RecordHandle}) {
		t.Fatalf("cancel snapshot items: %v", got)
	}
	results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wantResults(t, results, canceled(b.RecordHandle))
	if decisionOf(t, store, st.PrincipalA, 1) != nil || decisionOf(t, store, st.PrincipalB, 1) == nil {
		t.Fatal("cancel reached the wrong principal's record")
	}
	snap, err = s.DenyAll(e, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	results, err = s.Confirm(st.Admin, snap.ID, snap.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wantResults(t, results, canceled(a.RecordHandle))
}

func TestSnapshotRefusesRatherThanTruncates(t *testing.T) {
	e, _, _, _ := engineFixture(t)
	s := NewSnapshots()
	if _, err := s.DenyAll(e, st.Admin, 10); !errors.Is(err, ErrNothingPending) {
		t.Fatalf("empty deny-all: %v", err)
	}
	for id := 1; id <= 3; id++ {
		submitJobAs(t, e, st.PrincipalA, id)
	}
	if _, err := s.DenyAll(e, st.Admin, 2); !errors.Is(err, ErrSnapshotOverflow) {
		t.Fatalf("overflow: %v", err)
	}
	if len(s.open) != 0 {
		t.Fatal("a refused deny-all kept a snapshot")
	}
	snap, err := s.DenyAll(e, st.Admin, 3)
	if err != nil || len(snap.Items) != 3 {
		t.Fatalf("full list: %d %v", len(snap.Items), err)
	}
	if _, err := s.DenyAll(e, "not an operator", 3); err == nil {
		t.Fatal("snapshot for an invalid admin")
	}
}

func TestSnapshotCancelNamesOnePendingRecord(t *testing.T) {
	e, _, _, _ := engineFixture(t)
	sum := submitJobAs(t, e, st.PrincipalA, 1)
	s := NewSnapshots()
	checkCode(t, func() error { _, err := s.Cancel(e, st.Admin, "aaaaaaaaaaaaaaaa"); return err }(), ap.CodeNotFound)
	if _, err := e.AdminCancel(sum.RecordHandle, ap.AdminCancel{Admin: st.Admin, PlanHash: sum.PlanHash}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Cancel(e, st.Admin, sum.RecordHandle); !errors.Is(err, ErrNothingPending) {
		t.Fatalf("cancel of a resolved record: %v", err)
	}
}

func TestSnapshotsPerAdminBoundDiscardsOldest(t *testing.T) {
	e, _, _, _ := engineFixture(t)
	submitJobAs(t, e, st.PrincipalA, 1)
	s := NewSnapshots()
	other, err := s.DenyAll(e, otherAdmin, 10)
	if err != nil {
		t.Fatal(err)
	}
	taken := make([]Snapshot, 0, SnapshotsPerAdmin+1)
	for range SnapshotsPerAdmin + 1 {
		snap, err := s.DenyAll(e, st.Admin, 10)
		if err != nil {
			t.Fatal(err)
		}
		taken = append(taken, snap)
	}
	if len(s.open) != SnapshotsPerAdmin+1 {
		t.Fatalf("open snapshots = %d", len(s.open))
	}
	if _, err := s.Confirm(st.Admin, taken[0].ID, taken[0].Challenge); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("oldest over the bound still confirms: %v", err)
	}
	for _, snap := range []Snapshot{taken[1], taken[SnapshotsPerAdmin]} {
		if _, ok := s.open[snap.ID]; !ok {
			t.Fatal("a snapshot inside the bound was discarded")
		}
	}
	if _, err := s.Confirm(otherAdmin, other.ID, other.Challenge); err != nil {
		t.Fatal("another admin's snapshot was discarded:", err)
	}
}

// itemFaultStore cuts one record's commit: uncertain (landed or not), or with
// the generation's stop latch set right after it lands.
type itemFaultStore struct {
	Store
	key         string
	uncertain   bool
	landed      bool
	publication *publishedState
}

func (s *itemFaultStore) Commit(key string, record ap.R1) error {
	if key != s.key {
		return s.Store.Commit(key, record)
	}
	if !s.uncertain || s.landed {
		if err := s.Store.Commit(key, record); err != nil {
			return err
		}
	}
	if !s.uncertain {
		s.publication.mu.Lock()
		s.publication.stopping = true
		s.publication.mu.Unlock()
		return nil
	}
	return fmt.Errorf("commit acknowledgement: %w", &ap.CodeError{Code: ap.CodeStorageUncertain})
}

func TestSnapshotUncertainItemIsReportedUnknown(t *testing.T) {
	for _, landed := range []bool{false, true} {
		t.Run(fmt.Sprintf("landed=%t", landed), func(t *testing.T) {
			e, _, base, _ := engineFixture(t)
			defer e.Close()
			sums := []ap.Summary{submitJobAs(t, e, st.PrincipalA, 1), submitJobAs(t, e, st.PrincipalA, 2), submitJobAs(t, e, st.PrincipalA, 3)}
			s := NewSnapshots()
			snap, err := s.DenyAll(e, st.Admin, 10)
			if err != nil {
				t.Fatal(err)
			}
			e.config.Store = &itemFaultStore{Store: base, key: ap.RecordKey(st.PrincipalA, st.ID(2)), uncertain: true, landed: landed}
			results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
			if err != nil {
				t.Fatal(err)
			}
			wantResults(t, results,
				canceled(sums[0].RecordHandle),
				ItemResult{Handle: sums[1].RecordHandle, Outcome: ItemUnknown},
				skipped(sums[2].RecordHandle, ItemRecovering))
			if d := decisionOf(t, base, st.PrincipalA, 2); (d != nil) != landed {
				t.Fatalf("uncertain item on disk: %+v", d)
			}
			if d := decisionOf(t, base, st.PrincipalA, 3); d != nil {
				t.Fatalf("item after the cut decided: %+v", d)
			}
		})
	}
}

// The generation stops right after item 1 commits: item 1 stays canceled,
// the rest are not attempted, and a restart (fresh memory) cannot confirm.
func TestSnapshotGenerationStopMidConfirm(t *testing.T) {
	e, _, base, _ := engineFixture(t)
	defer e.Close()
	sums := []ap.Summary{submitJobAs(t, e, st.PrincipalA, 1), submitJobAs(t, e, st.PrincipalA, 2), submitJobAs(t, e, st.PrincipalA, 3)}
	s := NewSnapshots()
	snap, err := s.DenyAll(e, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	later, err := s.DenyAll(e, st.Admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	e.config.Store = &itemFaultStore{Store: base, key: ap.RecordKey(st.PrincipalA, st.ID(1)), publication: &e.published}
	results, err := s.Confirm(st.Admin, snap.ID, snap.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wantResults(t, results,
		canceled(sums[0].RecordHandle),
		skipped(sums[1].RecordHandle, ItemRecovering),
		skipped(sums[2].RecordHandle, ItemRecovering))

	config := e.config
	config.Store = base
	recovered, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	pending, err := recovered.Pending()
	if err != nil || !reflect.DeepEqual(handles(pending), []string{sums[1].RecordHandle, sums[2].RecordHandle}) {
		t.Fatalf("after restart: %v %v", handles(pending), err)
	}
	if d := decisionOf(t, base, st.PrincipalA, 1); d == nil || d.Status != ap.ApprovalCanceled {
		t.Fatalf("canceled item did not stay canceled: %+v", d)
	}
	if _, err := NewSnapshots().Confirm(st.Admin, later.ID, later.Challenge); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("confirmation after restart: %v", err)
	}
	s.Invalidate()
	if _, err := s.Confirm(st.Admin, later.ID, later.Challenge); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("confirmation after a new generation: %v", err)
	}
	if pending, _ := recovered.Pending(); len(pending) != 2 {
		t.Fatal("an expired confirmation canceled")
	}
}

// /pending's v1 rows: delivered, undecided cards only, oldest first. Listing
// changes nothing, and v1 requests are never deny-all items (R-Q4).
func TestLegacyPendingListsLiveCardsOnly(t *testing.T) {
	e, clock, _, _ := engineFixture(t)
	defer closeLegacyFixture(e)
	older, _ := legacyRequest(t, e, context.Background(), 7, "older", true)
	clock.Advance(time.Second)
	legacyRequest(t, e, context.Background(), 8, "preparing", false)
	newer, tap := legacyRequest(t, e, context.Background(), 8, "newer", true)
	_, decide := legacyRequest(t, e, context.Background(), 9, "decided", true)
	legacyTap(t, e, decide)
	ctx, disconnect := context.WithCancel(context.Background())
	legacyRequest(t, e, ctx, 9, "disconnected", true)
	disconnect()
	pending, err := e.legacy.Pending()
	if err != nil {
		t.Fatal(err)
	}
	want := []LegacyPending{
		{Handle: older.handle, RequestID: "older", Principal: "local-uid:7", Remaining: sigwire.ApprovalWindow - time.Second},
		{Handle: newer.handle, RequestID: "newer", Principal: "local-uid:8", Remaining: sigwire.ApprovalWindow},
	}
	if !reflect.DeepEqual(pending, want) {
		t.Fatalf("legacy pending:\n got %+v\nwant %+v", pending, want)
	}
	if _, err := NewSnapshots().DenyAll(e, st.Admin, 10); !errors.Is(err, ErrNothingPending) {
		t.Fatalf("deny-all over v1 requests only: %v", err)
	}
	clock.Advance(sigwire.ApprovalWindow - time.Second)
	pending, err = e.legacy.Pending()
	if err != nil || len(pending) != 1 || pending[0].Handle != newer.handle || pending[0].Remaining != time.Second {
		t.Fatalf("past its window: %+v %v", pending, err)
	}
	if !legacyTap(t, e, tap).Resolved {
		t.Fatal("a listed request was no longer tappable")
	}
	e.legacy.Close()
	if _, err := e.legacy.Pending(); err == nil {
		t.Fatal("pending after Close")
	}
}

// A v1 row carries its delivered card's frozen detail (hashes, reasons,
// metadata) as copies, and never the card's challenge.
func TestLegacyPendingCarriesCardDetailNotChallenge(t *testing.T) {
	e, n := preparedFixture(t)
	r := reservePrepared(t, e, 201)
	n.artifact = preparedArtifact(t, r)
	if err := e.DeliverLegacy(r, n.artifact); err != nil {
		t.Fatal(err)
	}
	card := n.artifact.Data()
	pending, err := e.legacy.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %+v %v", pending, err)
	}
	want := LegacyPending{Handle: card.Context.Handle, RequestID: legacyInstanceID(201), Principal: "local-uid:7", Remaining: sigwire.ApprovalWindow, Inputs: card.Inputs, SignDigest: card.SignDigest, Metadata: card.Context.Metadata}
	if !reflect.DeepEqual(pending[0], want) {
		t.Fatalf("row:\n got %+v\nwant %+v", pending[0], want)
	}
	if strings.Contains(fmt.Sprintf("%+v", pending), card.Context.Challenge) {
		t.Fatal("a v1 row carries its card's challenge")
	}
	pending[0].Inputs[0].Reason = "changed"
	pending[0].Metadata[0] = 'X'
	again, err := e.legacy.Pending()
	if err != nil || !reflect.DeepEqual(again[0], want) {
		t.Fatalf("a caller's change reached the request: %+v %v", again, err)
	}
	if !legacyTap(t, e, reservationVote(r)).Resolved {
		t.Fatal("a listed request was no longer tappable")
	}
}
