package lifecycle

import (
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestQueueMetricsViewsCapsOutboxAndWallSteps(t *testing.T) {
	t.Parallel()
	e, clock, _, _ := engineFixture(t)
	defer e.Close()

	// Record 1: pending (oldest).
	submitJob(t, e, 1)
	clock.Advance(30 * time.Second)
	// Record 2: pending (newer).
	submitJob(t, e, 2)
	// Record 3: approved, awaiting report.
	submitJob(t, e, 3)
	approve(t, e, 3)
	// Record 4: canceled, assist completed, flushed, shed.
	sum4 := submitJob(t, e, 4)
	command(t, e, 4, ap.AssistDone{Unavailable: "test"})
	command(t, e, 4, ap.AdminCancel{PlanHash: sum4.PlanHash, Admin: st.Admin})
	flushRecord(t, e, 4)
	command(t, e, 4, ap.ShedRecord{Pressure: true})

	clock.Advance(15 * time.Second)
	m := e.Metrics()
	if m.EpochStart.IsZero() {
		t.Fatal("EpochStart is zero")
	}
	if m.Pending != 2 || m.Approved != 1 || m.Canceled != 1 || m.Total != 4 {
		t.Fatalf("view counts = %+v; want pending=2 approved=1 canceled=1 total=4", m)
	}
	if !m.HasPending || m.OldestPendingAge != 45*time.Second {
		t.Fatalf("oldest pending = (%v, %s); want (true, 45s)", m.HasPending, m.OldestPendingAge)
	}
	if m.Live != 3 || m.Shed != 1 || m.Full != 3 || m.MaxLive != ap.LocalLiveTotal || m.MaxFull != ap.LocalFullRecords || m.MaxTotal != ap.LocalRecordsTotal {
		t.Fatalf("caps/shed = %+v", m)
	}
	if m.OutboxBacklog == 0 || m.OldestOutboxAge != 45*time.Second {
		t.Fatalf("outbox = (%d, %s); want backlog>0 oldest=45s", m.OutboxBacklog, m.OldestOutboxAge)
	}

	// Small <=2s wall step is below SA-1 rule 3.1's 2s reporting threshold.
	clock.StepWall(2 * time.Second)
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if m := e.Metrics(); m.WallStepCount != 0 {
		t.Fatalf("2s step should not be recorded as wall step: %+v", m)
	}

	// Step wall clock without advancing elapsed time (SA-1 rule 3.1 / E59 r5.3).
	clock.StepWall(5 * time.Minute)
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	clock.StepWall(-2 * time.Minute)
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	m = e.Metrics()
	if m.WallStepCount != 2 || m.LargestWallStep != 5*time.Minute || m.LastWallStepAt.IsZero() {
		t.Fatalf("wall step metrics = count:%d largest:%s last:%s; want 2, 5m, non-zero",
			m.WallStepCount, m.LargestWallStep, m.LastWallStepAt)
	}
	summary := m.LogSummary()
	for _, want := range []string{"pending=2", "approved=1", "canceled=1", "live=2/256", "shed=1", "clock_skew_mints=0", "wall_steps=2", "largest_wall_step_ms=300000", "last_wall_step_at=20"} {
		if !strings.Contains(summary, want) {
			t.Errorf("LogSummary %q missing %q", summary, want)
		}
	}

	// After Close (unavailable), Metrics must not expose half-zeroed projection totals.
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	closed := e.Metrics()
	if closed.Total != 0 || closed.Full != 0 || closed.Live != 0 || closed.ReservedBytes != 0 || closed.Quarantined != 0 {
		t.Fatalf("closed engine returned half-zeroed metrics: %+v", closed)
	}
}

func TestQueueMetricsQuarantineAndOrphanTemps(t *testing.T) {
	t.Parallel()
	store := &startupStore{
		Store: &MemStore{},
		entries: []StoreEntry{
			{Key: ap.RecordKey(st.PrincipalA, st.ID(99)), Quarantined: true, EncodedSize: 2048},
		},
	}
	e, _, _, _ := engineFixture(t)
	defer e.Close()
	cfg := e.config
	cfg.Store = store
	e2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	m := e2.Metrics()
	if m.Quarantined != 1 || m.Total != 1 || m.Live != 1 || m.ReservedBytes != 2048 {
		t.Fatalf("quarantine metrics = %+v; want quarantined=1 total=1 live=1 reserved=2048", m)
	}
}
