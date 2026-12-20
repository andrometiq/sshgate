//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

func TestServiceMetricsJobsOwedReportsOrphansAndWallSteps(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	local := &Local{}
	t.Cleanup(func() { local.Close() })
	for _, dir := range []struct {
		name string
		file **os.File
	}{{"executor", &local.directory}, {"executor-bodies", &local.bodies}} {
		opened, err := openPrivateDirectory(root, dir.name)
		if err != nil {
			t.Fatal(err)
		}
		*dir.file = opened
		if err := lock(int(opened.Fd()), dir.name); err != nil {
			t.Fatal(err)
		}
	}
	// Plant an orphan .tmp-* file before OpenJobStore so E59 r5.1 counts it.
	if err := os.WriteFile(filepath.Join(root, "executor", ".tmp-"+strings.Repeat("a", 24)), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	// Commit 4 jobs: pending_submit, acknowledged, final (report owed), final (report settled).
	pending := storeJob(t, 1, false)
	acked := storeJob(t, 2, false)
	acked.SignerAck = acked.DraftHash
	owed := retentionJob(t, 3, true, false)
	settled := retentionJob(t, 4, false, true)
	for _, job := range []ap.R2{pending, acked, owed, settled} {
		if err := commitWithBodies(store, job); err != nil {
			t.Fatal(err)
		}
	}

	clk := elapsedtest.NewFake(st.T0.Add(2 * time.Minute))
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(Config{Store: store, Servers: servers, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	m, err := svc.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	if m.EpochStart.IsZero() {
		t.Fatal("EpochStart is zero")
	}
	if m.Submitted != 1 || m.Acknowledged != 1 || m.Final != 2 || m.Live != 2 || m.MaxLive != ap.ExecutorLiveJobs || m.Total != 4 {
		t.Fatalf("job counts = %+v; want submitted=1 acknowledged=1 final=2 live=2/%d total=4", m, ap.ExecutorLiveJobs)
	}
	if m.OrphanTempsRemoved != 1 {
		t.Fatalf("OrphanTempsRemoved = %d; want 1", m.OrphanTempsRemoved)
	}
	if m.ReportsOwed != 1 || m.OldestReportOwedAge != 2*time.Minute {
		t.Fatalf("reports owed = (%d, %s); want (1, 2m)", m.ReportsOwed, m.OldestReportOwedAge)
	}
	if m.StorageUsedBytes <= 0 || m.StorageReservedBytes <= 0 || m.StorageBudgetBytes != ap.ExecutorBudget {
		t.Fatalf("storage metrics = used:%d reserved:%d budget:%d", m.StorageUsedBytes, m.StorageReservedBytes, m.StorageBudgetBytes)
	}

	// Small <=2s wall step is below SA-1 rule 3.1's 2s reporting threshold.
	clk.StepWall(2 * time.Second)
	if err := svc.retainDue(); err != nil {
		t.Fatal(err)
	}
	if m, err := svc.Metrics(); err != nil || m.WallStepCount != 0 {
		t.Fatalf("2s step should not be recorded: m=%+v err=%v", m, err)
	}

	// Step wall clock and trigger retainDue tick (E59 r5.3).
	clk.StepWall(4 * time.Minute)
	if err := svc.retainDue(); err != nil {
		t.Fatal(err)
	}
	m, err = svc.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	if m.WallStepCount != 1 || m.LargestWallStep != 4*time.Minute || m.LastWallStepAt.IsZero() {
		t.Fatalf("wall steps = (%d, %s, %s); want (1, 4m, non-zero)", m.WallStepCount, m.LargestWallStep, m.LastWallStepAt)
	}
	summary := m.LogSummary()
	for _, want := range []string{"submitted=1", "acknowledged=1", "final=2", "live=2/100", "reports_owed=1", "orphan_temps=1", "wall_steps=1", "last_wall_step_at=20"} {
		if !strings.Contains(summary, want) {
			t.Errorf("LogSummary %q missing %q", summary, want)
		}
	}
}
