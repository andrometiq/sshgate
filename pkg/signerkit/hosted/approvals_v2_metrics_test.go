package hosted

import (
	"bytes"
	"context"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func approvalApproveAndFlush(t *testing.T, e *ApprovalV2Engine, db *sqlitestore.DB, id int) ap.Claim {
	t.Helper()
	key := approvalKey(id)
	if _, _, err := e.mutate(context.Background(), key, ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	r := readApproval(t, db, id).Record
	if _, err := e.Vote(context.Background(), key, ap.CastVote{
		Operator: "operator",
		Decision: ap.VoteApprove,
		Authn:    "webauthn",
		Hosted:   &ap.HostedTap{PlanHash: r.Header.PlanHash, Revision: 1, Digest: r.Header.Assist.Digest, Actions: ap.ActionsAt(1)},
	}); err != nil {
		t.Fatal(err)
	}
	r = readApproval(t, db, id).Record
	if _, _, err := e.mutate(context.Background(), key, ap.Flush{Through: r.Header.OutboxSeq}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	return ap.Claim{Token: statetest.Token(statetest.ID(id)), PlanHash: r.Header.PlanHash}
}

func TestApprovalV2MetricsAndStructuredLog(t *testing.T) {
	t.Parallel()
	e, db, clk := approvalEngineFixture(t, false)
	var logBuf bytes.Buffer
	e.config.Logger = log.New(&logBuf, "", 0)
	e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
		return []string{"signature"}, nil
	})

	// Record 1: pending (oldest).
	submitApproval(t, e, 1)
	clk.Advance(40 * time.Second)
	// Record 2: pending (newer).
	submitApproval(t, e, 2)
	// Record 3: denied.
	submitApproval(t, e, 3)
	approvalDeny(t, e, db, 3)
	// Record 4: approved, claimed, and reported succeeded (view_status='succeeded',
	// decision_status='approved' — ensures MetricsV2 counts approved via decision_status).
	submitApproval(t, e, 4)
	cl4 := approvalApproveAndFlush(t, e, db, 4)
	if ans, err := e.Claim(context.Background(), approvalKey(4), cl4); err != nil || ans.Claim != ap.ClaimSignatures {
		t.Fatalf("claim 4: claim=%q err=%v", ans.Claim, err)
	}
	if _, err := e.Report(context.Background(), approvalKey(4), approvalReport(cl4)); err != nil {
		t.Fatalf("report 4: %v", err)
	}
	// Record 5: approved with a clock_skew mint slot (SA-1 rule 3.1 / E59).
	submitApproval(t, e, 5)
	cl5 := approvalApproveAndFlush(t, e, db, 5)
	clk.StepWall(-10 * time.Second)
	if ans, err := e.Claim(context.Background(), approvalKey(5), cl5); err != nil || ans.Claim != ap.ClaimMaterializationError {
		t.Fatalf("claim 5 clock_skew: claim=%q err=%v", ans.Claim, err)
	}
	clk.StepWall(10 * time.Second)
	clk.Advance(20 * time.Second)

	ctx := context.Background()
	m, err := e.Metrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.EpochStart.IsZero() {
		t.Fatal("EpochStart is zero")
	}
	if m.Pending != 2 || m.Approved != 2 || m.Denied != 1 || m.Total != 5 || m.Full != 5 || m.Shed != 0 {
		t.Fatalf("hosted metrics = %+v; want pending=2 approved=2 denied=1 total=5 full=5 shed=0", m)
	}
	if m.ClockSkewMints != 1 {
		t.Fatalf("ClockSkewMints = %d; want 1", m.ClockSkewMints)
	}
	if !m.HasPending || m.OldestPendingAge != 60*time.Second {
		t.Fatalf("oldest pending = (%v, %s); want (true, 60s)", m.HasPending, m.OldestPendingAge)
	}
	if m.OutboxBacklog == 0 {
		t.Fatalf("outbox = (%d, %s); want backlog>0", m.OutboxBacklog, m.OldestOutboxAge)
	}

	// Verify wall step recording and structured log output (no new HTTP route).
	e.recordWallStep(3*time.Minute, clk.Wall())
	e.logMetrics(ctx)
	logged := logBuf.String()
	for _, want := range []string{
		"approval queue metrics:",
		"pending=2",
		"approved=2",
		"denied=1",
		"oldest_pending_s=60",
		"total=5/",
		"clock_skew_mints=1",
		"wall_steps=1",
		"largest_wall_step_ms=180000",
		"last_wall_step_at=20",
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("log %q missing %q", logged, want)
		}
	}

	// Verify future-dated startup detection helper agrees with local startup.go,
	// and that re-running reconcileStartup replaces rather than double-counts it.
	now := e.now()
	futureRec := readApproval(t, db, 1).Record
	futureRec.Header.Decision = &ap.Decision{Status: ap.ApprovalApproved, DecidedAt: now.Wall.Add(time.Minute)}
	if !hostedFutureDated(futureRec, now, e.config.Settings) {
		t.Fatal("expected approved open-window record with +1m DecidedAt to be flagged future-dated")
	}
	e.setFutureDatedStartup(7)
	if err := e.reconcileStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.reconcileStartup(ctx); err != nil {
		t.Fatal(err)
	}
	m2, err := e.Metrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m2.FutureDatedAtStartup != 0 {
		t.Fatalf("FutureDatedAtStartup after two reconcileStartup passes = %d; want 0 (replaced, not accumulated)", m2.FutureDatedAtStartup)
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestApprovalV2RunLogsMetricsAtCadenceWhenStartupFails(t *testing.T) {
	t.Parallel()
	e, db, clk := approvalEngineFixture(t, false)
	var logBuf syncLogBuffer
	e.config.Logger = log.New(&logBuf, "", 0)
	e.config.MetricsLogInterval = 5 * time.Minute

	// Seed a corrupt record_json row so reconcileStartup returns CodeRecordCorrupt on every pass.
	submitApproval(t, e, 1)
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), `UPDATE approvals_v2 SET record_json = '{corrupt'`); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Wait across at least 3 ticks (~2.4s) without advancing fake elapsed clock by 5m:
	// metrics must log once on tick 1 and NOT spam on ticks 2 and 3.
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(logBuf.String(), "approval startup:") < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 3 startup ticks; log:\n%s", logBuf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := strings.Count(logBuf.String(), "approval queue metrics:"); got != 1 {
		t.Fatalf("metrics log count across 3 ticks (<5m elapsed) = %d; want 1\nlog:\n%s", got, logBuf.String())
	}

	// Advance fake elapsed clock past MetricsLogInterval: next tick must emit a second metrics line.
	clk.Advance(6 * time.Minute)
	deadline = time.Now().Add(5 * time.Second)
	for strings.Count(logBuf.String(), "approval queue metrics:") < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for periodic metrics log after 6m advance; log:\n%s", logBuf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
}
