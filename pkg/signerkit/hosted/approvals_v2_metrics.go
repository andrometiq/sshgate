package hosted

import (
	"context"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

type approvalV2MetricsStore interface {
	MetricsV2(context.Context) (sqlitestore.V2MetricsSummary, error)
}

// ApprovalV2Metrics is E59's structured snapshot of the hosted v2 approval
// queue, retention caps, outbox backlog, startup future-dated count, and
// wall-step counters. Surfaced via structured worker logs (no new HTTP route).
type ApprovalV2Metrics struct {
	EpochStart           time.Time
	Pending              int64
	Approved             int64
	Denied               int64
	Canceled             int64
	Expired              int64
	Error                int64
	OldestPendingAge     time.Duration
	HasPending           bool
	Live                 int64
	AwaitingReport       int64
	Settled              int64
	Shed                 int64
	Full                 int64
	Total                int64
	MaxFull              int64
	MaxRows              int64
	OutboxBacklog        int64
	OldestOutboxAge      time.Duration
	ClockSkewMints       int64
	FutureDatedAtStartup int
	WallStepCount        int
	LargestWallStep      time.Duration
	LastWallStepAt       time.Time
	Damaged              int
}

// LogSummary formats a single-line structured log payload for E59.
func (m ApprovalV2Metrics) LogSummary() string {
	lastStep := "none"
	if !m.LastWallStepAt.IsZero() {
		lastStep = m.LastWallStepAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf(
		"epoch_start=%s pending=%d approved=%d denied=%d canceled=%d expired=%d error=%d oldest_pending_s=%d live=%d awaiting_report=%d settled=%d shed=%d full=%d/%d total=%d/%d outbox=%d oldest_outbox_s=%d clock_skew_mints=%d future_dated_startup=%d wall_steps=%d largest_wall_step_ms=%d last_wall_step_at=%s damaged=%d",
		m.EpochStart.UTC().Format(time.RFC3339),
		m.Pending, m.Approved, m.Denied, m.Canceled, m.Expired, m.Error,
		int64(m.OldestPendingAge/time.Second),
		m.Live, m.AwaitingReport, m.Settled, m.Shed,
		m.Full, m.MaxFull, m.Total, m.MaxRows,
		m.OutboxBacklog, int64(m.OldestOutboxAge/time.Second),
		m.ClockSkewMints, m.FutureDatedAtStartup,
		m.WallStepCount, m.LargestWallStep.Milliseconds(), lastStep, m.Damaged,
	)
}

func (e *ApprovalV2Engine) recordWallStep(drift time.Duration, at time.Time) {
	e.metricsMu.Lock()
	defer e.metricsMu.Unlock()
	e.wallStepCount++
	absDrift := drift
	if absDrift < 0 {
		absDrift = -absDrift
	}
	absLargest := e.largestWallStep
	if absLargest < 0 {
		absLargest = -absLargest
	}
	if absDrift > absLargest {
		e.largestWallStep = drift
	}
	e.lastWallStepAt = at
}

func (e *ApprovalV2Engine) setFutureDatedStartup(n int) {
	e.metricsMu.Lock()
	e.futureDatedAtStartup = n
	e.metricsMu.Unlock()
}

func hostedFutureDated(rec ap.R1, now ap.Now, settings ap.Settings) bool {
	end, isApproved := ap.ClaimEnd(rec)
	if !isApproved || !now.Wall.Before(end) || ap.Class(rec, now, settings, false) != ap.ClassLive {
		return false
	}
	limit := now.Wall.Add(ap.ReleaseSkew)
	if rec.Header.Decision.DecidedAt.After(limit) {
		return true
	}
	return rec.Header.PickupSeconds > 0 && rec.Header.Mint != nil && rec.Header.Mint.At != nil && rec.Header.Mint.At.After(limit)
}

// Metrics reads E59 queue metrics using plain SQLite reads (never a write tx).
func (e *ApprovalV2Engine) Metrics(ctx context.Context) (ApprovalV2Metrics, error) {
	e.metricsMu.Lock()
	m := ApprovalV2Metrics{
		EpochStart:           e.epochStart,
		MaxFull:              e.config.MaxFullRows,
		MaxRows:              e.config.MaxRows,
		FutureDatedAtStartup: e.futureDatedAtStartup,
		WallStepCount:        e.wallStepCount,
		LargestWallStep:      e.largestWallStep,
		LastWallStepAt:       e.lastWallStepAt,
		Damaged:              e.damaged.len(),
	}
	e.metricsMu.Unlock()

	ms, ok := e.config.Store.(approvalV2MetricsStore)
	if !ok {
		return m, nil
	}
	summary, err := ms.MetricsV2(ctx)
	if err != nil {
		return ApprovalV2Metrics{}, approvalReadError(err)
	}
	now := e.now().Wall
	m.Pending = summary.Pending
	m.Approved = summary.Approved
	m.Denied = summary.Denied
	m.Canceled = summary.Canceled
	m.Expired = summary.Expired
	m.Error = summary.Error
	m.Live = summary.Live
	m.AwaitingReport = summary.AwaitingReport
	m.Settled = summary.Settled
	m.Shed = summary.Shed
	m.Full = summary.Full
	m.Total = summary.Total
	m.ClockSkewMints = summary.ClockSkewMints
	m.OutboxBacklog = summary.OutboxBacklog
	if summary.OldestPendingAt != nil {
		m.HasPending = true
		if age := now.Sub(*summary.OldestPendingAt); age > 0 {
			m.OldestPendingAge = age
		}
	}
	if summary.OldestOutboxAnchorAt != nil {
		if age := now.Sub(*summary.OldestOutboxAnchorAt); age > 0 {
			m.OldestOutboxAge = age
		}
	}
	return m, nil
}

func (e *ApprovalV2Engine) logMetrics(ctx context.Context) {
	m, err := e.Metrics(ctx)
	if err != nil {
		if ctx.Err() == nil {
			e.config.Logger.Printf("approval queue metrics: %v", err)
		}
		return
	}
	e.config.Logger.Printf("approval queue metrics: %s", m.LogSummary())
}
