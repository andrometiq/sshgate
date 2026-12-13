package lifecycle

import (
	"fmt"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// QueueMetrics is E59's structured snapshot of the local lifecycle store and
// reconciler state (no direct wall-clock calls; computed from Engine's clock).
type QueueMetrics struct {
	EpochStart           time.Time
	Pending              int
	Approved             int
	Denied               int
	Canceled             int
	Expired              int
	Error                int
	OldestPendingAge     time.Duration
	HasPending           bool
	Live                 int
	MaxLive              int
	AwaitingReport       int
	Settled              int
	Shed                 int
	Full                 int
	Total                int
	MaxFull              int
	MaxTotal             int
	ReservedBytes        int64
	BudgetBytes          int64
	Quarantined          int
	OutboxBacklog        int
	OldestOutboxAge      time.Duration
	ClockSkewMints       int
	OrphanTempsRemoved   int
	FutureDatedAtStartup int
	WallStepCount        int
	LargestWallStep      time.Duration
	LastWallStepAt       time.Time
}

// LogSummary renders a single-line structured summary suitable for daemon logs.
func (m QueueMetrics) LogSummary() string {
	lastStep := "none"
	if !m.LastWallStepAt.IsZero() {
		lastStep = m.LastWallStepAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf(
		"epoch_start=%s pending=%d approved=%d denied=%d canceled=%d expired=%d error=%d oldest_pending_s=%d live=%d/%d awaiting_report=%d settled=%d shed=%d full=%d/%d total=%d/%d reserved=%d/%d quarantined=%d outbox=%d oldest_outbox_s=%d clock_skew_mints=%d orphan_temps=%d future_dated_startup=%d wall_steps=%d largest_wall_step_ms=%d last_wall_step_at=%s",
		m.EpochStart.UTC().Format(time.RFC3339),
		m.Pending, m.Approved, m.Denied, m.Canceled, m.Expired, m.Error,
		int64(m.OldestPendingAge/time.Second),
		m.Live, m.MaxLive, m.AwaitingReport, m.Settled, m.Shed,
		m.Full, m.MaxFull, m.Total, m.MaxTotal, m.ReservedBytes, m.BudgetBytes,
		m.Quarantined, m.OutboxBacklog, int64(m.OldestOutboxAge/time.Second),
		m.ClockSkewMints, m.OrphanTempsRemoved, m.FutureDatedAtStartup,
		m.WallStepCount, m.LargestWallStep.Milliseconds(), lastStep,
	)
}

func (e *Engine) observeWallStepLocked(now ap.Now) {
	if !e.lastTick.Wall.IsZero() {
		drift := now.Wall.Sub(e.lastTick.Wall) - (now.Elapsed - e.lastTick.Elapsed)
		if drift > 2*time.Second || drift < -2*time.Second {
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
			e.lastWallStepAt = now.Wall
		}
	}
	e.lastTick = now
}

// Metrics returns E59's queue, retention, outbox, startup, and wall-step
// metrics for this generation.
func (e *Engine) Metrics() QueueMetrics {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	m := QueueMetrics{
		EpochStart:           e.epochStart,
		MaxLive:              e.config.Caps.LiveTotal,
		MaxFull:              e.config.Caps.FullRecords,
		MaxTotal:             e.config.Caps.RecordsTotal,
		BudgetBytes:          e.config.Caps.PayloadBytes,
		FutureDatedAtStartup: e.futureDatedAtStartup,
		WallStepCount:        e.wallStepCount,
		LargestWallStep:      e.largestWallStep,
		LastWallStepAt:       e.lastWallStepAt,
	}
	if reporter, ok := e.config.Store.(interface{ OrphanTempsRemoved() int }); ok {
		m.OrphanTempsRemoved = reporter.OrphanTempsRemoved()
	}

	e.published.mu.RLock()
	defer e.published.mu.RUnlock()
	if e.published.availabilityLocked() != nil {
		return m
	}
	m.Full = e.projections.total.full
	m.Total = e.projections.total.records
	m.ReservedBytes = e.projections.total.reserved
	m.Quarantined = len(e.projections.quarantined)
	var oldestPending time.Time
	var oldestOutbox time.Time
	for key, rec := range e.published.records {
		if rec == nil {
			continue
		}
		grantLive := e.published.grants[key]
		sum := ap.View(*rec, now, e.epoch, e.config.Settings, grantLive)
		switch sum.ApprovalStatus {
		case ap.ApprovalPending:
			m.Pending++
			if oldestPending.IsZero() || rec.Header.CreatedAt.Before(oldestPending) {
				oldestPending = rec.Header.CreatedAt
			}
		case ap.ApprovalApproved:
			m.Approved++
		case ap.ApprovalDenied:
			m.Denied++
		case ap.ApprovalCanceled:
			m.Canceled++
		case ap.ApprovalExpired:
			m.Expired++
		case ap.ApprovalError:
			m.Error++
		}
		switch ap.Class(*rec, now, e.config.Settings, grantLive) {
		case ap.ClassLive:
			m.Live++
		case ap.ClassAwaitingReport:
			m.AwaitingReport++
		case ap.ClassSettled:
			m.Settled++
		}
		if rec.Payload == nil {
			m.Shed++
		}
		if rec.Header.Mint != nil && rec.Header.Mint.State == ap.MintError && rec.Header.Mint.Reason == ap.MintReasonClockSkew {
			m.ClockSkewMints++
		}
		if len(rec.Header.Outbox) > 0 {
			m.OutboxBacklog += len(rec.Header.Outbox)
			ts := outboxAnchorTime(*rec)
			if oldestOutbox.IsZero() || ts.Before(oldestOutbox) {
				oldestOutbox = ts
			}
		}
	}
	// Quarantined files occupy live slots against admission caps (startup.go:37).
	m.Live += m.Quarantined
	if !oldestPending.IsZero() {
		m.HasPending = true
		if age := now.Wall.Sub(oldestPending); age > 0 {
			m.OldestPendingAge = age
		}
	}
	if !oldestOutbox.IsZero() {
		if age := now.Wall.Sub(oldestOutbox); age > 0 {
			m.OldestOutboxAge = age
		}
	}
	return m
}

func outboxAnchorTime(rec ap.R1) time.Time {
	h := rec.Header
	if len(h.Outbox) > 0 && h.Outbox[0].Seq == 1 {
		return h.CreatedAt
	}
	if h.Decision != nil && !h.Decision.DecidedAt.IsZero() {
		return h.Decision.DecidedAt
	}
	return h.CreatedAt
}
