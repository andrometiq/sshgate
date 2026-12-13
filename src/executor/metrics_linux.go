//go:build linux

package executor

import (
	"fmt"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// OrphanTempsRemoved returns the count of orphan .tmp-* files removed from the
// job and body directories at startup (spec E59 r5.1).
func (s *JobStore) OrphanTempsRemoved() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.orphanTemps
}

// ServiceMetrics is E59's structured snapshot of the executor job store,
// storage/reservation accounting, owed reports, and wall-step counters.
type ServiceMetrics struct {
	EpochStart           time.Time
	Submitted            int
	Acknowledged         int
	Approved             int
	Executing            int
	Final                int
	Live                 int
	MaxLive              int
	Total                int
	MaxJobs              int
	Quarantined          int
	StorageUsedBytes     int64
	StorageReservedBytes int64
	StorageBudgetBytes   int64
	OrphanTempsRemoved   int
	ReportsOwed          int
	OldestReportOwedAge  time.Duration
	WallStepCount        int
	LargestWallStep      time.Duration
	LastWallStepAt       time.Time
}

// LogSummary renders a single-line structured summary suitable for daemon logs.
func (m ServiceMetrics) LogSummary() string {
	lastStep := "none"
	if !m.LastWallStepAt.IsZero() {
		lastStep = m.LastWallStepAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf(
		"epoch_start=%s submitted=%d acknowledged=%d approved=%d executing=%d final=%d live=%d/%d total=%d/%d quarantined=%d used=%d reserved=%d budget=%d reports_owed=%d oldest_report_owed_s=%d orphan_temps=%d wall_steps=%d largest_wall_step_ms=%d last_wall_step_at=%s",
		m.EpochStart.UTC().Format(time.RFC3339),
		m.Submitted, m.Acknowledged, m.Approved, m.Executing, m.Final,
		m.Live, m.MaxLive, m.Total, m.MaxJobs,
		m.Quarantined, m.StorageUsedBytes, m.StorageReservedBytes, m.StorageBudgetBytes,
		m.ReportsOwed, int64(m.OldestReportOwedAge/time.Second),
		m.OrphanTempsRemoved, m.WallStepCount, m.LargestWallStep.Milliseconds(), lastStep,
	)
}

func (s *Service) observeWallStepLocked(now ap.Now) {
	if !s.lastTick.Wall.IsZero() {
		drift := now.Wall.Sub(s.lastTick.Wall) - (now.Elapsed - s.lastTick.Elapsed)
		if drift > 2*time.Second || drift < -2*time.Second {
			s.wallStepCount++
			absDrift := drift
			if absDrift < 0 {
				absDrift = -absDrift
			}
			absLargest := s.largestWallStep
			if absLargest < 0 {
				absLargest = -absLargest
			}
			if absDrift > absLargest {
				s.largestWallStep = drift
			}
			s.lastWallStepAt = now.Wall
		}
	}
	s.lastTick = now
}

// Metrics returns E59's job counts, storage use/reservation, owed reports,
// quarantine, orphan-temp, and wall-step metrics.
func (s *Service) Metrics() (ServiceMetrics, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := ap.Now{Wall: s.clock.Wall().UTC().Round(0), Elapsed: s.clock.Elapsed()}
	m := ServiceMetrics{
		EpochStart:         s.epochStart,
		MaxLive:            ap.ExecutorLiveJobs,
		MaxJobs:            s.jobFileLimit,
		StorageBudgetBytes: s.budgetLimit,
		WallStepCount:      s.wallStepCount,
		LargestWallStep:    s.largestWallStep,
		LastWallStepAt:     s.lastWallStepAt,
	}
	if reporter, ok := s.store.(interface{ OrphanTempsRemoved() int }); ok {
		m.OrphanTempsRemoved = reporter.OrphanTempsRemoved()
	}
	files, err := s.store.List()
	if err != nil {
		return ServiceMetrics{}, err
	}
	uncounted, err := s.store.UncountedBytes()
	if err != nil {
		return ServiceMetrics{}, err
	}
	m.StorageUsedBytes += uncounted
	m.StorageReservedBytes += uncounted
	var oldestOwed time.Time
	for _, file := range files {
		m.Total++
		m.StorageUsedBytes += file.EncodedBytes
		for _, n := range file.BodyLengths {
			m.StorageUsedBytes += int64(n)
		}
		if file.Quarantined {
			m.Quarantined++
			m.Live++
			m.StorageReservedBytes += file.EncodedBytes
			continue
		}
		job, err := s.store.LoadFacts(file.RequestID)
		if err != nil {
			return ServiceMetrics{}, err
		}
		view := ap.JobView(job, s.epoch)
		switch view.State {
		case ap.JobSubmitted:
			m.Submitted++
		case ap.JobAcknowledged:
			m.Acknowledged++
		case ap.JobApproved:
			m.Approved++
		case ap.JobExecuting:
			m.Executing++
		case ap.JobFinal:
			m.Final++
		}
		if view.State != ap.JobFinal {
			m.Live++
			m.StorageReservedBytes += job.Reservation
		} else if charge, err := R2FinalCharge(job, file.BodyLengths); err == nil {
			m.StorageReservedBytes += charge
		} else {
			m.StorageReservedBytes += file.EncodedBytes
		}
		if ap.JobNext(job, now, s.epoch, ap.JobMemory{}).Kind == ap.JobActReport {
			m.ReportsOwed++
			anchor := job.CreatedAt
			if job.FinalAt != nil && !job.FinalAt.IsZero() {
				anchor = *job.FinalAt
			}
			if oldestOwed.IsZero() || anchor.Before(oldestOwed) {
				oldestOwed = anchor
			}
		}
	}
	if !oldestOwed.IsZero() {
		if age := now.Wall.Sub(oldestOwed); age > 0 {
			m.OldestReportOwedAge = age
		}
	}
	return m, nil
}
