//go:build linux

package executor

import (
	"slices"
	"sort"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// retainLocked shares admission's lock with Get and every transition. An actor
// or submission pins its file until its in-flight effects have returned.
// Charges come from facts-only loads. A final job's retention decision needs
// its bodies (JobRetention and JobDeletable read them), so a job holding body
// files is loaded only when JobRetention plans a removal for it. Under
// pressure the freed body files are unlinked here, before admission recounts.
func (s *Service) retainLocked(reservation int64) error {
	if s.stopping {
		return refusal("executor_unavailable")
	}
	files, err := s.store.List()
	if err != nil {
		return err
	}
	used, err := s.store.UncountedBytes()
	if err != nil {
		return err
	}
	type finalJob struct {
		facts  ap.R2
		charge int64
	}
	var finals []finalJob
	for _, file := range files {
		if file.Quarantined {
			used += file.EncodedBytes
			continue
		}
		job, err := s.store.LoadFacts(file.RequestID)
		if err != nil {
			return err
		}
		charge := job.Reservation
		if job.FinalAt != nil {
			charge, err = R2FinalCharge(job, file.BodyLengths)
			if err != nil {
				return err
			}
			finals = append(finals, finalJob{job, charge})
		}
		used += charge
	}
	sort.Slice(finals, func(i, j int) bool {
		a, b := finals[i].facts, finals[j].facts
		if a.FinalAt.Equal(*b.FinalAt) {
			return a.RequestID < b.RequestID
		}
		return a.FinalAt.Before(*b.FinalAt)
	})
	count := len(files)
	pressured := false
	for _, final := range finals {
		bodyPressure := reservation > 0 && used+reservation > s.budgetLimit
		countPressure := reservation > 0 && count >= s.jobFileLimit
		pressured = pressured || bodyPressure || countPressure
		now := ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}
		if len(ap.StoredBodies(final.facts)) > 0 && ap.JobRetention(bodyPlanView(final.facts), now, bodyPressure) == nil {
			continue // its bodies stay, and a job with bodies is not deletable
		}
		if s.store.LossUnrecorded(final.facts.RequestID) && now.Wall.Before(final.facts.FinalAt.Add(ap.BodyRetention)) {
			s.projectRetentionLocked(final.facts)
			continue // R26 holds the lost view until final_at + 7 d; skip the full Load
		}
		job, err := s.store.Load(final.facts.RequestID)
		if err != nil {
			return err
		}
		job, removed, err := s.retainJobLocked(job, bodyPressure, countPressure)
		if err != nil {
			return err
		}
		if removed {
			count--
			used -= final.charge
			continue
		}
		after, err := R2FinalCharge(job, inlineBodyLengths(job))
		if err != nil {
			return err
		}
		used += after - final.charge
	}
	if pressured || reservation > 0 && (used+reservation > s.budgetLimit || count >= s.jobFileLimit) {
		return s.store.DrainBodies()
	}
	return nil
}

func (s *Service) retentionLoop() {
	defer s.actorGroup.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.effects.Done():
			return
		case <-ticker.C:
			if err := s.retainDue(); err != nil {
				s.reportFatal(err)
				return
			}
		}
	}
}

// This projection schedules age work; the pure predicates are checked again
// against the committed record before any mutation. Body presence is read
// from the record's references, so a facts-only record projects as its full
// record does.
func (s *Service) projectRetentionLocked(job ap.R2) {
	delete(s.retentionDue, job.RequestID)
	if job.FinalAt == nil {
		return
	}
	if len(ap.StoredBodies(job)) > 0 || s.store.LossUnrecorded(job.RequestID) {
		s.retentionDue[job.RequestID] = job.FinalAt.Add(ap.BodyRetention)
		return
	}
	now := ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}
	if ap.JobRetention(job, now, false) != nil {
		s.retentionDue[job.RequestID] = now.Wall
		return
	}
	if job.ReportResult == nil && job.Outcome == nil {
		return
	}
	due := job.FinalAt.Add(ap.JobFileRetention)
	if floor := job.Draft.SubmitNotAfter.Add(ap.DeleteFloor); floor.After(due) {
		due = floor
	}
	s.retentionDue[job.RequestID] = due
}

// retainDue takes the service lock once per due job, then unlinks the freed
// body files (and retries earlier failures) without it (C2-bodyfile §7).
func (s *Service) retainDue() error {
	s.mu.Lock()
	var ids []string
	if !s.stopping {
		now := ap.Now{Wall: s.clock.Wall().UTC().Round(0), Elapsed: s.clock.Elapsed()}
		s.observeWallStepLocked(now)
		for id, due := range s.retentionDue {
			if !now.Wall.Before(due) {
				ids = append(ids, id)
			}
		}
	}
	s.mu.Unlock()
	sort.Strings(ids)
	for _, id := range ids {
		s.mu.Lock()
		err := s.retainDueJobLocked(id)
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	stopping := s.stopping
	s.mu.Unlock()
	if stopping {
		return nil
	}
	return s.store.DrainBodies()
}

func (s *Service) retainDueJobLocked(id string) error {
	due, ok := s.retentionDue[id]
	if s.stopping || !ok || s.clock.Wall().Before(due) {
		return nil
	}
	job, err := s.store.Load(id)
	if err != nil {
		return err
	}
	_, _, err = s.retainJobLocked(job, false, false)
	return err
}

// retainJobLocked never commits a final job on a view that shows a body file
// lost at startup before final_at + 7 d, even under pressure, so putting
// executor-bodies/ back heals it. From then on a commit on the view records
// the loss and frees the result's other file.
func (s *Service) retainJobLocked(job ap.R2, bodyPressure, countPressure bool) (ap.R2, bool, error) {
	lost := job.FinalAt != nil && s.store.LossUnrecorded(job.RequestID)
	if lost && s.clock.Wall().Before(job.FinalAt.Add(ap.BodyRetention)) {
		s.projectRetentionLocked(job)
		return job, false, nil
	}
	for {
		now := ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}
		command := ap.JobRetention(job, now, bodyPressure)
		if command == nil {
			break
		}
		next, answer := ap.ApplyJobVerified(job, command, now, s.epoch, s.store.VerifiedBodies(job.RequestID))
		if answer.Refused != "" || !answer.Changed {
			return job, false, ErrReportAuthLost
		}
		if err := s.store.Commit(next); err != nil {
			return job, false, err
		}
		job = next
		s.jobCommittedLocked(job)
	}
	if lost && s.store.LossUnrecorded(job.RequestID) {
		if err := s.store.Commit(job); err != nil {
			return job, false, err
		}
		s.jobCommittedLocked(job)
	}
	s.projectRetentionLocked(job)
	if s.actors[job.RequestID] != nil || s.submissions[job.RequestID] != nil || s.submitReaders[job.RequestID] > 0 {
		return job, false, nil
	}
	now := ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}
	if !ap.JobDeletable(job, now, countPressure) {
		return job, false, nil
	}
	if err := s.store.Remove(job.RequestID); err != nil {
		return job, false, err
	}
	delete(s.retentionDue, job.RequestID)
	delete(s.deliveries, job.RequestID)
	delete(s.jobNudges, job.RequestID)
	delete(s.waitJobs, job.RequestID)
	return job, true, nil
}

// bodyPlanView stands a one-byte body in for each body file of facts, so
// JobRetention plans on it as on the full record. It is never committed.
func bodyPlanView(facts ap.R2) ap.R2 {
	facts.Steps = slices.Clone(facts.Steps)
	for _, ref := range ap.StoredBodies(facts) {
		r := *facts.Steps[ref.Ordinal-1].Result
		if ref.Stderr {
			r.Stderr = []byte{0}
		} else {
			r.Stdout = []byte{0}
		}
		facts.Steps[ref.Ordinal-1].Result = &r
	}
	return facts
}
