package lifecycle

import (
	"crypto/rand"
	"fmt"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// startup is shared by process start and reopen: no prior engine memory survives.
func (e *Engine) startup() error {
	if e.config.Servers != nil {
		e.config.Servers.Reload()
	}
	entries, err := e.config.Store.List()
	if err != nil {
		return err
	}
	e.epoch, err = ap.NewEpoch(rand.Reader)
	if err != nil {
		return err
	}
	e.published.epoch = e.epoch
	now := e.now()
	e.epochStart = now.Wall
	e.lastTick = now
	for _, entry := range entries {
		if !validKey(entry.Key) || entry.EncodedSize < 0 {
			return keyError()
		}
		if _, exists := e.projections.records[entry.Key]; exists {
			return keyError()
		}
		if _, exists := e.projections.quarantined[entry.Key]; exists {
			return keyError()
		}
		if entry.Quarantined {
			e.projections.quarantined[entry.Key] = entry.EncodedSize
			e.published.quarantined[entry.Key] = true
			e.projections.total.records++
			e.projections.total.full++
			e.projections.total.live++
			e.projections.total.reserved += entry.EncodedSize
			continue
		}
		rec, err := e.load(entry.Key)
		if err != nil {
			return err
		}
		if rec == nil {
			return fmt.Errorf("lifecycle: listed record missing")
		}
		if futureDated(*rec, now, e.config.Settings) {
			e.futureDatedAtStartup++
		}
		e.projections.update(entry.Key, nil, *rec, now, e.epoch, e.config.Settings)
		e.published.loadLocked(entry.Key, rec)
	}
	e.publishStartupGrants()
	// Build every index before any recovery commit can publish dependent work.
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Quarantined {
			if err := e.reconcileLocked(entry.Key, now); err != nil {
				return err
			}
			keys = append(keys, entry.Key)
		}
	}
	if err := e.settleLocked(keys, now); err != nil {
		return err
	}
	// The generation before may have changed the list and stopped before it had
	// ended what no longer holds.
	if _, err := e.sweepLocked(); err != nil {
		return err
	}
	e.endStaleLegacy()
	return nil
}

// futureDated is SA-1 rule 3's Startup report (v0.4 SLC-3): an approved record
// with an open window (live by the retention class: mint slot empty or still
// holding bytes, before claim_end) whose decided_at — or, for a claimed pickup
// record, minted_at — is more than ReleaseSkew (3.2's threshold) ahead of the
// wall clock.
func futureDated(rec ap.R1, now ap.Now, settings ap.Settings) bool {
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

// FutureDatedAtStartup is E59's "future-dated stamps found at Startup": the
// approved records with an open window this generation loaded with decided_at
// (or minted_at on a claimed pickup record) more than 5 s ahead. It is
// reported only; Startup changes nothing because of it.
func (e *Engine) FutureDatedAtStartup() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.futureDatedAtStartup
}
