package lifecycle

import (
	"cmp"
	"slices"
	"strings"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

type liveEntryWithKey struct {
	live ap.Live
	key  string
}

type publishedLiveCandidate struct {
	key       string
	record    *ap.R1
	grantLive bool
	grantHeld ap.Held
}

// ListLive lists every principal's approved records that are still live at
// e.now(), sorted with standing grants first and then shortest time left first
// (v0.4 §3.3, R12). It applies pure Clock in memory without mutating records or
// committing, reads the published cut without taking Engine.mu, and is bounded
// by the live caps.
func (e *Engine) ListLive() ([]ap.Live, error) {
	items, err := e.listLive()
	if err != nil {
		return nil, err
	}
	out := make([]ap.Live, len(items))
	for i, item := range items {
		out[i] = item.live
	}
	return out, nil
}

func (e *Engine) listLive() ([]liveEntryWithKey, error) {
	p := &e.published
	p.mu.RLock()
	if err := p.availabilityLocked(); err != nil {
		p.mu.RUnlock()
		return nil, err
	}
	candidates := make([]publishedLiveCandidate, 0)
	for key, record := range p.records {
		d := record.Header.Decision
		if d != nil && d.Status == ap.ApprovalApproved && record.Header.RevokedAt == nil {
			candidates = append(candidates, publishedLiveCandidate{
				key:       key,
				record:    record,
				grantLive: p.grants[key],
				grantHeld: p.grantHeld[key],
			})
		}
	}
	epoch, settings := p.epoch, p.settings
	p.mu.RUnlock()

	now := e.now()
	entries := make([]liveEntryWithKey, 0, len(candidates))
	for _, c := range candidates {
		rec, _ := ap.Clock(*c.record, now, epoch)
		grantLive := c.grantLive
		if grantLive && rec.Header.Kind == ap.KindStandingGrant {
			grantLive = !c.grantHeld.Passed(now) && ap.GrantLive(rec, now, epoch, true)
		}
		live, ok := ap.LiveEntry(rec, now, settings, grantLive)
		if ok {
			entries = append(entries, liveEntryWithKey{live: live, key: c.key})
		}
	}
	slices.SortFunc(entries, func(a, b liveEntryWithKey) int {
		aGrant := a.live.Kind == ap.KindStandingGrant
		bGrant := b.live.Kind == ap.KindStandingGrant
		if aGrant != bGrant {
			if aGrant {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(a.live.TimeLeft, b.live.TimeLeft),
			a.live.ExpiresAt.Compare(b.live.ExpiresAt),
			strings.Compare(a.key, b.key),
		)
	})
	if err := e.Availability(); err != nil {
		return nil, err
	}
	return entries, nil
}
