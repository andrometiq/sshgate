package lifecycle

import (
	"errors"
	"slices"
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Grant is an owned view of a live grant, without claim capabilities.
type Grant struct {
	RequestID              string
	Alias                  string
	Scope                  ap.GrantScope
	Commands               []string
	TrustedHostFingerprint string
	RegistryEntryDigest    string
	ExpiresAt              time.Time
	Instructions           string // An AI checks each request under the grant against them.
}

// ListGrants reads the principal's published live grants without taking Engine.mu.
func (e *Engine) ListGrants(principal string) ([]Grant, error) {
	p := &e.published
	p.mu.RLock()
	defer p.mu.RUnlock()
	if err := p.availabilityLocked(); err != nil {
		return nil, err
	}
	// Membership in p.grants is the writer's published liveness; reads never
	// apply their own clock, so they cannot lead or contradict the writer.
	out := make([]Grant, 0)
	for key := range p.grants {
		record := p.records[key]
		if record == nil {
			return nil, keyError()
		}
		if record.Header.Principal != principal {
			continue
		}
		if record.Payload == nil || record.Payload.Plan.StandingGrant == nil {
			return nil, keyError()
		}
		grant := record.Payload.Plan.StandingGrant
		out = append(out, Grant{
			RequestID: record.Header.RequestID, Alias: grant.Alias, Scope: grant.Scope,
			Commands: slices.Clone(grant.Commands), TrustedHostFingerprint: grant.TrustedHostFingerprint,
			RegistryEntryDigest: grant.RegistryEntryDigest, ExpiresAt: ap.GrantExpiresAt(record.Header),
			Instructions: grant.Instructions,
		})
	}
	slices.SortFunc(out, func(a, b Grant) int {
		if order := strings.Compare(a.Alias, b.Alias); order != 0 {
			return order
		}
		return strings.Compare(a.RequestID, b.RequestID)
	})
	return out, nil
}

// grantNowLocked is the grant under key as it is at now, for the answer of an AI
// check and for the first claim: both rest on the grant that decides, never on
// another one that covers the request by now.
func (e *Engine) grantNowLocked(key string, now ap.Now) (*ap.GrantRef, error) {
	e.expireGrantsLocked(now)
	grant, err := e.load(key)
	if err != nil || grant == nil {
		return &ap.GrantRef{}, err
	}
	// The sweep may not have reached a grant that no longer holds.
	holds, err := e.serverHolds(grant)
	if err != nil {
		return &ap.GrantRef{Record: *grant}, err
	}
	return &ap.GrantRef{Record: *grant, Live: holds && e.projections.grants[key] != nil}, nil
}

// instructionsOf returns the standing instructions in a grant's stored record.
func instructionsOf(g *ap.GrantRef) string {
	if g == nil || g.Record.Payload == nil || g.Record.Payload.Plan.StandingGrant == nil {
		return ""
	}
	return g.Record.Payload.Plan.StandingGrant.Instructions
}

// checkedBy is the key of the grant whose AI check h has, or "".
func checkedBy(h ap.R1Header) string {
	if h.GrantCheck == nil {
		return ""
	}
	return ap.RecordKey(h.Principal, h.GrantCheck.GrantID)
}

// tallyOf is what the grant that checks rec has counted so far. The counts live
// in memory only: a restart ends every grant.
func (p *projections) tallyOf(rec *ap.R1) ap.CheckTally {
	if rec == nil {
		return ap.CheckTally{}
	}
	return p.tallies[checkedBy(rec.Header)]
}

// countCheckLocked counts a check that this commit closed, takes a stop off again
// that a person has approved, and ends the grant whose count reached its limit.
func (e *Engine) countCheckLocked(before *ap.R1, after ap.R1, now ap.Now) error {
	key := checkedBy(after.Header)
	if before == nil || key == "" {
		return nil
	}
	if _, known := e.projections.records[key]; !known {
		return nil
	}
	b, a := before.Header, after.Header
	tally := e.projections.tallies[key]
	if b.GrantCheck.State == ap.GrantCheckOpen {
		switch {
		case a.GrantCheck.State.Stop():
			tally.Stops++
		case a.GrantCheck.State == ap.GrantCheckUnavailable:
			tally.Unavailable++
		}
	}
	if b.Decision == nil && a.Decision != nil && a.Decision.Status == ap.ApprovalApproved && a.GrantCheck.State.Stop() {
		tally.Stops = max(tally.Stops-1, 0)
	}
	e.projections.tallies[key] = tally
	if b.GrantCheck.State != ap.GrantCheckOpen || !a.GrantCheck.EndsGrant() || e.projections.grants[key] == nil {
		return nil
	}
	grant, err := e.load(key)
	if err == nil && grant == nil {
		err = keyError()
	}
	if err == nil {
		var answer ap.Answer
		_, answer, err = e.commitLocked(key, grant, ap.Revoke{Reason: ap.RevokedByAICheck}, now, ap.Inputs{})
		err = errors.Join(err, answerError(answer))
	}
	if err != nil {
		return e.stopUncertainLocked(err) // The card says that the grant has ended.
	}
	return nil
}
