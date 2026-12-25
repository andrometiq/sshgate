package approvalplan

import (
	"slices"
	"time"
)

// The AI check of a standing grant with instructions: before the grant approves
// a request that it covers, an AI looks at the request. It can only stop one: a
// request that isn't cleared goes to a person, like any other.
const (
	// CheckTimeout is how long an open check waits for its answer; then Clock
	// closes it. A request without a check has at most assistMaxWait.
	CheckTimeout = 15 * time.Second
	// MaxGrantStops and MaxGrantUnavailable are how many stops, and how many
	// checks without an answer, end a grant.
	MaxGrantStops       = 5
	MaxGrantUnavailable = 20
	// RevokedByAICheck is the Revoke reason at either of these limits.
	RevokedByAICheck = "ai_check_limit"
)

// GrantCheckState is where a check stands. Only GrantCheckClear lets the grant
// approve.
type GrantCheckState string

const (
	GrantCheckOpen        GrantCheckState = "checking"
	GrantCheckClear       GrantCheckState = "clear"
	GrantCheckVeto        GrantCheckState = "veto"
	GrantCheckUnsure      GrantCheckState = "unsure"
	GrantCheckUnusable    GrantCheckState = "unusable"    // an answer came, but not in a usable form
	GrantCheckUnavailable GrantCheckState = "unavailable" // no answer came
	GrantCheckEnded       GrantCheckState = "ended"       // clear, but the grant had ended
)

// Valid reports whether s is one of the seven states.
func (s GrantCheckState) Valid() bool {
	switch s {
	case GrantCheckOpen, GrantCheckClear, GrantCheckUnavailable, GrantCheckEnded:
		return true
	}
	return s.Stop()
}

// Stop reports whether s counts towards MaxGrantStops.
func (s GrantCheckState) Stop() bool {
	return s == GrantCheckVeto || s == GrantCheckUnsure || s == GrantCheckUnusable
}

// limit is the count of s that ends the grant, or 0 for a state that isn't counted.
func (s GrantCheckState) limit() int {
	switch {
	case s.Stop():
		return MaxGrantStops
	case s == GrantCheckUnavailable:
		return MaxGrantUnavailable
	}
	return 0
}

// GrantCheck is a record's check by the grant GrantID. State leaves
// GrantCheckOpen once. Number says which stop of the grant this was, or which
// check without an answer; it stays here because a card can be sent again.
type GrantCheck struct {
	GrantID string          `json:"grant_id"`
	State   GrantCheckState `json:"state"`
	Number  int             `json:"number,omitempty"`
}

// EndsGrant reports whether this check reached the limit that ends its grant.
func (g GrantCheck) EndsGrant() bool { return g.Number > 0 && g.Number == g.State.limit() }

// validate holds the check to the rest of its record: it is open exactly while
// the assist slot is empty, and a grant's decision needs its clear check.
func (g GrantCheck) validate(h R1Header) error {
	switch {
	case h.Kind != KindCommandJob || h.Coordinator == CoordinatorAgent:
		return invalid("", "is allowed only on a request that a grant can cover")
	case !ValidRequestID(g.GrantID):
		return invalid("grant_id", "is not a request ID")
	case !g.State.Valid():
		return invalid("state", "unknown state %q", g.State)
	case g.Number < 0 || g.Number > g.State.limit():
		return invalid("number", "%d is outside 0..%d", g.Number, g.State.limit())
	case (g.State == GrantCheckOpen) != (h.Assist == nil):
		return invalid("state", "is open exactly while the assist slot is empty")
	case grantDecided(h) && g != clearedBy(h.Decision.DecidedBy[len(GrantDecidedPrefix):]):
		return invalid("state", "a grant decides only what its own check cleared")
	}
	return nil
}

// clearedBy is the one closed check that lets the grant id approve and sign.
func clearedBy(id string) GrantCheck { return GrantCheck{GrantID: id, State: GrantCheckClear} }

// CheckTally is what a grant has counted so far. The caller keeps it in memory
// and takes a stop off again when a person approves the stopped request.
type CheckTally struct{ Stops, Unavailable int }

// JudgeCheck is the state that an AI's answer alone gives a check. Clear still
// needs the live grant.
func JudgeCheck(a AssistResult) GrantCheckState {
	switch {
	case a.Instructions == InstructionsBroken, a.Alignment == AlignmentMismatch, len(a.Mismatches) > 0,
		slices.ContainsFunc(a.Concerns, func(c Concern) bool { return c.Severity == SeverityHigh }):
		return GrantCheckVeto
	case a.Instructions == InstructionsFollowed && !a.Hidden &&
		(a.Alignment == AlignmentAligned || a.Alignment == AlignmentPartial):
		return GrantCheckClear
	}
	return GrantCheckUnsure
}

func (h R1Header) checking() bool { return h.GrantCheck != nil && h.GrantCheck.State == GrantCheckOpen }

// grantStands reports whether g is the grant id, is live now and covers the record.
func (c *change) grantStands(g *GrantRef, id string) bool {
	return g != nil && g.Live && g.Record.Header.RequestID == id &&
		GrantLive(g.Record, c.now, c.epoch, true) && GrantCovers(g.Record, c.rec)
}

// approveByGrant decides by grant, whose approver the event names.
func (c *change) approveByGrant(grant R1) {
	c.decide(ApprovalApproved, c.now.Wall, GrantDecidedPrefix+grant.Header.RequestID, "")
	if by := grant.Header.Decision.DecidedBy; ValidOperatorID(by) {
		c.rec.Header.Outbox[len(c.rec.Header.Outbox)-1].Operator = by
	}
}

// judgeCheck closes an open check with the answer a, and only a clear one lets
// the grant approve, if nobody has decided meanwhile.
func (c *change) judgeCheck(a AssistDone, grant *GrantRef) {
	h := &c.rec.Header
	if !h.checking() {
		return
	}
	state := GrantCheckUnavailable
	switch {
	case a.Result != nil:
		state = JudgeCheck(*a.Result)
	case a.Unavailable == AssistUnusableReason:
		state = GrantCheckUnusable
	}
	if state == GrantCheckClear && !c.grantStands(grant, h.GrantCheck.GrantID) {
		state = GrantCheckEnded
	}
	c.closeCheck(state)
	if state == GrantCheckClear && h.Decision == nil {
		c.approveByGrant(grant.Record)
	}
}

// closeCheck writes an open check's final state and its number.
func (c *change) closeCheck(state GrantCheckState) {
	h := &c.rec.Header
	if !h.checking() {
		return
	}
	done := GrantCheck{GrantID: h.GrantCheck.GrantID, State: state}
	if limit := state.limit(); limit > 0 {
		n := c.tally.Unavailable
		if state.Stop() {
			n = c.tally.Stops
		}
		done.Number = min(max(n, 0)+1, limit)
	}
	h.GrantCheck = &done
	c.emit(OutboxEvent{Kind: EventGrantCheck, Decision: string(state), Detail: done.GrantID})
}
