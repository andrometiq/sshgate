package approvalplan

import (
	"fmt"
	"slices"
	"time"
)

// An ask is a command_job of coordinator agent: one signed command that an agent
// asks the signer for by the server's name, picks up and sends itself. The
// signer writes its draft (serverlist.AskDraft).

// AskStatus says where an ask stands.
type AskStatus string

const (
	AskWaiting  AskStatus = "waiting"
	AskApproved AskStatus = "approved"
	AskPickedUp AskStatus = "picked_up"
	AskDenied   AskStatus = "denied"
	AskExpired  AskStatus = "expired" // nobody decided
	AskLapsed   AskStatus = "lapsed"  // approved, but not picked up in time
	AskCanceled AskStatus = "canceled"
	AskRevoked  AskStatus = "revoked" // before the pickup; nothing was signed
	AskFailed   AskStatus = "failed"
)

// AskStatusOf reads the status from an ask's summary.
func AskStatusOf(s Summary) AskStatus {
	switch s.ApprovalStatus {
	case ApprovalPending:
		return AskWaiting
	case ApprovalDenied:
		return AskDenied
	case ApprovalExpired:
		return AskExpired
	case ApprovalCanceled:
		return AskCanceled
	case ApprovalApproved:
		switch {
		case s.ExecutionStatus == ExecutionNone:
			return AskApproved
		case s.ExecutionStatus == ExecutionPickedUp:
			return AskPickedUp
		case s.ExecutionStatus == ExecutionExpiredUnclaimed:
			return AskLapsed
		case s.NotExecutableReason == MintReasonRevoked:
			return AskRevoked
		}
	}
	return AskFailed
}

// AskState is a signer's answer to an ask and to its cancel. Until is the end of
// the time to decide, of the time to pick up, or of the signature at the gate; it
// is absent when nothing runs any more. Server and Account are absent once the
// record is shed.
type AskState struct {
	RequestID string     `json:"request_id"`
	Server    string     `json:"server,omitempty"`
	Account   string     `json:"account,omitempty"`
	State     AskStatus  `json:"state"`
	Until     *time.Time `json:"until,omitempty"`
}

// gateClockSkew mirrors sigwire.MaxClockSkew (src/sigwire/payload.go:25): a gate
// whose clock is slow takes a signature that much longer.
const gateClockSkew = 30 * time.Second

// AskStateOf is the state of an ask at now.
func AskStateOf(rec R1, now Now) AskState {
	rec, _ = Clock(rec, now, "")
	h := rec.Header
	out := AskState{RequestID: h.RequestID, State: AskStatusOf(View(rec, now, "", Settings{}, false))}
	if p := rec.Payload; p != nil && p.Plan.CommandJob != nil {
		target := p.Plan.CommandJob.Steps[0].Target
		out.Server, out.Account = target.ServerAlias, target.ResolvedUser
	}
	end, _ := ClaimEnd(rec)
	switch out.State {
	case AskWaiting:
		out.Until = &h.RequestExpiresAt
	case AskApproved:
		out.Until = &end
	case AskPickedUp:
		end = end.Add(gateClockSkew)
		out.Until = &end
	}
	return out
}

const (
	maxAsks    = 10
	askIsFresh = 10 * time.Minute
)

// AskRoom refuses an eleventh ask of one caller. own holds the caller's records;
// other requests in it don't count. An ask counts while it is open, and in its
// first minutes however it ended, unless it was picked up: otherwise asking and
// canceling in turn would send cards without end. Call it for a new request ID
// only, in the critical section that stores the record.
func AskRoom(own []R1, now Now) error {
	wall := now.norm().Wall
	var ends []time.Time
	for _, rec := range own {
		if end := askCountsUntil(rec); end.After(wall) {
			ends = append(ends, end)
		}
	}
	if len(ends) < maxAsks {
		return nil
	}
	slices.SortFunc(ends, time.Time.Compare)
	next := ends[len(ends)-maxAsks].Add(time.Minute - 1).Truncate(time.Minute)
	return &Refusal{RefusalRequestLimit, fmt.Sprintf(
		"%d of your requests are open, or were asked in the last %d minutes and not picked up. Ask again after %s UTC, or sooner if one of them is picked up.",
		len(ends), askIsFresh/time.Minute, next.Format("2006-01-02 15:04"))}
}

// askCountsUntil is when rec stops counting if nothing else happens to it.
func askCountsUntil(rec R1) time.Time {
	h := rec.Header
	if h.Coordinator != CoordinatorAgent || h.ClaimCount > 0 {
		return time.Time{}
	}
	end := h.CreatedAt.Add(askIsFresh)
	open := time.Time{}
	if h.Decision == nil {
		open = h.RequestExpiresAt
	} else if h.Mint == nil {
		open, _ = ClaimEnd(rec)
	}
	if open.After(end) {
		return open
	}
	return end
}

// CancelAsk takes an ask back for whoever holds its ticket: a waiting one is
// canceled, an approved one revoked. After the pickup the signer erases its copy,
// but the agent's can still run until AskState.Until.
type CancelAsk struct{ Token [32]byte }

// CanceledByAgent is the terminal reason and the display state of an ask that
// CancelAsk canceled.
const CanceledByAgent = "canceled_by_agent"

func (c *change) cancelAsk(a CancelAsk) Answer {
	h := &c.rec.Header
	if h.Coordinator != CoordinatorAgent || !holdsToken(*h, a.Token) {
		ans := c.noise(EventInvalidClaim, "", "", "token")
		ans.Code = CodeInvalidClaim
		return ans
	}
	if h.Decision == nil {
		c.decide(ApprovalCanceled, c.now.Wall, DecidedByRequester, CanceledByAgent)
		return Answer{}
	}
	return c.revoke(Revoke{By: DecidedByRequester})
}
