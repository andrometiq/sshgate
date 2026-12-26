package lifecycle

import (
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// startAssistLocked is called only after a new Submit's confirmed commit.
// The engine owns the pools and cancels them at Close. A request that a grant
// covers gets the check of its instructions, or no call at all: the answer to a
// request that is approved already would reach nobody.
func (e *Engine) startAssistLocked(key string, rec ap.R1) (ap.R1, error) {
	if rec.Header.Assist != nil || rec.Payload == nil {
		return rec, nil
	}
	if rec.Header.Kind == ap.KindEnrollServers {
		return e.finishAssistLocked(key, assist.Snapshot{Reason: assist.ReasonEnrollment})
	}
	var input assist.Input
	var inputErr error
	pool := e.config.AssistPool
	switch {
	case rec.Header.GrantCheck != nil:
		pool = e.config.CheckPool
		if pool == nil || e.config.CheckInput == nil {
			return e.finishAssistLocked(key, assist.Snapshot{Reason: assist.ReasonFailed})
		}
		grant, err := e.load(checkedBy(rec.Header))
		if err != nil {
			return ap.R1{}, err
		}
		if grant == nil {
			return ap.R1{}, keyError()
		}
		// The instructions are those that a person approved, never the request's.
		input, inputErr = e.config.CheckInput(rec.Payload.Plan, instructionsOf(&ap.GrantRef{Record: *grant}))
	case pool == nil:
		return rec, nil
	case rec.Header.Decision != nil:
		return e.finishAssistLocked(key, assist.Snapshot{Reason: assist.ReasonGrant})
	default:
		input, inputErr = e.config.AssistInputBuilder.BuildAssistInput(rec.Payload.Plan)
	}
	assessor := e.config.Assessor
	if inputErr != nil {
		assessor = nil
		input = assist.Input{}
	}
	result := pool.TrySubmit(e.effectContext, assessor, input, rec.Header.AssistDeadline, func(snapshot assist.Snapshot) {
		if snapshot.Reason == assist.ReasonFailed {
			if inputErr != nil {
				snapshot.Reason = assist.ReasonRedaction
			} else if assessor == nil {
				snapshot.Reason = assist.ReasonNoProvider
			}
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.availabilityLocked() != nil {
			return
		}
		if _, err := e.finishAssistLocked(key, snapshot); err != nil {
			// Storage errors belong to the owner, never to the advisory result.
			select {
			case e.effectErrors <- err:
			default:
			}
		}
	})
	if result == assist.Full {
		return e.finishAssistLocked(key, assist.Snapshot{Reason: assist.ReasonBusy})
	}
	return rec, nil
}

func (e *Engine) finishAssistLocked(key string, snapshot assist.Snapshot) (ap.R1, error) {
	rec, err := e.load(key)
	if err != nil {
		return ap.R1{}, err
	}
	if rec == nil {
		return ap.R1{}, nil
	}
	now, in := e.now(), ap.Inputs{}
	if check := rec.Header.GrantCheck; check != nil && check.State == ap.GrantCheckOpen {
		// An answer can clear the request only for the grant as it is now. If the
		// list can't be read, nobody knows, and the request goes to a person.
		if in.Grant, err = e.grantNowLocked(checkedBy(rec.Header), now); err != nil {
			if err := e.availabilityLocked(); err != nil {
				return ap.R1{}, err
			}
			in.Grant.Live = false
		}
	}
	after, answer, err := e.commitLocked(key, rec, ap.AssistDone{Result: snapshot.Result, Unavailable: snapshot.Reason}, now, in)
	if err != nil {
		return ap.R1{}, err
	}
	return after, answerError(answer)
}
