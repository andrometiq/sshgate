package lifecycle

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"slices"
	"time"

	"github.com/karthikeyan5/sshgate/internal/faultpoint"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
)

// Each actor owns its raw edit challenge and retry timer. The engine mutex
// serializes nudges and commits; transport calls never hold it.
type notifyActor struct {
	engine  *Engine
	key     string
	nudge   chan struct{}
	edit    Notification
	delay   time.Duration
	changed chan struct{}
}

func (e *Engine) nudgeNotifyLocked(key string) {
	if actor := e.notifyActors[key]; actor != nil && actor.changed != nil {
		close(actor.changed)
		actor.changed = nil
	}

	if e.availabilityLocked() != nil || e.config.Notifier == nil || e.notifyContext == nil || e.notifyContext.Err() != nil {
		return
	}
	a := e.notifyActors[key]
	if a == nil {
		if e.projections.work[key].Notify.Kind == ap.NotifyNone {
			return
		}
		a = &notifyActor{engine: e, key: key, nudge: make(chan struct{}, 1)}
		e.notifyActors[key] = a
		e.startNotifyLocked(a)
	}
	select {
	case a.nudge <- struct{}{}:
	default:
	}
}

func (e *Engine) startNotifyLocked(a *notifyActor) {
	e.notifyJoined.Add(1)
	ctx := e.notifyContext
	go func() {
		defer e.notifyJoined.Done()
		if err := a.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			select {
			case e.effectErrors <- err:
			default:
			}
		}
	}()
}

func (a *notifyActor) read(ctx context.Context) (*ap.R1, ap.NotifyStep, error) {
	e := a.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return nil, ap.NotifyStep{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, ap.NotifyStep{}, err
	}
	rec, err := e.load(a.key)
	if err != nil || rec == nil {
		return rec, ap.NotifyStep{}, err
	}
	now := e.now()
	if ap.Next(*rec, now, e.epoch, e.config.Settings, e.projections.grants[a.key] != nil).Clock {
		after, answer, err := e.commitLocked(a.key, rec, ap.Tick{}, now, ap.Inputs{})
		if err != nil {
			return nil, ap.NotifyStep{}, err
		}
		if err := answerError(answer); err != nil {
			return nil, ap.NotifyStep{}, err
		}
		rec = &after
	}
	return rec, ap.NotifyNext(*rec, now, e.epoch, e.config.Settings), nil
}

func (a *notifyActor) commit(ctx context.Context, cmd ap.Command) (ap.R1, ap.Answer, error) {
	e := a.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return ap.R1{}, ap.Answer{}, err
	}
	if err := ctx.Err(); err != nil {
		return ap.R1{}, ap.Answer{}, err
	}
	rec, err := e.load(a.key)
	if err != nil {
		return ap.R1{}, ap.Answer{}, err
	}
	if rec == nil {
		if _, exists := e.projections.records[a.key]; !exists {
			return ap.R1{}, ap.Answer{Reason: "reclaimed"}, nil
		}
		return ap.R1{}, ap.Answer{}, keyError()
	}
	after, answer, err := e.commitLocked(a.key, rec, cmd, e.now(), ap.Inputs{})
	if err == nil {
		err = answerError(answer)
	}
	return after, answer, err
}

func notification(rec ap.R1) Notification {
	n := Notification{
		Snapshot:      rec.Payload.ReviewSnapshot,
		Assist:        rec.Payload.AssistResult,
		AssistState:   ap.AssistPreparing,
		PickupSeconds: rec.Header.PickupSeconds,
		PickupText:    approvalreview.AskPickup(rec.Header),
	}
	capSec := 0
	if rec.Header.Decision != nil {
		capSec = rec.Header.Decision.ValidityCapSeconds
	}
	for _, ttl := range rec.Header.StepTTLs {
		eff := ap.EffectiveTTL(ttl, capSec)
		if eff > 0 && (n.MinEffTTL == 0 || eff < n.MinEffTTL) {
			n.MinEffTTL = eff
		}
	}
	gen := rec.Header.RenotifyGen
	if slot := rec.Header.Assist; slot != nil {
		n.AssistState, n.AssistReason, n.Revision = slot.State, slot.Reason, 1
	}
	if bursts := rec.Payload.Bursts; len(bursts) != 0 {
		n.PartMessageIDs = bursts[len(bursts)-1].PartMsgIDs
		gen = bursts[len(bursts)-1].Gen
	}
	n.Handle = ap.CardHandleFor(ap.RecordKey(rec.Header.Principal, rec.Header.RequestID), gen)
	n.PartsHandle = n.Handle
	return n
}

// notificationLocked adds to notification(rec) what the card says about the grant
// that covers rec, or that rec would replace.
func (e *Engine) notificationLocked(rec ap.R1) (Notification, error) {
	n, h := notification(rec), rec.Header
	key := checkedBy(h)
	if h.Kind == ap.KindStandingGrant {
		key = e.projections.newest[grantOwner{h.Principal, h.GrantAlias}]
	}
	if key == "" || key == ap.RecordKey(h.Principal, h.RequestID) {
		return n, nil
	}
	var grant ap.GrantRef
	if _, known := e.projections.records[key]; known {
		stored, err := e.load(key)
		if err != nil {
			return Notification{}, err
		}
		if stored == nil {
			return Notification{}, keyError()
		}
		grant = ap.GrantRef{Record: *stored, Live: e.projections.grants[key] != nil}
	}
	if h.Kind == ap.KindStandingGrant {
		n.ReplacesChecked = grant.Live && instructionsOf(&grant) != ""
		return n, nil
	}
	n.Check = &approvalreview.Check{State: h.GrantCheck.State, Number: h.GrantCheck.Number, Instructions: instructionsOf(&grant)}
	if grant.Live {
		n.Check.GrantExpiresAt = ap.GrantExpiresAt(grant.Record.Header)
	}
	return n, nil
}

func (a *notifyActor) run(ctx context.Context) error {
	var timer *time.Timer
	var retry <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		rec, step, err := a.read(ctx)
		if err != nil {
			return err
		}
		if step.Kind != ap.NotifyEditRetry || step.Handle != a.edit.Handle {
			if timer != nil {
				timer.Stop()
			}
			retry, a.delay = nil, 0
		}
		switch step.Kind {
		case ap.NotifyBurst, ap.NotifyCard:
			if err := a.engine.checkAvailable(); err != nil {
				return err
			}
			if err := a.engine.config.Notifier.Burst(ctx, func(session BurstSession) error {
				return a.burst(ctx, session)
			}); err != nil {
				return err
			}
		case ap.NotifyEdit, ap.NotifyEditRetry:
			if step.Kind == ap.NotifyEditRetry && retry != nil {
				break
			}
			if step.Kind == ap.NotifyEdit {
				rec, n, ok, err := a.startCard(ctx, true)
				if err != nil {
					return err
				}
				if !ok {
					if err := a.limitReached(ctx, rec); err != nil {
						return err
					}
					continue
				}
				a.edit = n
			}
			_, next, err := a.read(ctx)
			if err != nil {
				return err
			}
			if next.Kind != ap.NotifyEditRetry {
				continue
			}
			if a.edit.Challenge == "" || next.Handle != a.edit.Handle {
				return errors.New("lifecycle: missing edit challenge")
			}
			if err := a.engine.checkAvailable(); err != nil {
				return err
			}
			faultpoint.Exit("notify.before-edit")
			outcome, _ := a.engine.config.Notifier.EditCard(ctx, next.MsgID, a.edit)
			if err := a.engine.checkAvailable(); err != nil {
				return err
			}
			if outcome == EditPossible {
				if a.delay == 0 {
					a.delay = time.Second
				} else {
					a.delay = min(a.delay*2, 30*time.Second)
				}
				timer = newEditRetryTimer(a.delay)
				retry = timer.C
			} else {
				if _, _, err := a.commit(ctx, ap.EditDone{Handle: a.edit.Handle, Failed: outcome != EditConfirmed}); err != nil {
					return err
				}
			}
		case ap.NotifyStatus:
			if err := a.engine.checkAvailable(); err != nil {
				return err
			}
			display := StatusDisplay{State: step.State, Label: statusLabel(step.State), Text: approvalreview.AskOutcome(*rec, a.engine.now())}
			if step.State == string(ap.ExecutionNotExecutable) {
				display.Reason = rec.Header.Mint.Reason
			}
			_ = a.engine.config.Notifier.EditStatus(ctx, step.MsgID, display)
			if _, _, err := a.commit(ctx, ap.StatusEdited{State: step.State}); err != nil {
				return err
			}
		}
		if step.Kind == ap.NotifyNone || retry != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-a.nudge:
			case <-retry:
				retry = nil
			}
		}
	}
}

// The timer wakes the actor only; its timestamp is never a lifecycle fact.
func newEditRetryTimer(delay time.Duration) *time.Timer { return time.NewTimer(delay) }

func (a *notifyActor) startCard(ctx context.Context, edit bool) (ap.R1, Notification, bool, error) {
	challenge, err := ap.NewChallenge(rand.Reader)
	if err != nil {
		return ap.R1{}, Notification{}, false, err
	}
	e := a.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return ap.R1{}, Notification{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return ap.R1{}, Notification{}, false, err
	}
	before, err := e.load(a.key)
	if err != nil {
		return ap.R1{}, Notification{}, false, err
	}
	if before == nil {
		if _, exists := e.projections.records[a.key]; exists {
			return ap.R1{}, Notification{}, false, keyError()
		}
		return ap.R1{}, Notification{}, false, nil
	}
	handle := ""
	if !edit && before.Payload != nil {
		derived := ap.CardHandleFor(a.key, before.Header.RenotifyGen)
		used := false
		for _, entry := range before.Payload.CardEntries {
			if entry.Handle == derived {
				used = true
				break
			}
		}
		if !used {
			handle = derived
		}
	}
	if handle == "" {
		handle, err = ap.NewCardHandle(rand.Reader)
		if err != nil {
			return ap.R1{}, Notification{}, false, err
		}
	}
	var cmd ap.Command = ap.CardStart{Handle: handle, ChalHash: ap.ChallengeHash(challenge)}
	if edit {
		cmd = ap.EditStart{Handle: handle, ChalHash: ap.ChallengeHash(challenge)}
	}
	rec, answer, err := e.commitLocked(a.key, before, cmd, e.now(), ap.Inputs{})
	if err == nil {
		err = answerError(answer)
	}
	if err != nil || answer.Reason != "" {
		return rec, Notification{}, false, err
	}
	n, err := e.notificationLocked(rec)
	if err != nil {
		return ap.R1{}, Notification{}, false, err
	}
	n.Handle, n.Challenge = handle, challenge
	return rec, n, true, nil
}

func (a *notifyActor) burst(ctx context.Context, session BurstSession) error {
	for {
		rec, step, err := a.read(ctx)
		if err != nil {
			return err
		}
		switch step.Kind {
		case ap.NotifyBurst:
			faultpoint.Exit("notify.before-burst")
			_, answer, err := a.commit(ctx, ap.BurstStart{})
			if err != nil {
				return err
			}
			if answer.Reason != "" {
				continue
			}
			rec, _, err = a.read(ctx)
			if err != nil {
				return err
			}
			if rec == nil || rec.Payload == nil || rec.Header.Decision != nil {
				return nil
			}
			if err := a.engine.checkAvailable(); err != nil {
				return err
			}
			a.engine.mu.Lock()
			n, err := a.engine.notificationLocked(*rec)
			a.engine.mu.Unlock()
			if err != nil {
				return err
			}
			ids, sendErr := session.SendParts(ctx, n)
			if _, _, err := a.commit(ctx, ap.BurstDone{PartMsgIDs: ids, Failed: sendErr != nil}); err != nil {
				return err
			}
			if sendErr != nil {
				return a.incomplete(ctx, ids)
			}
		case ap.NotifyCard:
			started, n, ok, err := a.startCard(ctx, false)
			if err != nil {
				return err
			}
			if !ok {
				if err := a.limitReached(ctx, started); err != nil {
					return err
				}
				continue
			}
			rec, _, err = a.read(ctx)
			if err != nil {
				return err
			}
			if rec == nil || rec.Payload == nil || rec.Header.Decision != nil {
				return nil
			}
			if err := a.engine.checkAvailable(); err != nil {
				return err
			}
			id, sendErr := session.SendCard(ctx, n)
			if id <= 0 && sendErr == nil {
				sendErr = errors.New("lifecycle: invalid card message ID")
			}
			if _, _, err := a.commit(ctx, ap.CardDone{Handle: n.Handle, MsgID: id, Failed: sendErr != nil}); err != nil {
				return err
			}
			if sendErr != nil {
				return a.incomplete(ctx, n.PartMessageIDs)
			}
			return nil
		default:
			return nil
		}
	}
}

// limitReached marks the latest review parts and every delivered card
// INCOMPLETE once the card-entry limit has ended the request.
func (a *notifyActor) limitReached(ctx context.Context, rec ap.R1) error {
	d := rec.Header.Decision
	if rec.Payload == nil || d == nil || d.TerminalReason != ap.ReasonNotificationLimit {
		return nil
	}
	var ids []int64
	if bursts := rec.Payload.Bursts; len(bursts) != 0 {
		ids = append(ids, bursts[len(bursts)-1].PartMsgIDs...)
	}
	for _, entry := range rec.Payload.CardEntries {
		if entry.MsgID != nil && !slices.Contains(ids, *entry.MsgID) {
			ids = append(ids, *entry.MsgID)
		}
	}
	return a.incomplete(ctx, ids)
}

func (a *notifyActor) incomplete(ctx context.Context, ids []int64) error {
	for _, id := range ids {
		if _, _, err := a.read(ctx); err != nil {
			return err
		}
		if err := a.engine.checkAvailable(); err != nil {
			return err
		}
		_ = a.engine.config.Notifier.MarkIncomplete(ctx, id)
	}
	return ctx.Err()
}

// CallbackReadiness observes a committed in-flight entry. The transport still
// checks destination binding and sends every released tap through Vote.
func (e *Engine) CallbackReadiness(handle, challenge string) (CallbackReadiness, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return CallbackReadiness{}, err
	}
	state := CallbackReadiness{Closed: e.effectContext.Done()}
	key, err := e.projections.cards.resolve(handle)
	if err != nil {
		return state, err
	}
	rec, err := e.load(key)
	if err != nil {
		return state, err
	}
	if rec == nil || rec.Payload == nil {
		return state, nil
	}
	state.Kind = rec.Header.Kind

	for i := len(rec.Payload.CardEntries) - 1; i >= 0; i-- {
		entry := rec.Payload.CardEntries[i]
		if entry.Retired {
			continue
		}
		if entry.Handle != handle ||
			subtle.ConstantTimeCompare([]byte(ap.ChallengeHash(challenge)), []byte(entry.ChalHash)) != 1 {
			return state, nil
		}
		delivered := entry.MsgID != nil && (entry.Outcome == ap.OutcomeSent || entry.Kind == ap.CardEdit && entry.Confirmed)
		if delivered {
			state.MessageID = *entry.MsgID
		}
		if rec.Header.Decision != nil {
			if delivered {
				state.Decision = decisionText(rec.Header)
			}
			return state, nil
		}
		if entry.Epoch != e.epoch {
			return state, nil
		}
		pending := entry.Outcome == ""
		if entry.Kind == ap.CardEdit {
			pending = !entry.Confirmed
		}
		if pending {
			actor := e.notifyActors[key]
			if actor == nil {
				return state, nil
			}
			if actor.changed == nil {
				actor.changed = make(chan struct{})
			}
			state.Pending, state.Changed = true, actor.changed
		}
		return state, nil
	}
	return state, nil
}

// decisionText is what another tap on a decided card is told. An approved
// enrollment is not on the list before its outcome says so, and an operator who
// reads "approved" would rely on it.
func decisionText(h ap.R1Header) string {
	switch {
	case unsettled(h):
		return DecisionNoOutcome
	case h.Enrollment != nil && h.Enrollment.State != ap.EnrollApplied:
		return DecisionNotApplied
	}
	return string(h.Decision.Status)
}

// Texts of a decision on an enrollment that did not change the list, or not yet
// as far as this signer knows.
const (
	DecisionNotApplied = "approved, not applied"
	DecisionNoOutcome  = "approved, outcome not known yet"
)

// statusLabel is E49's label for a display state (ap.DisplayState): executing
// and the six final classes come from the executor, expired_unclaimed,
// not_executable and unreported from the signer. Approval terminals and the
// outcomes of an enrollment have none: the signer decided or did it itself.
func statusLabel(state string) string {
	switch {
	case state == string(ap.ExecutionExecuting) || ap.JobClass(state).Valid():
		return LabelClientReported
	case state == string(ap.ExecutionExpiredUnclaimed) || state == string(ap.ExecutionNotExecutable) || state == string(ap.ExecutionUnreported):
		return LabelSignerDerived
	}
	return ""
}
