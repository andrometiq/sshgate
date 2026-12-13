package lifecycle

import (
	"context"
	"errors"
	"slices"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Run drives the due index, outbox flusher and per-record notifier actors.
// Cancellation or a storage failure permanently stops this instance and joins
// its v2 effects. Recovery requires a new Engine over the store. Keep routing
// legacy requests to the shared LegacyService until service shutdown.
func (e *Engine) Run(ctx context.Context) (result error) {
	e.mu.Lock()
	if err := e.availabilityLocked(); err != nil {
		e.mu.Unlock()
		e.Close()
		return err
	}
	if e.running {
		e.mu.Unlock()
		return errors.New("lifecycle: Run already active")
	}
	caller := ctx
	ctx = e.effectContext
	e.runDone = make(chan struct{})
	e.running = true
	e.notifyContext = ctx
	if e.notifyActors == nil {
		e.notifyActors = make(map[string]*notifyActor)
	}
	for _, actor := range e.notifyActors {
		e.startNotifyLocked(actor)
	}
	for key := range e.projections.work {
		e.nudgeNotifyLocked(key)
	}
	e.mu.Unlock()
	flushed := make(chan error, 1)
	joined := make(chan struct{})
	go func() { defer close(joined); flushed <- e.runFlusher(ctx) }()
	defer func() {
		e.stop()
		<-joined
		e.mu.Lock()
		e.notifyContext = nil
		e.mu.Unlock()
		e.notifyJoined.Wait()
		if e.config.AssistPool != nil {
			e.config.AssistPool.Close()
		}
		e.waitJoined.Wait()
		e.mu.Lock()
		e.published.mu.RLock()
		if e.published.stopCause != nil {
			result = e.published.stopCause
		}
		e.published.mu.RUnlock()
		e.running = false
		close(e.runDone)
		e.mu.Unlock()
	}()
	ticker := newReconcileTicker()
	defer ticker.Stop()
	for {
		select {
		case err := <-e.effectErrors:
			return err
		case err := <-flushed:
			return err
		case <-caller.Done():
			return caller.Err()
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := e.Reconcile(); err != nil {
				return err
			}
		}
	}
}

// Reconcile advances due records using one injected clock reading. Outbox
// retries are independent: an unaudited event never makes a record due.
func (e *Engine) Reconcile() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.availabilityLocked(); err != nil {
		return err
	}
	now := e.now()
	e.observeWallStepLocked(now)
	e.expireGrantsLocked(now)
	for _, key := range e.dueKeys(now) {
		if err := e.reconcileLocked(key, now); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) dueKeys(now ap.Now) []string {
	keys := make([]string, 0)
	for key, due := range e.projections.due {
		if !now.Wall.Before(due) {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		if order := e.projections.due[a].Compare(e.projections.due[b]); order != 0 {
			return order
		}
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	})
	return keys
}

func (e *Engine) reconcileLocked(key string, now ap.Now) error {
	rec, err := e.load(key)
	if err != nil {
		return err
	}
	if rec == nil {
		return keyError()
	}
	work := ap.Next(*rec, now, e.epoch, e.config.Settings, e.projections.grants[key] != nil)
	if work.Clock {
		after, answer, err := e.commitLocked(key, rec, ap.Tick{}, now, ap.Inputs{})
		if err != nil {
			return err
		}
		if err := answerError(answer); err != nil {
			return err
		}
		rec = &after
	}
	work = ap.Next(*rec, now, e.epoch, e.config.Settings, e.projections.grants[key] != nil)
	if work.Delete {
		_, answer, err := e.commitLocked(key, rec, ap.Delete{}, now, ap.Inputs{})
		if err != nil {
			return err
		}
		if err := answerError(answer); err != nil {
			return err
		}
		if answer.Removed {
			return nil
		}
	}
	if work.Shed {
		after, answer, err := e.commitLocked(key, rec, ap.ShedRecord{}, now, ap.Inputs{})
		if err != nil {
			return err
		}
		if err := answerError(answer); err != nil {
			return err
		}
		rec = &after
	}
	// A report horizon can pass without a commit; it must still leave the index.
	e.projections.schedule(key, *rec, now, e.epoch, e.config.Settings)
	e.nudgeNotifyLocked(key)
	return nil
}

// This timer only wakes the runner; its timestamps never enter lifecycle state.
func newReconcileTicker() *time.Ticker { return time.NewTicker(time.Second) }
