package lifecycle

import (
	"errors"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

func unavailable() error { return &ap.CodeError{Code: ap.CodeLifecycleUnavailable} }

// stop establishes the commit cut before canceling any owned effect.
func (e *Engine) stop() {
	e.mu.Lock()
	e.published.mu.Lock()
	e.published.stopping = true
	e.published.mu.Unlock()
	e.cancelEffects()
	e.mu.Unlock()
}

func (e *Engine) closePools() {
	for _, pool := range []*assist.Pool{e.config.AssistPool, e.config.CheckPool} {
		if pool != nil {
			pool.Close()
		}
	}
}

// Close stops admission and joins all engine work. The two configured pools
// belong to this engine. Close must not be called by an engine adapter.
func (e *Engine) Close() error {
	e.stop()
	e.mu.Lock()
	done := e.runDone
	e.mu.Unlock()
	e.closePools()
	if done != nil {
		<-done
	}
	e.waitJoined.Wait()
	return nil
}

// Availability reports the permanent stop cause for this generation.
func (e *Engine) Availability() error {
	e.published.mu.RLock()
	defer e.published.mu.RUnlock()
	return e.published.availabilityLocked()
}

func (e *Engine) checkAvailable() error { return e.Availability() }

func (e *Engine) availabilityLocked() error { return e.Availability() }

func (e *Engine) storageErrorLocked(err error) error {
	var coded *ap.CodeError
	if errors.As(err, &coded) && coded.Code == ap.CodeStorageUncertain {
		e.published.mu.Lock()
		e.published.poisonLocked(err)
		e.published.mu.Unlock()
		e.cancelEffects()
	}
	return err
}
