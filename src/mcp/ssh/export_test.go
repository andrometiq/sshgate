package ssh

import (
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
)

// SetLeaseClock replaces the clock of the leases until undo.
func SetLeaseClock(clock elapsed.Clock) (undo func()) {
	old := leaseClock
	leaseClock = clock
	return func() { leaseClock = old }
}

// SetStatusWait replaces the time that the gate has for its answer until undo.
func SetStatusWait(wait time.Duration) (undo func()) {
	old := statusWait
	statusWait = wait
	return func() { statusWait = old }
}
