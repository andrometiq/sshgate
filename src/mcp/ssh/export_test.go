package ssh

import "github.com/karthikeyan5/sshgate/internal/elapsed"

// SetLeaseClock replaces the clock of the leases until undo.
func SetLeaseClock(clock elapsed.Clock) (undo func()) {
	old := leaseClock
	leaseClock = clock
	return func() { leaseClock = old }
}
