package tools

import (
	"context"
	"testing"
)

// TestProbeRunningRev pins the best-effort SSHGATE_VERSION parse.
func TestProbeRunningRev(t *testing.T) {
	t.Parallel()
	t.Run("parses rev= from a version line", func(t *testing.T) {
		ssh := &internalProbeSSH{out: []byte("SSHGATE_VERSION rev=abc1234\n"), exit: 0}
		if got := probeRunningRev(context.TODO(), ssh, "h", "u", 22); got != "abc1234" {
			t.Errorf("runningRev = %q; want abc1234", got)
		}
	})
	t.Run("old gate exit 77 → unknown", func(t *testing.T) {
		ssh := &internalProbeSSH{out: []byte("write refused\n"), exit: 77}
		if got := probeRunningRev(context.TODO(), ssh, "h", "u", 22); got != "unknown" {
			t.Errorf("runningRev = %q; want unknown on a non-zero exit", got)
		}
	})
	t.Run("no rev= token → unknown", func(t *testing.T) {
		ssh := &internalProbeSSH{out: []byte("garbage\n"), exit: 0}
		if got := probeRunningRev(context.TODO(), ssh, "h", "u", 22); got != "unknown" {
			t.Errorf("runningRev = %q; want unknown", got)
		}
	})
}

// internalProbeSSH is a minimal SSHRunner for the in-package helper tests.
type internalProbeSSH struct {
	out  []byte
	exit int
	err  error
}

func (f *internalProbeSSH) Run(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
	return f.out, nil, f.exit, f.err
}
