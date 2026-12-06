package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// commandFreeSSHError keeps only a class, a phase and a fixed detail of each
// ssh.Client error shape (A13b c8, D69); none of the raw text survives, and
// an unknown shape is indeterminate.
func TestCommandFreeSSHError_Classes(t *testing.T) {
	const wire = "SSHGATE_SIG:c2lnbmF0dXJl:cGF5bG9hZA cat /secret/path"
	for _, tc := range []struct {
		err          error
		class, phase string
	}{
		{fmt.Errorf("ssh: dial 10.0.0.1:22: %w", errors.New("connection refused")), "failed_not_started", "dial"},
		{fmt.Errorf("ssh: dial 10.0.0.1:22: %w", context.Canceled), "failed_not_started", "dial"},
		{fmt.Errorf("ssh: handshake: %w", errors.New("host key mismatch")), "failed_not_started", "handshake"},
		{fmt.Errorf("ssh: new session: %w", errors.New("open failed")), "failed_not_started", "new_session"},
		{fmt.Errorf("ssh: load key: %w", errors.New("key file /k does not exist")), "failed_not_started", "pre_dial"},
		{errors.New("ssh: KeyPath is empty"), "failed_not_started", "pre_dial"},
		{fmt.Errorf("ssh: run: %w", errors.New("ssh: command "+wire+" failed")), "failed_not_started", "start"},
		{fmt.Errorf("ssh: %w", context.DeadlineExceeded), "indeterminate", "wait"},
		{fmt.Errorf("ssh: run: %w", errors.New("EOF after "+wire)), "indeterminate", "wait"},
		{errors.New(wire + ": something new"), "indeterminate", "wait"},
	} {
		got := commandFreeSSHError(tc.err, wire)
		var phased *sshpkg.PhasedError
		if !errors.As(got, &phased) || phased.Class != tc.class || phased.Phase != tc.phase {
			t.Errorf("%q -> %v; want %s (%s)", tc.err, got, tc.class, tc.phase)
		}
		for _, raw := range []string{"SSHGATE_SIG:", "c2lnbmF0dXJl", "cGF5bG9hZA", "/secret/path", "10.0.0.1", "/k"} {
			if strings.Contains(got.Error(), raw) {
				t.Errorf("%q -> %q keeps %q", tc.err, got, raw)
			}
		}
	}
}
