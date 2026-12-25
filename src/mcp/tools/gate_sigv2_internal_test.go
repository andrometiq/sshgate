package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// The check before Submit may fail to reach the gate. A later network read
// must then ask for itself, not find the failure remembered as "unsupported".
func TestFailedGateCheckIsNotRememberedForNetworkReads(t *testing.T) {
	t.Parallel()
	ssh := &capSSH{err: errors.New("transport")}
	r := &Runner{SSH: ssh}
	if denial, err := r.requireSigV2(context.Background(), "a", capEntry); denial != nil || err != nil {
		t.Fatalf("an unreachable gate refused the request: %+v, %v", denial, err)
	}
	ssh.out, ssh.err = capReply, nil
	if got := r.fetchCap(context.Background(), "a", capEntry); got == nil || !got.NetGrants || ssh.calls != 2 {
		t.Fatalf("routing %+v after %d probes; want the gate's own answer from a second probe", got, ssh.calls)
	}
	// Nor does a failure replace an answer the gate gave.
	ssh.err = errors.New("transport")
	if denial, err := r.requireSigV2(context.Background(), "a", capEntry); denial != nil || err != nil {
		t.Fatalf("an unreachable gate refused the request: %+v, %v", denial, err)
	}
	if got := r.fetchCap(context.Background(), "a", capEntry); got == nil || !got.NetGrants || ssh.calls != 3 {
		t.Fatalf("routing %+v after %d probes; want the remembered answer", got, ssh.calls)
	}
}

// The changed key would stop the command after the approval, so nobody is asked.
func TestChangedHostKeyEndsARequestBeforeTheApproval(t *testing.T) {
	t.Parallel()
	r := &Runner{SSH: &capSSH{err: fmt.Errorf("ssh: dial: %w", sshpkg.ErrHostKeyChanged)}}
	_, err := r.requireSigV2(context.Background(), "a", capEntry)
	if err == nil || !strings.Contains(err.Error(), "nothing was submitted for approval") || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("err = %v; want the host key refusal", err)
	}
}
