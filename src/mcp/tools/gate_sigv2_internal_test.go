package tools

import (
	"context"
	"errors"
	"testing"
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
