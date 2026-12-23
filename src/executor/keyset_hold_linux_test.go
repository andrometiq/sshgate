//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// The executor never sends a key set change. It takes no such command. For a
// record that holds one anyway, the step is held, its line is no signature, and
// the job is refused before anything is dispatched.
func TestExecutorHoldsKeysetStep(t *testing.T) {
	t.Parallel()
	public := func(n byte) ed25519.PublicKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)).Public().(ed25519.PublicKey)
	}
	command := ap.KeysetChange{From: []ed25519.PublicKey{public(1)}, To: []ed25519.PublicKey{public(1), public(2)}}.String()
	line := "SSHGATE_KEYSET cGF5bG9hZA 0123456789abcdef:" + strings.Repeat("A", 86)

	s, _, _, request := commandFixture(t)
	for i, refused := range []string{command, line} {
		request.Input.RequestID, request.Input.Command = submitRequest(t, 2+i).Input.RequestID, refused
		view, err := s.Submit(request)
		if code := (*ap.CodeError)(nil); !errors.As(err, &code) || code.Code != ap.CodeReservedVerb {
			t.Errorf("%q: %+v, %v; want reserved_verb", refused, view, err)
		}
	}

	s, store, signer, request := commandFixture(t)
	job := store.jobs[request.Input.RequestID]
	step := &job.Draft.CommandJob.Steps[0]
	step.Route, step.ExactCommand = ap.RouteSignedAdmin, command
	store.jobs[job.RequestID] = job
	if !holdStepWithoutDispatch(*step) || !holdWithoutDispatch(job, 1) || !holdClaimWithoutDispatch(job) {
		t.Error("a key set step is not held")
	}
	claim := commandClaim(t, job)
	claim.Signatures = []string{line}
	actor := &commandActor{service: s, id: job.RequestID, signatures: map[int]string{}}
	if actor.acceptSignatures(job, claim, &ap.SignerAnswer{}) || len(actor.signatures) != 0 {
		t.Error("the executor accepts a key set line")
	}
	var dispatched atomic.Int32
	if err := s.StartCommandJobs(signer, commandSSHFunc(func(context.Context, string, func() error, io.Writer, io.Writer) (int, error) {
		dispatched.Add(1)
		return 0, nil
	})); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-s.fatal: // the record's own validation refuses its first commit
		if !strings.Contains(err.Error(), "job transition refused") {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the record was not refused")
	}
	if dispatched.Load() != 0 {
		t.Errorf("%d dispatches", dispatched.Load())
	}
}
