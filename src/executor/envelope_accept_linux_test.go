//go:build linux

package executor

import (
	"context"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The executor accepts exactly the envelope version and context its job's
// draft asks for (GNK-2): v2 with the command's context for a pickup record,
// v1 for a legacy record and for every admin verb.
func TestExecutorAcceptsExactlyTheEnvelopeItAskedFor(t *testing.T) {
	t.Parallel()
	const (
		update = "SSHGATE_UPDATE 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		kid    = "0123456789abcdef"
	)
	asV2 := func(ctx, kid string) func(*sigwire.SigPayload) {
		return func(p *sigwire.SigPayload) { p.V, p.Ctx, p.Kid = 2, ctx, kid }
	}
	v1 := func(*sigwire.SigPayload) {}
	s, store, _, request := commandFixture(t)
	fixture := store.jobs[request.Input.RequestID]
	for _, tc := range []struct {
		name   string
		update bool
		pickup bool
		edit   func(*sigwire.SigPayload)
		accept bool
		mutant string // the MUTATION-EFFECT marker of a wrong acceptance
	}{
		{"pickup command, v2 exec", false, true, asV2("exec", kid), true, ""},
		{"legacy command, v1", false, false, v1, true, ""},
		{"update, v1", true, true, v1, true, ""},
		{"pickup command, v1", false, true, v1, false, "executor-v1-accepted-for-pickup"},
		{"legacy command, v2", false, false, asV2("exec", kid), false, "executor-v2-accepted-for-legacy"},
		{"update, v2 admin", true, true, asV2("admin", kid), false, "executor-v2-accepted-for-update"},
		{"pickup command, xfer context", false, true, asV2("xfer", kid), false, "executor-wrong-context-accepted"},
		{"pickup command, admin context", false, true, asV2("admin", kid), false, "executor-wrong-context-accepted"},
		{"pickup command, unknown context", false, true, asV2("other", kid), false, "executor-unknown-context-accepted"},
		{"pickup command, short kid", false, true, asV2("exec", "0123"), false, "executor-malformed-kid-accepted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, steps := fixture, slices.Clone(fixture.Draft.CommandJob.Steps)
			command := *fixture.Draft.CommandJob
			command.Steps, job.Draft.CommandJob, job.Draft.MintAtPickup = steps, &command, tc.pickup
			if tc.update {
				steps[0].Route, steps[0].ExactCommand = ap.RouteSignedAdmin, update
			}
			payload := sigwire.SigPayload{Cmd: steps[0].ExactCommand, Host: steps[0].Target.TrustedHostFingerprint, TS: st.T0.Unix(),
				Exp: st.T0.Unix() + int64(steps[0].SignatureTTLSeconds), Nonce: "envelope-nonce-0123456"}
			tc.edit(&payload)
			if payload.V == 2 {
				payload.User = steps[0].Target.ResolvedUser
			}
			wire, err := sigwire.EncodeSigned(make([]byte, 64), payload)
			if err != nil {
				t.Fatal(err)
			}
			at := st.T0
			claim := approvalwire.ClaimAnswer{Status: ap.ClaimSignatures, DecidedAt: &at, Signatures: []string{wire}}
			if tc.pickup {
				claim.SignedAt = &at
			}
			actor := &commandActor{service: s, id: job.RequestID, signatures: map[int]string{}}
			var answer ap.SignerAnswer
			accepted := actor.acceptSignatures(job, claim, &answer)
			if accepted && !tc.accept {
				t.Fatalf("MUTATION-EFFECT %s\naccepted %+v (pickup %v)", tc.mutant, payload, tc.pickup)
			}
			if accepted != tc.accept || accepted && actor.signatures[1] != wire {
				t.Fatalf("acceptSignatures = %v, signatures %v; want %v", accepted, actor.signatures, tc.accept)
			}
		})
	}
}

// An envelope for another account of the same host, or for none, is refused.
func TestClientRefusesAnotherAccount(t *testing.T) {
	t.Parallel()
	s, store, _, request := commandFixture(t)
	job := store.jobs[request.Input.RequestID]
	route := job.Draft.CommandJob.Steps[0].Target.ResolvedUser
	for user, accept := range map[string]bool{route: true, "root": false, strings.ToUpper(route): false, "": false} {
		claim := commandClaim(t, job)
		_, payload, err := sigwire.DecodeSigned(claim.Signatures[0])
		if err != nil {
			t.Fatal(err)
		}
		if payload.V != sigwire.EnvelopeV2 {
			t.Fatalf("the fixture's envelope is not v2: %+v", payload)
		}
		payload.User = user
		if claim.Signatures[0], err = sigwire.EncodeSigned(make([]byte, 64), payload); err != nil {
			t.Fatal(err)
		}
		actor := &commandActor{service: s, id: job.RequestID, signatures: map[int]string{}}
		var answer ap.SignerAnswer
		if got := actor.acceptSignatures(job, claim, &answer); got != accept {
			t.Errorf("acceptSignatures = %v for account %q on a route to %q, want %v", got, user, route, accept)
		}
	}
}

// A mislabelled envelope ends the job before any dispatch.
func TestExecutorJobWithAMislabelledEnvelopeDispatchesNothing(t *testing.T) {
	t.Parallel()
	s, store, signer, request := commandFixture(t)
	job := store.jobs[request.Input.RequestID]
	signer.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
		answer := commandClaim(t, job)
		_, payload, err := sigwire.DecodeSigned(answer.Signatures[0])
		if err != nil {
			return answer, err
		}
		payload.Ctx = "xfer"
		answer.Signatures[0], err = sigwire.EncodeSigned(make([]byte, 64), payload)
		return answer, err
	}
	var calls atomic.Int32
	if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
		calls.Add(1)
		return successfulSSH(c, w, g, out, errw)
	})); err != nil {
		t.Fatal(err)
	}
	final := waitCommand(t, s, job.RequestID, commandFinal)
	if calls.Load() != 0 || final.Outcome == nil || final.Outcome.Code != ap.CodeSignerIncompatible {
		t.Fatalf("%d dispatches, outcome %+v; want none, signer_incompatible", calls.Load(), final.Outcome)
	}
}

// A job step the gate refuses as a reuse is stored and reported as may have
// run, once, and ends the job: no later step runs and nothing is sent again.
func TestExecutorJobWithAReusedSignatureIsIndeterminate(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"replay":     "gate: signature already used\n",
		"boot floor": "gate: signature predates a ledger reset (boot) at 2026-12-22T10:00:00Z; wait until the host has been up 30 s, then resubmit\n",
	} {
		t.Run(name, func(t *testing.T) {
			s, store, signer, request := commandFixture(t, "cat /tmp/a", "touch /tmp/a", "touch /tmp/b")
			job := store.jobs[request.Input.RequestID]
			var signed atomic.Int32
			reports := make(chan approvalwire.Report, 4)
			signer.report = func(_ context.Context, _, _ string, _ [32]byte, report approvalwire.Report) error {
				reports <- report
				return nil
			}
			if err := s.StartCommandJobs(signer, commandSSHFunc(func(c context.Context, w string, g func() error, out, errw io.Writer) (int, error) {
				if !strings.HasPrefix(w, "SSHGATE_SIG:") {
					return 0, nil
				}
				signed.Add(1)
				if err := g(); err != nil {
					return -1, err
				}
				io.WriteString(errw, line)
				return 65, nil
			})); err != nil {
				t.Fatal(err)
			}
			final := waitCommand(t, s, job.RequestID, commandFinal)
			view := ap.JobView(final, s.epoch)
			if signed.Load() != 1 || view.Class != ap.ClassIndeterminate || !slices.Equal(view.Steps, []ap.StepStatus{ap.StepSucceeded, ap.StepIndeterminate, ap.StepNotRun}) {
				t.Fatalf("%d signed dispatches, view %+v", signed.Load(), view)
			}
			result := final.Steps[1].Result
			if result.Annotation != jobplan.AnnSignatureReused || result.ExitCode != nil || string(result.Stderr) != line {
				t.Fatalf("stored result %+v", result)
			}
			// The disk store's own check, which the in-memory store skips.
			if err := validateStoredJob(final); err != nil {
				t.Fatalf("the record cannot be stored: %v", err)
			}
			withExit, exit := *result, 65
			withExit.ExitCode = &exit
			if validateStepResult(withExit, job.Draft.CommandJob.Steps[1].Route) == nil {
				t.Fatal("the store now takes an exit code on an indeterminate step; keep it")
			}
			if report := <-reports; report.Class != ap.ClassIndeterminate || !slices.Equal(report.ExecutedOrdinals, []int{1, 2}) {
				t.Fatalf("report %+v", report)
			}
		})
	}
}
