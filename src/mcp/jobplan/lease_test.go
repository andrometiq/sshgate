package jobplan

import (
	"context"
	"errors"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// A read step without a lease is not started, whichever side refused it. The
// executor keeps one byte of output here, and still must see it and store it.
func TestRunStepWithoutLeaseIsNotStarted(t *testing.T) {
	wire := func(err error) error {
		var coded *approvalplan.CodeError
		errors.As(err, &coded)
		return &approvalwire.WireError{Code: coded.Code, Message: err.Error()}
	}
	for name, signer := range map[string]error{
		"gate refuses":    nil,
		"signer down":     errors.New("down"),
		"signer too old":  approvalwire.ErrSignerIncompatible,
		"machine revoked": wire(&approvalplan.CodeError{Code: approvalplan.CodeNotFound}),
		"reads stopped":   wire(approvalplan.RefuseReadsStopped()),
		"not on the list": wire(&approvalplan.Refusal{Name: approvalplan.RefusalNotEnrolled, Text: "x"}),
		"list unusable":   wire(approvalplan.RefuseListUnusable()),
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			var s *gateServer
			s = newGateServer(t, func(line string, _ []byte) gateReply {
				if line == keyset.StatusVerb {
					if signer == nil {
						s.execs.Add(-1) // runOnGate wants one line in all
					}
					return gateReply{stdout: []byte(`{"lease":{"state":"on"}}`)}
				}
				reads++
				return gateReply{stderr: []byte("gate: " + sigwire.GateDenyLeaseKey + "\n"), exit: 77}
			})
			s.client.Lease = func(context.Context, string, string, string) (approvalwire.ReadLease, error) {
				return approvalwire.ReadLease{Lease: "e30." + zeroSignature}, signer
			}
			run := runOnGate(t, s, "read", approvalplan.CoordinatorExecutor)
			want := Outcome{Status: approvalplan.StepFailedNotStarted, Annotation: run.exec.Result.Annotation, VerdictClass: ClassReadLease, Message: gatessh.ReadLeaseAdvice}
			if run.exec.Outcome != want || run.exec.Result.ExitCode != nil || (reads == 1) != (signer == nil) {
				t.Fatalf("%d reads sent, exit %v, %+v", reads, run.exec.Result.ExitCode, run.exec.Outcome)
			}
			options, target := draftFixture() // assertStepCommits takes a job of one step
			options.Coordinator, options.MaxOutputBytes = approvalplan.CoordinatorExecutor, 1
			draft, err := BuildRun(options, target, "touch /x", false)
			if err != nil {
				t.Fatal(err)
			}
			assertStepCommits(t, draft, run.exec.Result, true, false)
		})
	}
}

// 64 zero bytes: a lease that no gate accepts.
const zeroSignature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
