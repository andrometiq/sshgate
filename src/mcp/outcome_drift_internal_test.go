package mcp

import (
	"regexp"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// gateDenyNoteFor's copies of jobplan's texts stay in step with it (A13b c7
// drift test): the read-jail line it matches is the one StepOutcome
// classifies, its advice names jobplan's doctor command, and its
// other-steps-ran refusal opens with jobplan's annotation.
func TestGateDenyNoteFor_MatchesJobplan(t *testing.T) {
	t.Parallel()
	stderr := "gate: read jail unavailable\n"
	if o := jobplan.StepOutcome(jobplan.SignedWrite, false, jobplan.PhasedResult{ExitCode: 77, Stderr: []byte(stderr)}); o.VerdictClass != tools.VerdictReadJailUnavailable {
		t.Fatalf("jobplan reads %q as %q", stderr, o.VerdictClass)
	}
	msg, _ := jobplan.ReadJailRemediation(jobplan.ReadJailSigned)
	doctor := regexp.MustCompile("`[^`]+`").FindString(msg)
	if note := gateDenyNoteFor(tools.CommandResult{Kind: "write", ExitCode: 77, Stderr: stderr}, false); doctor == "" || !strings.Contains(note, doctor) {
		t.Errorf("read-jail note %q; want jobplan's %q", note, doctor)
	}
	refused := jobplan.StepOutcome(jobplan.SignedWrite, true, jobplan.PhasedResult{ExitCode: 65, Stderr: []byte("gate: signature expired\n")})
	note := gateDenyNoteFor(tools.CommandResult{Kind: "write", ExitCode: 65, SignatureRefused: true}, true)
	if !strings.HasPrefix(note, refused.Annotation+" (exit 65)") ||
		!strings.Contains(strings.ToLower(note), strings.ToLower(strings.TrimSuffix(refused.Message, "."))) {
		t.Errorf("other-steps-ran note %q; want jobplan's %q and %q", note, refused.Annotation, refused.Message)
	}
}
