package mcp

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// The batch summary's own copy of the note: for a client that reads only text,
// a refused key or account is never "retry once", also when the output cap
// left only the note that run_batch added.
func TestBatchSummaryOfARefusedKeyNeverSaysRetry(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"gate: unknown signing key id\n", "gate: signed payload account does not match this gate's account\n"} {
		_, want := jobplan.V2Refusal(65, line)
		for _, stderr := range []string{line, "\n[...truncated]\n" + want} {
			for _, others := range []bool{false, true} {
				if note := gateDenyNoteFor(tools.CommandResult{Kind: "write", ExitCode: 65, Stderr: stderr}, others); want == "" || note != want {
					t.Errorf("stderr %q: note %q, want %q", stderr, note, want)
				}
			}
		}
	}
	if note := gateDenyNoteFor(tools.CommandResult{Kind: "write", ExitCode: 65, SignatureRefused: true}, false); !strings.Contains(note, "retry once. "+jobplan.RepeatedRefusalAdvice) {
		t.Errorf("generic note %q", note)
	}
}
