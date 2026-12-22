package mcp

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// The text fallback for a refused reuse never says "retry", whether or not
// other steps of the batch ran.
func TestGateDenyNoteForAReusedSignature(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"replay":       "gate: signature already used\n",
		"ledger floor": "gate: signature predates a ledger reset (ledger) at 2026-12-22T10:00:00Z\n",
		"boot floor":   "gate: signature predates a ledger reset (boot) at 2026-12-22T10:00:00Z; wait until the host has been up 30 s, then resubmit\n",
	} {
		for others, when := range map[bool]string{false: "alone", true: "after other steps"} {
			t.Run(name+"/"+when, func(t *testing.T) {
				note := gateDenyNoteFor(tools.CommandResult{Kind: "write", ExitCode: 65, Stderr: line}, others)
				if !strings.Contains(note, "signature already used") || !strings.Contains(note, "may already have run") || !strings.Contains(note, "Do not retry") {
					t.Fatalf("MUTATION-EFFECT reuse-note-after-generic-65\nnote %q does not forbid a retry", note)
				}
				if boot := name == "boot floor"; strings.Contains(note, "wait until the host has been up 30 s") != boot {
					t.Fatalf("note %q; boot advice wanted: %v", note, boot)
				}
			})
		}
	}
	// A read's own exit 65 and output are the command's, not the gate's.
	if note := gateDenyNoteFor(tools.CommandResult{Kind: "read", ExitCode: 65, Stderr: "gate: signature already used\n"}, false); note != "" {
		t.Fatalf("read note = %q; want none", note)
	}
}
