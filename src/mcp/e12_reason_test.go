package mcp_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// e12Reason is E12's one description of the input reason (S:1986).
const e12Reason = "Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."

// TestE12_ReasonSchemaAndInstructions: through the real Serve, every tool that
// can need an approval has one request-level input "reason" with E12's
// description, no other tool has one, and the server instructions tell the
// input reason from the output reason (spec A13b c9, E12).
func TestE12_ReasonSchemaAndInstructions(t *testing.T) {
	servers := newRegistryWith(t, "h1", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()})
	cs := serveSession(t, &tools.Runner{Servers: servers, Sign: &fakeSign{}, SSH: &fakeSSH{}})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var withReason []string
	for _, tool := range res.Tools {
		schema, _ := tool.InputSchema.(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		reason, ok := props["reason"].(map[string]any)
		if !ok {
			continue
		}
		withReason = append(withReason, tool.Name)
		if reason["type"] != "string" || reason["description"] != e12Reason {
			t.Errorf("%s: reason schema %v; want a string described as %q", tool.Name, reason, e12Reason)
		}
		if req, _ := schema["required"].([]any); slices.Contains(req, any("reason")) {
			t.Errorf("%s: reason is schema-required; a read takes none, so the tool checks it (E11)", tool.Name)
		}
	}
	want := []string{mcp.ToolName, mcp.ToolNameRunBatch, mcp.ToolNameRevokeServer, mcp.ToolNameRequestGrant, mcp.ToolNameUpdateGate, mcp.ToolNameTransfer}
	slices.Sort(want)
	slices.Sort(withReason)
	if !slices.Equal(withReason, want) {
		t.Errorf("tools with an input reason: %v; want %v", withReason, want)
	}

	instructions := cs.InitializeResult().Instructions
	for _, s := range []string{
		`takes an INPUT "reason"`, "one line, 1–500 bytes", "marked as unverified", "one reason covers the whole request",
		`The OUTPUT "reason" is a different field`,
	} {
		if !strings.Contains(instructions, s) {
			t.Errorf("server instructions lack %q", s)
		}
	}
	if strings.Contains(instructions, "Every write result now carries") {
		t.Error("server instructions still describe only the output reason")
	}
}
