package mcp

import (
	"strings"
	"testing"

	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// Not every client shows an agent the structured result, so the text has the
// note about the AI check, the state and a grant's instructions too.
func TestTextsOfTheAICheck(t *testing.T) {
	t.Parallel()
	const note, rule = "A note.", "Only restart nginx."
	item := tools.AwaitApprovalItem{RequestID: "a2_x", ApprovalStatus: "pending", AICheck: "veto", Note: note}
	for name, tc := range map[string]struct{ text, want string }{
		"run":           {formatRunSummary(tools.RunOutput{Kind: "write", Note: note}), "\nnote: " + note},
		"run failed":    {withNote("tools: x", note), "tools: x\nnote: " + note},
		"batch":         {formatRunBatchSummary(tools.RunBatchOutput{Note: note}), "\nnote: " + note},
		"batch refused": {formatRunBatchSummary(tools.RunBatchOutput{Denied: true, Note: note}), "\nnote: " + note},
		"await":         {formatAwaitApprovalsSummary(tools.AwaitApprovalsOutput{Items: []tools.AwaitApprovalItem{item}}), "\n    ai_check=veto\n    note: " + note},
		"list_grants":   {formatListGrantsSummary(tools.ListGrantsOutput{Grants: []signpkg.GrantInfo{{Alias: "web-1", Instructions: rule}}}), "\n    instructions: " + rule},
		"request_grant": {formatRequestGrantSummary(tools.RequestGrantOutput{Alias: "web-1", Instructions: rule}), "\ninstructions: " + rule},
	} {
		if strings.Count(tc.text, tc.want) != 1 {
			t.Fatalf("MUTATION-EFFECT ai-check-not-in-the-text\n%s:\n%s", name, tc.text)
		}
	}
	for _, text := range []string{
		formatRunSummary(tools.RunOutput{Kind: "write"}), formatRunBatchSummary(tools.RunBatchOutput{}), withNote("x", ""),
		formatListGrantsSummary(tools.ListGrantsOutput{Grants: []signpkg.GrantInfo{{Alias: "web-1"}}}),
		formatRequestGrantSummary(tools.RequestGrantOutput{Alias: "web-1"}),
	} {
		if strings.Contains(text, "note:") || strings.Contains(text, "instructions") {
			t.Errorf("without a check or instructions:\n%s", text)
		}
	}
}
