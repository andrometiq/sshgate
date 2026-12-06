package tools_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// TestRunBatch_NeverReveals pins the NO-BULK-REVEAL invariant: run_batch has
// no reveal input field, and no step of the plan it submits is
// signed_reveal; its reads stay unsigned_read at their ordinals. Bulk reveal
// is forbidden by design — a single scary Telegram tap must never authorise
// un-redacted output for many commands at once. If a reveal field is ever
// added to the batch input or the batch plan, this test must fail.
func TestRunBatch_NeverReveals(t *testing.T) {
	t.Parallel()
	for i, f := range reflect.VisibleFields(reflect.TypeOf(tools.RunBatchInput{})) {
		if strings.Contains(strings.ToLower(f.Name+f.Tag.Get("json")), "reveal") {
			t.Fatalf("RunBatchInput field %d %q is a reveal input; bulk reveal must be impossible", i, f.Name)
		}
	}
	r := newRegistryForBatch(t)
	cmds := []string{"systemctl restart nginx", "cat /etc/app.env", "rm /tmp/a"}
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: &batchSSH{}}
	a := withApprovals(t, runner)

	_, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: cmds,
		Reason:   "restart and clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	got, routes := draftCommands(a)
	want := []approvalplan.Route{approvalplan.RouteSignedWrite, approvalplan.RouteUnsignedRead, approvalplan.RouteSignedWrite}
	if a.count("submit") != 1 || strings.Join(got, "|") != strings.Join(cmds, "|") || !reflect.DeepEqual(routes, want) {
		t.Fatalf("plan = %q %v; want %v (no signed_reveal; the read unsigned in place)", got, routes, want)
	}
}
