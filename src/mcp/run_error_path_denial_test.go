package mcp

import (
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// readOnlyRegistry builds a one-entry registry whose server is Tier-1
// read-only, so a write short-circuits into a structured Denial.
func readOnlyRegistry(t *testing.T, alias string) *registry.Servers {
	t.Helper()
	r, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add(alias, registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now(), ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestRunHandler_DenialSurvivesErrorPath is the #26-core §4 regression: before
// this fix, runHandler dropped the structured RunOutput on the Go-error path
// (SDK SetError discards the 2nd return when err!=nil). A recognised refusal
// must now come back as IsError=true AND carry a non-nil structured Denial.
func TestRunHandler_DenialSurvivesErrorPath(t *testing.T) {
	runner := &tools.Runner{Servers: readOnlyRegistry(t, "ro"), Sign: &hookFakeSign{}, SSH: &hookFakeSSH{}}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}

	res, out, err := srv.runHandler(context.Background(), nil, tools.RunInput{Alias: "ro", Command: "rm /tmp/x"})
	// The handler now returns err=nil and hands the SDK a fully-formed error
	// result so the structured `out` (2nd return) is NOT discarded.
	if err != nil {
		t.Fatalf("handler err = %v; want nil (the refusal rides in the result, not the Go error)", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("res=%+v; want a non-nil IsError result", res)
	}
	if len(res.Content) == 0 {
		t.Error("res.Content is empty; want the prose error text for text-only clients")
	}
	if out.Denial == nil {
		t.Fatal("out.Denial is nil on the error path; the structured denial was LOST (regression)")
	}
	if out.Denial.VerdictClass != tools.VerdictReadOnlyServer {
		t.Errorf("VerdictClass=%q; want read_only_server", out.Denial.VerdictClass)
	}
}

// TestRunHandler_InfraErrorStaysTextOnly confirms the complement: a true infra
// error (unknown alias — not a verdict) keeps the current text-only IsError
// path with NO structured Denial.
func TestRunHandler_InfraErrorStaysTextOnly(t *testing.T) {
	runner := &tools.Runner{Servers: readOnlyRegistry(t, "ro"), Sign: &hookFakeSign{}, SSH: &hookFakeSSH{}}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}

	res, out, err := srv.runHandler(context.Background(), nil, tools.RunInput{Alias: "nope", Command: "ls"})
	if err == nil {
		t.Fatal("expected a Go error for an unknown alias (infra error)")
	}
	if res != nil {
		t.Errorf("res=%+v; want nil (SDK builds the error result for a plain infra error)", res)
	}
	if out.Denial != nil {
		t.Errorf("out.Denial=%+v; an infra error must carry NO structured denial", out.Denial)
	}
}

// TestRunBatchHandler_DenialSurvivesErrorPath is the batch mirror: a batch
// write to a read-only host returns a Go error from RunBatch, and the handler
// must preserve the structured Denial rather than dropping it.
func TestRunBatchHandler_DenialSurvivesErrorPath(t *testing.T) {
	runner := &tools.Runner{Servers: readOnlyRegistry(t, "ro"), Sign: &hookFakeSign{}, SSH: &hookFakeSSH{}}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}

	res, out, err := srv.runBatchHandler(context.Background(), nil, tools.RunBatchInput{
		Alias:    "ro",
		Commands: []string{"df -h", "rm /tmp/x"},
	})
	if err != nil {
		t.Fatalf("handler err = %v; want nil (refusal rides in the result)", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("res=%+v; want a non-nil IsError result", res)
	}
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictReadOnlyServer {
		t.Fatalf("out.Denial=%+v; want read_only_server (regression if nil)", out.Denial)
	}
}

// phasedStepFail serves an approved batch: a wire naming fail never starts
// (an SSH dial failure); every other step prints ok.
type phasedStepFail struct {
	hookFakeSSH
	fail string
}

func (f *phasedStepFail) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, stdout, stderr io.Writer) (int, error) {
	if strings.Contains(wire, f.fail) {
		return -1, &gatessh.PhasedError{Class: "failed_not_started", Phase: "dial", Detail: "connection refused"}
	}
	return f.hookFakeSSH.RunPhasedTo(ctx, host, user, port, wire, stdin, guard, stdout, stderr)
}

// F10: a v2 batch that a later step ends with an error and no Denial keeps
// its structured output (the results of the steps that ran, executed_ordinals
// and the request ID) beside the error text.
func TestRunBatchHandler_V2ErrorKeepsStepResults(t *testing.T) {
	ssh := &phasedStepFail{hookFakeSSH: hookFakeSSH{stdout: []byte("ok\n")}, fail: "restart web"}
	runner := &tools.Runner{Servers: hookRegistry(t, "web1"), Sign: &hookFakeSign{}, SSH: ssh, Phased: ssh, Approvals: &hookApprovals{}}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}

	res, out, err := srv.runBatchHandler(context.Background(), nil, tools.RunBatchInput{
		Alias: "web1", Commands: []string{"systemctl restart app", "systemctl restart web"}, Reason: "restart both",
	})
	if err != nil || res == nil || !res.IsError || len(res.Content) == 0 {
		t.Fatalf("handler = %+v, %v; want an IsError result carrying the output", res, err)
	}
	if out.RequestID == "" || out.Denial != nil || len(out.Results) != 2 || out.Results[0].Stdout != "ok\n" || !slices.Equal(out.ExecutedOrdinals, []int{1}) {
		t.Fatalf("out = %+v; the results of the step that ran were dropped", out)
	}
}

// adminError keeps the output of a request that has an id, even with no
// Denial (a failed step), as an IsError result carrying the error text; with
// neither, the error stays the SDK's plain tool error.
func TestAdminError_KeepsARequestWithAnID(t *testing.T) {
	res, err := adminError(errors.New("gate refused"), tools.AdminExecution{RequestID: "req-1", ExecutionStatus: "failed", ExecutedOrdinals: []int{1}})
	if err != nil || res == nil || !res.IsError || len(res.Content) != 1 || res.Content[0].(*mcpsdk.TextContent).Text != "gate refused" {
		t.Fatalf("adminError = %+v, %v", res, err)
	}
	if res, err := adminError(errors.New("unknown alias"), tools.AdminExecution{}); res != nil || err == nil {
		t.Fatalf("adminError with nothing to keep = %+v, %v", res, err)
	}
}
