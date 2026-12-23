package mcp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/livelog"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

type stubServerExecutor struct {
	awaitResp executorwire.Response
	listItems []executorwire.Item
}

func (s *stubServerExecutor) Submit(_ context.Context, req executorwire.SubmitRequest) (executorwire.Response, error) {
	j := executorwire.FromSummary(ap.JobSummary{RequestID: req.Input.RequestID, State: ap.JobAcknowledged})
	return executorwire.Response{
		ProtoVersion:       executorwire.Proto,
		Kind:               executorwire.KindSubmit,
		OK:                 true,
		Job:                &j,
		NotificationStatus: ap.NotificationSent,
	}, nil
}
func (*stubServerExecutor) Get(context.Context, string) (executorwire.Job, error) {
	return executorwire.Job{}, &executorwire.WireError{Code: "not_found", Message: "not_found"}
}
func (s *stubServerExecutor) Await(context.Context, []string, int) (executorwire.Response, error) {
	return s.awaitResp, nil
}
func (s *stubServerExecutor) List(context.Context, int, string) ([]executorwire.Item, string, error) {
	return s.listItems, "", nil
}
func (*stubServerExecutor) Probe(context.Context) error { return nil }

// TestAwaitApprovalsServerLiveLogOnceAndGoldenRender drives real Server.Serve
// over pipes to verify:
//  1. await_approvals logs each terminal async job to LiveLog at most ONCE per
//     MCP process across repeated calls.
//  2. C2i's frozen get-revoke-final.json and get-transfer-final.json goldens
//     render their steps and class cleanly in await_approvals TextContent.
func TestAwaitApprovalsServerLiveLogOnceAndGoldenRender(t *testing.T) {
	t.Parallel()
	revRaw, err := os.ReadFile(filepath.Join("..", "executorwire", "testdata", "get-revoke-final.json"))
	if err != nil {
		t.Fatal(err)
	}
	xferRaw, err := os.ReadFile(filepath.Join("..", "executorwire", "testdata", "get-transfer-final.json"))
	if err != nil {
		t.Fatal(err)
	}
	revDecoded, err := executorwire.DecodeResponse(executorwire.KindGet, revRaw)
	if err != nil {
		t.Fatal(err)
	}
	xferDecoded, err := executorwire.DecodeResponse(executorwire.KindGet, xferRaw)
	if err != nil {
		t.Fatal(err)
	}

	exit0 := 0
	hOut := sha256.Sum256([]byte("done\n"))
	hEmpty := sha256.Sum256(nil)
	revJobWithRes := *revDecoded.Job
	revJobWithRes.Results = []ap.StepResult{{
		Status:       ap.StepSucceeded,
		ExitCode:     &exit0,
		Stdout:       []byte("done\n"),
		StdoutBytes:  5,
		StdoutSHA256: hex.EncodeToString(hOut[:]),
		StderrSHA256: hex.EncodeToString(hEmpty[:]),
	}}

	ex := &stubServerExecutor{
		awaitResp: executorwire.Response{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindAwait,
			OK:           true,
			Items: []executorwire.Item{
				{RequestID: revDecoded.Job.RequestID, Job: &revJobWithRes},
				{RequestID: xferDecoded.Job.RequestID, Job: xferDecoded.Job},
			},
		},
		listItems: []executorwire.Item{
			{RequestID: revDecoded.Job.RequestID, Job: revDecoded.Job},
		},
	}

	r := newRegistryWith(t, "srv", registry.Entry{Host: "198.51.100.1", Port: 22, User: "u", AddedAt: time.Now()})
	livePath := filepath.Join(t.TempDir(), "audit-live.log")
	ll := livelog.New(livePath, 1<<20)

	srv := &mcp.Server{
		Runner: &tools.Runner{
			Servers:  r,
			Sign:     &fakeSign{},
			SSH:      &fakeSSH{},
			Executor: ex,
		},
		Logger:  log.New(io.Discard, "", 0),
		LiveLog: ll,
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, c2sR, s2cW) }()

	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() {
		_ = cs.Close()
		_ = c2sW.CloseWithError(io.EOF)
		_ = s2cR.Close()
		<-serveErr
	}()

	args := map[string]any{
		"request_ids": []string{revDecoded.Job.RequestID, xferDecoded.Job.RequestID},
	}
	res1, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: mcp.ToolNameAwaitApprovals, Arguments: args})
	if err != nil || res1.IsError {
		t.Fatalf("await_approvals #1: res=%+v err=%v", res1, err)
	}
	text := res1.Content[0].(*mcpsdk.TextContent).Text
	if !strings.Contains(text, "class=succeeded") || !strings.Contains(text, "steps=[succeeded]") {
		t.Fatalf("await_approvals summary missing steps/class: %s", text)
	}

	// Repeat call: must still return results cleanly, and LiveLog must contain only ONE entry for revDecoded.Job.RequestID.
	res2, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: mcp.ToolNameAwaitApprovals, Arguments: args})
	if err != nil || res2.IsError {
		t.Fatalf("await_approvals #2: res=%+v err=%v", res2, err)
	}

	logBytes, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("read live log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 1 {
		t.Fatalf("live log wrote %d entries across 2 repeated await_approvals calls; want 1:\n%s", len(lines), logBytes)
	}

	// Also exercise list_pending_approvals through Serve.
	listRes, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: mcp.ToolNameListPendingApprovals, Arguments: map[string]any{}})
	if err != nil || listRes.IsError {
		t.Fatalf("list_pending_approvals: res=%+v err=%v", listRes, err)
	}

	// Exercise run(async:true) and run_batch(async:true) through real Server.Serve
	// (E20 text summary + SDK output schema validation).
	runRes, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{
		Name: mcp.ToolName,
		Arguments: map[string]any{
			"alias":   "srv",
			"command": "touch /tmp/e20-async",
			"reason":  "Verify async run through Serve",
			"async":   true,
		},
	})
	if err != nil || runRes.IsError {
		t.Fatalf("run(async:true): res=%+v err=%v", runRes, err)
	}
	runText := runRes.Content[0].(*mcpsdk.TextContent).Text
	if !strings.Contains(runText, "NOT EXECUTED YET — collect with await_approvals") {
		t.Fatalf("run async summary missing E20 notice: %q", runText)
	}

	batchRes, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{
		Name: mcp.ToolNameRunBatch,
		Arguments: map[string]any{
			"alias":    "srv",
			"commands": []string{"ls /tmp", "touch /tmp/e20-batch"},
			"reason":   "Verify async batch through Serve",
			"async":    true,
		},
	})
	if err != nil || batchRes.IsError {
		t.Fatalf("run_batch(async:true): res=%+v err=%v", batchRes, err)
	}
	batchText := batchRes.Content[0].(*mcpsdk.TextContent).Text
	if !strings.Contains(batchText, "NOT EXECUTED YET — collect with await_approvals") {
		t.Fatalf("run_batch async summary missing E20 notice: %q", batchText)
	}
}

// An agent reads the text, and not every client shows it the structured result
// too. A refused job has no result of its own, only the hint.
func TestAwaitApprovalsTextHasTheRefusalHint(t *testing.T) {
	t.Parallel()
	const id = "a2_AAAAAAAAAAAAAAAAAAAAAA"
	job := executorwire.Job{RequestID: id, ExecutionStatus: ap.JobFinal, Outcome: &ap.JobOutcome{Kind: ap.OutcomeJobError, Code: ap.CodeInvalidRequest}}
	ex := &stubServerExecutor{awaitResp: executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true,
		Items: []executorwire.Item{{RequestID: id, Job: &job}}}}
	srv := &mcp.Server{Logger: log.New(io.Discard, "", 0), Runner: &tools.Runner{Sign: &fakeSign{}, SSH: &fakeSSH{}, Executor: ex,
		Servers: newRegistryWith(t, "srv", registry.Entry{Host: "198.51.100.1", Port: 22, User: "u", AddedAt: time.Now()})}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, c2sR, s2cW) }()
	cs, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "0.0.1"}, nil).Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cs.Close()
		_ = c2sW.CloseWithError(io.EOF)
		_ = s2cR.Close()
		<-serveErr
	}()
	res, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: mcp.ToolNameAwaitApprovals, Arguments: map[string]any{"request_ids": []string{id}}})
	if err != nil || res.IsError {
		t.Fatalf("%+v, %v", res, err)
	}
	if text := res.Content[0].(*mcpsdk.TextContent).Text; !strings.Contains(text, "- "+id+": execution=final (The signer refused this request and nothing ran.") || !strings.Contains(text, "sshgate servers check)") {
		t.Errorf("text:\n%s", text)
	}
}
