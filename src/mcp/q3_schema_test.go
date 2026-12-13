package mcp_test

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sync/atomic"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

type countingExecutor struct {
	submits atomic.Int32
}

func (c *countingExecutor) Submit(context.Context, executorwire.SubmitRequest) (executorwire.Response, error) {
	c.submits.Add(1)
	return executorwire.Response{}, &executorwire.WireError{Code: "invalid_request", Message: "unexpected submit"}
}
func (*countingExecutor) Get(context.Context, string) (executorwire.Job, error) {
	return executorwire.Job{}, &executorwire.WireError{Code: "not_found", Message: "not_found"}
}
func (*countingExecutor) Await(context.Context, []string, int) (executorwire.Response, error) {
	return executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true}, nil
}
func (*countingExecutor) List(context.Context, int, string) ([]executorwire.Item, string, error) {
	return nil, "", nil
}
func (*countingExecutor) Probe(context.Context) error { return nil }

// TestSyncOnlyToolsHaveNoAsyncSchemaAndIgnoreAsyncTrue pins Q3-O12 (C3 c2):
// the input schemas of transfer, revoke_server, update_gate, and request_grant
// have no "async" property, and calling each with async:true makes zero
// exec_submit calls.
func TestSyncOnlyToolsHaveNoAsyncSchemaAndIgnoreAsyncTrue(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "src", registry.Entry{Host: "198.51.100.1", Port: 22, User: "u", AddedAt: time.Now()})
	if err := r.Add("dst", registry.Entry{Host: "198.51.100.2", Port: 22, User: "u", AddedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	ex := &countingExecutor{}
	runner := &tools.Runner{
		Servers:  r,
		Sign:     &fakeSign{},
		SSH:      &fakeSSH{},
		Executor: ex,
	}
	srv := &mcp.Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}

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

	listed, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	syncOnly := map[string]bool{
		mcp.ToolNameTransfer:     true,
		mcp.ToolNameRevokeServer: true,
		mcp.ToolNameUpdateGate:   true,
		mcp.ToolNameRequestGrant: true,
	}
	checked := 0
	for _, tool := range listed.Tools {
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatalf("marshal schema %s: %v", tool.Name, err)
		}
		var schema struct {
			Properties map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("unmarshal schema %s: %v", tool.Name, err)
		}
		if syncOnly[tool.Name] {
			checked++
			if _, hasAsync := schema.Properties["async"]; hasAsync {
				t.Errorf("tool %s input schema must NOT expose an async property (Q3-O12): %s", tool.Name, raw)
			}
		}
		if tool.Name == mcp.ToolName || tool.Name == mcp.ToolNameRunBatch {
			if _, hasAsync := schema.Properties["async"]; !hasAsync {
				t.Errorf("tool %s input schema MUST expose async property: %s", tool.Name, raw)
			}
		}
	}
	if checked != len(syncOnly) {
		t.Fatalf("checked %d sync-only tools; want %d", checked, len(syncOnly))
	}

	// Call each of the four sync-only tools with async:true and confirm zero exec_submit calls.
	calls := []struct {
		name string
		args map[string]any
	}{
		{mcp.ToolNameTransfer, map[string]any{"src_alias": "src", "src_path": "/a", "dest_alias": "dst", "dest_path": "/b", "reason": "test", "async": true}},
		{mcp.ToolNameRevokeServer, map[string]any{"alias": "src", "reason": "test", "async": true}},
		{mcp.ToolNameUpdateGate, map[string]any{"alias": "src", "reason": "test", "async": true}},
		{mcp.ToolNameRequestGrant, map[string]any{"alias": "src", "scope": "all", "duration_hours": 1, "reason": "test", "async": true}},
	}
	for _, tc := range calls {
		_, _ = cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: tc.name, Arguments: tc.args})
	}
	if got := ex.submits.Load(); got != 0 {
		t.Fatalf("sync-only tools with async:true made %d exec_submit calls; want 0 (Q3-O12)", got)
	}
}
