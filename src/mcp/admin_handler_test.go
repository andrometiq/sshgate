package mcp_test

import (
	"context"
	"io"
	"log"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// serveSession drives the REAL Serve over a pair of pipes, so the production
// handlers and their output schemas are what the client meets.
func serveSession(t *testing.T, runner *tools.Runner) *mcpsdk.ClientSession {
	t.Helper()
	srv := &mcp.Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	go srv.Serve(ctx, c2sR, s2cW)
	cs, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "0.0.1"}, nil).
		Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

// The admin tools and transfer keep their structured output on the error
// path (spec A13b c5, c6): a local refusal is IsError AND carries its Denial (S:1983), under the
// production output schema, with execution_status and executed_ordinals []
// present; an error before any request (unknown alias) stays a plain tool
// error with no structured content.
func TestAdminHandlers_ErrorPathKeepsTheDenial(t *testing.T) {
	t.Parallel()
	servers := newRegistryWith(t, "ro", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now(), ReadOnly: true})
	for _, alias := range []string{"rw", "rw2"} {
		if err := servers.Add(alias, registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	cs := serveSession(t, &tools.Runner{Servers: servers, Sign: &fakeSign{}, SSH: &fakeSSH{}})
	for _, tc := range []struct {
		tool    string
		args    map[string]any
		verdict string
	}{
		{mcp.ToolNameRevokeServer, map[string]any{"alias": "ro", "reason": "x"}, tools.VerdictReadOnlyServer},
		{mcp.ToolNameUpdateGate, map[string]any{"alias": "ro", "reason": "x"}, tools.VerdictReadOnlyServer},
		{mcp.ToolNameRevokeServer, map[string]any{"alias": "rw"}, tools.VerdictReasonRequired},
		{mcp.ToolNameRevokeServer, map[string]any{"alias": "ghost", "reason": "x"}, ""},
		{mcp.ToolNameTransfer, map[string]any{"src_alias": "ro", "src_path": "/a", "dest_alias": "rw", "dest_path": "/b", "reason": "x"}, tools.VerdictReadOnlyServer},
		{mcp.ToolNameTransfer, map[string]any{"src_alias": "rw", "src_path": "/a", "dest_alias": "rw2", "dest_path": "/b"}, tools.VerdictReasonRequired},
		{mcp.ToolNameTransfer, map[string]any{"src_alias": "ghost", "src_path": "/a", "dest_alias": "rw", "dest_path": "/b", "reason": "x"}, ""},
	} {
		res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: tc.tool, Arguments: tc.args})
		if err != nil {
			t.Fatalf("%s %v: protocol error %v", tc.tool, tc.args, err)
		}
		if !res.IsError || len(res.Content) == 0 {
			t.Fatalf("%s %v: IsError %v content %v", tc.tool, tc.args, res.IsError, res.Content)
		}
		if tc.verdict == "" {
			if res.StructuredContent != nil {
				t.Fatalf("%s %v: structured content %v on a plain error", tc.tool, tc.args, res.StructuredContent)
			}
			continue
		}
		var out struct {
			ExecutionStatus  *string `json:"execution_status"`
			ExecutedOrdinals *[]int  `json:"executed_ordinals"`
			Denial           *tools.Denial
		}
		decodeStructured(t, res, &out)
		if out.Denial == nil || out.Denial.VerdictClass != tc.verdict || out.ExecutionStatus == nil || out.ExecutedOrdinals == nil || len(*out.ExecutedOrdinals) != 0 {
			t.Fatalf("%s %v: structured %+v", tc.tool, tc.args, out)
		}
	}
}

// request_grant keeps its structured output on the error path (A13b c6): a
// missing reason is IsError AND carries the reason_required Denial; an
// unknown alias stays a plain tool error.
func TestRequestGrantHandler_ErrorPathKeepsTheDenial(t *testing.T) {
	t.Parallel()
	servers := newRegistryWith(t, "rw", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()})
	cs := serveSession(t, &tools.Runner{Servers: servers, Sign: &fakeSign{}, SSH: &fakeSSH{}})
	for _, tc := range []struct {
		alias   string
		verdict string
	}{{"rw", tools.VerdictReasonRequired}, {"ghost", ""}} {
		res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: mcp.ToolNameRequestGrant,
			Arguments: map[string]any{"alias": tc.alias, "scope": "all", "duration_hours": 1}})
		if err != nil || !res.IsError {
			t.Fatalf("%s: err %v, result %+v", tc.alias, err, res)
		}
		if tc.verdict == "" {
			if res.StructuredContent != nil {
				t.Errorf("%s: structured content %v on a plain error", tc.alias, res.StructuredContent)
			}
			continue
		}
		var out tools.RequestGrantOutput
		decodeStructured(t, res, &out)
		if out.Denial == nil || out.Denial.VerdictClass != tc.verdict || out.GrantID != "" {
			t.Errorf("%s: structured %+v", tc.alias, out)
		}
	}
}
