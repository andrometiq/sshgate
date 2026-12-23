package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/livelog"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// connectLiveServe connects a real MCP SDK client to the production Server.Serve
// over in-process pipes so every handler, formatter, tool description, and
// InitializeResult.Instructions is exercised end-to-end.
func connectLiveServe(t *testing.T, srv *Server) (*mcpsdk.ClientSession, func()) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, c2sR, s2cW)
	}()

	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "p5-sdk-test", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		cancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		_ = c2sR.Close()
		_ = s2cW.Close()
		<-serveErr
		t.Fatalf("client connect: %v", err)
	}

	cleanup := func() {
		_ = cs.Close()
		cancel()
		_ = c2sW.Close()
		_ = s2cW.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
		if err := <-serveErr; err != nil {
			t.Errorf("Serve returned error on teardown: %v", err)
		}
	}
	return cs, cleanup
}

type scriptSSH struct {
	mu    sync.Mutex
	calls []string
	fn    func(host, cmd string) (stdout, stderr []byte, exit int, err error)
}

func (s *scriptSSH) Run(_ context.Context, host, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
	s.mu.Lock()
	s.calls = append(s.calls, cmd)
	fn := s.fn
	s.mu.Unlock()
	if fn != nil {
		return fn(host, cmd)
	}
	return nil, nil, 0, nil
}

func (s *scriptSSH) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func firstTextContent(t *testing.T, res *mcpsdk.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatalf("CallToolResult missing Content: %+v", res)
	}
	tc, ok := res.Content[0].(*mcpsdk.TextContent)
	if !ok {
		t.Fatalf("Content[0] = %T; want *mcpsdk.TextContent", res.Content[0])
	}
	return tc.Text
}

func decodeStructured[T any](t *testing.T, res *mcpsdk.CallToolResult) T {
	t.Helper()
	var out T
	if res == nil || res.StructuredContent == nil {
		t.Fatalf("StructuredContent is nil on result: %+v", res)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal StructuredContent into %T: %v (raw=%s)", out, err, b)
	}
	return out
}

func completeKernelSnap(net bool, label, probedAt string) *capability.Snapshot {
	return &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              net,
		Label:            label,
		LabelClauseUnmet: []string{},
		ProbedAt:         probedAt,
	}
}

// ---------------------------------------------------------------------
// I1 Functional SDK Tests
// ---------------------------------------------------------------------

func TestCapabilityPresentationSDK(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	oldTS := "2026-12-01T10:00:00Z"
	if err := reg.Add("a-kernel", registry.Entry{
		Host: "10.0.0.1", Port: 22, User: "u", AddedAt: time.Now().UTC(), ReadOnly: true,
		HostCapability: completeKernelSnap(false, "custom wire label verbatim", oldTS),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("b-stale", registry.Entry{
		Host: "10.0.0.2", Port: 22, User: "u", AddedAt: time.Now().UTC(), ReadOnly: false,
		HostCapability: completeKernelSnap(true, "kernel-jailed (network open — not read-only)", oldTS),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("c-unknown", registry.Entry{
		Host: "10.0.0.3", Port: 22, User: "u", AddedAt: time.Now().UTC(), ReadOnly: false,
	}); err != nil {
		t.Fatal(err)
	}

	sshFake := &scriptSSH{
		fn: func(host, cmd string) ([]byte, []byte, int, error) {
			if cmd == "" {
				return []byte("SSHGATE_OK\n"), nil, 0, nil
			}
			if cmd == "SSHGATE_JAIL" {
				switch host {
				case "10.0.0.1":
					return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"custom wire label verbatim","unmet":[]}`), nil, 0, nil
				case "10.0.0.2":
					return nil, []byte("old gate"), 77, nil
				case "10.0.0.3":
					return nil, []byte("old gate"), 77, nil
				}
			}
			return nil, nil, 0, nil
		},
	}

	runner := &tools.Runner{
		Servers:        reg,
		Sign:           &hookFakeSign{},
		SSH:            sshFake,
		SignerSockPath: filepath.Join(t.TempDir(), "absent-signer.sock"), // Tier-1 / absent signer
	}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	// 1. list_servers: stored-only (0 SSH calls), independent write tier, verbatim label + unknown.
	listRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: ToolNameListServers})
	if err != nil || listRes.IsError {
		t.Fatalf("list_servers: res=%+v err=%v", listRes, err)
	}
	if sshFake.callCount() != 0 {
		t.Fatalf("list_servers probed SSH (%d calls); want 0", sshFake.callCount())
	}
	listOut := decodeStructured[tools.ListServersOutput](t, listRes)
	listText := firstTextContent(t, listRes)
	if len(listOut.Servers) != 3 {
		t.Fatalf("list_servers total=%d; want 3", len(listOut.Servers))
	}
	if listOut.Servers[0].HostCapability.Label != "custom wire label verbatim" {
		t.Errorf("verbatim label altered: %q", listOut.Servers[0].HostCapability.Label)
	}
	if listOut.Servers[2].HostCapability.Enforcement != capability.EnforcementUnknown {
		t.Errorf("unknown server enforcement=%q; want unknown", listOut.Servers[2].HostCapability.Enforcement)
	}
	// Global absent signer must NOT make Tier-2 servers appear read-only, nor claim kernel read-only.
	if !strings.Contains(listText, "[writes: denied (Tier-1)]") || !strings.Contains(listText, "[writes: signed (Tier-2)]") {
		t.Errorf("list_servers text missing separate write tier tags: %q", listText)
	}
	if !strings.Contains(listText, "custom wire label verbatim (enforcement=kernel net=false as of "+oldTS+")") {
		t.Errorf("list_servers text missing label/enforcement/net/as-of: %q", listText)
	}
	if !strings.Contains(listText, "host read capability: unknown") {
		t.Errorf("list_servers text missing unknown form: %q", listText)
	}

	// 2. status: refreshes a-kernel, preserves b-stale with original oldTS + capability_error, c-unknown stays unknown + capability_error.
	statusRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: ToolNameStatus})
	if err != nil || statusRes.IsError {
		t.Fatalf("status: res=%+v err=%v", statusRes, err)
	}
	statusOut := decodeStructured[tools.StatusOutput](t, statusRes)
	statusText := firstTextContent(t, statusRes)
	if statusOut.Servers[1].HostCapability.ProbedAt != oldTS || statusOut.Servers[1].CapabilityError == "" {
		t.Errorf("b-stale did not retain prior timestamp + separate capability_error: %+v", statusOut.Servers[1])
	}
	if statusOut.Servers[2].HostCapability.Enforcement != capability.EnforcementUnknown || statusOut.Servers[2].CapabilityError == "" {
		t.Errorf("c-unknown did not report unknown + capability_error: %+v", statusOut.Servers[2])
	}
	if !strings.Contains(statusText, "as of "+oldTS) || !strings.Contains(statusText, "refresh failed:") {
		t.Errorf("status text missing retained as-of or separate refresh failure: %q", statusText)
	}

	// 3. ping b-stale: matches status (retained observation + capability_error).
	pingRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNamePing,
		Arguments: map[string]any{"alias": "b-stale"},
	})
	if err != nil || pingRes.IsError {
		t.Fatalf("ping: res=%+v err=%v", pingRes, err)
	}
	pingOut := decodeStructured[tools.PingOutput](t, pingRes)
	pingText := firstTextContent(t, pingRes)
	if !pingOut.Reachable || pingOut.HostCapability.ProbedAt != oldTS || pingOut.CapabilityError == "" {
		t.Errorf("ping b-stale mismatch: %+v", pingOut)
	}
	if !strings.Contains(pingText, "as of "+oldTS) || !strings.Contains(pingText, "refresh failed:") || !strings.Contains(pingText, "[writes: signed (Tier-2)]") {
		t.Errorf("ping text mismatch: %q", pingText)
	}
}

func TestReadEnforcementUnknownSDK(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	ts := "2026-12-18T12:00:00Z"
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(), Fingerprint: "SHA256:web",
		HostCapability: completeKernelSnap(true, "kernel-jailed (network open — not read-only)", ts),
	}); err != nil {
		t.Fatal(err)
	}

	sshFake := &scriptSSH{
		fn: func(_, cmd string) ([]byte, []byte, int, error) {
			if cmd == "SSHGATE_JAIL" {
				return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"sig_v2":true,"account":"u","label":"kernel-jailed (network open — not read-only)","unmet":[]}`), nil, 0, nil
			}
			return []byte("ok\n"), nil, 0, nil
		},
	}
	phasedFake := &hookFakeSSH{stdout: []byte("secret-val\n")}
	runner := &tools.Runner{
		Servers: reg,
		Sign: &hookFakeSign{
			signed:   []signpkg.Signed{{Sig: "SSHGATE_SIG:sig:pay"}},
			authMode: "human",
		},
		SSH:       sshFake,
		Phased:    phasedFake,
		Approvals: &hookApprovals{authMode: "human"},
	}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	// Plain read: enforcement="unknown" + host_capability in JSON and text.
	res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "df -h"},
	})
	if err != nil || res.IsError {
		t.Fatalf("plain read: res=%+v err=%v", res, err)
	}
	out := decodeStructured[tools.RunOutput](t, res)
	txt := firstTextContent(t, res)
	if out.Enforcement != capability.EnforcementUnknown || out.HostCapability == nil || out.HostCapability.Enforcement != capability.EnforcementKernel {
		t.Fatalf("plain read metadata wrong: %+v", out)
	}
	if !strings.Contains(txt, "command enforcement=unknown;") || strings.Contains(txt, "command enforcement=kernel") {
		t.Errorf("plain read text conflated enforcement: %q", txt)
	}

	// Reveal read (kind=="write" on signed reveal route, but command classifies as read!): MUST still carry enforcement="unknown" in JSON + text!
	revRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "cat /etc/hostname", "reveal": true, "reason": "inspect host"},
	})
	if err != nil || revRes.IsError {
		t.Fatalf("reveal read: res=%+v err=%v", revRes, err)
	}
	revOut := decodeStructured[tools.RunOutput](t, revRes)
	revTxt := firstTextContent(t, revRes)
	if revOut.Enforcement != capability.EnforcementUnknown || revOut.HostCapability == nil {
		t.Fatalf("reveal read missing read metadata: %+v", revOut)
	}
	if !strings.Contains(revTxt, "command enforcement=unknown;") {
		t.Errorf("reveal read text missing command enforcement=unknown (formatRunSummary must key on out.Enforcement): %q", revTxt)
	}

	// Allow-pinned envelope network read: enforcement="unknown" in JSON + text.
	netRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "curl -s https://example.com", "network": true, "reason": "check health"},
	})
	if err != nil || netRes.IsError {
		t.Fatalf("network read: res=%+v err=%v", netRes, err)
	}
	netOut := decodeStructured[tools.RunOutput](t, netRes)
	netTxt := firstTextContent(t, netRes)
	if netOut.Enforcement != capability.EnforcementUnknown || !strings.Contains(netTxt, "command enforcement=unknown;") {
		t.Errorf("network read metadata/text wrong: out=%+v txt=%q", netOut, netTxt)
	}

	// Ordinary write: NO read metadata in JSON or text.
	wrRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "touch /tmp/x", "reason": "test write"},
	})
	if err != nil || wrRes.IsError {
		t.Fatalf("write: res=%+v err=%v", wrRes, err)
	}
	wrOut := decodeStructured[tools.RunOutput](t, wrRes)
	wrTxt := firstTextContent(t, wrRes)
	if wrOut.Enforcement != "" || wrOut.HostCapability != nil || strings.Contains(wrTxt, "command enforcement=") {
		t.Errorf("write unexpectedly carried read metadata: out=%+v txt=%q", wrOut, wrTxt)
	}
}

func TestReadEnforcementErrorSDK(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	ts := "2026-12-18T12:00:00Z"
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(),
		HostCapability: completeKernelSnap(false, "kernel-jailed (read-only label not enabled in this build)", ts),
	}); err != nil {
		t.Fatal(err)
	}

	sshFake := &scriptSSH{
		fn: func(_, cmd string) ([]byte, []byte, int, error) {
			if cmd == "df -h" {
				return nil, nil, 0, errors.New("ssh: connection reset by peer")
			}
			// Long noise + gate read jail unavailable with "may have started" after output cap.
			noise := strings.Repeat("x", 1024) + "\n"
			return nil, []byte(noise + "gate: read jail unavailable: jail failed after ready; read may have started\n"), 77, nil
		},
	}
	runner := &tools.Runner{
		Servers: reg,
		Sign:    &hookFakeSign{},
		SSH:     sshFake,
	}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	// 1. SSH transport error on read: IsError=true, StructuredContent preserved with exit_code=-1, error, enforcement="unknown".
	trRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "df -h"},
	})
	if err != nil {
		t.Fatalf("protocol err: %v", err)
	}
	if !trRes.IsError {
		t.Fatal("transport failure did not set IsError=true")
	}
	trOut := decodeStructured[tools.RunOutput](t, trRes)
	trTxt := firstTextContent(t, trRes)
	if trOut.ExitCode != -1 || trOut.Error == "" || trOut.Enforcement != capability.EnforcementUnknown || trOut.HostCapability == nil {
		t.Fatalf("read transport error structured output wrong: %+v", trOut)
	}
	if !strings.Contains(trTxt, "attempted; transport failed") || !strings.Contains(trTxt, "command enforcement=unknown;") {
		t.Errorf("read transport error text wrong: %q", trTxt)
	}

	// 2. Read-jail exit 77 under tight output cap: Denial.Diagnostic preserves "may have started".
	capBytes := 64
	jailRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "free -h", "max_output_bytes": capBytes},
	})
	if err != nil {
		t.Fatalf("protocol err: %v", err)
	}
	if jailRes.IsError {
		t.Fatalf("ordinary read exit 77 unexpectedly set IsError=true: %+v", jailRes)
	}
	jailOut := decodeStructured[tools.RunOutput](t, jailRes)
	jailTxt := firstTextContent(t, jailRes)
	if jailOut.Denial == nil || jailOut.Denial.VerdictClass != tools.VerdictReadJailUnavailable {
		t.Fatalf("missing read_jail_unavailable denial: %+v", jailOut)
	}
	if !strings.Contains(jailOut.Denial.Diagnostic, "may have started") {
		t.Errorf("Denial.Diagnostic lost 'may have started' under cap: %q", jailOut.Denial.Diagnostic)
	}
	if !strings.Contains(jailTxt, "may have started") {
		t.Errorf("fallback text missing diagnostic: %q", jailTxt)
	}

	// 3. Pre-materialization invalid/unknown alias: IsError=true, StructuredContent MUST be nil.
	badRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "unknown-box", "command": "df -h"},
	})
	if err != nil {
		t.Fatalf("protocol err: %v", err)
	}
	if !badRes.IsError || badRes.StructuredContent != nil {
		t.Fatalf("unknown alias must return IsError=true with nil StructuredContent: %+v", badRes)
	}
}

func TestRunBatchJailDenialSDK(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	ts := "2026-12-18T12:00:00Z"
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(),
		HostCapability: completeKernelSnap(false, "kernel-jailed (read-only label not enabled in this build)", ts),
	}); err != nil {
		t.Fatal(err)
	}

	sshFake := &scriptSSH{
		fn: func(_, cmd string) ([]byte, []byte, int, error) {
			switch cmd {
			case "df -h":
				return nil, []byte("gate: read jail unavailable: pin damaged\n"), 77, nil
			case "uptime":
				return nil, []byte("plain exit 77\n"), 77, nil
			default:
				return []byte("ok\n"), nil, 0, nil
			}
		},
	}
	runner := &tools.Runner{Servers: reg, Sign: &hookFakeSign{}, SSH: sshFake}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	// Recognized jail refusal in batch sets batch-level Denial + Diagnostic.
	res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameRunBatch,
		Arguments: map[string]any{"alias": "web", "commands": []string{"df -h", "free -h"}},
	})
	if err != nil || res.IsError {
		t.Fatalf("batch jail denial: res=%+v err=%v", res, err)
	}
	out := decodeStructured[tools.RunBatchOutput](t, res)
	txt := firstTextContent(t, res)
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictReadJailUnavailable || !strings.Contains(out.Denial.Diagnostic, "pin damaged") {
		t.Fatalf("batch denial wrong: %+v", out.Denial)
	}
	if !strings.Contains(txt, "command enforcement=unknown;") || !strings.Contains(txt, "denial:") {
		t.Errorf("batch text missing enforcement/denial: %q", txt)
	}

	// Non-jail exit 77 on read must NOT synthesize read_jail_unavailable denial.
	res2, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameRunBatch,
		Arguments: map[string]any{"alias": "web", "commands": []string{"uptime"}},
	})
	if err != nil || res2.IsError {
		t.Fatalf("non-jail 77 batch: res=%+v err=%v", res2, err)
	}
	out2 := decodeStructured[tools.RunBatchOutput](t, res2)
	if out2.Denial != nil {
		t.Errorf("non-jail exit 77 synthesized unexpected denial: %+v", out2.Denial)
	}
}

// TestRunBatchPartialFailureSDK covers the mandatory Phase 5 three-read
// regression over the real MCP SDK:
//
//	row 0: recognized read-jail refusal (exit 77)
//	row 1: SSH transport failure
//	row 2: never attempted (skipped)
func TestRunBatchPartialFailureSDK(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	ts := "2026-12-18T12:00:00Z"
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(),
		HostCapability: completeKernelSnap(false, "kernel-jailed (read-only label not enabled in this build)", ts),
	}); err != nil {
		t.Fatal(err)
	}

	sshFake := &scriptSSH{
		fn: func(_, cmd string) ([]byte, []byte, int, error) {
			switch cmd {
			case "df -h":
				return nil, []byte("gate: read jail unavailable: pin damaged; read may have started\n"), 77, nil
			case "free -h":
				return nil, nil, 0, errors.New("ssh: unexpected EOF")
			default:
				return []byte("should not run\n"), nil, 0, nil
			}
		},
	}
	llPath := filepath.Join(t.TempDir(), "live.log")
	ll := livelog.New(llPath, 1<<20)
	signFake := &hookFakeSign{}
	runner := &tools.Runner{Servers: reg, Sign: signFake, SSH: sshFake}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0), LiveLog: ll}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameRunBatch,
		Arguments: map[string]any{"alias": "web", "commands": []string{"df -h", "free -h", "uptime"}},
	})
	if err != nil {
		t.Fatalf("protocol err: %v", err)
	}
	if !res.IsError {
		t.Fatal("partial transport failure must set IsError=true")
	}
	out := decodeStructured[tools.RunBatchOutput](t, res)
	txt := firstTextContent(t, res)

	if out.Denied {
		t.Errorf("Denied=true; want false")
	}
	if len(out.Results) != 3 {
		t.Fatalf("len(Results)=%d; want 3", len(out.Results))
	}
	for i, wantCmd := range []string{"df -h", "free -h", "uptime"} {
		r := out.Results[i]
		if r.Command != wantCmd || r.Kind != "read" || r.Enforcement != capability.EnforcementUnknown || r.HostCapability == nil {
			t.Errorf("row %d metadata wrong: %+v", i, r)
		}
	}
	if out.Results[0].ExitCode != 77 || out.Results[0].Skipped || !strings.Contains(out.Results[0].Stderr, "read jail unavailable") {
		t.Errorf("row 0 wrong: %+v", out.Results[0])
	}
	if out.Results[1].ExitCode != -1 || out.Results[1].Error == "" || out.Results[1].Skipped {
		t.Errorf("row 1 wrong: %+v", out.Results[1])
	}
	if !out.Results[2].Skipped {
		t.Errorf("row 2 not marked Skipped: %+v", out.Results[2])
	}
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictReadJailUnavailable || !strings.Contains(out.Denial.Diagnostic, "may have started") {
		t.Fatalf("earliest batch denial lost: %+v", out.Denial)
	}
	if sshFake.callCount() != 2 {
		t.Errorf("SSH calls=%d; want exactly 2 (no retry, 3rd never attempted)", sshFake.callCount())
	}
	if !strings.Contains(txt, "skipped, not run") || !strings.Contains(txt, "attempted; transport failed") || !strings.Contains(txt, "command enforcement=unknown;") || !strings.Contains(txt, "denial:") {
		t.Errorf("partial failure fallback text incomplete: %q", txt)
	}
	// Partial failures stay outside the convenience live log.
	if b, statErr := os.ReadFile(llPath); statErr == nil && len(b) > 0 {
		t.Errorf("partial failure unexpectedly wrote to LiveLog: %q", b)
	}

	// Transport-first failure without denial still preserves structured output.
	sshFake2 := &scriptSSH{fn: func(_, _ string) ([]byte, []byte, int, error) {
		return nil, nil, 0, errors.New("ssh: dial timeout")
	}}
	runner.SSH = sshFake2
	res2, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameRunBatch,
		Arguments: map[string]any{"alias": "web", "commands": []string{"df -h", "uptime"}},
	})
	if err != nil || !res2.IsError {
		t.Fatalf("transport-first failure: res=%+v err=%v", res2, err)
	}
	out2 := decodeStructured[tools.RunBatchOutput](t, res2)
	if len(out2.Results) != 2 || out2.Denial != nil || out2.Results[0].ExitCode != -1 || !out2.Results[1].Skipped {
		t.Errorf("transport-first structured output wrong: %+v", out2)
	}

	// Pre-materialization unknown alias keeps StructuredContent == nil.
	badRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameRunBatch,
		Arguments: map[string]any{"alias": "ghost", "commands": []string{"df -h"}},
	})
	if err != nil || !badRes.IsError || badRes.StructuredContent != nil {
		t.Fatalf("unknown alias batch must have nil StructuredContent: %+v (err=%v)", badRes, err)
	}
}

func TestServerInstructionsReadJailContract(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	runner := &tools.Runner{Servers: reg, Sign: &hookFakeSign{}, SSH: &hookFakeSSH{}}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	initRes := cs.InitializeResult()
	if initRes == nil {
		t.Fatal("InitializeResult is nil")
	}
	inst := initRes.Instructions
	for _, want := range []string{
		"host_capability",
		"probed_at",
		"capability_error",
		`enforcement="unknown"`,
		"net=allow",
		"network:true",
		"daemon reads",
		"reveal+network",
		"standing grants",
		"await_approvals",
		"read_jail_unavailable",
		"read-only (kernel)",
		"Not covered:",
		"kernel bugs",
		"module autoload",
		"core_pattern",
		"RLIMIT_CORE",
		"CPU-timer accounting",
		"binfmt_misc",
		"abstract socket name squatting",
		"accept_fs=network",
		"accept_fs=autofs",
		"declared fidelity losses",
		"best-effort cleanup of descendants",
		"stalled filesystem",
		"daemon-read verbs",
		"signed writes",
	} {
		if !strings.Contains(inst, want) {
			t.Errorf("serverInstructions missing %q", want)
		}
	}

	toolsRes, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	byName := map[string]string{}
	for _, tl := range toolsRes.Tools {
		byName[tl.Name] = tl.Description
	}
	checks := map[string][]string{
		ToolName:               {"network:true", `enforcement:"unknown"`, "host_capability"},
		ToolNameRunBatch:       {"network:true", `enforcement:"unknown"`, "skipped"},
		ToolNameListServers:    {"host_capability", "without probing"},
		ToolNameStatus:         {"host_capability", "capability_error"},
		ToolNamePing:           {"SSHGATE_JAIL", "host_capability", "capability_error"},
		ToolNameUpdateGate:     {"network_transition_hint", "provisioning"},
		ToolNameAwaitApprovals: {"enforcement"},
	}
	for name, subs := range checks {
		desc := byName[name]
		for _, sub := range subs {
			if !strings.Contains(desc, sub) {
				t.Errorf("tool %s description missing %q: %q", name, sub, desc)
			}
		}
	}
}

func TestUpdateGateNetworkTransitionHintSDK(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(), Fingerprint: "SHA256:web",
	}); err != nil {
		t.Fatal(err)
	}
	body := []byte("fake-gate-binary-payload-v0.2.0\n")
	staged := filepath.Join(t.TempDir(), "sshgate-gate-linux-amd64")
	if err := os.WriteFile(staged, body, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	receipt := fmt.Sprintf("SSHGATE_UPDATED sha256=%x size=%d rev=v0.2.0\n", sum, len(body))

	var preVer string
	var preErr string
	var preExit int
	sshFake := &scriptSSH{
		fn: func(_, cmd string) ([]byte, []byte, int, error) {
			if cmd == "SSHGATE_VERSION" {
				return []byte(preVer), []byte(preErr), preExit, nil
			}
			return []byte("SSHGATE_OK\n"), nil, 0, nil
		},
	}
	phasedFake := &hookFakeSSH{stdout: []byte(receipt)}
	runner := &tools.Runner{
		Servers:        reg,
		Sign:           &hookFakeSign{},
		SSH:            sshFake,
		Phased:         phasedFake,
		Approvals:      &hookApprovals{authMode: "human"},
		StagedGatePath: staged,
	}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	// 1. Pre-v0.1.6 -> v0.2.0 emits conditional hint in both structured JSON and text.
	preVer, preErr, preExit = "SSHGATE_VERSION rev=v0.1.5 tier=rw\n", "", 0
	res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameUpdateGate,
		Arguments: map[string]any{"alias": "web", "reason": "upgrade to v0.2.0"},
	})
	if err != nil || res.IsError {
		t.Fatalf("update_gate pre-v0.1.6: res=%+v err=%v", res, err)
	}
	out := decodeStructured[tools.UpdateGateOutput](t, res)
	txt := firstTextContent(t, res)
	if out.NetworkTransitionHint == "" || !strings.Contains(txt, out.NetworkTransitionHint) {
		t.Errorf("missing transition hint in structured (%q) or text (%q)", out.NetworkTransitionHint, txt)
	}

	// 2. v0.1.6 -> v0.2.0 omits hint.
	preVer, preErr, preExit = "SSHGATE_VERSION rev=v0.1.6 tier=rw\n", "", 0
	res2, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameUpdateGate,
		Arguments: map[string]any{"alias": "web", "reason": "upgrade from v0.1.6"},
	})
	if err != nil || res2.IsError {
		t.Fatalf("update_gate from v0.1.6: res=%+v err=%v", res2, err)
	}
	out2 := decodeStructured[tools.UpdateGateOutput](t, res2)
	if out2.NetworkTransitionHint != "" {
		t.Errorf("unexpected transition hint from v0.1.6: %q", out2.NetworkTransitionHint)
	}

	// 3. Provisioning busy (exit 75): IsError=true before any approval.
	preVer, preErr, preExit = "", "gate: provisioning in progress or incomplete\n", 75
	res3, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolNameUpdateGate,
		Arguments: map[string]any{"alias": "web", "reason": "upgrade while busy"},
	})
	if err != nil {
		t.Fatalf("protocol err: %v", err)
	}
	if !res3.IsError || !strings.Contains(firstTextContent(t, res3), "provisioning in progress or incomplete") {
		t.Errorf("busy exit 75 not surfaced properly: %+v", res3)
	}
}

// ---------------------------------------------------------------------
// Standalone srcmut leaves & green control for scripts/srcmut/sets/p51-sdk.json
// (P-M-ENFORCEMENT-UNKNOWN / text)
// ---------------------------------------------------------------------

func TestEnforcementTextSDKDirect(t *testing.T) {
	v := capability.ViewFromSnapshot(completeKernelSnap(false, "kernel-jailed (read-only label not enabled in this build)", "2026-12-18T12:00:00Z"))
	got := formatCommandEnforcementLine(capability.EnforcementUnknown, &v)
	if !strings.Contains(got, "command enforcement=unknown;") || strings.Contains(got, "command enforcement=kernel") {
		t.Fatalf("MUTATION-EFFECT text-enforcement-claimed-direct\nformatCommandEnforcementLine claimed host enforcement as command enforcement: %q", got)
	}
}

func TestEnforcementTextSDKEffect(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(),
		HostCapability: completeKernelSnap(false, "kernel-jailed (read-only label not enabled in this build)", "2026-12-18T12:00:00Z"),
	}); err != nil {
		t.Fatal(err)
	}
	runner := &tools.Runner{Servers: reg, Sign: &hookFakeSign{}, SSH: &hookFakeSSH{stdout: []byte("ok\n")}}
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "df -h"},
	})
	if err != nil || res.IsError {
		t.Fatalf("SDK read call failed: res=%+v err=%v", res, err)
	}
	txt := firstTextContent(t, res)
	if !strings.Contains(txt, "command enforcement=unknown;") || strings.Contains(txt, "command enforcement=kernel") {
		t.Fatalf("MUTATION-EFFECT text-enforcement-claimed\nSDK fallback text claimed host enforcement as command enforcement: %q", txt)
	}
}

func TestWriteTextSDKControl(t *testing.T) {
	reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("web", registry.Entry{
		Host: "10.0.0.10", Port: 22, User: "u", AddedAt: time.Now().UTC(), Fingerprint: "SHA256:web",
		HostCapability: completeKernelSnap(false, "kernel-jailed (read-only label not enabled in this build)", "2026-12-18T12:00:00Z"),
	}); err != nil {
		t.Fatal(err)
	}
	sshFake := &hookFakeSSH{stdout: []byte("written\n")}
	runner := withV2(&tools.Runner{Servers: reg, Sign: &hookFakeSign{}, SSH: sshFake}, "human")
	srv := &Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
	cs, cleanup := connectLiveServe(t, srv)
	defer cleanup()

	res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      ToolName,
		Arguments: map[string]any{"alias": "web", "command": "touch /tmp/ok", "reason": "control write"},
	})
	if err != nil || res.IsError {
		t.Fatalf("SDK write control failed: res=%+v err=%v", res, err)
	}
	txt := firstTextContent(t, res)
	if !strings.Contains(txt, "write exit=0 approved=true") || strings.Contains(txt, "command enforcement=") {
		t.Fatalf("SDK write control text unexpected: %q", txt)
	}
}
