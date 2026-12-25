package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestSignerTools starts the test binary as sshgate-mcp.
func TestMain(m *testing.M) {
	if os.Getenv("SSHGATE_TEST_MCP") != "" {
		os.Exit(run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// --signer needs only the socket. The folder has an ssh key that stops the other
// server, and stays as it is.
func TestSignerTools(t *testing.T) {
	config, socket := filepath.Join(t.TempDir(), "sshgate"), filepath.Join(t.TempDir(), "s")
	if err := os.MkdirAll(filepath.Join(config, "ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "ssh", "sshgate_ed25519"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0); err != nil {
		t.Fatal(err)
	}
	start := func(args ...string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "SSHGATE_TEST_MCP=1", "XDG_CONFIG_HOME="+filepath.Dir(config), "SSHGATE_SIGNER_SOCK="+socket)
		return cmd
	}
	if out, err := start().CombinedOutput(); err == nil || !strings.Contains(string(out), "ssh key") {
		t.Fatalf("without --signer: %v\n%s", err, out)
	}

	session, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "agent", Version: "1"}, nil).
		Connect(t.Context(), &mcpsdk.CommandTransport{Command: start("--signer"), TerminateDuration: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	if want := []string{"cancel_request", "pick_up_signature", "request_signature"}; !slices.Equal(names, want) {
		t.Errorf("tools %v, want %v", names, want)
	}
	result, err := session.CallTool(t.Context(), &mcpsdk.CallToolParams{Name: "request_signature",
		Arguments: map[string]any{"server": "web-1", "command": "true", "reason": "load new config"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := result.Content[0].(*mcpsdk.TextContent).Text; !result.IsError || !strings.Contains(text, "signer's socket") {
		t.Errorf("the socket isn't open to this login, and the answer is %q", text)
	}
	if err := session.Close(); err != nil {
		t.Errorf("at the end of stdin: %v", err)
	}
	if files, err := os.ReadDir(config); err != nil || len(files) != 1 {
		t.Errorf("files in the folder: %v, %v", files, err)
	}
}
