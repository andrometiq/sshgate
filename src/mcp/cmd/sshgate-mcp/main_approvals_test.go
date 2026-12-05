package main

import (
	"io"
	"log"
	"testing"

	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
)

// Production wiring puts the v2 approval client on the same signer socket as
// the v1 client (spec A13b: Runner gains Approvals).
func TestBuildServer_WiresApprovalClientOnSignerSocket(t *testing.T) {
	t.Parallel()
	const sock = "/tmp/sshgate-test.sock"
	srv, err := buildServer(t.TempDir(), sock, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	client, ok := srv.Runner.Approvals.(*signpkg.ApprovalClient)
	if !ok || client.SocketPath != sock {
		t.Fatalf("Runner.Approvals = %#v; want *sign.ApprovalClient on %s", srv.Runner.Approvals, sock)
	}
}
