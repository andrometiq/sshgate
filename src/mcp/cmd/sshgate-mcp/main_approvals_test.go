package main

import (
	"io"
	"log"
	"testing"

	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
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

// Every signed dispatch goes through RunPhased on the one SSH client (E28).
func TestBuildServer_WiresPhasedRunnerOnSSHClient(t *testing.T) {
	t.Parallel()
	srv, err := buildServer(t.TempDir(), "/tmp/sshgate-test.sock", log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	phased, ok := srv.Runner.Phased.(*sshpkg.Client)
	if !ok || phased == nil || any(phased) != any(srv.Runner.SSH) {
		t.Fatalf("Runner.Phased = %#v; want the *ssh.Client wired as Runner.SSH", srv.Runner.Phased)
	}
	if phased.Lease == nil {
		t.Error("the SSH client has no way to ask for a read lease")
	}
}

// The coordinators log through the server's logger, so an operator can see
// why a report was not accepted (A13b fix round 1, F4).
func TestBuildServer_WiresRunnerLoggerToServerLogger(t *testing.T) {
	t.Parallel()
	logger := log.New(io.Discard, "", 0)
	srv, err := buildServer(t.TempDir(), "/tmp/sshgate-test.sock", logger)
	if err != nil {
		t.Fatal(err)
	}
	if srv.Runner.Logger != logger || srv.Logger != logger {
		t.Fatalf("Runner.Logger = %p, server Logger = %p; want both %p", srv.Runner.Logger, srv.Logger, logger)
	}
}
