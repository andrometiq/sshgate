package ssh_test

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// A server can send without end. A read keeps a bounded part of it, says so,
// and still gives the exit status and the gate's last line.
func TestRunBoundsWhatAServerCanMakeItKeep(t *testing.T) {
	keyPath, pub := generateClientKey(t)
	last := []byte("gate: read jail unavailable\n")
	flood := append(bytes.Repeat([]byte("x"), sshpkg.MaxOutputBytes+1<<20), last...)
	srv := newTestServer(t, pub, func(string) ([]byte, []byte, int) { return flood, []byte("small\n"), 77 })
	defer srv.stop()
	c := &sshpkg.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"), Timeout: 5 * time.Second}
	out, errOut, exit, err := c.Run(context.Background(), srv.host, "user", srv.port, "cat big")
	if err != nil || exit != 77 || string(errOut) != "small\n" {
		t.Fatalf("Run = %q, exit %d, %v", errOut, exit, err)
	}
	if len(out) > sshpkg.MaxOutputBytes+1<<16 || !bytes.HasPrefix(flood, out[:sshpkg.MaxOutputBytes]) {
		t.Errorf("MUTATION-EFFECT run-output-unbounded: kept %d bytes; want about %d", len(out), sshpkg.MaxOutputBytes)
	}
	if !bytes.Contains(out, []byte(" bytes dropped: SSHGate keeps ")) || !bytes.HasSuffix(out, last) {
		t.Errorf("the cut output ends with %q; want a marker and the last line", out[len(out)-200:])
	}
}
