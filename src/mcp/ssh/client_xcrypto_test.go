package ssh_test

import (
	"bytes"
	"context"
	cryptoed "crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sshlib "golang.org/x/crypto/ssh"

	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// Regression tests for two golang.org/x/crypto/ssh flaws a host could trigger
// in Client.Run before v0.55.0:
//   - v0.52.0 ssh/channel.go: SendRequest drained a closed channel in a loop
//     that never ends, so a host that dropped the connection right after the
//     session opened left Run spinning at full CPU, and ctx could not stop it.
//   - v0.52.0 ssh/session.go: an exit-status shorter than four bytes panicked
//     in a library goroutine, killing the whole process.

// startScriptedServer accepts one connection authenticated by authKey and hands
// the first session channel to script, which owns the rest of the connection.
// The connection is closed when script returns.
func startScriptedServer(t *testing.T, authKey sshlib.PublicKey, script func(tcp net.Conn, newCh sshlib.NewChannel)) int {
	t.Helper()
	_, hostPriv, err := cryptoed.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := sshlib.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &sshlib.ServerConfig{
		PublicKeyCallback: func(_ sshlib.ConnMetadata, key sshlib.PublicKey) (*sshlib.Permissions, error) {
			if bytes.Equal(key.Marshal(), authKey.Marshal()) {
				return &sshlib.Permissions{}, nil
			}
			return nil, errors.New("public key not authorized")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		tcp, err := ln.Accept()
		if err != nil {
			return
		}
		defer tcp.Close()
		_, chans, reqs, err := sshlib.NewServerConn(tcp, cfg)
		if err != nil {
			return
		}
		go sshlib.DiscardRequests(reqs)
		for newCh := range chans {
			if newCh.ChannelType() != "session" {
				_ = newCh.Reject(sshlib.UnknownChannelType, "unknown channel")
				continue
			}
			script(tcp, newCh)
			return
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().(*net.TCPAddr).Port
}

// runWithin calls Run and fails the test, naming what, if Run has not
// returned within bound.
func runWithin(t *testing.T, what string, c *sshpkg.Client, port int, bound time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, _, err := c.Run(ctx, "127.0.0.1", "tester", port, "true")
		result <- err
	}()
	select {
	case err := <-result:
		return err
	case <-time.After(bound):
		// Cancelling is the caller's only lever; on x/crypto v0.52.0 it did
		// not stop the spin either.
		cancel()
		t.Fatalf("%s: Run did not return within %v", what, bound)
		return nil
	}
}

func TestClient_Run_ReturnsWhenHostDropsAfterSessionOpen(t *testing.T) {
	keyPath, pub := generateClientKey(t)
	for round := range 20 {
		port := startScriptedServer(t, pub, func(tcp net.Conn, newCh sshlib.NewChannel) {
			if _, _, err := newCh.Accept(); err != nil {
				return
			}
			// Confirm the session, then drop the connection before any request.
			_ = tcp.Close()
		})
		c := &sshpkg.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"), Timeout: 5 * time.Second}
		err := runWithin(t, fmt.Sprintf("round %d", round), c, port, 10*time.Second)
		if err == nil {
			t.Fatalf("round %d: Run succeeded on a dropped session", round)
		}
	}
}

func TestClient_Run_ShortExitStatusIsAnErrorNotAPanic(t *testing.T) {
	keyPath, pub := generateClientKey(t)
	port := startScriptedServer(t, pub, func(_ net.Conn, newCh sshlib.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		for req := range reqs {
			if req.Type != "exec" {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			// An exit-status payload is a uint32; send two bytes.
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0})
			_ = ch.Close()
			return
		}
	})
	c := &sshpkg.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"), Timeout: 5 * time.Second}
	err := runWithin(t, "short exit-status", c, port, 10*time.Second)
	if err == nil || !strings.Contains(err.Error(), "exit-status") {
		t.Fatalf("Run with a short exit-status: err=%v; want a malformed exit-status error", err)
	}
}
