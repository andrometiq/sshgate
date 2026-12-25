package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// leaseSigner answers on the signer's socket: with refusal, or with a lease from
// key. The channel gets each request.
func leaseSigner(t *testing.T, key ed25519.PrivateKey, refusal string) <-chan approvalwire.ReadLeaseRequest {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s")
	t.Setenv("SSHGATE_SIGNER_SOCK", socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	asked := make(chan approvalwire.ReadLeaseRequest, 9)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var req approvalwire.ReadLeaseRequest
			frame, _ := bufio.NewReader(conn).ReadString('\n')
			_ = json.Unmarshal([]byte(frame), &req)
			asked <- req
			answer := refusal
			if answer == "" {
				holder, _ := hex.DecodeString(req.Pub)
				now := time.Now().Unix()
				lease, err := sigwire.IssueLease(key, sigwire.Lease{Host: req.Fingerprint, User: req.Account, By: "laptop", Pub: holder, IssuedAt: now, Exp: now + 900})
				if err != nil {
					t.Error(err)
				}
				answer = fmt.Sprintf(`{"approval_proto":1,"ok":true,"read_lease":{"lease":%q,"key":"%x"}}`, lease, key.Public())
			}
			_, _ = io.WriteString(conn, answer+"\n")
			_ = conn.Close()
		}
	}()
	return asked
}

const leaseHost = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func seedLeaseServer(t *testing.T) {
	seedConfigRoot(t, map[string]registry.Entry{"web-1": {Host: "h", Port: 22, User: "deploy", AddedAt: time.Now(), Fingerprint: leaseHost}})
}

// runForLease returns what went to stdout and to stderr.
func runForLease(t *testing.T, args ...string) (stdout, stderr string, exit int) {
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() { exit = run(append([]string{"lease"}, args...)) })
	})
	return stdout, stderr, exit
}

// What a shell puts into "$(sshgate lease ...)" is a line that the gate accepts,
// for exactly the command it runs.
func TestLeasePrintsOnlyTheLine(t *testing.T) {
	seedLeaseServer(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	asked := leaseSigner(t, key, "")
	for _, c := range []struct {
		args    []string
		command string
	}{
		{[]string{"web-1", "df -h"}, "df -h"},
		{[]string{"web-1", "df", "-h"}, "df -h"},
		{[]string{"web-1", "journalctl -g 'a  b' | tail\n\n"}, "journalctl -g 'a  b' | tail"},
		{[]string{"web-1", "SSHGATE_READ1 confined,net curl -s https://example.net"}, "SSHGATE_READ1 confined,net curl -s https://example.net"},
	} {
		stdout, stderr, exit := runForLease(t, c.args...)
		sent, err := exec.Command("/bin/sh", "-c", `printf %s "$(printf %s "$1")"`, "sh", stdout).Output()
		if err != nil {
			t.Fatal(err)
		}
		lease, command := sigwire.CutLease(string(sent))
		if exit != 0 || stderr != "" || stdout != string(sent)+"\n" || command != c.command {
			t.Fatalf("%q: exit %d, stdout %q, stderr %q", c.args, exit, stdout, stderr)
		}
		if _, err := sigwire.VerifyLease(lease, command, []ed25519.PublicKey{pub}, []string{leaseHost}, "deploy", time.Now()); err != nil {
			t.Errorf("%q: the gate refuses it: %v", c.args, err)
		}
		if req := <-asked; req.Account != "deploy" || req.Fingerprint != leaseHost {
			t.Errorf("asked for %+v", req)
		}
	}
	// What needs no lease waits for no signer.
	for _, free := range []string{sigwire.HostKeysCommand, "SSHGATE_VERSION"} {
		if stdout, stderr, exit := runForLease(t, "web-1", free); exit != 0 || stdout != free+"\n" || stderr != "" || len(asked) != 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, %d requests", free, exit, stdout, stderr, len(asked))
		}
	}
}

// Without a lease the gate must still get the command, to refuse it. An agent
// reads why in words, and gets no line to paste.
func TestLeaseRefused(t *testing.T) {
	refusal := func(code, message string) string {
		return fmt.Sprintf(`{"approval_proto":1,"ok":false,"error":{"code":%q,"message":%q}}`, code, message)
	}
	for name, c := range map[string]struct{ server, answer, text string }{
		"stopped":         {"web-1", refusal("invalid_request", "reads_stopped: x"), "the user stopped reads at the signer."},
		"not on the list": {"web-1", refusal("invalid_request", "server_not_enrolled: x"), "is not on the signer's list"},
		"revoked":         {"web-1", refusal("not_found", approvalwire.MessageNotFound), "no longer accepts this machine"},
		"bad answer":      {"web-1", "{}", "the signer does not answer"},
		"no signer":       {"web-1", "none", "the signer does not answer"},
		"unknown server":  {"web-2", "", `"web-2" is not registered`},
	} {
		t.Run(name, func(t *testing.T) {
			seedLeaseServer(t)
			_, key, _ := ed25519.GenerateKey(nil)
			leaseSigner(t, key, c.answer)
			if c.answer == "none" {
				t.Setenv("SSHGATE_SIGNER_SOCK", filepath.Join(t.TempDir(), "none"))
			}
			stdout, stderr, exit := runForLease(t, c.server, "df -h")
			if exit != 1 || stdout != "df -h\n" {
				t.Errorf("exit %d, stdout %q", exit, stdout)
			}
			if !strings.Contains(stderr, c.text) || !strings.HasSuffix(stderr, " "+ssh.ReadLeaseAdvice+"\n") || strings.Count(stderr, "\n") != 1 {
				t.Errorf("stderr %q", stderr)
			}
			for _, paste := range []string{"ssh ", "ssh-", "$(", "lease.pub", "rm "} {
				if strings.Contains(strings.ReplaceAll(stderr, "sshgate ", ""), paste) {
					t.Errorf("%q hands the agent %q", stderr, paste)
				}
			}
		})
	}
}

func TestLeaseUsage(t *testing.T) {
	seedLeaseServer(t)
	for _, args := range [][]string{nil, {"web-1"}, {"web-1", ""}, {"web-1", "\n"}, {"--server", "web-1", "df"}} {
		stdout, stderr, exit := runForLease(t, args...)
		if exit != 2 || stdout != "" || stderr != leaseUsage {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, exit, stdout, stderr)
		}
	}
	if stdout, _, exit := runForLease(t, "--help"); exit != 0 || stdout != leaseUsage {
		t.Errorf("--help: exit %d, %q", exit, stdout)
	}
	// The gate sends an agent here, so this text holds the whole set-up.
	for _, want := range []string{"IdentitiesOnly yes", "must answer SSHGATE_OK"} {
		if !strings.Contains(leaseUsage, want) {
			t.Errorf("the usage lacks %q", want)
		}
	}
}

// A signer that hangs holds up a read as long as in the SSH client, not 30 seconds.
func TestLeaseSilentSigner(t *testing.T) {
	seedLeaseServer(t)
	socket := filepath.Join(t.TempDir(), "s")
	t.Setenv("SSHGATE_SIGNER_SOCK", socket)
	listener, err := net.Listen("unix", socket) // nobody accepts
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	start := time.Now()
	stdout, stderr, exit := runForLease(t, "web-1", "df -h")
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	if exit != 1 || stdout != "df -h\n" || !strings.Contains(stderr, "no read lease: the signer does not answer.") {
		t.Errorf("exit %d, stdout %q, stderr %q", exit, stdout, stderr)
	}
}
