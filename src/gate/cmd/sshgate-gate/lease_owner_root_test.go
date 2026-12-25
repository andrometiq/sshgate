//go:build linux && ledgerroot

package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The person may put lease.pub in place with root's login. The gate, which runs
// as the account, accepts root's file as its own, and says so if it can't read it.
// Run by make test-ledger-root.
func TestLeasePubOwnedByRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root")
	}
	const account = 65534
	// Not t.TempDir(): it is below root's home, which the account can't enter.
	home, err := os.MkdirTemp("/var/tmp", "sshgate-lease-owner-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	if err := os.Chmod(home, 0o755); err != nil {
		t.Fatal(err)
	}
	server := leaseServer{filepath.Join(home, ".sshgate-gate"), newSigner(t), newSigner(t)}
	if err := os.Mkdir(server.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(server.dir, "gate"), string(treeGateBytes(t)), 0o755)
	if err := os.Chown(server.dir, account, account); err != nil {
		t.Fatal(err)
	}
	run := func(line string) (string, string, int) {
		t.Helper()
		command := exec.Command(filepath.Join(server.dir, "gate"))
		command.Dir = "/"
		command.Env = []string{"PATH=" + os.Getenv("PATH"), "LOGNAME=" + testGateAccount, "SSH_ORIGINAL_COMMAND=" + line}
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: account, Gid: account}}
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		if err := command.Run(); command.ProcessState == nil {
			t.Fatal(err)
		}
		return stdout.String(), stderr.String(), command.ProcessState.ExitCode()
	}
	refused := func(line, text string) {
		t.Helper()
		if stdout, stderr, code := run(line); code != exitNoPermVal || stdout != "" || !strings.HasPrefix(stderr, "gate: "+text) {
			t.Errorf("exit %d stdout %q stderr %q; want the refusal %q", code, stdout, stderr, text)
		}
	}
	state := func(want string) {
		t.Helper()
		if stdout, stderr, _ := run("SSHGATE_KEYSET_STATUS"); !strings.Contains(stdout, `"lease":`+want) {
			t.Errorf("status %q %q, want the lease part %s", stdout, stderr, want)
		}
	}

	server.setKeys(t, leaseLineOf(server.signer), 0o644)
	state(`{"state":"on","keys":["` + sigwire.KeyID(server.signer.Public().(ed25519.PublicKey)) + `"]}`)
	refused("cat /dev/null", sigwire.GateDenyLeaseMissing)
	refused(server.line(t, "cat /dev/null", nil), sigwire.GateDenyLeaseHost) // the key is good, the host key is made up
	server.setKeys(t, leaseLineOf(server.signer), 0o600)
	state(`{"state":"damaged","keys":[]}`)
	refused("cat /dev/null", sigwire.GateDenyLeaseFile)
}
