//go:build integration

// The account check of envelope v2 trusts that sshd sets LOGNAME to the login
// name, whatever the client sends. This proves it with the machine's own sshd,
// run without root and without Docker.
package integration_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHDSetsLogname(t *testing.T) {
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		if sshd, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			strictFailOrSkip(t, "no sshd on this machine")
		}
	}
	if os.Geteuid() == 0 {
		strictFailOrSkip(t, "this test runs sshd without root")
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	const foreign = "someone-else"
	if account.Username == foreign {
		t.Fatalf("the test needs a login name other than %q", foreign)
	}

	directory := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	newKey := func() (ssh.Signer, string) {
		_, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		block, err := ssh.MarshalPrivateKey(private, "")
		if err != nil {
			t.Fatal(err)
		}
		return signer, string(pem.EncodeToMemory(block))
	}
	hostKey, hostKeyFile := newKey()
	clientKey, _ := newKey()
	authorizedKeys := write("authorized_keys", `restrict,command="env" `+string(ssh.MarshalAuthorizedKey(clientKey.PublicKey())))
	config := write("sshd_config", fmt.Sprintf(`HostKey %s
AuthorizedKeysFile %s
AcceptEnv LOGNAME SSHGATE_TEST_CONTROL
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitUserRC no
PidFile none
`, write("host_key", hostKeyFile), authorizedKeys))

	// One connection, handed to sshd as inetd would, so no port is raced for
	// and no server outlives the test.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	socket, err := accepted.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	accepted.Close()
	var log bytes.Buffer
	server := exec.CommandContext(t.Context(), sshd, "-i", "-e", "-f", config)
	server.Stdin, server.Stdout, server.Stderr = socket, socket, &log
	server.WaitDelay = 5 * time.Second
	err = server.Start()
	socket.Close()
	if err != nil {
		t.Fatal(err)
	}
	fail := func(step string, err error) {
		t.Helper()
		conn.Close()
		_ = server.Wait()
		t.Fatalf("%s: %v\nsshd: %s", step, err, log.String())
	}

	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	transport, channels, requests, err := ssh.NewClientConn(conn, "sshd", &ssh.ClientConfig{
		User: account.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(clientKey)}, HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
	})
	if err != nil {
		fail("log in", err)
	}
	client := ssh.NewClient(transport, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		fail("open a session", err)
	}
	// sshd confirms both, so LOGNAME below is not merely a variable it dropped.
	for name, value := range map[string]string{"LOGNAME": foreign, "SSHGATE_TEST_CONTROL": "arrived"} {
		if err := session.Setenv(name, value); err != nil {
			fail("send "+name, err)
		}
	}
	output, err := session.Output("the client's own command")
	if err != nil {
		fail("run the forced command", err)
	}
	seen := func(name string) (values []string) {
		for line := range strings.Lines(string(output)) {
			if value, ok := strings.CutPrefix(line, name+"="); ok {
				values = append(values, strings.TrimSuffix(value, "\n"))
			}
		}
		return values
	}
	for name, want := range map[string]string{
		"SSH_ORIGINAL_COMMAND": "the client's own command", // the forced command ran
		"SSHGATE_TEST_CONTROL": "arrived",                  // the client's variables reach it
		"LOGNAME":              account.Username,
	} {
		if got := seen(name); !slices.Equal(got, []string{want}) {
			t.Errorf("the forced command sees %s=%q, want %q", name, got, want)
		}
	}
	client.Close()
	_ = server.Wait() // its status is that of the closed connection
}
