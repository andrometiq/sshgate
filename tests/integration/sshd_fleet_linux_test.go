//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// server is a machine whose SSH server is the real sshd of this computer, run
// without root. So it has one account: the user who runs the tests, with an
// empty home folder in the place of the real one.
type server struct {
	*machine
	account string
	home    string
	owner   string // the key file of the owner's own login, which has no gate
	log     output
}

// newServer starts one sshd for each connection, as inetd does: no port is raced
// for, and none outlives the test. The options are lines of sshd_config.
func newServer(t *testing.T, options ...string) *server {
	t.Helper()
	program, err := exec.LookPath("sshd")
	if err != nil {
		if program, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			strictFailOrSkip(t, "no sshd on this machine")
		}
	}
	if os.Geteuid() == 0 {
		strictFailOrSkip(t, "this test runs sshd without root")
	}
	account, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{machine: &machine{t: t, etc: t.TempDir(), accounts: map[string]string{}}, account: account.Username, home: t.TempDir()}
	s.accounts[s.account] = s.home

	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	s.setKeys(hostKey)
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	config := append([]string{"HostKey /etc/ssh/host_key", "AuthorizedKeysFile .ssh/authorized_keys", "StrictModes no", "UsePAM no",
		"PasswordAuthentication no", "KbdInteractiveAuthentication no", "PidFile none"}, options...)
	s.owner = filepath.Join(t.TempDir(), "owner")
	_, err = tools.EnsureSSHGateKeypair(s.owner)
	if err := errors.Join(err, os.WriteFile(filepath.Join(s.etc, "host_key"), pem.EncodeToMemory(block), 0o600),
		os.WriteFile(filepath.Join(s.etc, "sshd_config"), []byte(strings.Join(config, "\n")+"\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	s.listen(func(ctx context.Context, conn net.Conn) {
		socket, err := conn.(*net.TCPConn).File()
		_ = conn.Close()
		if err != nil {
			t.Error(err)
			return
		}
		defer socket.Close()
		command := onHost(ctx, s.etc, program, "-i", "-e", "-f", "/etc/ssh/sshd_config")
		command.Env = append(command.Env, homeEnv+"="+s.home)
		command.Stdin, command.Stdout, command.Stderr = socket, socket, &s.log
		command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGTERM) }
		command.WaitDelay = 5 * time.Second
		_ = command.Run() // its status is that of the closed connection
	})
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("sshd:\n%s", &s.log)
		}
	})
	return s
}

// allow appends lines to authorized_keys.
func (s *server) allow(lines ...string) {
	s.t.Helper()
	path := filepath.Join(s.home, ".ssh", "authorized_keys")
	if err := os.WriteFile(path, []byte(readOrEmpty(s.t, path)+strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// hasServer makes a server that is in use, with a gate of this version, and lets
// its owner in too.
func (l *login) hasServer(version, alias string, s *server) {
	l.t.Helper()
	l.hasGate(version, alias, s.account, s.machine)
	owner, err := tools.EnsureSSHGateKeypair(s.owner)
	if err != nil {
		l.t.Fatal(err)
	}
	s.allow(owner)
}

// joins gives another login access to a server that is in use.
func (l *login) joins(alias string, s *server) {
	l.t.Helper()
	s.allow(`restrict,command="~/.sshgate-gate/gate" ` + l.key)
	l.register(alias, s.account, s.machine)
}

// ran is what a run of the ssh program gave.
type ran struct {
	out, err string
	exit     int
}

// ssh sends line with the ssh program and the key in this file.
func (s *server) ssh(key, line string, stdin ...byte) ran {
	s.t.Helper()
	command := exec.CommandContext(s.t.Context(), "ssh", "-F", "none", "-i", key, "-p", strconv.Itoa(s.port), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
		s.account+"@127.0.0.1", line)
	var out, errOut bytes.Buffer
	command.Stdin, command.Stdout, command.Stderr = bytes.NewReader(stdin), &out, &errOut
	var exit *exec.ExitError
	if err := command.Run(); err != nil && !errors.As(err, &exit) {
		s.t.Fatal(err)
	}
	return ran{out.String(), errOut.String(), command.ProcessState.ExitCode()}
}

// byOwner runs a line that the owner pastes over the own login.
func (s *server) byOwner(line string, stdin ...byte) string {
	s.t.Helper()
	got := s.ssh(s.owner, line, stdin...)
	if got.exit != 0 {
		s.t.Fatalf("the owner's %q: %+v", line, got)
	}
	return got.out
}

// ssh sends line as a person with this login's key does.
func (l *login) ssh(s *server, line string) ran {
	l.t.Helper()
	return s.ssh(filepath.Join(l.root, "ssh", "sshgate_ed25519"), line)
}

// requirePrinted requires a command that ran and printed exactly this.
func (r ran) requirePrinted(t *testing.T, want string) {
	t.Helper()
	if r != (ran{out: want}) {
		t.Errorf("got %+v, want exit 0 and %q", r, want)
	}
}

// requireRefused requires the one line of the gate's refusal and no output.
func (r ran) requireRefused(t *testing.T, text string) {
	t.Helper()
	if r.exit != 77 || r.out != "" || !strings.HasPrefix(r.err, "gate: "+text) || strings.Count(r.err, "\n") != 1 {
		t.Errorf("got %+v, want exit 77 and the refusal %q", r, text)
	}
}

// startExecutor starts the login's executor for async calls.
func (l *login) startExecutor() {
	l.t.Helper()
	runtime, err := os.MkdirTemp("", "run") // short, for the socket
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = os.RemoveAll(runtime) })
	command := exec.Command(fleetProgram(l.t, "", "sshgate-executor"))
	command.Env = append(l.environment(), "XDG_RUNTIME_DIR="+runtime)
	startService(l.t, "executor queue metrics", command)
	l.jobs = filepath.Join(runtime, "sshgate", "executor.sock")
	eventually(l.t, "the executor's socket", func() bool {
		conn, err := net.Dial("unix", l.jobs)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
}

// --- A second machine of the hosted signer ------------------------------------------

// hostedMachine is another machine with its own key, which asks the same signer.
type hostedMachine struct {
	*hostedSigner
	files signerFiles
}

func (m hostedMachine) socketPath() string { return m.files.socket }

func (s *hostedSigner) addMachine(name string) hostedMachine {
	s.t.Helper()
	m := hostedMachine{s, newSignerFiles(s.t)}
	key, err := exec.Command(fleetProgram(s.t, "", "sshgate-signer-server"), "--add-client", name, "--client-owner", "laptop", "--db", s.path("state.db")).Output()
	if err != nil {
		s.t.Fatalf("add the machine %s: %v", name, err)
	}
	m.files.write("api-key", string(key))
	for _, half := range []string{"key", "pub"} {
		if err := os.Rename(m.files.path("signing."+half), m.files.path("daemon."+half)); err != nil {
			s.t.Fatal(err)
		}
	}
	m.files.startDaemon("", fmt.Sprintf("type = \"hosted\"\n[backend.hosted]\nbase_url = \"http://%s\"\napi_key_file = %q\nclient_id = %q\n",
		s.address, m.files.path("api-key"), name))
	return m
}
