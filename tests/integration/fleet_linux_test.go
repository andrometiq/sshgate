//go:build integration

// A small fleet without Docker: the built programs of this tree (CLI, MCP
// server, executor, both signers, gate) as processes of their own. The network
// and the person are stand-ins: an SSH server in this process, which starts the
// gate as sshd does (sshd_fleet_linux_test.go has machines with a real one), and
// the person's side of Telegram or of the hosted signer's pages.
package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// hostKeysEnv makes this test binary a door to one host: it puts the named
// folder in the place of /etc/ssh, where the gate reads the host's keys, and
// then becomes the program in its arguments.
const hostKeysEnv = "SSHGATE_TEST_HOST_KEYS"

// homeEnv, beside hostKeysEnv, puts the named folder in the place of the home
// folder that this user has in /etc/passwd, where sshd looks for it.
const homeEnv = "SSHGATE_TEST_HOME"

func TestMain(m *testing.M) {
	if directory := os.Getenv(hostKeysEnv); directory != "" {
		_ = os.Unsetenv(hostKeysEnv)
		err := unix.Mount(directory, "/etc/ssh", "", unix.MS_BIND, "")
		if home := os.Getenv(homeEnv); err == nil && home != "" {
			_ = os.Unsetenv(homeEnv)
			var account *user.User
			if account, err = user.LookupId(strconv.Itoa(os.Getuid())); err == nil {
				err = unix.Mount(home, account.HomeDir, "", unix.MS_BIND, "")
			}
		}
		if err == nil { // the program must not have more rights than on a real host
			err = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
		}
		if err == nil {
			err = syscall.Exec(os.Args[1], os.Args[1:], os.Environ())
		}
		fmt.Fprintln(os.Stderr, "enter the host:", err)
		os.Exit(125)
	}
	code := m.Run()
	if fleetPrograms.directory != "" {
		_ = os.RemoveAll(fleetPrograms.directory)
	}
	os.Exit(code)
}

// onHost is the program as it runs on the host with these keys. It gets a user
// and a mount namespace, so this needs no root.
func onHost(ctx context.Context, keys string, program ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, "/proc/self/exe", program...)
	command.Env = []string{hostKeysEnv + "=" + keys, "PATH=" + os.Getenv("PATH")}
	command.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
		Setpgid:     true,
	}
	return command
}

// --- The programs ---------------------------------------------------------------

// fleetVersions are older programs that some people still run, by the commit that
// they are built from.
var fleetVersions = map[string]string{"v0.3": "2a3d823"}

var fleetPrograms struct {
	mu        sync.Mutex
	directory string
	built     map[string]error
}

// fleetProgram is the path of a program built from this tree, or from an older
// version of it.
func fleetProgram(t *testing.T, version, name string) string {
	t.Helper()
	p := &fleetPrograms
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.directory == "" {
		directory, err := os.MkdirTemp("", "fleet")
		if err != nil {
			t.Fatal(err)
		}
		p.directory, p.built = directory, map[string]error{}
	}
	programs := filepath.Join(p.directory, version, "bin")
	if _, tried := p.built[version]; !tried {
		p.built[version] = buildFleet(filepath.Join(p.directory, version), programs, fleetVersions[version])
	}
	if err := p.built[version]; errors.Is(err, errNoVersion) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(programs, name)
}

var errNoVersion = errors.New("this clone has no older version to build")

func buildFleet(directory, programs, commit string) error {
	source := "../.."
	if commit != "" {
		if exec.Command("git", "cat-file", "-e", commit+"^{commit}").Run() != nil {
			return fmt.Errorf("%w: %s", errNoVersion, commit)
		}
		source = filepath.Join(directory, "source")
		if err := os.MkdirAll(source, 0o700); err != nil {
			return err
		}
		unpack := exec.Command("sh", "-c", `git -C ../.. archive "$1" | tar -x -C "$2"`, "sh", commit, source)
		if output, err := unpack.CombinedOutput(); err != nil {
			return fmt.Errorf("unpack %s: %w\n%s", commit, err, output)
		}
	}
	if err := os.MkdirAll(programs, 0o700); err != nil {
		return err
	}
	build := exec.Command("go", "build", "-buildvcs=false", "-o", programs+"/", "./src/cli/cmd/sshgate", "./src/mcp/cmd/sshgate-mcp",
		"./src/executor/cmd/sshgate-executor", "./src/signer/cmd/sshgate-signer-telegram", "./src/signer-server/cmd/sshgate-signer-server")
	build.Dir = source
	if output, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build the programs: %w\n%s", err, output)
	}
	if commit != "" {
		gate := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-o", filepath.Join(programs, "gate"), "./src/gate/cmd/sshgate-gate")
		gate.Dir, gate.Env = source, append(os.Environ(), "CGO_ENABLED=0")
		if output, err := gate.CombinedOutput(); err != nil {
			return fmt.Errorf("build the gate: %w\n%s", err, output)
		}
		return nil
	}
	gate, err := builtGate()
	if err != nil {
		return err
	}
	// A process that starts meanwhile would hold the file open for writing for a
	// moment, and nobody can run it then.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(filepath.Join(programs, "gate"), gate, 0o755)
}

// output is what a running program has printed so far.
type output struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.data.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.data.String()
}

// eventually waits until done says so.
func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

// service is a program that runs until it is stopped.
type service struct {
	t       *testing.T
	command *exec.Cmd
	printed *output
	ended   chan struct{}
	stop    func()
}

func startService(t *testing.T, ready string, command *exec.Cmd) *service {
	t.Helper()
	s := &service{t: t, command: command, printed: &output{}, ended: make(chan struct{})}
	command.Stdout, command.Stderr = s.printed, s.printed
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { defer close(s.ended); _ = command.Wait() }()
	s.stop = sync.OnceFunc(func() {
		_ = command.Process.Signal(syscall.SIGTERM)
		select {
		case <-s.ended:
		case <-time.After(20 * time.Second):
			_ = command.Process.Kill()
			<-s.ended
			t.Errorf("%s did not stop", filepath.Base(command.Path))
		}
	})
	t.Cleanup(func() {
		s.stop()
		if t.Failed() {
			t.Logf("%s:\n%s", filepath.Base(command.Path), s.printed)
		}
	})
	eventually(t, filepath.Base(command.Path)+" to start", func() bool {
		select {
		case <-s.ended:
			t.Fatalf("%s ended:\n%s", filepath.Base(command.Path), s.printed)
		default:
		}
		return strings.Contains(s.printed.String(), ready)
	})
	return s
}

// --- Machines ---------------------------------------------------------------------

// machine is one SSH server with its own host keys and accounts.
type machine struct {
	t        *testing.T
	etc      string // its /etc/ssh
	port     int
	accounts map[string]string // home folders

	mu   sync.Mutex
	keys []ssh.Signer
}

func newMachine(t *testing.T, accounts ...string) *machine {
	t.Helper()
	m := &machine{t: t, etc: t.TempDir(), accounts: map[string]string{}}
	for _, account := range accounts {
		m.accounts[account] = t.TempDir()
	}
	m.setKeys(newHostKey(t, "ed25519"), newHostKey(t, "ecdsa"))
	m.listen(m.serve)
	return m
}

// listen hands every connection to serve until the test ends.
func (m *machine) listen(serve func(context.Context, net.Conn)) {
	t := m.t
	t.Helper()
	if out, err := onHost(t.Context(), m.etc, "/bin/true").CombinedOutput(); err != nil {
		t.Skipf("a host of its own needs unprivileged user namespaces: %v %s", err, out)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.port = listener.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	serving.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serving.Go(func() { serve(ctx, conn) })
		}
	})
	t.Cleanup(func() { cancel(); _ = listener.Close(); serving.Wait() })
}

func newHostKey(t *testing.T, kind string) ssh.Signer {
	t.Helper()
	var key any
	var err error
	switch kind {
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		t.Fatalf("unknown kind of host key %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// setKeys gives the machine these host keys and takes the others away.
func (m *machine) setKeys(keys ...ssh.Signer) {
	m.t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	old, err := filepath.Glob(filepath.Join(m.etc, "*"))
	for _, path := range old {
		err = errors.Join(err, os.Remove(path))
	}
	for i, key := range keys {
		err = errors.Join(err, os.WriteFile(filepath.Join(m.etc, fmt.Sprintf("ssh_host_%d_key.pub", i)), ssh.MarshalAuthorizedKey(key.PublicKey()), 0o644))
	}
	if err != nil {
		m.t.Fatal(err)
	}
	m.keys = keys
}

// reinstall gives the machine new host keys and empty accounts.
func (m *machine) reinstall() {
	m.t.Helper()
	m.setKeys(newHostKey(m.t, "ed25519"), newHostKey(m.t, "ecdsa"))
	for _, home := range m.accounts {
		if err := errors.Join(os.RemoveAll(home), os.Mkdir(home, 0o700)); err != nil {
			m.t.Fatal(err)
		}
	}
}

// fingerprints are those of the machine's host keys, the one that a client of
// this tree gets to know it by first.
func (m *machine) fingerprints() []string {
	m.t.Helper()
	var known string
	client, err := ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m.port)), &ssh.ClientConfig{Timeout: 10 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error { known = hostkey.Fingerprint(key); return nil }})
	if err == nil {
		_ = client.Close()
	}
	all := []string{known}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range m.keys {
		if fingerprint := hostkey.Fingerprint(key.PublicKey()); fingerprint != known {
			all = append(all, fingerprint)
		}
	}
	return all
}

func (m *machine) serve(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		home, ok := m.accounts[meta.User()]
		rest, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
		for ok && err == nil {
			var listed ssh.PublicKey
			var options []string
			if listed, _, options, rest, err = ssh.ParseAuthorizedKey(rest); err != nil || !bytes.Equal(listed.Marshal(), key.Marshal()) {
				continue
			}
			forced := ""
			for _, option := range options {
				if value, ok := strings.CutPrefix(option, `command="`); ok {
					forced = strings.TrimSuffix(value, `"`)
				}
			}
			return &ssh.Permissions{Extensions: map[string]string{"command": forced}}, nil
		}
		return nil, errors.New("the account does not have this key")
	}}
	m.mu.Lock()
	for _, key := range m.keys {
		config.AddHostKey(key)
	}
	m.mu.Unlock()
	session, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer session.Close()
	go ssh.DiscardRequests(requests)
	gone, cancel := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer running.Wait()
	defer cancel()
	for asked := range channels {
		if asked.ChannelType() != "session" {
			_ = asked.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		channel, requests, err := asked.Accept()
		if err != nil {
			return
		}
		running.Go(func() {
			defer channel.Close()
			for request := range requests {
				var command struct{ Line string }
				ok := request.Type == "exec" && ssh.Unmarshal(request.Payload, &command) == nil
				_ = request.Reply(ok, nil)
				if ok {
					exit := m.exec(gone, session.User(), session.Permissions.Extensions["command"], command.Line, channel)
					_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(exit)}))
					return
				}
			}
		})
	}
}

// exec runs one line as sshd does: in the account's shell, or handed to the
// forced command of its key.
func (m *machine) exec(ctx context.Context, account, forced, line string, channel ssh.Channel) int {
	home := m.accounts[account]
	run, original := line, ""
	if forced != "" {
		run, original = forced, line
	}
	command := onHost(ctx, m.etc, "/bin/sh", "-c", run)
	command.Dir = home
	command.Env = append(command.Env, "HOME="+home, "USER="+account, "LOGNAME="+account, "SHELL=/bin/sh")
	if forced != "" {
		command.Env = append(command.Env, "SSH_ORIGINAL_COMMAND="+original)
	}
	command.Stdout, command.Stderr = channel, channel.Stderr()
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGTERM) }
	command.WaitDelay = 5 * time.Second
	stdin, err := command.StdinPipe()
	if err == nil {
		err = command.Start()
	}
	if err != nil {
		m.t.Errorf("start a program on a host: %v", err)
		return 255
	}
	go func() { _, _ = io.Copy(stdin, channel); _ = stdin.Close() }()
	_ = command.Wait()
	if code := command.ProcessState.ExitCode(); code >= 0 {
		return code
	}
	return 255
}

// console is what a command prints for the account on the machine's own console.
func (m *machine) console(account, line string) string {
	m.t.Helper()
	command := onHost(m.t.Context(), m.etc, "/bin/sh", "-c", line)
	command.Dir = m.accounts[account]
	command.Env = append(command.Env, "HOME="+m.accounts[account], "LOGNAME="+account)
	printed, err := command.Output()
	if err != nil {
		m.t.Fatalf("%s on the console: %v", line, err)
	}
	return string(printed)
}

// file is what the account has at this path below its home, or "".
func (m *machine) file(account, path string) string {
	m.t.Helper()
	return readOrEmpty(m.t, filepath.Join(m.accounts[account], path))
}

// --- A login ----------------------------------------------------------------------

// login is a person's or an agent's account on a laptop: the CLI and the MCP
// server with their own servers.json, on a signer that others may share.
type login struct {
	t      *testing.T
	signer fleetSigner
	root   string // its ~/.config/sshgate
	key    string // the line for authorized_keys
	jobs   string // the socket of its executor
}

func newLogin(t *testing.T, signer fleetSigner) *login {
	t.Helper()
	l := &login{t: t, signer: signer, root: filepath.Join(t.TempDir(), "sshgate")}
	l.jobs = filepath.Join(l.root, "none")
	key, err := tools.EnsureSSHGateKeypair(filepath.Join(l.root, "ssh", "sshgate_ed25519"))
	if err == nil {
		err = os.MkdirAll(filepath.Join(l.root, "pubkey-distrib"), 0o700)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(l.root, "pubkey-distrib", "gate.pub"), signer.publicKey(), 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	l.key = key
	return l
}

func (l *login) environment() []string {
	return append(os.Environ(), "XDG_CONFIG_HOME="+filepath.Dir(l.root), "SSHGATE_SIGNER_SOCK="+l.signer.socketPath(),
		"SSHGATE_GATE_BIN="+fleetProgram(l.t, "", "gate"), "SSHGATE_EXECUTOR_SOCK="+l.jobs)
}

func (l *login) servers() *registry.Servers {
	l.t.Helper()
	servers, err := registry.New(filepath.Join(l.root, "servers.json"))
	if err != nil {
		l.t.Fatal(err)
	}
	return servers
}

// register writes the server into servers.json. Only an entry that somebody
// wrote by hand names another fingerprint than the machine's.
func (l *login) register(alias, account string, m *machine, fingerprint ...string) {
	l.t.Helper()
	known := append(fingerprint, "")[0]
	if known == "" {
		known = m.fingerprints()[0]
	}
	if err := l.servers().Add(alias, registry.Entry{Host: "127.0.0.1", Port: m.port, User: account, Fingerprint: known, AddedAt: time.Now().UTC(),
		ReadOnly: m.accounts[account] != "" && m.file(account, ".sshgate-gate/gate.pub") == ""}); err != nil {
		l.t.Fatal(err)
	}
}

func (l *login) forget(alias string) {
	l.t.Helper()
	if err := l.servers().Remove(alias); err != nil {
		l.t.Fatal(err)
	}
}

// has makes a server that is in use: a gate that takes this signer's writes,
// and an entry in servers.json.
func (l *login) has(alias, account string, m *machine) { l.hasGate("", alias, account, m) }

func (l *login) hasGate(version, alias, account string, m *machine) {
	l.t.Helper()
	home := m.accounts[account]
	err := errors.Join(os.MkdirAll(filepath.Join(home, ".sshgate-gate"), 0o700), os.MkdirAll(filepath.Join(home, ".ssh"), 0o700),
		// A gate is 10 MB, and an update puts a new file in its place.
		linkGate(fleetProgram(l.t, version, "gate"), filepath.Join(home, ".sshgate-gate/gate")),
		os.WriteFile(filepath.Join(home, ".sshgate-gate/gate.pub"), l.signer.publicKey(), 0o600),
		os.WriteFile(filepath.Join(home, ".ssh/authorized_keys"), []byte(`restrict,command="~/.sshgate-gate/gate" `+l.key+"\n"), 0o600))
	if err != nil {
		l.t.Fatal(err)
	}
	l.register(alias, account, m)
}

func linkGate(program, path string) error {
	if err := os.Link(program, path); !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil // another login did it
}

// paste puts the login's plain key line on the server, as the person does before
// `sshgate add`.
func (l *login) paste(account string, m *machine) {
	l.t.Helper()
	directory := filepath.Join(m.accounts[account], ".ssh")
	if err := errors.Join(os.MkdirAll(directory, 0o700), os.WriteFile(filepath.Join(directory, "authorized_keys"), []byte(l.key+"\n"), 0o600)); err != nil {
		l.t.Fatal(err)
	}
}

// cliRun is one run of the CLI in the login's terminal.
type cliRun struct {
	t       *testing.T
	command *exec.Cmd
	printed *output
	ended   chan struct{}
}

func (l *login) start(arguments ...string) *cliRun {
	l.t.Helper()
	r := &cliRun{t: l.t, command: exec.Command(fleetProgram(l.t, "", "sshgate"), arguments...), printed: &output{}, ended: make(chan struct{})}
	r.command.Env = l.environment()
	r.command.Stdout, r.command.Stderr = r.printed, r.printed
	r.command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := r.command.Start(); err != nil {
		l.t.Fatal(err)
	}
	go func() { defer close(r.ended); _ = r.command.Wait() }()
	l.t.Cleanup(func() {
		select {
		case <-r.ended:
		default:
			_ = r.command.Process.Kill()
			<-r.ended
			l.t.Errorf("sshgate %s was still running", strings.Join(arguments, " "))
		}
		if l.t.Failed() {
			l.t.Logf("sshgate %s:\n%s", strings.Join(arguments, " "), r.printed)
		}
	})
	return r
}

// wait gives what the command printed once it has ended with this code. The
// texts must be in it, in this order.
func (r *cliRun) wait(exit int, texts ...string) string {
	r.t.Helper()
	eventually(r.t, "the end of "+strings.Join(r.command.Args[1:], " "), func() bool {
		select {
		case <-r.ended:
			return true
		default:
			return false
		}
	})
	printed := r.printed.String()
	if got := r.command.ProcessState.ExitCode(); got != exit {
		r.t.Errorf("sshgate %s: exit %d, want %d; printed:\n%s", strings.Join(r.command.Args[1:], " "), got, exit, printed)
	}
	requireTexts(r.t, printed, texts...)
	return printed
}

func (l *login) run(exit int, command string, texts ...string) string {
	l.t.Helper()
	return l.start(strings.Fields(command)...).wait(exit, texts...)
}

// requireTexts requires the texts in this order.
func requireTexts(t *testing.T, got string, texts ...string) {
	t.Helper()
	rest := got
	for _, text := range texts {
		_, after, found := strings.Cut(rest, text)
		if !found {
			t.Errorf("no %q (in this order) in:\n%s", text, got)
			return
		}
		rest = after
	}
}

func requireNoText(t *testing.T, got string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(got, text) {
			t.Errorf("%q in:\n%s", text, got)
		}
	}
}

// --- An agent ---------------------------------------------------------------------

// agent is an MCP client with a server program of its own.
type agent struct {
	t       *testing.T
	command *exec.Cmd
	session *mcp.ClientSession
}

func (l *login) agent(version string, arguments ...string) *agent {
	l.t.Helper()
	command := exec.Command(fleetProgram(l.t, version, "sshgate-mcp"), arguments...)
	command.Env = l.environment()
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "fleet", Version: "1"}, nil).Connect(l.t.Context(), &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() {
		// End any tool call still waiting for approval so cleanup does not wait
		// for its approval window.
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		_ = session.Close()
	})
	return &agent{l.t, command, session}
}

// toolCall is one call of a tool, whose answer may wait for a person.
type toolCall struct {
	t      *testing.T
	name   string
	answer chan toolAnswer
}

type toolAnswer struct {
	text    string // what the agent reads
	failed  bool
	written map[string]any
	err     error
}

func (a *agent) start(tool string, arguments map[string]any) *toolCall {
	c := &toolCall{a.t, tool, make(chan toolAnswer, 1)}
	go func() {
		result, err := a.session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: arguments})
		answer := toolAnswer{err: err}
		if err == nil {
			answer.failed = result.IsError
			for _, content := range result.Content {
				if text, ok := content.(*mcp.TextContent); ok {
					answer.text += text.Text + "\n"
				}
			}
			answer.written, _ = result.StructuredContent.(map[string]any)
		}
		c.answer <- answer
	}()
	return c
}

func (c *toolCall) wait() toolAnswer {
	c.t.Helper()
	select {
	case answer := <-c.answer:
		if answer.err != nil {
			c.t.Fatalf("%s: %v", c.name, answer.err)
		}
		return answer
	case <-time.After(60 * time.Second):
		c.t.Fatalf("%s did not answer", c.name)
		return toolAnswer{}
	}
}

func (a *agent) call(tool string, arguments map[string]any) toolAnswer {
	a.t.Helper()
	return a.start(tool, arguments).wait()
}

func write(alias, command string) map[string]any {
	return map[string]any{"alias": alias, "command": command, "reason": "check the server list"}
}

// requireRan requires an approved command that ended well.
func (a toolAnswer) requireRan(t *testing.T) {
	t.Helper()
	if a.failed || a.written["execution_status"] != "succeeded" {
		t.Errorf("the command did not run: %s%v", a.text, a.written)
	}
}

// requireRefused requires a denial of this class with these words in it.
func (a toolAnswer) requireRefused(t *testing.T, class string, texts ...string) {
	t.Helper()
	data, _ := json.Marshal(a.written)
	denial, _ := a.written["denial"].(map[string]any)
	if denial["verdict_class"] != class {
		t.Errorf("want a denial %s, got %s\n%s", class, a.text, data)
	}
	for _, text := range texts {
		if !strings.Contains(a.text+string(data), text) {
			t.Errorf("no %q in the denial %s\n%s", text, a.text, data)
		}
	}
}

// startAdd starts `sshgate add` for the account.
func (l *login) startAdd(alias, account string, m *machine, flags ...string) *cliRun {
	l.t.Helper()
	return l.start(append([]string{"add", alias, fmt.Sprintf("%s@127.0.0.1:%d", account, m.port)}, flags...)...)
}
