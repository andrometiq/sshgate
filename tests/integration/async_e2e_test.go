//go:build integration && linux

// C5 — Async integration and end-to-end tests against a real sshgate-executor
// process, real sshgate-mcp processes over stdio JSON-RPC, a real signerkit
// daemon with the v2 approval lifecycle and a scripted notifier, and the live
// Docker SSH target (spec C5, r5.1 C-34, r5.7, r5.8 C-67, OQ2 ruling 40).
//
// Every spawned executor and MCP process runs with isolated temporary
// XDG_RUNTIME_DIR and XDG_CONFIG_HOME (E70) so the operator's live socket,
// lock, and approval/executor journals are never touched.
package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

const (
	asyncFaultCutExit       = 86 // internal/faultpoint.Exit
	asyncFaultUncertainExit = 1  // fatal ErrCommitUncertain returned by Service.Serve
)

// asyncNotifier is a controllable v2 lifecycle.Notifier for C5: it supports
// immediate auto-approval, hold-until-released approval, and blocking inside
// SendParts so C-67 can deliver SIGTERM while the executor waits in E63's
// notification poll.
type asyncNotifier struct {
	mu       sync.Mutex
	runtime  *signerkit.ApprovalRuntime
	nextID   int64
	mode     string // "auto" or "hold"
	pending  []heldCard
	cards    int
	statuses []string
	voted    map[string]bool
	errs     []error
	votes    sync.WaitGroup
	stop     chan struct{}
	stopped  bool

	blockSend   chan struct{}
	sendEntered chan struct{}
	enteredOnce bool
}

type heldCard struct {
	handle    string
	challenge string
	msgID     int64
}

func newAsyncNotifier(mode string) *asyncNotifier {
	return &asyncNotifier{
		mode:   mode,
		nextID: 100,
		voted:  map[string]bool{},
		stop:   make(chan struct{}),
	}
}

func (n *asyncNotifier) bind(r *signerkit.ApprovalRuntime) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.runtime = r
	return nil
}

func (n *asyncNotifier) close() {
	n.mu.Lock()
	if !n.stopped {
		n.stopped = true
		close(n.stop)
	}
	if n.blockSend != nil {
		select {
		case <-n.blockSend:
		default:
			close(n.blockSend)
		}
	}
	n.mu.Unlock()
	n.votes.Wait()
}

func (n *asyncNotifier) setMode(mode string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.mode = mode
	n.pending = nil
}

// armSendBlock blocks the next SendParts call until releaseSendBlock is called,
// returning a channel closed as soon as SendParts has been entered.
func (n *asyncNotifier) armSendBlock() <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.blockSend = make(chan struct{})
	n.sendEntered = make(chan struct{})
	n.enteredOnce = false
	return n.sendEntered
}

func (n *asyncNotifier) releaseSendBlock() {
	n.mu.Lock()
	ch := n.blockSend
	n.blockSend = nil
	n.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

func (n *asyncNotifier) Burst(ctx context.Context, fn func(lifecycle.BurstSession) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(n)
}

func (n *asyncNotifier) id() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextID++
	return n.nextID
}

func (n *asyncNotifier) SendParts(ctx context.Context, _ lifecycle.Notification) ([]int64, error) {
	n.mu.Lock()
	block := n.blockSend
	entered := n.sendEntered
	if block != nil && !n.enteredOnce && entered != nil {
		n.enteredOnce = true
		close(entered)
	}
	n.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.stop:
			return nil, errors.New("notifier stopped")
		}
	}
	return []int64{n.id()}, nil
}

func (n *asyncNotifier) SendCard(_ context.Context, card lifecycle.Notification) (int64, error) {
	id := n.id()
	n.consider(card, id)
	return id, nil
}

func (n *asyncNotifier) EditCard(_ context.Context, id int64, card lifecycle.Notification) (lifecycle.EditOutcome, error) {
	n.consider(card, id)
	return lifecycle.EditConfirmed, nil
}

func (n *asyncNotifier) EditStatus(_ context.Context, _ int64, display lifecycle.StatusDisplay) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.statuses = append(n.statuses, display.State)
	return nil
}

func (n *asyncNotifier) MarkIncomplete(context.Context, int64) error { return nil }

func (n *asyncNotifier) consider(card lifecycle.Notification, msgID int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cards++
	if card.Revision != 1 || n.voted[card.Handle] || n.stopped {
		return
	}
	if n.mode == "auto" {
		n.voted[card.Handle] = true
		n.votes.Add(1)
		go n.castVote(card.Handle, card.Challenge, msgID, ap.VoteApprove)
		return
	}
	// Hold mode: record once so the test can release approval deterministically.
	for _, existing := range n.pending {
		if existing.handle == card.Handle {
			return
		}
	}
	n.pending = append(n.pending, heldCard{handle: card.Handle, challenge: card.Challenge, msgID: msgID})
}

func (n *asyncNotifier) cardCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cards
}

func (n *asyncNotifier) voteErrors() []error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]error(nil), n.errs...)
}

// approveRequest waits for the held Revision-1 card matching requestID and
// casts an Approve vote, so an earlier subtest failure can never poison later
// subtests via a blind FIFO pop.
func (n *asyncNotifier) approveRequest(t *testing.T, requestID string, timeout time.Duration) {
	t.Helper()
	wantHandle := ap.CardHandleFor(ap.RecordKey(fmt.Sprintf("local-uid:%d", os.Geteuid()), requestID), 0)
	var card heldCard
	requireEventually(t, timeout, func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		for i, c := range n.pending {
			if c.handle == wantHandle {
				card = c
				n.pending = append(n.pending[:i], n.pending[i+1:]...)
				n.voted[card.handle] = true
				n.votes.Add(1)
				return true
			}
		}
		return false
	}, "held revision-1 approval card for %s (handle %s) never arrived", requestID, wantHandle)
	go n.castVote(card.handle, card.challenge, card.msgID, ap.VoteApprove)
}

func (n *asyncNotifier) castVote(handle, challenge string, msgID int64, decision string) {
	defer n.votes.Done()
	fail := func(err error) {
		n.mu.Lock()
		n.errs = append(n.errs, err)
		n.mu.Unlock()
	}
	n.mu.Lock()
	rt := n.runtime
	n.mu.Unlock()
	if rt == nil {
		fail(errors.New("asyncNotifier: runtime not bound"))
		return
	}
	engine, err := rt.Current()
	if err != nil {
		fail(fmt.Errorf("asyncNotifier: %w", err))
		return
	}
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		ready, err := engine.CallbackReadiness(handle, challenge)
		if err != nil {
			fail(fmt.Errorf("asyncNotifier: card %s readiness: %w", handle, err))
			return
		}
		if !ready.Pending {
			break
		}
		select {
		case <-ready.Changed:
		case <-n.stop:
			return
		case <-timer.C:
			fail(fmt.Errorf("asyncNotifier: card %s never confirmed", handle))
			return
		}
	}
	ans, err := engine.Vote(ap.CastVote{
		Operator: "telegram:42",
		Decision: decision,
		Authn:    "telegram",
		Flags:    ap.LocalVoteFlags,
		Card:     &ap.CardTap{Handle: handle, Challenge: challenge, MsgID: msgID},
	})
	if err != nil || ans.Noise || ans.Reason != "" {
		fail(fmt.Errorf("asyncNotifier: %s vote on %s: answer=%+v err=%v", decision, handle, ans, err))
	}
}

// syncBuf is a goroutine-safe bytes.Buffer for subprocess stderr capture.
type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type asyncBinaries struct {
	executor      string
	faultExecutor string
	mcp           string
}

func buildAsyncBinaries(t *testing.T) asyncBinaries {
	t.Helper()
	dir := t.TempDir()
	root := repoRoot(t)
	build := func(name, pkg string, tags ...string) string {
		out := filepath.Join(dir, name)
		args := []string{"build", "-buildvcs=false"}
		if len(tags) > 0 {
			args = append(args, "-tags="+strings.Join(tags, ","))
		}
		args = append(args, "-o", out, pkg)
		cmd := exec.Command("go", args...)
		cmd.Dir = root
		if combined, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %v failed: %v\n%s", args, err, combined)
		}
		return out
	}
	return asyncBinaries{
		executor:      build("sshgate-executor", "./src/executor/cmd/sshgate-executor"),
		faultExecutor: build("sshgate-executor-fault", "./src/executor/cmd/sshgate-executor", "sshgate_faults"),
		mcp:           build("sshgate-mcp", "./src/mcp/cmd/sshgate-mcp"),
	}
}

// isolatedAsyncEnv holds temporary XDG_RUNTIME_DIR and XDG_CONFIG_HOME (E70)
// for one subtest's executor and MCP processes. Runtime dir lives under /tmp
// so Unix socket paths always stay well within Linux's 108-byte sun_path limit.
type isolatedAsyncEnv struct {
	runtimeDir string
	configHome string
	cfgRoot    string
	execSock   string
	signerSock string
	regPath    string
	hostFP     string
}

func newIsolatedAsyncEnv(t *testing.T, signerSock, sshKeyPriv, knownHostsPath, hostFP string) *isolatedAsyncEnv {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "sg-c5-")
	if err != nil {
		t.Fatalf("mkdirtemp /tmp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	runtimeDir := filepath.Join(base, "run")
	configHome := filepath.Join(base, "cfg")
	cfgRoot := filepath.Join(configHome, "sshgate")
	sshDir := filepath.Join(cfgRoot, "ssh")
	for _, d := range []string{runtimeDir, configHome, cfgRoot, sshDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	keyBytes, err := os.ReadFile(sshKeyPriv)
	if err != nil {
		t.Fatalf("read ssh key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "sshgate_ed25519"), keyBytes, 0o600); err != nil {
		t.Fatalf("write ssh key: %v", err)
	}
	khBytes, err := os.ReadFile(knownHostsPath)
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfgRoot, "known_hosts"), khBytes, 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	regPath := filepath.Join(cfgRoot, "servers.json")
	env := &isolatedAsyncEnv{
		runtimeDir: runtimeDir,
		configHome: configHome,
		cfgRoot:    cfgRoot,
		execSock:   filepath.Join(runtimeDir, "sshgate", "executor.sock"),
		signerSock: signerSock,
		regPath:    regPath,
		hostFP:     hostFP,
	}
	env.writeServerEntry(t, hostFP)
	return env
}

func (e *isolatedAsyncEnv) writeServerEntry(t *testing.T, fp string) {
	t.Helper()
	servers, err := registry.New(e.regPath)
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}
	_ = servers.Remove("test")
	if err := servers.Add("test", registry.Entry{
		Host:        "127.0.0.1",
		Port:        sshContainerPort,
		User:        remoteUser,
		AddedAt:     time.Now().UTC().Truncate(time.Second),
		Fingerprint: fp,
	}); err != nil {
		t.Fatalf("registry.Add: %v", err)
	}
}

func (e *isolatedAsyncEnv) baseEnv(execSockOverride string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + filepath.Dir(e.configHome),
		"XDG_RUNTIME_DIR=" + e.runtimeDir,
		"XDG_CONFIG_HOME=" + e.configHome,
		"SSHGATE_SIGNER_SOCK=" + e.signerSock,
	}
	if execSockOverride != "" {
		env = append(env, "SSHGATE_EXECUTOR_SOCK="+execSockOverride)
	}
	return env
}

type execProcess struct {
	cmd    *exec.Cmd
	stderr *syncBuf
	done   chan error
	once   sync.Once
}

func startExecutorProcess(t *testing.T, bin string, env *isolatedAsyncEnv, faultCut string) *execProcess {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Env = env.baseEnv("")
	if faultCut != "" {
		cmd.Env = append(cmd.Env, "SSHGATE_TEST_FAULT="+faultCut)
	}
	stderr := &syncBuf{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start executor %s: %v", bin, err)
	}
	p := &execProcess{cmd: cmd, stderr: stderr, done: make(chan error, 1)}
	go func() {
		p.done <- cmd.Wait()
	}()
	t.Cleanup(func() { p.stopGraceful() })

	probeClient := &execclient.Client{SocketPath: env.execSock}
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case err := <-p.done:
			// Put result back so subsequent waits see it, then fail clearly.
			p.done <- err
			t.Fatalf("executor exited prematurely (%v): %s", err, p.stderr.String())
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := probeClient.Probe(ctx)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("executor socket %s never became reachable (last err: %v, stderr: %s)", env.execSock, err, p.stderr.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	return p
}

func (p *execProcess) stopGraceful() {
	p.once.Do(func() {
		if p.cmd.Process == nil {
			return
		}
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
}

func (p *execProcess) sigkill(t *testing.T) {
	t.Helper()
	p.once.Do(func() {
		if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("sigkill executor: %v", err)
		}
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			t.Fatalf("executor did not exit after SIGKILL")
		}
	})
}

func (p *execProcess) sigterm(t *testing.T) {
	t.Helper()
	p.once.Do(func() {
		if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("sigterm executor: %v", err)
		}
		select {
		case err := <-p.done:
			if err != nil {
				t.Fatalf("executor exit after SIGTERM = %v (stderr: %s)", err, p.stderr.String())
			}
		case <-time.After(15 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
			t.Fatalf("executor did not exit within 15s after SIGTERM (stderr: %s)", p.stderr.String())
		}
	})
}

func (p *execProcess) waitExitCode(t *testing.T, wantCode int, timeout time.Duration) {
	t.Helper()
	p.once.Do(func() {
		select {
		case err := <-p.done:
			got := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("executor wait error %v, want exit %d (stderr: %s)", err, wantCode, p.stderr.String())
				}
				got = exitErr.ExitCode()
			}
			if got != wantCode {
				t.Fatalf("executor exit code = %d, want %d (stderr: %s)", got, wantCode, p.stderr.String())
			}
		case <-time.After(timeout):
			_ = p.cmd.Process.Kill()
			<-p.done
			t.Fatalf("executor did not exit with code %d within %s (stderr: %s)", wantCode, timeout, p.stderr.String())
		}
	})
}

// mcpProcess drives a real sshgate-mcp subprocess over stdio JSON-RPC.
type mcpProcess struct {
	session *mcpsdk.ClientSession
	stderr  *syncBuf
	closeFn func()
}

func startMCPProcess(t *testing.T, mcpBin string, env *isolatedAsyncEnv, execSockOverride string) *mcpProcess {
	t.Helper()
	cmd := exec.Command(mcpBin)
	cmd.Env = env.baseEnv(execSockOverride)
	stderr := &syncBuf{}
	cmd.Stderr = stderr

	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "c5-test-client", Version: "1.0.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcpsdk.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect sshgate-mcp: %v (stderr: %s)", err, stderr.String())
	}
	var once sync.Once
	p := &mcpProcess{
		session: session,
		stderr:  stderr,
		closeFn: func() { once.Do(func() { _ = session.Close() }) },
	}
	t.Cleanup(p.closeFn)
	return p
}

// callToolErr invokes a tool without calling testing.T methods so worker
// goroutines can call it safely and report errors back to the test goroutine.
func (m *mcpProcess) callToolErr(ctx context.Context, name string, args map[string]any, dst any) (*mcpsdk.CallToolResult, string, error) {
	res, err := m.session.CallTool(ctx, &mcpsdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return nil, "", fmt.Errorf("MCP transport error on %s: %w (stderr: %s)", name, err, m.stderr.String())
	}
	var texts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcpsdk.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	if dst != nil && res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			return nil, "", fmt.Errorf("marshal structured content for %s: %w", name, err)
		}
		if string(raw) != "null" {
			if err := json.Unmarshal(raw, dst); err != nil {
				return nil, "", fmt.Errorf("unmarshal structured content for %s into %T: %w (raw=%s)", name, dst, err, raw)
			}
		}
	}
	return res, strings.Join(texts, "\n"), nil
}

func (m *mcpProcess) callTool(t *testing.T, ctx context.Context, name string, args map[string]any, dst any) (*mcpsdk.CallToolResult, string) {
	t.Helper()
	res, text, err := m.callToolErr(ctx, name, args, dst)
	if err != nil {
		t.Fatal(err)
	}
	return res, text
}

// dropOnceProxy sits on a 0700 Unix socket owned by the current UID in front of
// the real executor socket. On the first exec_submit request, it forwards the
// frame verbatim to the real executor, reads the real executor's complete reply
// (proving admission committed), and closes the MCP-side socket without sending
// the reply. Every subsequent connection is relayed transparently.
type dropOnceProxy struct {
	sockPath string
	target   string
	ln       net.Listener
	wg       sync.WaitGroup

	mu          sync.Mutex
	closed      bool
	conns       map[net.Conn]struct{}
	dropped     bool
	submitReqs  []executorwire.SubmitRequest
	submitBytes [][]byte
}

func startDropOnceProxy(t *testing.T, targetSock string) *dropOnceProxy {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sg-px-")
	if err != nil {
		t.Fatalf("mkdirtemp proxy: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod proxy dir: %v", err)
	}
	sock := filepath.Join(dir, "proxy.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen proxy %s: %v", sock, err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod proxy sock: %v", err)
	}
	px := &dropOnceProxy{sockPath: sock, target: targetSock, ln: ln, conns: map[net.Conn]struct{}{}}
	px.wg.Add(1)
	go px.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		px.closeAllConns()
		px.wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return px
}

func (p *dropOnceProxy) trackConn(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *dropOnceProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *dropOnceProxy) closeAllConns() {
	p.mu.Lock()
	p.closed = true
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *dropOnceProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.trackConn(c) {
			return
		}
		p.wg.Add(1)
		go func(conn net.Conn) {
			defer p.wg.Done()
			defer func() {
				p.untrackConn(conn)
				_ = conn.Close()
			}()
			p.handleConn(conn)
		}(c)
	}
}

func (p *dropOnceProxy) handleConn(client net.Conn) {
	reqLine, err := bufio.NewReader(client).ReadBytes('\n')
	if err != nil {
		return
	}
	var hdr struct {
		Kind string `json:"kind"`
	}
	isSubmit := json.Unmarshal(reqLine, &hdr) == nil && hdr.Kind == executorwire.KindSubmit
	dropThis := false
	if isSubmit {
		var sr executorwire.SubmitRequest
		if json.Unmarshal(reqLine, &sr) == nil {
			p.mu.Lock()
			p.submitReqs = append(p.submitReqs, sr)
			p.submitBytes = append(p.submitBytes, slices.Clone(reqLine))
			if !p.dropped {
				p.dropped = true
				dropThis = true
			}
			p.mu.Unlock()
		}
	}

	upstream, err := net.DialTimeout("unix", p.target, 5*time.Second)
	if err != nil {
		return
	}
	if !p.trackConn(upstream) {
		return
	}
	defer func() {
		p.untrackConn(upstream)
		_ = upstream.Close()
	}()
	if _, err := upstream.Write(reqLine); err != nil {
		return
	}
	replyLine, err := bufio.NewReader(upstream).ReadBytes('\n')
	if err != nil {
		return
	}
	if dropThis {
		// Drop the reply after upstream admitted and replied so MCP #1 observes
		// ErrResponseLost and must retry byte-identically (R3.7).
		return
	}
	_, _ = client.Write(replyLine)
}

func (p *dropOnceProxy) submits() ([]executorwire.SubmitRequest, [][]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reqs := append([]executorwire.SubmitRequest(nil), p.submitReqs...)
	raw := make([][]byte, len(p.submitBytes))
	for i, b := range p.submitBytes {
		raw[i] = slices.Clone(b)
	}
	return reqs, raw
}

func awaitFinalItem(t *testing.T, mcp *mcpProcess, requestID string, timeout time.Duration) tools.AwaitApprovalItem {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last tools.AwaitApprovalItem
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		var out tools.AwaitApprovalsOutput
		res, text := mcp.callTool(t, ctx, "await_approvals", map[string]any{
			"request_ids":     []string{requestID},
			"timeout_seconds": 3,
		}, &out)
		cancel()
		if res.IsError {
			t.Fatalf("await_approvals(%s) tool error: %s", requestID, text)
		}
		if len(out.Items) != 1 {
			t.Fatalf("await_approvals(%s) returned %d items, want 1", requestID, len(out.Items))
		}
		last = out.Items[0]
		if last.ExecutionStatus == string(ap.JobFinal) {
			return last
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("job %s did not reach final within %s (last=%+v)", requestID, timeout, last)
	return last
}

func listPendingIDs(t *testing.T, mcp *mcpProcess) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out tools.ListPendingApprovalsOutput
	res, text := mcp.callTool(t, ctx, "list_pending_approvals", map[string]any{}, &out)
	if res.IsError {
		t.Fatalf("list_pending_approvals tool error: %s", text)
	}
	ids := make([]string, 0, len(out.Items))
	for _, it := range out.Items {
		ids = append(ids, it.RequestID)
	}
	return ids
}

func remoteFileText(t *testing.T, path string) (string, bool) {
	t.Helper()
	out, err := dockerExec(t, nil, fmt.Sprintf("if [ -f %q ]; then cat %q; else exit 42; fi", path, path))
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 42 {
			return "", false
		}
		t.Fatalf("dockerExec inspect %s: %v (output=%q)", path, err, out)
	}
	return string(out), true
}

func remoteLineCount(t *testing.T, path string) int {
	t.Helper()
	txt, ok := remoteFileText(t, path)
	if !ok {
		return 0
	}
	trimmed := strings.TrimRight(txt, "\n")
	if trimmed == "" {
		return 0
	}
	return len(strings.Split(trimmed, "\n"))
}

func jobFiles(t *testing.T, cfgRoot string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(cfgRoot, "executor"))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".tmp") || e.Name() == "lock" {
			continue
		}
		names = append(names, e.Name())
	}
	return names
}

func TestAsyncExecutorEndToEnd(t *testing.T) {
	sshKeyPriv, _ := generateSSHKey(t)
	masterKey, gatePub := generateGateKeyPair(t)

	containerCleanup := bootContainer(t)
	t.Cleanup(containerCleanup)
	deployGateBinary(t, gatePub)

	// Pin container host key once into a template known_hosts file.
	khTemplate := filepath.Join(t.TempDir(), "known_hosts")
	probeSSH := &sshpkg.Client{KeyPath: sshKeyPriv, KnownHostsPath: khTemplate, Timeout: 15 * time.Second}
	pinCtx, pinCancel := context.WithTimeout(context.Background(), 30*time.Second)
	hostFP := pinContainerHostFP(pinCtx, t, probeSSH, khTemplate)
	pinCancel()

	bins := buildAsyncBinaries(t)

	notifier := newAsyncNotifier("hold")
	stack := startApprovalStack(t, masterKey, stackOptions{
		backend:  signerkit.StubBackend{},
		notifier: notifier,
		attach:   notifier.bind,
		detach:   notifier.close,
	})
	t.Cleanup(func() {
		stack.cleanup()
		if errs := notifier.voteErrors(); len(errs) > 0 {
			t.Errorf("async notifier vote errors: %v", errors.Join(errs...))
		}
	})

	t.Run("SubmitApproveAwaitAndIsolation", func(t *testing.T) {
		notifier.setMode("hold")
		env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
		_ = startExecutorProcess(t, bins.executor, env, "")
		mcp := startMCPProcess(t, bins.mcp, env, "")

		// Verify E70 isolation: socket lives inside temporary XDG_RUNTIME_DIR with 0700 parent.
		if info, err := os.Stat(filepath.Dir(env.execSock)); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("executor runtime dir %s: mode=%v err=%v; want 0700", filepath.Dir(env.execSock), info, err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		marker := "/tmp/c5-async-ok"
		start := time.Now()
		var out tools.RunOutput
		res, text := mcp.callTool(t, ctx, "run", map[string]any{
			"alias":   "test",
			"command": fmt.Sprintf("printf 'hello-async\\n' > %s; echo out-ok; echo err-ok >&2", marker),
			"reason":  "C5 async happy path",
			"async":   true,
		}, &out)
		elapsed := time.Since(start)
		if res.IsError || !out.Async || out.RequestID == "" {
			t.Fatalf("async run failed: isError=%v out=%+v text=%q", res.IsError, out, text)
		}
		if elapsed > 15*time.Second {
			t.Fatalf("async run took %s; want prompt return before approval tap", elapsed)
		}
		if !strings.Contains(text, "NOT EXECUTED YET") {
			t.Fatalf("async text summary %q missing NOT EXECUTED YET warning", text)
		}
		if _, ok := remoteFileText(t, marker); ok {
			t.Fatalf("marker %s appeared before approval tap", marker)
		}

		// Verify job file lives in isolated XDG_CONFIG_HOME with 0600 mode.
		files := jobFiles(t, env.cfgRoot)
		if len(files) != 1 {
			t.Fatalf("executor job files = %v; want 1", files)
		}
		jobInfo, err := os.Stat(filepath.Join(env.cfgRoot, "executor", files[0]))
		if err != nil || jobInfo.Mode().Perm() != 0o600 {
			t.Fatalf("job file %s mode=%v err=%v; want 0600", files[0], jobInfo, err)
		}

		if ids := listPendingIDs(t, mcp); !slices.Contains(ids, out.RequestID) {
			t.Fatalf("list_pending_approvals = %v; want %s while pending", ids, out.RequestID)
		}

		// Approve and collect via await_approvals.
		notifier.approveRequest(t, out.RequestID, 15*time.Second)
		item := awaitFinalItem(t, mcp, out.RequestID, 45*time.Second)
		if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 1 || item.Results[0].ExitCode == nil || *item.Results[0].ExitCode != 0 {
			t.Fatalf("await item = %+v; want succeeded exit 0", item)
		}
		if item.Results[0].Stdout != "out-ok\n" || item.Results[0].Stderr != "err-ok\n" {
			t.Fatalf("await output stdout=%q stderr=%q; want out-ok\\n / err-ok\\n", item.Results[0].Stdout, item.Results[0].Stderr)
		}
		if !slices.Equal(item.ExecutedOrdinals, []int{1}) {
			t.Fatalf("executed_ordinals = %v; want [1]", item.ExecutedOrdinals)
		}
		if got, ok := remoteFileText(t, marker); !ok || got != "hello-async\n" {
			t.Fatalf("remote marker %s = (%q, %v); want hello-async\\n", marker, got, ok)
		}
		if ids := listPendingIDs(t, mcp); slices.Contains(ids, out.RequestID) {
			t.Fatalf("list_pending_approvals still includes finalized %s: %v", out.RequestID, ids)
		}
	})

	t.Run("OQ2RevealRefusalAndR57ReadJailStderr", func(t *testing.T) {
		notifier.setMode("auto")
		env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
		execProc := startExecutorProcess(t, bins.executor, env, "")
		mcp := startMCPProcess(t, bins.mcp, env, "")
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		// OQ2 (oq2:reject, ruling 40): async+reveal is refused at input validation
		// before any signer card, executor job, or remote SSH execution — for both
		// write-classified and read-classified commands.
		cardsBefore := notifier.cardCount()
		revealMarker := "/tmp/c5-oq2-reveal-must-not-exist"
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"write_classified", fmt.Sprintf("touch %s", revealMarker)},
			{"read_classified", "cat /etc/hostname"},
		} {
			var out tools.RunOutput
			res, text := mcp.callTool(t, ctx, "run", map[string]any{
				"alias":   "test",
				"command": tc.cmd,
				"reason":  "OQ2 async reveal must be rejected",
				"async":   true,
				"reveal":  true,
			}, &out)
			lower := strings.ToLower(text)
			if !res.IsError || out.Denial != nil || !strings.Contains(lower, "reveal") || !strings.Contains(lower, "synchronously") {
				t.Fatalf("async+reveal (%s) = (isError=%v, denial=%+v, text=%q); want OQ2 reveal refusal directing to synchronous run", tc.name, res.IsError, out.Denial, text)
			}
		}
		if notifier.cardCount() != cardsBefore {
			t.Fatalf("async+reveal created %d signer cards; want 0", notifier.cardCount()-cardsBefore)
		}
		if files := jobFiles(t, env.cfgRoot); len(files) != 0 {
			t.Fatalf("async+reveal created executor jobs %v; want 0", files)
		}
		if _, ok := remoteFileText(t, revealMarker); ok {
			t.Fatalf("async+reveal executed on remote target")
		}

		// async+network is also refused before any signer/executor work.
		resNet, netText := mcp.callTool(t, ctx, "run", map[string]any{
			"alias":   "test",
			"command": "curl -s http://127.0.0.1:1/",
			"reason":  "async network must be rejected",
			"async":   true,
			"network": true,
		}, nil)
		lowerNet := strings.ToLower(netText)
		if !resNet.IsError || !strings.Contains(lowerNet, "network") || !strings.Contains(lowerNet, "synchronous") ||
			len(jobFiles(t, env.cfgRoot)) != 0 || notifier.cardCount() != cardsBefore {
			t.Fatalf("async+network = (isError=%v, text=%q, jobs=%d, newCards=%d); want network synchronous refusal before signer/executor",
				resNet.IsError, netText, len(jobFiles(t, env.cfgRoot)), notifier.cardCount()-cardsBefore)
		}

		// r5.7 signed-route read-jail stderr + exit 77: marker file exists,
		// await shows failed + executed_ordinals [1] + read_jail_unavailable with
		// no retry advice, and restarting the executor never re-runs the command.
		r57Counter := "/tmp/c5-r57-counter"
		var r57Out tools.RunOutput
		res57, text57 := mcp.callTool(t, ctx, "run", map[string]any{
			"alias":   "test",
			"command": fmt.Sprintf("printf 'ran\\n' >> %s; echo 'gate: read jail unavailable: test' >&2; exit 77", r57Counter),
			"reason":  "r5.7 signed write exit 77 read jail stderr",
			"async":   true,
		}, &r57Out)
		if res57.IsError || r57Out.RequestID == "" {
			t.Fatalf("r5.7 async submit failed: isError=%v text=%q", res57.IsError, text57)
		}
		item := awaitFinalItem(t, mcp, r57Out.RequestID, 45*time.Second)
		if item.Class != string(ap.ClassFailed) || !slices.Equal(item.ExecutedOrdinals, []int{1}) {
			t.Fatalf("r5.7 item = %+v; want failed with executed_ordinals [1]", item)
		}
		if item.Denial == nil || item.Denial.VerdictClass != tools.VerdictReadJailUnavailable || item.Denial.Retryable {
			t.Fatalf("r5.7 Denial = %+v; want non-retryable read_jail_unavailable", item.Denial)
		}
		if len(item.Results) != 1 || item.Results[0].ExitCode == nil || *item.Results[0].ExitCode != 77 ||
			item.Results[0].Annotation != jobplan.ReadJailSigned ||
			!strings.Contains(strings.ToLower(item.Results[0].Remediation), "do not auto-retry") {
			t.Fatalf("r5.7 step result = %+v; want exit 77, ReadJailSigned annotation, and no-retry remediation", item.Results)
		}
		if n := remoteLineCount(t, r57Counter); n != 1 {
			t.Fatalf("r5.7 counter lines = %d; want 1", n)
		}
		// Restart executor and verify identical result, denial, remediation, and zero re-execution.
		execProc.sigterm(t)
		_ = startExecutorProcess(t, bins.executor, env, "")
		again := awaitFinalItem(t, mcp, r57Out.RequestID, 20*time.Second)
		if again.Class != string(ap.ClassFailed) || !slices.Equal(again.ExecutedOrdinals, []int{1}) {
			t.Fatalf("r5.7 after restart = %+v; want failed [1]", again)
		}
		if again.Denial == nil || again.Denial.VerdictClass != tools.VerdictReadJailUnavailable || again.Denial.Retryable {
			t.Fatalf("r5.7 Denial after restart = %+v; want non-retryable read_jail_unavailable", again.Denial)
		}
		if len(again.Results) != 1 || again.Results[0].ExitCode == nil || *again.Results[0].ExitCode != 77 ||
			again.Results[0].Annotation != jobplan.ReadJailSigned ||
			!strings.Contains(strings.ToLower(again.Results[0].Remediation), "do not auto-retry") {
			t.Fatalf("r5.7 step result after restart = %+v; want exit 77, ReadJailSigned, and no-retry remediation", again.Results)
		}
		if n := remoteLineCount(t, r57Counter); n != 1 {
			t.Fatalf("r5.7 counter lines after restart = %d; want 1 (never re-run)", n)
		}
	})

	t.Run("KillMidSSHLeadsToIndeterminate", func(t *testing.T) {
		notifier.setMode("auto")
		env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
		execProc := startExecutorProcess(t, bins.executor, env, "")
		mcp := startMCPProcess(t, bins.mcp, env, "")
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		counter := "/tmp/c5-midssh-counter"
		started := "/tmp/c5-midssh-started"
		var out tools.RunOutput
		res, text := mcp.callTool(t, ctx, "run", map[string]any{
			"alias":   "test",
			"command": fmt.Sprintf("printf 'run\\n' >> %s; touch %s; sleep 15", counter, started),
			"reason":  "C5 kill executor mid-SSH",
			"async":   true,
		}, &out)
		if res.IsError || out.RequestID == "" {
			t.Fatalf("mid-SSH submit failed: isError=%v text=%q", res.IsError, text)
		}

		// Wait until SSH has definitely started executing on the Docker target, then SIGKILL executor.
		requireEventually(t, 30*time.Second, func() bool {
			_, ok := remoteFileText(t, started)
			return ok
		}, "mid-SSH command never started on Docker target")
		execProc.sigkill(t)

		// Restart on the same isolated store; orphan marker must recover as indeterminate with 0 re-dispatches.
		_ = startExecutorProcess(t, bins.executor, env, "")
		item := awaitFinalItem(t, mcp, out.RequestID, 30*time.Second)
		if item.Class != string(ap.ClassIndeterminate) || !slices.Equal(item.ExecutedOrdinals, []int{1}) {
			t.Fatalf("mid-SSH recovered item = %+v; want indeterminate [1]", item)
		}
		if item.Denial == nil || item.Denial.VerdictClass != tools.VerdictExecutionIndeterminate {
			t.Fatalf("mid-SSH Denial = %+v; want execution_indeterminate", item.Denial)
		}
		if n := remoteLineCount(t, counter); n != 1 {
			t.Fatalf("mid-SSH counter lines = %d; want 1 (zero re-execution)", n)
		}
	})

	t.Run("FaultHooksAfterResultAndUncertainCommit", func(t *testing.T) {
		// 4a: Kill right after step 1's result commit on a 2-step batch ->
		// restart preserves step 1's known result and resumes step 2 per JobNext.
		t.Run("AfterResultResumesStep2", func(t *testing.T) {
			notifier.setMode("hold")
			env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
			ep1 := startExecutorProcess(t, bins.faultExecutor, env, "executor.after-result")
			mcp := startMCPProcess(t, bins.mcp, env, "")
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			c1, c2 := "/tmp/c5-fault-s1", "/tmp/c5-fault-s2"
			var out tools.RunBatchOutput
			res, text := mcp.callTool(t, ctx, "run_batch", map[string]any{
				"alias": "test",
				"commands": []string{
					fmt.Sprintf("printf 's1\\n' >> %s; echo STEP1-OK", c1),
					fmt.Sprintf("printf 's2\\n' >> %s; echo STEP2-OK", c2),
				},
				"reason": "C5 fault after step 1 result commit",
				"async":  true,
			}, &out)
			if res.IsError || out.RequestID == "" {
				t.Fatalf("batch submit failed: isError=%v text=%q", res.IsError, text)
			}
			notifier.approveRequest(t, out.RequestID, 15*time.Second)
			ep1.waitExitCode(t, asyncFaultCutExit, 30*time.Second)
			// Verify the cut fired specifically after step 1 and BEFORE step 2 ran.
			if n1, n2 := remoteLineCount(t, c1), remoteLineCount(t, c2); n1 != 1 || n2 != 0 {
				t.Fatalf("counters after epoch 1 cut = (%d, %d); want (1, 0)", n1, n2)
			}

			// Step 1 committed before exit 86; restart without fault to finish step 2.
			_ = startExecutorProcess(t, bins.executor, env, "")
			item := awaitFinalItem(t, mcp, out.RequestID, 45*time.Second)
			if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 2 || !slices.Equal(item.ExecutedOrdinals, []int{1, 2}) {
				t.Fatalf("after-result recovered item = %+v; want succeeded with 2 results and executed_ordinals [1 2]", item)
			}
			if item.Results[0].Stdout != "STEP1-OK\n" || item.Results[1].Stdout != "STEP2-OK\n" {
				t.Fatalf("batch stdouts = (%q, %q); want STEP1-OK / STEP2-OK", item.Results[0].Stdout, item.Results[1].Stdout)
			}
			if remoteLineCount(t, c1) != 1 || remoteLineCount(t, c2) != 1 {
				t.Fatalf("step counters = (%d, %d); want (1, 1)", remoteLineCount(t, c1), remoteLineCount(t, c2))
			}
		})

		// 4b (R3.1): Kill right after a check-failure result commit (stale_target) ->
		// even if the registry is repaired before restart, epoch 2 dispatches nothing.
		t.Run("AfterCheckFailureDispatchesNothing", func(t *testing.T) {
			notifier.setMode("hold")
			env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
			ep1 := startExecutorProcess(t, bins.faultExecutor, env, "executor.after-result")
			mcp := startMCPProcess(t, bins.mcp, env, "")
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			marker := "/tmp/c5-r31-must-not-exist"
			var out tools.RunOutput
			res, text := mcp.callTool(t, ctx, "run", map[string]any{
				"alias":   "test",
				"command": fmt.Sprintf("touch %s", marker),
				"reason":  "C5 R3.1 check-failure fault cut",
				"async":   true,
			}, &out)
			if res.IsError || out.RequestID == "" {
				t.Fatalf("R3.1 submit failed: isError=%v text=%q", res.IsError, text)
			}
			// Mutate servers.json fingerprint before approval so pre-step freshness check commits stale_target.
			env.writeServerEntry(t, localFP("rotated-host-key"))
			notifier.approveRequest(t, out.RequestID, 15*time.Second)
			ep1.waitExitCode(t, asyncFaultCutExit, 30*time.Second)

			// Repair servers.json BEFORE epoch 2 starts; R3.1 requires epoch 2 to
			// honor the committed check-failure result and dispatch nothing.
			env.writeServerEntry(t, hostFP)
			_ = startExecutorProcess(t, bins.executor, env, "")
			item := awaitFinalItem(t, mcp, out.RequestID, 30*time.Second)
			if item.Class != string(ap.ClassStaleTarget) || len(item.ExecutedOrdinals) != 0 {
				t.Fatalf("R3.1 recovered item = %+v; want stale_target with 0 executed ordinals", item)
			}
			if item.Denial == nil || item.Denial.VerdictClass != tools.VerdictStaleTarget {
				t.Fatalf("R3.1 Denial = %+v; want stale_target", item.Denial)
			}
			if _, ok := remoteFileText(t, marker); ok {
				t.Fatalf("R3.1 marker %s appeared after restart", marker)
			}
		})

		// 4c (E74 / SA-8): Uncertain marker commit that landed on disk exits 1;
		// restart recovers from files alone as indeterminate without dispatching.
		t.Run("UncertainMarkerLandedRecoversIndeterminate", func(t *testing.T) {
			notifier.setMode("hold")
			env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
			ep1 := startExecutorProcess(t, bins.faultExecutor, env, "executor.marker-uncertain-landed")
			mcp := startMCPProcess(t, bins.mcp, env, "")
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			marker := "/tmp/c5-uncertain-landed"
			var out tools.RunOutput
			res, text := mcp.callTool(t, ctx, "run", map[string]any{
				"alias":   "test",
				"command": fmt.Sprintf("touch %s", marker),
				"reason":  "C5 uncertain marker landed",
				"async":   true,
			}, &out)
			if res.IsError || out.RequestID == "" {
				t.Fatalf("uncertain-landed submit failed: isError=%v text=%q", res.IsError, text)
			}
			notifier.approveRequest(t, out.RequestID, 15*time.Second)
			ep1.waitExitCode(t, asyncFaultUncertainExit, 30*time.Second)
			if !strings.Contains(ep1.stderr.String(), "commit durability uncertain") {
				t.Fatalf("uncertain-landed stderr = %q; want \"commit durability uncertain\"", ep1.stderr.String())
			}

			_ = startExecutorProcess(t, bins.executor, env, "")
			item := awaitFinalItem(t, mcp, out.RequestID, 30*time.Second)
			if item.Class != string(ap.ClassIndeterminate) || !slices.Equal(item.ExecutedOrdinals, []int{1}) {
				t.Fatalf("uncertain-landed item = %+v; want indeterminate [1]", item)
			}
			if item.Denial == nil || item.Denial.VerdictClass != tools.VerdictExecutionIndeterminate {
				t.Fatalf("uncertain-landed Denial = %+v; want execution_indeterminate", item.Denial)
			}
			if _, ok := remoteFileText(t, marker); ok {
				t.Fatalf("uncertain-landed marker %s was dispatched; want 0 dispatches", marker)
			}
		})

		// 4d (E74 / SA-8): Uncertain marker commit that did NOT land exits 1;
		// restart recovers from files alone and executes the step cleanly once.
		t.Run("UncertainMarkerUnlandedRecoversAndRunsOnce", func(t *testing.T) {
			notifier.setMode("hold")
			env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
			ep1 := startExecutorProcess(t, bins.faultExecutor, env, "executor.marker-uncertain-unlanded")
			mcp := startMCPProcess(t, bins.mcp, env, "")
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			counter := "/tmp/c5-uncertain-unlanded-cnt"
			var out tools.RunOutput
			res, text := mcp.callTool(t, ctx, "run", map[string]any{
				"alias":   "test",
				"command": fmt.Sprintf("printf 'ok\\n' >> %s; echo UNLANDED-OK", counter),
				"reason":  "C5 uncertain marker unlanded",
				"async":   true,
			}, &out)
			if res.IsError || out.RequestID == "" {
				t.Fatalf("uncertain-unlanded submit failed: isError=%v text=%q", res.IsError, text)
			}
			notifier.approveRequest(t, out.RequestID, 15*time.Second)
			ep1.waitExitCode(t, asyncFaultUncertainExit, 30*time.Second)
			if !strings.Contains(ep1.stderr.String(), "commit durability uncertain") {
				t.Fatalf("uncertain-unlanded stderr = %q; want \"commit durability uncertain\"", ep1.stderr.String())
			}

			_ = startExecutorProcess(t, bins.executor, env, "")
			item := awaitFinalItem(t, mcp, out.RequestID, 45*time.Second)
			if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 1 || item.Results[0].Stdout != "UNLANDED-OK\n" {
				t.Fatalf("uncertain-unlanded item = %+v; want succeeded UNLANDED-OK", item)
			}
			if n := remoteLineCount(t, counter); n != 1 {
				t.Fatalf("uncertain-unlanded counter lines = %d; want 1", n)
			}
		})
	})

	t.Run("TwoMCPProcessesR37LostReplyAndC34TightAwait", func(t *testing.T) {
		notifier.setMode("hold")
		env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
		_ = startExecutorProcess(t, bins.executor, env, "")
		proxy := startDropOnceProxy(t, env.execSock)

		// Two real sshgate-mcp processes share the single executor; MCP #1 talks
		// through dropOnceProxy so its first exec_submit reply is dropped (R3.7),
		// while MCP #2 uses default XDG_RUNTIME_DIR discovery.
		mcp1 := startMCPProcess(t, bins.mcp, env, proxy.sockPath)
		mcp2 := startMCPProcess(t, bins.mcp, env, "")

		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()

		counter := "/tmp/c5-c34-counter"
		var out tools.RunOutput
		res, text := mcp1.callTool(t, ctx, "run", map[string]any{
			"alias":   "test",
			"command": fmt.Sprintf("printf 'c34\\n' >> %s; sleep 5; echo C34-DONE", counter),
			"reason":  "C5 R3.7 lost reply and C-34 tight await",
			"async":   true,
		}, &out)
		if res.IsError || !out.Async || out.RequestID == "" {
			t.Fatalf("MCP1 async submit after lost reply failed: isError=%v out=%+v text=%q", res.IsError, out, text)
		}

		// R3.7 assertions: exactly 2 byte-identical submits (same request_id,
		// submit_not_after, input_hash), yielding exactly 1 executor job.
		reqs, rawFrames := proxy.submits()
		if len(reqs) != 2 {
			t.Fatalf("proxy saw %d exec_submit frames; want 2 (initial + R3.7 retry)", len(reqs))
		}
		if !bytes.Equal(rawFrames[0], rawFrames[1]) {
			t.Fatalf("R3.7 retry frame differed from attempt 1:\n1: %s\n2: %s", rawFrames[0], rawFrames[1])
		}
		if reqs[0].Input.RequestID != out.RequestID {
			t.Fatalf("proxy request_id %q != MCP output %q", reqs[0].Input.RequestID, out.RequestID)
		}
		if files := jobFiles(t, env.cfgRoot); len(files) != 1 {
			t.Fatalf("executor job files = %v; want exactly 1 job", files)
		}
		if ids := listPendingIDs(t, mcp2); !slices.Contains(ids, out.RequestID) {
			t.Fatalf("MCP2 list_pending_approvals = %v; want %s", ids, out.RequestID)
		}

		// C-34: approve the 5s step and hammer await_approvals concurrently from
		// BOTH MCP processes in a tight loop while the step runs and ticks fire.
		notifier.approveRequest(t, out.RequestID, 15*time.Second)

		var wg sync.WaitGroup
		results := make([]tools.AwaitApprovalItem, 2)
		errs := make([]error, 2)
		polls := make([]int, 2)
		sawNonFinal := make([]bool, 2)
		for idx, proc := range []*mcpProcess{mcp1, mcp2} {
			wg.Add(1)
			go func(i int, m *mcpProcess) {
				defer wg.Done()
				deadline := time.Now().Add(45 * time.Second)
				for time.Now().Before(deadline) {
					callCtx, callCancel := context.WithTimeout(context.Background(), 15*time.Second)
					var aOut tools.AwaitApprovalsOutput
					aRes, aText, callErr := m.callToolErr(callCtx, "await_approvals", map[string]any{
						"request_ids":     []string{out.RequestID},
						"timeout_seconds": 0,
					}, &aOut)
					callCancel()
					if callErr != nil {
						errs[i] = fmt.Errorf("mcp%d await transport error: %w", i+1, callErr)
						return
					}
					if aRes.IsError {
						errs[i] = fmt.Errorf("mcp%d await error: %s", i+1, aText)
						return
					}
					polls[i]++
					if len(aOut.Items) == 1 && aOut.Items[0].ExecutionStatus == string(ap.JobFinal) {
						results[i] = aOut.Items[0]
						return
					}
					sawNonFinal[i] = true
					time.Sleep(50 * time.Millisecond)
				}
				errs[i] = fmt.Errorf("mcp%d await timed out", i+1)
			}(idx, proc)
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("C-34 mcp%d failed: %v", i+1, err)
			}
			if polls[i] < 2 || !sawNonFinal[i] {
				t.Fatalf("C-34 mcp%d polls=%d sawNonFinal=%v; want tight-loop polling while 5s step ran", i+1, polls[i], sawNonFinal[i])
			}
			if results[i].Class != string(ap.ClassSucceeded) || len(results[i].Results) != 1 || results[i].Results[0].Stdout != "C34-DONE\n" {
				t.Fatalf("C-34 mcp%d result = %+v; want succeeded C34-DONE", i+1, results[i])
			}
		}
		if n := remoteLineCount(t, counter); n != 1 {
			t.Fatalf("C-34 counter file lines = %d; want exactly 1", n)
		}
	})

	t.Run("C67SigtermDuringE63Poll", func(t *testing.T) {
		notifier.setMode("hold")
		entered := notifier.armSendBlock()
		t.Cleanup(notifier.releaseSendBlock)

		env := newIsolatedAsyncEnv(t, stack.socket, sshKeyPriv, khTemplate, hostFP)
		execProc := startExecutorProcess(t, bins.executor, env, "")
		mcp := startMCPProcess(t, bins.mcp, env, "")

		counter := "/tmp/c5-c67-counter"
		type callRes struct {
			res  *mcpsdk.CallToolResult
			text string
			out  tools.RunOutput
			err  error
		}
		callCtx, callCancel := context.WithTimeout(context.Background(), 60*time.Second)
		doneCh := make(chan callRes, 1)
		bgDone := make(chan struct{})
		// Registered AFTER startMCPProcess so LIFO cleanup cancels and joins the
		// goroutine before mcp.closeFn() tears down the session on early failure.
		t.Cleanup(func() {
			callCancel()
			notifier.releaseSendBlock()
			<-bgDone
		})
		go func() {
			defer close(bgDone)
			var out tools.RunOutput
			res, text, err := mcp.callToolErr(callCtx, "run", map[string]any{
				"alias":   "test",
				"command": fmt.Sprintf("printf 'c67\\n' >> %s; echo C67-DONE", counter),
				"reason":  "C5 C-67 SIGTERM during E63 poll",
				"async":   true,
			}, &out)
			doneCh <- callRes{res: res, text: text, out: out, err: err}
		}()

		// Wait until BOTH the executor committed the job file AND the signer's
		// notifier entered SendParts (so the executor is parked in E63's poll).
		requireEventually(t, 15*time.Second, func() bool {
			return len(jobFiles(t, env.cfgRoot)) == 1
		}, "C-67 job file never committed before SIGTERM")
		select {
		case <-entered:
		case <-time.After(15 * time.Second):
			t.Fatal("C-67 notifier never entered SendParts")
		}

		// Deliver SIGTERM while the executor is waiting in E63's poll.
		execProc.sigterm(t)

		var got callRes
		select {
		case got = <-doneCh:
		case <-time.After(20 * time.Second):
			t.Fatal("C-67 MCP async run did not return after executor SIGTERM")
		}
		if got.err != nil {
			t.Fatalf("C-67 MCP call transport error: %v", got.err)
		}

		// C-67 contract: MCP's answer must name the job's request_id and must
		// NOT invite a resubmit (never executor_unavailable).
		if got.out.RequestID == "" {
			t.Fatalf("C-67 MCP answer omitted request_id: isError=%v out=%+v text=%q", got.res.IsError, got.out, got.text)
		}
		if got.out.Denial != nil && got.out.Denial.VerdictClass == tools.VerdictExecutorUnavailable {
			t.Fatalf("C-67 downgraded committed job to executor_unavailable: %+v", got.out)
		}
		lowerText := strings.ToLower(got.text)
		if !strings.Contains(got.text, got.out.RequestID) {
			t.Fatalf("C-67 text %q does not name request_id %s", got.text, got.out.RequestID)
		}
		if strings.Contains(lowerText, "run synchronously without async") {
			t.Fatalf("C-67 text %q invites resubmitting an already-committed job", got.text)
		}
		if got.res.IsError {
			if !strings.Contains(lowerText, "do not resubmit") || !strings.Contains(lowerText, "list_pending_approvals") {
				t.Fatalf("C-67 error text %q must warn not to resubmit and point to list_pending_approvals", got.text)
			}
		} else if !got.out.Async {
			t.Fatalf("C-67 success response has Async=false: %+v", got.out)
		}

		// Release the blocked notifier send, restart the executor on the same
		// store, approve the card, and verify await_approvals returns the result
		// and the counter-file step ran exactly once.
		notifier.releaseSendBlock()
		_ = startExecutorProcess(t, bins.executor, env, "")
		notifier.approveRequest(t, got.out.RequestID, 15*time.Second)

		item := awaitFinalItem(t, mcp, got.out.RequestID, 45*time.Second)
		if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 1 || item.Results[0].Stdout != "C67-DONE\n" {
			t.Fatalf("C-67 recovered item = %+v; want succeeded C67-DONE", item)
		}
		if n := remoteLineCount(t, counter); n != 1 {
			t.Fatalf("C-67 counter lines = %d; want exactly 1", n)
		}
	})
}
