package tools_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	sshlib "golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/livelog"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// The transfer end to end (spec A13b c6; design §1.2): fakeApprovals freezes
// the draft and signs the two real legs; two in-process gates over real SSH
// verify each signature and run the real SEND and RECV crypto; the tool runs
// through the real Serve, so its handler, logger and live log are the ones
// production uses.

var (
	xferSrcFP = "SHA256:" + strings.Repeat("S", 43)
	xferDstFP = "SHA256:" + strings.Repeat("D", 43)
)

const xferSecret = "botToken-XYZ-do-not-leak"

type gateReply struct {
	stdout, stderr string
	exit           uint32
	noExit         bool // close the channel without an exit status
	hang           bool // answer nothing until the client goes away
}

// xferGate plays one gate over real SSH: each exec request drains stdin and
// is answered by reply. It counts connections and exec requests.
type xferGate struct {
	port         int
	conns, execs atomic.Int32
	mu           sync.Mutex
	reply        func(command string, stdin []byte) gateReply
}

func (g *xferGate) set(reply func(string, []byte) gateReply) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reply = reply
}

func newXferGate(t *testing.T) *xferGate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := sshlib.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &xferGate{port: listener.Addr().(*net.TCPAddr).Port}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			tcp, err := listener.Accept()
			if err != nil {
				return
			}
			g.conns.Add(1)
			g.serve(tcp, host)
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	return g
}

func (g *xferGate) serve(tcp net.Conn, host sshlib.Signer) {
	defer tcp.Close()
	cfg := &sshlib.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(host)
	conn, channels, requests, err := sshlib.NewServerConn(tcp, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go sshlib.DiscardRequests(requests)
	for incoming := range channels {
		channel, requests, err := incoming.Accept()
		if err != nil {
			return
		}
		for request := range requests {
			var exec struct{ Command string }
			if request.Type != "exec" || sshlib.Unmarshal(request.Payload, &exec) != nil {
				_ = request.Reply(false, nil)
				continue
			}
			g.execs.Add(1)
			_ = request.Reply(true, nil)
			stdin, _ := io.ReadAll(channel)
			g.mu.Lock()
			reply := g.reply
			g.mu.Unlock()
			r := reply(exec.Command, stdin)
			if r.hang {
				_ = conn.Wait()
				return
			}
			_, _ = io.WriteString(channel, r.stdout)
			_, _ = io.WriteString(channel.Stderr(), r.stderr)
			if !r.noExit {
				_, _ = channel.SendRequest("exit-status", false, sshlib.Marshal(struct{ Status uint32 }{r.exit}))
			}
			_ = channel.Close()
			break
		}
	}
}

// closedPort is a loopback port nothing listens on: a dial is refused. The port
// stays bound, so that no gate of a parallel test can get it.
func closedPort(t *testing.T) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	address, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	return address.(*syscall.SockaddrInet4).Port
}

// gateClient is the MCP's SSH client: a fresh key and a TOFU known_hosts.
func gateClient(t *testing.T) *gatessh.Client {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &gatessh.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(dir, "known_hosts"), Timeout: 5 * time.Second}
}

// lockedBuffer is a log sink read after the call.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type xferWorld struct {
	t         *testing.T
	approvals *fakeApprovals
	servers   *registry.Servers
	clock     *elapsedtest.Fake
	src, dst  *xferGate
	runner    *tools.Runner
	box       *xfer.BoxKey
	ident     *xfer.IDKey
	runLog    lockedBuffer

	mu       sync.Mutex
	envelope []byte   // SEND's stdout as the source gate wrote it
	opaque   []string // its sealed box and attestation, as encoded there
	received []byte   // what the destination gate opened
}

func newXferWorld(t *testing.T) *xferWorld {
	t.Helper()
	box, err := xfer.GenerateBoxKey()
	if err != nil {
		t.Fatal(err)
	}
	ident, err := xfer.GenerateIDKey()
	if err != nil {
		t.Fatal(err)
	}
	clock := elapsedtest.NewFake(time.Now())
	approvals := newFakeApprovals(t)
	approvals.clock, approvals.xferBox, approvals.xferIdent = clock, box, ident
	approvals.authMode = "grant:g_fake" // only proves where auth_mode is read
	w := &xferWorld{t: t, approvals: approvals, clock: clock, src: newXferGate(t), dst: newXferGate(t), box: box, ident: ident}
	w.servers = newRegistryWith(t, "src", registry.Entry{Host: "127.0.0.1", Port: w.src.port, User: "ops", Fingerprint: xferSrcFP, AddedAt: time.Now()})
	if err := w.servers.Add("dst", registry.Entry{Host: "127.0.0.1", Port: w.dst.port, User: "ops", Fingerprint: xferDstFP, AddedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	w.runner = &tools.Runner{Servers: w.servers, Approvals: approvals, Phased: gateClient(t), Clock: clock,
		SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil },
		Logger:    log.New(&w.runLog, "", 0)}
	w.src.set(w.send)
	w.dst.set(w.recv)
	return w
}

// repoint moves alias to port: a new registry entry, so a new digest.
func (w *xferWorld) repoint(alias string, port int) {
	w.rewrite(alias, func(e *registry.Entry) { e.Port = port })
}

func (w *xferWorld) rewrite(alias string, edit func(*registry.Entry)) {
	entry, ok := w.servers.Get(alias)
	if !ok {
		w.t.Errorf("rewrite: no %s", alias)
		return
	}
	edit(&entry)
	if err := w.servers.Remove(alias); err != nil {
		w.t.Errorf("rewrite: %v", err)
	}
	if err := w.servers.Add(alias, entry); err != nil {
		w.t.Errorf("rewrite: %v", err)
	}
}

// verified is the gate's signature check: the fake signer's key, this host.
func (w *xferWorld) verified(command, host string) (sigwire.SigPayload, bool) {
	_, p, err := sigwire.DecodeSigned(command)
	if err != nil {
		return p, false
	}
	keys, err := keyset.FromLegacyPubKey(w.approvals.key.Public().(ed25519.PublicKey))
	if err != nil {
		return p, false
	}
	_, err = gate.VerifyKeyset(command, keys, time.Unix(p.TS, 0), []string{host}, "ops")
	return p, err == nil
}

// send is the source gate's SEND: seal the secret to the leg's box key and
// print the envelope.
func (w *xferWorld) send(command string, _ []byte) gateReply {
	p, ok := w.verified(command, xferSrcFP)
	if !ok {
		return gateReply{stderr: "gate: bad signature\n", exit: 65}
	}
	leg, err := xferwire.ParseSend(p.Cmd)
	if err != nil {
		return gateReply{stderr: "gate: xfer send: bad leg\n", exit: 65}
	}
	env, err := xfer.Seal([]byte(xferSecret), leg.BoxPub, w.ident.Private(), leg.XferID, leg.DestID)
	if err != nil {
		return gateReply{stderr: "gate: seal\n", exit: 65}
	}
	out, err := env.Marshal()
	if err != nil {
		return gateReply{stderr: "gate: marshal\n", exit: 65}
	}
	w.mu.Lock()
	w.envelope = out
	w.opaque = []string{base64.StdEncoding.EncodeToString(env.Sealed), base64.StdEncoding.EncodeToString(env.Attest)}
	w.mu.Unlock()
	return gateReply{stdout: string(out)}
}

// recv is the destination gate's RECV: open the relayed envelope and print
// the receipt.
func (w *xferWorld) recv(command string, stdin []byte) gateReply {
	p, ok := w.verified(command, xferDstFP)
	if !ok {
		return gateReply{stderr: "gate: bad signature\n", exit: 65}
	}
	leg, err := xferwire.ParseRecv(p.Cmd)
	if err != nil {
		return gateReply{stderr: "gate: xfer recv: bad leg\n", exit: 65}
	}
	env, err := xfer.Unmarshal(stdin)
	if err != nil {
		return gateReply{stderr: "gate: xfer recv: bad envelope\n", exit: 65}
	}
	pt, err := xfer.Open(env, w.box.Public(), w.box.Private(), leg.IDPub, leg.XferID, leg.DestID, 1<<20)
	if err != nil {
		return gateReply{stderr: "gate: xfer recv: open\n", exit: 65}
	}
	w.mu.Lock()
	w.received = pt
	w.mu.Unlock()
	return gateReply{stdout: fmt.Sprintf("SSHGATE_XFER_RECEIVED xfer=%s bytes=%d\n", leg.XferID, len(pt))}
}

func (w *xferWorld) transferID() string {
	w.approvals.mu.Lock()
	defer w.approvals.mu.Unlock()
	if w.approvals.plan == nil || w.approvals.plan.Transfer == nil {
		return ""
	}
	return w.approvals.plan.Transfer.TransferID
}

func xferInput() map[string]any {
	return map[string]any{"src_alias": "src", "src_path": "/etc/secret", "dest_alias": "dst", "dest_path": "/etc/out",
		"reason": "move the bot token to the new host"}
}

func xferRequest() tools.TransferInput {
	return tools.TransferInput{SrcAlias: "src", SrcPath: "/etc/secret", DestAlias: "dst", DestPath: "/etc/out", Reason: "move it"}
}

// xferCall is one tool call through the real Serve.
type xferCall struct {
	isError bool
	text    string
	blob    []byte // the structured output as the client received it
	out     tools.TransferOutput
	srvLog  string
	live    string
}

func (w *xferWorld) call(args map[string]any) xferCall {
	t := w.t
	t.Helper()
	var srvLog lockedBuffer
	livePath := filepath.Join(t.TempDir(), "live.log")
	srv := &mcp.Server{Runner: w.runner, Logger: log.New(&srvLog, "", 0), LiveLog: livelog.New(livePath, 1<<20)}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go srv.Serve(ctx, c2sR, s2cW)
	cs, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "0.0.1"}, nil).
		Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: mcp.ToolNameTransfer, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	c := xferCall{isError: res.IsError, srvLog: srvLog.String()}
	for _, content := range res.Content {
		if text, ok := content.(*mcpsdk.TextContent); ok {
			c.text += text.Text
		}
	}
	if res.StructuredContent != nil {
		if c.blob, err = json.Marshal(res.StructuredContent); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(c.blob, &c.out); err != nil {
			t.Fatalf("structured output: %v", err)
		}
	}
	if live, err := os.ReadFile(livePath); err == nil {
		c.live = string(live)
	}
	return c
}

// assertNoLeak searches every surface for the secret, the envelope (whole,
// and any 24 bytes of its sealed box or attestation), the SSHGATE_SIG: prefix
// and each leg's signature and payload base64.
func (w *xferWorld) assertNoLeak(surfaces map[string]string) {
	t := w.t
	t.Helper()
	w.approvals.mu.Lock()
	needles := map[string]string{"secret": xferSecret, "sig prefix": "SSHGATE_SIG:"}
	for i, wire := range w.approvals.signatures {
		for j, part := range strings.Split(strings.TrimPrefix(wire, "SSHGATE_SIG:"), ":") {
			needles[fmt.Sprintf("leg %d part %d", i, j)] = part
		}
	}
	w.approvals.mu.Unlock()
	w.mu.Lock()
	needles["envelope"] = string(w.envelope)
	for i, field := range w.opaque {
		for at := 0; at+24 <= len(field); at += 8 {
			needles[fmt.Sprintf("envelope field %d [%d:]", i, at)] = field[at : at+24]
		}
	}
	w.mu.Unlock()
	for surface, text := range surfaces {
		for name, needle := range needles {
			if needle != "" && strings.Contains(text, needle) {
				t.Errorf("CONFIDENTIALITY: %s holds the %s", surface, name)
			}
		}
	}
}

// tamperRecvPath re-signs RECV for another destination path.
func tamperRecvPath(leg int, p *sigwire.SigPayload) {
	if leg != 1 {
		return
	}
	recv, err := xferwire.ParseRecv(p.Cmd)
	if err != nil {
		panic(err)
	}
	if p.Cmd, err = xferwire.EncodeRecv(recv.IDPub, recv.XferID, recv.SrcID, recv.DestID, recv.Mode, "/root/.ssh/authorized_keys"); err != nil {
		panic(err)
	}
}

func (f *fakeApprovals) reportsSnapshot() []approvalwire.Report {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reports)
}

// TestTransfer_RowsT1ToT16 runs every row of design table 1.2 end to end
// (A13b c6 acceptance): the tool error text, execution_status and
// executed_ordinals, the one report, the connections each gate saw, and no
// secret, envelope or signature bytes on any surface.
func TestTransfer_RowsT1ToT16(t *testing.T) {
	t.Parallel()
	type row struct {
		name       string
		setup      func(w *xferWorld)
		status     approvalplan.StepStatus
		annotation string
		executed   []int
		verdict    string
		text       []string
		notText    []string
		conns      [2]int32 // source, destination; -1 skips
		execs      [2]int32
	}
	claimHook := func(w *xferWorld, f func()) {
		w.approvals.fail = func(kind string, n int) error {
			if kind == "claim" && n == 1 {
				f()
			}
			return nil
		}
	}
	srcExit := func(exit uint32) func(w *xferWorld) {
		return func(w *xferWorld) {
			w.src.set(func(string, []byte) gateReply { return gateReply{stderr: "gate: xfer send: stopped\n", exit: exit} })
		}
	}
	dstReply := func(edit func(r gateReply) gateReply) func(w *xferWorld) {
		return func(w *xferWorld) {
			w.dst.set(func(cmd string, stdin []byte) gateReply { return edit(w.recv(cmd, stdin)) })
		}
	}
	dstExit := func(exit uint32, stdout string) func(w *xferWorld) {
		return dstReply(func(gateReply) gateReply {
			return gateReply{stdout: stdout, stderr: "gate: xfer recv: stopped\n", exit: exit}
		})
	}
	otherID := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	sent, both := [2]int32{1, 0}, [2]int32{1, 1}
	notStarted, expired, stale, indeterminate, failed := approvalplan.StepFailedNotStarted, approvalplan.StepExpiredUnexecuted,
		approvalplan.StepStaleTarget, approvalplan.StepIndeterminate, approvalplan.StepFailed
	rows := []row{
		{name: "T1 tampered RECV", setup: func(w *xferWorld) { w.approvals.edit = tamperRecvPath },
			status: notStarted, executed: []int{}, verdict: tools.VerdictSignerIncompatible,
			text: []string{"transfer legs disagree — do not retry; check both servers (recv.dest_path)", "nothing was transferred"}, notText: []string{"upgrade"}},
		{name: "T2 destination changed before SEND", setup: func(w *xferWorld) { claimHook(w, func() { w.repoint("dst", closedPort(w.t)) }) },
			status: stale, annotation: "target changed before dispatch", executed: []int{}, verdict: tools.VerdictStaleTarget, text: []string{"target changed before dispatch"}},
		{name: "T3 window closed before SEND", setup: func(w *xferWorld) { claimHook(w, func() { w.clock.Advance(300 * time.Second) }) },
			status: expired, annotation: "signature window closed before dispatch", executed: []int{}, verdict: tools.VerdictExpiredUnexecuted,
			text: []string{"signature window closed before dispatch"}},
		{name: "T4 SEND not started", setup: func(w *xferWorld) { w.repoint("src", closedPort(w.t)) },
			status: notStarted, annotation: jobplan.AnnXferSendNotStarted, executed: []int{}, text: []string{jobplan.AnnXferSendNotStarted}, conns: [2]int32{-1, 0}},
		{name: "T5 SEND lost", setup: func(w *xferWorld) {
			w.src.set(func(cmd string, stdin []byte) gateReply { r := w.send(cmd, stdin); r.noExit = true; return r })
		}, status: notStarted, annotation: jobplan.AnnXferSendLost, executed: []int{}, text: []string{jobplan.AnnXferSendLost}, conns: sent, execs: sent},
		{name: "T6 SEND exit 65", setup: srcExit(65), status: notStarted, annotation: jobplan.AnnXferSendRefused65, executed: []int{},
			text: []string{"the source gate refused the transfer send (exit 65): the signed leg failed to parse"}, conns: sent, execs: sent},
		{name: "T6 SEND exit 70", setup: srcExit(70), status: notStarted, annotation: jobplan.AnnXferSendRefused70, executed: []int{},
			text: []string{"(exit 70): check src_path"}, conns: sent, execs: sent},
		{name: "T6 SEND exit 77", setup: srcExit(77), status: notStarted, annotation: jobplan.AnnXferSendRefused77, executed: []int{},
			text: []string{"the source gate denied the signed send (exit 77)"}, conns: sent, execs: sent},
		{name: "T6 SEND other exit", setup: srcExit(3), status: notStarted, annotation: jobplan.AnnXferSendUnexpectedExit, executed: []int{},
			text: []string{"the source gate refused the transfer send (exit 3)."}, conns: sent, execs: sent},
		{name: "T7 no envelope", setup: srcExit(0), status: notStarted, annotation: jobplan.AnnXferNoEnvelope, executed: []int{},
			text: []string{jobplan.AnnXferNoEnvelope}, conns: sent, execs: sent},
		{name: "T8 destination changed during SEND", setup: func(w *xferWorld) {
			w.src.set(func(cmd string, stdin []byte) gateReply {
				r := w.send(cmd, stdin)
				w.repoint("dst", closedPort(w.t))
				return r
			})
		}, status: stale, annotation: jobplan.AnnXferDestChanged, executed: []int{}, verdict: tools.VerdictStaleTarget,
			text: []string{jobplan.AnnXferDestChanged}, conns: sent, execs: sent},
		{name: "T9 window closed after SEND", setup: func(w *xferWorld) {
			w.src.set(func(cmd string, stdin []byte) gateReply {
				r := w.send(cmd, stdin)
				w.clock.Advance(300 * time.Second)
				return r
			})
		}, status: expired, annotation: jobplan.AnnXferRecvWindowClosed, executed: []int{}, verdict: tools.VerdictExpiredUnexecuted,
			text: []string{jobplan.AnnXferRecvWindowClosed}, conns: sent, execs: sent},
		{name: "T9 window ends a hung SEND", setup: func(w *xferWorld) {
			// What is left runs in real time and must cover SEND's connection.
			claimHook(w, func() { w.clock.Advance(300*time.Second - approvalplan.K16Margin - 3*time.Second) })
			w.src.set(func(string, []byte) gateReply { return gateReply{hang: true} })
		}, status: expired, annotation: jobplan.AnnXferRecvWindowClosed, executed: []int{}, verdict: tools.VerdictExpiredUnexecuted,
			text: []string{jobplan.AnnXferRecvWindowClosed}, conns: sent, execs: sent},
		{name: "T10 RECV not started", setup: func(w *xferWorld) { w.repoint("dst", closedPort(w.t)) },
			status: notStarted, annotation: jobplan.AnnXferRecvNotStarted, executed: []int{}, text: []string{jobplan.AnnXferRecvNotStarted},
			conns: [2]int32{1, -1}, execs: sent},
		{name: "T11 RECV lost", setup: dstReply(func(r gateReply) gateReply { r.noExit = true; return r }),
			status: indeterminate, annotation: jobplan.AnnXferRecvLost, executed: []int{1}, verdict: tools.VerdictExecutionIndeterminate,
			text: []string{jobplan.AnnXferRecvLost}, conns: both, execs: both},
		{name: "T12 RECV exit 65", setup: dstExit(65, ""), status: failed, annotation: jobplan.AnnXferRecvRefused65, executed: []int{1},
			text: []string{"the destination gate refused the transfer receive (exit 65)", `(gate: "gate: xfer recv: stopped")`}, conns: both, execs: both},
		{name: "T12 RECV exit 70", setup: dstExit(70, ""), status: failed, annotation: jobplan.AnnXferRecvRefused70, executed: []int{1},
			text: []string{"(exit 70): check dest_path is writable", `(gate: "gate: xfer recv: stopped")`}, conns: both, execs: both},
		{name: "T12 RECV exit 77", setup: dstExit(77, ""), status: failed, annotation: jobplan.AnnXferRecvRefused77, executed: []int{1},
			text: []string{"the destination gate denied the signed receive (exit 77)"}, conns: both, execs: both},
		{name: "T12-other RECV exit 3", setup: dstExit(3, ""), status: failed, annotation: jobplan.AnnXferRecvUnexpectedExit, executed: []int{1},
			text:    []string{"unexpected exit (exit 3): the destination file may have been written", `(gate: "gate: xfer recv: stopped")`},
			notText: []string{"refused"}, conns: both, execs: both},
		{name: "T12-other RECV exit 65 after a receipt", setup: dstExit(65, "SSHGATE_XFER_RECEIVED xfer="+otherID+" bytes=3\n"), status: failed,
			annotation: jobplan.AnnXferRecvUnexpectedExit, executed: []int{1}, text: []string{"unexpected exit (exit 65): the destination file may have been written"},
			notText: []string{"refused"}, conns: both, execs: both},
		{name: "T13 no receipt", setup: dstReply(func(r gateReply) gateReply { r.stdout = "done\n"; return r }),
			status: indeterminate, annotation: jobplan.AnnXferReceiptMissing, executed: []int{1}, verdict: tools.VerdictExecutionIndeterminate,
			text: []string{jobplan.AnnXferReceiptMissing}, conns: both, execs: both},
		{name: "T14 malformed receipt", setup: dstReply(func(r gateReply) gateReply { r.stdout = "SSHGATE_XFER_RECEIVED xfer=abc\n"; return r }),
			status: indeterminate, annotation: jobplan.AnnXferReceiptMalformed, executed: []int{1}, verdict: tools.VerdictExecutionIndeterminate,
			text: []string{jobplan.AnnXferReceiptMalformed}, conns: both, execs: both},
		{name: "T15 receipt for another transfer", setup: dstReply(func(r gateReply) gateReply {
			r.stdout = "SSHGATE_XFER_RECEIVED xfer=" + otherID + " bytes=24\n"
			return r
		}), status: indeterminate, annotation: jobplan.AnnXferReceiptWrongID, executed: []int{1}, verdict: tools.VerdictExecutionIndeterminate,
			text: []string{jobplan.AnnXferReceiptWrongID}, conns: both, execs: both},
		{name: "T16 succeeded", status: approvalplan.StepSucceeded, executed: []int{1}, conns: both, execs: both},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newXferWorld(t)
			if tc.setup != nil {
				tc.setup(w)
			}
			c := w.call(xferInput())
			w.assertNoLeak(map[string]string{"tool text": c.text, "output JSON": string(c.blob), "server log": c.srvLog,
				"live log": c.live, "runner log": w.runLog.String()})

			succeeded := tc.status == approvalplan.StepSucceeded
			if c.isError == succeeded || c.blob == nil {
				t.Fatalf("IsError %v, structured %s, text %q", c.isError, c.blob, c.text)
			}
			out := c.out
			if out.ExecutionStatus != string(tc.status) || out.ExecutedOrdinals == nil || !slices.Equal(out.ExecutedOrdinals, tc.executed) ||
				out.Annotation != tc.annotation || out.RequestID == "" {
				t.Errorf("output %+v; want status %s executed %v annotation %q", out.AdminExecution, tc.status, tc.executed, tc.annotation)
			}
			if got := verdictOf(out.Denial); got != tc.verdict {
				t.Errorf("Denial %q; want %q", got, tc.verdict)
			}
			for _, want := range tc.text {
				if !strings.Contains(c.text, want) {
					t.Errorf("text %q; want %q", c.text, want)
				}
			}
			for _, unwanted := range tc.notText {
				if strings.Contains(c.text, unwanted) {
					t.Errorf("text %q holds %q", c.text, unwanted)
				}
			}
			for i, g := range []*xferGate{w.src, w.dst} {
				if tc.conns[i] >= 0 && g.conns.Load() != tc.conns[i] || g.execs.Load() != tc.execs[i] {
					t.Errorf("gate %d: %d connections, %d exec requests; want %d, %d", i, g.conns.Load(), g.execs.Load(), tc.conns[i], tc.execs[i])
				}
			}
			if reports := w.approvals.reportsSnapshot(); len(reports) != 1 || reports[0].Class != approvalplan.JobClass(tc.status) {
				t.Errorf("reports %+v; want one, class %s", reports, tc.status)
			}
			if !succeeded {
				if out.XferID != "" || out.Bytes != 0 {
					t.Errorf("xfer_id %q bytes %d on a step that did not succeed", out.XferID, out.Bytes)
				}
				return
			}
			w.mu.Lock()
			received := string(w.received)
			w.mu.Unlock()
			if received != xferSecret {
				t.Errorf("destination received %q", received)
			}
			if out.XferID == "" || out.XferID != w.transferID() || out.Bytes != int64(len(xferSecret)) || out.AuthMode != "grant:g_fake" || out.Mode != "0600" {
				t.Errorf("output %+v; want the frozen transfer ID, %d bytes, the Summary's auth_mode", out, len(xferSecret))
			}
			want := fmt.Sprintf("transferred src:/etc/secret → dst:/etc/out (xfer=%s bytes=%d mode=0600 auth=grant:g_fake)", out.XferID, len(xferSecret))
			if c.text != want {
				t.Errorf("Content %q; want v1's %q", c.text, want)
			}
		})
	}
}

// TestTransfer_LegsBoundToTheClaimedRequest: Run gets legs only for the
// request this call claimed (A13c N1). Signatures of another decision, or a
// Submit answer naming another request, end at T1 with zero connections.
func TestTransfer_LegsBoundToTheClaimedRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(f *fakeApprovals)
		field string
	}{
		{"another decision's signatures", func(f *fakeApprovals) { f.claimShift = time.Second }, "decided_at"},
		{"another request's summary", func(f *fakeApprovals) { f.answerID = "a2_" + strings.Repeat("Z", 22) }, "request_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newXferWorld(t)
			tc.setup(w.approvals)
			c := w.call(xferInput())
			if !c.isError || !strings.Contains(c.text, "transfer legs disagree — do not retry; check both servers ("+tc.field+")") {
				t.Fatalf("IsError %v, text %q", c.isError, c.text)
			}
			if verdictOf(c.out.Denial) != tools.VerdictSignerIncompatible || c.out.ExecutedOrdinals == nil || len(c.out.ExecutedOrdinals) != 0 {
				t.Errorf("output %+v", c.out.AdminExecution)
			}
			if n := w.src.conns.Load() + w.dst.conns.Load(); n != 0 {
				t.Errorf("%d connections; want none", n)
			}
		})
	}
}

// deadlineSpy records each leg's ctx deadline.
type deadlineSpy struct {
	next      jobplan.PhasedRunner
	mu        sync.Mutex
	deadlines []time.Time
}

func (s *deadlineSpy) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, stdout, stderr io.Writer) (int, error) {
	deadline, _ := ctx.Deadline()
	s.mu.Lock()
	s.deadlines = append(s.deadlines, deadline)
	s.mu.Unlock()
	return s.next.RunPhasedTo(ctx, host, user, port, wire, stdin, guard, stdout, stderr)
}

// TestTransfer_RunHasADeadline: both legs run under a deadline that bounds
// RECV (A13c D11): twice the longest signature window from dispatch.
func TestTransfer_RunHasADeadline(t *testing.T) {
	t.Parallel()
	w := newXferWorld(t)
	spy := &deadlineSpy{next: w.runner.Phased}
	w.runner.Phased = spy
	start := time.Now()
	out, err := w.runner.Transfer(context.Background(), xferRequest())
	if err != nil || out.ExecutionStatus != "succeeded" {
		t.Fatalf("Transfer: %v (%+v)", err, out.AdminExecution)
	}
	bound := 2 * approvalplan.MaxTransferTTLSeconds * time.Second
	if len(spy.deadlines) != 2 {
		t.Fatalf("%d legs dispatched; want 2", len(spy.deadlines))
	}
	for i, d := range spy.deadlines {
		if d.Before(start.Add(bound-time.Minute)) || d.After(time.Now().Add(bound)) {
			t.Errorf("leg %d deadline %v; want about %v after the call", i, d, bound)
		}
	}
}

// TestTransfer_DraftFromTheRegistry (parity, transfer_test.go:219-258): the
// draft carries both routes and fingerprints from the trusted registry, the
// paths, mode 0600, TTL 300 and the reason; the agent supplies none of the
// keys, fingerprints or the transfer ID.
func TestTransfer_DraftFromTheRegistry(t *testing.T) {
	t.Parallel()
	w := newXferWorld(t)
	if _, err := w.runner.Transfer(context.Background(), tools.TransferInput{SrcAlias: "src", SrcPath: "/a", DestAlias: "dst", DestPath: "/b", Reason: "rotate"}); err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	d := w.approvals.drafts[0]
	src, _ := w.servers.Get("src")
	dst, _ := w.servers.Get("dst")
	x := d.Transfer
	if d.Kind != approvalplan.KindTransfer || x == nil || d.Rationale != "rotate" || d.Coordinator != approvalplan.CoordinatorInProcessSync {
		t.Fatalf("draft %+v", d)
	}
	if x.Source.Target != registry.Snapshot("src", src) || x.Destination.Target != registry.Snapshot("dst", dst) ||
		x.Source.Target.TrustedHostFingerprint != xferSrcFP || x.Destination.Target.TrustedHostFingerprint != xferDstFP ||
		x.Source.RegistryEntryDigest != registry.Snapshot("src", src).Digest() || x.Destination.RegistryEntryDigest != registry.Snapshot("dst", dst).Digest() {
		t.Errorf("transfer routes %+v", x)
	}
	if x.Source.Path != "/a" || x.Destination.Path != "/b" || x.Mode != "0600" || x.SignatureTTLSeconds != 300 || x.TransferID != "" || x.Source.PublicKey != "" {
		t.Errorf("transfer fields %+v", x)
	}
}

// TestTransfer_InputSchemaHasNoKeysOrFPs: TransferInput exposes ONLY aliases,
// paths, mode and the reason — never a pubkey, fingerprint, or xferID field.
func TestTransfer_InputSchemaHasNoKeysOrFPs(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{
		"src_alias": true, "src_path": true, "dest_alias": true, "dest_path": true, "mode": true, "reason": true,
	}
	tp := reflect.TypeOf(tools.TransferInput{})
	for i := 0; i < tp.NumField(); i++ {
		tag := tp.Field(i).Tag.Get("json")
		name := strings.Split(tag, ",")[0]
		if !allowed[name] {
			t.Errorf("TransferInput exposes an unexpected field %q — the agent must never supply keys/fps/xferID", name)
		}
	}
}

func verdictOf(d *tools.Denial) string {
	if d == nil {
		return ""
	}
	return d.VerdictClass
}

// TestTransfer_LocalRefusalsBeforeAnySignerCall: unknown aliases, read-only
// ends, a missing reason and a draft the builder refuses make no signer call
// and no connection; the reason and read-only refusals carry their Denial.
func TestTransfer_LocalRefusalsBeforeAnySignerCall(t *testing.T) {
	t.Parallel()
	readOnly := func(alias string) func(w *xferWorld) {
		return func(w *xferWorld) { w.rewrite(alias, func(e *registry.Entry) { e.ReadOnly = true }) }
	}
	for _, tc := range []struct {
		name    string
		setup   func(w *xferWorld)
		edit    func(in *tools.TransferInput)
		text    string
		verdict string
	}{
		{"unknown source", nil, func(in *tools.TransferInput) { in.SrcAlias = "nope" }, "unknown source server alias", ""},
		{"unknown destination", nil, func(in *tools.TransferInput) { in.DestAlias = "nope" }, "unknown destination server alias", ""},
		{"read-only source", readOnly("src"), nil, "read-only", tools.VerdictReadOnlyServer},
		{"read-only destination", readOnly("dst"), nil, "read-only", tools.VerdictReadOnlyServer},
		{"no reason", nil, func(in *tools.TransferInput) { in.Reason = "" }, "needs a reason", tools.VerdictReasonRequired},
		{"blank reason", nil, func(in *tools.TransferInput) { in.Reason = "  " }, "needs a reason", tools.VerdictReasonRequired},
		{"mode 0644", nil, func(in *tools.TransferInput) { in.Mode = "0644" }, "mode", ""},
		{"relative path", nil, func(in *tools.TransferInput) { in.SrcPath = "etc/secret" }, "path", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newXferWorld(t)
			if tc.setup != nil {
				tc.setup(w)
			}
			in := xferRequest()
			if tc.edit != nil {
				tc.edit(&in)
			}
			out, err := w.runner.Transfer(context.Background(), in)
			if err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v; want %q", err, tc.text)
			}
			if got := verdictOf(out.Denial); got != tc.verdict {
				t.Errorf("Denial %q; want %q", got, tc.verdict)
			}
			if n := w.approvals.count("submit"); n != 0 {
				t.Errorf("%d Submits; want none", n)
			}
			if n := w.src.conns.Load() + w.dst.conns.Load(); n != 0 {
				t.Errorf("%d connections; want none", n)
			}
		})
	}
}

// TestTransfer_EndingsBeforeDispatch (parity, transfer_test.go:330-361): a
// denial or an expired request keeps its sentinel, carries its Denial and
// runs no leg; a nil Approvals is a plain configuration error.
func TestTransfer_EndingsBeforeDispatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		decision approvalplan.ApprovalStatus
		sentinel error
		verdict  string
	}{
		{approvalplan.ApprovalDenied, signpkg.ErrDenied, tools.VerdictApprovalDenied},
		{approvalplan.ApprovalExpired, signpkg.ErrTimeout, tools.VerdictApprovalTimeout},
	} {
		t.Run(string(tc.decision), func(t *testing.T) {
			t.Parallel()
			w := newXferWorld(t)
			w.approvals.decision = tc.decision
			out, err := w.runner.Transfer(context.Background(), xferRequest())
			if !errors.Is(err, tc.sentinel) || verdictOf(out.Denial) != tc.verdict || out.ApprovalStatus != string(tc.decision) {
				t.Fatalf("err = %v, out %+v", err, out.AdminExecution)
			}
			if n := w.src.conns.Load() + w.dst.conns.Load(); n != 0 || w.approvals.count("claim") != 0 {
				t.Errorf("%d connections, %d Claims; want none", n, w.approvals.count("claim"))
			}
		})
	}
	// A13b F1: a local signer refuses a transfer whose endpoint is not
	// registered with it for transfer with invalid_request; the agent gets a
	// typed, non-retryable refusal that names both servers and the fix.
	t.Run("endpoint not registered for transfer", func(t *testing.T) {
		t.Parallel()
		w := newXferWorld(t)
		w.approvals.fail = func(kind string, n int) error {
			if kind == "submit" {
				return fakeWireError(approvalplan.CodeInvalidRequest)
			}
			return nil
		}
		out, err := w.runner.Transfer(context.Background(), xferRequest())
		if err == nil || verdictOf(out.Denial) != tools.VerdictSignerIncompatible || out.Denial.Retryable || out.RequestID == "" || len(out.ExecutedOrdinals) != 0 {
			t.Fatalf("err = %v, out %+v", err, out.AdminExecution)
		}
		for _, want := range []string{"the signer refused this transfer request (invalid_request)", "src or dst is not registered with it for transfer",
			"re-runs `sshgate xfer-register <alias>` on their machine for each of them", "`sshgate xfer-status` shows whether a server holds transfer keys",
			"A hosted signer serves no transfers"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err %q; want %q", err, want)
			}
		}
		if strings.Contains(err.Error(), "retry once it is serving") || strings.Contains(err.Error(), "checks which") {
			t.Errorf("err %q tells the agent to wait the signer out", err)
		}
		if n := w.src.conns.Load() + w.dst.conns.Load(); n != 0 || w.approvals.count("wait") != 0 {
			t.Errorf("%d connections, %d Waits; want none", n, w.approvals.count("wait"))
		}
	})
	t.Run("nil approvals", func(t *testing.T) {
		t.Parallel()
		w := newXferWorld(t)
		w.runner.Approvals = nil
		if _, err := w.runner.Transfer(context.Background(), xferRequest()); err == nil || !strings.Contains(err.Error(), "Approvals or Phased is nil") {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestTransfer_BusyOnEveryCallRunsOnce (S:2027): ErrBusy once on each of
// Submit, Wait, Claim and Report is retried with the same bytes; the
// transfer runs exactly once and reports once, with no Denial.
func TestTransfer_BusyOnEveryCallRunsOnce(t *testing.T) {
	t.Parallel()
	w := newXferWorld(t)
	w.approvals.decision = approvalplan.ApprovalPending
	w.approvals.fail = func(kind string, n int) error {
		switch {
		case kind == "wait" && n == 2:
			w.approvals.decideLocked(approvalplan.ApprovalApproved)
		case n == 1 && kind != "get":
			return fmt.Errorf("%w: fake", approvalwire.ErrBusy)
		}
		return nil
	}
	out, err := w.runner.Transfer(context.Background(), xferRequest())
	if err != nil || out.ExecutionStatus != "succeeded" || out.Denial != nil {
		t.Fatalf("err = %v, out %+v", err, out.AdminExecution)
	}
	for _, kind := range []string{"submit", "wait", "claim", "report"} {
		if w.approvals.count(kind) < 2 {
			t.Errorf("%s called %d times; want the busy answer retried", kind, w.approvals.count(kind))
		}
	}
	if w.src.execs.Load() != 1 || w.dst.execs.Load() != 1 || len(w.approvals.reportsSnapshot()) != 1 {
		t.Errorf("execs %d/%d, reports %d; want one run and one report", w.src.execs.Load(), w.dst.execs.Load(), len(w.approvals.reportsSnapshot()))
	}
}

func TestTransfer_SelfTransferTwoAliasesSameFingerprintRefused(t *testing.T) {
	t.Parallel()
	w := newXferWorld(t)
	sameFP := xferSrcFP
	if err := w.servers.Add("src-alias-2", registry.Entry{Host: "127.0.0.1", Port: w.src.port, User: "u", Fingerprint: sameFP}); err != nil {
		t.Fatal(err)
	}
	req := xferRequest()
	req.DestAlias = "src-alias-2"
	_, err := w.runner.Transfer(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "self-transfer") {
		t.Fatalf("same-fingerprint transfer err = %v; want self-transfer refusal", err)
	}
	if w.approvals.count("submit") != 0 {
		t.Fatalf("self-transfer reached signer submit (%d calls)", w.approvals.count("submit"))
	}
}
