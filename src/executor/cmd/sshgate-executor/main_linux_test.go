//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	lct "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle/lifecycletest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func buildExecutorBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sshgate-executor")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
	if overlay := os.Getenv("SSHGATE_TEST_SOURCE_OVERLAY"); overlay != "" { // of scripts/srcmut
		cmd.Args = slices.Insert(cmd.Args, 2, "-overlay="+overlay)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sshgate-executor: %v: %s", err, out)
	}
	return bin
}

func writeTestEd25519Key(t *testing.T, path string, mode os.FileMode) ssh.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshPub
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type mainGateReply struct {
	stdout []byte
	stderr []byte
	exit   uint32
}

type testSSHServer struct {
	host    string
	port    int
	hostKey ssh.PublicKey
	fp      string
	execs   atomic.Int32
}

func startTestSSHServer(t *testing.T, clientKey ssh.PublicKey, handle func(cmd string) mainGateReply) *testSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if clientKey == nil || bytes.Equal(key.Marshal(), clientKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unexpected client key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}

	srv := &testSSHServer{
		host:    host,
		port:    port,
		hostKey: hostSigner.PublicKey(),
		fp:      hostkey.Fingerprint(hostSigner.PublicKey()),
	}

	var wg sync.WaitGroup
	var connMu sync.Mutex
	closed := false
	openConns := map[net.Conn]struct{}{}
	track := func(c net.Conn) bool {
		connMu.Lock()
		defer connMu.Unlock()
		if closed {
			return false
		}
		openConns[c] = struct{}{}
		return true
	}
	untrack := func(c net.Conn) {
		connMu.Lock()
		delete(openConns, c)
		connMu.Unlock()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if !track(conn) {
				_ = conn.Close()
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { untrack(c); _ = c.Close() }()
				sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					wg.Add(1)
					go func(ch ssh.Channel, creqs <-chan *ssh.Request) {
						defer wg.Done()
						defer ch.Close()
						for req := range creqs {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							var p struct{ Command string }
							if err := ssh.Unmarshal(req.Payload, &p); err != nil {
								_ = req.Reply(false, nil)
								return
							}
							srv.execs.Add(1)
							_ = req.Reply(true, nil)
							reply := mainGateReply{}
							if handle != nil {
								reply = handle(p.Command)
							}
							if len(reply.stdout) > 0 {
								_, _ = ch.Write(reply.stdout)
							}
							if len(reply.stderr) > 0 {
								_, _ = ch.Stderr().Write(reply.stderr)
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{reply.exit}))
							return
						}
					}(ch, creqs)
				}
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		connMu.Lock()
		closed = true
		for c := range openConns {
			_ = c.Close()
		}
		connMu.Unlock()
		wg.Wait()
	})
	return srv
}

// Local signer test wiring (mirrors src/executor/transfer_dispatch_linux_test.go).

type mainMemStore struct{ *lifecycle.MemStore }

func (*mainMemStore) Reopen() error { return nil }
func (*mainMemStore) Close() error  { return nil }

type mainSnapshotBuilder struct{}

func (mainSnapshotBuilder) BuildSnapshot(_ context.Context, p ap.ApprovalPlanV1) ([]byte, string, error) {
	return []byte(`{"segments":[]}`), p.Rationale, nil
}

type mainAutoCard struct {
	handle    string
	challenge string
	msgID     int64
}

type mainAutoNotifier struct {
	nextMsg atomic.Int64
	cards   chan mainAutoCard
}

func (n *mainAutoNotifier) Burst(_ context.Context, fn func(lifecycle.BurstSession) error) error {
	return fn(n)
}
func (n *mainAutoNotifier) SendParts(_ context.Context, _ lifecycle.Notification) ([]int64, error) {
	return []int64{n.nextMsg.Add(1)}, nil
}

// Revision-0 cards carry only Deny while assist is preparing; Approve becomes
// available once assist settles and SendCard or EditCard delivers a revision-1
// card.
func (n *mainAutoNotifier) SendCard(_ context.Context, card lifecycle.Notification) (int64, error) {
	id := n.nextMsg.Add(1)
	if card.Revision > 0 {
		n.cards <- mainAutoCard{handle: card.Handle, challenge: card.Challenge, msgID: id}
	}
	return id, nil
}
func (n *mainAutoNotifier) EditCard(_ context.Context, msgID int64, card lifecycle.Notification) (lifecycle.EditOutcome, error) {
	if card.Revision > 0 {
		n.cards <- mainAutoCard{handle: card.Handle, challenge: card.Challenge, msgID: msgID}
	}
	return lifecycle.EditConfirmed, nil
}
func (n *mainAutoNotifier) EditStatus(_ context.Context, _ int64, _ lifecycle.StatusDisplay) error {
	return nil
}
func (n *mainAutoNotifier) MarkIncomplete(_ context.Context, _ int64) error { return nil }

type mainPeerHandler struct {
	svc *signerkit.Service
	uid uint32
}

func (h mainPeerHandler) HandleSignRequest(ctx context.Context, conn io.ReadWriter) error {
	return h.svc.HandleSignRequestWithPeer(ctx, conn, &signerkit.PeerCredentials{UID: h.uid})
}

type mainUnusedLegacyBackend struct{}

func (mainUnusedLegacyBackend) Request(context.Context, signerkit.ApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, errors.New("unused legacy backend")
}
func (mainUnusedLegacyBackend) RequestGrant(context.Context, signerkit.GrantApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, errors.New("unused legacy backend")
}
func (mainUnusedLegacyBackend) RequestTransfer(context.Context, signerkit.TransferApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, errors.New("unused legacy backend")
}
func (mainUnusedLegacyBackend) RequestRegisterKey(context.Context, signerkit.RegisterApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, errors.New("unused legacy backend")
}

func startTestSignerSocket(t *testing.T, base string) (sockPath string, signerPub ed25519.PublicKey, mem *lifecycle.MemStore) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := signerkit.OpenAuditLog(filepath.Join(base, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	clock := elapsed.Real()
	svc, err := signerkit.New(signerkit.Config{
		Signer:  priv,
		Audit:   audit,
		Backend: mainUnusedLegacyBackend{},
		NowFunc: clock.Wall,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })

	mem = &lifecycle.MemStore{}
	notifier := &mainAutoNotifier{cards: make(chan mainAutoCard, 32)}
	legacy, err := lifecycle.NewLegacyService(lifecycle.LegacyConfig{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = legacy.Close() })

	var engMu sync.Mutex
	var eng *lifecycle.Engine
	rt, err := signerkit.NewApprovalRuntime(signerkit.ApprovalRuntimeConfig{
		Store:  &mainMemStore{MemStore: mem},
		Legacy: legacy,
		NewEngine: func(s lifecycle.Store) (*lifecycle.Engine, error) {
			e, err := lifecycle.New(lifecycle.Config{
				Store:              s,
				Clock:              clock,
				Freezer:            svc.ApprovalFreezer(time.Hour),
				SnapshotBuilder:    mainSnapshotBuilder{},
				Minter:             svc.ApprovalMinter(),
				AuditWriter:        svc.ApprovalAuditWriter(),
				XferDigests:        svc.ApprovalXferDigests(),
				Notifier:           notifier,
				AssistPool:         assist.NewPool(1, assist.Timers{Now: clock.Wall}),
				AssistInputBuilder: lct.AssistBuilder{},
			})
			if err == nil {
				engMu.Lock()
				eng = e
				engMu.Unlock()
			}
			return e, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachApprovals(rt); err != nil {
		t.Fatal(err)
	}
	rtCtx, rtCancel := context.WithCancel(context.Background())
	rtDone := make(chan struct{})
	go func() {
		defer close(rtDone)
		rt.Run(rtCtx)
	}()
	t.Cleanup(func() {
		rtCancel()
		rt.Close()
		<-rtDone
	})

	engMu.Lock()
	activeEng := eng
	engMu.Unlock()
	if activeEng == nil {
		t.Fatal("approval runtime did not initialize engine")
	}

	// Auto-approve every pending approval record via its card tap.
	appCtx, appCancel := context.WithCancel(context.Background())
	appDone := make(chan struct{})
	go func() {
		defer close(appDone)
		// The engine ignores a tap until SendCard has returned, so a card is tried
		// again. An edit replaces the card of its own request, never another's.
		pending := map[string]mainAutoCard{}
		for {
			var retry <-chan time.Time
			if len(pending) > 0 {
				retry = time.After(time.Millisecond)
			}
			select {
			case <-appCtx.Done():
				return
			case card := <-notifier.cards:
				pending[card.handle] = card
			case <-retry:
			}
			for handle, card := range pending {
				ans, err := activeEng.Vote(ap.CastVote{
					Operator: st.Operator,
					Decision: ap.VoteApprove,
					Authn:    "telegram",
					Flags:    ap.LocalVoteFlags,
					Card:     &ap.CardTap{Handle: card.handle, Challenge: card.challenge, MsgID: card.msgID},
				})
				if err == nil && !ans.Noise {
					delete(pending, handle)
				}
			}
		}
	}()
	t.Cleanup(func() { appCancel(); <-appDone })

	sockPath = filepath.Join(base, "signer.sock")
	listenCtx, listenCancel := context.WithCancel(context.Background())
	listenDone := make(chan error, 1)
	go func() {
		listenDone <- (&signerkit.Server{Path: sockPath, Handler: mainPeerHandler{svc, uint32(os.Getuid())}}).Listen(listenCtx)
	}()
	t.Cleanup(func() { listenCancel(); <-listenDone })

	deadline := time.Now().Add(5 * time.Second)
	for {
		if info, err := os.Stat(sockPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("signer socket did not become ready")
		}
		time.Sleep(time.Millisecond)
	}
	return sockPath, pub, mem
}

func executorRPC(t *testing.T, sockPath, kind string, req any) executorwire.Response {
	t.Helper()
	frame, err := executorwire.MarshalRequest(req)
	if err != nil {
		t.Fatalf("marshal %s: %v", kind, err)
	}
	conn, err := net.DialTimeout("unix", sockPath, 5*time.Second)
	if err != nil {
		t.Fatalf("dial executor socket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write %s: %v", kind, err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read %s: %v", kind, err)
	}
	resp, err := executorwire.DecodeResponse(kind, line)
	if err != nil {
		t.Fatalf("decode %s (%s): %v", kind, bytes.TrimSpace(line), err)
	}
	return resp
}

func waitExecutorReady(t *testing.T, sockPath string, procDone <-chan struct{}, stderr *syncBuffer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-procDone:
			t.Fatalf("sshgate-executor exited before socket ready; stderr:\n%s", stderr.String())
		default:
		}
		if conn, err := net.DialTimeout("unix", sockPath, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			resp := executorRPC(t, sockPath, executorwire.KindList, executorwire.ListRequest{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindList,
				Limit:        10,
			})
			if !resp.OK {
				t.Fatalf("initial exec_list failed: %+v", resp.Error)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("executor socket %s did not become ready; stderr:\n%s", sockPath, stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitSignerReportAccepted(t *testing.T, mem *lifecycle.MemStore, requestID string, wantClass ap.JobClass) {
	t.Helper()
	principal := fmt.Sprintf("local-uid:%d", os.Getuid())
	key := ap.RecordKey(principal, requestID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec, err := mem.Load(key)
		if err == nil && rec.Header.FinalReport != nil {
			if rec.Header.FinalReport.Class != wantClass {
				t.Fatalf("signer final report class for %s = %q; want %q", requestID, rec.Header.FinalReport.Class, wantClass)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for signer to accept final report for %s (last err=%v)", requestID, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestMainRunsCommandAndRevokeJobsToFinal builds the real sshgate-executor
// binary, runs it against a test signer socket and an in-process SSH server,
// and drives one run job, one batch whose read gets no lease and one
// revoke_server job to final, with every report accepted by the signer (C2i
// acceptance).
func TestMainRunsCommandAndRevokeJobsToFinal(t *testing.T) {
	t.Parallel()
	bin := buildExecutorBinary(t)

	// Short /tmp root keeps Unix socket paths well below sun_path limits.
	base, err := os.MkdirTemp("/tmp", "exec-main-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	runtimeDir := filepath.Join(base, "run")
	configHome := filepath.Join(base, "cfg")
	rootDir := filepath.Join(configHome, "sshgate")
	for _, d := range []string{runtimeDir, configHome, rootDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	keyPath := filepath.Join(rootDir, "ssh", "sshgate_ed25519")
	clientPub := writeTestEd25519Key(t, keyPath, 0o600)

	signerSock, signerPub, mem := startTestSignerSocket(t, base)
	signerKeys, err := keyset.FromLegacyPubKey(signerPub)
	if err != nil {
		t.Fatal(err)
	}

	const (
		runCmd        = "touch /tmp/c2i-main-test"
		runStdout     = "ran ok from real executor\n"
		revokeReceipt = "SSHGATE_REVOKED lines=1 dir=removed\n"
	)

	var gotRun, gotRevoke atomic.Bool
	sshSrv := startTestSSHServer(t, clientPub, func(wireCmd string) mainGateReply {
		switch wireCmd {
		case keyset.StatusVerb:
			return mainGateReply{stdout: []byte(`{"lease":{"state":"on"}}`)}
		case "df -h":
			t.Error("MUTATION-EFFECT executor-asks-for-no-lease")
			return mainGateReply{exit: 77}
		}
		if !sigwire.IsSigned(wireCmd) {
			t.Errorf("SSH server received unsigned command: %q", wireCmd)
			return mainGateReply{exit: 65}
		}
		_, payload, err := sigwire.DecodeSigned(wireCmd)
		if err != nil {
			t.Errorf("decode signed envelope: %v", err)
			return mainGateReply{exit: 65}
		}
		if _, err := gate.VerifyKeyset(wireCmd, signerKeys, time.Now(), []string{payload.Host}, "deploy"); err != nil {
			t.Errorf("verify signed envelope failed: %v", err)
			return mainGateReply{exit: 77}
		}
		switch payload.Cmd {
		case runCmd:
			gotRun.Store(true)
			return mainGateReply{stdout: []byte(runStdout), exit: 0}
		case "SSHGATE_REVOKE":
			gotRevoke.Store(true)
			return mainGateReply{stdout: []byte(revokeReceipt), exit: 0}
		default:
			t.Errorf("unexpected signed command %q", payload.Cmd)
			return mainGateReply{exit: 65}
		}
	})

	regPath := filepath.Join(rootDir, "servers.json")
	servers, err := registry.New(regPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("srv", registry.Entry{
		Host:        sshSrv.host,
		Port:        sshSrv.port,
		User:        "deploy",
		Fingerprint: sshSrv.fp,
		AddedAt:     time.Now().UTC().Truncate(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	serversBefore, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}

	var stderr syncBuffer
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"XDG_RUNTIME_DIR="+runtimeDir,
		"XDG_CONFIG_HOME="+configHome,
		"SSHGATE_SIGNER_SOCK="+signerSock,
	)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshgate-executor: %v", err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
			return
		default:
			_ = cmd.Process.Kill()
			<-done
		}
	})

	execSock := filepath.Join(runtimeDir, "sshgate", "executor.sock")
	waitExecutorReady(t, execSock, done, &stderr)

	submitAndAwait := func(in executorwire.Input) executorwire.Job {
		t.Helper()
		h, err := in.Hash()
		if err != nil {
			t.Fatalf("hash %s: %v", in.Tool, err)
		}
		subResp := executorRPC(t, execSock, executorwire.KindSubmit, executorwire.SubmitRequest{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindSubmit,
			Input:        in,
			InputHash:    h,
		})
		if !subResp.OK || subResp.Job == nil {
			t.Fatalf("submit %s refused: %+v", in.Tool, subResp.Error)
		}
		awaitResp := executorRPC(t, execSock, executorwire.KindAwait, executorwire.AwaitRequest{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindAwait,
			RequestIDs:   []string{in.RequestID},
			WaitSeconds:  10,
		})
		if !awaitResp.OK || len(awaitResp.Items) != 1 || awaitResp.Items[0].Job == nil {
			t.Fatalf("await %s failed: %+v", in.Tool, awaitResp)
		}
		return *awaitResp.Items[0].Job
	}

	// 1. Run job -> final / succeeded, report accepted.
	runID := st.ID(1)
	runJob := submitAndAwait(executorwire.Input{
		RequestID:      runID,
		SubmitNotAfter: time.Now().UTC().Add(time.Minute),
		Tool:           "run",
		Server:         "srv",
		Command:        runCmd,
		Reason:         "Exercise real executor run job",
		MaxOutputBytes: 4096,
	})
	if runJob.ExecutionStatus != ap.JobFinal || runJob.Class != ap.ClassSucceeded {
		t.Fatalf("run job = %+v; want final/succeeded", runJob)
	}
	if len(runJob.Results) != 1 || string(runJob.Results[0].Stdout) != runStdout {
		t.Fatalf("run job results = %+v; want stdout %q", runJob.Results, runStdout)
	}
	waitSignerReportAccepted(t, mem, runID, ap.ClassSucceeded)

	// 2. The gate wants a lease for a read, and this signer is too old to give one:
	// nothing of the batch runs.
	batchID := st.ID(3)
	batchJob := submitAndAwait(executorwire.Input{
		RequestID:      batchID,
		SubmitNotAfter: time.Now().UTC().Add(time.Minute),
		Tool:           "run_batch",
		Server:         "srv",
		Commands:       []string{"df -h", "touch /tmp/not-after-the-read"},
		Reason:         "Exercise a read of the real executor",
		MaxOutputBytes: 4096,
	})
	if len(batchJob.Results) == 0 || !strings.Contains(batchJob.Results[0].Annotation, "the signer is too old to give one") {
		t.Errorf("batch job = %+v; want no lease for its read", batchJob)
	}
	waitSignerReportAccepted(t, mem, batchID, ap.ClassFailedNotStarted)

	// 3. Revoke job -> final / succeeded, AnnRevokeRegistryKept, servers.json untouched, report accepted.
	revokeID := st.ID(2)
	revokeJob := submitAndAwait(executorwire.Input{
		RequestID:      revokeID,
		SubmitNotAfter: time.Now().UTC().Add(time.Minute),
		Tool:           "revoke_server",
		Server:         "srv",
		Reason:         "Exercise real executor revoke_server job",
		MaxOutputBytes: 4096,
	})
	if revokeJob.ExecutionStatus != ap.JobFinal || revokeJob.Class != ap.ClassSucceeded {
		t.Fatalf("revoke job = %+v; want final/succeeded", revokeJob)
	}
	if len(revokeJob.Results) != 1 || revokeJob.Results[0].Annotation != jobplan.AnnRevokeRegistryKept {
		t.Fatalf("revoke job results = %+v; want annotation %q", revokeJob.Results, jobplan.AnnRevokeRegistryKept)
	}
	waitSignerReportAccepted(t, mem, revokeID, ap.ClassSucceeded)

	if !gotRun.Load() || !gotRevoke.Load() || sshSrv.execs.Load() != 3 {
		t.Fatalf("SSH executions: gotRun=%v gotRevoke=%v total=%d; want true/true/3", gotRun.Load(), gotRevoke.Load(), sshSrv.execs.Load())
	}

	serversAfter, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(serversBefore, serversAfter) {
		t.Fatalf("executor modified servers.json during revoke_server")
	}

	khPath := filepath.Join(rootDir, "known_hosts")
	khInfo, err := os.Stat(khPath)
	if err != nil {
		t.Fatalf("expected known_hosts after SSH contact: %v", err)
	}
	if perm := khInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("known_hosts mode = %#o; want 0600", perm)
	}
	khCB, err := knownhosts.New(khPath)
	if err != nil {
		t.Fatalf("knownhosts.New(%s): %v", khPath, err)
	}
	addr := net.JoinHostPort(sshSrv.host, strconv.Itoa(sshSrv.port))
	tcpAddr, _ := net.ResolveTCPAddr("tcp", addr)
	if err := khCB(addr, tcpAddr, sshSrv.hostKey); err != nil {
		t.Fatalf("known_hosts does not validate SSH server key: %v", err)
	}

	// Clean SIGTERM shutdown.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM sshgate-executor: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("sshgate-executor did not exit on SIGTERM; stderr:\n%s", stderr.String())
	}
	if waitErr != nil {
		t.Fatalf("sshgate-executor exited non-zero on SIGTERM: %v\nstderr:\n%s", waitErr, stderr.String())
	}
}

// TestMainRefusesInsecureSSHFiles verifies that sshgate-executor refuses to
// start if ssh/sshgate_ed25519 or known_hosts exists with mode looser than
// 0600 (e.g. 0644), and allows a stricter owner-only mode such as 0400.
func TestMainRefusesInsecureSSHFiles(t *testing.T) {
	t.Parallel()
	bin := buildExecutorBinary(t)

	for _, tc := range []struct {
		name      string
		keyMode   os.FileMode
		khMode    os.FileMode // 0 means do not create known_hosts
		wantToken string
	}{
		{name: "key_mode_0644", keyMode: 0o644, wantToken: "ssh key"},
		{name: "known_hosts_mode_0644", keyMode: 0o600, khMode: 0o644, wantToken: "known_hosts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := os.MkdirTemp("/tmp", "exec-perm-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(base) })

			runtimeDir := filepath.Join(base, "run")
			configHome := filepath.Join(base, "cfg")
			rootDir := filepath.Join(configHome, "sshgate")
			for _, d := range []string{runtimeDir, configHome, rootDir} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}

			writeTestEd25519Key(t, filepath.Join(rootDir, "ssh", "sshgate_ed25519"), tc.keyMode)
			if tc.khMode != 0 {
				khPath := filepath.Join(rootDir, "known_hosts")
				if err := os.WriteFile(khPath, []byte(""), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(khPath, tc.khMode); err != nil {
					t.Fatal(err)
				}
			}

			runCtx, runCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer runCancel()
			cmd := exec.CommandContext(runCtx, bin)
			cmd.Env = append(os.Environ(),
				"XDG_RUNTIME_DIR="+runtimeDir,
				"XDG_CONFIG_HOME="+configHome,
				"SSHGATE_SIGNER_SOCK="+filepath.Join(base, "unused.sock"),
			)
			out, err := cmd.CombinedOutput()
			if runCtx.Err() != nil {
				t.Fatalf("expected immediate startup refusal for %s, but binary stayed running until timeout; output=%q", tc.name, string(out))
			}
			if err == nil {
				t.Fatalf("expected startup refusal for %s, but binary exited 0", tc.name)
			}
			msg := string(out)
			if !strings.Contains(msg, "executor:") || !strings.Contains(msg, tc.wantToken) || !strings.Contains(msg, "0644") {
				t.Fatalf("unexpected diagnostic for %s: %q", tc.name, msg)
			}
			if _, statErr := os.Stat(filepath.Join(runtimeDir, "sshgate", "executor.sock")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("executor.sock should not be created when startup is refused (stat err=%v)", statErr)
			}
		})
	}

	t.Run("key_mode_0400_starts", func(t *testing.T) {
		base, err := os.MkdirTemp("/tmp", "exec-0400-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })

		runtimeDir := filepath.Join(base, "run")
		configHome := filepath.Join(base, "cfg")
		rootDir := filepath.Join(configHome, "sshgate")
		for _, d := range []string{runtimeDir, configHome, rootDir} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		writeTestEd25519Key(t, filepath.Join(rootDir, "ssh", "sshgate_ed25519"), 0o400)

		var stderr syncBuffer
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(),
			"XDG_RUNTIME_DIR="+runtimeDir,
			"XDG_CONFIG_HOME="+configHome,
			"SSHGATE_SIGNER_SOCK="+filepath.Join(base, "unused.sock"),
		)
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		var waitErr error
		go func() {
			waitErr = cmd.Wait()
			close(done)
		}()
		t.Cleanup(func() {
			select {
			case <-done:
			default:
				_ = cmd.Process.Kill()
				<-done
			}
		})

		waitExecutorReady(t, filepath.Join(runtimeDir, "sshgate", "executor.sock"), done, &stderr)
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("executor did not stop on SIGTERM; stderr:\n%s", stderr.String())
		}
		if waitErr != nil {
			t.Fatalf("executor exited non-zero on SIGTERM: %v\nstderr:\n%s", waitErr, stderr.String())
		}
	})
}

// TestConcurrentTwoProcessTOFUKnownHosts proves that two separate OS processes
// sharing one known_hosts file (as sshgate-mcp and sshgate-executor do) making
// simultaneous first-contact SSH dials to two new hosts leave a valid 0600
// known_hosts file that knownhosts.New parses and that holds both host keys.
func TestConcurrentTwoProcessTOFUKnownHosts(t *testing.T) {
	t.Parallel()
	if os.Getenv("EXECUTOR_TEST_TOFU_DIAL") == "1" {
		// Child process: signal ready via fd 3, wait for simultaneous release on fd 4,
		// then make first contact with the assigned SSH server via gatessh.Client.RunPhasedTo.
		readyPipe := os.NewFile(3, "ready")
		goPipe := os.NewFile(4, "go")
		_ = readyPipe.Close()
		_, _ = io.ReadAll(goPipe)
		_ = goPipe.Close()

		port, err := strconv.Atoi(os.Getenv("EXECUTOR_TEST_TOFU_PORT"))
		if err != nil {
			t.Fatalf("parse port: %v", err)
		}
		client := &gatessh.Client{
			KeyPath:        os.Getenv("EXECUTOR_TEST_TOFU_KEY"),
			KnownHostsPath: os.Getenv("EXECUTOR_TEST_TOFU_KH"),
			Timeout:        10 * time.Second,
		}
		var stdout, stderr bytes.Buffer
		exit, err := client.RunPhasedTo(context.Background(), os.Getenv("EXECUTOR_TEST_TOFU_HOST"), "deploy", port, "echo ok", nil, nil, &stdout, &stderr)
		if err != nil || exit != 0 {
			t.Fatalf("RunPhasedTo failed: exit=%d err=%v stdout=%q stderr=%q", exit, err, stdout.String(), stderr.String())
		}
		return
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "sshgate_ed25519")
	clientPub := writeTestEd25519Key(t, keyPath, 0o600)

	// Generate an unrelated key to confirm known_hosts rejects mismatched keys.
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSigner, err := ssh.NewSignerFromKey(wrongPriv)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := wrongSigner.PublicKey()

	const rounds = 5
	for round := range rounds {
		srvA := startTestSSHServer(t, clientPub, func(string) mainGateReply { return mainGateReply{stdout: []byte("A\n")} })
		srvB := startTestSSHServer(t, clientPub, func(string) mainGateReply { return mainGateReply{stdout: []byte("B\n")} })
		khPath := filepath.Join(dir, fmt.Sprintf("known_hosts_%d", round))

		goR, goW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer goW.Close()
		defer goR.Close()

		type childProc struct {
			cmd    *exec.Cmd
			readyR *os.File
			readyW *os.File
			out    syncBuffer
		}
		spawn := func(srv *testSSHServer) *childProc {
			readyR, readyW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentTwoProcessTOFUKnownHosts$", "-test.v")
			cmd.Env = append(os.Environ(),
				"EXECUTOR_TEST_TOFU_DIAL=1",
				"EXECUTOR_TEST_TOFU_KEY="+keyPath,
				"EXECUTOR_TEST_TOFU_KH="+khPath,
				"EXECUTOR_TEST_TOFU_HOST="+srv.host,
				"EXECUTOR_TEST_TOFU_PORT="+strconv.Itoa(srv.port),
			)
			cmd.ExtraFiles = []*os.File{readyW, goR}
			cp := &childProc{cmd: cmd, readyR: readyR, readyW: readyW}
			cmd.Stdout = &cp.out
			cmd.Stderr = &cp.out
			if err := cmd.Start(); err != nil {
				_ = readyR.Close()
				_ = readyW.Close()
				t.Fatalf("round %d start child: %v", round, err)
			}
			_ = readyW.Close()
			t.Cleanup(func() {
				_ = readyR.Close()
				if cmd.ProcessState == nil && cmd.Process != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			return cp
		}

		pA := spawn(srvA)
		pB := spawn(srvB)
		_ = goR.Close()

		// Wait for both processes to reach the barrier, then release simultaneously.
		_, _ = io.ReadAll(pA.readyR)
		_ = pA.readyR.Close()
		_, _ = io.ReadAll(pB.readyR)
		_ = pB.readyR.Close()
		_ = goW.Close()

		errA := pA.cmd.Wait()
		errB := pB.cmd.Wait()
		if errA != nil || errB != nil {
			t.Fatalf("round %d child failed: errA=%v outA=%s\nerrB=%v outB=%s", round, errA, pA.out.String(), errB, pB.out.String())
		}

		info, err := os.Stat(khPath)
		if err != nil {
			t.Fatalf("round %d stat known_hosts: %v", round, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("round %d known_hosts mode = %#o; want 0600", round, perm)
		}
		cb, err := knownhosts.New(khPath)
		if err != nil {
			raw, _ := os.ReadFile(khPath)
			t.Fatalf("round %d knownhosts.New failed: %v\nfile:\n%s", round, err, raw)
		}
		for _, srv := range []*testSSHServer{srvA, srvB} {
			addr := net.JoinHostPort(srv.host, strconv.Itoa(srv.port))
			tcpAddr, _ := net.ResolveTCPAddr("tcp", addr)
			if err := cb(addr, tcpAddr, srv.hostKey); err != nil {
				raw, _ := os.ReadFile(khPath)
				t.Fatalf("round %d known_hosts missing or invalid for %s: %v\nfile:\n%s", round, addr, err, raw)
			}
			if err := cb(addr, tcpAddr, wrongKey); err == nil {
				t.Fatalf("round %d known_hosts accepted wrong key for %s", round, addr)
			}
		}
	}
}
