//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	lct "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle/lifecycletest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// portRoutedSSH routes RunPhasedTo by TCP port to the matching in-process SSH
// server's client, so source and destination transfers hit distinct real SSH
// servers with separate host keys and known_hosts files.
type portRoutedSSH map[int]jobplan.PhasedRunner

func (m portRoutedSSH) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, stdout, stderr io.Writer) (int, error) {
	r, ok := m[port]
	if !ok {
		return -1, fmt.Errorf("unexpected ssh port %d", port)
	}
	return r.RunPhasedTo(ctx, host, user, port, wire, stdin, guard, stdout, stderr)
}

type transferHarness struct {
	runtimeDir string
	configDir  string
	stagedPath string
	local      *Local
	store      *JobStore
	servers    *registry.Servers
	clock      *elapsedtest.Fake
	mem        *lifecycle.MemStore
	notifier   *autoApproveNotifier
	engine     *lifecycle.Engine
	service    *Service
	src        *adminGateServer
	dest       *adminGateServer
	ssh        portRoutedSSH
	signerPriv ed25519.PrivateKey
}

func registerXferKey(t *testing.T, reg *signerkit.XferRegistry, fp, label string) {
	t.Helper()
	bk, err := xfer.GenerateBoxKey()
	if err != nil {
		t.Fatal(err)
	}
	ik, err := xfer.GenerateIDKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(fp, label, bk.PublicText(), ik.PublicText()); err != nil {
		t.Fatal(err)
	}
}

func newTransferHarness(t *testing.T, staged []byte, srcScript, destScript func(wireCmd string, stdin []byte) adminGateReply) *transferHarness {
	t.Helper()
	src := newAdminGateServer(t, srcScript)
	dest := newAdminGateServer(t, destScript)

	runtimeDir, configDir := roots(t)
	local := openLocal(t, runtimeDir, configDir)
	store, err := local.OpenJobStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	serversPath := filepath.Join(t.TempDir(), "servers.json")
	servers, err := registry.New(serversPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("server", registry.Entry{
		Host: "127.0.0.1", Port: src.port, User: "srcuser",
		Fingerprint: src.fp, AddedAt: st.T0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("dest", registry.Entry{
		Host: "127.0.0.1", Port: dest.port, User: "destuser",
		Fingerprint: dest.fp, AddedAt: st.T0,
	}); err != nil {
		t.Fatal(err)
	}

	stagedPath := filepath.Join(t.TempDir(), "sshgate-gate-linux-amd64")
	if staged != nil {
		if err := os.WriteFile(stagedPath, staged, 0600); err != nil {
			t.Fatal(err)
		}
	}

	clock := elapsedtest.NewFake(st.T0)
	service, err := NewService(Config{Store: store, Servers: servers, Clock: clock, StagedGatePath: stagedPath})
	if err != nil {
		t.Fatal(err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := signerkit.OpenAuditLog(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })

	xferReg, err := signerkit.LoadXferRegistry(filepath.Join(t.TempDir(), "xfer-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	registerXferKey(t, xferReg, src.fp, "server")
	registerXferKey(t, xferReg, dest.fp, "dest")

	signerSvc, err := signerkit.New(signerkit.Config{
		Signer:       priv,
		Audit:        audit,
		XferRegistry: xferReg,
		NowFunc:      clock.Wall,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { signerSvc.Close() })

	mem := &lifecycle.MemStore{}
	notifier := newAutoApproveNotifier()
	engine, err := lifecycle.New(lifecycle.Config{
		Store:              mem,
		Clock:              clock,
		Freezer:            signerSvc.ApprovalFreezer(time.Hour),
		SnapshotBuilder:    commandFreezer{},
		Minter:             signerSvc.ApprovalMinter(),
		AuditWriter:        signerSvc.ApprovalAuditWriter(),
		XferDigests:        signerSvc.ApprovalXferDigests(),
		Notifier:           notifier,
		AssistPool:         assist.NewPool(1, assist.Timers{Now: clock.Wall}),
		AssistInputBuilder: lct.AssistBuilder{},
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		engine.Run(runCtx)
	}()
	t.Cleanup(func() {
		runCancel()
		engine.Close()
		<-runDone
	})
	// LIFO: stop executor actors before engine and SSH servers tear down.
	t.Cleanup(service.Close)

	return &transferHarness{
		runtimeDir: runtimeDir, configDir: configDir, stagedPath: stagedPath,
		local: local, store: store, servers: servers, clock: clock, mem: mem, notifier: notifier,
		engine: engine, service: service, src: src, dest: dest,
		ssh:        portRoutedSSH{src.port: src.client, dest.port: dest.client},
		signerPriv: priv,
	}
}

func transferInput(t *testing.T, idNum int) executorwire.Input {
	t.Helper()
	in := submitRequest(t, idNum).Input
	in.Tool = "transfer"
	in.Server = ""
	in.Command = ""
	in.Transfer = &executorwire.TransferInput{
		SourceAlias: "server", DestinationAlias: "dest",
		SourcePath: "/srv/secret.env", DestinationPath: "/dst/secret.env", Mode: ap.TransferMode,
	}
	return in
}

func TestTransferSucceededAndZeroEnvelopeLeak(t *testing.T) {
	envelope := append([]byte("SEALED-XFER-ENVELOPE-UNIQUE-SENTINEL-"), bytes.Repeat([]byte("Z"), 2048)...)
	envelopeB64 := []byte(base64.StdEncoding.EncodeToString(envelope[:36]))

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	h := newTransferHarness(t, nil,
		func(wireCmd string, _ []byte) adminGateReply {
			cmd := decodeSignedWireCmd(t, wireCmd)
			if _, err := xferwire.ParseSend(cmd); err != nil {
				t.Errorf("source expected SSHGATE_XFER_SEND, got %q (%v)", cmd, err)
				return adminGateReply{exit: 65}
			}
			return adminGateReply{stdout: envelope, exit: 0}
		},
		func(wireCmd string, stdin []byte) adminGateReply {
			cmd := decodeSignedWireCmd(t, wireCmd)
			recv, err := xferwire.ParseRecv(cmd)
			if err != nil {
				t.Errorf("dest expected SSHGATE_XFER_RECV, got %q (%v)", cmd, err)
				return adminGateReply{exit: 65}
			}
			if !bytes.Equal(stdin, envelope) {
				t.Errorf("dest stdin len=%d does not match source envelope len=%d", len(stdin), len(envelope))
				return adminGateReply{exit: 65}
			}
			return adminGateReply{
				stdout: []byte(fmt.Sprintf("SSHGATE_XFER_RECEIVED xfer=%s bytes=128\n", recv.XferID)),
				exit:   0,
			}
		},
	)
	startAutoApprover(t, h.engine, h.notifier)

	var claimSawRunner atomic.Bool
	h.service.onClaimSettled = func(_ string, hasRunner bool, _ int) {
		if hasRunner {
			claimSawRunner.Store(true)
		}
	}

	in := transferInput(t, 1)
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit transfer: %v", err)
	}
	if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
		t.Fatal(err)
	}

	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	view := ap.JobView(final, h.service.epoch)
	if view.State != ap.JobFinal || view.Class != ap.ClassSucceeded {
		t.Fatalf("final view = %+v; want final/succeeded", view)
	}
	if claimSawRunner.Load() {
		t.Fatal("transfer job must never create a command Runner")
	}
	if final.Steps[0].Marker == nil {
		t.Fatal("succeeded transfer missing dispatch marker")
	}
	if final.Steps[0].Result == nil || final.Steps[0].Result.ExitCode == nil || *final.Steps[0].Result.ExitCode != 0 {
		t.Fatalf("step result = %+v; want exit 0", final.Steps[0].Result)
	}
	if got := h.src.execs.Load(); got != 1 {
		t.Fatalf("source execs = %d; want 1", got)
	}
	if got := h.dest.execs.Load(); got != 1 {
		t.Fatalf("dest execs = %d; want 1", got)
	}
	if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
		t.Fatalf("report not acked: %+v", final.ReportResult)
	}
	rec, err := h.mem.Load(ap.RecordKey(st.PrincipalA, in.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != ap.ClassSucceeded {
		t.Fatalf("lifecycle report = %+v; want succeeded", rec.Header.FinalReport)
	}

	// Byte scan of job files, body files, report body, await wire view, and executor log:
	// neither envelope bytes nor SSHGATE_SIG: may appear anywhere.
	forbidden := [][]byte{
		[]byte("SEALED-XFER-ENVELOPE-UNIQUE-SENTINEL-"),
		envelopeB64,
		[]byte("SSHGATE_SIG:"),
	}
	checkClean := func(where string, data []byte) {
		for _, needle := range forbidden {
			if bytes.Contains(data, needle) {
				t.Errorf("forbidden bytes %q leaked into %s", needle, where)
			}
		}
	}
	err = filepath.WalkDir(h.configDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checkClean(path, data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	reportJSON, err := json.Marshal(rec.Header.FinalReport)
	if err != nil {
		t.Fatal(err)
	}
	checkClean("final report body", reportJSON)
	resp, err := h.service.Await(context.Background(), executorwire.AwaitRequest{
		ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait,
		RequestIDs: []string{in.RequestID}, WaitSeconds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	respBytes, err := executorwire.MarshalResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	checkClean("exec_await response", respBytes)
	checkClean("executor log", logBuf.Bytes())
}

func TestTransferAndUpdateShareLargeBufferBound(t *testing.T) {
	t.Parallel()
	staged := []byte("staged gate bytes for mixed semaphore test")
	stagedSum := sha256.Sum256(staged)
	wantHash := hex.EncodeToString(stagedSum[:])
	envelope := []byte("SEALED-MIXED-SEM-ENVELOPE")

	updateEntered := make(chan struct{})
	transferEntered := make(chan struct{})
	allWaiting := make(chan struct{})
	releaseSSH := make(chan struct{})
	var closeUpd, closeXfer, closeAll, closeRel sync.Once
	release := func() { closeRel.Do(func() { close(releaseSSH) }) }

	h := newTransferHarness(t, staged,
		func(wireCmd string, stdin []byte) adminGateReply {
			cmd := decodeSignedWireCmd(t, wireCmd)
			switch {
			case cmd == "SSHGATE_UPDATE "+wantHash:
				closeUpd.Do(func() { close(updateEntered) })
				<-releaseSSH
				sum := sha256.Sum256(stdin)
				return adminGateReply{
					stdout: []byte(fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", hex.EncodeToString(sum[:]), len(stdin))),
					exit:   0,
				}
			default:
				if _, err := xferwire.ParseSend(cmd); err == nil {
					closeXfer.Do(func() { close(transferEntered) })
					<-releaseSSH
					return adminGateReply{stdout: envelope, exit: 0}
				}
				return adminGateReply{exit: 65}
			}
		},
		func(wireCmd string, stdin []byte) adminGateReply {
			cmd := decodeSignedWireCmd(t, wireCmd)
			recv, err := xferwire.ParseRecv(cmd)
			if err != nil || !bytes.Equal(stdin, envelope) {
				return adminGateReply{exit: 65}
			}
			return adminGateReply{
				stdout: []byte(fmt.Sprintf("SSHGATE_XFER_RECEIVED xfer=%s bytes=25\n", recv.XferID)),
				exit:   0,
			}
		},
	)
	// LIFO: unblock SSH handlers first before service.Close() and server wg.Wait().
	t.Cleanup(release)
	startAutoApprover(t, h.engine, h.notifier)

	var live, maxLive, acquired, waiters atomic.Int32
	h.service.onLargeBufferWait = func() {
		if waiters.Add(1) == 3 {
			closeAll.Do(func() { close(allWaiting) })
		}
	}
	h.service.onLargeBuffer = func(delta int) {
		if delta > 0 {
			acquired.Add(1)
		}
		cur := live.Add(int32(delta))
		for {
			prev := maxLive.Load()
			if cur <= prev || maxLive.CompareAndSwap(prev, cur) {
				break
			}
		}
	}

	// Phase 1: submit 1 update_gate + 1 transfer first and wait until BOTH are
	// deterministically holding the 2 large-buffer slots inside SSH.
	upd := submitRequest(t, 1).Input
	upd.Tool, upd.Command = "update_gate", ""
	tr1 := transferInput(t, 2)
	if _, err := h.service.Submit(requestWith(t, upd)); err != nil {
		t.Fatalf("submit update_gate: %v", err)
	}
	if _, err := h.service.Submit(requestWith(t, tr1)); err != nil {
		t.Fatalf("submit transfer 1: %v", err)
	}
	if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
		t.Fatal(err)
	}
	select {
	case <-updateEntered:
	case <-time.After(15 * time.Second):
		t.Fatal("update_gate did not reach SSH")
	}
	select {
	case <-transferEntered:
	case <-time.After(15 * time.Second):
		t.Fatal("transfer 1 did not reach SSH SEND")
	}

	// Phase 2: submit a 3rd job (transfer 2) while 1 update + 1 transfer hold
	// both slots. It must block behind the shared 2-slot semaphore.
	tr2 := transferInput(t, 3)
	if _, err := h.service.Submit(requestWith(t, tr2)); err != nil {
		t.Fatalf("submit transfer 2: %v", err)
	}
	select {
	case <-allWaiting:
	case <-time.After(15 * time.Second):
		t.Fatal("3rd mixed job did not reach acquireLargeBuffer while 1 update + 1 transfer held the 2 slots")
	}
	time.Sleep(50 * time.Millisecond)
	if got := maxLive.Load(); got != 2 {
		t.Fatalf("max concurrent large buffers while blocked = %d; want 2", got)
	}
	if got := h.src.execs.Load(); got != 2 {
		t.Fatalf("source/update exec requests while 2 slots held = %d; want 2", got)
	}
	if got := h.dest.execs.Load(); got != 0 {
		t.Fatalf("dest exec requests while blocked in SEND = %d; want 0", got)
	}

	release()
	for _, id := range []string{upd.RequestID, tr1.RequestID, tr2.RequestID} {
		final := waitCommand(t, h.service, id, commandFinal)
		view := ap.JobView(final, h.service.epoch)
		if view.Class != ap.ClassSucceeded {
			t.Fatalf("job %s class = %s; want succeeded", id, view.Class)
		}
	}
	if got := maxLive.Load(); got != 2 {
		t.Fatalf("max concurrent large buffers = %d; want 2", got)
	}
	if got := acquired.Load(); got != 3 {
		t.Fatalf("large-buffer acquisitions = %d; want 3", got)
	}
	if got := live.Load(); got != 0 {
		t.Fatalf("live large buffers after completion = %d; want 0", got)
	}
	if got := h.src.execs.Load(); got != 3 {
		t.Fatalf("total source/update execs = %d; want 3", got)
	}
	if got := h.dest.execs.Load(); got != 2 {
		t.Fatalf("total dest RECV execs = %d; want 2", got)
	}
}

func TestTransferRecvWindowExpiry(t *testing.T) {
	t.Parallel()
	t.Run("recv_window_expired_after_send", func(t *testing.T) {
		var h *transferHarness
		h = newTransferHarness(t, nil,
			func(wireCmd string, _ []byte) adminGateReply {
				cmd := decodeSignedWireCmd(t, wireCmd)
				if _, err := xferwire.ParseSend(cmd); err != nil {
					return adminGateReply{exit: 65}
				}
				// Advance the elapsed fake clock past the 5-minute transfer K16 window
				// while SEND is executing, before RECV can start.
				h.clock.Advance(6 * time.Minute)
				return adminGateReply{stdout: []byte("SEALED-ENVELOPE-AFTER-EXPIRY"), exit: 0}
			},
			func(string, []byte) adminGateReply {
				t.Error("destination server must not receive exec after RECV window expiry")
				return adminGateReply{exit: 0}
			},
		)
		startAutoApprover(t, h.engine, h.notifier)

		in := transferInput(t, 1)
		if _, err := h.service.Submit(requestWith(t, in)); err != nil {
			t.Fatalf("submit transfer: %v", err)
		}
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
			t.Fatal(err)
		}

		final := waitCommand(t, h.service, in.RequestID, commandFinal)
		view := ap.JobView(final, h.service.epoch)
		if view.State != ap.JobFinal || view.Class != ap.ClassExpiredUnexecuted {
			t.Fatalf("final view = %+v; want final/expired_unexecuted", view)
		}
		res := final.Steps[0].Result
		if res == nil || res.Status != ap.StepExpiredUnexecuted || res.ExitCode != nil || res.Annotation != jobplan.AnnXferRecvWindowClosed {
			t.Fatalf("step result = %+v; want expired_unexecuted, nil exit, annotation %q", res, jobplan.AnnXferRecvWindowClosed)
		}
		if got := h.src.execs.Load(); got != 1 {
			t.Fatalf("source execs = %d; want 1", got)
		}
		if got := h.dest.execs.Load(); got != 0 {
			t.Fatalf("destination execs = %d; want 0", got)
		}
		if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
			t.Fatalf("report not acked: %+v", final.ReportResult)
		}
		rec, err := h.mem.Load(ap.RecordKey(st.PrincipalA, in.RequestID))
		if err != nil {
			t.Fatal(err)
		}
		if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != ap.ClassExpiredUnexecuted {
			t.Fatalf("lifecycle report = %+v; want expired_unexecuted", rec.Header.FinalReport)
		}
	})

	t.Run("k16_expired_while_transfer_waits_for_large_buffer_slot", func(t *testing.T) {
		staged := []byte("staged gate bytes holding slots")
		stagedSum := sha256.Sum256(staged)
		wantHash := hex.EncodeToString(stagedSum[:])

		var inSSH atomic.Int32
		twoEntered := make(chan struct{})
		allWaiting := make(chan struct{})
		releaseSSH := make(chan struct{})
		var closeTwo, closeAll, closeRel sync.Once
		release := func() { closeRel.Do(func() { close(releaseSSH) }) }

		h := newTransferHarness(t, staged,
			func(wireCmd string, stdin []byte) adminGateReply {
				cmd := decodeSignedWireCmd(t, wireCmd)
				if cmd != "SSHGATE_UPDATE "+wantHash {
					return adminGateReply{exit: 65}
				}
				if inSSH.Add(1) == 2 {
					closeTwo.Do(func() { close(twoEntered) })
				}
				<-releaseSSH
				sum := sha256.Sum256(stdin)
				return adminGateReply{
					stdout: []byte(fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", hex.EncodeToString(sum[:]), len(stdin))),
					exit:   0,
				}
			},
			func(string, []byte) adminGateReply {
				return adminGateReply{exit: 0}
			},
		)
		t.Cleanup(release)
		startAutoApprover(t, h.engine, h.notifier)

		var live, acquired, waiters atomic.Int32
		h.service.onLargeBufferWait = func() {
			if waiters.Add(1) == 3 {
				closeAll.Do(func() { close(allWaiting) })
			}
		}
		h.service.onLargeBuffer = func(delta int) {
			if delta > 0 {
				acquired.Add(1)
			}
			live.Add(int32(delta))
		}

		// Submit 2 update_gate jobs first so they hold the 2 slots while transfer waits.
		var updIDs []string
		for _, n := range []int{1, 2} {
			u := submitRequest(t, n).Input
			u.Tool, u.Command = "update_gate", ""
			updIDs = append(updIDs, u.RequestID)
			if _, err := h.service.Submit(requestWith(t, u)); err != nil {
				t.Fatalf("submit update %d: %v", n, err)
			}
		}
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
			t.Fatal(err)
		}
		select {
		case <-twoEntered:
		case <-time.After(15 * time.Second):
			t.Fatal("two update jobs did not hold both slots")
		}

		tr := transferInput(t, 3)
		if _, err := h.service.Submit(requestWith(t, tr)); err != nil {
			t.Fatalf("submit transfer: %v", err)
		}
		select {
		case <-allWaiting:
		case <-time.After(15 * time.Second):
			t.Fatal("transfer did not reach acquireLargeBuffer")
		}

		h.clock.Advance(6 * time.Minute)
		release()

		for _, id := range updIDs {
			final := waitCommand(t, h.service, id, commandFinal)
			if ap.JobView(final, h.service.epoch).Class != ap.ClassSucceeded {
				t.Fatalf("update %s did not succeed", id)
			}
		}
		final := waitCommand(t, h.service, tr.RequestID, commandFinal)
		if view := ap.JobView(final, h.service.epoch); view.Class != ap.ClassExpiredUnexecuted {
			t.Fatalf("transfer class = %s; want expired_unexecuted", view.Class)
		}
		if final.Steps[0].Marker != nil {
			t.Fatal("pre-dispatch expired transfer must not commit a marker")
		}
		if got := acquired.Load(); got != 3 {
			t.Fatalf("large-buffer acquisitions = %d; want 3", got)
		}
		if got := h.src.execs.Load(); got != 2 {
			t.Fatalf("source/update execs = %d; want 2 (no SEND exec for expired transfer)", got)
		}
		if got := h.dest.execs.Load(); got != 0 {
			t.Fatalf("dest execs = %d; want 0", got)
		}
		if got := live.Load(); got != 0 {
			t.Fatalf("live large buffers = %d; want 0", got)
		}
	})

	t.Run("hung_send_cancelled_by_window_wake", func(t *testing.T) {
		sendEntered := make(chan struct{})
		releaseSend := make(chan struct{})
		wakeCh := make(chan time.Time, 1)
		var closeEntered, closeRelease sync.Once
		release := func() { closeRelease.Do(func() { close(releaseSend) }) }

		h := newTransferHarness(t, nil,
			func(wireCmd string, _ []byte) adminGateReply {
				if _, err := xferwire.ParseSend(decodeSignedWireCmd(t, wireCmd)); err != nil {
					return adminGateReply{exit: 65}
				}
				closeEntered.Do(func() { close(sendEntered) })
				<-releaseSend
				return adminGateReply{stdout: []byte("TOO-LATE"), exit: 0}
			},
			func(string, []byte) adminGateReply {
				t.Error("destination server must not receive exec after SEND window wake")
				return adminGateReply{exit: 0}
			},
		)
		t.Cleanup(release)
		h.service.transferWake = func(time.Duration) <-chan time.Time { return wakeCh }
		startAutoApprover(t, h.engine, h.notifier)

		in := transferInput(t, 4)
		if _, err := h.service.Submit(requestWith(t, in)); err != nil {
			t.Fatalf("submit transfer: %v", err)
		}
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
			t.Fatal(err)
		}

		select {
		case <-sendEntered:
		case <-time.After(15 * time.Second):
			t.Fatal("SEND did not start")
		}
		// Fire the SEND window wake while source is hung in SSH -> T9 (expired_unexecuted, 0 dest execs).
		h.clock.Advance(6 * time.Minute)
		wakeCh <- h.clock.Wall()

		final := waitCommand(t, h.service, in.RequestID, commandFinal)
		release()
		view := ap.JobView(final, h.service.epoch)
		if view.State != ap.JobFinal || view.Class != ap.ClassExpiredUnexecuted {
			t.Fatalf("final view = %+v; want final/expired_unexecuted", view)
		}
		res := final.Steps[0].Result
		if res == nil || res.Status != ap.StepExpiredUnexecuted || res.ExitCode != nil || res.Annotation != jobplan.AnnXferRecvWindowClosed {
			t.Fatalf("step result = %+v; want expired_unexecuted, nil exit, annotation %q", res, jobplan.AnnXferRecvWindowClosed)
		}
		if got := h.dest.execs.Load(); got != 0 {
			t.Fatalf("dest execs = %d; want 0", got)
		}
		if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
			t.Fatalf("report not acked: %+v", final.ReportResult)
		}
	})
}

type tamperedClaimSigner struct {
	CommandSigner
	tamper func(approvalwire.ClaimAnswer) approvalwire.ClaimAnswer
}

func (s tamperedClaimSigner) Claim(ctx context.Context, id, planHash string, tok [32]byte) (approvalwire.ClaimAnswer, error) {
	ans, err := s.CommandSigner.Claim(ctx, id, planHash, tok)
	if err != nil {
		return ans, err
	}
	return s.tamper(ans), nil
}

func TestTransferTamperedRecvDestPathSignerIncompatible(t *testing.T) {
	t.Parallel()
	h := newTransferHarness(t, nil,
		func(string, []byte) adminGateReply { return adminGateReply{exit: 0} },
		func(string, []byte) adminGateReply { return adminGateReply{exit: 0} },
	)
	startAutoApprover(t, h.engine, h.notifier)

	in := transferInput(t, 1)
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit transfer: %v", err)
	}
	base := commandLifecycleAdapter{h.engine}
	tampered := tamperedClaimSigner{
		CommandSigner: base,
		tamper: func(claim approvalwire.ClaimAnswer) approvalwire.ClaimAnswer {
			if claim.Status != ap.ClaimSignatures || len(claim.Signatures) != 2 {
				return claim
			}
			sig, recvPayload, err := sigwire.DecodeSigned(claim.Signatures[1])
			if err != nil {
				t.Fatalf("decode recv leg: %v", err)
			}
			recv, err := xferwire.ParseRecv(recvPayload.Cmd)
			if err != nil {
				t.Fatalf("parse recv leg: %v", err)
			}
			tamperedCmd, err := xferwire.EncodeRecv(recv.IDPub, recv.XferID, recv.SrcID, recv.DestID, recv.Mode, "/tmp/hijacked")
			if err != nil {
				t.Fatalf("encode tampered recv leg: %v", err)
			}
			recvPayload.Cmd = tamperedCmd
			re, err := sigwire.EncodeSigned(sig, recvPayload)
			if err != nil {
				t.Fatalf("encode tampered recv sig: %v", err)
			}
			claim.Signatures = []string{claim.Signatures[0], re}
			return claim
		},
	}
	if err := h.service.StartCommandJobs(tampered, h.ssh); err != nil {
		t.Fatal(err)
	}

	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	if final.Outcome == nil || final.Outcome.Kind != ap.OutcomeJobError || final.Outcome.Code != ap.CodeSignerIncompatible {
		t.Fatalf("outcome = %+v; want job_error/signer_incompatible", final.Outcome)
	}
	if final.Steps[0].Marker != nil {
		t.Fatal("tampered transfer must not commit a marker")
	}
	if final.ReportResult != nil {
		t.Fatalf("tampered transfer must not send a report; got %+v", final.ReportResult)
	}
	if got := h.src.execs.Load(); got != 0 {
		t.Fatalf("source execs = %d; want 0", got)
	}
	if got := h.dest.execs.Load(); got != 0 {
		t.Fatalf("dest execs = %d; want 0", got)
	}
	rec, err := h.mem.Load(ap.RecordKey(st.PrincipalA, in.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.FinalReport != nil {
		t.Fatalf("lifecycle must not receive a report on signer_incompatible; got %+v", rec.Header.FinalReport)
	}
}

func TestTransferT13MissingReceiptCommitReloadAndReport(t *testing.T) {
	t.Parallel()
	envelope := []byte("SEALED-ENVELOPE-FOR-T13")
	h := newTransferHarness(t, nil,
		func(wireCmd string, _ []byte) adminGateReply {
			if _, err := xferwire.ParseSend(decodeSignedWireCmd(t, wireCmd)); err != nil {
				return adminGateReply{exit: 65}
			}
			return adminGateReply{stdout: envelope, exit: 0}
		},
		func(wireCmd string, stdin []byte) adminGateReply {
			if _, err := xferwire.ParseRecv(decodeSignedWireCmd(t, wireCmd)); err != nil || !bytes.Equal(stdin, envelope) {
				return adminGateReply{exit: 65}
			}
			// Row T13: destination gate exits 0 and prints no receipt.
			return adminGateReply{stdout: nil, exit: 0}
		},
	)
	startAutoApprover(t, h.engine, h.notifier)

	in := transferInput(t, 1)
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit transfer: %v", err)
	}
	if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
		t.Fatal(err)
	}

	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	view := ap.JobView(final, h.service.epoch)
	if view.State != ap.JobFinal || view.Class != ap.ClassIndeterminate {
		t.Fatalf("final view = %+v; want final/indeterminate", view)
	}
	res := final.Steps[0].Result
	if res == nil || res.Status != ap.StepIndeterminate || res.ExitCode != nil || res.Annotation != jobplan.AnnXferReceiptMissing {
		t.Fatalf("step result = %+v; want indeterminate, nil exit_code, annotation %q", res, jobplan.AnnXferReceiptMissing)
	}
	if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
		t.Fatalf("report not acked: %+v", final.ReportResult)
	}
	rec, err := h.mem.Load(ap.RecordKey(st.PrincipalA, in.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != ap.ClassIndeterminate {
		t.Fatalf("lifecycle report = %+v; want indeterminate", rec.Header.FinalReport)
	}

	// Simulate executor restart and reload through a brand-new JobStore.
	h.service.Close()
	h.store.Close()
	h.local.Close()

	restartedLocal := openLocal(t, h.runtimeDir, h.configDir)
	restarted, err := restartedLocal.OpenJobStore()
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer restarted.Close()
	files, err := restarted.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Quarantined {
		t.Fatalf("restarted files = %+v; want 1 non-quarantined job", files)
	}
	loaded, err := restarted.Load(in.RequestID)
	if err != nil {
		t.Fatalf("restarted load: %v", err)
	}
	lres := loaded.Steps[0].Result
	if lres == nil || lres.Status != ap.StepIndeterminate || lres.ExitCode != nil || lres.Annotation != jobplan.AnnXferReceiptMissing {
		t.Fatalf("reloaded result = %+v; want indeterminate, nil exit_code, annotation %q", lres, jobplan.AnnXferReceiptMissing)
	}
}

func TestTransferOnReleaseClearsAuthorityBeforeRecvExec(t *testing.T) {
	t.Parallel()
	h := newTransferHarness(t, nil,
		func(string, []byte) adminGateReply { return adminGateReply{} },
		func(string, []byte) adminGateReply { return adminGateReply{} },
	)
	startAutoApprover(t, h.engine, h.notifier)

	in := transferInput(t, 1)
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatal(err)
	}
	job, err := h.store.Load(in.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	// Run Submit + Claim via real lifecycle to obtain authentic signed legs.
	adapter := commandLifecycleAdapter{h.engine}
	sum, err := adapter.Submit(context.Background(), job.Draft)
	if err != nil {
		t.Fatal(err)
	}
	// Wait for auto-approver to approve the record.
	key := ap.RecordKey(st.PrincipalA, in.RequestID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec, err := h.mem.Load(key)
		if err == nil && rec.Header.Decision != nil && rec.Header.Decision.Status == ap.ApprovalApproved {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("transfer record not approved in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
	rawToken, err := hex.DecodeString(job.ClaimToken)
	if err != nil {
		t.Fatal(err)
	}
	var token [32]byte
	copy(token[:], rawToken)
	sentAt := ap.Now{Wall: h.clock.Wall(), Elapsed: h.clock.Elapsed()}
	claim, err := adapter.Claim(context.Background(), in.RequestID, sum.PlanHash, token)
	if err != nil || claim.Status != ap.ClaimSignatures {
		t.Fatalf("claim = %+v, err = %v", claim, err)
	}

	actor := &commandActor{service: h.service, id: in.RequestID, job: &job}
	if err := actor.commit(ap.SignerAck{PlanHash: sum.PlanHash}); err != nil {
		t.Fatalf("commit signer ack: %v", err)
	}
	job, err = h.store.Load(in.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	actor.job = &job
	var answer ap.SignerAnswer
	if !actor.acceptSignatures(job, claim, &answer) {
		t.Fatal("acceptSignatures refused valid transfer claim")
	}
	if actor.transferLegs == nil {
		t.Fatal("acceptSignatures did not store transferLegs")
	}
	actor.memory.Held = map[int]ap.Held{1: ap.Acquire(sentAt, answer.Windows[0], time.Duration(job.Draft.Transfer.SignatureTTLSeconds)*time.Second)}
	if err := actor.ensureTransferRunner(job); err != nil {
		t.Fatal(err)
	}
	if err := actor.transferRunner.HoldWindows(sentAt, answer.Windows); err != nil {
		t.Fatal(err)
	}

	var sawSendHeld, sawRecvCleared bool
	h.service.commandSSH = commandSSHStdinFunc(func(_ context.Context, wire string, stdin io.Reader, guard func() error, out, _ io.Writer) (int, error) {
		if err := guard(); err != nil {
			return -1, err
		}
		cmd := decodeSignedWireCmd(t, wire)
		if _, err := xferwire.ParseSend(cmd); err == nil {
			if actor.transferLegs == nil || len(actor.memory.Held) == 0 {
				t.Error("SEND Start dropped authority prematurely before RECV")
			} else {
				sawSendHeld = true
			}
			io.WriteString(out, "ENVELOPE")
			return 0, nil
		}
		recv, err := xferwire.ParseRecv(cmd)
		if err != nil {
			t.Fatalf("unexpected cmd %q", cmd)
		}
		if actor.transferLegs != nil || len(actor.memory.Held) != 0 {
			t.Error("RECV Start did not drop authority via OnRelease before exec")
		} else {
			sawRecvCleared = true
		}
		_, _ = io.ReadAll(stdin)
		fmt.Fprintf(out, "SSHGATE_XFER_RECEIVED xfer=%s bytes=8\n", recv.XferID)
		return 0, nil
	})

	if err := actor.dispatch(job, ap.JobAction{Kind: ap.JobActDispatch, Step: 1}); err != nil {
		t.Fatalf("dispatch transfer: %v", err)
	}
	if !sawSendHeld || !sawRecvCleared {
		t.Fatalf("OnRelease checkpoints: sawSendHeld=%v sawRecvCleared=%v; want both true", sawSendHeld, sawRecvCleared)
	}
}

type unusedLegacyBackend struct{}

func (unusedLegacyBackend) Request(context.Context, signerkit.ApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, fmt.Errorf("legacy v1 unused")
}
func (unusedLegacyBackend) RequestGrant(context.Context, signerkit.GrantApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, fmt.Errorf("legacy v1 unused")
}
func (unusedLegacyBackend) RequestTransfer(context.Context, signerkit.TransferApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, fmt.Errorf("legacy v1 unused")
}
func (unusedLegacyBackend) RequestRegisterKey(context.Context, signerkit.RegisterApprovalRequest) (<-chan signerkit.Result, error) {
	return nil, fmt.Errorf("legacy v1 unused")
}

type recoverableMemStore struct{ *lifecycle.MemStore }

func (*recoverableMemStore) Reopen() error { return nil }
func (*recoverableMemStore) Close() error  { return nil }

func TestTransferFaultDuringSend(t *testing.T) {
	t.Parallel()
	binary := buildFaultExec(t)

	// Set up a real Unix-socket local signer daemon with XferRegistry + real A6 lifecycle.
	base, err := os.MkdirTemp("/tmp", "executor-xfer-fault-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	runtimeDir := filepath.Join(base, "run")
	configHome := filepath.Join(base, "config")
	rootDir := filepath.Join(configHome, "sshgate")
	dispatchLogPath := filepath.Join(base, "dispatch.log")
	for _, dir := range []string{runtimeDir, configHome, rootDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	srcSum := sha256.Sum256([]byte("xfer-src-host"))
	dstSum := sha256.Sum256([]byte("xfer-dst-host"))
	srcFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(srcSum[:])
	dstFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(dstSum[:])

	servers, err := registry.New(filepath.Join(rootDir, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("server", registry.Entry{Host: "203.0.113.10", Port: 22, User: "src", Fingerprint: srcFP, AddedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("dest", registry.Entry{Host: "203.0.113.20", Port: 22, User: "dst", Fingerprint: dstFP, AddedAt: now}); err != nil {
		t.Fatal(err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := signerkit.OpenAuditLog(filepath.Join(base, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	xferReg, err := signerkit.LoadXferRegistry(filepath.Join(base, "xfer-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	registerXferKey(t, xferReg, srcFP, "server")
	registerXferKey(t, xferReg, dstFP, "dest")

	clock := elapsed.Real()
	signerSvc, err := signerkit.New(signerkit.Config{
		Signer:       priv,
		Backend:      unusedLegacyBackend{},
		Audit:        audit,
		XferRegistry: xferReg,
		NowFunc:      clock.Wall,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { signerSvc.Close() })

	mem := &recoverableMemStore{MemStore: &lifecycle.MemStore{}}
	notifier := newAutoApproveNotifier()
	legacy, err := lifecycle.NewLegacyService(lifecycle.LegacyConfig{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = legacy.Close() })
	var engMu sync.Mutex
	var activeEngine *lifecycle.Engine
	rt, err := signerkit.NewApprovalRuntime(signerkit.ApprovalRuntimeConfig{
		Store:  mem,
		Legacy: legacy,
		NewEngine: func(s lifecycle.Store) (*lifecycle.Engine, error) {
			e, err := lifecycle.New(lifecycle.Config{
				Store:              s,
				Clock:              clock,
				Freezer:            signerSvc.ApprovalFreezer(time.Hour),
				SnapshotBuilder:    commandFreezer{},
				Minter:             signerSvc.ApprovalMinter(),
				AuditWriter:        signerSvc.ApprovalAuditWriter(),
				XferDigests:        signerSvc.ApprovalXferDigests(),
				Notifier:           notifier,
				AssistPool:         assist.NewPool(1, assist.Timers{Now: clock.Wall}),
				AssistInputBuilder: lct.AssistBuilder{},
			})
			if err == nil {
				engMu.Lock()
				activeEngine = e
				engMu.Unlock()
			}
			return e, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := signerSvc.AttachApprovals(rt); err != nil {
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
	eng := activeEngine
	engMu.Unlock()
	if eng == nil {
		t.Fatal("approval runtime did not initialize engine")
	}
	startAutoApprover(t, eng, notifier)

	sockPath := filepath.Join(base, "signer.sock")
	listenCtx, listenCancel := context.WithCancel(context.Background())
	listenDone := make(chan error, 1)
	go func() {
		listenDone <- (&signerkit.Server{Path: sockPath, Handler: peerHandler{signerSvc, uint32(os.Getuid())}}).Listen(listenCtx)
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

	env := append(os.Environ(),
		"XDG_RUNTIME_DIR="+runtimeDir,
		"XDG_CONFIG_HOME="+configHome,
		"SSHGATE_SIGNER_SOCK="+sockPath,
		"EXECUTOR_FAULT_DISPATCH_LOG="+dispatchLogPath,
	)
	startEpoch := func(fault string) *faultProcess {
		p := &faultProcess{cmd: exec.Command(binary), done: make(chan struct{})}
		p.cmd.Env = append(slices.Clip(env), "SSHGATE_TEST_FAULT="+fault)
		p.cmd.Stderr = &p.stderr
		if err := p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = p.cmd.Wait(); close(p.done) }()
		t.Cleanup(func() { _ = p.cmd.Process.Kill(); <-p.done })
		return p
	}
	readDispatches := func() []faultDispatch {
		t.Helper()
		data, err := os.ReadFile(dispatchLogPath)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		var out []faultDispatch
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			var d faultDispatch
			if err := json.Unmarshal(sc.Bytes(), &d); err != nil {
				t.Fatal(err)
			}
			out = append(out, d)
		}
		return out
	}
	var submitConn net.Conn
	waitExit := func(p *faultProcess, want int) {
		t.Helper()
		select {
		case <-p.done:
		case <-time.After(epochTimeout):
			_ = p.cmd.Process.Kill()
			<-p.done
			t.Fatalf("faultexec did not exit %d in %s: %s", want, epochTimeout, p.stderr.String())
		}
		if got := p.cmd.ProcessState.ExitCode(); got != want {
			t.Fatalf("faultexec exit = %d; want %d (stderr: %s)", got, want, p.stderr.String())
		}
	}

	// Epoch 1: crash at executor.during-step (after marker, during SEND's first stdout byte).
	p1 := startEpoch("executor.during-step")
	id := st.ID(1)
	in := executorwire.Input{
		RequestID: id, SubmitNotAfter: now.Add(time.Hour), Tool: "transfer",
		Reason: "Transfer config file for fault cut test", MaxOutputBytes: 1024,
		Transfer: &executorwire.TransferInput{
			SourceAlias: "server", DestinationAlias: "dest",
			SourcePath: "/a", DestinationPath: "/b", Mode: ap.TransferMode,
		},
	}
	frame, err := executorwire.MarshalRequest(requestWith(t, in))
	if err != nil {
		t.Fatal(err)
	}
	execSock := filepath.Join(runtimeDir, "sshgate", "executor.sock")
	sockDeadline := time.Now().Add(epochTimeout)
	for {
		c, dialErr := net.Dial("unix", execSock)
		if dialErr == nil {
			if _, werr := c.Write(frame); werr != nil {
				c.Close()
				t.Fatal(werr)
			}
			submitConn = c
			break
		}
		select {
		case <-p1.done:
			t.Fatalf("epoch 1 exited %d waiting for executor socket: %s", p1.cmd.ProcessState.ExitCode(), p1.stderr.String())
		default:
		}
		if time.Now().After(sockDeadline) {
			t.Fatalf("executor socket timeout: %v", dialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		if submitConn != nil {
			submitConn.Close()
		}
	})

	waitExit(p1, cutExit)
	submitConn.Close()
	submitConn = nil

	// Verify state at the cut: step 1 has an orphan marker, no result, and exactly 1 SEND dispatch (0 RECV).
	local1, err := OpenLocal(runtimeDir, rootDir)
	if err != nil {
		t.Fatal(err)
	}
	store1, err := local1.OpenJobStore()
	if err != nil {
		local1.Close()
		t.Fatal(err)
	}
	atCut, err := store1.Load(id)
	store1.Close()
	local1.Close()
	if err != nil {
		t.Fatal(err)
	}
	if atCut.Steps[0].Marker == nil || atCut.Steps[0].Result != nil {
		t.Fatalf("job at cut = %+v; want orphan marker and nil result", atCut.Steps[0])
	}
	dispatchesAtCut := readDispatches()
	if len(dispatchesAtCut) != 1 {
		t.Fatalf("dispatches at cut = %+v; want 1 SSHGATE_XFER_SEND dispatch", dispatchesAtCut)
	}
	sendLeg, err := xferwire.ParseSend(dispatchesAtCut[0].Command)
	if err != nil || sendLeg.SrcPath != "/a" || sendLeg.DestID != dstFP {
		t.Fatalf("dispatch at cut = %q (err=%v, parsed=%+v); want valid SSHGATE_XFER_SEND for /a -> %s", dispatchesAtCut[0].Command, err, sendLeg, dstFP)
	}

	// Epoch 2: restart with no fault -> recovers orphan marker as indeterminate, 0 further dispatches, sends report.
	p2 := startEpoch("")
	waitExit(p2, 0)

	local2, err := OpenLocal(runtimeDir, rootDir)
	if err != nil {
		t.Fatal(err)
	}
	store2, err := local2.OpenJobStore()
	if err != nil {
		local2.Close()
		t.Fatal(err)
	}
	after, err := store2.Load(id)
	store2.Close()
	local2.Close()
	if err != nil {
		t.Fatal(err)
	}
	view := ap.JobView(after, "")
	if view.State != ap.JobFinal || view.Class != ap.ClassIndeterminate {
		t.Fatalf("recovered view = %+v; want final/indeterminate", view)
	}
	if after.Steps[0].Result == nil || after.Steps[0].Result.Status != ap.StepIndeterminate || after.Steps[0].Result.ExitCode != nil {
		t.Fatalf("recovered step result = %+v; want indeterminate with nil exit_code", after.Steps[0].Result)
	}
	if after.ReportResult == nil || after.ReportResult.State != ap.ReportAcked {
		t.Fatalf("recovered report not acked: %+v", after.ReportResult)
	}
	dispatchesAfter := readDispatches()
	if len(dispatchesAfter) != 1 {
		t.Fatalf("dispatches after recovery = %+v; want 1 total (zero further dispatches after SEND crash)", dispatchesAfter)
	}
	principal := fmt.Sprintf("local-uid:%d", os.Getuid())
	rec, err := mem.Load(ap.RecordKey(principal, id))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != ap.ClassIndeterminate {
		t.Fatalf("lifecycle final report = %+v; want indeterminate", rec.Header.FinalReport)
	}
}
