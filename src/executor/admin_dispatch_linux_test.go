//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	lct "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle/lifecycletest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	sshlib "golang.org/x/crypto/ssh"
)

// Spec-mandated 64 MiB staged gate binary bound (q3-tool-port-design.md §3.4).
// Kept as an independent literal in tests so mutating maxStagedGateBytes fails.
const specMaxStagedGateBytes = 64 << 20

type commandSSHStdinFunc func(context.Context, string, io.Reader, func() error, io.Writer, io.Writer) (int, error)

func (f commandSSHStdinFunc) RunPhasedTo(c context.Context, h, u string, p int, w string, in io.Reader, g func() error, out, err io.Writer) (int, error) {
	return f(c, w, in, g, out, err)
}

type adminGateReply struct {
	stdout, stderr []byte
	exit           uint32
}

// adminGateServer is a concurrent in-process SSH server for C2g acceptance tests.
// Every exec request drains stdin, records the command and stdin bytes, and
// invokes script to produce the stdout/stderr/exit reply.
type adminGateServer struct {
	client *gatessh.Client
	port   int
	fp     string
	execs  atomic.Int32
	mu     sync.Mutex
	cmds   []string
	stdins [][]byte
}

func (s *adminGateServer) recordedStdins() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.stdins))
	for i, b := range s.stdins {
		out[i] = append([]byte(nil), b...)
	}
	return out
}

func newAdminGateServer(t *testing.T, script func(wireCmd string, stdin []byte) adminGateReply) *adminGateServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := sshlib.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &adminGateServer{
		client: &gatessh.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(dir, "known_hosts"), Timeout: 10 * time.Second},
		port:   listener.Addr().(*net.TCPAddr).Port,
		fp:     sshlib.FingerprintSHA256(hostSigner.PublicKey()),
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			tcp, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				s.serve(conn, hostSigner, script)
			}(tcp)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})
	return s
}

func (s *adminGateServer) serve(tcp net.Conn, host sshlib.Signer, script func(string, []byte) adminGateReply) {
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
		channel, reqs, err := incoming.Accept()
		if err != nil {
			return
		}
		for req := range reqs {
			var exec struct{ Command string }
			if req.Type != "exec" || sshlib.Unmarshal(req.Payload, &exec) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			s.execs.Add(1)
			_ = req.Reply(true, nil)
			stdin, _ := io.ReadAll(channel)
			s.mu.Lock()
			s.cmds = append(s.cmds, exec.Command)
			s.stdins = append(s.stdins, stdin)
			s.mu.Unlock()
			reply := script(exec.Command, stdin)
			if len(reply.stdout) > 0 {
				_, _ = channel.Write(reply.stdout)
			}
			if len(reply.stderr) > 0 {
				_, _ = channel.Stderr().Write(reply.stderr)
			}
			_, _ = channel.SendRequest("exit-status", false, sshlib.Marshal(struct{ Status uint32 }{reply.exit}))
			_ = channel.Close()
			break
		}
	}
}

type adminHarness struct {
	runtimeDir  string
	configDir   string
	serversPath string
	stagedPath  string
	local       *Local
	store       *JobStore
	servers     *registry.Servers
	clock       *elapsedtest.Fake
	mem         *lifecycle.MemStore
	notifier    *autoApproveNotifier
	engine      *lifecycle.Engine
	service     *Service
	gate        *adminGateServer
}

func newAdminHarness(t *testing.T, staged []byte, script func(wireCmd string, stdin []byte) adminGateReply) *adminHarness {
	t.Helper()
	gate := newAdminGateServer(t, script)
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
		Host: "127.0.0.1", Port: gate.port, User: "test",
		Fingerprint: gate.fp, AddedAt: st.T0,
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
	signerSvc, err := signerkit.New(signerkit.Config{
		Signer:  priv,
		Audit:   audit,
		NowFunc: clock.Wall,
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
	// LIFO: close executor workers before engine and gate server tear down.
	t.Cleanup(service.Close)

	return &adminHarness{
		runtimeDir: runtimeDir, configDir: configDir, serversPath: serversPath, stagedPath: stagedPath,
		local: local, store: store, servers: servers, clock: clock, mem: mem, notifier: notifier,
		engine: engine, service: service, gate: gate,
	}
}

func decodeSignedWireCmd(t *testing.T, wire string) string {
	t.Helper()
	if !strings.HasPrefix(wire, "SSHGATE_SIG:") {
		t.Errorf("expected signed wire command, got %q", wire)
		return wire
	}
	_, p, err := sigwire.DecodeSigned(wire)
	if err != nil {
		t.Errorf("decode signed command: %v", err)
		return ""
	}
	return p.Cmd
}

func TestAdminUpdateGateDispatchesUnchangedBinary(t *testing.T) {
	t.Parallel()
	staged := append([]byte("ELF-STAGED-GATE-UNIQUE-SENTINEL-BYTES-"), bytes.Repeat([]byte("A"), 4096)...)
	stagedSum := sha256.Sum256(staged)
	wantHash := hex.EncodeToString(stagedSum[:])

	h := newAdminHarness(t, staged, func(wireCmd string, stdin []byte) adminGateReply {
		cmd := decodeSignedWireCmd(t, wireCmd)
		if cmd != "SSHGATE_UPDATE "+wantHash {
			return adminGateReply{exit: 65}
		}
		sum := sha256.Sum256(stdin)
		got := hex.EncodeToString(sum[:])
		return adminGateReply{
			stdout: []byte(fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", got, len(stdin))),
			exit:   0,
		}
	})
	startAutoApprover(t, h.engine, h.notifier)

	in := submitRequest(t, 1).Input
	in.Tool = "update_gate"
	in.Command = ""
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit update_gate: %v", err)
	}
	if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
		t.Fatal(err)
	}

	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	view := ap.JobView(final, h.service.epoch)
	if view.State != ap.JobFinal || view.Class != ap.ClassSucceeded {
		t.Fatalf("final view = %+v; want final/succeeded", view)
	}
	if final.Steps[0].Result == nil || final.Steps[0].Result.ExitCode == nil || *final.Steps[0].Result.ExitCode != 0 {
		t.Fatalf("step result = %+v; want exit 0", final.Steps[0].Result)
	}
	if final.Steps[0].Marker == nil {
		t.Fatal("succeeded update_gate missing dispatch marker")
	}
	if got := h.gate.execs.Load(); got != 1 {
		t.Fatalf("server exec requests = %d; want 1", got)
	}
	stdins := h.gate.recordedStdins()
	if len(stdins) != 1 {
		t.Fatalf("recorded stdins = %d; want 1", len(stdins))
	}
	if !bytes.Equal(stdins[0], staged) {
		t.Fatalf("streamed stdin mismatch: len=%d want=%d", len(stdins[0]), len(staged))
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

	// Binary bytes (raw or base64-encoded) must never be written to the job file or any body file.
	sentinel := []byte("ELF-STAGED-GATE-UNIQUE-SENTINEL-BYTES-")
	sentinelB64 := []byte(base64.StdEncoding.EncodeToString(sentinel[:36]))
	err = filepath.WalkDir(h.configDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, sentinel) || bytes.Contains(data, sentinelB64) {
			t.Errorf("staged binary sentinel leaked into %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAdminUpdateGateStagedChangedCommitsU7(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(t *testing.T, path string)
	}{
		{
			name: "overwritten",
			mutate: func(t *testing.T, path string) {
				if err := os.WriteFile(path, []byte("different staged binary bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "removed",
			mutate: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "empty",
			mutate: func(t *testing.T, path string) {
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "oversized",
			mutate: func(t *testing.T, path string) {
				if err := os.Truncate(path, specMaxStagedGateBytes+1); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "directory",
			mutate: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "fifo",
			mutate: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdminHarness(t, []byte("original staged gate binary"), func(string, []byte) adminGateReply {
				return adminGateReply{exit: 0}
			})
			startAutoApprover(t, h.engine, h.notifier)

			in := submitRequest(t, 1).Input
			in.Tool = "update_gate"
			in.Command = ""
			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit update_gate: %v", err)
			}

			// Mutate staged binary between admission and dispatch.
			tc.mutate(t, h.stagedPath)

			if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
				t.Fatal(err)
			}

			final := waitCommand(t, h.service, in.RequestID, commandFinal)
			view := ap.JobView(final, h.service.epoch)
			if view.State != ap.JobFinal || view.Class != ap.ClassFailedNotStarted {
				t.Fatalf("final view = %+v; want final/failed_not_started", view)
			}
			if final.Steps[0].Marker != nil {
				t.Fatal("U7 must not commit a dispatch marker")
			}
			res := final.Steps[0].Result
			if res == nil || res.Status != ap.StepFailedNotStarted || res.ExitCode != nil || res.Annotation != jobplan.AnnUpdateStagedChanged {
				t.Fatalf("step result = %+v; want failed_not_started, nil exit, annotation %q", res, jobplan.AnnUpdateStagedChanged)
			}
			if got := h.gate.execs.Load(); got != 0 {
				t.Fatalf("in-process SSH server saw %d exec requests; want 0", got)
			}
			if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
				t.Fatalf("report not acked: %+v", final.ReportResult)
			}
			rec, err := h.mem.Load(ap.RecordKey(st.PrincipalA, in.RequestID))
			if err != nil {
				t.Fatal(err)
			}
			if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != ap.ClassFailedNotStarted {
				t.Fatalf("lifecycle report = %+v; want failed_not_started", rec.Header.FinalReport)
			}
		})
	}
}

func TestAdminUpdateGateAdmissionBounds(t *testing.T) {
	t.Parallel()
	refuseCases := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{
			name: "64MiB+1_refused",
			setup: func(t *testing.T, path string) {
				f, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Truncate(specMaxStagedGateBytes + 1); err != nil {
					f.Close()
					t.Fatal(err)
				}
				f.Close()
			},
		},
		{
			name: "empty_refused",
			setup: func(t *testing.T, path string) {
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:  "missing_refused",
			setup: func(t *testing.T, path string) {},
		},
		{
			name: "directory_refused",
			setup: func(t *testing.T, path string) {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "fifo_refused_without_blocking",
			setup: func(t *testing.T, path string) {
				if err := syscall.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink_to_fifo_refused_without_blocking",
			setup: func(t *testing.T, path string) {
				fifo := filepath.Join(t.TempDir(), "fifo")
				if err := syscall.Mkfifo(fifo, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(fifo, path); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range refuseCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdminHarness(t, nil, func(string, []byte) adminGateReply { return adminGateReply{} })
			tc.setup(t, h.stagedPath)
			in := submitRequest(t, 1).Input
			in.Tool = "update_gate"
			in.Command = ""
			_, err := h.service.Submit(requestWith(t, in))
			if err == nil {
				t.Fatalf("%s: expected invalid_request", tc.name)
			}
			requireCode(t, err, "invalid_request")
			files, err := h.store.List()
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 0 {
				t.Fatalf("job files created = %d; want 0", len(files))
			}
		})
	}

	t.Run("64MiB_exact_admitted_without_slice_doubling", func(t *testing.T) {
		h := newAdminHarness(t, nil, func(string, []byte) adminGateReply { return adminGateReply{} })
		f, err := os.Create(h.stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(specMaxStagedGateBytes); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()

		body, err := readStagedGate(h.stagedPath)
		if err != nil {
			t.Fatalf("readStagedGate(64MiB): %v", err)
		}
		if len(body) != specMaxStagedGateBytes {
			t.Fatalf("len(body) = %d; want %d", len(body), specMaxStagedGateBytes)
		}
		if cap(body) > specMaxStagedGateBytes+1 {
			t.Fatalf("cap(body) = %d; want <= %d (no doubling past 64 MiB)", cap(body), specMaxStagedGateBytes+1)
		}

		in := submitRequest(t, 1).Input
		in.Tool = "update_gate"
		in.Command = ""
		if _, err := h.service.Submit(requestWith(t, in)); err != nil {
			t.Fatalf("exact 64 MiB staged file should be admitted: %v", err)
		}
	})
}

func TestAdminRevokeSucceededAndMaxOutputOne(t *testing.T) {
	t.Parallel()
	const revokeReceipt = "SSHGATE_REVOKED lines=1 dir=removed\n"
	for _, tc := range []struct {
		name           string
		maxOutputBytes int64
	}{
		{name: "standard", maxOutputBytes: 0},
		{name: "max_output_bytes_1", maxOutputBytes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdminHarness(t, nil, func(wireCmd string, _ []byte) adminGateReply {
				cmd := decodeSignedWireCmd(t, wireCmd)
				if cmd != "SSHGATE_REVOKE" {
					return adminGateReply{exit: 65}
				}
				return adminGateReply{
					stdout: []byte(revokeReceipt),
					exit:   0,
				}
			})
			startAutoApprover(t, h.engine, h.notifier)

			serversBefore, err := os.ReadFile(h.serversPath)
			if err != nil {
				t.Fatal(err)
			}

			in := submitRequest(t, 1).Input
			in.Tool = "revoke_server"
			in.Command = ""
			if tc.maxOutputBytes > 0 {
				in.MaxOutputBytes = tc.maxOutputBytes
			}
			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit revoke_server: %v", err)
			}
			if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
				t.Fatal(err)
			}

			final := waitCommand(t, h.service, in.RequestID, commandFinal)
			view := ap.JobView(final, h.service.epoch)
			if view.State != ap.JobFinal || view.Class != ap.ClassSucceeded {
				t.Fatalf("final view = %+v; want final/succeeded", view)
			}
			res := final.Steps[0].Result
			if res == nil || res.Annotation != jobplan.AnnRevokeRegistryKept {
				t.Fatalf("step result = %+v; want annotation %q", res, jobplan.AnnRevokeRegistryKept)
			}
			if tc.maxOutputBytes == 1 {
				if len(res.Stdout) > 1 || !res.Truncated || res.StdoutBytes != int64(len(revokeReceipt)) {
					t.Fatalf("max_output_bytes=1 result = (len=%d truncated=%v stdout_bytes=%d); want len<=1 truncated=true stdout_bytes=%d",
						len(res.Stdout), res.Truncated, res.StdoutBytes, len(revokeReceipt))
				}
			}
			// Verify the wire job view returned by Await carries AnnRevokeRegistryKept.
			resp, err := h.service.Await(context.Background(), executorwire.AwaitRequest{
				ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait,
				RequestIDs: []string{in.RequestID}, WaitSeconds: 1,
			})
			if err != nil {
				t.Fatalf("Await: %v", err)
			}
			if _, err := executorwire.MarshalResponse(resp); err != nil {
				t.Fatalf("MarshalResponse: %v", err)
			}
			if len(resp.Items) != 1 || resp.Items[0].Job == nil || len(resp.Items[0].Job.Results) != 1 ||
				resp.Items[0].Job.Results[0].Annotation != jobplan.AnnRevokeRegistryKept {
				t.Fatalf("wire job view = %+v; want step annotation %q", resp.Items, jobplan.AnnRevokeRegistryKept)
			}
			serversAfter, err := os.ReadFile(h.serversPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(serversBefore, serversAfter) {
				t.Fatal("executor revoke modified servers.json")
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
		})
	}
}

func TestAdminLoweredRowsCommitAndReload(t *testing.T) {
	t.Parallel()
	staged := []byte("staged gate bytes for lowered rows")
	stagedSum := sha256.Sum256(staged)
	wantHash := hex.EncodeToString(stagedSum[:])
	wrongHash := strings.Repeat("0", 64)
	if wrongHash == wantHash {
		wrongHash = strings.Repeat("1", 64)
	}

	cases := []struct {
		name           string
		tool           string
		stdout         string
		wantAnnotation string
	}{
		{
			name:           "A3_revoke_missing_receipt",
			tool:           "revoke_server",
			stdout:         "done\n",
			wantAnnotation: jobplan.AnnRevokeReceiptMissing,
		},
		{
			name:           "U4_update_hash_mismatch",
			tool:           "update_gate",
			stdout:         fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", wrongHash, len(staged)),
			wantAnnotation: jobplan.AnnUpdateHashMismatch,
		},
		{
			name:           "U5_update_size_mismatch",
			tool:           "update_gate",
			stdout:         fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", wantHash, len(staged)+1),
			wantAnnotation: jobplan.AnnUpdateSizeMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdminHarness(t, staged, func(wireCmd string, _ []byte) adminGateReply {
				_ = decodeSignedWireCmd(t, wireCmd)
				return adminGateReply{stdout: []byte(tc.stdout), exit: 0}
			})
			startAutoApprover(t, h.engine, h.notifier)

			in := submitRequest(t, 1).Input
			in.Tool = tc.tool
			in.Command = ""
			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit %s: %v", tc.tool, err)
			}
			if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
				t.Fatal(err)
			}

			final := waitCommand(t, h.service, in.RequestID, commandFinal)
			view := ap.JobView(final, h.service.epoch)
			if view.State != ap.JobFinal || view.Class != ap.ClassIndeterminate {
				t.Fatalf("final view = %+v; want final/indeterminate", view)
			}
			res := final.Steps[0].Result
			if res == nil || res.Status != ap.StepIndeterminate || res.ExitCode != nil || res.Annotation != tc.wantAnnotation {
				t.Fatalf("step result = %+v; want indeterminate, nil exit_code, annotation %q", res, tc.wantAnnotation)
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

			// Stop executor and reload from a brand-new JobStore (restart simulation):
			// the lowered row must load cleanly without quarantine and with the same result.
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
			if lres == nil || lres.Status != ap.StepIndeterminate || lres.ExitCode != nil || lres.Annotation != tc.wantAnnotation {
				t.Fatalf("reloaded result = %+v; want indeterminate, nil exit_code, annotation %q", lres, tc.wantAnnotation)
			}
		})
	}
}

func TestAdminUpdateGateLargeBufferBound(t *testing.T) {
	t.Parallel()
	staged := []byte("staged gate bytes for semaphore bound")
	stagedSum := sha256.Sum256(staged)
	wantHash := hex.EncodeToString(stagedSum[:])

	setupBlockedPair := func(t *testing.T) (h *adminHarness, twoEntered <-chan struct{}, allWaiting <-chan struct{}, live, maxLive, acquired *atomic.Int32, release func()) {
		t.Helper()
		var inSSH atomic.Int32
		twoCh := make(chan struct{})
		allCh := make(chan struct{})
		releaseSSH := make(chan struct{})
		var closeTwo, closeAll, closeRel sync.Once
		release = func() { closeRel.Do(func() { close(releaseSSH) }) }

		h = newAdminHarness(t, staged, func(wireCmd string, stdin []byte) adminGateReply {
			cmd := decodeSignedWireCmd(t, wireCmd)
			if cmd != "SSHGATE_UPDATE "+wantHash {
				return adminGateReply{exit: 65}
			}
			if inSSH.Add(1) == 2 {
				closeTwo.Do(func() { close(twoCh) })
			}
			<-releaseSSH
			sum := sha256.Sum256(stdin)
			return adminGateReply{
				stdout: []byte(fmt.Sprintf("SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", hex.EncodeToString(sum[:]), len(stdin))),
				exit:   0,
			}
		})
		// Register release AFTER newAdminHarness so LIFO cleanup unblocks SSH
		// handlers first, before service.Close() and newAdminGateServer's wg.Wait().
		t.Cleanup(release)
		startAutoApprover(t, h.engine, h.notifier)

		live, maxLive, acquired = &atomic.Int32{}, &atomic.Int32{}, &atomic.Int32{}
		var waiters atomic.Int32
		h.service.onLargeBufferWait = func() {
			if waiters.Add(1) == 3 {
				closeAll.Do(func() { close(allCh) })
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
		return h, twoCh, allCh, live, maxLive, acquired, release
	}

	t.Run("three_concurrent_updates_capped_at_two", func(t *testing.T) {
		h, twoEntered, allWaiting, live, maxLive, acquired, release := setupBlockedPair(t)

		ids := make([]string, 3)
		for i := 0; i < 3; i++ {
			in := submitRequest(t, i+1).Input
			in.Tool = "update_gate"
			in.Command = ""
			ids[i] = in.RequestID
			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit %d: %v", i, err)
			}
		}
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
			t.Fatal(err)
		}

		select {
		case <-twoEntered:
		case <-time.After(15 * time.Second):
			t.Fatal("first two update jobs did not reach SSH concurrently")
		}
		select {
		case <-allWaiting:
		case <-time.After(15 * time.Second):
			t.Fatal("3rd update job did not reach acquireLargeBuffer while 2 slots were held")
		}
		// Give the 3rd goroutine a brief moment so a broken 3-slot semaphore would enter SSH/acquire.
		time.Sleep(50 * time.Millisecond)
		if got := maxLive.Load(); got != 2 {
			t.Fatalf("max concurrent large buffers while blocked = %d; want 2", got)
		}
		if got := h.gate.execs.Load(); got != 2 {
			t.Fatalf("exec requests while 2 slots held = %d; want 2", got)
		}

		release()
		for _, id := range ids {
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
			t.Fatalf("total large-buffer acquisitions = %d; want 3", got)
		}
		if got := live.Load(); got != 0 {
			t.Fatalf("live large buffers after completion = %d; want 0", got)
		}
		if got := h.gate.execs.Load(); got != 3 {
			t.Fatalf("total exec requests = %d; want 3", got)
		}
	})

	t.Run("k16_checked_after_waiting_for_slot", func(t *testing.T) {
		h, twoEntered, allWaiting, live, _, acquired, release := setupBlockedPair(t)

		ids := make([]string, 3)
		for i := 0; i < 3; i++ {
			in := submitRequest(t, i+10).Input
			in.Tool = "update_gate"
			in.Command = ""
			ids[i] = in.RequestID
			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit %d: %v", i, err)
			}
		}
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
			t.Fatal(err)
		}

		select {
		case <-twoEntered:
		case <-time.After(15 * time.Second):
			t.Fatal("first two update jobs did not reach SSH concurrently")
		}
		select {
		case <-allWaiting:
		case <-time.After(15 * time.Second):
			t.Fatal("3rd update job did not reach acquireLargeBuffer while 2 slots were held")
		}
		// Advance clock past the 3rd job's 5-minute K16 window while slots 1 & 2 are held.
		h.clock.Advance(6 * time.Minute)
		release()

		var succeeded, expired int
		for _, id := range ids {
			final := waitCommand(t, h.service, id, commandFinal)
			view := ap.JobView(final, h.service.epoch)
			switch view.Class {
			case ap.ClassSucceeded:
				succeeded++
			case ap.ClassExpiredUnexecuted:
				expired++
				if final.Steps[0].Marker != nil {
					t.Errorf("expired waiter %s committed a dispatch marker", id)
				}
			default:
				t.Fatalf("job %s unexpected class %s", id, view.Class)
			}
		}
		if succeeded != 2 || expired != 1 {
			t.Fatalf("outcomes: succeeded=%d expired=%d; want 2 succeeded, 1 expired_unexecuted", succeeded, expired)
		}
		if got := acquired.Load(); got != 3 {
			t.Fatalf("large-buffer acquisitions = %d; want 3 (3rd waiter must acquire slot before post-slot K16 check)", got)
		}
		if got := h.gate.execs.Load(); got != 2 {
			t.Fatalf("server exec requests = %d; want 2 (expired waiter must not dispatch)", got)
		}
		if got := live.Load(); got != 0 {
			t.Fatalf("live large buffers after completion = %d; want 0", got)
		}
	})

	t.Run("stale_target_checked_after_waiting_for_slot", func(t *testing.T) {
		h, twoEntered, allWaiting, live, _, acquired, release := setupBlockedPair(t)

		ids := make([]string, 3)
		for i := 0; i < 3; i++ {
			in := submitRequest(t, i+20).Input
			in.Tool = "update_gate"
			in.Command = ""
			ids[i] = in.RequestID
			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit %d: %v", i, err)
			}
		}
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
			t.Fatal(err)
		}

		select {
		case <-twoEntered:
		case <-time.After(15 * time.Second):
			t.Fatal("first two update jobs did not reach SSH concurrently")
		}
		select {
		case <-allWaiting:
		case <-time.After(15 * time.Second):
			t.Fatal("3rd update job did not reach acquireLargeBuffer while 2 slots were held")
		}
		// Mutate server registry entry while the 3rd update job is blocked waiting for a slot.
		if err := h.servers.Add("server", registry.Entry{
			Host: "127.0.0.1", Port: h.gate.port, User: "other",
			Fingerprint: h.gate.fp, AddedAt: st.T0,
		}); err != nil {
			t.Fatal(err)
		}
		release()

		var succeeded, stale int
		for _, id := range ids {
			final := waitCommand(t, h.service, id, commandFinal)
			view := ap.JobView(final, h.service.epoch)
			switch view.Class {
			case ap.ClassSucceeded:
				succeeded++
			case ap.ClassStaleTarget:
				stale++
				if final.Steps[0].Marker != nil {
					t.Errorf("stale waiter %s committed a dispatch marker", id)
				}
				if final.Steps[0].Result == nil || final.Steps[0].Result.Annotation != "target changed before dispatch" {
					t.Errorf("stale waiter result = %+v; want target changed before dispatch", final.Steps[0].Result)
				}
			default:
				t.Fatalf("job %s unexpected class %s", id, view.Class)
			}
		}
		if succeeded != 2 || stale != 1 {
			t.Fatalf("outcomes: succeeded=%d stale=%d; want 2 succeeded, 1 stale_target", succeeded, stale)
		}
		if got := acquired.Load(); got != 3 {
			t.Fatalf("large-buffer acquisitions = %d; want 3", got)
		}
		if got := h.gate.execs.Load(); got != 2 {
			t.Fatalf("server exec requests = %d; want 2 (stale waiter must not dispatch)", got)
		}
		if got := live.Load(); got != 0 {
			t.Fatalf("live large buffers after completion = %d; want 0", got)
		}
	})
}
