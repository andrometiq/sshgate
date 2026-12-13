//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

type autoApproveCard struct {
	handle    string
	challenge string
	msgID     int64
}

type autoApproveNotifier struct {
	nextMsg atomic.Int64
	cards   chan autoApproveCard
}

func newAutoApproveNotifier() *autoApproveNotifier {
	return &autoApproveNotifier{cards: make(chan autoApproveCard, 32)}
}

func (n *autoApproveNotifier) Burst(_ context.Context, fn func(lifecycle.BurstSession) error) error {
	return fn(n)
}
func (n *autoApproveNotifier) SendParts(_ context.Context, _ lifecycle.Notification) ([]int64, error) {
	return []int64{n.nextMsg.Add(1)}, nil
}
func (n *autoApproveNotifier) SendCard(_ context.Context, card lifecycle.Notification) (int64, error) {
	id := n.nextMsg.Add(1)
	n.cards <- autoApproveCard{handle: card.Handle, challenge: card.Challenge, msgID: id}
	return id, nil
}
func (n *autoApproveNotifier) EditCard(_ context.Context, _ int64, _ lifecycle.Notification) (lifecycle.EditOutcome, error) {
	return lifecycle.EditConfirmed, nil
}
func (n *autoApproveNotifier) EditStatus(_ context.Context, _ int64, _ lifecycle.StatusDisplay) error {
	return nil
}
func (n *autoApproveNotifier) MarkIncomplete(_ context.Context, _ int64) error { return nil }

func startAutoApprover(t *testing.T, engine *lifecycle.Engine, notifier *autoApproveNotifier) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case card := <-notifier.cards:
				for {
					ans, err := engine.Vote(ap.CastVote{
						Operator: st.Operator,
						Decision: ap.VoteApprove,
						Authn:    "telegram",
						Flags:    ap.LocalVoteFlags,
						Card:     &ap.CardTap{Handle: card.handle, Challenge: card.challenge, MsgID: card.msgID},
					})
					if err == nil && !ans.Noise {
						break
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Millisecond):
					}
				}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
}

type scopeHarness struct {
	service     *Service
	store       *JobStore
	servers     *registry.Servers
	serversPath string
	clock       *elapsedtest.Fake
	engine      *lifecycle.Engine
	mem         *lifecycle.MemStore
	notifier    *autoApproveNotifier
	srcTarget   ap.RouteSnapshot
	destTarget  ap.RouteSnapshot
}

func newScopeHarness(t *testing.T, fillToCapMinusOne bool) *scopeHarness {
	t.Helper()
	runtime, config := roots(t)
	if fillToCapMinusOne {
		dir := filepath.Join(config, "executor")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < ap.ExecutorLiveJobs-1; i++ {
			if err := os.WriteFile(filepath.Join(dir, ap.JobKey(st.ID(1000+i))), []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	local := openLocal(t, runtime, config)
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
	srcTarget := st.Route("server")
	destTarget := st.Route("dest")
	if err := servers.Add("server", registry.Entry{
		Host: srcTarget.ResolvedHost, Port: srcTarget.ResolvedPort, User: srcTarget.ResolvedUser,
		Fingerprint: srcTarget.TrustedHostFingerprint, AddedAt: srcTarget.AddedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("dest", registry.Entry{
		Host: destTarget.ResolvedHost, Port: destTarget.ResolvedPort, User: destTarget.ResolvedUser,
		Fingerprint: destTarget.TrustedHostFingerprint, AddedAt: destTarget.AddedAt,
	}); err != nil {
		t.Fatal(err)
	}

	clock := elapsedtest.NewFake(st.T0)
	service, err := NewService(Config{Store: store, Servers: servers, Clock: clock})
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
	for _, ep := range []struct{ fp, label string }{
		{srcTarget.TrustedHostFingerprint, "server"},
		{destTarget.TrustedHostFingerprint, "dest"},
	} {
		bk, err := xfer.GenerateBoxKey()
		if err != nil {
			t.Fatal(err)
		}
		ik, err := xfer.GenerateIDKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := xferReg.Register(ep.fp, ep.label, bk.PublicText(), ik.PublicText()); err != nil {
			t.Fatal(err)
		}
	}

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
	// Register service.Close after engine cleanup so LIFO teardown stops
	// executor workers before the lifecycle engine closes.
	t.Cleanup(service.Close)

	return &scopeHarness{
		service:     service,
		store:       store,
		servers:     servers,
		serversPath: serversPath,
		clock:       clock,
		engine:      engine,
		mem:         mem,
		notifier:    notifier,
		srcTarget:   srcTarget,
		destTarget:  destTarget,
	}
}

func waitRecordClaimed(t *testing.T, mem *lifecycle.MemStore, key string) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		if rec, err := mem.Load(key); err == nil && rec.Header.ClaimCount >= 1 {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("record %s was never claimed", key)
		case <-tick.C:
		}
	}
}

func TestExecutableScope(t *testing.T) {
	h := newScopeHarness(t, false)
	h.service.stagedGatePath = filepath.Join(t.TempDir(), "gate")
	if err := os.WriteFile(h.service.stagedGatePath, []byte("staged gate bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	for i, tool := range []string{"run", "run_batch", "revoke_server", "update_gate", "transfer"} {
		in := submitRequest(t, i+1).Input
		in.Tool = tool
		switch tool {
		case "run":
			in.Reveal = true
			in.Command = "cat /etc/hostname"
		case "run_batch":
			in.Command = ""
			in.Commands = []string{"cat /etc/hostname", "touch /tmp/a"}
			stop := false
			in.StopOnError = &stop
		case "revoke_server", "update_gate":
			in.Command = ""
		case "transfer":
			in.Command = ""
			in.Server = ""
			in.Transfer = &executorwire.TransferInput{SourceAlias: "server", DestinationAlias: "dest", SourcePath: "/a", DestinationPath: "/b", Mode: ap.TransferMode}
		}
		if _, err := h.service.Submit(requestWith(t, in)); err != nil {
			t.Fatalf("%s submit: %v", tool, err)
		}
		job, err := h.store.LoadFacts(in.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if !executable(job) {
			t.Errorf("%s draft rejected by executable()", tool)
		}
	}
	if executable(ap.R2{}) {
		t.Error("empty job reported executable")
	}
	if executable(ap.R2{Draft: ap.ApprovalDraft{Kind: ap.KindStandingGrant, StandingGrant: &ap.StandingGrant{}}}) {
		t.Error("standing grant reported executable")
	}
	if executable(ap.R2{Draft: ap.ApprovalDraft{CommandJob: &ap.CommandJob{Steps: []ap.Step{{Route: "bogus"}}}}}) {
		t.Error("invalid route reported executable")
	}
}

func TestEveryAdmittedKindReachesFinal(t *testing.T) {
	cases := []struct {
		tool      string
		wantClass ap.JobClass
		held      bool // C2g wired update_gate; C2h wires transfer
		wantExecs int32
	}{
		{tool: "run", wantClass: ap.ClassSucceeded, wantExecs: 1},
		{tool: "run_batch", wantClass: ap.ClassSucceeded, wantExecs: 2},
		{tool: "revoke_server", wantClass: ap.ClassSucceeded, wantExecs: 1},
		{tool: "update_gate", wantClass: ap.ClassSucceeded, wantExecs: 1},
		{tool: "transfer", wantClass: ap.ClassExpiredUnexecuted, held: true, wantExecs: 0},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			h := newScopeHarness(t, true)
			startAutoApprover(t, h.engine, h.notifier)

			in := submitRequest(t, 1).Input
			in.Tool = tc.tool
			switch tc.tool {
			case "run":
				in.Reveal = true
				in.Command = "cat /etc/hostname"
			case "run_batch":
				in.Command = ""
				in.Commands = []string{"cat /etc/hostname", "touch /tmp/a"}
				stop := false
				in.StopOnError = &stop
			case "revoke_server":
				in.Command = ""
			case "update_gate":
				in.Command = ""
				h.service.stagedGatePath = filepath.Join(t.TempDir(), "gate")
				if err := os.WriteFile(h.service.stagedGatePath, []byte("staged gate bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			case "transfer":
				in.Command = ""
				in.Server = ""
				in.Transfer = &executorwire.TransferInput{
					SourceAlias: "server", DestinationAlias: "dest",
					SourcePath: "/a", DestinationPath: "/b", Mode: ap.TransferMode,
				}
			}

			serversBefore, err := os.ReadFile(h.serversPath)
			if err != nil {
				t.Fatal(err)
			}

			if _, err := h.service.Submit(requestWith(t, in)); err != nil {
				t.Fatalf("submit %s: %v", tc.tool, err)
			}
			// Slot 100 of 100 is now occupied: another admission must be refused with executor_full.
			if _, err := h.service.Submit(submitRequest(t, 99)); err == nil {
				t.Fatal("expected executor_full while at live cap")
			} else {
				requireCode(t, err, "executor_full")
			}

			var execs atomic.Int32
			fakeSSH := commandSSHStdinFunc(func(ctx context.Context, wire string, stdin io.Reader, guard func() error, out, _ io.Writer) (int, error) {
				if guard != nil {
					if err := guard(); err != nil {
						return -1, &gatessh.PhasedError{Class: "guard_refused"}
					}
				}
				execs.Add(1)
				cmd := wire
				if strings.HasPrefix(wire, "SSHGATE_SIG:") {
					_, p, err := sigwire.DecodeSigned(wire)
					if err != nil {
						return 70, nil
					}
					cmd = p.Cmd
				}
				switch {
				case cmd == "SSHGATE_REVOKE":
					io.WriteString(out, "SSHGATE_REVOKED lines=1 dir=removed\n")
				case strings.HasPrefix(cmd, "SSHGATE_UPDATE "):
					if stdin == nil {
						return 65, nil
					}
					body, err := io.ReadAll(stdin)
					if err != nil {
						return 70, nil
					}
					sum := sha256.Sum256(body)
					gotHash := hex.EncodeToString(sum[:])
					if gotHash != strings.TrimPrefix(cmd, "SSHGATE_UPDATE ") {
						return 65, nil
					}
					fmt.Fprintf(out, "SSHGATE_UPDATED sha256=%s size=%d rev=v0.1.6\n", gotHash, len(body))
				default:
					if recv, err := xferwire.ParseRecv(cmd); err == nil {
						fmt.Fprintf(out, "SSHGATE_XFER_RECEIVED xfer=%s bytes=1\n", recv.XferID)
					}
				}
				return 0, nil
			})

			type claimState struct {
				hasRunner bool
				sigCount  int
			}
			claimSettled := make(chan claimState, 1)
			if tc.held {
				h.service.onClaimSettled = func(id string, hasRunner bool, sigCount int) {
					if id == in.RequestID {
						select {
						case claimSettled <- claimState{hasRunner: hasRunner, sigCount: sigCount}:
						default:
						}
					}
				}
			}
			if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, fakeSSH); err != nil {
				t.Fatal(err)
			}

			key := ap.RecordKey(st.PrincipalA, in.RequestID)
			if tc.held {
				waitRecordClaimed(t, h.mem, key)
				select {
				case cs := <-claimSettled:
					if cs.hasRunner {
						t.Fatalf("held %s created a Runner at Claim", tc.tool)
					}
					if cs.sigCount != 0 {
						t.Fatalf("held %s retained %d wire signatures at Claim; want 0", tc.tool, cs.sigCount)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("held %s never settled Claim", tc.tool)
				}
				if got := execs.Load(); got != 0 {
					t.Fatalf("held %s dispatched %d exec requests before expiry", tc.tool, got)
				}
				h.clock.Advance(6 * time.Minute)
				// Wake the actor immediately so expiry does not wait out a 2 s backoff under -race load.
				h.service.mu.Lock()
				h.service.nudgeLocked(in.RequestID)
				h.service.mu.Unlock()
			}

			final := waitCommand(t, h.service, in.RequestID, commandFinal)
			view := ap.JobView(final, h.service.epoch)
			if view.State != ap.JobFinal || view.Class != tc.wantClass {
				t.Fatalf("%s final view: state=%s class=%s; want final/%s (job=%+v)", tc.tool, view.State, view.Class, tc.wantClass, final)
			}
			if got := execs.Load(); got != tc.wantExecs {
				t.Errorf("%s exec requests = %d; want %d", tc.tool, got, tc.wantExecs)
			}
			if tc.held && final.Steps[0].Marker != nil {
				t.Errorf("%s committed a marker without dispatch", tc.tool)
			}
			if tc.tool == "revoke_server" {
				if final.Steps[0].Result == nil || final.Steps[0].Result.Annotation != jobplan.AnnRevokeRegistryKept {
					t.Errorf("revoke annotation = %+v; want %q", final.Steps[0].Result, jobplan.AnnRevokeRegistryKept)
				}
				serversAfter, err := os.ReadFile(h.serversPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(serversBefore, serversAfter) {
					t.Error("executor revoke modified servers.json")
				}
			}
			if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
				t.Fatalf("%s report not acked: %+v", tc.tool, final.ReportResult)
			}
			rec, err := h.mem.Load(key)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != tc.wantClass {
				t.Fatalf("%s lifecycle final report = %+v; want class %s", tc.tool, rec.Header.FinalReport, tc.wantClass)
			}

			// The final job must have released its live slot: admission at the live cap now succeeds.
			next := submitRequest(t, 2).Input
			next.SubmitNotAfter = h.clock.Wall().Add(time.Hour)
			if _, err := h.service.Submit(requestWith(t, next)); err != nil {
				t.Fatalf("%s did not release live cap slot: %v", tc.tool, err)
			}
		})
	}
}

func TestTransferStaleDestinationCommitsStaleTarget(t *testing.T) {
	h := newScopeHarness(t, false)
	startAutoApprover(t, h.engine, h.notifier)

	in := submitRequest(t, 1).Input
	in.Tool = "transfer"
	in.Command = ""
	in.Server = ""
	in.Transfer = &executorwire.TransferInput{
		SourceAlias: "server", DestinationAlias: "dest",
		SourcePath: "/a", DestinationPath: "/b", Mode: ap.TransferMode,
	}
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit transfer: %v", err)
	}

	// Mutate only the destination registry entry after admission so its digest changes.
	if err := h.servers.Add("dest", registry.Entry{
		Host: h.destTarget.ResolvedHost, Port: h.destTarget.ResolvedPort + 1, User: h.destTarget.ResolvedUser,
		Fingerprint: h.destTarget.TrustedHostFingerprint, AddedAt: h.destTarget.AddedAt,
	}); err != nil {
		t.Fatal(err)
	}

	var execs atomic.Int32
	fakeSSH := commandSSHFunc(func(context.Context, string, func() error, io.Writer, io.Writer) (int, error) {
		execs.Add(1)
		return 0, nil
	})
	if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, fakeSSH); err != nil {
		t.Fatal(err)
	}

	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	view := ap.JobView(final, h.service.epoch)
	if view.State != ap.JobFinal || view.Class != ap.ClassStaleTarget {
		t.Fatalf("stale destination view: state=%s class=%s; want final/stale_target", view.State, view.Class)
	}
	if final.Steps[0].Marker != nil {
		t.Fatal("stale destination committed a marker")
	}
	if final.Steps[0].Result == nil || final.Steps[0].Result.Status != ap.StepStaleTarget {
		t.Fatalf("stale destination step result = %+v; want stale_target", final.Steps[0].Result)
	}
	if got := execs.Load(); got != 0 {
		t.Fatalf("stale destination dispatched %d exec requests; want 0", got)
	}
	if final.ReportResult == nil || final.ReportResult.State != ap.ReportAcked {
		t.Fatalf("stale destination report not acked: %+v", final.ReportResult)
	}
	rec, err := h.mem.Load(ap.RecordKey(st.PrincipalA, in.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.FinalReport == nil || rec.Header.FinalReport.Class != ap.ClassStaleTarget {
		t.Fatalf("lifecycle report = %+v; want stale_target", rec.Header.FinalReport)
	}
}

type wireCommandLifecycleAdapter struct{ commandLifecycleAdapter }

func (a wireCommandLifecycleAdapter) Submit(c context.Context, d ap.ApprovalDraft) (ap.Summary, error) {
	sum, err := a.engine.Submit(c, st.PrincipalA, d)
	return sum, lifecycleWireError(err)
}

func TestTransferUnenrolledEndpointEndsInvalidRequest(t *testing.T) {
	h := newScopeHarness(t, false)
	// Add a third host in servers.json that is NOT enrolled in the signer's XferRegistry.
	unenrolled := st.Route("unenrolled")
	if err := h.servers.Add("unenrolled", registry.Entry{
		Host: unenrolled.ResolvedHost, Port: unenrolled.ResolvedPort, User: unenrolled.ResolvedUser,
		Fingerprint: unenrolled.TrustedHostFingerprint, AddedAt: unenrolled.AddedAt,
	}); err != nil {
		t.Fatal(err)
	}
	in := submitRequest(t, 1).Input
	in.Tool = "transfer"
	in.Command = ""
	in.Server = ""
	in.Transfer = &executorwire.TransferInput{
		SourceAlias: "server", DestinationAlias: "unenrolled",
		SourcePath: "/a", DestinationPath: "/b", Mode: ap.TransferMode,
	}
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit transfer: %v", err)
	}
	var execs atomic.Int32
	fakeSSH := commandSSHFunc(func(context.Context, string, func() error, io.Writer, io.Writer) (int, error) {
		execs.Add(1)
		return 0, nil
	})
	if err := h.service.StartCommandJobs(wireCommandLifecycleAdapter{commandLifecycleAdapter{h.engine}}, fakeSSH); err != nil {
		t.Fatal(err)
	}
	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	if final.Outcome == nil || final.Outcome.Kind != ap.OutcomeJobError || final.Outcome.Code != ap.CodeInvalidRequest {
		t.Fatalf("unenrolled transfer outcome = %+v; want job_error/invalid_request", final.Outcome)
	}
	if execs.Load() != 0 {
		t.Fatalf("unenrolled transfer dispatched %d exec requests; want 0", execs.Load())
	}
}

type tamperedTransferClaimAdapter struct {
	commandLifecycleAdapter
	reports *atomic.Int32
}

func (a tamperedTransferClaimAdapter) Claim(c context.Context, id, h string, tok [32]byte) (approvalwire.ClaimAnswer, error) {
	ans, err := a.commandLifecycleAdapter.Claim(c, id, h, tok)
	if err == nil && ans.Status == ap.ClaimSignatures && len(ans.Signatures) > 0 {
		// Swap the first transfer leg with a valid-looking but mismatched signed command
		// so only jobplan.VerifyTransferLegs catches the tamper.
		sig, p, decErr := sigwire.DecodeSigned(ans.Signatures[0])
		if decErr == nil {
			p.Cmd = p.Cmd + " --tampered"
			if re, encErr := sigwire.EncodeSigned(sig, p); encErr == nil {
				ans.Signatures[0] = re
			}
		}
	}
	return ans, err
}

func (a tamperedTransferClaimAdapter) Report(c context.Context, id, h string, tok [32]byte, r approvalwire.Report) error {
	a.reports.Add(1)
	return a.commandLifecycleAdapter.Report(c, id, h, tok, r)
}

func TestTransferTamperedClaimLegEndsSignerIncompatible(t *testing.T) {
	h := newScopeHarness(t, false)
	startAutoApprover(t, h.engine, h.notifier)

	in := submitRequest(t, 1).Input
	in.Tool = "transfer"
	in.Command = ""
	in.Server = ""
	in.Transfer = &executorwire.TransferInput{
		SourceAlias: "server", DestinationAlias: "dest",
		SourcePath: "/a", DestinationPath: "/b", Mode: ap.TransferMode,
	}
	if _, err := h.service.Submit(requestWith(t, in)); err != nil {
		t.Fatalf("submit transfer: %v", err)
	}

	var execs, reports atomic.Int32
	fakeSSH := commandSSHFunc(func(context.Context, string, func() error, io.Writer, io.Writer) (int, error) {
		execs.Add(1)
		return 0, nil
	})
	adapter := tamperedTransferClaimAdapter{
		commandLifecycleAdapter: commandLifecycleAdapter{h.engine},
		reports:                 &reports,
	}
	if err := h.service.StartCommandJobs(adapter, fakeSSH); err != nil {
		t.Fatal(err)
	}

	final := waitCommand(t, h.service, in.RequestID, commandFinal)
	if final.Outcome == nil || final.Outcome.Kind != ap.OutcomeJobError || final.Outcome.Code != ap.CodeSignerIncompatible {
		t.Fatalf("tampered transfer outcome = %+v; want job_error/signer_incompatible", final.Outcome)
	}
	if final.Steps[0].Marker != nil {
		t.Fatal("tampered transfer committed a marker")
	}
	if execs.Load() != 0 {
		t.Fatalf("tampered transfer dispatched %d exec requests; want 0", execs.Load())
	}
	if reports.Load() != 0 {
		t.Fatalf("tampered transfer sent %d reports; want 0", reports.Load())
	}
}
