// End-to-end v0.4 S11 pickup tests against the real local lifecycle and a fake
// clock (no Docker): real MCP tools.Runner -> jobplan draft builder -> real
// Unix socket sign.ApprovalClient -> real signerkit.Server + ApprovalRuntime +
// lifecycle.Engine + FileStore + ApprovalMinter -> gate.Verify at fixed now.
package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	sk "github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type slcPickupAssistInput struct{}

func (slcPickupAssistInput) BuildAssistInput(plan ap.ApprovalPlanV1) (assist.Input, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return assist.Input{}, err
	}
	return assist.RedactForProvider(plan, salt, redactrules.Combined())
}

// slcPickupNotifier approves revision-1 cards with capSeconds through the real
// lifecycle Engine. If the vote is refused (for example a capped vote on a
// legacy record), it cancels the caller's run context so tests fail promptly.
type slcPickupNotifier struct {
	capSeconds int
	onVoteErr  func()

	mu      sync.Mutex
	runtime *sk.ApprovalRuntime
	nextID  int64
	cards   []lifecycle.Notification
	voted   map[string]bool
	errs    []error
	votes   sync.WaitGroup
	stop    chan struct{}
	stopped bool
}

func newSLCPickupNotifier(capSeconds int, onVoteErr func()) *slcPickupNotifier {
	return &slcPickupNotifier{
		capSeconds: capSeconds,
		onVoteErr:  onVoteErr,
		nextID:     100,
		voted:      map[string]bool{},
		stop:       make(chan struct{}),
	}
}

func (n *slcPickupNotifier) bind(rt *sk.ApprovalRuntime) {
	n.mu.Lock()
	n.runtime = rt
	n.mu.Unlock()
}

func (n *slcPickupNotifier) close() {
	n.mu.Lock()
	if !n.stopped {
		n.stopped = true
		close(n.stop)
	}
	n.mu.Unlock()
	n.votes.Wait()
}

func (n *slcPickupNotifier) Burst(ctx context.Context, fn func(lifecycle.BurstSession) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(n)
}

func (n *slcPickupNotifier) id() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextID++
	return n.nextID
}

func (n *slcPickupNotifier) SendParts(_ context.Context, _ lifecycle.Notification) ([]int64, error) {
	return []int64{n.id()}, nil
}

func (n *slcPickupNotifier) SendCard(_ context.Context, card lifecycle.Notification) (int64, error) {
	id := n.id()
	n.consider(card, id)
	return id, nil
}

func (n *slcPickupNotifier) EditCard(_ context.Context, id int64, card lifecycle.Notification) (lifecycle.EditOutcome, error) {
	n.consider(card, id)
	return lifecycle.EditConfirmed, nil
}

func (n *slcPickupNotifier) EditStatus(context.Context, int64, lifecycle.StatusDisplay) error {
	return nil
}

func (n *slcPickupNotifier) MarkIncomplete(context.Context, int64) error { return nil }

func (n *slcPickupNotifier) consider(card lifecycle.Notification, msgID int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cards = append(n.cards, card)
	if card.Revision != 1 || n.voted[card.Handle] || n.stopped {
		return
	}
	n.voted[card.Handle] = true
	n.votes.Add(1)
	go n.castVote(card.Handle, card.Challenge, msgID)
}

func (n *slcPickupNotifier) castVote(handle, challenge string, msgID int64) {
	defer n.votes.Done()
	recordErr := func(err error) {
		n.mu.Lock()
		n.errs = append(n.errs, err)
		cb := n.onVoteErr
		n.mu.Unlock()
		if cb != nil {
			cb()
		}
	}
	n.mu.Lock()
	rt := n.runtime
	capSec := n.capSeconds
	n.mu.Unlock()
	if rt == nil {
		recordErr(errors.New("slcPickupNotifier: runtime not bound"))
		return
	}
	engine, err := rt.Current()
	if err != nil {
		recordErr(fmt.Errorf("slcPickupNotifier: current engine: %w", err))
		return
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		ready, err := engine.CallbackReadiness(handle, challenge)
		if err != nil {
			recordErr(fmt.Errorf("slcPickupNotifier: readiness(%s): %w", handle, err))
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
			recordErr(fmt.Errorf("slcPickupNotifier: card %s never confirmed", handle))
			return
		}
	}
	ans, err := engine.Vote(ap.CastVote{
		Operator:    "telegram:42",
		Decision:    ap.VoteApprove,
		Authn:       "telegram",
		Flags:       ap.LocalVoteFlags,
		ValidityCap: capSec,
		Card:        &ap.CardTap{Handle: handle, Challenge: challenge, MsgID: msgID},
	})
	if err != nil || ans.Code != "" || ans.Noise || ans.Reason != "" {
		recordErr(fmt.Errorf("slcPickupNotifier: vote(cap=%d) refused: code=%q noise=%v reason=%q err=%v", capSec, ans.Code, ans.Noise, ans.Reason, err))
	}
}

func (n *slcPickupNotifier) snapshot() ([]lifecycle.Notification, []error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]lifecycle.Notification(nil), n.cards...), append([]error(nil), n.errs...)
}

// slcDelayedApprovalClient wraps the real Unix-socket ApprovalClient so that
// once Wait observes ApprovalApproved, it advances the shared fake clock by
// delay before the sync coordinator samples sentAt and calls Claim.
type slcDelayedApprovalClient struct {
	*signpkg.ApprovalClient
	clock *elapsedtest.Fake
	delay time.Duration

	once    sync.Once
	mu      sync.Mutex
	claimed bool
	claim   aw.ClaimAnswer
}

func (c *slcDelayedApprovalClient) Wait(ctx context.Context, ids []string, wait time.Duration) ([]ap.Summary, error) {
	sums, err := c.ApprovalClient.Wait(ctx, ids, wait)
	if err == nil && c.delay > 0 {
		for _, s := range sums {
			if s.ApprovalStatus == ap.ApprovalApproved {
				c.once.Do(func() { c.clock.Advance(c.delay) })
				break
			}
		}
	}
	return sums, err
}

func (c *slcDelayedApprovalClient) Claim(ctx context.Context, id, planHash string, token [32]byte) (aw.ClaimAnswer, error) {
	ans, err := c.ApprovalClient.Claim(ctx, id, planHash, token)
	if err == nil && ans.Status == ap.ClaimSignatures {
		c.mu.Lock()
		c.claim = ans
		c.claimed = true
		c.mu.Unlock()
	}
	return ans, err
}

func (c *slcDelayedApprovalClient) lastClaim() (aw.ClaimAnswer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.claim, c.claimed
}

// slcCapturePhased implements jobplan.PhasedRunner: runs the runner's K16
// pre-start guard on the fake clock and records the exact signed SSH wire
// command dispatched by the MCP sync coordinator.
type slcCapturePhased struct {
	mu    sync.Mutex
	wires []string
}

func (p *slcCapturePhased) Run(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
	return nil, nil, -1, errors.New("slcCapturePhased: unexpected unsigned SSH.Run call")
}

func (p *slcCapturePhased) RunPhasedTo(_ context.Context, _, _ string, _ int, wire string, _ io.Reader, guard func() error, stdout, _ io.Writer) (int, error) {
	if guard != nil {
		if err := guard(); err != nil {
			return -1, err
		}
	}
	p.mu.Lock()
	p.wires = append(p.wires, wire)
	p.mu.Unlock()
	_, _ = io.WriteString(stdout, "ok\n")
	return 0, nil
}

func (p *slcCapturePhased) captured() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.wires...)
}

type slcLocalRig struct {
	pub       ed25519.PublicKey
	hostFP    string
	clock     *elapsedtest.Fake
	store     *lifecycle.FileStore
	notifier  *slcPickupNotifier
	approvals *slcDelayedApprovalClient
	phased    *slcCapturePhased
	runner    *tools.Runner
	principal string
}

func (r *slcLocalRig) keys(t *testing.T) *keyset.Keyset {
	t.Helper()
	keys, err := keyset.FromLegacyPubKey(r.pub)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func newSLCLocalRig(t *testing.T, t0 time.Time, capSeconds int, waitAfterApprove time.Duration, onVoteErr func(), options ...func(*sk.Config)) *slcLocalRig {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := elapsedtest.NewFake(t0)
	audit, err := sk.OpenAuditLog(filepath.Join(t.TempDir(), "approvals.log"))
	if err != nil {
		t.Fatal(err)
	}
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		t.Fatal(err)
	}
	// Point daemon NowFunc far in the future so any accidental wall-clock read
	// instead of MintSpec.At fails immediately.
	config := sk.Config{
		Signer:      priv,
		Backend:     sk.StubBackend{},
		Audit:       audit,
		RedactSalt:  salt,
		RedactRules: redactrules.Combined(),
		NowFunc:     func() time.Time { return t0.Add(365 * 24 * time.Hour) },
	}
	for _, option := range options {
		option(&config)
	}
	svc, err := sk.New(config)
	if err != nil {
		t.Fatal(err)
	}
	store, err := lifecycle.AcquireFileStore(filepath.Join(t.TempDir(), "approvals"), uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	const assistTimeout = 5 * time.Second
	legacy, err := lifecycle.NewLegacyService(lifecycle.LegacyConfig{
		Clock:         clock,
		AuditWriter:   svc.ApprovalAuditWriter(),
		AssistTimeout: assistTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	notifier := newSLCPickupNotifier(capSeconds, onVoteErr)
	baseCfg := lifecycle.Config{
		Clock:              clock,
		Freezer:            svc.ApprovalFreezer(24 * time.Hour),
		SnapshotBuilder:    svc.ApprovalSnapshotBuilder(),
		Minter:             svc.ApprovalMinter(),
		XferDigests:        svc.ApprovalXferDigests(),
		AuditWriter:        svc.ApprovalAuditWriter(),
		Notifier:           notifier,
		LegacyService:      legacy,
		Servers:            svc.ApprovalServers(),
		Settings:           ap.LocalSettings,
		AssistTimeout:      assistTimeout,
		AssistInputBuilder: slcPickupAssistInput{},
	}
	rt, err := sk.NewApprovalRuntime(sk.ApprovalRuntimeConfig{
		Store:  store,
		Legacy: legacy,
		NewEngine: func(s lifecycle.Store) (*lifecycle.Engine, error) {
			cfg := baseCfg
			cfg.Store = s
			cfg.AssistPool = assist.NewPool(1, assist.Timers{Now: clock.Wall})
			eng, err := lifecycle.New(cfg)
			if err != nil {
				cfg.AssistPool.Close()
			}
			return eng, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Status(); err != nil {
		t.Fatalf("approval lifecycle unavailable: %v", err)
	}
	if err := svc.AttachApprovals(rt); err != nil {
		t.Fatal(err)
	}
	notifier.bind(rt)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	rtDone := make(chan struct{})
	go func() {
		defer close(rtDone)
		if err := rt.Run(srvCtx); err != nil && srvCtx.Err() == nil {
			t.Logf("approval runtime: %v", err)
		}
	}()

	sockPath := filepath.Join(t.TempDir(), "signer.sock")
	srv := &sk.Server{Path: sockPath, Handler: svc, HandlerTimeout: sigwire.SignerHandlerTimeout}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if err := srv.Listen(srvCtx); err != nil && srvCtx.Err() == nil {
			t.Logf("signer Listen: %v", err)
		}
	}()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if info, err := os.Stat(sockPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
	}
	t.Cleanup(func() {
		srvCancel()
		<-serveDone
		notifier.close()
		if err := rt.Close(); err != nil {
			t.Logf("approval runtime close: %v", err)
		}
		<-rtDone
		_ = svc.Close()
		_ = audit.Close()
	})

	sum := sha256.Sum256([]byte("slc-pickup-host"))
	hostFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("srv", registry.Entry{
		Host:        "127.0.0.1",
		Port:        2222,
		User:        "ops",
		Fingerprint: hostFP,
		AddedAt:     t0,
	}); err != nil {
		t.Fatal(err)
	}

	delayed := &slcDelayedApprovalClient{
		ApprovalClient: &signpkg.ApprovalClient{SocketPath: sockPath},
		clock:          clock,
		delay:          waitAfterApprove,
	}
	phased := &slcCapturePhased{}
	runner := &tools.Runner{
		Servers:        servers,
		Sign:           &signpkg.Client{SocketPath: sockPath, Timeout: 15 * time.Second},
		Approvals:      delayed,
		SSH:            phased,
		Phased:         phased,
		WriteTTLSec:    60,
		SignerSockPath: sockPath,
		Clock:          clock,
		// Yield briefly in real time so the signer's background outbox flusher
		// can flush EventDecision without advancing the fake clock.
		SyncSleep: func(ctx context.Context, _ time.Duration) error {
			timer := time.NewTimer(10 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	return &slcLocalRig{
		pub:       pub,
		hostFP:    hostFP,
		clock:     clock,
		store:     store,
		notifier:  notifier,
		approvals: delayed,
		phased:    phased,
		runner:    runner,
		principal: fmt.Sprintf("local-uid:%d", os.Geteuid()),
	}
}

// TestSLCPickupEndToEnd verifies v0.4 S11 end-to-end with the real local
// lifecycle, real Unix socket, real jobplan draft builder, and a fake clock:
//   - approve, wait 50 s, run succeeds;
//   - gate.Verify at fixed now admits the envelope (including past legacy t0+60s);
//   - the persisted record has pickup_seconds: 60 and minted_at = t0+50s;
//   - a capped approve (15 s) runs with exp - ts = 15 and passes gate.Verify.
func TestSLCPickupEndToEnd(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	t.Run("approve_wait_50s_run_and_gate_verify", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		rig := newSLCLocalRig(t, t0, 0, 50*time.Second, cancel)

		const cmd = "touch /tmp/slc-pickup"
		out, err := rig.runner.Run(ctx, tools.RunInput{
			Alias:   "srv",
			Command: cmd,
			Reason:  "verify pickup minting at 50s",
		})
		cards, voteErrs := rig.notifier.snapshot()
		if len(voteErrs) != 0 {
			t.Fatalf("notifier vote errors: %v", voteErrs)
		}
		if err != nil || out.Denial != nil || out.ApprovalStatus != "approved" || out.ExecutionStatus != "succeeded" || !slices.Equal(out.ExecutedOrdinals, []int{1}) {
			t.Fatalf("Run = %+v, err=%v; want approved/succeeded with executed [1]", out, err)
		}

		// Notification carried pickup_seconds=60.
		if !slices.ContainsFunc(cards, func(c lifecycle.Notification) bool {
			return c.Revision == 1 && c.PickupSeconds == ap.PickupWindowSeconds
		}) {
			t.Logf("pickup_seconds: no revision-1 card carried PickupSeconds=%d", ap.PickupWindowSeconds)
			t.Fatal("MUTATION-EFFECT draft-builder-never-sets-flag")
		}

		// Persisted R1 record carries pickup_seconds: 60 and minted_at = t0 + 50s.
		wantPickupAt := t0.Add(50 * time.Second)
		rec, err := rig.store.Load(ap.RecordKey(rig.principal, out.RequestID))
		if err != nil {
			t.Fatalf("store.Load(%s): %v", out.RequestID, err)
		}
		if rec.Header.PickupSeconds != ap.PickupWindowSeconds {
			t.Errorf("pickup_seconds: record Header.PickupSeconds = %d, want %d", rec.Header.PickupSeconds, ap.PickupWindowSeconds)
		}
		rawR1, err := ap.EncodeR1(rec)
		if err != nil {
			t.Fatalf("EncodeR1: %v", err)
		}
		if !bytes.Contains(rawR1, []byte(`"pickup_seconds":60`)) {
			t.Errorf("pickup_seconds: encoded R1 missing \"pickup_seconds\":60")
		}
		if rec.Header.Mint == nil || rec.Header.Mint.At == nil || !rec.Header.Mint.At.Equal(wantPickupAt) {
			t.Errorf("minted_at: record Mint = %+v, want At=%v", rec.Header.Mint, wantPickupAt)
		}

		// Claim answer carried decided_at = t0 and signed_at = t0 + 50s.
		claim, ok := rig.approvals.lastClaim()
		if !ok || claim.DecidedAt == nil || !claim.DecidedAt.Equal(t0) || claim.SignedAt == nil || !claim.SignedAt.Equal(wantPickupAt) || claim.ValidityCapSeconds != 0 {
			t.Errorf("claim = %+v (ok=%v); want DecidedAt=%v SignedAt=%v Cap=0", claim, ok, t0, wantPickupAt)
		}

		// Dispatched wire command passes gate.Verify at fixed now values,
		// including t0 + 95s (well past legacy t0 + 60s), and expires at t0 + 110s.
		wires := rig.phased.captured()
		if len(wires) != 1 || !strings.HasSuffix(wires[0], " "+cmd) {
			t.Fatalf("captured wires = %q; want 1 wire ending with %q", wires, " "+cmd)
		}
		_, payload, err := sigwire.DecodeSigned(wires[0])
		if err != nil {
			t.Fatalf("DecodeSigned: %v", err)
		}
		if payload.TS != wantPickupAt.Unix() || payload.Exp != wantPickupAt.Unix()+60 {
			t.Errorf("envelope timestamps = {TS:%d Exp:%d}, want {TS:%d Exp:%d}", payload.TS, payload.Exp, wantPickupAt.Unix(), wantPickupAt.Unix()+60)
		}
		for _, checkNow := range []time.Time{t0.Add(55 * time.Second), t0.Add(95 * time.Second)} {
			verified, err := gate.VerifyKeyset(wires[0], rig.keys(t), checkNow, []string{rig.hostFP}, "ops")
			if err != nil {
				t.Errorf("gate.Verify at %v refused pickup envelope: %v", checkNow, err)
				continue
			}
			if verified.Cmd != cmd || verified.Reveal || verified.Net {
				t.Errorf("gate.Verify at %v = %+v; want cmd=%q reveal=false net=false", checkNow, verified, cmd)
			}
		}
		if _, err := gate.VerifyKeyset(wires[0], rig.keys(t), t0.Add(110*time.Second), []string{rig.hostFP}, "ops"); !errors.Is(err, gate.ErrExpired) {
			t.Errorf("gate.Verify at exp (t0+110s) = %v; want ErrExpired", err)
		}
	})

	t.Run("capped_approve_15s_runs_with_exp_minus_ts_15", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		rig := newSLCLocalRig(t, t0, 15, 50*time.Second, cancel)

		const cmd = "touch /tmp/slc-pickup-cap15"
		out, err := rig.runner.Run(ctx, tools.RunInput{
			Alias:   "srv",
			Command: cmd,
			Reason:  "verify capped pickup 15s",
		})
		_, voteErrs := rig.notifier.snapshot()
		if len(voteErrs) != 0 {
			t.Fatalf("capped approve vote errors: %v", voteErrs)
		}
		if err != nil || out.Denial != nil || out.ApprovalStatus != "approved" || out.ExecutionStatus != "succeeded" || !slices.Equal(out.ExecutedOrdinals, []int{1}) {
			t.Fatalf("Run(cap=15) = %+v, err=%v; want approved/succeeded with executed [1]", out, err)
		}

		wantPickupAt := t0.Add(50 * time.Second)
		rec, err := rig.store.Load(ap.RecordKey(rig.principal, out.RequestID))
		if err != nil {
			t.Fatalf("store.Load(%s): %v", out.RequestID, err)
		}
		if rec.Header.PickupSeconds != ap.PickupWindowSeconds {
			t.Fatalf("pickup_seconds: record Header.PickupSeconds = %d, want %d", rec.Header.PickupSeconds, ap.PickupWindowSeconds)
		}
		if rec.Header.Decision == nil || rec.Header.Decision.ValidityCapSeconds != 15 {
			t.Fatalf("decision cap = %+v; want ValidityCapSeconds=15", rec.Header.Decision)
		}
		if rec.Header.Mint == nil || rec.Header.Mint.At == nil || !rec.Header.Mint.At.Equal(wantPickupAt) {
			t.Fatalf("minted_at: record Mint = %+v, want At=%v", rec.Header.Mint, wantPickupAt)
		}

		claim, ok := rig.approvals.lastClaim()
		if !ok || claim.SignedAt == nil || !claim.SignedAt.Equal(wantPickupAt) || claim.ValidityCapSeconds != 15 {
			t.Fatalf("claim = %+v (ok=%v); want SignedAt=%v Cap=15", claim, ok, wantPickupAt)
		}

		wires := rig.phased.captured()
		if len(wires) != 1 || !strings.HasSuffix(wires[0], " "+cmd) {
			t.Fatalf("captured wires = %q; want 1 wire ending with %q", wires, " "+cmd)
		}
		_, payload, err := sigwire.DecodeSigned(wires[0])
		if err != nil {
			t.Fatalf("DecodeSigned: %v", err)
		}
		if payload.TS != wantPickupAt.Unix() || payload.Exp-payload.TS != 15 {
			t.Fatalf("capped envelope = {TS:%d Exp:%d diff:%d}, want TS=%d exp-ts=15", payload.TS, payload.Exp, payload.Exp-payload.TS, wantPickupAt.Unix())
		}
		verified, err := gate.VerifyKeyset(wires[0], rig.keys(t), t0.Add(60*time.Second), []string{rig.hostFP}, "ops")
		if err != nil {
			t.Fatalf("gate.Verify at t0+60s refused capped envelope: %v", err)
		}
		if verified.Cmd != cmd || verified.Reveal || verified.Net {
			t.Fatalf("gate.Verify at t0+60s = %+v; want cmd=%q reveal=false net=false", verified, cmd)
		}
		if _, err := gate.VerifyKeyset(wires[0], rig.keys(t), t0.Add(65*time.Second), []string{rig.hostFP}, "ops"); !errors.Is(err, gate.ErrExpired) {
			t.Fatalf("gate.Verify at exp (t0+65s) = %v; want ErrExpired", err)
		}
	})
}

// TestSLCLocalLifecycleGrantStaysNonPickup verifies that a standing grant
// submitted through tools.Runner does not set mint_at_pickup or pickup_seconds.
func TestSLCLocalLifecycleGrantStaysNonPickup(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rig := newSLCLocalRig(t, t0, 0, 0, cancel)

	out, err := rig.runner.RequestGrant(ctx, tools.RequestGrantInput{
		Alias:         "srv",
		Scope:         "all",
		DurationHours: 2,
		Reason:        "verify standing grant stays non-pickup",
	})
	_, voteErrs := rig.notifier.snapshot()
	if len(voteErrs) != 0 {
		t.Fatalf("grant vote errors: %v", voteErrs)
	}
	if err != nil || out.Denial != nil || out.ApprovalStatus != "approved" {
		t.Fatalf("RequestGrant = %+v, err=%v", out, err)
	}
	rec, err := rig.store.Load(ap.RecordKey(rig.principal, out.RequestID))
	if err != nil {
		t.Fatalf("store.Load(%s): %v", out.RequestID, err)
	}
	if rec.Header.PickupSeconds != 0 || (rec.Payload != nil && rec.Payload.Plan.MintAtPickup) {
		t.Fatalf("grant record unexpectedly set pickup: PickupSeconds=%d Plan.MintAtPickup=%v", rec.Header.PickupSeconds, rec.Payload != nil && rec.Payload.Plan.MintAtPickup)
	}
}
