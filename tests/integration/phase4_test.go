//go:build integration

// Phase-4 end-to-end test for SSHGate (task 4.2 lock criterion).
//
// Demonstrates the full teardown loop:
//
//  1. provision: the human-only CLI add (tools.Provision) against a fresh
//     openssh-server container. The dedicated key's PLAIN line is pasted
//     into authorized_keys first (the out-of-band human step); Provision
//     dials with the dedicated key, installs gate, and rewrites that plain
//     line into the command="..." forced-command line, locking it down.
//  2. run (read): proves gate is in the loop and routes a read
//     directly.
//  3. revoke_server: its v2 sync coordinator submits the SSHGATE_REVOKE
//     step, the auto-approve notifier approves the card, Claim releases the
//     signature, RunPhasedTo ships it; gate strips its own authorized_keys
//     line and removes ~/.sshgate-gate/.
//  4. Confirm cleanup: the BOOTSTRAP key still works (proving
//     authorized_keys was not destroyed); ~/.sshgate-gate/ is gone; the MCP
//     registry no longer holds the alias.
//
// The test runs end-to-end with the REAL signer (v2 approval lifecycle),
// REAL approval client, REAL ssh.Client, REAL gate binary. Only the
// human-tap stage is replaced by an in-process auto-approver, which keeps
// the focus on the revoke flow rather than re-testing Telegram (Phase-2
// covers that).
package integration_test

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// autoApproveBackend is a v1 Backend that approves every request as soon
// as Request is called. Since A13b the write tools use the v2 lifecycle;
// only phase-5's TamperedStreamRefused still signs through v1 (it calls
// sign.Client.Sign directly to hand-build a tampered stream). Goroutine
// bookkeeping ensures all approvers finish before the test exits so goleak
// is clean.
type autoApproveBackend struct {
	mu      sync.Mutex
	wg      sync.WaitGroup
	closed  bool
	closeCh chan struct{}
}

func newAutoApproveBackend() *autoApproveBackend {
	return &autoApproveBackend{closeCh: make(chan struct{})}
}

func (a *autoApproveBackend) Request(ctx context.Context, req signerkit.ApprovalRequest) (<-chan signerkit.Result, error) {
	ch := make(chan signerkit.Result, 1)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		ch <- signerkit.Result{Status: signerkit.StatusTimeout}
		close(ch)
		return ch, nil
	}
	a.wg.Add(1)
	a.mu.Unlock()

	go func() {
		defer a.wg.Done()
		// Resolve immediately; the daemon expects a value followed by
		// channel closure (or just a single send — either is fine per
		// the Backend contract).
		select {
		case ch <- signerkit.Result{Status: signerkit.StatusApproved, ApprovedBy: "auto-approve"}:
		case <-ctx.Done():
		case <-a.closeCh:
		}
	}()
	return ch, nil
}

// RequestGrant mirrors Request with the same goroutine bookkeeping so the
// backend satisfies the current signerkit.Backend interface (it grew RequestGrant
// with the standing-grants work). No Phase-4/5 test mints a grant through it,
// but a signerkit.Daemon will not accept a Backend that lacks this method.
func (a *autoApproveBackend) RequestGrant(ctx context.Context, req signerkit.GrantApprovalRequest) (<-chan signerkit.Result, error) {
	ch := make(chan signerkit.Result, 1)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		ch <- signerkit.Result{Status: signerkit.StatusTimeout}
		close(ch)
		return ch, nil
	}
	a.wg.Add(1)
	a.mu.Unlock()

	go func() {
		defer a.wg.Done()
		select {
		case ch <- signerkit.Result{Status: signerkit.StatusApproved, ApprovedBy: "auto-approve"}:
		case <-ctx.Done():
		case <-a.closeCh:
		}
	}()
	return ch, nil
}

// RequestTransfer mirrors Request with the same goroutine bookkeeping so the
// backend satisfies the current signerkit.Backend interface (it grew RequestTransfer
// with the box→box transfer work). No Phase-4/5 test moves a secret through it,
// but a signerkit.Daemon will not accept a Backend that lacks this method.
func (a *autoApproveBackend) RequestTransfer(ctx context.Context, req signerkit.TransferApprovalRequest) (<-chan signerkit.Result, error) {
	ch := make(chan signerkit.Result, 1)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		ch <- signerkit.Result{Status: signerkit.StatusTimeout}
		close(ch)
		return ch, nil
	}
	a.wg.Add(1)
	a.mu.Unlock()

	go func() {
		defer a.wg.Done()
		select {
		case ch <- signerkit.Result{Status: signerkit.StatusApproved, ApprovedBy: "auto-approve"}:
		case <-ctx.Done():
		case <-a.closeCh:
		}
	}()
	return ch, nil
}

// RequestRegisterKey mirrors Request with the same goroutine bookkeeping so the
// backend satisfies the current signerkit.Backend interface (it grew
// RequestRegisterKey with the box→box transfer work). No Phase-4/5 test registers
// a transfer key through it, but a signerkit.Daemon will not accept a Backend that
// lacks this method.
func (a *autoApproveBackend) RequestRegisterKey(ctx context.Context, req signerkit.RegisterApprovalRequest) (<-chan signerkit.Result, error) {
	ch := make(chan signerkit.Result, 1)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		ch <- signerkit.Result{Status: signerkit.StatusTimeout}
		close(ch)
		return ch, nil
	}
	a.wg.Add(1)
	a.mu.Unlock()

	go func() {
		defer a.wg.Done()
		select {
		case ch <- signerkit.Result{Status: signerkit.StatusApproved, ApprovedBy: "auto-approve"}:
		case <-ctx.Done():
		case <-a.closeCh:
		}
	}()
	return ch, nil
}

func (a *autoApproveBackend) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	close(a.closeCh)
	a.mu.Unlock()
	a.wg.Wait()
}

// startSignerAutoApprove boots the real signer stack (helpers_test.go's
// approvalStack: the v2 approval lifecycle on a file store, as main.go wires
// it) whose scripted notifier approves every card once it offers Approve, the
// tap a human would make. v1 requests (TamperedStreamRefused's direct Sign)
// still reach the auto-approve backend. Returns the socket path and a cleanup
// func.
func startSignerAutoApprove(t *testing.T, masterKeyPath string) (string, func()) {
	t.Helper()
	be := newAutoApproveBackend()
	stack, _ := startScriptedSigner(t, masterKeyPath, be, ap.VoteApprove)
	return stack.socket, func() {
		stack.cleanup()
		be.Close()
	}
}

func TestPhase4RevokeServer_FullCycle(t *testing.T) {
	bootstrapPriv, _ := generateSSHKey(t)
	cleanup := bootContainer(t)
	t.Cleanup(cleanup)

	dedicatedPriv, dedicatedPub := generateStandaloneSSHKey(t)
	gateBin := buildGateLinux(t)
	gateKeyPriv, gatePub := generateGateKeyPair(t)

	socketPath, socketCleanup := startSignerAutoApprove(t, gateKeyPriv)
	t.Cleanup(socketCleanup)

	regPath := filepath.Join(t.TempDir(), "servers.json")
	servers, err := registry.New(regPath)
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}

	khPath := filepath.Join(t.TempDir(), "known_hosts")
	sshClient := &sshpkg.Client{
		KeyPath:        dedicatedPriv,
		KnownHostsPath: khPath,
		Timeout:        15 * time.Second,
	}

	// revoke_server is its own v2 coordinator (A13b c5), wired as
	// production wires it.
	runner := syncRunner(servers, socketPath, sshClient)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// --- provision (human-only CLI path, mirrored in-test) ---
	// Paste the dedicated key's PLAIN line into authorized_keys using the
	// bootstrap key (the out-of-band step a human does before `sshgate add`),
	// then Provision dials with the dedicated key itself and rewrites that
	// plain line into the restricted forced-command line.
	pasteSSHGatePlainLine(t, dedicatedPub)
	acceptClassifier := integrationProvisionAcceptClassifier(t, bootstrapPriv, gateBin)
	addOut, err := tools.Provision(ctx, tools.ProvisionConfig{
		GateBinaryPath: gateBin,
		GatePubPath:    gatePub,
		SSHGateKeyPath: dedicatedPriv,
		SSHGatePubPath: dedicatedPub,
		KnownHostsPath: khPath,
		ServersPath:    regPath,
	}, tools.ProvisionInput{
		Alias:                "phase4",
		Host:                 "127.0.0.1",
		Port:                 sshContainerPort,
		User:                 remoteUser,
		AcceptClassifierOnly: acceptClassifier,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if !addOut.VerifiedOK {
		t.Fatalf("VerifiedOK=false after Provision")
	}
	// Provision creates its OWN registry from ServersPath and writes the
	// alias there; the Runner's in-memory `servers` won't see it until we
	// reload from the same file.
	if err := servers.Load(); err != nil {
		t.Fatalf("reload registry after Provision: %v", err)
	}

	// --- read goes through ---
	readOut, err := runner.Run(ctx, tools.RunInput{Alias: "phase4", Command: "ls /"})
	if err != nil || readOut.ExitCode != 0 {
		t.Fatalf("read after add: err=%v exit=%d stderr=%q", err, readOut.ExitCode, readOut.Stderr)
	}

	// --- revoke ---
	revokeOut, err := runner.RevokeServer(ctx, tools.RevokeServerInput{Alias: "phase4", Reason: "phase 4 revoke cycle"})
	if err != nil {
		t.Fatalf("RevokeServer: %v", err)
	}
	if revokeOut.ExecutionStatus != "succeeded" {
		t.Errorf("ExecutionStatus = %q; want succeeded", revokeOut.ExecutionStatus)
	}
	if !revokeOut.RemoteCleaned {
		t.Errorf("RemoteCleaned = false; want true")
	}
	if !revokeOut.RegistryRemoved {
		t.Errorf("RegistryRemoved = false; want true")
	}
	if !strings.Contains(revokeOut.Message, "SSHGATE_REVOKED") {
		t.Errorf("Message = %q; want SSHGATE_REVOKED marker", revokeOut.Message)
	}

	// --- registry no longer has alias ---
	if _, ok := servers.Get("phase4"); ok {
		t.Errorf("registry still has the alias after revoke")
	}

	// --- bootstrap key still works (authorized_keys was preserved) ---
	stdout, _, exit, err := directUnsignedSSH(t, bootstrapPriv,
		"127.0.0.1", sshContainerPort, remoteUser, "echo POST_REVOKE_BOOTSTRAP_OK")
	if err != nil {
		t.Fatalf("post-revoke bootstrap SSH: %v", err)
	}
	if exit != 0 || !strings.Contains(string(stdout), "POST_REVOKE_BOOTSTRAP_OK") {
		t.Errorf("post-revoke bootstrap exit=%d stdout=%q; bootstrap key was locked out",
			exit, stdout)
	}

	// --- ~/.sshgate-gate/ gone ---
	dirCheck, _, exit, err := directUnsignedSSH(t, bootstrapPriv,
		"127.0.0.1", sshContainerPort, remoteUser, "test -d ~/.sshgate-gate && echo PRESENT || echo ABSENT")
	if err != nil {
		t.Fatalf("post-revoke dir probe: %v", err)
	}
	if !strings.Contains(string(dirCheck), "ABSENT") {
		t.Errorf("~/.sshgate-gate still present after revoke (exit=%d, stdout=%q)", exit, dirCheck)
	}

	// --- gate-restricted line gone from authorized_keys ---
	authCheck, _, _, err := directUnsignedSSH(t, bootstrapPriv,
		"127.0.0.1", sshContainerPort, remoteUser,
		"grep -c '\\.sshgate-gate/gate' ~/.ssh/authorized_keys || true")
	if err != nil {
		t.Fatalf("authorized_keys probe: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(authCheck)), "0") {
		t.Errorf("authorized_keys still references gate after revoke: %q", authCheck)
	}

	// --- backup file is present (operator-safety net) ---
	backupCheck, _, _, err := directUnsignedSSH(t, bootstrapPriv,
		"127.0.0.1", sshContainerPort, remoteUser,
		"test -f ~/.ssh/authorized_keys.sshgate-revoke-backup && echo BACKUP_OK || echo NO_BACKUP")
	if err != nil {
		t.Fatalf("backup probe: %v", err)
	}
	if !strings.Contains(string(backupCheck), "BACKUP_OK") {
		t.Errorf("revoke backup not found (stdout=%q)", backupCheck)
	}
}
