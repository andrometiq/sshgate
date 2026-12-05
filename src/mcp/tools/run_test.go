package tools_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// fakeSign is a Runner.Sign / SignClient stub. signCalled records whether
// Sign was invoked; respond is the canned outcome. The grant* fields
// capture and drive the RequestGrant / RevokeGrant paths.
type fakeSign struct {
	mu         sync.Mutex
	signCalled bool
	gotReqID   string
	gotCmds    []signpkg.CmdReq
	signed     []signpkg.Signed
	authMode   string
	err        error

	// RequestGrant capture + canned result.
	grantCalled      bool
	grantReqID       string
	grantAlias       string
	grantScope       string
	grantCommands    []string
	grantDurationSec int64
	grantID          string
	grantExpiryUnix  int64
	grantErr         error

	// RevokeGrant capture + canned result.
	revokeGrantCalled bool
	revokeGrantReqID  string
	revokeGrantAlias  string
	revokeGrantErr    error

	// ListGrants capture + canned result.
	listGrantsCalled bool
	listGrantsReqID  string
	listGrantsAlias  string
	listGrantsResult []signpkg.GrantInfo
	listGrantsErr    error
}

func (f *fakeSign) Sign(ctx context.Context, requestID string, cmds []signpkg.CmdReq) (signpkg.SignResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signCalled = true
	f.gotReqID = requestID
	f.gotCmds = cmds
	return signpkg.SignResult{Signed: f.signed, AuthMode: f.authMode}, f.err
}

func (f *fakeSign) RequestGrant(ctx context.Context, requestID, alias, scope string, commands []string, durationSec int64) (string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grantCalled = true
	f.grantReqID = requestID
	f.grantAlias = alias
	f.grantScope = scope
	f.grantCommands = commands
	f.grantDurationSec = durationSec
	return f.grantID, f.grantExpiryUnix, f.grantErr
}

func (f *fakeSign) RevokeGrant(ctx context.Context, requestID, alias string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeGrantCalled = true
	f.revokeGrantReqID = requestID
	f.revokeGrantAlias = alias
	return f.revokeGrantErr
}

func (f *fakeSign) ListGrants(ctx context.Context, requestID, alias string) ([]signpkg.GrantInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listGrantsCalled = true
	f.listGrantsReqID = requestID
	f.listGrantsAlias = alias
	return f.listGrantsResult, f.listGrantsErr
}

// fakeSSH is a Runner.SSH stub.
type fakeSSH struct {
	mu          sync.Mutex
	gotCmd      string
	gotHost     string
	gotUser     string
	gotPort     int
	stdout      []byte
	stderr      []byte
	exit        int
	err         error
	callHistory []string
}

func (f *fakeSSH) Run(ctx context.Context, host, user string, port int, cmd string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gotCmd = cmd
	f.gotHost = host
	f.gotUser = user
	f.gotPort = port
	f.callHistory = append(f.callHistory, cmd)
	return f.stdout, f.stderr, f.exit, f.err
}

func newRegistryWith(t *testing.T, alias string, entry registry.Entry) *registry.Servers {
	t.Helper()
	dir := t.TempDir()
	r, err := registry.New(filepath.Join(dir, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add(alias, entry); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRun_ReadCommandGoesDirect(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now()})
	sign := &fakeSign{}
	ssh := &fakeSSH{stdout: []byte("ok\n"), exit: 0}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	out, err := runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "df -h"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sign.signCalled {
		t.Error("sign was called for a read command")
	}
	if ssh.gotCmd != "df -h" {
		t.Errorf("ssh.gotCmd = %q; want %q", ssh.gotCmd, "df -h")
	}
	if ssh.gotHost != "1.2.3.4" || ssh.gotPort != 22 || ssh.gotUser != "u" {
		t.Errorf("ssh got host=%s port=%d user=%s", ssh.gotHost, ssh.gotPort, ssh.gotUser)
	}
	if out.Kind != "read" {
		t.Errorf("Kind = %q; want read", out.Kind)
	}
	if out.Approved {
		t.Error("Approved = true on a read")
	}
	if out.Stdout != "ok\n" {
		t.Errorf("Stdout = %q", out.Stdout)
	}
	if out.ExitCode != 0 {
		t.Errorf("ExitCode = %d", out.ExitCode)
	}
}

// A write is submitted as a v2 draft, claimed, and dispatched as the claimed
// envelope followed by the command (parity: was Sign then SSH.Run).
func TestRun_WriteCommandSignsThenSSH(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.phased.stdout = "removed\n"
	out, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	a := fx.approvals
	if len(a.drafts) != 1 || len(a.drafts[0].CommandJob.Steps) != 1 || a.drafts[0].CommandJob.Steps[0].ExactCommand != "rm /tmp/x" {
		t.Fatalf("drafts = %+v", a.drafts)
	}
	if a.drafts[0].RequestID == "" {
		t.Error("draft request ID is empty")
	}
	// The SSH side must receive the claimed envelope, then the command.
	if len(fx.phased.execs) != 1 || fx.phased.execs[0].Wire != a.signatures[0]+" rm /tmp/x" || !strings.HasPrefix(a.signatures[0], "SSHGATE_SIG:") {
		t.Errorf("dispatches = %+v; want the claimed envelope + ' rm /tmp/x'", fx.phased.execs)
	}
	if !out.Approved {
		t.Error("Approved = false on a write")
	}
	if out.Kind != "write" {
		t.Errorf("Kind = %q; want write", out.Kind)
	}
}

// TestRun_WritePassesRegistryFingerprint pins that the write path binds the
// approval to the server's host-key fingerprint READ FROM THE REGISTRY, not
// from any agent-supplied value. This is the confused-deputy guard: the agent
// invokes run(alias, command) and can never influence which host the approved
// signature binds to — the MCP sources it from the trusted registry entry.
func TestRun_WritePassesRegistryFingerprint(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	if _, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	_, payload, err := sigwire.DecodeSigned(fx.approvals.signatures[0])
	if got := fx.approvals.drafts[0].CommandJob.Steps[0].Target.TrustedHostFingerprint; got != syncFingerprint || err != nil || payload.Host != syncFingerprint {
		t.Errorf("draft fingerprint = %q, envelope host %q; want %q (must come from the registry entry, not the agent)", got, payload.Host, syncFingerprint)
	}
}

// TestRun_WritePropagatesAuthMode pins F4: the auth_mode of the approved
// summary (here "grant:g_1") propagates onto RunOutput.AuthMode, and a READ
// carries an empty AuthMode (no approval, nothing to authorise).
func TestRun_WritePropagatesAuthMode(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.authMode = "grant:g_1"
	fx.runner.SSH = &fakeSSH{stdout: []byte("ok\n")}

	// Write → auth_mode propagates.
	out, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
	if err != nil {
		t.Fatalf("Run write: %v", err)
	}
	if out.AuthMode != "grant:g_1" {
		t.Errorf("write RunOutput.AuthMode = %q; want grant:g_1", out.AuthMode)
	}

	// Read → empty auth_mode (no approval request).
	readOut, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "df -h"})
	if err != nil {
		t.Fatalf("Run read: %v", err)
	}
	if readOut.AuthMode != "" {
		t.Errorf("read RunOutput.AuthMode = %q; want \"\"", readOut.AuthMode)
	}
}

func TestRun_WriteDenied(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.decision = approvalplan.ApprovalDenied

	_, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
	if err == nil {
		t.Fatal("expected error on denial")
	}
	if !errors.Is(err, signpkg.ErrDenied) {
		t.Errorf("err = %v; want wrap of ErrDenied", err)
	}
	if fx.phased.count() != 0 {
		t.Error("SSH was called after denial")
	}
}

func TestRun_WriteTimeout(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.decision = approvalplan.ApprovalExpired

	_, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
	if err == nil {
		t.Fatal("expected error on timeout")
	}
	if !errors.Is(err, signpkg.ErrTimeout) {
		t.Errorf("err = %v; want wrap of ErrTimeout", err)
	}
	if fx.phased.count() != 0 {
		t.Error("SSH was called after timeout")
	}
}

func TestRun_WriteUnreachable(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.approvals.fail = func(string, int) error { return fmt.Errorf("dial: %w", signpkg.ErrUnreachable) }

	_, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
	if err == nil {
		t.Fatal("expected error on unreachable")
	}
	if !errors.Is(err, signpkg.ErrUnreachable) {
		t.Errorf("err = %v; want wrap of ErrUnreachable", err)
	}
}

func TestRun_UnknownAlias(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now()})
	sign := &fakeSign{}
	ssh := &fakeSSH{}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	_, err := runner.Run(context.Background(), tools.RunInput{Alias: "nope", Command: "df -h"})
	if err == nil {
		t.Fatal("expected error for unknown alias")
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Errorf("error should mention the alias: %v", err)
	}
}

func TestRun_UnknownCommandKindRoutesAsWrite(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	// `rm` is not in the read allowlist → write.
	fx.approvals.decision = approvalplan.ApprovalDenied

	_, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"})
	if err == nil || fx.approvals.count("submit") != 1 {
		t.Fatalf("err = %v; want a denial after one Submit", err)
	}
}

func TestRun_EmptyCommandRejected(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()})
	runner := &tools.Runner{Servers: r, Sign: &fakeSign{}, SSH: &fakeSSH{}}
	_, err := runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "   "})
	if err == nil {
		t.Fatal("expected error for empty command")
	}
}

func TestRun_SSHErrorSurfaces(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "h", Port: 22, User: "u", AddedAt: time.Now()})
	sshErr := fmt.Errorf("dial: connection refused")
	sign := &fakeSign{}
	ssh := &fakeSSH{err: sshErr}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	_, err := runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "df -h"})
	if err == nil {
		t.Fatal("expected ssh error to surface")
	}
	if !errors.Is(err, sshErr) {
		t.Errorf("err = %v; want wrap of %v", err, sshErr)
	}
}

// TestRun_DefaultWriteTTL pins the write signature window at 60s. A tight
// window shrinks the replay window between human approval and gate
// execution; the gate still independently caps it at MaxSigValidity. The
// v2 draft fixes it per route (signature_ttl_seconds), and the claimed
// envelope carries exactly that window.
func TestRun_DefaultWriteTTL(t *testing.T) {
	t.Parallel()
	if tools.DefaultWriteTTLSec != 60 {
		t.Fatalf("DefaultWriteTTLSec = %d; want 60", tools.DefaultWriteTTLSec)
	}
	fx := newSyncFixture(t)
	if _, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	_, payload, err := sigwire.DecodeSigned(fx.approvals.signatures[0])
	if ttl := fx.approvals.drafts[0].CommandJob.Steps[0].SignatureTTLSeconds; ttl != 60 || err != nil || payload.Exp-payload.TS != 60 {
		t.Errorf("requested TTL = %d, envelope window %d; want 60 (the default)", ttl, payload.Exp-payload.TS)
	}
}
