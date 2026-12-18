//go:build integration

// Helpers for the Phase-1 end-to-end test (task 1.6).
//
// The full integration stack uses a real linuxserver/openssh-server
// container as the remote target, a freshly cross-compiled gate
// binary installed into the container, the real signerkit.Server
// listening on a Unix socket under t.TempDir(), and the real MCP
// tools.Runner directly (we don't stand up the JSON-RPC server — the
// in-process Runner is the meaningful integration boundary).
//
// Each helper is small, t.Helper()'d, and skips with a clear message
// when Docker isn't available, so contributors without a Docker
// daemon can still run `go test -tags=integration ./tests/integration`
// and see a clean SKIP rather than a confusing failure.
package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sshlib "golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	// composeService is the service name inside docker-compose.yml.
	composeService = "sshd"
	// sshContainerPort is the host-side port the compose file maps to.
	sshContainerPort = 2222
	// containerHome is the linuxserver/openssh-server image's home dir
	// for testuser; everything we deploy lives under it.
	containerHome = "/config"
	// remoteUser is the USER_NAME set in docker-compose.yml.
	remoteUser = "testuser"
)

// repoRoot returns the SSHGate repository root by walking up from
// this test file's working dir until a go.mod is found. This keeps
// docker compose invocations independent of how `go test` was run.
func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate go.mod above %s", wd)
	return ""
}

// composeFile returns the absolute path to the integration
// docker-compose.yml.
func composeFile(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "tests", "integration", "docker-compose.yml")
}

// dockerCompose returns the argv for `docker compose -f <file>`. We
// prefer the v2 plugin form (`docker compose`); the helper falls
// back to the legacy `docker-compose` binary only if the plugin
// isn't installed. If neither is present, callers Skip.
func dockerCompose(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	if _, err := exec.LookPath("docker"); err == nil {
		// Probe `docker compose version` once; if it works we use the plugin.
		if err := exec.Command("docker", "compose", "version").Run(); err == nil {
			full := append([]string{"compose", "-f", composeFile(t)}, args...)
			return exec.Command("docker", full...)
		}
	}
	if _, err := exec.LookPath("docker-compose"); err == nil {
		full := append([]string{"-f", composeFile(t)}, args...)
		return exec.Command("docker-compose", full...)
	}
	strictFailOrSkip(t, "docker compose not available; skipping integration e2e")
	return nil
}

// strictFailOrSkip fails loudly when SSHGATE_INTEGRATION_STRICT=1 (make
// test-integration-strict) and preserves contributor skip behavior otherwise.
func strictFailOrSkip(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("SSHGATE_INTEGRATION_STRICT") == "1" {
		t.Fatalf("strict integration mode forbids skip: "+format, args...)
	}
	t.Skipf(format, args...)
}

// bootContainer brings the SSH target up and waits for its banner.
// Returns a cleanup func that calls `docker compose down -v`. If
// Docker (or compose) isn't available, the test is skipped (or fails in strict
// mode).
//
// The container reads the SSHGate public key from a bind-mounted
// fixtures dir, so callers MUST call generateSSHKey before
// bootContainer to populate the .pub file.
func bootContainer(t *testing.T) func() {
	t.Helper()

	// Pre-flight: ensure docker daemon answers. `docker compose ps`
	// would fail cryptically if the daemon is dead, so test it
	// directly with a fast `docker info`.
	if cmd := exec.Command("docker", "info"); cmd != nil {
		out, err := cmd.CombinedOutput()
		if err != nil {
			strictFailOrSkip(t, "docker daemon not reachable: %v\n%s", err, out)
		}
	}

	up := dockerCompose(t, "up", "-d", "--force-recreate", "--remove-orphans")
	up.Stdout = os.Stderr
	up.Stderr = os.Stderr
	if err := up.Run(); err != nil {
		strictFailOrSkip(t, "docker compose up failed (likely no Docker permissions or image pull blocked): %v", err)
	}

	// Wait for SSH banner on host:port. linuxserver image takes ~5s
	// to render authorized_keys and start sshd; budget 60s with a
	// 500ms poll.
	if err := waitForSSHBanner("127.0.0.1", sshContainerPort, 60*time.Second); err != nil {
		// Tear down so a subsequent test run starts clean.
		down := dockerCompose(t, "down", "-v")
		down.Stdout = os.Stderr
		down.Stderr = os.Stderr
		_ = down.Run()
		t.Fatalf("ssh banner never appeared: %v", err)
	}

	return func() {
		down := dockerCompose(t, "down", "-v")
		down.Stdout = os.Stderr
		down.Stderr = os.Stderr
		if err := down.Run(); err != nil {
			t.Logf("docker compose down: %v", err)
		}
	}
}

// waitForSSHBanner dials host:port and reads up to 16 bytes,
// expecting to see "SSH-". It retries every pollInterval until
// total elapses.
func waitForSSHBanner(host string, port int, total time.Duration) error {
	deadline := time.Now().Add(total)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 500*time.Millisecond)
		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err == nil && n >= 4 && string(buf[:4]) == "SSH-" {
			return nil
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = errors.New("timeout")
	}
	return lastErr
}

// generateSSHKey creates a fresh Ed25519 keypair for SSH client auth,
// writes the PEM-encoded private to t.TempDir() (mode 0600), and
// installs the OpenSSH-format public key at the path the docker-
// compose volume mount points to. Returns the private and public
// paths.
//
// The .pub file is intentionally written under the repo so the
// bind-mounted /keys volume in the container sees it; t.Cleanup
// removes the .pub after the test so the working tree stays clean.
func generateSSHKey(t *testing.T) (privPath, pubPath string) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}

	// PEM-encode the private key (the ssh.Client requires PEM).
	block, err := sshlib.MarshalPrivateKey(priv, "sshgate-e2e")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	privPath = filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}

	// OpenSSH-format pubkey: "ssh-ed25519 <base64> sshgate@e2e\n"
	sshPub, err := sshlib.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	// MarshalAuthorizedKey produces "ssh-ed25519 <b64>\n" — exactly
	// what the linuxserver entrypoint copies into authorized_keys.
	pubBytes := sshlib.MarshalAuthorizedKey(sshPub)

	pubDir := filepath.Join(repoRoot(t), "tests", "integration", "fixtures", "keys")
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatalf("mkdir fixtures dir: %v", err)
	}
	pubPath = filepath.Join(pubDir, "sshgate_ed25519.pub")
	if err := os.WriteFile(pubPath, pubBytes, 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	t.Cleanup(func() {
		// Generated each run; remove so `git status` stays clean.
		_ = os.Remove(pubPath)
	})
	return privPath, pubPath
}

// generateGateKeyPair creates a fresh Ed25519 master signing key
// pair via signerkit.GenerateKeyPair, in t.TempDir(). Returns the
// private and public file paths.
func generateGateKeyPair(t *testing.T) (privPath, pubPath string) {
	t.Helper()
	dir := t.TempDir()
	privPath = filepath.Join(dir, "gate.key")
	pubPath = filepath.Join(dir, "gate.pub")
	if err := signerkit.GenerateKeyPair(privPath, pubPath); err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return privPath, pubPath
}

// generateStandaloneSSHKey creates a fresh Ed25519 SSH client keypair
// in t.TempDir() and returns the private and public file paths. Unlike
// generateSSHKey it does NOT touch the fixtures dir or the container —
// it's used for the SSHGate-dedicated key in Phase-3 auto-setup tests.
func generateStandaloneSSHKey(t *testing.T) (privPath, pubPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := sshlib.MarshalPrivateKey(priv, "sshgate-dedicated")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	dir := t.TempDir()
	privPath = filepath.Join(dir, "sshgate_ed25519")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	sshPub, err := sshlib.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	pubBytes := sshlib.MarshalAuthorizedKey(sshPub)
	pubPath = filepath.Join(dir, "sshgate_ed25519.pub")
	if err := os.WriteFile(pubPath, pubBytes, 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return privPath, pubPath
}

// buildGateLinux cross-compiles gate for linux/amd64 into
// <repoRoot>/bin/gate-linux-amd64 and returns its path. We invoke
// `go build` directly rather than `make gate-linux` so the test
// is independent of Makefile changes.
func buildGateLinux(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	out := filepath.Join(root, "bin", "gate-linux-amd64")
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	cmd := exec.Command("go", "build",
		"-trimpath",
		"-ldflags", "-s -w",
		"-o", out,
		"./src/gate/cmd/sshgate-gate",
	)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build gate-linux: %v\n%s", err, output)
	}
	return out
}

// dockerExec runs `docker compose exec -T <service> sh -c <shCmd>`.
// stdin is fed from r if non-nil. Returns combined stdout/stderr +
// an error wrapping the exit status.
func dockerExec(t *testing.T, r io.Reader, shCmd string) ([]byte, error) {
	t.Helper()
	cmd := dockerCompose(t, "exec", "-T", composeService, "sh", "-c", shCmd)
	if r != nil {
		cmd.Stdin = r
	}
	return cmd.CombinedOutput()
}

// dockerCp copies a host file into the container at containerPath.
// We pipe via stdin to a redirected `sh -c "cat > path"` because
// `docker compose cp` requires container names (not service names)
// in some versions; the pipe is uniform across versions.
func dockerCp(t *testing.T, hostPath, containerPath string) {
	t.Helper()
	f, err := os.Open(hostPath)
	if err != nil {
		t.Fatalf("open %s: %v", hostPath, err)
	}
	defer f.Close()
	out, err := dockerExec(t, f, fmt.Sprintf("cat > %s", containerPath))
	if err != nil {
		t.Fatalf("docker cp into %s: %v\n%s", containerPath, err, out)
	}
}

// deployGateBinary installs the cross-compiled gate binary
// into the running container along with the master signing pubkey,
// and rewrites authorized_keys so every connection on the SSHGate
// key is forced through gate. Idempotent within a test run.
func deployGateBinary(t *testing.T, pubKeyPath string) {
	t.Helper()
	binPath := buildGateLinux(t)

	// Make ~/.sshgate-gate; install the binary and the pubkey.
	if out, err := dockerExec(t, nil, fmt.Sprintf(
		"mkdir -p %[1]s/.sshgate-gate && chown %[2]s:%[2]s %[1]s/.sshgate-gate && chmod 700 %[1]s/.sshgate-gate",
		containerHome, remoteUser)); err != nil {
		t.Fatalf("mkdir .gate: %v\n%s", err, out)
	}
	dockerCp(t, binPath, containerHome+"/.sshgate-gate/gate")
	dockerCp(t, pubKeyPath, containerHome+"/.sshgate-gate/gate.pub")
	if out, err := dockerExec(t, nil, fmt.Sprintf("chown %s:%s %s/.sshgate-gate/gate %s/.sshgate-gate/gate.pub && chmod 755 %s/.sshgate-gate/gate && chmod 644 %s/.sshgate-gate/gate.pub", remoteUser, remoteUser, containerHome, containerHome, containerHome, containerHome)); err != nil {
		t.Fatalf("chown/chmod gate files: %v\n%s", err, out)
	}

	// Rewrite authorized_keys: prepend the command="..." forcing on
	// every line. The linuxserver image deposits the pubkey at
	// /config/.ssh/authorized_keys verbatim.
	authPath := containerHome + "/.ssh/authorized_keys"
	rewrite := fmt.Sprintf(`
set -e
test -f %s
tmp=$(mktemp)
while IFS= read -r line; do
  if [ -z "$line" ]; then continue; fi
  # strip any existing options up to the first space
  case "$line" in
    ssh-*) key="$line" ;;
    *) key=$(echo "$line" | sed -E 's/^[^ ]+ +(ssh-[a-z0-9-]+ +)/\1/') ;;
  esac
  echo 'restrict,command="%s/.sshgate-gate/gate",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding '"$key" >> "$tmp"
done < %s
mv "$tmp" %s
chown %s:%s %s
chmod 600 %s
`,
		authPath,
		containerHome,
		authPath,
		authPath,
		remoteUser, remoteUser, authPath,
		authPath,
	)
	if out, err := dockerExec(t, nil, rewrite); err != nil {
		t.Fatalf("rewrite authorized_keys: %v\n%s", err, out)
	}
}

// pasteSSHGatePlainLine appends the SSHGate dedicated key's PLAIN
// authorized_keys line to the container's ~/.ssh/authorized_keys,
// mirroring the out-of-band step a human performs before running
// `sshgate add` (paste `sshgate pubkey`'s output into the target's
// authorized_keys). Provision then dials with the dedicated key itself
// and rewrites this plain line into the restricted forced-command line.
//
// pubKeyPath is the dedicated key's .pub file (a single
// "ssh-ed25519 AAAA... comment" line). We strip the trailing newline and
// single-quote the line for the remote shell (OpenSSH pubkey lines never
// contain single quotes, so single-quote wrapping is safe), then chown +
// chmod 600 so sshd accepts the file (matches deployGateBinary's perms).
func pasteSSHGatePlainLine(t *testing.T, pubKeyPath string) {
	t.Helper()
	body, err := os.ReadFile(pubKeyPath)
	if err != nil {
		t.Fatalf("read dedicated pubkey %s: %v", pubKeyPath, err)
	}
	line := strings.TrimRight(string(body), "\r\n")
	if strings.ContainsAny(line, "\n'") {
		t.Fatalf("dedicated pubkey line %q is not a single quote-safe line", line)
	}
	authPath := containerHome + "/.ssh/authorized_keys"
	shCmd := fmt.Sprintf(
		"set -e; mkdir -p %[1]s/.ssh && touch %[2]s && printf '%%s\\n' '%[3]s' >> %[2]s && "+
			"chown %[4]s:%[4]s %[2]s && chmod 600 %[2]s",
		containerHome, authPath, line, remoteUser)
	if out, err := dockerExec(t, nil, shCmd); err != nil {
		t.Fatalf("paste dedicated plain line into authorized_keys: %v\n%s", err, out)
	}
}

// approvalStack is a real signer built as the signer's main.go builds it for
// a local backend (attachApprovals): signerkit.New, the v2 approval lifecycle
// on a file store with its legacy service, the ApprovalRuntime attached to the
// Service and running, and the Service served on a Unix socket with kernel
// peer credentials and sigwire's handler timeout. Only the human is replaced:
// options.notifier receives the cards, and options.backend answers v1 requests.
type approvalStack struct {
	socket    string
	auditPath string
	runtime   *signerkit.ApprovalRuntime
	cleanup   func()
}

// stackOptions selects an approvalStack's parts. backend and notifier are
// required.
type stackOptions struct {
	backend  signerkit.Backend  // the v1 path (sign, grants, transfers)
	notifier lifecycle.Notifier // the v2 cards
	// legacy and prepare route v1 through the lifecycle's legacy service, as
	// main.go does for Telegram; nil keeps v1 on the backend.
	legacy  lifecycle.LegacyNotifier
	prepare func(*lifecycle.PreparedLegacyApproval) error
	clock   elapsed.Clock // nil: elapsed.Real()
	// pending is the configured pending_validity; zero is main.go's 24 h.
	// A sync draft asks for 300 s (ruling 19); the shorter one wins.
	pending time.Duration
	// attach runs after AttachApprovals and before serving (Telegram's
	// AttachApprovalCallbacks); detach runs first in cleanup.
	attach func(*signerkit.ApprovalRuntime) error
	detach func()
	// xfer is the signer's transfer registry, as main.go loads it; nil means
	// no server is registered for transfer.
	xfer *signerkit.XferRegistry
}

// assistInput mirrors main.go's approvalAssistInput: redacted with the
// shipped rules and a fresh salt. No assessor is wired, so the advisory is
// unavailable at once and the card gains its Approve button.
type assistInput struct{}

func (assistInput) BuildAssistInput(plan ap.ApprovalPlanV1) (assist.Input, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return assist.Input{}, err
	}
	return assist.RedactForProvider(plan, salt, redactrules.Combined())
}

func startApprovalStack(t *testing.T, masterKeyPath string, o stackOptions) *approvalStack {
	t.Helper()
	if o.backend == nil || o.notifier == nil {
		t.Fatal("startApprovalStack: backend and notifier are required")
	}
	priv, err := signerkit.LoadKey(masterKeyPath)
	if err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "approvals.log")
	audit, err := signerkit.OpenAuditLog(auditPath)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		t.Fatal(err)
	}
	rules := redactrules.Combined()
	svc, err := signerkit.New(signerkit.Config{Signer: priv, Backend: o.backend, Audit: audit, RedactSalt: salt, RedactRules: rules, XferRegistry: o.xfer})
	if err != nil {
		t.Fatalf("signerkit.New: %v", err)
	}
	store, err := lifecycle.AcquireFileStore(filepath.Join(t.TempDir(), "approvals"), uint32(os.Geteuid()))
	if err != nil {
		t.Fatalf("AcquireFileStore: %v", err)
	}
	clock := o.clock
	if clock == nil {
		clock = elapsed.Real()
	}
	pending := o.pending
	if pending == 0 {
		pending = 24 * time.Hour
	}
	const assistTimeout = 5 * time.Second
	legacy, err := lifecycle.NewLegacyService(lifecycle.LegacyConfig{Clock: clock, LegacyNotifier: o.legacy,
		AuditWriter: svc.ApprovalAuditWriter(), AssistTimeout: assistTimeout})
	if err != nil {
		t.Fatalf("NewLegacyService: %v", err)
	}
	base := lifecycle.Config{Clock: clock, Freezer: svc.ApprovalFreezer(pending), SnapshotBuilder: svc.ApprovalSnapshotBuilder(),
		Minter: svc.ApprovalMinter(), XferDigests: svc.ApprovalXferDigests(), AuditWriter: svc.ApprovalAuditWriter(),
		Notifier: o.notifier, LegacyService: legacy, Settings: ap.LocalSettings, AssistTimeout: assistTimeout,
		AssistInputBuilder: assistInput{}}
	runtime, err := signerkit.NewApprovalRuntime(signerkit.ApprovalRuntimeConfig{Store: store, Legacy: legacy,
		PrepareLegacy: o.prepare, NewEngine: func(store lifecycle.Store) (*lifecycle.Engine, error) {
			config := base
			config.Store = store
			config.AssistPool = assist.NewPool(1, assist.Timers{Now: clock.Wall})
			engine, err := lifecycle.New(config)
			if err != nil {
				config.AssistPool.Close()
			}
			return engine, err
		}})
	if err != nil {
		t.Fatalf("NewApprovalRuntime: %v", err)
	}
	if err := runtime.Status(); err != nil {
		t.Fatalf("approval lifecycle unavailable at start: %v", err)
	}
	if err := svc.AttachApprovals(runtime); err != nil {
		t.Fatalf("AttachApprovals: %v", err)
	}
	if o.attach != nil {
		if err := o.attach(runtime); err != nil {
			t.Fatalf("attach: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	runtimeDone := make(chan struct{})
	go func() {
		defer close(runtimeDone)
		if err := runtime.Run(ctx); err != nil && ctx.Err() == nil {
			t.Logf("approval runtime: %v", err)
		}
	}()
	socketPath := filepath.Join(t.TempDir(), "signer.sock")
	srv := &signerkit.Server{Path: socketPath, Handler: svc, HandlerTimeout: sigwire.SignerHandlerTimeout}
	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		defer close(serveDone)
		serveErr = srv.Listen(ctx)
	}()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if info, err := os.Stat(socketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			cancel()
			<-serveDone
			if o.detach != nil {
				o.detach()
			}
			if err := runtime.Close(); err != nil {
				t.Logf("approval runtime close: %v", err)
			}
			<-runtimeDone
			_ = svc.Close()
			_ = audit.Close()
			if serveErr != nil {
				t.Logf("signer Listen returned: %v", serveErr)
			}
		})
	}
	return &approvalStack{socket: socketPath, auditPath: auditPath, runtime: runtime, cleanup: cleanup}
}

// scriptedNotifier stands in for the human on the v2 path. It records every
// card and status, and once a card offers Approve (assist revision 1) it casts
// decide's vote on it through the engine, as a Telegram tap does: it waits for
// the card's delivery to commit (CallbackReadiness), then calls Vote with the
// card's handle, challenge and message ID. decide returns ap.VoteApprove,
// ap.VoteDeny, or "" to leave the request pending.
type scriptedNotifier struct {
	decide func(lifecycle.Notification) string

	mu       sync.Mutex
	runtime  *signerkit.ApprovalRuntime
	nextID   int64
	cards    []lifecycle.Notification
	statuses []string
	voted    map[string]bool
	errs     []error
	votes    sync.WaitGroup
	stop     chan struct{}
	stopped  bool
}

func newScriptedNotifier(decide func(lifecycle.Notification) string) *scriptedNotifier {
	return &scriptedNotifier{decide: decide, nextID: 100, voted: map[string]bool{}, stop: make(chan struct{})}
}

// bind gives the notifier its runtime before the stack serves.
func (n *scriptedNotifier) bind(r *signerkit.ApprovalRuntime) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.runtime = r
	return nil
}

// close stops pending votes and joins them; it runs before the runtime closes.
func (n *scriptedNotifier) close() {
	n.mu.Lock()
	if !n.stopped {
		n.stopped = true
		close(n.stop)
	}
	n.mu.Unlock()
	n.votes.Wait()
}

func (n *scriptedNotifier) Burst(ctx context.Context, fn func(lifecycle.BurstSession) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(n)
}

func (n *scriptedNotifier) id() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextID++
	return n.nextID
}

func (n *scriptedNotifier) SendParts(_ context.Context, _ lifecycle.Notification) ([]int64, error) {
	return []int64{n.id()}, nil
}

func (n *scriptedNotifier) SendCard(_ context.Context, card lifecycle.Notification) (int64, error) {
	id := n.id()
	n.consider(card, id)
	return id, nil
}

func (n *scriptedNotifier) EditCard(_ context.Context, id int64, card lifecycle.Notification) (lifecycle.EditOutcome, error) {
	n.consider(card, id)
	return lifecycle.EditConfirmed, nil
}

func (n *scriptedNotifier) EditStatus(_ context.Context, _ int64, display lifecycle.StatusDisplay) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.statuses = append(n.statuses, display.State)
	return nil
}

func (n *scriptedNotifier) MarkIncomplete(context.Context, int64) error { return nil }

func (n *scriptedNotifier) consider(card lifecycle.Notification, msgID int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cards = append(n.cards, card)
	if card.Revision != 1 || n.voted[card.Handle] || n.stopped || n.decide == nil {
		return
	}
	decision := n.decide(card)
	if decision == "" {
		return
	}
	n.voted[card.Handle] = true
	n.votes.Add(1)
	go n.vote(card.Handle, card.Challenge, msgID, decision)
}

func (n *scriptedNotifier) vote(handle, challenge string, msgID int64, decision string) {
	defer n.votes.Done()
	fail := func(err error) {
		n.mu.Lock()
		n.errs = append(n.errs, err)
		n.mu.Unlock()
	}
	n.mu.Lock()
	runtime := n.runtime
	n.mu.Unlock()
	if runtime == nil {
		fail(errors.New("scripted notifier: no runtime bound"))
		return
	}
	engine, err := runtime.Current()
	if err != nil {
		fail(fmt.Errorf("scripted notifier: %w", err))
		return
	}
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	for {
		ready, err := engine.CallbackReadiness(handle, challenge)
		if err != nil {
			fail(fmt.Errorf("scripted notifier: card %s readiness: %w", handle, err))
			return
		}
		if !ready.Pending {
			break
		}
		select {
		case <-ready.Changed:
		case <-n.stop:
			return
		case <-timeout.C:
			fail(fmt.Errorf("scripted notifier: card %s never confirmed", handle))
			return
		}
	}
	answer, err := engine.Vote(ap.CastVote{Operator: "telegram:42", Decision: decision, Authn: "telegram", Flags: ap.LocalVoteFlags,
		Card: &ap.CardTap{Handle: handle, Challenge: challenge, MsgID: msgID}})
	if err != nil || answer.Noise || answer.Reason != "" {
		fail(fmt.Errorf("scripted notifier: %s vote on card %s: answer %+v, err %v", decision, handle, answer, err))
	}
}

// seen returns how many cards (sends and edits) and which statuses it saw,
// and every vote error.
func (n *scriptedNotifier) seen() (cards int, statuses []string, errs []error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.cards), append([]string(nil), n.statuses...), append([]error(nil), n.errs...)
}

// startScriptedSigner boots an approvalStack whose v2 cards go to a scripted
// notifier deciding every card with decision, and whose v1 requests go to
// backend. The cleanup joins the notifier's votes and reports any vote error.
func startScriptedSigner(t *testing.T, masterKeyPath string, backend signerkit.Backend, decision string) (*approvalStack, *scriptedNotifier) {
	t.Helper()
	n := newScriptedNotifier(func(lifecycle.Notification) string { return decision })
	stack := startApprovalStack(t, masterKeyPath, stackOptions{backend: backend, notifier: n, attach: n.bind, detach: n.close})
	inner := stack.cleanup
	var once sync.Once
	stack.cleanup = func() {
		once.Do(func() {
			inner()
			if _, _, errs := n.seen(); len(errs) != 0 {
				t.Errorf("scripted notifier: %v", errors.Join(errs...))
			}
		})
	}
	return stack, n
}

// startSigner boots the signer stack with a lifecycle whose scripted notifier
// denies every card (v1 requests reach StubBackend, which denies as well).
// Returns the socket path, the notifier and a cleanup func; use t.Cleanup so
// a t.Fatal in the test body still tears the signer down.
func startSigner(t *testing.T, masterKeyPath string) (socketPath string, n *scriptedNotifier, cleanup func()) {
	t.Helper()
	stack, n := startScriptedSigner(t, masterKeyPath, signerkit.StubBackend{}, ap.VoteDeny)
	return stack.socket, n, stack.cleanup
}

// jumpClock is the real elapsed clock plus offsets the test moves forward.
// Jump leaps wall and elapsed time together (time passing); JumpElapsed
// leaps elapsed time only (a long wait whose wall clock is still true).
type jumpClock struct {
	mu          sync.Mutex
	wall, since time.Duration
}

func (c *jumpClock) offsets() (wall, since time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall, c.since
}
func (c *jumpClock) Wall() time.Time {
	wall, _ := c.offsets()
	return elapsed.Real().Wall().Add(wall)
}
func (c *jumpClock) Elapsed() time.Duration {
	_, since := c.offsets()
	return elapsed.Real().Elapsed() + since
}
func (c *jumpClock) Jump(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall += d
	c.since += d
}
func (c *jumpClock) JumpElapsed(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.since += d
}

// syncRunner is a tools.Runner wired as main.go wires it for the v2 sync
// path: Sign and Approvals on the one socket, Phased on the SSH client.
func syncRunner(servers *registry.Servers, socketPath string, sshClient *sshpkg.Client) *tools.Runner {
	return &tools.Runner{
		Servers:        servers,
		Sign:           &signpkg.Client{SocketPath: socketPath, Timeout: 15 * time.Second},
		Approvals:      &signpkg.ApprovalClient{SocketPath: socketPath},
		SSH:            sshClient,
		Phased:         sshClient,
		WriteTTLSec:    60,
		SignerSockPath: socketPath,
	}
}

// runMCPRunTool builds a real registry + sign.Client + ssh.Client
// + tools.Runner around the live socket and SSH key, registers the
// test server under alias, and calls Runner.Run. We exercise the
// in-process Runner rather than the MCP JSON-RPC layer because the
// orchestration is what matters here. reason is the input reason a
// write needs (E12); a read takes "". The entry carries the container's
// TOFU-pinned host fingerprint, as provisioning records it: a v2 draft
// binds every step to it.
func runMCPRunTool(t *testing.T, socketPath, sshKeyPath string, alias, host string, port int, user, cmd, reason string) (tools.RunOutput, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	sshClient := &sshpkg.Client{
		KeyPath:        sshKeyPath,
		KnownHostsPath: khPath,
		Timeout:        15 * time.Second,
	}
	fp := pinContainerHostFP(ctx, t, sshClient, khPath)

	regPath := filepath.Join(t.TempDir(), "servers.json")
	servers, err := registry.New(regPath)
	if err != nil {
		t.Fatalf("registry.New: %v", err)
	}
	if err := servers.Add(alias, registry.Entry{
		Host:        host,
		Port:        port,
		User:        user,
		AddedAt:     time.Now(),
		Fingerprint: fp,
	}); err != nil {
		t.Fatalf("registry.Add: %v", err)
	}
	runner := syncRunner(servers, socketPath, sshClient)
	return runner.Run(ctx, tools.RunInput{Alias: alias, Command: cmd, Reason: reason})
}

// directUnsignedSSH dials the container with the SSHGate key and
// executes cmd raw (no signed prefix). It's the "Claude tries to
// bypass MCP" path. Returns stdout, stderr, exit, and the raw error
// from the ssh library so callers can inspect both.
func directUnsignedSSH(t *testing.T, sshKeyPath, host string, port int, user, cmd string) (stdout, stderr []byte, exit int, err error) {
	t.Helper()
	c := &sshpkg.Client{
		KeyPath:        sshKeyPath,
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		Timeout:        10 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return c.Run(ctx, host, user, port, cmd)
}

// trimAll returns s with all surrounding whitespace and trailing
// newlines removed; convenience for assertions on remote output.
func trimAll(s string) string {
	return strings.TrimSpace(s)
}

type integrationFixtureDesc struct {
	Name               string `json:"name"`
	DeclaredCapability string `json:"declared_capability"`
	HostNotes          string `json:"host_notes,omitempty"`
}

type integrationDoctorProbe struct {
	V           int    `json:"v"`
	Enforcement string `json:"enforcement"`
	Pinned      bool   `json:"pinned"`
	Features    struct {
		Now struct {
			Route string `json:"route"`
		} `json:"now"`
		Precheck *struct {
			Route string `json:"route"`
		} `json:"precheck"`
	} `json:"features"`
	Rehearsal struct {
		Passed bool `json:"passed"`
	} `json:"rehearsal"`
}

// integrationProvisionAcceptClassifier independently validates the live Docker
// SSH container's read-jail capability against the declared INTEGRATION_FIXTURE
// before Provision runs (Phase 5 §9).
//   - In strict mode (SSHGATE_INTEGRATION_STRICT=1), SSHGATE_INTEGRATION_FIXTURE
//     MUST be set and declare "capable" or "absent" upfront.
//   - "capable" fixtures MUST pass rehearsal and NEVER receive classifier consent.
//   - "absent" fixtures MUST independently prove genuine unpinned Absent
//     (enforcement=classifier, pinned=false, now=jail:absent:*, precheck=jail:absent:*).
//   - Failed, malformed, unknown, or mismatched hosts always FAIL loudly.
func integrationProvisionAcceptClassifier(t *testing.T, bootstrapPriv, gateBin string) bool {
	t.Helper()
	strict := os.Getenv("SSHGATE_INTEGRATION_STRICT") == "1"
	fixturePath := strings.TrimSpace(os.Getenv("SSHGATE_INTEGRATION_FIXTURE"))

	var declared string
	if fixturePath != "" {
		raw, err := os.ReadFile(fixturePath)
		if err != nil {
			t.Fatalf("read SSHGATE_INTEGRATION_FIXTURE %s: %v", fixturePath, err)
		}
		var fx integrationFixtureDesc
		if err := json.Unmarshal(raw, &fx); err != nil {
			t.Fatalf("parse SSHGATE_INTEGRATION_FIXTURE %s: %v", fixturePath, err)
		}
		if fx.DeclaredCapability != "capable" && fx.DeclaredCapability != "absent" {
			t.Fatalf("SSHGATE_INTEGRATION_FIXTURE %s has invalid declared_capability %q (want capable or absent)", fixturePath, fx.DeclaredCapability)
		}
		declared = fx.DeclaredCapability
	} else if strict {
		t.Fatalf("strict integration mode requires SSHGATE_INTEGRATION_FIXTURE declaring capable or absent")
	}

	// Independently probe the live target in its real SSH session mount namespace
	// under $HOME (same filesystem as ~/.sshgate-gate), cleaning up the temp binary
	// immediately so ~/.sshgate-gate stays untouched.
	gateBytes, err := os.ReadFile(gateBin)
	if err != nil {
		t.Fatalf("read gate binary %s: %v", gateBin, err)
	}
	c := &sshpkg.Client{
		KeyPath:        bootstrapPriv,
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		Timeout:        15 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	probeCmd := `set -eu
P="$HOME/.sg-int-doctor-probe.$$"
trap 'rm -f "$P"' EXIT
cat > "$P"
chmod 755 "$P"
"$P" doctor --json
`
	stdout, stderr, exit, err := c.RunWithStdin(ctx, "127.0.0.1", remoteUser, sshContainerPort, probeCmd, bytes.NewReader(gateBytes))
	if err != nil || exit != 0 {
		t.Fatalf("independent container doctor probe failed (exit=%d err=%v stderr=%q)", exit, err, string(stderr))
	}
	var rep integrationDoctorProbe
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &rep); err != nil {
		t.Fatalf("parse independent container doctor JSON: %v (raw=%q)", err, string(stdout))
	}
	if rep.V != 1 {
		t.Fatalf("unexpected independent doctor version %d", rep.V)
	}
	isCapable := rep.Rehearsal.Passed && rep.Features.Now.Route == "kernel"
	isGenuineAbsent := rep.Enforcement == "classifier" && !rep.Pinned &&
		strings.HasPrefix(rep.Features.Now.Route, "jail:absent:") &&
		(rep.Features.Precheck == nil || strings.HasPrefix(rep.Features.Precheck.Route, "jail:absent:"))
	// Note: plain `doctor --json` (without --pin) sets precheck only when
	// rehearsal checks a pin target; double-check with `--pin` semantics if
	// precheck was nil: `now.route == jail:absent:*` with enforcement=classifier.
	if isGenuineAbsent && rep.Features.Precheck != nil && !strings.HasPrefix(rep.Features.Precheck.Route, "jail:absent:") {
		isGenuineAbsent = false
	}

	t.Logf("integration fixture probe: declared=%q observed_enforcement=%s now=%s rehearsal_passed=%v",
		declared, rep.Enforcement, rep.Features.Now.Route, rep.Rehearsal.Passed)

	switch declared {
	case "capable":
		if !isCapable {
			t.Fatalf("fixture declared capable, but container failed independent rehearsal (enforcement=%s now=%s rehearsal_passed=%v)",
				rep.Enforcement, rep.Features.Now.Route, rep.Rehearsal.Passed)
		}
		return false
	case "absent":
		if !isGenuineAbsent {
			t.Fatalf("fixture declared absent, but container is NOT genuine unpinned Absent (enforcement=%s pinned=%v now=%s)",
				rep.Enforcement, rep.Pinned, rep.Features.Now.Route)
		}
		return true
	default:
		// Non-strict contributor run without an explicit fixture descriptor:
		// allow genuine Absent Docker container under O1 while still failing
		// loudly on Failed, malformed, or damaged environments.
		if isCapable {
			return false
		}
		if isGenuineAbsent {
			return true
		}
		t.Fatalf("container is neither pin-capable nor genuine Absent (enforcement=%s pinned=%v now=%s); refusing",
			rep.Enforcement, rep.Pinned, rep.Features.Now.Route)
		return false
	}
}
