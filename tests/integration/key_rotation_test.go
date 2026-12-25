//go:build integration

// The replacement of the signing key, without Docker: `sshgate keyset` and the
// MCP tools of this tree, a real signer core on real key files, and one real
// gate binary per account (as in gnk_test.go). Stand-ins: the network, which
// starts the gate as sshd would, and the human's tap.
package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/internal/gatecandidate"
	sk "github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// gateCapsMarker is the text that a gate which reads key sets carries.
const gateCapsMarker = "SSHGATE_GATE_CAPS{keyset1}"

var errNetwork = errors.New("ssh: connection lost")

// --- gates --------------------------------------------------------------------

// rotationGate is one account on one host.
type rotationGate struct {
	r                   *rotation
	alias, host, user   string
	dir, home, writings string

	mu      sync.Mutex // one gate process at a time, unless racing
	down    bool
	racing  bool
	last    []byte     // gate.pub after the last process that was checked
	counted sync.Mutex // over the next two
	updates int        // the key set lines that reached the gate
	applied []string   // those whose process ended with 0, until they are checked
	// before sees each signed line; its error loses the line. after can lose
	// the answer.
	before, after func(line string) error
}

func (g *rotationGate) pubPath() string { return filepath.Join(g.dir, "gate.pub") }

func (g *rotationGate) binary() string { return filepath.Join(g.dir, "gate") }

// exec runs one line in a gate process and checks what it did to gate.pub.
func (g *rotationGate) exec(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if !g.racing {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.down {
			return -1, errNetwork
		}
		if now := readOrEmpty(g.r.t, g.pubPath()); now != string(g.last) {
			g.r.t.Errorf("I3: %s: gate.pub changed without an update", g.alias)
		}
	}
	if g.r.isOldGatePlayed && strings.HasPrefix(line, "SSHGATE_KEYSET") && !strings.Contains(readOrEmpty(g.r.t, g.binary()), gateCapsMarker) {
		return 77, nil
	}
	command := exec.CommandContext(ctx, g.binary())
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.home, "LOGNAME=" + g.user, "SSH_ORIGINAL_COMMAND=" + line}
	command.Stdin, command.Stdout, command.Stderr = stdin, stdout, stderr
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = 5 * time.Second
	err := command.Run()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.Exited()) {
		return -1, err
	}
	if strings.HasPrefix(line, keyset.UpdateVerbPrefix) {
		g.counted.Lock()
		g.updates++
		if command.ProcessState.Success() {
			g.applied = append(g.applied, line)
		}
		g.counted.Unlock()
	}
	if !g.racing {
		g.checkChange()
	}
	return command.ProcessState.ExitCode(), nil
}

// checkChange is I3: no update was applied and gate.pub is as it was, or one
// was, names what gate.pub held as its previous set, and explains it now.
func (g *rotationGate) checkChange() {
	t := g.r.t
	now, applied := []byte(readOrEmpty(t, g.pubPath())), g.applied
	g.applied = nil
	if len(applied) == 0 && bytes.Equal(now, g.last) {
		return
	}
	defer func() { g.last = now }()
	was, _, err := keyset.Parse(g.last)
	is, _, err2 := keyset.Parse(now)
	if err = errors.Join(err, err2); err != nil {
		t.Errorf("I3: %s: gate.pub: %v", g.alias, err)
		return
	}
	digest, err := was.Digest()
	if err != nil {
		t.Error(err)
	}
	explained := 0
	for _, line := range applied {
		if u, err := keyset.ParseUpdateLine(line); err == nil && u.Payload.User == g.user && u.Payload.PrevSeq == was.Seq && u.Payload.PrevDigest == digest &&
			is.Seq == was.Seq+1 && slices.EqualFunc(is.Keys, u.Payload.Keys, func(a, b keyset.Key) bool { return a.Role == b.Role && a.Pub.Equal(b.Pub) }) {
			explained++
		}
	}
	if explained != 1 || len(applied) != 1 {
		t.Errorf("I3: %s went from seq %d to seq %d after %d updates, %d of which explain it; want 1", g.alias, was.Seq, is.Seq, len(applied), explained)
	}
}

// install puts keys in gate.pub without a gate, as the operator does by hand
// or a sequence before this one did. At seq 0 it is a legacy file.
func (g *rotationGate) install(seq uint64, keys ...ed25519.PublicKey) {
	g.r.t.Helper()
	document := []byte(keys[0])
	if seq > 0 {
		set := &keyset.Keyset{Seq: seq}
		for _, public := range keys {
			key, err := keyset.NewKey(keyset.RoleSign, public)
			if err != nil {
				g.r.t.Fatal(err)
			}
			set.Keys = append(set.Keys, key)
		}
		var err error
		if document, err = set.Canonical(); err != nil {
			g.r.t.Fatal(err)
		}
	}
	g.r.writeFile(g.pubPath(), document, 0o644)
	g.last = document
}

func (g *rotationGate) accepts() []ed25519.PublicKey {
	g.r.t.Helper()
	set, _, err := keyset.Load(g.pubPath())
	if err != nil || set == nil {
		g.r.t.Fatalf("%s: gate.pub: %v", g.alias, err)
	}
	var keys []ed25519.PublicKey
	for _, key := range set.Keys {
		keys = append(keys, key.Pub)
	}
	return keys
}

// isPrepared says whether the server must run a write: its gate is of v0.4,
// and it accepts the running signer's key.
func (g *rotationGate) isPrepared() bool {
	return holds(g.accepts(), g.r.active) && strings.Contains(readOrEmpty(g.r.t, g.binary()), gateCapsMarker)
}

func holds(keys []ed25519.PublicKey, key ed25519.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(key) })
}

func (r *rotation) gateOf(host, user string) *rotationGate {
	for _, g := range r.gates {
		if g.host == host && g.user == user {
			return g
		}
	}
	r.t.Errorf("no gate for %s@%s", user, host)
	return nil
}

func (r *rotation) Run(ctx context.Context, host, user string, _ int, line string) ([]byte, []byte, int, error) {
	var stdout, stderr bytes.Buffer
	exit, err := r.gateOf(host, user).exec(ctx, line, nil, &stdout, &stderr)
	return stdout.Bytes(), stderr.Bytes(), exit, err
}

func (r *rotation) RunPhasedTo(ctx context.Context, host, user string, _ int, line string, stdin io.Reader, preStart func() error, stdout, stderr io.Writer) (int, error) {
	g := r.gateOf(host, user)
	if g.down {
		return -1, errNetwork
	}
	if preStart == nil { // a check, which no hook stops
		return g.exec(ctx, line, stdin, stdout, stderr)
	}
	if err := preStart(); err != nil {
		return -1, err
	}
	if g.before != nil {
		if err := g.before(line); err != nil {
			return -1, err
		}
	}
	exit, err := g.exec(ctx, line, stdin, stdout, stderr)
	if err == nil && g.after != nil {
		if err := g.after(line); err != nil {
			return -1, err
		}
	}
	return exit, err
}

// --- the approval client --------------------------------------------------------

// rotationApprovals is the real client, with hooks that stop a claim.
type rotationApprovals struct {
	*signpkg.ApprovalClient
	r *rotation

	submitted func(id string) // the hosted signer's human
	claiming  func() error    // before a claim
	claimed   func() error    // after one that released signatures; its error loses them

	mu       sync.Mutex
	released map[string][]string
}

func (c *rotationApprovals) Submit(ctx context.Context, draft ap.ApprovalDraft) (ap.Summary, error) {
	summary, err := c.ApprovalClient.Submit(ctx, draft)
	if err == nil && c.submitted != nil {
		c.submitted(draft.RequestID)
	}
	return summary, err
}

func (c *rotationApprovals) Claim(ctx context.Context, id, plan string, token [32]byte) (aw.ClaimAnswer, error) {
	if c.claiming != nil {
		if err := c.claiming(); err != nil {
			return aw.ClaimAnswer{}, err
		}
	}
	answer, err := c.ApprovalClient.Claim(ctx, id, plan, token)
	if err != nil || answer.Status != ap.ClaimSignatures {
		return answer, err
	}
	c.mu.Lock()
	if before, ok := c.released[id]; ok && !slices.Equal(before, answer.Signatures) {
		c.r.t.Error("a second claim released other bytes")
	}
	c.released[id] = answer.Signatures
	c.mu.Unlock()
	for _, line := range answer.Signatures {
		if update, err := keyset.ParseUpdateLine(line); err == nil && !slices.ContainsFunc(update.Payload.Keys, func(k keyset.Key) bool { return k.Pub.Equal(c.r.active) }) {
			c.r.t.Errorf("I1: the signer signed a set without its active key: %s", line)
		}
	}
	if c.claimed != nil {
		if err := c.claimed(); err != nil {
			return aw.ClaimAnswer{}, err
		}
	}
	return answer, nil
}

// --- the signer and its key files -------------------------------------------------

// rotation is one signer, its key files, three accounts and one operator.
type rotation struct {
	t         *testing.T
	ctx       context.Context
	keyPath   string // K; K.pub and the second key are beside it
	socket    string
	gates     []*rotationGate
	approvals *rotationApprovals
	runner    *tools.Runner
	ceremony  tools.KeysetCeremony
	printed   strings.Builder // everything the command printed

	serve      func() (stop func()) // starts the signer
	stop       func()
	active     ed25519.PublicKey // the running signer's key
	signerName string            // of the lines the operator follows

	clock    *jumpClock // the local signer's
	notifier *scriptedNotifier
	human    struct { // the local signer's
		sync.Mutex
		decision string // empty leaves requests pending
		cards    chan lifecycle.Notification
	}

	isOldGatePlayed bool // the transport answers for a gate without the marker
	isGivingUp      bool
	byHand          []string // aliases the operator may have to re-key by hand
}

type rotationBuild struct {
	directory    string
	fingerprints []string
}

var builtGate = sync.OnceValues(func() ([]byte, error) {
	config, err := gatecandidate.ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "gate")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	path := filepath.Join(directory, "gate")
	if _, err := gatecandidate.ResolveOrBuild(config, path, func(out string) error {
		build := exec.Command("go", "build", "-trimpath", "-o", out, "../../src/gate/cmd/sshgate-gate")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("build the gate: %w\n%s", err, output)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
})

// newRotationBuild stages the gate that every sequence of t installs.
func newRotationBuild(t *testing.T) rotationBuild {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the gate runs on Linux only")
	}
	// A real gate has no test seams: its host keys are this machine's.
	fingerprints, err := hostkey.LoadHostFingerprints()
	if err != nil || len(fingerprints) == 0 {
		strictFailOrSkip(t, "no OpenSSH host keys to bind a signed command to: %v", err)
	}
	requireFallbackLedgerUnused(t)
	body, err := builtGate()
	if err != nil {
		t.Fatal(err)
	}
	b := rotationBuild{directory: t.TempDir(), fingerprints: fingerprints}
	if err := os.WriteFile(filepath.Join(b.directory, "gate"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *rotation) writeFile(path string, data []byte, mode os.FileMode) {
	r.t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		r.t.Fatal(err)
	}
}

// newRotation has a signer with key A and three accounts, two of them on one
// host, that accept A. The caller starts the signer.
func newRotation(t *testing.T, build rotationBuild) *rotation {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	directory := t.TempDir()
	// A socket path has room for about 100 bytes, less than a test's TempDir.
	socketDirectory, err := os.MkdirTemp("", "rot")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(socketDirectory) })
	r := &rotation{t: t, ctx: ctx, keyPath: filepath.Join(directory, "keys", "gate.key"), socket: filepath.Join(socketDirectory, "s"),
		clock: &jumpClock{}, signerName: "local signer"}
	r.human.cards = make(chan lifecycle.Notification, 1)
	r.decide(ap.VoteApprove)
	if err := os.Mkdir(filepath.Dir(r.keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sk.GenerateKeyPair(r.keyPath, r.keyPath+".pub"); err != nil {
		t.Fatal(err)
	}
	r.serve = func() func() { return r.serveLocal(filepath.Join(directory, "approvals")) }
	r.approvals = &rotationApprovals{ApprovalClient: &signpkg.ApprovalClient{SocketPath: r.socket}, r: r, released: map[string][]string{}}
	servers, err := registry.New(filepath.Join(directory, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	r.runner = r.newRunner(servers, filepath.Join(build.directory, "gate"))
	r.ceremony = tools.KeysetCeremony{Runner: r.runner, GatePubPath: filepath.Join(directory, "staged", "gate.pub"), Out: io.Discard,
		SigningKeys: func(ctx context.Context) (tools.SigningKeys, error) { return r.approvals.SigningKeys(ctx) },
		Lookup: func(ctx context.Context, servers []aw.ServerQuery) (aw.ServerLookup, error) {
			return r.approvals.ServerLookup(ctx, servers)
		}}
	r.addGate("one-ops", "192.0.2.1", "ops", build.fingerprints[0])
	r.addGate("one-web", "192.0.2.1", "web", build.fingerprints[0])
	r.addGate("two-ops", "192.0.2.2", "ops", build.fingerprints[len(build.fingerprints)-1])
	t.Cleanup(func() {
		if r.stop != nil {
			r.stop()
		}
		if t.Failed() {
			t.Logf("printed:\n%s", r.printed.String())
		}
	})
	return r
}

func (r *rotation) newRunner(servers *registry.Servers, gatePath string) *tools.Runner {
	return &tools.Runner{Servers: servers, Sign: &signpkg.Client{SocketPath: r.socket, Timeout: 15 * time.Second}, Approvals: r.approvals, SSH: r, Phased: r,
		WriteTTLSec: 60, SignerSockPath: r.socket, StagedGatePath: gatePath,
		SyncSleep: func(ctx context.Context, _ time.Duration) error { // the real backoff starts at 250 ms
			select {
			case <-time.After(5 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
}

func (r *rotation) register(alias, host, user, fingerprint string) {
	r.t.Helper()
	if err := r.runner.Servers.Add(alias, registry.Entry{Host: host, Port: 22, User: user, Fingerprint: fingerprint, AddedAt: time.Now()}); err != nil {
		r.t.Fatal(err)
	}
}

// addGate registers an account whose gate accepts K.pub.
func (r *rotation) addGate(alias, host, user, fingerprint string) *rotationGate {
	r.t.Helper()
	g := &rotationGate{r: r, alias: alias, host: host, user: user, dir: r.t.TempDir(), home: r.t.TempDir()}
	g.writings = filepath.Join(g.home, "writings")
	if err := os.Link(r.runner.StagedGatePath, g.binary()); err != nil {
		r.t.Fatal(err)
	}
	r.gates = append(r.gates, g)
	r.register(alias, host, user, fingerprint)
	g.install(0, r.public())
	return g
}

// public is the key in K.
func (r *rotation) public() ed25519.PublicKey {
	r.t.Helper()
	key, err := sk.LoadKey(r.keyPath)
	if err != nil {
		r.t.Fatal(err)
	}
	return key.Public().(ed25519.PublicKey)
}

func (r *rotation) restart() {
	r.t.Helper()
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
	r.active = r.public()
	r.stop = r.serve()
}

// serveLocal starts the local signer as its main.go does, on the key file and
// on the approval store of the runs before it. It is startApprovalStack with
// those two.
func (r *rotation) serveLocal(approvals string) (stop func()) {
	t := r.t
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := sk.LoadKey(r.keyPath)
	must(err)
	audit, err := sk.OpenAuditLog(filepath.Join(filepath.Dir(approvals), "approvals.log"))
	must(err)
	var salt [32]byte
	_, err = rand.Read(salt[:])
	must(err)
	core, err := sk.New(sk.Config{Signer: key, SigningKeyPath: r.keyPath, Backend: sk.StubBackend{}, Audit: audit, RedactSalt: salt, RedactRules: redactrules.Combined()})
	must(err)
	files, err := lifecycle.AcquireFileStore(approvals, uint32(os.Geteuid()))
	must(err)
	clock := r.clock
	const assistTimeout = 5 * time.Second
	legacy, err := lifecycle.NewLegacyService(lifecycle.LegacyConfig{Clock: clock, AuditWriter: core.ApprovalAuditWriter(), AssistTimeout: assistTimeout})
	must(err)
	notifier := newScriptedNotifier(func(card lifecycle.Notification) string {
		r.human.Lock()
		defer r.human.Unlock()
		if r.human.decision == "" {
			select {
			case r.human.cards <- card:
			default: // an edit of the card that the test has not taken yet
			}
		}
		return r.human.decision
	})
	r.notifier = notifier
	runtime, err := sk.NewApprovalRuntime(sk.ApprovalRuntimeConfig{Store: files, Legacy: legacy, NewEngine: func(files lifecycle.Store) (*lifecycle.Engine, error) {
		pool := assist.NewPool(1, assist.Timers{Now: clock.Wall})
		engine, err := lifecycle.New(lifecycle.Config{Clock: clock, Freezer: core.ApprovalFreezer(24 * time.Hour), SnapshotBuilder: core.ApprovalSnapshotBuilder(),
			Minter: core.ApprovalMinter(), XferDigests: core.ApprovalXferDigests(), AuditWriter: core.ApprovalAuditWriter(), Notifier: notifier,
			LegacyService: legacy, Settings: ap.LocalSettings, AssistTimeout: assistTimeout, AssistInputBuilder: assistInput{}, Store: files, AssistPool: pool})
		if err != nil {
			pool.Close()
		}
		return engine, err
	}})
	must(err)
	must(runtime.Status())
	must(core.AttachApprovals(runtime))
	must(notifier.bind(runtime))
	ctx, cancel := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	serving.Go(func() { _ = runtime.Run(ctx) })
	serving.Go(func() {
		if err := (&sk.Server{Path: r.socket, Handler: core, HandlerTimeout: sigwire.SignerHandlerTimeout}).Listen(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("signer: %v", err)
		}
	})
	r.awaitSocket()
	return func() {
		cancel()
		notifier.close()
		_ = runtime.Close()
		serving.Wait()
		_ = core.Close()
		_ = audit.Close()
		if _, _, errs := notifier.seen(); len(errs) != 0 {
			t.Errorf("approval votes failed: %v", errors.Join(errs...))
		}
	}
}

// decide sets what the local signer's human answers from now on.
func (r *rotation) decide(decision string) {
	r.human.Lock()
	defer r.human.Unlock()
	r.human.decision = decision
}

func (r *rotation) awaitSocket() {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if conn, err := net.Dial("unix", r.socket); err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatal("the signer's socket did not appear")
		}
	}
}

// privateKeys are the private keys that the key directory leads to, by public
// key. A .tmp file is no name of a key: no one has seen its public half.
func (r *rotation) privateKeys() map[string]ed25519.PrivateKey {
	r.t.Helper()
	keys := map[string]ed25519.PrivateKey{}
	for name, data := range r.keyFiles() {
		if len(data) == ed25519.PrivateKeySize && !strings.HasSuffix(name, ".tmp") {
			key := ed25519.NewKeyFromSeed(data[:ed25519.SeedSize])
			keys[string(key.Public().(ed25519.PublicKey))] = key
		}
	}
	return keys
}

func (r *rotation) keyFiles() map[string][]byte {
	r.t.Helper()
	entries, err := os.ReadDir(filepath.Dir(r.keyPath))
	if err != nil {
		r.t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(r.keyPath), entry.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		files[entry.Name()] = data
	}
	return files
}

// rotate runs the action of --rotate-key and checks I2.
func (r *rotation) rotate(action sk.RotateKeyAction) sk.KeyFilesResult {
	r.t.Helper()
	before := r.privateKeys()
	result, err := sk.RotateKeyFiles(r.keyPath, r.keyPath+".pub", action)
	if err != nil {
		r.t.Fatalf("--rotate-key=%s: %v", action, err)
	}
	after, files := r.privateKeys(), r.keyFiles()
	isDestroy := action == sk.RotateKeyDestroyOld || action == sk.RotateKeyDestroyNext
	for public, key := range before {
		if _, ok := after[public]; ok {
			continue
		}
		if !isDestroy {
			r.t.Errorf("I2: --rotate-key=%s removed the last copy of a private key", action)
		}
		for name, data := range files {
			if bytes.Contains(data, key.Seed()) {
				r.t.Errorf("I2: after --rotate-key=%s, %s still holds the private key", action, name)
			}
		}
	}
	if isDestroy && len(after) != 1 {
		r.t.Errorf("I2: after --rotate-key=%s the directory leads to %d private keys, want 1", action, len(after))
	}
	return result
}

// --- the operator -------------------------------------------------------------------

func (r *rotation) keyset(verb string, force bool) (int, string) {
	r.t.Helper()
	return r.keysetWith(r.ctx, r.ceremony, verb, force)
}

func (r *rotation) keysetWith(ctx context.Context, ceremony tools.KeysetCeremony, verb string, force bool) (int, string) {
	var out bytes.Buffer
	ceremony.Out = &out
	exit := tools.KeysetCommand(ctx, ceremony, verb, force)
	fmt.Fprintf(&r.printed, "$ sshgate keyset %s\n%s(exit %d)\n", verb, out.String(), exit)
	return exit, out.String()
}

var (
	nextCommand = regexp.MustCompile(`(?m)^(?:Next|Then run|To go on): sshgate keyset (init|switch|prune)$`)
	firstRun    = regexp.MustCompile(`(?m)^(?:These servers may still accept the retired key\. )?Run "sshgate keyset (init|prune)" first`)
	keyAction   = regexp.MustCompile(`--rotate-key=([a-z-]+)`)
	needsHand   = regexp.MustCompile(`(?m)^  (\S+): (?:accepts only a key that no longer exists: re-key it by hand|holds a key this signer does not know)`)
)

// signerSteps are the action and the restart that the command printed for this
// signer.
func (r *rotation) signerSteps(printed string) (action sk.RotateKeyAction, restart bool) {
	lines := strings.Split(printed, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), r.signerName+":") {
			return sk.RotateKeyAction(keyAction.FindStringSubmatch(line)[1]), strings.Contains(lines[i+1], "systemctl restart")
		}
	}
	return "", false
}

// finish starts with verb and does only what each command prints, until one has
// nothing left to do. Then no server may accept any key but the active one.
func (r *rotation) finish(verb string) {
	r.t.Helper()
	const most = 12
	for range most {
		exit, out := r.keyset(verb, false)
		if m := firstRun.FindStringSubmatch(out); m != nil {
			verb = m[1]
			continue
		}
		if strings.Contains(out, "Restart it, then run this command again.") {
			r.restart()
			continue
		}
		rekeyed := false
		seen, _, _ := strings.Cut(out, "\nServers: ")
		for _, m := range needsHand.FindAllStringSubmatch(seen, -1) {
			if !slices.Contains(r.byHand, m[1]) {
				r.t.Fatalf("I4: %s needs re-keying by hand", m[1])
			}
			r.rekey(m[1])
			rekeyed = true
		}
		if rekeyed {
			continue
		}
		next := nextCommand.FindStringSubmatch(out)
		if next != nil && strings.HasPrefix(next[0], "To go on") && !r.isGivingUp {
			verb = next[1]
			continue
		}
		action, restart := r.signerSteps(out)
		if action != "" {
			r.rotate(action)
			if restart {
				r.restart()
			}
		}
		for _, m := range nextCommand.FindAllStringSubmatch(out, -1) {
			if !strings.HasPrefix(m[0], "To go on") {
				next = m
			}
		}
		switch {
		case next != nil && next[1] == "switch" && r.isGivingUp:
			verb = "prune"
		case next != nil:
			verb = next[1]
		case action == sk.RotateKeyDestroyOld:
			verb = "prune" // does it agree that nothing is left?
		case exit == 0 && action == "":
			r.requireDone()
			return
		default:
			r.t.Fatalf("I4: sshgate keyset %s ended with exit %d and names no next command", verb, exit)
		}
	}
	r.t.Fatalf("I4: not finished after %d commands", most)
}

// rekey is what the command prints for a server that no key can reach.
func (r *rotation) rekey(alias string) {
	r.t.Helper()
	staged := readOrEmpty(r.t, r.ceremony.GatePubPath)
	for _, g := range r.gates {
		if g.alias == alias {
			g.install(0, ed25519.PublicKey(staged))
		}
	}
	r.byHand = slices.DeleteFunc(r.byHand, func(name string) bool { return name == alias })
}

func (r *rotation) requireDone() {
	r.t.Helper()
	keys, err := r.approvals.SigningKeys(r.ctx)
	if err != nil || keys.Restart || keys.OtherPrivate {
		r.t.Errorf("at the end the signer says %+v, %v; want one private key and no restart", keys, err)
	}
	if left := r.privateKeys(); len(left) != 1 || left[string(r.active)] == nil {
		r.t.Errorf("at the end the key directory leads to %d private keys, want the active one", len(left))
	}
	for _, g := range r.gates {
		if got := g.accepts(); len(got) != 1 || !got[0].Equal(r.active) {
			r.t.Errorf("at the end %s accepts %d keys, want only the active one", g.alias, len(got))
		}
	}
	if len(r.byHand) != 0 {
		r.t.Errorf("never re-keyed by hand: %v", r.byHand)
	}
	r.check()
}

// check sends an approved write to every reachable server. It runs exactly
// where the running signer's key is accepted.
func (r *rotation) check() {
	r.t.Helper()
	for _, g := range r.gates {
		if g.down {
			continue
		}
		before, prepared := readOrEmpty(r.t, g.writings), g.isPrepared()
		out, err := r.write(g)
		ran := readOrEmpty(r.t, g.writings) != before
		if succeeded := err == nil && out.ExecutionStatus == "succeeded"; succeeded != prepared || ran != prepared {
			r.t.Errorf("signed write on %s: ran %v, result %+v, %v; the server accepts the active key: %v", g.alias, ran, out, err, prepared)
		}
	}
}

func (r *rotation) write(g *rotationGate) (tools.RunOutput, error) {
	return r.runner.Run(r.ctx, tools.RunInput{Alias: g.alias, Command: "echo written >> " + g.writings, Reason: "check the signing key"})
}

// --- the sequences ------------------------------------------------------------------

// undecided starts a command whose approval nobody answers, and returns its
// card and what ends with the command.
func (r *rotation) undecided(ctx context.Context, verb string) (lifecycle.Notification, <-chan int) {
	r.t.Helper()
	r.decide("")
	ended := make(chan int, 1)
	go func() {
		exit, _ := r.keysetWith(ctx, r.ceremony, verb, false)
		ended <- exit
	}()
	select {
	case card := <-r.human.cards:
		return card, ended
	case exit := <-ended:
		r.t.Fatalf("sshgate keyset %s ended with %d and asked nobody", verb, exit)
	case <-r.ctx.Done():
		r.t.Fatal("no approval card")
	}
	panic("unreachable")
}

// approveLate taps Approve on the only card there is.
func (r *rotation) approveLate(card lifecycle.Notification) {
	n := r.notifier
	n.mu.Lock()
	message := n.nextID
	n.voted[card.Handle] = true
	n.votes.Add(1)
	n.mu.Unlock()
	n.vote(card.Handle, card.Challenge, message, ap.VoteApprove)
}

// requireSets compares what each server accepts, "A", "AB" and so on, with
// the keys in the order they were made.
func (r *rotation) requireSets(keys []ed25519.PublicKey, want ...string) {
	r.t.Helper()
	for i, g := range r.gates {
		var got strings.Builder
		for _, public := range g.accepts() {
			got.WriteByte("?ABC"[1+slices.IndexFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(public) })])
		}
		if got.String() != want[i] {
			r.t.Fatalf("%s accepts %s, want %s", g.alias, got.String(), want[i])
		}
	}
}

// expect runs a command whose exit code and text the sequence depends on.
func (r *rotation) expect(verb string, wantExit int, texts ...string) string {
	r.t.Helper()
	exit, out := r.keyset(verb, false)
	if exit != wantExit {
		r.t.Fatalf("sshgate keyset %s: exit %d, want %d", verb, exit, wantExit)
	}
	for _, text := range texts {
		if !strings.Contains(out, text) {
			r.t.Fatalf("sshgate keyset %s did not print %q", verb, text)
		}
	}
	return out
}

// prepare makes B and brings it to every server; switchTo goes on until B signs.
func (r *rotation) prepare() []ed25519.PublicKey {
	r.t.Helper()
	made := r.rotate(sk.RotateKeyNew)
	r.expect("init", 0, "Next: sshgate keyset switch")
	return []ed25519.PublicKey{made.Active, made.Other}
}

func (r *rotation) prepareAndSwitch() []ed25519.PublicKey {
	r.t.Helper()
	keys := r.prepare()
	r.rotate(sk.RotateKeyUseNext)
	r.restart()
	return keys
}

// pruneAndDestroy ends a rotation but for the servers that are down.
func (r *rotation) pruneAndDestroy() {
	r.t.Helper()
	if _, out := r.keyset("prune", true); !strings.Contains(out, "--rotate-key=destroy-old") {
		r.t.Fatal("prune --force-prune did not print destroy-old")
	}
	r.rotate(sk.RotateKeyDestroyOld)
}

func once(hook func(line string) error) func(string) error {
	var did bool
	return func(line string) error {
		if did {
			return nil
		}
		did = true
		return hook(line)
	}
}

func lose(string) error { return errNetwork }

// rotationStops are the stops of the plan's section 4 that a test can cause.
// Each leaves the signer running, and says which command was interrupted.
var rotationStops = []struct {
	name string
	run  func(r *rotation) (verb string)
}{
	{"none", func(r *rotation) string { return "init" }},
	{"new_crashed", func(r *rotation) string { // before the new key has its name
		r.writeFile(r.keyPath+".next.tmp", make([]byte, ed25519.PrivateKeySize), 0o600)
		first := r.rotate(sk.RotateKeyNew)
		if err := os.Remove(r.keyPath + ".next.pub"); err != nil { // and before its public file
			r.t.Fatal(err)
		}
		if second := r.rotate(sk.RotateKeyNew); !second.Other.Equal(first.Other) || readOrEmpty(r.t, r.keyPath+".next.pub") != string(first.Other) {
			r.t.Error("the second --rotate-key=new did not finish the first")
		}
		return "init"
	}},
	{"next_key_lost", func(r *rotation) string {
		keys := r.prepare()
		if err := os.Remove(r.keyPath + ".next"); err != nil {
			r.t.Fatal(err)
		}
		r.check()
		r.expect("init", 1, "damaged or gone", "Then run: sshgate keyset prune")
		r.finish("init") // gives B up
		r.requireSets(keys, "A", "A", "A")
		return "init"
	}},
	{"next_key_damaged", func(r *rotation) string {
		r.prepare()
		r.writeFile(r.keyPath+".next", []byte("damaged"), 0o600)
		r.finish("switch")
		return "init"
	}},
	{"declined", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		r.decide(ap.VoteDeny)
		r.expect("init", 1, "it was declined.")
		r.decide(ap.VoteApprove)
		return "init"
	}},
	{"expired", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		_, ended := r.undecided(r.ctx, "init")
		r.clock.Jump(5*time.Minute + time.Second)
		if exit := <-ended; exit != 1 || !strings.Contains(r.printed.String(), "it expired before anyone approved it.") {
			r.t.Error("the command did not say that its approval expired")
		}
		r.clock = &jumpClock{} // the gates have the real time
		r.restart()
		r.decide(ap.VoteApprove)
		return "init"
	}},
	{"killed_while_waiting", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		ctx, kill := context.WithCancel(r.ctx)
		card, ended := r.undecided(ctx, "init")
		kill()
		<-ended
		r.approveLate(card)
		r.decide(ap.VoteApprove)
		r.check()
		for _, g := range r.gates {
			if g.updates != 0 || len(g.accepts()) != 1 {
				r.t.Errorf("%s: a tap after the command's end sent an update", g.alias)
			}
		}
		return "init"
	}},
	{"claim_answer_lost", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		claims := 0
		r.approvals.claimed = func() error {
			if claims++; claims == 1 {
				return aw.ErrResponseLost
			}
			return nil
		}
		r.expect("init", 0) // the claim loop had the same bytes again
		r.approvals.claimed = nil
		if claims != 2 {
			r.t.Errorf("%d claims, want 2", claims)
		}
		return "init"
	}},
	{"claim_answer_lost_and_killed", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		ctx, kill := context.WithCancel(r.ctx)
		r.approvals.claimed = func() error { kill(); return aw.ErrResponseLost }
		r.keysetWith(ctx, r.ceremony, "init", false)
		r.approvals.claimed = nil
		return "init"
	}},
	{"line_lost", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.gates[1].before = once(lose)
		r.expect("init", 1, "Then run: sshgate keyset init")
		r.requireSets(keys, "AB", "A", "AB") // the third was asked for again
		return "init"
	}},
	{"line_answer_lost", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.gates[1].after = once(lose)
		r.expect("init", 0, "one-web ended this batch") // the second probe decides
		r.requireSets(keys, "AB", "AB", "AB")
		return "init"
	}},
	{"change_always_dropped", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		g := r.gates[0]
		g.before = lose
		r.expect("init", 1, "Not done: 1 of 3\n  one-ops: ", "does not block the rotation")
		r.requireSets(keys, "A", "AB", "AB")
		g.before = nil
		r.expect("init", 0)
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		g.before = lose
		r.expect("prune", 1, "Not done: 1 of 3\n  one-ops: ", "--force-prune")
		r.requireSets(keys, "AB", "B", "B")
		g.before = nil
		return "prune"
	}},
	{"host_away_during_init", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.gates[2].down = true
		r.expect("init", 1, "two-ops: unreachable")
		r.check()
		r.gates[2].down = false
		r.requireSets(keys, "AB", "AB", "A")
		return "init"
	}},
	{"host_away_until_the_switch", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.gates[2].down = true
		r.expect("init", 1)
		r.expect("switch", 1, "--rotate-key=use-next")
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		r.gates[2].down = false
		r.requireSets(keys, "AB", "AB", "A")
		return "switch"
	}},
	{"window_ends_in_the_batch", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.runner.Clock = r.clock
		r.gates[0].after = once(func(string) error { r.clock.Jump(10 * time.Minute); return nil })
		// The second server's line is not sent. The third one's comes from an
		// approval in the future of its gate, which refuses it.
		r.expect("init", 1, "one-web ended this batch", "(0 of 1)")
		r.requireSets(keys, "AB", "A", "A")
		r.runner.Clock, r.clock = nil, &jumpClock{}
		r.restart()
		return "init"
	}},
	{"two_operators", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		// Both have asked every server before either sends, and their lines
		// start two gate processes at once.
		var arrived sync.WaitGroup
		arrived.Add(2)
		for i, g := range r.gates {
			g.racing = true
			g.before = func(string) error {
				if i == 0 {
					arrived.Done()
					arrived.Wait()
				}
				return nil
			}
		}
		other := r.ceremony
		servers, err := registry.New(r.runner.Servers.Path())
		if err != nil {
			r.t.Fatal(err)
		}
		if err := servers.Load(); err != nil {
			r.t.Fatal(err)
		}
		other.Runner = r.newRunner(servers, r.runner.StagedGatePath)
		var operators sync.WaitGroup
		exits, outputs := make([]int, 2), make([]bytes.Buffer, 2)
		for i, ceremony := range []tools.KeysetCeremony{r.ceremony, other} {
			ceremony.Out = &outputs[i]
			operators.Go(func() { exits[i] = tools.KeysetCommand(r.ctx, ceremony, "init", false) })
		}
		operators.Wait()
		for _, g := range r.gates {
			g.racing, g.before = false, nil
			g.checkChange()
			if len(g.accepts()) != 2 || g.updates != 2 {
				r.t.Errorf("%s accepts %d keys after %d updates, want 2 and 2", g.alias, len(g.accepts()), g.updates)
			}
		}
		for i := range exits {
			fmt.Fprintf(&r.printed, "operator %d (exit %d):\n%s", i+1, exits[i], outputs[i].String())
		}
		if exits[0]+exits[1] > 1 {
			r.t.Errorf("exits %v: both operators failed", exits)
		}
		return "init"
	}},
	{"two_aliases_for_one_gate", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		first := r.gates[0]
		entry, _ := r.runner.Servers.Get(first.alias)
		r.register("again", first.host, first.user, entry.Fingerprint)
		r.expect("init", 0) // prev_seq refused the second update, and the probe shows the target
		if first.updates != 2 {
			r.t.Errorf("%d updates reached the gate, want 2", first.updates)
		}
		return "switch"
	}},
	{"update_for_the_other_account", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.gates[0].before = once(func(line string) error {
			var out bytes.Buffer
			if exit, err := r.gates[1].exec(r.ctx, line, nil, &out, &out); err != nil || exit != 65 {
				r.t.Errorf("the other account's gate took the update: exit %d, %v, %s", exit, err, out.String())
			}
			return errNetwork
		})
		r.expect("init", 1)
		r.requireSets(keys, "A", "AB", "AB")
		return "init"
	}},
	{"use_next_crashed_before_the_rename", func(r *rotation) string {
		keys := r.prepare()
		r.crashUseNext(keys, false)
		r.restart()
		if !r.active.Equal(keys[0]) {
			r.t.Error("B signs before the switch is done")
		}
		return "switch"
	}},
	{"use_next_crashed_after_the_rename", func(r *rotation) string {
		keys := r.prepare()
		r.crashUseNext(keys, true)
		r.check() // the running signer has A
		if result := r.rotate(sk.RotateKeyUseNext); !result.AlreadyDone || readOrEmpty(r.t, r.keyPath+".pub") != string(keys[1]) {
			r.t.Error("use-next again did not repair the public files")
		}
		r.restart()
		return "switch"
	}},
	{"use_next_crashed_after_the_rename_and_restarted", func(r *rotation) string {
		r.crashUseNext(r.prepare(), true)
		r.restart()
		return "switch"
	}},
	{"switched_without_a_restart", func(r *rotation) string {
		r.prepare()
		r.rotate(sk.RotateKeyUseNext)
		r.check() // A signs
		r.expect("switch", 1, "Restart it, then run this command again.")
		return "switch"
	}},
	{"key_file_damaged_while_the_signer_runs", func(r *rotation) string {
		r.prepare()
		key := readOrEmpty(r.t, r.keyPath)
		r.writeFile(r.keyPath, []byte("damaged"), 0o600)
		r.check() // the running signer still has A
		if out := r.expect("switch", 1, "Don't restart it: it would not start."); strings.Contains(out, "one-ops") {
			r.t.Error("a server was asked")
		}
		r.writeFile(r.keyPath, []byte(key), 0o600)
		return "switch"
	}},
	{"switched_before_init", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		return "init"
	}},
	{"old_gate_switched_too_early", func(r *rotation) string {
		g := r.gates[2]
		r.installOldGate(g)
		r.check()
		r.rotate(sk.RotateKeyNew)
		r.expect("init", 1, "two-ops: gate is older than v0.4: update it first")
		r.expect("switch", 1, "UPDATE THIS GATE FIRST")
		r.rotate(sk.RotateKeyUseNext) // against that advice
		r.restart()
		r.check()
		if _, err := r.updateGate(g); err == nil {
			r.t.Fatal("the old gate took an update that its key did not sign")
		}
		r.rotate(sk.RotateKeyUseOld)
		r.restart()
		if _, err := r.updateGate(g); err != nil {
			r.t.Fatalf("update the old gate after use-old: %v", err)
		}
		return "init"
	}},
	{"old_gate_after_the_first_key_set", func(r *rotation) string {
		r.prepare()
		staged := r.runner.StagedGatePath
		r.runner.StagedGatePath, _ = r.oldGate()
		if _, err := r.updateGate(r.gates[0]); err == nil {
			r.t.Error("a gate with a key set installed a gate that can't read it")
		}
		r.runner.StagedGatePath = staged
		return "switch"
	}},
	{"signed_by_A_before_the_restart", func(r *rotation) string {
		r.prepare()
		g := r.gates[0]
		capture := func() (line string) {
			g.before = func(sent string) error { line = sent; return errNetwork }
			defer func() { g.before = nil }()
			_, _ = r.write(g)
			return line
		}
		deliver := func(line string, wantExit int) {
			before := readOrEmpty(r.t, g.writings)
			var out bytes.Buffer
			exit, err := g.exec(r.ctx, line, nil, &out, &out)
			if ran := readOrEmpty(r.t, g.writings) != before; err != nil || exit != wantExit || ran != (wantExit == 0) {
				r.t.Errorf("a line signed by A: exit %d, ran %v, %v, %s; want exit %d", exit, ran, err, out.String(), wantExit)
			}
		}
		early, late := capture(), capture()
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		deliver(early, 0)
		r.expect("prune", 0, "--rotate-key=destroy-old")
		deliver(late, 65)
		return "prune"
	}},
	{"write_approved_before_the_restart", func(r *rotation) string {
		keys := r.prepare()
		r.approvals.claiming = r.switchOnce()
		r.gates[0].before = func(line string) error {
			if _, payload, err := sigwire.DecodeSigned(line); err != nil || payload.Kid != sigwire.KeyID(keys[1]) {
				r.t.Errorf("signed by %q (%v), want B", payload.Kid, err)
			}
			return nil
		}
		if out, err := r.write(r.gates[0]); err != nil || out.ExecutionStatus != "succeeded" {
			r.t.Errorf("a write approved before the restart: %+v, %v", out, err)
		}
		r.gates[0].before = nil
		return "switch"
	}},
	{"init_approved_before_the_restart", func(r *rotation) string {
		r.rotate(sk.RotateKeyNew)
		r.approvals.claiming = r.switchOnce()
		r.keyset("init", false)
		return "init"
	}},
	{"host_added", func(r *rotation) string {
		r.prepare()
		// As `sshgate add` does: the staged key goes to the server.
		entry, _ := r.runner.Servers.Get("one-ops")
		added := r.addGate("three-ops", "192.0.2.3", "ops", entry.Fingerprint)
		added.install(0, ed25519.PublicKey(readOrEmpty(r.t, r.ceremony.GatePubPath)))
		return "init"
	}},
	{"host_added_after_the_switch", func(r *rotation) string {
		r.prepareAndSwitch()
		r.expect("switch", 0)
		entry, _ := r.runner.Servers.Get("one-ops")
		added := r.addGate("three-ops", "192.0.2.3", "ops", entry.Fingerprint)
		added.install(0, ed25519.PublicKey(readOrEmpty(r.t, r.ceremony.GatePubPath)))
		return "prune"
	}},
	{"prune_interrupted", func(r *rotation) string {
		keys := r.prepareAndSwitch()
		r.gates[1].before = once(lose)
		r.expect("prune", 1, "Then run: sshgate keyset prune")
		r.requireSets(keys, "B", "AB", "B")
		return "prune"
	}},
	{"use_old_after_a_prune_began", func(r *rotation) string {
		keys := r.prepareAndSwitch()
		r.gates[1].before = once(lose)
		r.expect("prune", 1)
		r.rotate(sk.RotateKeyUseOld)
		r.restart()
		r.check()
		r.expect("init", 0)
		r.requireSets(keys, "BA", "AB", "BA")
		return "init"
	}},
	{"use_old_and_B_given_up_after_a_prune_began", func(r *rotation) string {
		keys := r.prepareAndSwitch()
		r.gates[1].before = once(lose)
		r.expect("prune", 1)
		r.rotate(sk.RotateKeyUseOld)
		r.restart()
		r.isGivingUp = true
		r.finish("prune")
		r.requireSets(keys, "A", "A", "A")
		r.isGivingUp = false
		return "init"
	}},
	{"A_destroyed_too_early", func(r *rotation) string {
		keys := []ed25519.PublicKey{r.public(), r.rotate(sk.RotateKeyNew).Other}
		r.gates[2].down = true
		r.expect("init", 1)
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		r.pruneAndDestroy() // forced: it named two-ops
		r.gates[2].down = false
		r.requireSets(keys, "B", "B", "A")
		r.byHand = []string{"two-ops"}
		return "prune"
	}},
	{"host_returns_after_destroy_old", func(r *rotation) string {
		keys := r.prepareAndSwitch()
		r.gates[2].down = true
		r.pruneAndDestroy()
		r.gates[2].down = false
		r.requireSets(keys, "B", "B", "AB")
		return "prune"
	}},
	{"B_given_up_after_init", func(r *rotation) string {
		keys := r.prepare()
		r.isGivingUp = true
		r.finish("prune")
		r.requireSets(keys, "A", "A", "A")
		r.isGivingUp = false
		return "init" // with a new key
	}},
	{"destroy_old_crashed", func(r *rotation) string {
		r.prepareAndSwitch()
		r.expect("prune", 0, "--rotate-key=destroy-old")
		if err := os.Remove(r.keyPath + ".old"); err != nil {
			r.t.Fatal(err)
		}
		r.check()
		if !r.rotate(sk.RotateKeyDestroyOld).AlreadyDone {
			r.t.Error("destroy-old again did not say that it was done")
		}
		return "prune"
	}},
	{"destroy_next_crashed", func(r *rotation) string {
		keys := r.prepare()
		r.writeFile(r.keyPath+".old.pub", keys[1], 0o644)
		r.check()
		if err := os.Remove(r.keyPath + ".next"); err != nil {
			r.t.Fatal(err)
		}
		r.check()
		r.rotate(sk.RotateKeyDestroyNext)
		r.finish("prune")
		return "init"
	}},
	{"new_while_a_late_host_accepts_A", func(r *rotation) string {
		r.prepareAndSwitch()
		r.gates[2].down = true
		r.pruneAndDestroy()
		r.expect("init", 1, "These servers may still accept the retired key.", "two-ops")
		r.rotate(sk.RotateKeyNew) // against that warning: the signer forgets A
		r.gates[2].down = false
		r.byHand = []string{"two-ops"}
		return "init"
	}},
	{"restored_from_before_the_switch", func(r *rotation) string {
		r.prepare()
		backup := r.keyFiles()
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		r.expect("prune", 0)
		r.restore(backup)
		return "init"
	}},
	{"restored_from_before_new", func(r *rotation) string {
		backup := r.keyFiles()
		r.prepareAndSwitch()
		r.expect("prune", 0)
		r.restore(backup)
		r.byHand = []string{"one-ops", "one-web", "two-ops"}
		return "init"
	}},
}

// crashUseNext leaves the files of a use-next that ended just before or just
// after its rename.
func (r *rotation) crashUseNext(keys []ed25519.PublicKey, renamed bool) {
	r.t.Helper()
	r.writeFile(r.keyPath+".pub.tmp", keys[1], 0o644)
	r.writeFile(r.keyPath+".old.pub", keys[0], 0o644)
	err := os.Link(r.keyPath, r.keyPath+".old")
	if renamed {
		err = errors.Join(err, os.Rename(r.keyPath+".next", r.keyPath))
	}
	if err != nil {
		r.t.Fatal(err)
	}
}

// switchOnce puts B in charge between an approval and its claim.
func (r *rotation) switchOnce() func() error {
	return func() error {
		r.approvals.claiming = nil
		r.rotate(sk.RotateKeyUseNext)
		r.restart()
		return nil
	}
}

func (r *rotation) restore(backup map[string][]byte) {
	r.t.Helper()
	for name := range r.keyFiles() {
		if err := os.Remove(filepath.Join(filepath.Dir(r.keyPath), name)); err != nil {
			r.t.Fatal(err)
		}
	}
	for name, data := range backup {
		mode := os.FileMode(0o600)
		if strings.HasSuffix(name, ".pub") {
			mode = 0o644
		}
		r.writeFile(filepath.Join(filepath.Dir(r.keyPath), name), data, mode)
	}
	r.restart()
}

// oldGate stages a gate from before key sets: the released one, as long as
// that is one. Later it is this tree's gate without the marker, and the
// transport answers its key set verbs as such a gate would.
func (r *rotation) oldGate() (path string, isPlayed bool) {
	r.t.Helper()
	body, err := os.ReadFile("../../dist/gate/sshgate-gate-linux-amd64")
	if err != nil {
		r.t.Fatal(err)
	}
	if isPlayed = bytes.Contains(body, []byte(gateCapsMarker)); isPlayed {
		body = bytes.ReplaceAll([]byte(readOrEmpty(r.t, r.runner.StagedGatePath)), []byte(gateCapsMarker), bytes.Repeat([]byte("-"), len(gateCapsMarker)))
	}
	path = filepath.Join(r.t.TempDir(), "old-gate")
	r.writeFile(path, body, 0o755)
	return path, isPlayed
}

func (r *rotation) installOldGate(g *rotationGate) {
	r.t.Helper()
	path, isPlayed := r.oldGate()
	r.isOldGatePlayed = isPlayed
	if err := os.Rename(path, g.binary()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rotation) updateGate(g *rotationGate) (tools.UpdateGateOutput, error) {
	return r.runner.UpdateGate(r.ctx, tools.UpdateGateInput{Alias: g.alias, Reason: "bring the gate to this version"})
}

// rotationStates are the states of the key files. set runs from S0 with key A
// and returns B. hosts are the sets that a server can hold then.
var rotationStates = []struct {
	name  string
	hosts []string
	set   func(r *rotation) (b ed25519.PublicKey)
}{
	{"S1", []string{"A", "AB", "B"}, func(r *rotation) ed25519.PublicKey { return r.rotate(sk.RotateKeyNew).Other }},
	{"S2", []string{"A", "AB", "B"}, func(r *rotation) ed25519.PublicKey {
		r.rotate(sk.RotateKeyNew)
		return r.rotate(sk.RotateKeyUseNext).Active
	}},
	{"S3_after_destroy_old", []string{"AB", "B", "A"}, func(r *rotation) ed25519.PublicKey {
		r.rotate(sk.RotateKeyNew)
		b := r.rotate(sk.RotateKeyUseNext).Active
		r.rotate(sk.RotateKeyDestroyOld)
		return b
	}},
	{"S3_after_destroy_next", []string{"A", "AB", "B"}, func(r *rotation) ed25519.PublicKey {
		b := r.rotate(sk.RotateKeyNew).Other
		r.rotate(sk.RotateKeyDestroyNext)
		return b
	}},
	{"S1_without_its_private_key", []string{"A", "AB", "B"}, func(r *rotation) ed25519.PublicKey {
		b := r.rotate(sk.RotateKeyNew).Other
		if err := os.Remove(r.keyPath + ".next"); err != nil {
			r.t.Fatal(err)
		}
		return b
	}},
}

// TestRotationResumesFromEveryStop: whatever stopped a rotation, the commands
// that `sshgate keyset` names lead to its end.
func TestRotationResumesFromEveryStop(t *testing.T) {
	build := newRotationBuild(t)
	for _, stop := range rotationStops {
		t.Run(stop.name, func(t *testing.T) {
			t.Parallel()
			r := newRotation(t, build)
			r.restart()
			verb := stop.run(r)
			r.check()
			r.finish(verb)
		})
	}
	verbs := []string{"init", "switch", "prune"}
	for _, state := range rotationStates {
		for i := range 27 { // every state of three servers, whichever has which
			if i%3 > i/3%3 || i/3%3 > i/9 {
				continue
			}
			held := []string{state.hosts[i%3], state.hosts[i/3%3], state.hosts[i/9]}
			t.Run(state.name+"/"+strings.Join(held, "_"), func(t *testing.T) {
				t.Parallel()
				r := newRotation(t, build)
				a := r.public()
				b := state.set(r)
				r.restart()
				for j, g := range r.gates {
					switch held[j] {
					case "A":
						g.install(uint64(2*(j%2)), a) // legacy, or after a rotation that was given up
					case "AB":
						if j == 1 {
							g.install(3, b, a) // B went and came back
						} else {
							g.install(1, a, b)
						}
					case "B":
						g.install(2, b)
					}
					// A server with only a key that nothing can sign with.
					if keys := r.privateKeys(); held[j] == "A" && keys[string(a)] == nil || held[j] == "B" && keys[string(b)] == nil {
						r.byHand = append(r.byHand, g.alias)
					}
				}
				r.check()
				r.finish(verbs[(i+i/3+i/9)%3])
			})
		}
	}
}

// TestRotationHosted is one rotation with the signer server behind the local
// daemon as its forwarder. The human votes in the server's own approval pages.
func TestRotationHosted(t *testing.T) {
	r := newRotation(t, newRotationBuild(t))
	r.signerName = "signer server"
	database, err := sqlitestore.Open(filepath.Join(t.TempDir(), "hosted.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	for _, id := range []string{"client", "operator"} {
		if err := database.CreateUser(r.ctx, &store.User{ID: id, Username: id, Role: "operator", CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	auth, err := hosted.NewAuthManager(database, hosted.AuthConfig{RPID: "localhost", RPOrigins: []string{"https://localhost"}, SessionTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	session, err := auth.IssueSession(r.ctx, "operator")
	if err != nil {
		t.Fatal(err)
	}
	human := &hostedAuthority{t: t, db: database, clock: elapsedtest.NewFake(time.Now()), session: session.ID}

	var mu sync.RWMutex // over human.server
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		mu.RLock()
		server := human.server
		mu.RUnlock()
		server.ServeHTTP(w, request)
	}))
	t.Cleanup(web.Close)
	r.serve = func() func() {
		key, err := sk.LoadKey(r.keyPath)
		if err != nil {
			t.Fatal(err)
		}
		core, err := sk.New(sk.Config{Signer: key, SigningKeyPath: r.keyPath, Audit: sk.NewAppendOnlySink(io.Discard)})
		if err != nil {
			t.Fatal(err)
		}
		server := hosted.NewServer("test-key", database, log.New(io.Discard, "", 0))
		server.MachineClientID, server.RequiredApprovals = "client", 1
		if err := server.StartApprovals(database, core, sk.NewAppendOnlySink(io.Discard), hosted.OrdinaryConfig{Validity: time.Hour, Retention: 48 * time.Hour,
			ReportHorizon: time.Hour, LegacyTTL: time.Hour, AssistTimeout: 100 * time.Millisecond, MaxFullRows: 100, MaxRows: 200}); err != nil {
			t.Fatal(err)
		}
		server.AttachHuman(&hosted.HumanAPI{Auth: auth, Store: database})
		mu.Lock()
		human.server = server
		mu.Unlock()
		return func() { server.Close(); core.Close() }
	}
	r.restart()
	daemon := startHostedDaemon(t, web.URL, web.Client().Transport)
	r.approvals.ApprovalClient = &signpkg.ApprovalClient{SocketPath: daemon.socket}
	var votes sync.WaitGroup
	t.Cleanup(votes.Wait)
	r.approvals.submitted = func(id string) {
		votes.Go(func() {
			if err := human.approve(id); err != nil {
				t.Errorf("approve in the signer server's pages: %v", err)
			}
		})
	}
	a := r.public()
	defer func() { // also when finish gives up
		if r.active.Equal(a) {
			t.Error("the signer server still signs with the first key")
			t.Log("MUTATION-EFFECT hosted-rotation-keeps-the-first-key")
		}
	}()
	r.check()
	r.finish("init")
	r.requireSets([]ed25519.PublicKey{a, r.active}, "B", "B", "B")
}
