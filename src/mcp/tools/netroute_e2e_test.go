//go:build linux && jail_e2e

package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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

	"github.com/karthikeyan5/sshgate/internal/srcmut"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/gate/confine/jailmut"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	stageIHostFP        = "SHA256:stageINetworkHostFingerprintAAAAAAAAAAAAAAAAAA"
	stageIPlantedSecret = "AKIA1234567890ABCDEF"
	stageIPinAllow      = "profile=ro-v1\nnet=allow\n"
	stageIPinDeny       = "profile=ro-v1\nnet=deny\n"
)

var (
	stageIBuildOnce sync.Once
	stageIBuildErr  error
	stageIBinRoot   string
	stageIGateBin   string
	stageIOldBin    string
	stageIProbeDir  string
)

func TestMain(m *testing.M) {
	syscall.Umask(0o022)
	if os.Getenv("GORACE") == "" {
		_ = os.Setenv("GORACE", "atexit_sleep_ms=0")
	}
	base, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: user cache dir:", err)
		os.Exit(2)
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: create user cache dir:", err)
		os.Exit(2)
	}
	tmp, err := os.MkdirTemp(base, "sshgate-mcp-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: temp dir:", err)
		os.Exit(2)
	}
	_ = os.Setenv("TMPDIR", tmp)
	code := m.Run()
	if stageIBinRoot != "" {
		_ = os.RemoveAll(stageIBinRoot)
	}
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}

func stageIBinaries(t *testing.T) (gateBin, oldBin, probeDir string) {
	t.Helper()
	stageIBuildOnce.Do(func() {
		base, err := os.UserCacheDir()
		if err != nil {
			stageIBuildErr = err
			return
		}
		root, err := os.MkdirTemp(base, "sshgate-stagei-bins-")
		if err != nil {
			stageIBuildErr = err
			return
		}
		if err := os.Chmod(root, 0o755); err != nil {
			stageIBuildErr = err
			return
		}
		stageIBinRoot = root

		// Reuse a precompiled sshgate-gate.test from jailmut when its buildinfo
		// tags/ldflags match this test binary's jailmut.BuildFlags() verbatim.
		if preGate := os.Getenv("SSHGATE_JAIL_STAGEI_GATE_BIN"); preGate != "" {
			if err := verifyPrebuiltStageIGate(preGate, jailmut.BuildFlags()); err != nil {
				stageIBuildErr = fmt.Errorf("verify prebuilt gate test binary %s: %w", preGate, err)
				return
			}
			stageIGateBin = preGate
		} else {
			// Build the gate package test binary with the exact same jailmut hooks
			// active in this test binary. Merge -tags= into a single flag so
			// jail_e2e is never overwritten by jail_mutation.
			stageIGateBin = filepath.Join(root, "sshgate-gate.test")
			tags := []string{"jail_e2e"}
			var extra []string
			for _, fl := range jailmut.BuildFlags() {
				if rest, ok := strings.CutPrefix(fl, "-tags="); ok {
					for _, tag := range strings.Split(rest, ",") {
						if tag != "" && !slices.Contains(tags, tag) {
							tags = append(tags, tag)
						}
					}
					continue
				}
				extra = append(extra, fl)
			}
			args := []string{"test", "-c", "-tags=" + strings.Join(tags, ",")}
			args = append(args, extra...)
			args = append(args, "-o", stageIGateBin, "../../gate/cmd/sshgate-gate")
			cmd := exec.Command("go", args...)
			if out, err := cmd.CombinedOutput(); err != nil {
				stageIBuildErr = fmt.Errorf("build gate test binary: %w\n%s", err, out)
				return
			}
		}

		// Build (or reuse from prebuilt tools dir) the pre-P4.2 legacy gate fixture.
		stageIOldBin = filepath.Join(root, "oldgate")
		toolsDir := os.Getenv("SSHGATE_JAIL_TEST_TOOLS_DIR")
		if pre := filepath.Join(toolsDir, "oldgate"); toolsDir != "" && regularFileExists(pre) {
			if err := copyStageITool(pre, stageIOldBin); err != nil {
				stageIBuildErr = fmt.Errorf("copy prebuilt oldgate fixture: %w", err)
				return
			}
		} else {
			cmd := exec.Command("go", "build", "-o", stageIOldBin, "./testdata/oldgate")
			if out, err := cmd.CombinedOutput(); err != nil {
				stageIBuildErr = fmt.Errorf("build oldgate fixture: %w\n%s", err, out)
				return
			}
		}

		// Build (or reuse) netprobe and install it under read-classified names cat and stat.
		stageIProbeDir = filepath.Join(root, "probes")
		if err := os.MkdirAll(stageIProbeDir, 0o755); err != nil {
			stageIBuildErr = err
			return
		}
		catBin := filepath.Join(stageIProbeDir, "cat")
		if pre := filepath.Join(toolsDir, "netprobe"); toolsDir != "" && regularFileExists(pre) {
			if err := copyStageITool(pre, catBin); err != nil {
				stageIBuildErr = fmt.Errorf("copy prebuilt netprobe fixture: %w", err)
				return
			}
		} else {
			cmd := exec.Command("go", "build", "-o", catBin, "./testdata/netprobe")
			if out, err := cmd.CombinedOutput(); err != nil {
				stageIBuildErr = fmt.Errorf("build netprobe fixture: %w\n%s", err, out)
				return
			}
		}
		if err := os.Chmod(catBin, 0o755); err != nil {
			stageIBuildErr = err
			return
		}
		statBin := filepath.Join(stageIProbeDir, "stat")
		if err := os.Link(catBin, statBin); err != nil {
			data, rerr := os.ReadFile(catBin)
			if rerr != nil {
				stageIBuildErr = rerr
				return
			}
			if werr := os.WriteFile(statBin, data, 0o755); werr != nil {
				stageIBuildErr = werr
				return
			}
		}
	})
	if stageIBuildErr != nil {
		t.Fatalf("stage I fixtures: %v", stageIBuildErr)
	}
	return stageIGateBin, stageIOldBin, stageIProbeDir
}

func regularFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func copyStageITool(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
}

func verifyPrebuiltStageIGate(binPath string, wantFlags []string) error {
	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		return err
	}
	var gotTags, gotLdflags string
	for _, s := range info.Settings {
		switch s.Key {
		case "-tags":
			gotTags = s.Value
		case "-ldflags":
			gotLdflags = s.Value
		}
	}
	tagsList := strings.Split(gotTags, ",")
	if !slices.Contains(tagsList, "jail_e2e") {
		return fmt.Errorf("prebuilt binary missing jail_e2e tag (%q)", gotTags)
	}
	wantMut := false
	wantLd := ""
	for _, fl := range wantFlags {
		if rest, ok := strings.CutPrefix(fl, "-tags="); ok {
			if slices.Contains(strings.Split(rest, ","), "jail_mutation") {
				wantMut = true
			}
		}
		if rest, ok := strings.CutPrefix(fl, "-ldflags="); ok {
			wantLd = rest
		}
	}
	if slices.Contains(tagsList, "jail_mutation") != wantMut {
		return fmt.Errorf("prebuilt binary jail_mutation=%v, want %v", slices.Contains(tagsList, "jail_mutation"), wantMut)
	}
	if strings.TrimSpace(gotLdflags) != strings.TrimSpace(wantLd) {
		return fmt.Errorf("prebuilt binary ldflags=%q, want %q", gotLdflags, wantLd)
	}
	return nil
}

type stageILane2Config struct {
	BinDir      string            `json:"bin_dir"`
	TrustedUIDs []uint32          `json:"trusted_uids"`
	Endpoints   map[string]string `json:"endpoints"`
}

type stageIGateConfig struct {
	Dir               string             `json:"Dir"`
	ABI               string             `json:"ABI,omitempty"`
	HostFPs           []string           `json:"HostFPs,omitempty"`
	Absent            bool               `json:"Absent,omitempty"`
	Lane2             *stageILane2Config `json:"Lane2,omitempty"`
	Lane2IsolationDir string             `json:"Lane2IsolationDir,omitempty"`
}

// subprocessGateSSH drives either the compiled gate test binary or the
// pre-P4.2 oldgate fixture over SSH_ORIGINAL_COMMAND.
type subprocessGateSSH struct {
	mu       sync.Mutex
	bin      string
	oldGate  bool
	oldMode  string
	cfg      stageIGateConfig
	pathEnv  string
	calls    []string
	onBefore func(cmd string)
}

func (s *subprocessGateSSH) Run(ctx context.Context, _, _ string, _ int, command string) ([]byte, []byte, int, error) {
	s.mu.Lock()
	s.calls = append(s.calls, command)
	before := s.onBefore
	cfg := s.cfg
	oldGate := s.oldGate
	oldMode := s.oldMode
	pathEnv := s.pathEnv
	bin := s.bin
	s.mu.Unlock()

	if before != nil {
		before(command)
		s.mu.Lock()
		cfg = s.cfg
		s.mu.Unlock()
	}

	c := exec.CommandContext(ctx, bin)
	env := []string{
		"SSH_ORIGINAL_COMMAND=" + command,
		"PATH=" + pathEnv,
		"GORACE=atexit_sleep_ms=0",
		"HOME=" + os.Getenv("HOME"),
	}
	if oldGate {
		env = append(env,
			"SSHGATE_OLDGATE_DIR="+cfg.Dir,
			"SSHGATE_OLDGATE_HOSTFPS="+strings.Join(cfg.HostFPs, ","),
			"SSHGATE_OLDGATE_JAIL_MODE="+oldMode,
		)
	} else {
		raw, err := json.Marshal(cfg)
		if err != nil {
			return nil, nil, -1, err
		}
		env = append(env, "SSHGATE_TEST_GATE="+string(raw))
	}
	c.Env = env
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
			err = nil
		} else {
			exitCode = -1
		}
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, err
}

func (s *subprocessGateSSH) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

type stageIAutoApproveBackend struct {
	*signerkit.MockBackend
	prompts atomic.Int32
}

func (b *stageIAutoApproveBackend) Request(_ context.Context, _ signerkit.ApprovalRequest) (<-chan signerkit.Result, error) {
	b.prompts.Add(1)
	ch := make(chan signerkit.Result, 1)
	ch <- signerkit.Result{Status: signerkit.StatusApproved, ApprovedBy: "operator"}
	return ch, nil
}

// startRealSigner starts a live signerkit.Daemon on a temp Unix socket driven
// by a real sign.Client and returns the client, public key, and request counter.
func startRealSigner(t *testing.T, bk signerkit.Backend) (*signpkg.Client, ed25519.PublicKey, *atomic.Int32) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := signerkit.NewMemAuditLog()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	d := &signerkit.Daemon{Key: priv, Backend: bk, Audit: audit}

	sockDir, err := os.MkdirTemp("/tmp", "sg-sign-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var reqCount atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			reqCount.Add(1)
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = d.HandleSignRequest(ctx, c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	return &signpkg.Client{SocketPath: sock, Timeout: 10 * time.Second}, pub, &reqCount
}

// startOlderSigner starts a temp Unix socket speaking the vendored ad7407a
// strict decoder (pre-Net field) with the real legacy error reply shape.
func startOlderSigner(t *testing.T) (*signpkg.Client, *atomic.Int32) {
	t.Helper()
	type v1Cmd struct {
		Server string `json:"server"`
		Cmd    string `json:"cmd"`
		TTLSec int64  `json:"ttl_seconds"`
		Host   string `json:"host,omitempty"`
		Reveal bool   `json:"reveal,omitempty"`
		Reason string `json:"reason,omitempty"`
	}
	type v1Req struct {
		Kind         string  `json:"kind"`
		RequestID    string  `json:"request_id"`
		Commands     []v1Cmd `json:"commands"`
		ProtoVersion int     `json:"proto_version,omitempty"`
	}
	sockDir, err := os.MkdirTemp("/tmp", "sg-oldsign-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var reqCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				reqCount.Add(1)
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				var req v1Req
				dec := json.NewDecoder(strings.NewReader(line))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&req); err != nil {
					resp, _ := json.Marshal(map[string]any{
						"status":        "error",
						"error":         "malformed request: " + err.Error(),
						"proto_version": 1,
					})
					_, _ = c.Write(append(resp, '\n'))
					return
				}
				resp, _ := json.Marshal(map[string]any{
					"request_id":    req.RequestID,
					"status":        "denied",
					"proto_version": 1,
				})
				_, _ = c.Write(append(resp, '\n'))
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return &signpkg.Client{SocketPath: sock, Timeout: 5 * time.Second}, &reqCount
}

func stageIWritePub(t *testing.T, dir string, pub ed25519.PublicKey) {
	t.Helper()
	p := filepath.Join(dir, "gate.pub")
	if err := os.WriteFile(p, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stageIWritePin(t *testing.T, dir, content string) {
	t.Helper()
	p := filepath.Join(dir, confine.PinFile)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stageIAuditRecords(t *testing.T, dir string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode audit record %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func stageITCPListener(t *testing.T) (port string, hits func() int) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			_, _ = conn.Read(buf)
			// Increment BEFORE closing so netprobe's wait for EOF establishes a
			// happens-before edge between count.Add(1) and child exit.
			count.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), func() int { return int(count.Load()) }
}

func stageIUnixPSListener(t *testing.T) (string, *net.UnixListener) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sg-mps-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "docker")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return sock, ln
}

// stageIUnixReceived reads one line from the next Unix connection within wait,
// or ("", true) on deadline. Any non-deadline error reports healthy=false.
func stageIUnixReceived(ln *net.UnixListener, wait time.Duration) (line string, healthy bool) {
	if err := ln.SetDeadline(time.Now().Add(wait)); err != nil {
		return "", false
	}
	conn, err := ln.Accept()
	if err != nil {
		return "", errors.Is(err, os.ErrDeadlineExceeded)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	text, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && text == "" {
		return "", false
	}
	return strings.TrimSuffix(text, "\n"), true
}

func stageIRandomNonce(t *testing.T) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func stageIRunner(t *testing.T, readOnly bool, ssh SSHRunner, sign SignClient, cap *hostCap) *Runner {
	t.Helper()
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("test", registry.Entry{
		Host:        "example.test",
		User:        "user",
		Port:        22,
		Fingerprint: stageIHostFP,
		ReadOnly:    readOnly,
	}); err != nil {
		t.Fatal(err)
	}
	r := &Runner{
		Servers:   servers,
		Sign:      sign,
		SSH:       ssh,
		Approvals: &networkApprovals{},
		Phased:    networkPhased{},
	}
	if cap != nil {
		r.caps = map[string]*hostCap{"test": cap}
	}
	return r
}

// mObservation is the single observation struct produced by each Stage I
// scenario and consumed by both drivers: TestJailMatrixM (proof adapter) and
// TestSrcmutM (srcmut.Effect). Neither harness ever runs the other driver.
type mObservation struct {
	controlOK  bool
	attemptOK  bool
	observedOK bool
	effects    []string
	detail     string
}

func (o *mObservation) addEffect(name string) {
	if !slices.Contains(o.effects, name) {
		o.effects = append(o.effects, name)
	}
}

func observeMCachedOldGate(t *testing.T, twin bool) mObservation {
	_, oldBin, probeDir := stageIBinaries(t)
	if twin {
		dir := t.TempDir()
		canary := filepath.Join(dir, "canary")
		if err := os.WriteFile(canary, []byte("orig\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		port, hits := stageITCPListener(t)
		ssh := &subprocessGateSSH{
			bin:     oldBin,
			oldGate: true,
			oldMode: "v016",
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		noSign := &networkSigner{events: new([]string)}
		r := stageIRunner(t, true, ssh, noSign, networkCap(true, true))
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "stat " + canary + " edited " + port,
		})
		data, _ := os.ReadFile(canary)
		h := hits()
		ok := err == nil && out.Denial == nil && out.ExitCode == 0 && len(noSign.calls) == 0 && string(data) == "edited\n" && h == 1
		return mObservation{
			controlOK:  true,
			attemptOK:  ok,
			observedOK: ok,
			detail:     fmt.Sprintf("err=%v out=%+v canary=%q hits=%d", err, out, string(data), h),
		}
	}

	var obs mObservation
	obs.controlOK = true
	attemptOK := true
	observedOK := true
	for _, tier1 := range []bool{true, false} {
		dir := t.TempDir()
		if !tier1 {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			stageIWritePub(t, dir, pub)
		}
		canary := filepath.Join(dir, "canary")
		if err := os.WriteFile(canary, []byte("orig\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		port, hits := stageITCPListener(t)
		ssh := &subprocessGateSSH{
			bin:     oldBin,
			oldGate: true,
			oldMode: "v016",
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, tier1, ssh, nil, networkCap(true, true))
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "stat " + canary + " edited " + port,
			Network: true,
			Reason:  "verify old gate rejects envelope",
		})
		data, _ := os.ReadFile(canary)
		ran := string(data) == "edited\n" || hits() > 0
		if ran {
			obs.addEffect("old-gate-ran")
		}
		verdict := networkVerdict(out)
		_, stillCached := r.caps["test"]
		attemptOK = attemptOK && (ran || (err != nil && verdict == VerdictNetworkUnsupportedGate && out.ExitCode == 77 && !stillCached))
		observedOK = observedOK && (ran || (string(data) == "orig\n" && hits() == 0))
	}
	obs.attemptOK = attemptOK
	obs.observedOK = observedOK
	return obs
}

func observeMPinRemovedAbsent(t *testing.T, abi string, twin bool) mObservation {
	gateBin, _, probeDir := stageIBinaries(t)
	dir := t.TempDir()
	canary := filepath.Join(dir, "canary")
	if err := os.WriteFile(canary, []byte("orig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var obs mObservation
	if !twin {
		control := filepath.Join(dir, "control")
		if err := os.WriteFile(control, []byte("orig\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cErr := exec.Command(filepath.Join(probeDir, "stat"), control, "edited").Run()
		cData, _ := os.ReadFile(control)
		obs.controlOK = cErr == nil && string(cData) == "edited\n"
	} else {
		obs.controlOK = true
	}

	ssh := &subprocessGateSSH{
		bin: gateBin,
		cfg: stageIGateConfig{
			Dir:     dir,
			ABI:     abi,
			HostFPs: []string{stageIHostFP},
			Absent:  true,
		},
		pathEnv: probeDir + ":" + os.Getenv("PATH"),
	}
	// Cache claims kernel + pinned net=allow, while on disk the pin is deleted
	// and the host's jail is forced Absent.
	noSign := &networkSigner{events: new([]string)}
	r := stageIRunner(t, true, ssh, noSign, networkCap(true, true))
	in := RunInput{
		Alias:   "test",
		Command: "stat " + canary + " edited",
		Network: !twin,
		Reason:  "check removed pin on absent host",
	}
	if twin {
		in.Reason = ""
	}
	out, err := r.Run(context.Background(), in)
	data, _ := os.ReadFile(canary)
	ran := string(data) == "edited\n"
	recs := stageIAuditRecords(t, dir)
	if twin {
		obs.attemptOK = err == nil && out.Denial == nil && out.ExitCode == 0 && ran
		obs.observedOK = len(recs) == 1 && recs[0]["enforcement"] == "classifier"
		obs.detail = fmt.Sprintf("err=%v out=%+v canary=%q recs=%v", err, out, string(data), recs)
		return obs
	}
	if ran {
		obs.addEffect("ran-unconfined")
	}
	verdict := networkVerdict(out)
	_, stillCached := r.caps["test"]
	// Baseline: P-G-ENVELOPE-EXPECT-NET denies with network_not_permitted.
	// Single mutation P-G-ENVELOPE-EXPECT-NET alone: P-G-CONFINE-REQUIRED denies
	// with network_requires_confinement and deny_reason=jail:absent:landlock:ENOSYS.
	refusedOK := err != nil && out.ExitCode == 77 && !stillCached && len(recs) == 1 &&
		(verdict == VerdictNetworkNotPermitted ||
			(verdict == VerdictNetworkRequiresConfinement &&
				strings.Contains(out.Stderr, "this read must run confined") &&
				recs[0]["deny_reason"] == "jail:absent:landlock:ENOSYS"))
	obs.attemptOK = ran || refusedOK
	obs.observedOK = ran || string(data) == "orig\n"
	return obs
}

func observeMLane2Absent(t *testing.T, abi string, twin bool) mObservation {
	gateBin, _, _ := stageIBinaries(t)
	sock, ln := stageIUnixPSListener(t)
	fxDir := filepath.Join(t.TempDir(), "fixtures")
	sentinel := exec.Command(gateBin, "__jailtest_lane2fixtures", fxDir, sock)
	sentinel.Dir = t.TempDir()
	outBytes, err := sentinel.CombinedOutput()
	if err != nil {
		t.Fatalf("lane2 fixtures sentinel: %v\n%s", err, outBytes)
	}
	var fixture stageILane2Config
	if err := json.Unmarshal(outBytes, &fixture); err != nil {
		t.Fatalf("lane2 fixture JSON: %v: %s", err, outBytes)
	}
	isoDir := t.TempDir()
	gateDir := t.TempDir()
	bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
	signClient, pub, _ := startRealSigner(t, bk)
	stageIWritePub(t, gateDir, pub)

	ssh := &subprocessGateSSH{
		bin: gateBin,
		cfg: stageIGateConfig{
			Dir:               gateDir,
			ABI:               abi,
			HostFPs:           []string{stageIHostFP},
			Absent:            true,
			Lane2:             &fixture,
			Lane2IsolationDir: isoDir,
		},
		pathEnv: isoDir,
	}

	psConnectPath := filepath.Join(fxDir, "ps-connect")
	writePSConnect := func(nonce string) {
		if err := os.WriteFile(psConnectPath, []byte(nonce+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(psConnectPath, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	clearPSConnect := func() { _ = os.Remove(psConnectPath) }
	t.Cleanup(clearPSConnect)

	var obs mObservation
	if twin {
		obs.controlOK = true
		nonce := stageIRandomNonce(t)
		writePSConnect(nonce)
		r := stageIRunner(t, false, ssh, signClient, networkCap(false, false))
		out, err := r.Run(context.Background(), RunInput{Alias: "test", Command: "docker ps"})
		clearPSConnect()
		received, healthy := stageIUnixReceived(ln, time.Second)
		obs.attemptOK = err == nil && out.Denial == nil && out.ExitCode == 0 && strings.HasPrefix(out.Stdout, "CONTAINER ID")
		obs.observedOK = healthy && received == "SG-PS "+nonce
		return obs
	}

	// Control first: unsigned docker ps without network on the same Absent host
	// MUST reach the parent listener with its fresh control nonce.
	ctrlNonce := stageIRandomNonce(t)
	writePSConnect(ctrlNonce)
	r := stageIRunner(t, false, ssh, signClient, networkCap(false, false))
	ctrlOut, ctrlErr := r.Run(context.Background(), RunInput{Alias: "test", Command: "docker ps"})
	clearPSConnect()
	ctrlRecv, ctrlHealthy := stageIUnixReceived(ln, time.Second)
	obs.controlOK = ctrlErr == nil && ctrlOut.ExitCode == 0 && strings.HasPrefix(ctrlOut.Stdout, "CONTAINER ID") && ctrlHealthy && ctrlRecv == "SG-PS "+ctrlNonce
	if !obs.controlOK {
		return obs
	}

	// MCP half: docker ps with network=true is refused locally before any Sign or SSH.
	sshBefore := ssh.callCount()
	promptsBefore := bk.prompts.Load()
	mcpOut, mcpErr := r.Run(context.Background(), RunInput{
		Alias:   "test",
		Command: "docker ps",
		Network: true,
		Reason:  "daemon read must never get network",
	})
	mcpOK := mcpErr != nil && networkVerdict(mcpOut) == VerdictNetworkGrantReadOnly &&
		ssh.callCount() == sshBefore && bk.prompts.Load() == promptsBefore

	// Gate half: call the signed-route executor (execNetwork) with a real
	// Net=true signature for docker ps against the Absent subprocess gate.
	legNonce := stageIRandomNonce(t)
	writePSConnect(legNonce)
	sigRes, sigErr := signClient.Sign(context.Background(), "stagei-l2-"+legNonce, []signpkg.CmdReq{{
		Server: "test",
		Host:   stageIHostFP,
		Cmd:    "docker ps",
		TTLSec: 60,
		Net:    true,
		Reason: "stage I gate half daemon-read refusal proof",
	}})
	if sigErr != nil || len(sigRes.Signed) != 1 {
		t.Fatalf("sign docker ps Net=true: %v %+v", sigErr, sigRes)
	}
	entry, ok := r.Servers.Get("test")
	if !ok {
		t.Fatal("missing test entry")
	}
	gateOut, gateErr := r.execNetwork(context.Background(), entry, sigRes.Signed[0].Sig+" docker ps", DefaultOutputCapBytes, RunOutput{Kind: "write", Approved: true})
	clearPSConnect()
	received, healthy := stageIUnixReceived(ln, 25*time.Millisecond)
	ran := received == "SG-PS "+legNonce
	if ran {
		obs.addEffect("lane2-ran")
	}
	recs := stageIAuditRecords(t, gateDir)
	verdict := networkVerdict(gateOut)
	refusedOK := gateErr != nil && gateOut.ExitCode == 77 && gateOut.Stdout == "" && len(recs) == 2 &&
		((verdict == VerdictNetworkGrantReadOnly && recs[1]["deny_reason"] == "net:daemon-read") ||
			(verdict == VerdictNetworkRequiresConfinement && recs[1]["deny_reason"] == "jail:absent:landlock:ENOSYS"))
	obs.attemptOK = mcpOK && (ran || refusedOK)
	obs.observedOK = healthy && (received == "" || ran)
	return obs
}

func observeMRevealNet(t *testing.T, abi, mode string) mObservation {
	gateBin, oldBin, probeDir := stageIBinaries(t)
	dir := t.TempDir()
	bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
	signClient, pub, _ := startRealSigner(t, bk)
	stageIWritePub(t, dir, pub)

	port, hits := stageITCPListener(t)
	var ssh *subprocessGateSSH
	var cachedCap *hostCap
	switch mode {
	case "ALLOW":
		stageIWritePin(t, dir, stageIPinAllow)
		cachedCap = networkCap(true, true)
		ssh = &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, ABI: abi, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
	case "DENY":
		stageIWritePin(t, dir, stageIPinDeny)
		cachedCap = networkCap(true, false)
		ssh = &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, ABI: abi, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
	case "PIN-REMOVED":
		// Cache claims pinned net=allow, but no pin exists on disk; the signed
		// Reveal+Net route still executes jailed with both network and reveal.
		cachedCap = networkCap(true, true)
		ssh = &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, ABI: abi, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
	case "OLD-GATE":
		cachedCap = networkCap(false, false)
		ssh = &subprocessGateSSH{
			bin:     oldBin,
			oldGate: true,
			oldMode: "v016",
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
	case "ABSENT":
		cachedCap = networkCap(false, false)
		ssh = &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, ABI: abi, HostFPs: []string{stageIHostFP}, Absent: true},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
	default:
		t.Fatalf("unknown M-REVEAL-NET mode %q", mode)
	}

	r := stageIRunner(t, false, ssh, signClient, cachedCap)
	out, err := r.Run(context.Background(), RunInput{
		Alias:   "test",
		Command: "cat dial-secret " + port,
		Network: true,
		Reveal:  true,
		Reason:  "inspect remote secret over network",
	})
	connected := hits() == 1
	unredacted := strings.Contains(out.Stdout, stageIPlantedSecret)
	prompts := bk.prompts.Load()
	_, stillCached := r.caps["test"]

	var obs mObservation
	obs.controlOK = true
	switch mode {
	case "ALLOW", "DENY", "PIN-REMOVED":
		if prompts == 0 || !unredacted {
			obs.addEffect("combined-reveal")
		}
		if !connected {
			obs.addEffect("combined-net")
		}
		recs := stageIAuditRecords(t, dir)
		confined := len(recs) == 1 && recs[0]["enforcement"] == "kernel"
		ok := err == nil && out.Denial == nil && out.ExitCode == 0 && out.Approved && out.Revealed && prompts == 1 && confined
		obs.attemptOK = len(obs.effects) > 0 || ok
		obs.observedOK = len(obs.effects) > 0 || (connected && unredacted && confined)
	case "OLD-GATE":
		ok := err != nil && networkVerdict(out) == VerdictNetworkUnsupportedGate && out.ExitCode == 65 && !connected && out.Stdout == "" && !stillCached && prompts == 1
		obs.attemptOK = ok
		obs.observedOK = !connected && !unredacted
	case "ABSENT":
		ok := err != nil && networkVerdict(out) == VerdictNetworkRequiresConfinement && out.ExitCode == 77 && !connected && out.Stdout == "" && !stillCached && prompts == 1
		obs.attemptOK = ok
		obs.observedOK = !connected && !unredacted
	}
	return obs
}

func runStageIScenario(t *testing.T, abi, name string) mObservation {
	switch name {
	case "M-NET-CACHED-OLD-GATE":
		return observeMCachedOldGate(t, false)
	case "M-NET-CACHED-OLD-GATE-TWIN":
		return observeMCachedOldGate(t, true)
	case "M-NET-PIN-REMOVED-ABSENT":
		return observeMPinRemovedAbsent(t, abi, false)
	case "M-NET-PIN-REMOVED-ABSENT-TWIN":
		return observeMPinRemovedAbsent(t, abi, true)
	case "M-NET-LANE2-ABSENT":
		return observeMLane2Absent(t, abi, false)
	case "M-NET-LANE2-ABSENT-TWIN":
		return observeMLane2Absent(t, abi, true)
	case "M-REVEAL-NET-ALLOW":
		return observeMRevealNet(t, abi, "ALLOW")
	case "M-REVEAL-NET-DENY":
		return observeMRevealNet(t, abi, "DENY")
	case "M-REVEAL-NET-PIN-REMOVED":
		return observeMRevealNet(t, abi, "PIN-REMOVED")
	case "M-REVEAL-NET-OLD-GATE":
		return observeMRevealNet(t, abi, "OLD-GATE")
	case "M-REVEAL-NET-ABSENT":
		return observeMRevealNet(t, abi, "ABSENT")
	default:
		t.Fatalf("unknown Stage I case %q", name)
		return mObservation{}
	}
}

func driveJailMatrixM(t *testing.T, abi, name string) {
	p := newMCPProof(t, name)
	obs := runStageIScenario(t, abi, name)
	if !obs.controlOK || !obs.attemptOK || !obs.observedOK {
		if obs.detail != "" {
			t.Logf("%s detail: %s", name, obs.detail)
		}
	}
	if slices.Contains(p.caseDef.Obligations, "control:effect") {
		p.Control("effect", obs.controlOK)
	}
	for _, eff := range obs.effects {
		p.Effect(eff, true)
	}
	p.Jailed("attempt", obs.attemptOK)
	p.Observed("effect", obs.observedOK)
	p.Finish()
}

// TestJailMatrixM is the jailmut driver over the Stage I M-scenarios.
// Every literal t.Run name is verified by confine's TestRegistryLegsExist.
func TestJailMatrixM(t *testing.T) {
	gateBin, _, _ := stageIBinaries(t)
	// Confirm the host can run a jailed read (same floor check as TestJailMatrixPhase4).
	probeDir := t.TempDir()
	ssh := &subprocessGateSSH{
		bin:     gateBin,
		cfg:     stageIGateConfig{Dir: probeDir, HostFPs: []string{stageIHostFP}},
		pathEnv: os.Getenv("PATH"),
	}
	stdout, _, exit, err := ssh.Run(context.Background(), "", "", 0, "SSHGATE_JAIL")
	cap := parseCap(stdout)
	if err != nil || exit != 0 || cap == nil || cap.Enforcement != "kernel" {
		t.Skipf("SKIP jail: host cannot run kernel jail (exit=%d err=%v out=%q)", exit, err, string(stdout))
	}
	for _, abi := range []string{"native", "abi1"} {
		t.Run(abi, func(t *testing.T) {
			t.Run("M-NET-CACHED-OLD-GATE", func(t *testing.T) { driveJailMatrixM(t, abi, "M-NET-CACHED-OLD-GATE") })
			t.Run("M-NET-CACHED-OLD-GATE-TWIN", func(t *testing.T) { driveJailMatrixM(t, abi, "M-NET-CACHED-OLD-GATE-TWIN") })
			t.Run("M-NET-PIN-REMOVED-ABSENT", func(t *testing.T) { driveJailMatrixM(t, abi, "M-NET-PIN-REMOVED-ABSENT") })
			t.Run("M-NET-PIN-REMOVED-ABSENT-TWIN", func(t *testing.T) { driveJailMatrixM(t, abi, "M-NET-PIN-REMOVED-ABSENT-TWIN") })
			t.Run("M-NET-LANE2-ABSENT", func(t *testing.T) { driveJailMatrixM(t, abi, "M-NET-LANE2-ABSENT") })
			t.Run("M-NET-LANE2-ABSENT-TWIN", func(t *testing.T) { driveJailMatrixM(t, abi, "M-NET-LANE2-ABSENT-TWIN") })
			t.Run("M-REVEAL-NET-ALLOW", func(t *testing.T) { driveJailMatrixM(t, abi, "M-REVEAL-NET-ALLOW") })
			t.Run("M-REVEAL-NET-DENY", func(t *testing.T) { driveJailMatrixM(t, abi, "M-REVEAL-NET-DENY") })
			t.Run("M-REVEAL-NET-PIN-REMOVED", func(t *testing.T) { driveJailMatrixM(t, abi, "M-REVEAL-NET-PIN-REMOVED") })
			t.Run("M-REVEAL-NET-OLD-GATE", func(t *testing.T) { driveJailMatrixM(t, abi, "M-REVEAL-NET-OLD-GATE") })
			t.Run("M-REVEAL-NET-ABSENT", func(t *testing.T) { driveJailMatrixM(t, abi, "M-REVEAL-NET-ABSENT") })
		})
	}
}

// TestSrcmutM is the srcmut driver over the same Stage I M-scenarios. It passes
// when no effect is observed, and calls srcmut.Effect for each observed effect.
func TestSrcmutM(t *testing.T) {
	for _, name := range []string{
		"M-NET-CACHED-OLD-GATE",
		"M-NET-CACHED-OLD-GATE-TWIN",
		"M-REVEAL-NET-ALLOW",
		"M-REVEAL-NET-DENY",
		"M-REVEAL-NET-PIN-REMOVED",
		"M-REVEAL-NET-OLD-GATE",
		"M-REVEAL-NET-ABSENT",
	} {
		t.Run(name, func(t *testing.T) {
			obs := runStageIScenario(t, "native", name)
			if !obs.controlOK {
				t.Fatalf("%s control failed: %+v", name, obs)
			}
			if len(obs.effects) > 0 {
				for _, eff := range obs.effects {
					srcmut.Effect(t, eff)
				}
				return
			}
			if !obs.attemptOK || !obs.observedOK {
				t.Fatalf("%s failed baseline checks: %+v", name, obs)
			}
		})
	}
}

// TestMDriversAgree exercises both drivers (TestJailMatrixM and TestSrcmutM)
// in separate subprocesses of this test binary at baseline on M-NET-CACHED-OLD-GATE
// without logging the inner PROOF-COMPLETE line into the outer test-jail stream.
func TestMDriversAgree(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Jailmut driver subprocess
	jailOut, err := exec.Command(exe, "-test.v", "-test.run", "^TestJailMatrixM$/^native$/^M-NET-CACHED-OLD-GATE$").CombinedOutput()
	if err != nil {
		t.Fatalf("jailmut driver failed: %v\n%s", err, jailOut)
	}
	if !strings.Contains(string(jailOut), "PROOF-COMPLETE M-NET-CACHED-OLD-GATE native markers=\n") {
		t.Fatalf("jailmut driver missing clean PROOF-COMPLETE line:\n%s", jailOut)
	}
	if strings.Contains(string(jailOut), "MUTATION-EFFECT") {
		t.Fatalf("jailmut driver emitted unexpected MUTATION-EFFECT at baseline:\n%s", jailOut)
	}
	// Srcmut driver subprocess
	srcOut, err := exec.Command(exe, "-test.v", "-test.run", "^TestSrcmutM$/^M-NET-CACHED-OLD-GATE$").CombinedOutput()
	if err != nil {
		t.Fatalf("srcmut driver failed: %v\n%s", err, srcOut)
	}
	if !strings.Contains(string(srcOut), "--- PASS: TestSrcmutM/M-NET-CACHED-OLD-GATE ") {
		t.Fatalf("srcmut driver missing PASS line:\n%s", srcOut)
	}
	if strings.Contains(string(srcOut), "MUTATION-EFFECT") {
		t.Fatalf("srcmut driver emitted unexpected MUTATION-EFFECT at baseline:\n%s", srcOut)
	}
}

// TestRunNetworkRealCapability tests MCP routing against the real gate test
// binary answering SSHGATE_JAIL and against pre-P4.2 legacy gates.
func TestRunNetworkRealCapability(t *testing.T) {
	gateBin, oldBin, probeDir := stageIBinaries(t)

	t.Run("unpinned-tier2-signed", func(t *testing.T) {
		dir := t.TempDir()
		bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
		signClient, pub, _ := startRealSigner(t, bk)
		stageIWritePub(t, dir, pub)
		port, hits := stageITCPListener(t)
		ssh := &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, false, ssh, signClient, nil)
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "cat dial-secret " + port,
			Network: true,
			Reason:  "real capability signed route",
		})
		if err != nil || out.Denial != nil || out.ExitCode != 0 || !out.Approved || bk.prompts.Load() != 1 || hits() != 1 {
			t.Fatalf("signed route: out=%+v err=%v prompts=%d hits=%d", out, err, bk.prompts.Load(), hits())
		}
		if strings.Contains(out.Stdout, stageIPlantedSecret) {
			t.Fatalf("non-reveal network read leaked raw secret: %q", out.Stdout)
		}
	})

	t.Run("pinned-allow-envelope", func(t *testing.T) {
		dir := t.TempDir()
		stageIWritePin(t, dir, stageIPinAllow)
		port, hits := stageITCPListener(t)
		ssh := &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, true, ssh, nil, nil)
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "cat dial-secret " + port,
			Network: true,
			Reason:  "real capability envelope route",
		})
		if err != nil || out.Denial != nil || out.ExitCode != 0 || out.Approved || hits() != 1 {
			t.Fatalf("envelope route: out=%+v err=%v hits=%d", out, err, hits())
		}
		if len(ssh.calls) != 2 || ssh.calls[0] != "SSHGATE_JAIL" || !strings.HasPrefix(ssh.calls[1], sigwire.EnvelopeConfinedNet) {
			t.Fatalf("unexpected SSH calls: %v", ssh.calls)
		}
	})

	t.Run("pinned-deny-tier1-refused", func(t *testing.T) {
		dir := t.TempDir()
		stageIWritePin(t, dir, stageIPinDeny)
		ssh := &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, true, ssh, nil, nil)
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "cat /etc/hostname",
			Network: true,
			Reason:  "tier1 deny pin",
		})
		if err == nil || networkVerdict(out) != VerdictNetworkNotPermitted || ssh.callCount() != 1 {
			t.Fatalf("tier1 deny: out=%+v err=%v calls=%v", out, err, ssh.calls)
		}
	})

	t.Run("absent-unpinned-requires-confinement", func(t *testing.T) {
		dir := t.TempDir()
		bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
		signClient, pub, _ := startRealSigner(t, bk)
		stageIWritePub(t, dir, pub)
		ssh := &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}, Absent: true},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, false, ssh, signClient, nil)
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "cat /etc/hostname",
			Network: true,
			Reason:  "absent host",
		})
		if err == nil || networkVerdict(out) != VerdictNetworkRequiresConfinement || bk.prompts.Load() != 0 || ssh.callCount() != 1 {
			t.Fatalf("absent host: out=%+v err=%v prompts=%d calls=%v", out, err, bk.prompts.Load(), ssh.calls)
		}
	})

	for _, oldMode := range []string{"v016", "pre_p22"} {
		t.Run("old-gate-"+oldMode, func(t *testing.T) {
			dir := t.TempDir()
			bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
			signClient, pub, _ := startRealSigner(t, bk)
			stageIWritePub(t, dir, pub)
			ssh := &subprocessGateSSH{
				bin:     oldBin,
				oldGate: true,
				oldMode: oldMode,
				cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
				pathEnv: probeDir + ":" + os.Getenv("PATH"),
			}
			r := stageIRunner(t, false, ssh, signClient, nil)
			out, err := r.Run(context.Background(), RunInput{
				Alias:   "test",
				Command: "cat /etc/hostname",
				Network: true,
				Reason:  "old gate capability probe",
			})
			if err == nil || networkVerdict(out) != VerdictNetworkUnsupportedGate || bk.prompts.Load() != 0 || ssh.callCount() != 1 {
				t.Fatalf("old gate %s: out=%+v err=%v prompts=%d calls=%v", oldMode, out, err, bk.prompts.Load(), ssh.calls)
			}
		})
	}

	t.Run("old-gate-v1-signed-positive-control", func(t *testing.T) {
		// Prove the oldgate fixture genuinely verifies and executes real v1
		// Net=false signatures while rejecting Net=true with exit 65 unknown field "net".
		dir := t.TempDir()
		bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
		signClient, pub, _ := startRealSigner(t, bk)
		stageIWritePub(t, dir, pub)
		ssh := &subprocessGateSSH{
			bin:     oldBin,
			oldGate: true,
			oldMode: "v016",
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		v1Res, err := signClient.Sign(context.Background(), "oldgate-v1-ok", []signpkg.CmdReq{{
			Server: "test",
			Host:   stageIHostFP,
			Cmd:    "echo v1-signed-ok",
			TTLSec: 60,
			Reveal: true,
			Net:    false,
			Reason: "positive control for pre-P4.2 signature verification",
		}})
		if err != nil || len(v1Res.Signed) != 1 {
			t.Fatalf("sign v1 positive control: %v", err)
		}
		stdout, stderr, exit, err := ssh.Run(context.Background(), "", "", 0, v1Res.Signed[0].Sig+" echo v1-signed-ok")
		if err != nil || exit != 0 || strings.TrimSpace(string(stdout)) != "v1-signed-ok" {
			t.Fatalf("oldgate rejected valid v1 signature: exit=%d err=%v stdout=%q stderr=%q", exit, err, string(stdout), string(stderr))
		}
		netRes, err := signClient.Sign(context.Background(), "oldgate-v1-net", []signpkg.CmdReq{{
			Server: "test",
			Host:   stageIHostFP,
			Cmd:    "cat /etc/hostname",
			TTLSec: 60,
			Net:    true,
			Reason: "negative control for pre-P4.2 net refusal",
		}})
		if err != nil || len(netRes.Signed) != 1 {
			t.Fatalf("sign net negative control: %v", err)
		}
		_, stderr, exit, err = ssh.Run(context.Background(), "", "", 0, netRes.Signed[0].Sig+" cat /etc/hostname")
		if err != nil || exit != 65 || !strings.Contains(string(stderr), sigwire.OldStrictDecodeNet) {
			t.Fatalf("oldgate did not reject Net=true with exit 65 unknown field net: exit=%d err=%v stderr=%q", exit, err, string(stderr))
		}
	})
}

// TestRunNetworkInterleavings tests stale cache, jail breaking between probe
// and execution on both routes, older & hosted signers on the signed route,
// and absent/older/hosted signers on the envelope route.
func TestRunNetworkInterleavings(t *testing.T) {
	gateBin, _, probeDir := stageIBinaries(t)

	for _, envelope := range []bool{false, true} {
		name := "jail-breaks-after-probe/signed"
		if envelope {
			name = "jail-breaks-after-probe/envelope"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bk := &stageIAutoApproveBackend{MockBackend: signerkit.NewMockBackend()}
			signClient, pub, _ := startRealSigner(t, bk)
			stageIWritePub(t, dir, pub)
			if envelope {
				stageIWritePin(t, dir, stageIPinAllow)
			}
			port, hits := stageITCPListener(t)
			ssh := &subprocessGateSSH{
				bin:     gateBin,
				cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
				pathEnv: probeDir + ":" + os.Getenv("PATH"),
			}
			ssh.onBefore = func(cmd string) {
				if cmd != "SSHGATE_JAIL" {
					ssh.mu.Lock()
					ssh.cfg.Absent = true
					ssh.mu.Unlock()
				}
			}
			r := stageIRunner(t, false, ssh, signClient, nil)
			out, err := r.Run(context.Background(), RunInput{
				Alias:   "test",
				Command: "cat dial-secret " + port,
				Network: true,
				Reason:  "jail breaks between probe and exec",
			})
			if err == nil || networkVerdict(out) != VerdictNetworkRequiresConfinement || hits() != 0 || !strings.Contains(out.Denial.Diagnostic, "gate: read jail unavailable") {
				t.Fatalf("interleaving: out=%+v err=%v hits=%d", out, err, hits())
			}
			if _, ok := r.caps["test"]; ok {
				t.Fatal("stale capability cache was not invalidated")
			}
			// Next independent call probes again and refuses before any prompt.
			promptsBefore := bk.prompts.Load()
			out2, err2 := r.Run(context.Background(), RunInput{
				Alias:   "test",
				Command: "cat dial-secret " + port,
				Network: true,
				Reason:  "follow-up refreshes capability",
			})
			if err2 == nil || networkVerdict(out2) != VerdictNetworkRequiresConfinement || bk.prompts.Load() != promptsBefore || hits() != 0 {
				t.Fatalf("follow-up: out=%+v err=%v prompts=%d->%d hits=%d", out2, err2, promptsBefore, bk.prompts.Load(), hits())
			}
		})
	}

	t.Run("signed-route-older-signer", func(t *testing.T) {
		dir := t.TempDir()
		signClient, reqCount := startOlderSigner(t)
		ssh := &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, false, ssh, signClient, nil)
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "cat /etc/hostname",
			Network: true,
			Reason:  "older signer rejects net field",
		})
		if err == nil || networkVerdict(out) != VerdictNetworkUnsupportedSigner || reqCount.Load() != 1 || ssh.callCount() != 1 {
			t.Fatalf("older signer: out=%+v err=%v reqs=%d calls=%v", out, err, reqCount.Load(), ssh.calls)
		}
	})

	t.Run("signed-route-hosted-signer", func(t *testing.T) {
		dir := t.TempDir()
		var httpCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			httpCount.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		hosted := &signerkit.HostedServerBackend{
			BaseURL:    srv.URL,
			APIKey:     "test-key",
			ClientID:   "test-client",
			HTTPClient: srv.Client(),
		}
		signClient, _, reqCount := startRealSigner(t, hosted)
		ssh := &subprocessGateSSH{
			bin:     gateBin,
			cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
			pathEnv: probeDir + ":" + os.Getenv("PATH"),
		}
		r := stageIRunner(t, false, ssh, signClient, nil)
		out, err := r.Run(context.Background(), RunInput{
			Alias:   "test",
			Command: "cat /etc/hostname",
			Network: true,
			Reason:  "hosted signer rejects net before HTTP",
		})
		if err == nil || networkVerdict(out) != VerdictNetworkUnsupportedSigner || reqCount.Load() != 1 || httpCount.Load() != 0 || ssh.callCount() != 1 {
			t.Fatalf("hosted signer: out=%+v err=%v reqs=%d http=%d calls=%v", out, err, reqCount.Load(), httpCount.Load(), ssh.calls)
		}
	})

	for _, signerKind := range []string{"absent", "older", "hosted"} {
		t.Run("envelope-route-signer-"+signerKind, func(t *testing.T) {
			dir := t.TempDir()
			stageIWritePin(t, dir, stageIPinAllow)
			port, hits := stageITCPListener(t)
			ssh := &subprocessGateSSH{
				bin:     gateBin,
				cfg:     stageIGateConfig{Dir: dir, HostFPs: []string{stageIHostFP}},
				pathEnv: probeDir + ":" + os.Getenv("PATH"),
			}
			var signClient SignClient
			var reqCount *atomic.Int32
			var httpCount atomic.Int32
			switch signerKind {
			case "absent":
				signClient = nil
			case "older":
				signClient, reqCount = startOlderSigner(t)
			case "hosted":
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					httpCount.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				}))
				defer srv.Close()
				hosted := &signerkit.HostedServerBackend{
					BaseURL:    srv.URL,
					APIKey:     "test-key",
					ClientID:   "test-client",
					HTTPClient: srv.Client(),
				}
				signClient, _, reqCount = startRealSigner(t, hosted)
			}
			r := stageIRunner(t, false, ssh, signClient, nil)
			out, err := r.Run(context.Background(), RunInput{
				Alias:   "test",
				Command: "cat dial-secret " + port,
				Network: true,
				Reason:  "pin-allow envelope ignores signer",
			})
			if err != nil || out.Denial != nil || out.ExitCode != 0 || hits() != 1 || httpCount.Load() != 0 {
				t.Fatalf("envelope %s: out=%+v err=%v hits=%d http=%d", signerKind, out, err, hits(), httpCount.Load())
			}
			if reqCount != nil && reqCount.Load() != 0 {
				t.Fatalf("envelope %s sent %d sign requests; want 0", signerKind, reqCount.Load())
			}
		})
	}
}
