package tools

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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// hostEvent records an ordered remote operation (Dial, Run, or Upload) on a
// localShellHost so tests can assert exact stage/doctor/finalize ordering and
// prove recovery never runs mutating operations.
type hostEvent struct {
	Kind       string // "dial", "run", "upload"
	Gated      bool
	Cmd        string
	RemotePath string
	Mode       string
}

// fakeGateSpec configures the POSIX-shell gate script executed by
// localShellHost when a forced-command session runs or when provisioning
// invokes ~/.sshgate-gate/gate directly.
type fakeGateSpec struct {
	// BusyGuard controls whether SSHGATE_VERSION checks ~/.sshgate-provision.lock
	// and returns exit 75 with the canonical busy diagnostic. Default true.
	BusyGuard bool
	// VersionRev is reported by SSHGATE_VERSION rev=<rev>. Default "v0.2.0".
	VersionRev string
	// OmitTierToken omits "tier=ro|rw" from SSHGATE_VERSION (legacy gate).
	OmitTierToken bool
	// ForceTier overrides gate.pub detection in SSHGATE_VERSION ("ro"|"rw"|"").
	ForceTier string

	// DoctorMode controls `gate doctor --pin --net=<deny|allow> --json`:
	//   "pass"        — rehearsal passes, writes ~/.sshgate-gate/jail (0600), exit 0
	//   "absent"      — genuine unpinned Absent classifier fallback, exit 77
	//   "unmet"       — kernel with unmet clause, rehearsal refused, exit 77
	//   "failed"      — setup failure (jail:failed:...), exit 77
	//   "damaged"     — damaged pin, exit 77
	//   "legacy-floor"— legacy jail-floor, exit 77
	//   "exit65"      — usage/unsupported doctor, exit 65
	//   "exit70"      — internal error, exit 70
	//   "exit75"      — doctor lock busy, exit 75
	//   "badjson"     — malformed JSON, exit 0
	//   "empty"       — empty stdout, exit 77
	DoctorMode          string
	AppArmorUsernsClamp bool

	// JailVerbMode controls `SSHGATE_JAIL`:
	//   "dynamic"          — inspects ~/.sshgate-gate/jail on disk (default)
	//   "classifier"       — complete classifier unpinned
	//   "kernel-unpinned"  — complete kernel unpinned, unmet=[]
	//   "kernel-unmet"     — complete kernel unpinned, unmet=["network"]
	//   "unavailable"      — complete unavailable (pinned=true, net=false)
	//   "unavailable-unpin"— complete unavailable (pinned=false, net=false)
	//   "malformed"        — invalid JSON
	//   "incomplete"       — missing required rich fields
	//   "unsupported"      — exit 77 (old gate without SSHGATE_JAIL)
	//   "mismatch-net"     — pinned kernel with opposite net value
	JailVerbMode string

	// ProbeOut overrides empty-command output (default "SSHGATE_OK").
	ProbeOut string
	// GenKeysOut overrides `gate genkeys` output.
	GenKeysOut string
	// GenKeysExit forces non-zero exit from `gate genkeys`.
	GenKeysExit int
}

func defaultFakeGateSpec(t *testing.T) fakeGateSpec {
	t.Helper()
	block, _, _ := genKeysReadbackBlock(t)
	return fakeGateSpec{
		BusyGuard:    true,
		VersionRev:   "v0.2.0",
		DoctorMode:   "pass",
		JailVerbMode: "dynamic",
		ProbeOut:     "SSHGATE_OK",
		GenKeysOut:   string(block),
	}
}

func renderFakeGateScript(spec fakeGateSpec) []byte {
	rev := spec.VersionRev
	if rev == "" {
		rev = "v0.2.0"
	}
	probeOut := spec.ProbeOut
	if probeOut == "" {
		probeOut = "SSHGATE_OK"
	}
	doctorMode := spec.DoctorMode
	if doctorMode == "" {
		doctorMode = "pass"
	}
	jailMode := spec.JailVerbMode
	if jailMode == "" {
		jailMode = "dynamic"
	}
	busyGuard := "0"
	if spec.BusyGuard {
		busyGuard = "1"
	}
	omitTier := "0"
	if spec.OmitTierToken {
		omitTier = "1"
	}
	aaClamp := "false"
	if spec.AppArmorUsernsClamp {
		aaClamp = "true"
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -u\n")
	b.WriteString("GDIR=\"$HOME/.sshgate-gate\"\n")
	b.WriteString("LOCK=\"$HOME/.sshgate-provision.lock\"\n")
	b.WriteString("PIN=\"$GDIR/jail\"\n")

	// ARGV subcommands (plain shell only)
	b.WriteString(`if [ "$#" -gt 0 ]; then
  case "$1" in
    genkeys)
`)
	if spec.GenKeysExit != 0 {
		fmt.Fprintf(&b, "      echo 'gate: genkeys failed' >&2\n      exit %d\n", spec.GenKeysExit)
	} else {
		fmt.Fprintf(&b, "      cat <<'SSHGATE_GENKEYS_EOF'\n%s\nSSHGATE_GENKEYS_EOF\n      exit 0\n", strings.TrimRight(spec.GenKeysOut, "\n"))
	}
	b.WriteString(`      ;;
    doctor)
      NET="deny"
      for arg in "$@"; do
        case "$arg" in
          --net=allow) NET="allow" ;;
          --net=deny) NET="deny" ;;
        esac
      done
`)
	switch doctorMode {
	case "pass":
		b.WriteString(`      umask 077
      printf 'profile=ro-v1\nnet=%s\n' "$NET" > "$PIN"
      chmod 600 "$PIN"
      cat <<'SSHGATE_DOC_EOF'
{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"kernel-jailed (pin to claim)","unmet":[],"reads":"kernel-jailed, no network","features":{"now":{"route":"kernel"},"precheck":{"route":"kernel"}},"rehearsal":{"passed":true},"pin":{"state":"absent","requested":true,"result":"written"}}
SSHGATE_DOC_EOF
      exit 0
`)
	case "absent":
		fmt.Fprintf(&b, `      cat <<'SSHGATE_DOC_EOF'
{"v":1,"enforcement":"classifier","pinned":false,"net":true,"label":"classifier-only","unmet":[],"reads":"classifier-only (no usable jail)","features":{"apparmor_userns_clamp":%s,"now":{"route":"jail:absent:clone:EACCES"},"precheck":{"route":"jail:absent:clone:EACCES"}},"rehearsal":{"passed":false,"skipped":"no usable jail: jail:absent:clone:EACCES"},"pin":{"state":"absent","requested":true,"result":"refused","refusal":"the rehearsal did not run: no usable jail: jail:absent:clone:EACCES"}}
SSHGATE_DOC_EOF
      exit 77
`, aaClamp)
	case "unmet":
		b.WriteString(`      cat <<'SSHGATE_DOC_EOF'
{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"classifier-only","unmet":["network"],"reads":"kernel-jailed, no network","features":{"now":{"route":"kernel"},"precheck":{"route":"jail:failed:hide-mount"}},"rehearsal":{"passed":false,"skipped":"the candidate's jail fails: jail:failed:hide-mount"},"pin":{"state":"absent","requested":true,"result":"refused","refusal":"the rehearsal did not run: network mount unhidden"}}
SSHGATE_DOC_EOF
      exit 77
`)
	case "failed":
		b.WriteString(`      cat <<'SSHGATE_DOC_EOF'
{"v":1,"enforcement":"unavailable","pinned":false,"net":false,"label":"read jail unavailable","unmet":[],"reads":"denied (jail:failed:pivot_root)","features":{"now":{"route":"jail:failed:pivot_root"},"precheck":{"route":"jail:failed:pivot_root"}},"rehearsal":{"passed":false,"skipped":"the candidate's jail fails: jail:failed:pivot_root"},"pin":{"state":"absent","requested":true,"result":"refused","refusal":"the candidate's jail fails: jail:failed:pivot_root"}}
SSHGATE_DOC_EOF
      exit 77
`)
	case "damaged":
		b.WriteString(`      cat <<'SSHGATE_DOC_EOF'
{"v":1,"enforcement":"unavailable","pinned":true,"net":false,"label":"read jail unavailable","unmet":[],"reads":"denied (pin damaged)","features":{"now":{"route":"jail:failed:pin-damaged"},"precheck":{"route":"jail:absent:clone:EACCES"}},"rehearsal":{"passed":false,"skipped":"pin damaged"},"pin":{"state":"damaged","error":"bad pin","requested":true,"result":"refused","refusal":"damaged pin"}}
SSHGATE_DOC_EOF
      exit 77
`)
	case "legacy-floor":
		b.WriteString(`      cat <<'SSHGATE_DOC_EOF'
{"v":1,"enforcement":"unavailable","pinned":true,"net":false,"label":"read jail unavailable","unmet":[],"reads":"denied (legacy-floor)","features":{"now":{"route":"jail:failed:legacy-floor"},"precheck":{"route":"jail:absent:clone:EACCES"}},"rehearsal":{"passed":false,"skipped":"legacy-floor"},"pin":{"state":"legacy-floor","error":"legacy jail-floor","requested":true,"result":"refused","refusal":"legacy-floor"}}
SSHGATE_DOC_EOF
      exit 77
`)
	case "exit65":
		b.WriteString("      echo 'gate: doctor: usage error' >&2\n      exit 65\n")
	case "exit70":
		b.WriteString("      echo 'gate: doctor: internal error' >&2\n      exit 70\n")
	case "exit75":
		b.WriteString("      echo 'gate: doctor: lock busy' >&2\n      exit 75\n")
	case "badjson":
		b.WriteString("      echo '{not-valid-json'\n      exit 0\n")
	case "empty":
		b.WriteString("      echo 'gate: doctor failed before json' >&2\n      exit 77\n")
	}
	b.WriteString(`      ;;
    *)
      echo "gate: unknown subcommand $1" >&2
      exit 65
      ;;
  esac
fi
`)

	// Forced-command / SSH_ORIGINAL_COMMAND path
	fmt.Fprintf(&b, `RAW="${SSH_ORIGINAL_COMMAND:-}"
if [ -z "$RAW" ]; then
  echo %q
  exit 0
fi
if [ "$RAW" = "SSHGATE_VERSION" ]; then
  if [ "%s" = "1" ] && { [ -e "$LOCK" ] || [ -L "$LOCK" ]; }; then
    echo "gate: provisioning in progress or incomplete" >&2
    exit 75
  fi
  if [ "%s" = "1" ]; then
    echo "SSHGATE_VERSION rev=%s"
    exit 0
  fi
  TIER=%q
  if [ -z "$TIER" ]; then
    if [ -f "$GDIR/gate.pub" ]; then TIER="rw"; else TIER="ro"; fi
  fi
  echo "SSHGATE_VERSION rev=%s tier=$TIER"
  exit 0
fi
if [ "$RAW" = "SSHGATE_JAIL" ]; then
`, probeOut, busyGuard, omitTier, rev, spec.ForceTier, rev)

	switch jailMode {
	case "dynamic":
		b.WriteString(`  if [ -f "$PIN" ]; then
    if grep -Fq 'net=allow' "$PIN"; then
      echo '{"v":1,"enforcement":"kernel","pinned":true,"net":true,"label":"kernel-jailed (network open — not read-only)","unmet":[]}'
    else
      echo '{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"kernel-jailed (read-only label not enabled in this build)","unmet":[]}'
    fi
  else
    echo '{"v":1,"enforcement":"classifier","pinned":false,"net":true,"label":"classifier-only","unmet":[]}'
  fi
  exit 0
`)
	case "classifier":
		b.WriteString(`  echo '{"v":1,"enforcement":"classifier","pinned":false,"net":true,"label":"classifier-only","unmet":[]}'
  exit 0
`)
	case "kernel-unpinned":
		b.WriteString(`  echo '{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"kernel-jailed (pin to claim)","unmet":[]}'
  exit 0
`)
	case "kernel-unmet":
		b.WriteString(`  echo '{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"classifier-only","unmet":["network"]}'
  exit 0
`)
	case "unavailable":
		b.WriteString(`  echo '{"v":1,"enforcement":"unavailable","pinned":true,"net":false,"label":"read jail unavailable","unmet":[]}'
  exit 0
`)
	case "unavailable-unpin":
		b.WriteString(`  echo '{"v":1,"enforcement":"unavailable","pinned":false,"net":false,"label":"read jail unavailable","unmet":[]}'
  exit 0
`)
	case "malformed":
		b.WriteString("  echo '{malformed'\n  exit 0\n")
	case "incomplete":
		b.WriteString(`  echo '{"v":1,"enforcement":"kernel","pinned":true,"net":false}'
  exit 0
`)
	case "unsupported":
		b.WriteString("  echo 'gate: write commands require a SSHGATE_SIG prefix' >&2\n  exit 77\n")
	case "mismatch-net":
		b.WriteString(`  if [ -f "$PIN" ] && grep -Fq 'net=allow' "$PIN"; then
    echo '{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"kernel-jailed (read-only label not enabled in this build)","unmet":[]}'
  else
    echo '{"v":1,"enforcement":"kernel","pinned":true,"net":true,"label":"kernel-jailed (network open — not read-only)","unmet":[]}'
  fi
  exit 0
`)
	}
	b.WriteString(`fi
echo "gate: unexpected forced command: $RAW" >&2
exit 77
`)
	return []byte(b.String())
}

// localShellHost models a real Linux remote account backed by a temp $HOME
// directory. All plain-shell commands execute through real /bin/sh with HOME
// pointed at homeDir, and forced-command dials execute $HOME/.sshgate-gate/gate
// whenever the first matching line in $HOME/.ssh/authorized_keys is restricted.
type localShellHost struct {
	t           *testing.T
	homeDir     string
	sshgatePub  ssh.PublicKey
	fingerprint string
	// hostKeys is what the host's /etc/ssh/ssh_host_*.pub files hold.
	hostKeys func() (out string, err error)

	mu       sync.Mutex
	events   []hostEvent
	onRun    func(ctx context.Context, gated bool, cmd string) (handled bool, stdout, stderr []byte, err error)
	onUpload func(ctx context.Context, body []byte, remotePath, mode string) error
	onDial   func(ctx context.Context, host string, port int) error
}

// newLocalShellHost makes a host with the host key madeHostKey(hostKey).
func newLocalShellHost(t *testing.T, sshgatePub ssh.PublicKey, hostKey string) *localShellHost {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &localShellHost{
		t:           t,
		homeDir:     home,
		sshgatePub:  sshgatePub,
		fingerprint: madeFingerprint(hostKey),
		hostKeys:    func() (string, error) { return madeKeyLines(hostKey), nil },
	}
}

func (h *localShellHost) writeAuthKeys(body []byte) {
	h.t.Helper()
	p := filepath.Join(h.homeDir, ".ssh", "authorized_keys")
	if err := os.WriteFile(p, body, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *localShellHost) readAuthKeys() ([]byte, error) {
	return os.ReadFile(filepath.Join(h.homeDir, ".ssh", "authorized_keys"))
}

func (h *localShellHost) seedGate(spec fakeGateSpec, gatePub []byte, pinBytes []byte) {
	h.t.Helper()
	gdir := filepath.Join(h.homeDir, ".sshgate-gate")
	if err := os.MkdirAll(gdir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gdir, "gate"), renderFakeGateScript(spec), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if gatePub != nil {
		if err := os.WriteFile(filepath.Join(gdir, "gate.pub"), gatePub, 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
	if pinBytes != nil {
		if err := os.WriteFile(filepath.Join(gdir, "jail"), pinBytes, 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *localShellHost) lockExists() bool {
	_, err := os.Lstat(filepath.Join(h.homeDir, ".sshgate-provision.lock"))
	return err == nil
}

func (h *localShellHost) gateDirExists() bool {
	_, err := os.Lstat(filepath.Join(h.homeDir, ".sshgate-gate"))
	return err == nil
}

func (h *localShellHost) record(ev hostEvent) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *localShellHost) snapshotEvents() []hostEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]hostEvent, len(h.events))
	copy(out, h.events)
	return out
}

// isFirstMatchingKeyRestricted mirrors OpenSSH's authorized_keys first-match rule.
func (h *localShellHost) authLineMode() (matched bool, restricted bool) {
	raw, err := h.readAuthKeys()
	if err != nil {
		return false, false
	}
	wantBytes := h.sshgatePub.Marshal()
	wantPrefix := fmt.Sprintf(commandForcingFmt, remoteGateBin)
	for _, line := range strings.Split(string(raw), "\n") {
		if !lineMatchesKey(line, wantBytes) {
			continue
		}
		return true, strings.HasPrefix(line, wantPrefix)
	}
	return false, false
}

func (h *localShellHost) install() {
	h.t.Helper()
	orig := newBootstrapSession
	h.t.Cleanup(func() { newBootstrapSession = orig })
	newBootstrapSession = func(ctx context.Context, host string, port int, _ *ssh.ClientConfig) (bootstrapSession, string, error) {
		h.mu.Lock()
		dialHook := h.onDial
		h.mu.Unlock()
		if dialHook != nil {
			if err := dialHook(ctx, host, port); err != nil {
				return nil, "", err
			}
		}
		matched, restricted := h.authLineMode()
		if !matched {
			return nil, "", errSSHUnableToAuthenticate()
		}
		h.record(hostEvent{Kind: "dial", Gated: restricted})
		return &localShellSession{host: h, gated: restricted}, h.fingerprint, nil
	}
}

type localShellSession struct {
	host  *localShellHost
	gated bool
}

func (s *localShellSession) Run(ctx context.Context, cmdStr string) ([]byte, []byte, error) {
	return s.runInternal(ctx, "run", cmdStr, nil)
}

func (s *localShellSession) RunWithStdin(ctx context.Context, cmdStr string, stdin io.Reader) ([]byte, []byte, error) {
	return s.runInternal(ctx, "run_stdin", cmdStr, stdin)
}

func (s *localShellSession) runInternal(ctx context.Context, kind, cmdStr string, stdin io.Reader) ([]byte, []byte, error) {
	s.host.record(hostEvent{Kind: kind, Gated: s.gated, Cmd: cmdStr})
	s.host.mu.Lock()
	runHook := s.host.onRun
	s.host.mu.Unlock()
	if runHook != nil {
		if handled, out, errOut, err := runHook(ctx, s.gated, cmdStr); handled {
			return out, errOut, err
		}
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if cmdStr == sigwire.HostKeysCommand { // never the files of the machine that runs the test
		out, err := s.host.hostKeys()
		return []byte(out), nil, err
	}

	var c *exec.Cmd
	if s.gated {
		gatePath := filepath.Join(s.host.homeDir, ".sshgate-gate", "gate")
		c = exec.CommandContext(ctx, gatePath)
		c.Env = append(cleanBaseEnv(s.host.homeDir), "SSH_ORIGINAL_COMMAND="+cmdStr)
	} else {
		c = exec.CommandContext(ctx, "/bin/sh", "-c", cmdStr)
		c.Env = cleanBaseEnv(s.host.homeDir)
	}
	if stdin != nil {
		c.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	if ctx.Err() != nil {
		return stdout.Bytes(), stderr.Bytes(), ctx.Err()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.Bytes(), stderr.Bytes(), &RemoteExitError{
				Code:   ee.ExitCode(),
				Stderr: strings.TrimSpace(stderr.String()),
				Err:    ee,
			}
		}
		return stdout.Bytes(), stderr.Bytes(), err
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}

func (s *localShellSession) Upload(ctx context.Context, body []byte, remotePath, mode string) error {
	s.host.record(hostEvent{Kind: "upload", Gated: s.gated, RemotePath: remotePath, Mode: mode})
	s.host.mu.Lock()
	upHook := s.host.onUpload
	s.host.mu.Unlock()
	if upHook != nil {
		if err := upHook(ctx, body, remotePath, mode); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.gated {
		return errors.New("upload attempted on gated session")
	}
	if strings.ContainsAny(remotePath, " \t\n\r\x00\"'\\$`|&;<>(){}*?[]!#") {
		return fmt.Errorf("upload: remotePath %q contains shell metacharacters", remotePath)
	}
	cmdStr := fmt.Sprintf("cat > %s && chmod %s %s", remotePath, mode, remotePath)
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmdStr)
	c.Env = cleanBaseEnv(s.host.homeDir)
	c.Stdin = bytes.NewReader(body)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	err := c.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return &RemoteExitError{Code: ee.ExitCode(), Stderr: strings.TrimSpace(stderr.String()), Err: ee}
		}
		return err
	}
	return nil
}

func (s *localShellSession) Close() error { return nil }

func cleanBaseEnv(home string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	return []string{"HOME=" + home, "PATH=" + pathVal}
}

func generateValidGatePubPEM(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "SSHGATE ED25519 PUBLIC KEY", Bytes: pub})
}

// provisionMaterialsWithGate writes a real fakeGateScript as GateBinaryPath
// and a valid Ed25519 PEM gate.pub as GatePubPath so localShellHost runs end
// to end with real POSIX /bin/sh and real Ed25519 pubkey validation.
func provisionMaterialsWithGate(t *testing.T, spec fakeGateSpec) (provisionCfg, ssh.PublicKey, []byte) {
	t.Helper()
	dir := t.TempDir()
	gateBin := filepath.Join(dir, "sshgate-gate-linux-amd64")
	if err := os.WriteFile(gateBin, renderFakeGateScript(spec), 0o755); err != nil {
		t.Fatal(err)
	}
	gatePubBytes := generateValidGatePubPEM(t)
	gatePub := filepath.Join(dir, "gate.pub")
	if err := os.WriteFile(gatePub, gatePubBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	privPath, pub := writeSSHGateKeypair(t)
	cfg := provisionCfg{
		GateBinaryPath: gateBin,
		GatePubPath:    gatePub,
		SSHGateKeyPath: privPath,
		SSHGatePubPath: privPath + ".pub",
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		ServersPath:    filepath.Join(t.TempDir(), "servers.json"),
	}
	return cfg, pub, gatePubBytes
}

func assertValidJSON(t *testing.T, raw []byte) {
	t.Helper()
	if !json.Valid(raw) {
		t.Fatalf("invalid json: %q", raw)
	}
}
