//go:build provision_jail

// Real-SSH provisioning acceptance suites for Phase 5 §9:
//   - make test-provision-jail PROVISION_CASE=capable  PROVISION_FIXTURE=<path>
//   - make test-provision-jail PROVISION_CASE=absent   PROVISION_FIXTURE=<path>
//   - make test-provision-jail PROVISION_CASE=apparmor PROVISION_FIXTURE=<path>
//
// Never skips on missing fixtures or environment issues; fails loudly.
package provision_jail_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type provFixture struct {
	Name               string `json:"name"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	User               string `json:"user"`
	AdminKeyPath       string `json:"admin_key_path"`
	DeclaredCapability string `json:"declared_capability"`
	PrivilegeLane      string `json:"privilege_lane"`
	CanSudo            bool   `json:"can_sudo,omitempty"`
	AltHost            string `json:"alt_host,omitempty"`
	RebootCmd          string `json:"reboot_cmd,omitempty"`
	Notes              string `json:"notes,omitempty"`
}

type provEnv struct {
	fx        provFixture
	gateBin   string
	cliBin    string
	adminSSH  *sshpkg.Client
	adminPub  string
	hostFP    string
	kernelRel string
}

func loadProvEnv(t *testing.T, wantCase string) *provEnv {
	t.Helper()
	fixturePath := strings.TrimSpace(os.Getenv("SSHGATE_PROVISION_FIXTURE"))
	if fixturePath == "" {
		t.Fatalf("SSHGATE_PROVISION_FIXTURE is empty (use make test-provision-jail)")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture %s: %v", fixturePath, err)
	}
	var fx provFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse fixture %s: %v", fixturePath, err)
	}
	if fx.Port <= 0 {
		fx.Port = 22
	}
	if fx.AltHost == "" {
		if fx.Host == "127.0.0.1" {
			fx.AltHost = "localhost"
		} else {
			fx.AltHost = fx.Host
		}
	}
	if fx.DeclaredCapability != wantCase {
		t.Fatalf("fixture declared_capability=%q != expected case %q", fx.DeclaredCapability, wantCase)
	}

	gateBin := strings.TrimSpace(os.Getenv("SSHGATE_PROVISION_GATE_BIN"))
	if gateBin == "" {
		gateBin = filepath.Join(t.TempDir(), "sshgate-gate-linux-amd64")
		cmd := exec.Command("go", "build", "-trimpath", "-o", gateBin, "../../src/gate/cmd/sshgate-gate")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build gate: %v\n%s", err, out)
		}
	}
	cliBin := strings.TrimSpace(os.Getenv("SSHGATE_PROVISION_CLI_BIN"))
	if cliBin == "" {
		cliBin = filepath.Join(t.TempDir(), "sshgate")
		cmd := exec.Command("go", "build", "-trimpath", "-o", cliBin, "../../src/cli/cmd/sshgate")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build cli: %v\n%s", err, out)
		}
	}

	kh := filepath.Join(t.TempDir(), "admin_known_hosts")
	adminSSH := &sshpkg.Client{
		KeyPath:        fx.AdminKeyPath,
		KnownHostsPath: kh,
		Timeout:        15 * time.Second,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, stderr, exit, err := adminSSH.Run(ctx, fx.Host, fx.User, fx.Port, "uname -r")
	if err != nil || exit != 0 {
		t.Fatalf("admin SSH probe to %s@%s:%d failed: exit=%d err=%v stderr=%q", fx.User, fx.Host, fx.Port, exit, err, string(stderr))
	}
	kernelRel := strings.TrimSpace(string(out))

	// Capture admin public key from admin_key_path.pub (or derive from private key).
	adminPrivBytes, err := os.ReadFile(fx.AdminKeyPath)
	if err != nil {
		t.Fatalf("read admin key %s: %v", fx.AdminKeyPath, err)
	}
	signer, err := ssh.ParsePrivateKey(adminPrivBytes)
	if err != nil {
		t.Fatalf("parse admin key: %v", err)
	}
	adminPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	// Capture host fingerprint from TOFU known_hosts.
	khBytes, err := os.ReadFile(kh)
	if err != nil {
		t.Fatalf("read admin known_hosts: %v", err)
	}
	hostFP := ""
	for _, line := range strings.Split(string(khBytes), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 3 {
			pubKey, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(fields[1] + " " + fields[2]))
			if perr == nil {
				hostFP = sshpkg.Fingerprint(pubKey)
				break
			}
		}
	}
	if hostFP == "" {
		t.Fatalf("could not determine host fingerprint from %s", kh)
	}

	t.Logf("PROVISION_EVIDENCE: fixture=%s host=%s:%d user=%s kernel=%s declared=%s privilege_lane=%s",
		fx.Name, fx.Host, fx.Port, fx.User, kernelRel, fx.DeclaredCapability, fx.PrivilegeLane)

	return &provEnv{
		fx:        fx,
		gateBin:   gateBin,
		cliBin:    cliBin,
		adminSSH:  adminSSH,
		adminPub:  adminPub,
		hostFP:    hostFP,
		kernelRel: kernelRel,
	}
}

func (e *provEnv) adminRun(t *testing.T, cmd string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, stderr, exit, err := e.adminSSH.Run(ctx, e.fx.Host, e.fx.User, e.fx.Port, cmd)
	if err != nil || exit != 0 {
		t.Fatalf("adminRun(%q) failed: exit=%d err=%v stdout=%q stderr=%q", cmd, exit, err, string(out), string(stderr))
	}
	return string(out)
}

func (e *provEnv) adminRunAllowErr(cmd string) (stdout, stderr string, exit int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	o, se, ex, er := e.adminSSH.Run(ctx, e.fx.Host, e.fx.User, e.fx.Port, cmd)
	return string(o), string(se), ex, er
}

// resetRemote restores the disposable test account to a clean state containing
// ONLY the admin key in ~/.ssh/authorized_keys and no ~/.sshgate-gate or lock.
func (e *provEnv) resetRemote(t *testing.T) {
	t.Helper()
	cmd := fmt.Sprintf(`set -eu
rm -rf "$HOME/.sshgate-gate" "$HOME/.sshgate-provision.lock"
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
cat > "$HOME/.ssh/authorized_keys.reset" <<'SSHGATE_RESET_EOF'
%s
SSHGATE_RESET_EOF
chmod 600 "$HOME/.ssh/authorized_keys.reset"
mv "$HOME/.ssh/authorized_keys.reset" "$HOME/.ssh/authorized_keys"
`, e.adminPub)
	e.adminRun(t, cmd)
}

func (e *provEnv) pasteKey(t *testing.T, pubLine string) {
	t.Helper()
	cmd := fmt.Sprintf(`set -eu
cat >> "$HOME/.ssh/authorized_keys" <<'SSHGATE_KEY_EOF'
%s
SSHGATE_KEY_EOF
chmod 600 "$HOME/.ssh/authorized_keys"
`, strings.TrimSpace(pubLine))
	e.adminRun(t, cmd)
}

func (e *provEnv) writeAuthKeys(t *testing.T, content string) {
	t.Helper()
	cmd := fmt.Sprintf(`set -eu
cat > "$HOME/.ssh/authorized_keys.new" <<'SSHGATE_AK_EOF'
%s
SSHGATE_AK_EOF
chmod 600 "$HOME/.ssh/authorized_keys.new"
mv "$HOME/.ssh/authorized_keys.new" "$HOME/.ssh/authorized_keys"
`, strings.TrimRight(content, "\n"))
	e.adminRun(t, cmd)
}

type localProvState struct {
	dir        string
	cfg        tools.ProvisionConfig
	pubLine    string
	gatePriv   ed25519.PrivateKey
	gatePubPEM []byte
}

func (e *provEnv) newLocalState(t *testing.T) *localProvState {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ssh", "sshgate_ed25519")
	pubLine, err := tools.EnsureSSHGateKeypair(keyPath)
	if err != nil {
		t.Fatalf("EnsureSSHGateKeypair: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "SSHGATE ED25519 PUBLIC KEY", Bytes: pub})
	gatePubPath := filepath.Join(dir, "pubkey-distrib", "gate.pub")
	if err := os.MkdirAll(filepath.Dir(gatePubPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gatePubPath, pubPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return &localProvState{
		dir: dir,
		cfg: tools.ProvisionConfig{
			GateBinaryPath: e.gateBin,
			GatePubPath:    gatePubPath,
			SSHGateKeyPath: keyPath,
			SSHGatePubPath: keyPath + ".pub",
			KnownHostsPath: filepath.Join(dir, "known_hosts"),
			ServersPath:    filepath.Join(dir, "servers.json"),
		},
		pubLine:    pubLine,
		gatePriv:   priv,
		gatePubPEM: pubPEM,
	}
}

func (e *provEnv) runCLI(t *testing.T, st *localProvState, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	// Mirror sshgate CLI's XDG_CONFIG_HOME layout under st.dir/xdg.
	xdg := filepath.Join(st.dir, "xdg")
	cfgDir := filepath.Join(xdg, "sshgate")
	for _, sub := range []string{"ssh", "bin", "pubkey-distrib"} {
		if err := os.MkdirAll(filepath.Join(cfgDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	copyFile := func(src, dst string, mode os.FileMode) {
		if _, err := os.Stat(src); err != nil {
			return
		}
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(st.cfg.SSHGateKeyPath, filepath.Join(cfgDir, "ssh", "sshgate_ed25519"), 0o600)
	copyFile(st.cfg.SSHGatePubPath, filepath.Join(cfgDir, "ssh", "sshgate_ed25519.pub"), 0o644)
	copyFile(st.cfg.GateBinaryPath, filepath.Join(cfgDir, "bin", "sshgate-gate-linux-amd64"), 0o755)
	copyFile(st.cfg.GatePubPath, filepath.Join(cfgDir, "pubkey-distrib", "gate.pub"), 0o644)

	cmd := exec.Command(e.cliBin, args...)
	// ALWAYS isolate SSHGATE_SIGNER_SOCK so tests never dial a live host signer.
	cmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+xdg,
		"SSHGATE_SIGNER_SOCK="+filepath.Join(st.dir, "isolated-no-signer.sock"),
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *provEnv) signedWriteOverSSH(t *testing.T, st *localProvState, writeCmd string) (string, string, int, error) {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	payload := sigwire.SigPayload{
		Cmd:   writeCmd,
		TS:    now,
		Exp:   now + 60,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]),
		Host:  e.hostFP,
		V:     sigwire.EnvelopeV2,
		Ctx:   string(sigwire.ContextExec),
		Kid:   sigwire.KeyID(st.gatePriv.Public().(ed25519.PublicKey)),
		User:  e.fx.User,
	}
	signBytes, err := sigwire.SigningBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(st.gatePriv, signBytes)
	env, err := sigwire.EncodeSigned(sig, payload)
	if err != nil {
		t.Fatal(err)
	}
	c := &sshpkg.Client{
		KeyPath:        st.cfg.SSHGateKeyPath,
		KnownHostsPath: st.cfg.KnownHostsPath,
		Timeout:        15 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o, se, ex, er := c.Run(ctx, e.fx.Host, e.fx.User, e.fx.Port, env+" "+writeCmd)
	return string(o), string(se), ex, er
}

func (e *provEnv) gatedRun(t *testing.T, st *localProvState, cmd string) (string, string, int, error) {
	t.Helper()
	c := &sshpkg.Client{
		KeyPath:        st.cfg.SSHGateKeyPath,
		KnownHostsPath: st.cfg.KnownHostsPath,
		Timeout:        15 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o, se, ex, er := c.Run(ctx, e.fx.Host, e.fx.User, e.fx.Port, cmd)
	return string(o), string(se), ex, er
}

func writeGuardlessGateScript(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "guardless-gate")
	body := `#!/bin/sh
if [ "$#" -gt 0 ] && [ "$1" = "doctor" ]; then
  echo '{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"kernel-jailed (pin to claim)","unmet":[],"reads":"kernel-jailed, no network","features":{"now":{"route":"kernel"},"precheck":{"route":"kernel"}},"rehearsal":{"passed":true},"pin":{"state":"absent","requested":true,"result":"written"}}'
  exit 0
fi
if [ "${SSH_ORIGINAL_COMMAND:-}" = "SSHGATE_VERSION" ]; then
  echo "SSHGATE_VERSION rev=v0.1.5 tier=rw"
  exit 0
fi
echo "SSHGATE_OK"
`
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeGuardOKDoctorUnsupportedScript(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "no-doctor-gate")
	body := `#!/bin/sh
if [ "$#" -gt 0 ] && [ "$1" = "doctor" ]; then
  echo "gate: doctor: unknown flag --pin" >&2
  exit 65
fi
if [ "${SSH_ORIGINAL_COMMAND:-}" = "SSHGATE_VERSION" ]; then
  if [ -e "$HOME/.sshgate-provision.lock" ] || [ -L "$HOME/.sshgate-provision.lock" ]; then
    echo "gate: provisioning in progress or incomplete" >&2
    exit 75
  fi
  echo "SSHGATE_VERSION rev=v0.1.6 tier=ro"
  exit 0
fi
echo "SSHGATE_OK"
`
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

type noopSign struct{}

func (noopSign) Sign(context.Context, string, []signpkg.CmdReq) (signpkg.SignResult, error) {
	return signpkg.SignResult{}, fmt.Errorf("noopSign should not be called")
}
func (noopSign) RequestGrant(context.Context, string, string, string, []string, int64) (string, int64, error) {
	return "", 0, fmt.Errorf("noopSign")
}
func (noopSign) RevokeGrant(context.Context, string, string) error { return fmt.Errorf("noopSign") }
func (noopSign) ListGrants(context.Context, string, string) ([]signpkg.GrantInfo, error) {
	return nil, fmt.Errorf("noopSign")
}

func connectSDK(t *testing.T, srv *mcp.Server) (*mcpsdk.ClientSession, func()) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, c2sR, s2cW) }()
	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "provjail-sdk", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		cancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		_ = c2sR.Close()
		_ = s2cW.Close()
		<-done
		t.Fatalf("SDK connect: %v", err)
	}
	return cs, func() {
		_ = cs.Close()
		cancel()
		_ = c2sW.Close()
		_ = s2cW.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
		<-done
	}
}

func decodeToolResult[T any](t *testing.T, res *mcpsdk.CallToolResult) T {
	t.Helper()
	var out T
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal StructuredContent: %v (raw=%s)", err, b)
	}
	return out
}

// ---------------------------------------------------------------------
// MODE 1: capable (21 required leaves from Phase 5 §9)
// ---------------------------------------------------------------------

func TestProvisionJailOverSSH(t *testing.T) {
	env := loadProvEnv(t, "capable")
	t.Cleanup(func() { env.resetRemote(t) })

	provisionFresh := func(t *testing.T, st *localProvState, alias string, ro bool, netPol string) tools.ProvisionOutput {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		out, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias:    alias,
			Host:     env.fx.Host,
			Port:     env.fx.Port,
			User:     env.fx.User,
			ReadOnly: ro,
			Net:      netPol,
		})
		if err != nil {
			t.Fatalf("Provision(%s ro=%v net=%q): %v", alias, ro, netPol, err)
		}
		return out
	}

	assertPinModeAndNet := func(t *testing.T, wantNet string) {
		t.Helper()
		info := strings.TrimSpace(env.adminRun(t, `stat -c '%a' "$HOME/.sshgate-gate/jail"`))
		if info != "600" {
			t.Fatalf("jail pin mode=%q; want 600", info)
		}
		pinBody := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`)
		if !strings.Contains(pinBody, "net="+wantNet) {
			t.Fatalf("jail pin missing net=%s: %q", wantNet, pinBody)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("~/.sshgate-provision.lock still present after provisioning")
		}
	}

	t.Run("Tier1Deny", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		st.cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-gate.pub")
		env.pasteKey(t, st.pubLine)

		out := provisionFresh(t, st, "t1deny", true, "")
		if !out.ReadOnlyMode || !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementKernel || !*out.HostCapability.Pinned || *out.HostCapability.Net {
			t.Fatalf("Tier1Deny capability mismatch: %+v", out.HostCapability)
		}
		assertPinModeAndNet(t, "deny")
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate/gate.pub" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("Tier-1 installed gate.pub")
		}
		if o, se, ex, err := env.gatedRun(t, st, "uname -r"); err != nil || ex != 0 || !strings.Contains(o, env.kernelRel) {
			t.Fatalf("Tier-1 jailed read failed: out=%q err=%v stderr=%q exit=%d", o, err, se, ex)
		}
		if _, se, ex, _ := env.gatedRun(t, st, "touch /tmp/t1deny-write"); ex != 77 || !strings.Contains(se, "no signing key configured") {
			t.Fatalf("Tier-1 write not refused cleanly: exit=%d stderr=%q", ex, se)
		}
		t.Logf("PROVISION_EVIDENCE: leaf=Tier1Deny observed=%s pinned=%v net=%v label=%q",
			out.HostCapability.Enforcement, *out.HostCapability.Pinned, *out.HostCapability.Net, out.HostCapability.Label)
	})

	t.Run("Tier1Allow", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		st.cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-gate.pub")
		env.pasteKey(t, st.pubLine)

		out := provisionFresh(t, st, "t1allow", true, "allow")
		if !out.ReadOnlyMode || !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementKernel || !*out.HostCapability.Pinned || !*out.HostCapability.Net {
			t.Fatalf("Tier1Allow capability mismatch: %+v", out.HostCapability)
		}
		assertPinModeAndNet(t, "allow")
		if _, se, ex, _ := env.gatedRun(t, st, "touch /tmp/t1allow-write"); ex != 77 {
			t.Fatalf("Tier-1 allow write not refused: exit=%d stderr=%q", ex, se)
		}
	})

	t.Run("Tier2Deny", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)

		out := provisionFresh(t, st, "t2deny", false, "")
		if out.ReadOnlyMode || out.XferBoxPub == "" || out.XferIDPub == "" || !out.HostCapability.IsComplete() || !*out.HostCapability.Pinned || *out.HostCapability.Net {
			t.Fatalf("Tier2Deny output mismatch: %+v", out)
		}
		assertPinModeAndNet(t, "deny")
		marker := "/tmp/sg-t2deny-write.ok"
		_, se, ex, err := env.signedWriteOverSSH(t, st, "echo OK > "+marker+" && rm -f "+marker)
		if err != nil || ex != 0 {
			t.Fatalf("Tier-2 signed write failed: exit=%d err=%v stderr=%q", ex, err, se)
		}
	})

	t.Run("Tier2Allow", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)

		out := provisionFresh(t, st, "t2allow", false, "allow")
		if out.ReadOnlyMode || !out.HostCapability.IsComplete() || !*out.HostCapability.Pinned || !*out.HostCapability.Net {
			t.Fatalf("Tier2Allow output mismatch: %+v", out)
		}
		assertPinModeAndNet(t, "allow")
		marker := "/tmp/sg-t2allow-write.ok"
		_, se, ex, err := env.signedWriteOverSSH(t, st, "echo OK > "+marker+" && rm -f "+marker)
		if err != nil || ex != 0 {
			t.Fatalf("Tier-2 allow signed write failed: exit=%d err=%v stderr=%q", ex, err, se)
		}
	})

	t.Run("IdempotentTier1", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "id1a", true, "deny")
		before := env.adminRun(t, `stat -c '%i %Y' "$HOME/.sshgate-gate/gate" "$HOME/.sshgate-gate/jail"`)

		out2 := provisionFresh(t, st, "id1b", true, "")
		if !out2.Idempotent || !out2.ReadOnlyMode {
			t.Fatalf("IdempotentTier1 expected Idempotent=true ReadOnlyMode=true: %+v", out2)
		}
		after := env.adminRun(t, `stat -c '%i %Y' "$HOME/.sshgate-gate/gate" "$HOME/.sshgate-gate/jail"`)
		if before != after {
			t.Fatalf("IdempotentTier1 mutated remote files:\nbefore=%s\nafter=%s", before, after)
		}
	})

	t.Run("IdempotentTier2", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "id2a", false, "allow")
		before := env.adminRun(t, `stat -c '%i %Y' "$HOME/.sshgate-gate/gate" "$HOME/.sshgate-gate/gate.pub" "$HOME/.sshgate-gate/jail"`)

		out2 := provisionFresh(t, st, "id2b", false, "allow")
		if !out2.Idempotent || out2.ReadOnlyMode {
			t.Fatalf("IdempotentTier2 expected Idempotent=true ReadOnlyMode=false: %+v", out2)
		}
		after := env.adminRun(t, `stat -c '%i %Y' "$HOME/.sshgate-gate/gate" "$HOME/.sshgate-gate/gate.pub" "$HOME/.sshgate-gate/jail"`)
		if before != after {
			t.Fatalf("IdempotentTier2 mutated remote files:\nbefore=%s\nafter=%s", before, after)
		}
	})

	t.Run("SnapshotRefresh", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "snapbox", true, "deny")

		reg, err := registry.New(st.cfg.ServersPath)
		if err != nil {
			t.Fatal(err)
		}
		runner := &tools.Runner{
			Servers: reg,
			Sign:    noopSign{},
			SSH: &sshpkg.Client{
				KeyPath:        st.cfg.SSHGateKeyPath,
				KnownHostsPath: st.cfg.KnownHostsPath,
				Timeout:        15 * time.Second,
			},
			SignerSockPath: filepath.Join(t.TempDir(), "absent.sock"),
		}
		srv := &mcp.Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
		cs, cleanup := connectSDK(t, srv)
		defer cleanup()

		statusRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: mcp.ToolNameStatus})
		if err != nil || statusRes.IsError {
			t.Fatalf("status: %+v %v", statusRes, err)
		}
		statusOut := decodeToolResult[tools.StatusOutput](t, statusRes)
		pingRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
			Name:      mcp.ToolNamePing,
			Arguments: map[string]any{"alias": "snapbox"},
		})
		if err != nil || pingRes.IsError {
			t.Fatalf("ping: %+v %v", pingRes, err)
		}
		pingOut := decodeToolResult[tools.PingOutput](t, pingRes)
		listRes, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{Name: mcp.ToolNameListServers})
		if err != nil || listRes.IsError {
			t.Fatalf("list_servers: %+v %v", listRes, err)
		}
		listOut := decodeToolResult[tools.ListServersOutput](t, listRes)

		if len(statusOut.Servers) != 1 || len(listOut.Servers) != 1 {
			t.Fatalf("unexpected server counts: status=%d list=%d", len(statusOut.Servers), len(listOut.Servers))
		}
		if !statusOut.Servers[0].Reachable || !pingOut.Reachable {
			t.Fatalf("expected reachable host: status=%+v ping=%+v", statusOut.Servers[0], pingOut)
		}
		if statusOut.Servers[0].HostCapability.Enforcement != capability.EnforcementKernel ||
			pingOut.HostCapability.Enforcement != capability.EnforcementKernel ||
			listOut.Servers[0].HostCapability.Enforcement != capability.EnforcementKernel ||
			pingOut.HostCapability.Label != listOut.Servers[0].HostCapability.Label {
			t.Fatalf("status/ping/list capabilities disagree: status=%+v ping=%+v list=%+v",
				statusOut.Servers[0].HostCapability, pingOut.HostCapability, listOut.Servers[0].HostCapability)
		}
	})

	t.Run("ReadResultsUnknown", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "readbox", true, "deny")

		reg, err := registry.New(st.cfg.ServersPath)
		if err != nil {
			t.Fatal(err)
		}
		runner := &tools.Runner{
			Servers: reg,
			Sign:    noopSign{},
			SSH: &sshpkg.Client{
				KeyPath:        st.cfg.SSHGateKeyPath,
				KnownHostsPath: st.cfg.KnownHostsPath,
				Timeout:        15 * time.Second,
			},
		}
		srv := &mcp.Server{Runner: runner, Logger: log.New(io.Discard, "", 0)}
		cs, cleanup := connectSDK(t, srv)
		defer cleanup()

		res, err := cs.CallTool(context.Background(), &mcpsdk.CallToolParams{
			Name:      mcp.ToolName,
			Arguments: map[string]any{"alias": "readbox", "command": "uname -r"},
		})
		if err != nil || res.IsError {
			t.Fatalf("SDK run failed: %+v %v", res, err)
		}
		out := decodeToolResult[tools.RunOutput](t, res)
		txt := res.Content[0].(*mcpsdk.TextContent).Text
		if out.Enforcement != capability.EnforcementUnknown || out.HostCapability == nil || out.HostCapability.Enforcement != capability.EnforcementKernel {
			t.Fatalf("SDK read enforcement wrong: %+v", out)
		}
		if !strings.Contains(txt, "command enforcement=unknown;") || strings.Contains(txt, "command enforcement=kernel") {
			t.Fatalf("SDK text fallback wrong: %q", txt)
		}
	})

	t.Run("UnsupportedStagedTier1", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		st.cfg.GateBinaryPath = writeGuardlessGateScript(t, t.TempDir())
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "unsup1a", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "busy guard") {
			t.Fatalf("guardless Tier-1 staged gate not refused: %v", err)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("guardless Tier-1 failure leaked ~/.sshgate-gate")
		}
		// Independent second negative: guard OK, unsupported doctor (exit 65).
		st.cfg.GateBinaryPath = writeGuardOKDoctorUnsupportedScript(t, t.TempDir())
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "unsup1b", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true, AcceptClassifierOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "doctor") {
			t.Fatalf("doctor-unsupported Tier-1 staged gate not refused: %v", err)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("doctor-unsupported Tier-1 failure leaked ~/.sshgate-gate")
		}
	})

	t.Run("UnsupportedStagedTier2", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		akBefore := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)
		st.cfg.GateBinaryPath = writeGuardlessGateScript(t, t.TempDir())
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "unsup2a", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User,
		}); err == nil || !strings.Contains(err.Error(), "busy guard") || !strings.Contains(err.Error(), "FULL SHELL") {
			t.Fatalf("guardless Tier-2 staged gate refusal wrong: %v", err)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("guardless Tier-2 failure leaked ~/.sshgate-gate")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("guardless Tier-2 failure leaked ~/.sshgate-provision.lock")
		}
		if got := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`); got != akBefore {
			t.Fatalf("guardless Tier-2 failure modified authorized_keys")
		}
		st.cfg.GateBinaryPath = writeGuardOKDoctorUnsupportedScript(t, t.TempDir())
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "unsup2b", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, AcceptClassifierOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "doctor") || !strings.Contains(err.Error(), "FULL SHELL") {
			t.Fatalf("doctor-unsupported Tier-2 staged gate refusal wrong: %v", err)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("doctor-unsupported Tier-2 failure leaked ~/.sshgate-gate")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("doctor-unsupported Tier-2 failure leaked ~/.sshgate-provision.lock")
		}
		if got := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`); got != akBefore {
			t.Fatalf("doctor-unsupported Tier-2 failure modified authorized_keys")
		}
		if reg, err := registry.New(st.cfg.ServersPath); err == nil {
			if _, ok := reg.Get("unsup2a"); ok {
				t.Fatal("unsup2a leaked into servers.json")
			}
			if _, ok := reg.Get("unsup2b"); ok {
				t.Fatal("unsup2b leaked into servers.json")
			}
		}
	})

	hasPlainKeyLine := func(authKeys, pubLine string) bool {
		want := strings.TrimSpace(pubLine)
		for _, ln := range strings.Split(authKeys, "\n") {
			if strings.TrimSpace(ln) == want {
				return true
			}
		}
		return false
	}

	t.Run("ConcurrentSameAlias", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)

		// Synchronize both real plain bootstrap SSH sessions right before lock
		// acquisition so both race on ~/.sshgate-provision.lock concurrently.
		var entered atomic.Int32
		release := make(chan struct{})
		restore := tools.SetProvisionBeforeAcquireHook(func(ctx context.Context, _ string) {
			if entered.Add(1) == 2 {
				close(release)
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
		})
		defer restore()

		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := 0; i < 2; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				_, errs[i] = tools.Provision(ctx, st.cfg, tools.ProvisionInput{
					Alias: "samebox", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
				})
			}()
		}
		wg.Wait()
		if got := entered.Load(); got != 2 {
			t.Fatalf("ConcurrentSameAlias barrier entered=%d; want 2", got)
		}
		wins := 0
		for _, err := range errs {
			if err == nil {
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("ConcurrentSameAlias wins=%d errs=%v; want exactly 1", wins, errs)
		}
		assertPinModeAndNet(t, "deny")
		reg, err := registry.New(st.cfg.ServersPath)
		if err != nil {
			t.Fatalf("registry.New: %v", err)
		}
		if _, ok := reg.Get("samebox"); !ok {
			t.Fatal("winner alias missing from registry")
		}
		if hasPlainKeyLine(env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`), st.pubLine) {
			t.Fatal("ConcurrentSameAlias left plain key line in authorized_keys")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("ConcurrentSameAlias leaked ~/.sshgate-provision.lock")
		}
	})

	t.Run("ConcurrentDifferentAliases", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)

		// Synchronize both real plain bootstrap SSH sessions right before lock
		// acquisition so both aliases race on the same remote account.
		var entered atomic.Int32
		release := make(chan struct{})
		restore := tools.SetProvisionBeforeAcquireHook(func(ctx context.Context, _ string) {
			if entered.Add(1) == 2 {
				close(release)
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
		})
		defer restore()

		var wg sync.WaitGroup
		errs := make([]error, 2)
		hosts := []string{env.fx.Host, env.fx.AltHost}
		aliases := []string{"diffa", "diffb"}
		for i := 0; i < 2; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				_, errs[i] = tools.Provision(ctx, st.cfg, tools.ProvisionInput{
					Alias: aliases[i], Host: hosts[i], Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
				})
			}()
		}
		wg.Wait()
		if got := entered.Load(); got != 2 {
			t.Fatalf("ConcurrentDifferentAliases barrier entered=%d; want 2", got)
		}
		if errs[0] != nil && errs[1] != nil {
			t.Fatalf("both concurrent different-alias attempts failed: %v", errs)
		}
		assertPinModeAndNet(t, "deny")
		reg, err := registry.New(st.cfg.ServersPath)
		if err != nil {
			t.Fatalf("registry.New: %v", err)
		}
		for i, alias := range aliases {
			_, present := reg.Get(alias)
			if errs[i] == nil && !present {
				t.Fatalf("winner alias %q missing from servers.json", alias)
			}
			if errs[i] != nil && present {
				t.Fatalf("loser alias %q unexpectedly present in servers.json", alias)
			}
		}
		if hasPlainKeyLine(env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`), st.pubLine) {
			t.Fatal("ConcurrentDifferentAliases left plain key line in authorized_keys")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("ConcurrentDifferentAliases leaked ~/.sshgate-provision.lock")
		}
		// Winner's forced command and gate must remain intact and plain line gone.
		if o, se, ex, err := env.gatedRun(t, st, "uname -r"); err != nil || ex != 0 || !strings.Contains(o, env.kernelRel) {
			t.Fatalf("post-race gated read failed: out=%q stderr=%q exit=%d err=%v", o, se, ex, err)
		}
	})

	t.Run("StaleBootstrapRevalidation", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)

		// Pause reval2 on a REAL plain bootstrap SSH session BEFORE lock
		// acquisition while reval1 runs to completion and locks authorized_keys.
		// When released, reval2 acquires the lock on its stale plain session,
		// revalidates remote state, enters Case A, releases the unused lock,
		// and recovers via a fresh gated redial without mutating gate or pin.
		reval2Entered := make(chan struct{})
		releaseReval2 := make(chan struct{})
		var pausedOnce atomic.Bool
		restore := tools.SetProvisionBeforeAcquireHook(func(ctx context.Context, _ string) {
			if pausedOnce.CompareAndSwap(false, true) {
				close(reval2Entered)
				select {
				case <-releaseReval2:
				case <-ctx.Done():
				}
			}
		})
		defer restore()

		type res struct {
			out tools.ProvisionOutput
			err error
		}
		reval2Done := make(chan res, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			out, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
				Alias: "reval2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
			})
			reval2Done <- res{out: out, err: err}
		}()

		select {
		case <-reval2Entered:
		case <-time.After(30 * time.Second):
			close(releaseReval2)
			t.Fatal("reval2 never reached plain bootstrap pre-acquire hook")
		}

		// Complete reval1 while reval2 is paused on its plain bootstrap SSH session.
		provisionFresh(t, st, "reval1", true, "deny")
		gateHashBefore := strings.TrimSpace(env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/gate" | awk '{print $1}'`))
		pinBefore := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`)
		akBefore := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)

		// Release reval2 so its stale plain bootstrap session acquires lock ->
		// revalidates -> Case A -> releases unused lock -> recovers.
		close(releaseReval2)
		r2 := <-reval2Done
		if r2.err != nil {
			t.Fatalf("stale bootstrap revalidation failed: %v", r2.err)
		}
		if !r2.out.Idempotent {
			t.Fatalf("expected Case A idempotent recovery; got %+v", r2.out)
		}
		gateHashAfter := strings.TrimSpace(env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/gate" | awk '{print $1}'`))
		pinAfter := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`)
		akAfter := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)
		if gateHashBefore != gateHashAfter || pinBefore != pinAfter || akBefore != akAfter {
			t.Fatal("stale bootstrap revalidation altered existing gate, pin, or authorized_keys")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("stale bootstrap revalidation leaked ~/.sshgate-provision.lock")
		}
	})

	t.Run("RecoveryDuringInstall", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "inst1", true, "deny")
		// Simulate an active provisioning owner still holding ~/.sshgate-provision.lock.
		env.adminRun(t, `mkdir -m 0700 "$HOME/.sshgate-provision.lock" && echo '{"token":"11111111111111111111111111111111"}' > "$HOME/.sshgate-provision.lock/owner.json"`)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "inst2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "provisioning in progress or incomplete") {
			t.Fatalf("recovery during active lock not refused with busy guard: %v", err)
		}
		env.adminRun(t, `rm -rf "$HOME/.sshgate-provision.lock"`)
		out2 := provisionFresh(t, st, "inst2", true, "")
		if !out2.Idempotent {
			t.Fatalf("recovery after lock release failed: %+v", out2)
		}
	})

	t.Run("RecoveryMissingMaterialsTier1", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "nomat1a", true, "deny")

		st2 := *st
		st2.cfg.GateBinaryPath = filepath.Join(t.TempDir(), "missing-gate-bin")
		st2.cfg.GatePubPath = filepath.Join(t.TempDir(), "missing-gate.pub")
		out2 := provisionFresh(t, &st2, "nomat1b", true, "")
		if !out2.Idempotent || !out2.ReadOnlyMode {
			t.Fatalf("RecoveryMissingMaterialsTier1 failed: %+v", out2)
		}
	})

	t.Run("RecoveryMissingMaterialsTier2", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "nomat2a", false, "deny")

		st2 := *st
		st2.cfg.GateBinaryPath = filepath.Join(t.TempDir(), "missing-gate-bin")
		st2.cfg.GatePubPath = filepath.Join(t.TempDir(), "missing-gate.pub")
		out2 := provisionFresh(t, &st2, "nomat2b", false, "")
		if !out2.Idempotent || out2.ReadOnlyMode {
			t.Fatalf("RecoveryMissingMaterialsTier2 failed: %+v", out2)
		}
	})

	t.Run("PreservationRepair", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "rep1", false, "allow")

		// Seed custom pin + duplicate plain line FIRST in authorized_keys.
		customPin := "profile=ro-v1\nnet=allow\naccept_fs=network\n"
		env.adminRun(t, fmt.Sprintf("umask 077\ncat > \"$HOME/.sshgate-gate/jail\" <<'SSHGATE_PIN_EOF'\n%sSSHGATE_PIN_EOF\nchmod 600 \"$HOME/.sshgate-gate/jail\"\n", customPin))
		existingAK := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)
		env.writeAuthKeys(t, env.adminPub+"\n"+st.pubLine+"\n"+existingAK)

		st2 := *st
		st2.cfg.GateBinaryPath = filepath.Join(t.TempDir(), "absent-bin")
		st2.cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-pub")
		out2 := provisionFresh(t, &st2, "rep2", false, "")
		if !out2.PreservationRepair || out2.ReadOnlyMode {
			t.Fatalf("PreservationRepair output wrong: %+v", out2)
		}
		gotPin := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`)
		if gotPin != customPin {
			t.Fatalf("PreservationRepair altered custom pin: got=%q want=%q", gotPin, customPin)
		}
		gotMode := strings.TrimSpace(env.adminRun(t, `stat -c '%a' "$HOME/.sshgate-gate/jail"`))
		if gotMode != "600" {
			t.Fatalf("PreservationRepair pin mode=%q; want 600", gotMode)
		}
	})

	t.Run("UnsupportedRepairGate", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "urep1", true, "deny")

		// Replace canonical gate with a guardless binary and prepend duplicate plain line.
		guardless := writeGuardlessGateScript(t, t.TempDir())
		gb, err := os.ReadFile(guardless)
		if err != nil {
			t.Fatal(err)
		}
		c := env.adminSSH
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, _, _, err := c.RunWithStdin(ctx, env.fx.Host, env.fx.User, env.fx.Port, `cat > "$HOME/.sshgate-gate/gate" && chmod 755 "$HOME/.sshgate-gate/gate"`, bytes.NewReader(gb)); err != nil {
			t.Fatalf("seed guardless gate: %v", err)
		}
		existingAK := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)
		env.writeAuthKeys(t, env.adminPub+"\n"+st.pubLine+"\n"+existingAK)
		akBefore := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)
		gateHashBefore := strings.TrimSpace(env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/gate" | awk '{print $1}'`))
		pinBefore := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`)

		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "urep2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "busy guard") || !strings.Contains(err.Error(), "FULL SHELL") {
			t.Fatalf("UnsupportedRepairGate refusal wrong: %v", err)
		}
		if got := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`); got != akBefore {
			t.Fatal("UnsupportedRepairGate modified authorized_keys")
		}
		if got := strings.TrimSpace(env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/gate" | awk '{print $1}'`)); got != gateHashBefore {
			t.Fatal("UnsupportedRepairGate altered existing gate binary")
		}
		if got := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`); got != pinBefore {
			t.Fatal("UnsupportedRepairGate altered existing jail pin")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("UnsupportedRepairGate leaked ~/.sshgate-provision.lock")
		}
		if reg, err := registry.New(st.cfg.ServersPath); err == nil {
			if _, ok := reg.Get("urep2"); ok {
				t.Fatal("UnsupportedRepairGate leaked urep2 into servers.json")
			}
		}
	})

	t.Run("RotationOwnership", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		out := provisionFresh(t, st, "rot1", false, "allow")

		customPin := "profile=ro-v1\nnet=allow\naccept_fs=network\n"
		env.adminRun(t, fmt.Sprintf("umask 077\ncat > \"$HOME/.sshgate-gate/jail\" <<'SSHGATE_PIN_EOF'\n%sSSHGATE_PIN_EOF\nchmod 600 \"$HOME/.sshgate-gate/jail\"\n", customPin))
		// Re-open plain window for SSHGate key.
		env.writeAuthKeys(t, env.adminPub+"\n"+st.pubLine+"\n")

		stRot := *st
		stRot.cfg.GateBinaryPath = filepath.Join(t.TempDir(), "absent-bin")
		stRot.cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-pub")
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		rotOut, err := tools.RotateXferKeys(ctx, stRot.cfg, tools.RotateInput{Alias: "rot1"})
		if err != nil {
			t.Fatalf("RotateXferKeys: %v", err)
		}
		if rotOut.XferBoxPub == "" || rotOut.XferBoxPub == out.XferBoxPub {
			t.Fatalf("RotateXferKeys did not rotate box pubkey")
		}
		if gotPin := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`); gotPin != customPin {
			t.Fatalf("RotateXferKeys altered pin: got=%q want=%q", gotPin, customPin)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("RotateXferKeys leaked lock")
		}
	})

	t.Run("UnsupportedRotationGate", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "urot1", false, "deny")

		guardless := writeGuardlessGateScript(t, t.TempDir())
		gb, err := os.ReadFile(guardless)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, _, _, err := env.adminSSH.RunWithStdin(ctx, env.fx.Host, env.fx.User, env.fx.Port, `cat > "$HOME/.sshgate-gate/gate" && chmod 755 "$HOME/.sshgate-gate/gate"`, bytes.NewReader(gb)); err != nil {
			t.Fatalf("seed guardless gate: %v", err)
		}
		env.writeAuthKeys(t, env.adminPub+"\n"+st.pubLine+"\n")
		akBefore := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`)
		gateHashBefore := strings.TrimSpace(env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/gate" | awk '{print $1}'`))
		pinBefore := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`)
		xferBefore := env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/xfer-box.key" "$HOME/.sshgate-gate/xfer-id.key"`)

		if _, err := tools.RotateXferKeys(ctx, st.cfg, tools.RotateInput{Alias: "urot1"}); err == nil ||
			!strings.Contains(err.Error(), "busy guard") ||
			!strings.Contains(err.Error(), "FULL SHELL") ||
			!strings.Contains(err.Error(), "update_gate") {
			t.Fatalf("UnsupportedRotationGate refusal wrong: %v", err)
		}
		if got := env.adminRun(t, `cat "$HOME/.ssh/authorized_keys"`); got != akBefore {
			t.Fatal("UnsupportedRotationGate modified authorized_keys")
		}
		if got := strings.TrimSpace(env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/gate" | awk '{print $1}'`)); got != gateHashBefore {
			t.Fatal("UnsupportedRotationGate altered existing gate binary")
		}
		if got := env.adminRun(t, `cat "$HOME/.sshgate-gate/jail"`); got != pinBefore {
			t.Fatal("UnsupportedRotationGate altered existing jail pin")
		}
		if got := env.adminRun(t, `sha256sum "$HOME/.sshgate-gate/xfer-box.key" "$HOME/.sshgate-gate/xfer-id.key"`); got != xferBefore {
			t.Fatal("UnsupportedRotationGate altered xfer key files")
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-provision.lock" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("UnsupportedRotationGate leaked ~/.sshgate-provision.lock")
		}
	})

	t.Run("RecoveryDuringRotation", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		provisionFresh(t, st, "recrot1", false, "deny")
		env.adminRun(t, `mkdir -m 0700 "$HOME/.sshgate-provision.lock" && echo '{"token":"22222222222222222222222222222222","op":"rotate"}' > "$HOME/.sshgate-provision.lock/owner.json"`)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "recrot2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User,
		}); err == nil || !strings.Contains(err.Error(), "provisioning in progress or incomplete") {
			t.Fatalf("RecoveryDuringRotation not refused with busy guard: %v", err)
		}
		env.adminRun(t, `rm -rf "$HOME/.sshgate-provision.lock"`)
	})
}

// ---------------------------------------------------------------------
// MODE 2: absent (4 required leaves from Phase 5 §9)
// ---------------------------------------------------------------------

func TestProvisionJailAbsentOverSSH(t *testing.T) {
	env := loadProvEnv(t, "absent")
	t.Cleanup(func() { env.resetRemote(t) })

	t.Run("DefaultRefusedTier1", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "abs1", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "--accept-classifier-only") {
			t.Fatalf("DefaultRefusedTier1 unexpected err: %v", err)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("DefaultRefusedTier1 leaked ~/.sshgate-gate")
		}
	})

	t.Run("DefaultRefusedTier2", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "abs2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User,
		}); err == nil || !strings.Contains(err.Error(), "--accept-classifier-only") {
			t.Fatalf("DefaultRefusedTier2 unexpected err: %v", err)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("DefaultRefusedTier2 leaked ~/.sshgate-gate")
		}
	})

	t.Run("AcceptedTier1", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		st.cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-gate.pub")
		env.pasteKey(t, st.pubLine)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		out, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "acc1", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true, AcceptClassifierOnly: true,
		})
		if err != nil {
			t.Fatalf("AcceptedTier1 failed: %v", err)
		}
		if !out.ClassifierOnlyAccepted || !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementClassifier || *out.HostCapability.Pinned {
			t.Fatalf("AcceptedTier1 capability mismatch: %+v", out.HostCapability)
		}
		if strings.TrimSpace(env.adminRun(t, `test -e "$HOME/.sshgate-gate/jail" && echo PRESENT || echo ABSENT`)) != "ABSENT" {
			t.Fatal("AcceptedTier1 wrote unexpected jail pin")
		}
		if o, se, ex, err := env.gatedRun(t, st, "uname -r"); err != nil || ex != 0 || !strings.Contains(o, env.kernelRel) {
			t.Fatalf("AcceptedTier1 read failed: out=%q stderr=%q exit=%d err=%v", o, se, ex, err)
		}
		if _, _, ex, _ := env.gatedRun(t, st, "touch /tmp/acc1-write"); ex != 77 {
			t.Fatalf("AcceptedTier1 write not refused: exit=%d", ex)
		}
		t.Logf("PROVISION_EVIDENCE: leaf=AcceptedTier1 observed=%s pinned=%v net=%v label=%q",
			out.HostCapability.Enforcement, *out.HostCapability.Pinned, *out.HostCapability.Net, out.HostCapability.Label)
	})

	t.Run("AcceptedTier2", func(t *testing.T) {
		env.resetRemote(t)
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		out, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "acc2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, AcceptClassifierOnly: true,
		})
		if err != nil {
			t.Fatalf("AcceptedTier2 failed: %v", err)
		}
		if !out.ClassifierOnlyAccepted || out.XferBoxPub == "" || out.XferIDPub == "" {
			t.Fatalf("AcceptedTier2 output mismatch: %+v", out)
		}
		marker := "/tmp/sg-acc2-write.ok"
		if _, se, ex, err := env.signedWriteOverSSH(t, st, "echo OK > "+marker+" && rm -f "+marker); err != nil || ex != 0 {
			t.Fatalf("AcceptedTier2 signed write failed: exit=%d err=%v stderr=%q", ex, err, se)
		}
	})
}

// ---------------------------------------------------------------------
// MODE 3: apparmor (3 required leaves from Phase 5 §9 + tightened O5 recipe)
// ---------------------------------------------------------------------

func TestProvisionAppArmorProfile(t *testing.T) {
	env := loadProvEnv(t, "apparmor")
	if !env.fx.CanSudo {
		t.Fatalf("apparmor mode requires fixture.can_sudo=true on a disposable Ubuntu 24.04 VM")
	}

	const profilePath = "/etc/apparmor.d/sshgate-gate"
	cleanupAppArmor := func() {
		_, _, _, _ = env.adminRunAllowErr("sudo apparmor_parser -R " + profilePath + " 2>/dev/null || true; sudo rm -f " + profilePath)
		env.resetRemote(t)
	}
	t.Cleanup(cleanupAppArmor)

	requireClampOn := func(t *testing.T) {
		t.Helper()
		val := strings.TrimSpace(env.adminRun(t, "cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns"))
		if val != "1" {
			t.Fatalf("kernel.apparmor_restrict_unprivileged_userns=%q; want 1 (stock restriction must remain enabled)", val)
		}
	}

	t.Run("Restricted", func(t *testing.T) {
		cleanupAppArmor()
		requireClampOn(t)

		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		// Without profile or consent: refused with AppArmor clamp hint.
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "aarest1", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "AppArmor") {
			t.Fatalf("Restricted baseline did not surface AppArmor guidance: %v", err)
		}

		// With explicit --accept-classifier-only: classifier-only baseline succeeds.
		out, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "aarest2", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true, AcceptClassifierOnly: true,
		})
		if err != nil {
			t.Fatalf("Restricted classifier-only baseline failed: %v", err)
		}
		if out.HostCapability.Enforcement != capability.EnforcementClassifier || *out.HostCapability.Pinned {
			t.Fatalf("Restricted expected classifier unpinned: %+v", out.HostCapability)
		}
		t.Logf("PROVISION_EVIDENCE: leaf=Restricted clamp=1 observed=%s pinned=%v",
			out.HostCapability.Enforcement, *out.HostCapability.Pinned)
	})

	t.Run("ScopedProfile", func(t *testing.T) {
		cleanupAppArmor()
		requireClampOn(t)

		// Resolve canonical home directory and install the tightened O5 explicit
		// canonical-path AppArmor profile (root:root 0644, sudo apparmor_parser -r -W).
		canonHome := strings.TrimSpace(env.adminRun(t, `readlink -f "$HOME"`))
		gateCanon := canonHome + "/.sshgate-gate/gate"
		profileBody := fmt.Sprintf(`abi <abi/4.0>,
include <tunables/global>

profile sshgate-gate %s flags=(unconfined) {
  userns,
}
`, gateCanon)
		installCmd := fmt.Sprintf(`set -eu
cat <<'SSHGATE_AA_EOF' | sudo tee %s >/dev/null
%sSSHGATE_AA_EOF
sudo chown root:root %s
sudo chmod 0644 %s
sudo apparmor_parser -r -W %s
sudo aa-status | grep -q 'sshgate-gate'
systemctl is-enabled apparmor | grep -qx 'enabled'
`, profilePath, profileBody, profilePath, profilePath, profilePath)
		env.adminRun(t, installCmd)
		requireClampOn(t)

		// Integrated CLI path (`sshgate add` without --accept-classifier-only):
		// rehearsal and pinning MUST succeed with global restriction still 1.
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		target := fmt.Sprintf("%s@%s:%d", env.fx.User, env.fx.Host, env.fx.Port)
		cliOut, err := env.runCLI(t, st, nil, "add", "aascoped", target)
		if err != nil {
			t.Fatalf("integrated CLI `sshgate add` under scoped profile failed: %v\n%s", err, cliOut)
		}
		requireClampOn(t)

		// Copy CLI's known_hosts to st.cfg.KnownHostsPath for direct SSH checks.
		cliKH := filepath.Join(st.dir, "xdg", "sshgate", "known_hosts")
		if khBytes, rerr := os.ReadFile(cliKH); rerr == nil {
			_ = os.WriteFile(st.cfg.KnownHostsPath, khBytes, 0o600)
		}

		// Confirm pin 0600, SSHGATE_JAIL kernel pinned, ordinary jailed read,
		// and child AppArmor label inheritance on both read and signed write.
		if mode := strings.TrimSpace(env.adminRun(t, `stat -c '%a' "$HOME/.sshgate-gate/jail"`)); mode != "600" {
			t.Fatalf("jail pin mode=%q; want 600", mode)
		}
		jailOut, jailErr, jailEx, jerr := env.gatedRun(t, st, "SSHGATE_JAIL")
		if jerr != nil || jailEx != 0 {
			t.Fatalf("SSHGATE_JAIL under scoped profile failed: exit=%d err=%v stderr=%q", jailEx, jerr, jailErr)
		}
		snap, perr := capability.ParseSnapshot([]byte(jailOut), time.Now().UTC())
		if perr != nil || snap.Enforcement != capability.EnforcementKernel || !snap.Pinned || snap.Net {
			t.Fatalf("SSHGATE_JAIL mismatch under scoped profile: snap=%+v err=%v raw=%q", snap, perr, jailOut)
		}

		readLabel, readErr, readEx, rerr := env.gatedRun(t, st, "cat /proc/self/attr/current")
		if rerr != nil || readEx != 0 {
			t.Fatalf("jailed read under scoped profile failed: exit=%d err=%v stderr=%q", readEx, rerr, readErr)
		}
		writeLabel, writeErr, writeEx, werr := env.signedWriteOverSSH(t, st, "cat /proc/self/attr/current && echo ok >/dev/null")
		if werr != nil || writeEx != 0 {
			t.Fatalf("signed write under scoped profile failed: exit=%d err=%v stderr=%q", writeEx, werr, writeErr)
		}

		// Optional reboot persistence check (when fixture supplies reboot_cmd).
		rebootVerified := "skipped-no-cmd"
		if strings.TrimSpace(env.fx.RebootCmd) != "" {
			rcmd := exec.Command("/bin/sh", "-c", env.fx.RebootCmd)
			if out, err := rcmd.CombinedOutput(); err != nil {
				t.Fatalf("reboot_cmd failed: %v\n%s", err, out)
			}
			requireClampOn(t)
			env.adminRun(t, `sudo aa-status | grep -q 'sshgate-gate'`)
			postJail, postSE, postEx, postErr := env.gatedRun(t, st, "SSHGATE_JAIL")
			if postErr != nil || postEx != 0 {
				t.Fatalf("post-reboot SSHGATE_JAIL failed: exit=%d err=%v stderr=%q", postEx, postErr, postSE)
			}
			postSnap, perr := capability.ParseSnapshot([]byte(postJail), time.Now().UTC())
			if perr != nil || postSnap.Enforcement != capability.EnforcementKernel || !postSnap.Pinned {
				t.Fatalf("post-reboot SSHGATE_JAIL lost kernel pin: %+v err=%v", postSnap, perr)
			}
			if _, se, ex, err := env.gatedRun(t, st, "uname -r"); err != nil || ex != 0 {
				t.Fatalf("post-reboot jailed read failed: exit=%d err=%v stderr=%q", ex, err, se)
			}
			rebootVerified = "passed"
		}

		// Verify O5 fail-closed warning: unloading profile on a pinned host
		// makes reads fail closed (exit 77, gate: read jail unavailable).
		env.adminRun(t, "sudo apparmor_parser -R "+profilePath)
		_, unloadSE, unloadEx, _ := env.gatedRun(t, st, "uname -r")
		if unloadEx != 77 || !strings.Contains(unloadSE, "read jail unavailable") {
			t.Fatalf("unloading profile on pinned host did not fail closed (exit 77): exit=%d stderr=%q", unloadEx, unloadSE)
		}

		gateSum := sha256.Sum256([]byte(profileBody))
		t.Logf("PROVISION_EVIDENCE: leaf=ScopedProfile gate_path=%s profile_sha256=%x clamp=1 read_attr=%q write_attr=%q reboot=%s unload_pinned_exit=%d",
			gateCanon, gateSum[:8], strings.TrimSpace(readLabel), strings.TrimSpace(writeLabel), rebootVerified, unloadEx)
	})

	t.Run("Restored", func(t *testing.T) {
		cleanupAppArmor()
		requireClampOn(t)
		if _, _, ex, _ := env.adminRunAllowErr("sudo aa-status | grep -q 'sshgate-gate'"); ex == 0 {
			t.Fatal("sshgate-gate profile still loaded in aa-status after cleanup")
		}
		st := env.newLocalState(t)
		env.pasteKey(t, st.pubLine)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := tools.Provision(ctx, st.cfg, tools.ProvisionInput{
			Alias: "aarestored", Host: env.fx.Host, Port: env.fx.Port, User: env.fx.User, ReadOnly: true,
		}); err == nil || !strings.Contains(err.Error(), "AppArmor") {
			t.Fatalf("Restored host did not reproduce stock AppArmor refusal: %v", err)
		}
		t.Logf("PROVISION_EVIDENCE: leaf=Restored clamp=1 profile_loaded=false baseline_reproduced=true")
	})
}
