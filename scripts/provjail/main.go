// provjail runs and strictly judges `go test -json` for Phase 5 real-SSH
// provisioning acceptance (`make test-provision-jail PROVISION_CASE=capable|absent|apparmor PROVISION_FIXTURE=<path>`).
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type ProvisionFixture struct {
	Name               string `json:"name"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	User               string `json:"user"`
	AdminKeyPath       string `json:"admin_key_path"`
	DeclaredCapability string `json:"declared_capability"` // "capable" | "absent" | "apparmor"
	PrivilegeLane      string `json:"privilege_lane"`      // e.g. "non-root"
	CanSudo            bool   `json:"can_sudo,omitempty"`
	AltHost            string `json:"alt_host,omitempty"`
	RebootCmd          string `json:"reboot_cmd,omitempty"`
	Notes              string `json:"notes,omitempty"`
}

type TestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

const provPkg = "github.com/karthikeyan5/sshgate/tests/provision_jail"

var caseRuns = map[string]string{
	"capable":  "^TestProvisionJailOverSSH$",
	"absent":   "^TestProvisionJailAbsentOverSSH$",
	"apparmor": "^TestProvisionAppArmorProfile$",
}

var caseLeaves = map[string][]string{
	"capable": {
		"TestProvisionJailOverSSH/Tier1Deny",
		"TestProvisionJailOverSSH/Tier1Allow",
		"TestProvisionJailOverSSH/Tier2Deny",
		"TestProvisionJailOverSSH/Tier2Allow",
		"TestProvisionJailOverSSH/IdempotentTier1",
		"TestProvisionJailOverSSH/IdempotentTier2",
		"TestProvisionJailOverSSH/SnapshotRefresh",
		"TestProvisionJailOverSSH/ReadResultsUnknown",
		"TestProvisionJailOverSSH/UnsupportedStagedTier1",
		"TestProvisionJailOverSSH/UnsupportedStagedTier2",
		"TestProvisionJailOverSSH/ConcurrentSameAlias",
		"TestProvisionJailOverSSH/ConcurrentDifferentAliases",
		"TestProvisionJailOverSSH/StaleBootstrapRevalidation",
		"TestProvisionJailOverSSH/RecoveryDuringInstall",
		"TestProvisionJailOverSSH/RecoveryMissingMaterialsTier1",
		"TestProvisionJailOverSSH/RecoveryMissingMaterialsTier2",
		"TestProvisionJailOverSSH/PreservationRepair",
		"TestProvisionJailOverSSH/UnsupportedRepairGate",
		"TestProvisionJailOverSSH/RotationOwnership",
		"TestProvisionJailOverSSH/UnsupportedRotationGate",
		"TestProvisionJailOverSSH/RecoveryDuringRotation",
	},
	"absent": {
		"TestProvisionJailAbsentOverSSH/DefaultRefusedTier1",
		"TestProvisionJailAbsentOverSSH/DefaultRefusedTier2",
		"TestProvisionJailAbsentOverSSH/AcceptedTier1",
		"TestProvisionJailAbsentOverSSH/AcceptedTier2",
	},
	"apparmor": {
		"TestProvisionAppArmorProfile/Restricted",
		"TestProvisionAppArmorProfile/ScopedProfile",
		"TestProvisionAppArmorProfile/Restored",
	},
}

func main() {
	mode := flag.String("case", "", "PROVISION_CASE: capable | absent | apparmor")
	fixturePath := flag.String("fixture", "", "PROVISION_FIXTURE JSON path")
	evidenceOut := flag.String("evidence", "", "optional path to write raw go test -json output")
	timeout := flag.String("timeout", "600s", "go test timeout")
	flag.Parse()

	if err := run(*mode, *fixturePath, *evidenceOut, *timeout, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "provjail: FAIL: %v\n", err)
		os.Exit(1)
	}
}

func loadFixture(path, mode string) (ProvisionFixture, error) {
	if strings.TrimSpace(path) == "" {
		return ProvisionFixture{}, errors.New("PROVISION_FIXTURE path is empty")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ProvisionFixture{}, fmt.Errorf("read fixture %s: %w", path, err)
	}
	var fx ProvisionFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fx); err != nil {
		return ProvisionFixture{}, fmt.Errorf("parse fixture %s: %w", path, err)
	}
	if fx.Name == "" || fx.Host == "" || fx.User == "" || fx.AdminKeyPath == "" {
		return ProvisionFixture{}, fmt.Errorf("fixture %s missing required fields (name, host, user, admin_key_path)", path)
	}
	if fx.Port <= 0 {
		fx.Port = 22
	}
	if fx.DeclaredCapability != mode {
		return ProvisionFixture{}, fmt.Errorf("fixture %s declares capability %q, which disagrees with PROVISION_CASE=%q", path, fx.DeclaredCapability, mode)
	}
	if fx.PrivilegeLane == "" {
		fx.PrivilegeLane = "non-root"
	}
	if _, err := os.Stat(fx.AdminKeyPath); err != nil {
		return ProvisionFixture{}, fmt.Errorf("fixture admin_key_path %s unavailable: %w", fx.AdminKeyPath, err)
	}
	return fx, nil
}

func gitHeadSHA() string {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func buildSourceGateAndCLI(tmpDir string) (gateBin, gateSHA, cliBin string, err error) {
	gateBin = filepath.Join(tmpDir, "sshgate-gate-linux-amd64")
	buildGate := exec.Command("go", "build", "-trimpath", "-o", gateBin, "./src/gate/cmd/sshgate-gate")
	buildGate.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, berr := buildGate.CombinedOutput(); berr != nil {
		return "", "", "", fmt.Errorf("build source gate: %w\n%s", berr, out)
	}
	b, err := os.ReadFile(gateBin)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(b)
	gateSHA = hex.EncodeToString(sum[:])

	cliBin = filepath.Join(tmpDir, "sshgate")
	buildCLI := exec.Command("go", "build", "-trimpath", "-o", cliBin, "./src/cli/cmd/sshgate")
	if out, berr := buildCLI.CombinedOutput(); berr != nil {
		return "", "", "", fmt.Errorf("build source cli: %w\n%s", berr, out)
	}
	return gateBin, gateSHA, cliBin, nil
}

func run(mode, fixturePath, evidenceOut, timeout string, stdout, stderr io.Writer) error {
	runRegex, ok := caseRuns[mode]
	if !ok {
		return fmt.Errorf("invalid PROVISION_CASE %q (closed enum: capable | absent | apparmor)", mode)
	}
	absFixture, err := filepath.Abs(fixturePath)
	if err != nil {
		return fmt.Errorf("resolve fixture path: %w", err)
	}
	fx, err := loadFixture(absFixture, mode)
	if err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "sshgate-provjail-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	gateBin, gateSHA, cliBin, err := buildSourceGateAndCLI(tmpDir)
	if err != nil {
		return err
	}

	args := []string{
		"test", "-count=1", "-race", "-tags=provision_jail", "-json", "-v",
		"-run", runRegex,
		"./tests/provision_jail",
		"-timeout=" + timeout,
	}
	env := append(os.Environ(),
		"SSHGATE_PROVISION_CASE="+mode,
		"SSHGATE_PROVISION_FIXTURE="+absFixture,
		"SSHGATE_PROVISION_GATE_BIN="+gateBin,
		"SSHGATE_PROVISION_CLI_BIN="+cliBin,
		"SSHGATE_SIGNER_SOCK="+filepath.Join(tmpDir, "isolated-no-signer.sock"),
	)

	cmd := exec.Command("go", args...)
	cmd.Env = env
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = stderr
	procErr := cmd.Run()
	exitCode := 0
	if procErr != nil {
		var ee *exec.ExitError
		if errors.As(procErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	stream := outBuf.Bytes()
	if evidenceOut != "" {
		if err := os.MkdirAll(filepath.Dir(evidenceOut), 0o755); err != nil {
			return fmt.Errorf("mkdir evidence dir: %w", err)
		}
		if err := os.WriteFile(evidenceOut, stream, 0o644); err != nil {
			return fmt.Errorf("write evidence %s: %w", evidenceOut, err)
		}
	}

	leaves := caseLeaves[mode]
	metaLines, err := judgeLeaves(stream, exitCode, procErr, leaves)
	if err != nil {
		dumpDiagnostics(stream, stderr)
		return err
	}

	fmt.Fprintf(stdout, "provjail: OK case=%s fixture=%s privilege_lane=%s source_sha=%s staged_gate_sha256=%s leaves_passed=%d/%d\n",
		mode, fx.Name, fx.PrivilegeLane, gitHeadSHA(), gateSHA, len(leaves), len(leaves))
	for _, ml := range metaLines {
		fmt.Fprintln(stdout, ml)
	}
	return nil
}

func judgeLeaves(stream []byte, exitCode int, procErr error, requiredLeaves []string) ([]string, error) {
	if len(bytes.TrimSpace(stream)) == 0 {
		return nil, fmt.Errorf("empty go test -json output (exit=%d err=%v)", exitCode, procErr)
	}
	type tstate struct {
		ran      bool
		terminal string
	}
	tests := map[string]*tstate{}
	pkgTerminal := ""
	var metaLines []string

	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev TestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("malformed JSON at line %d: %w", lineNo, err)
		}
		if ev.Action == "" {
			return nil, fmt.Errorf("empty Action in JSON event at line %d", lineNo)
		}
		if ev.Action == "build-fail" {
			return nil, fmt.Errorf("build-fail in package %s", ev.Package)
		}
		if ev.Package != provPkg {
			continue
		}
		if ev.Test == "" {
			if ev.Action == "pass" || ev.Action == "fail" || ev.Action == "skip" {
				pkgTerminal = ev.Action
			}
			if ev.Action == "output" && strings.Contains(ev.Output, "no tests to run") {
				return nil, errors.New("package reported no tests to run")
			}
			continue
		}
		if ev.Action == "output" && strings.Contains(ev.Output, "PROVISION_EVIDENCE:") {
			metaLines = append(metaLines, strings.TrimSpace(ev.Output))
		}
		st, ok := tests[ev.Test]
		if !ok {
			st = &tstate{}
			tests[ev.Test] = st
		}
		switch ev.Action {
		case "run":
			st.ran = true
		case "pass", "fail", "skip":
			st.terminal = ev.Action
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if procErr != nil || exitCode != 0 {
		return nil, fmt.Errorf("go test exited abnormally (exit=%d err=%v)", exitCode, procErr)
	}
	if pkgTerminal != "pass" {
		return nil, fmt.Errorf("package %s terminal=%q (want pass)", provPkg, pkgTerminal)
	}
	for name, st := range tests {
		if st.terminal == "fail" {
			return nil, fmt.Errorf("test %s failed", name)
		}
		if st.terminal == "skip" {
			return nil, fmt.Errorf("test %s was skipped (skips forbidden in provision_jail)", name)
		}
		if st.ran && st.terminal == "" {
			return nil, fmt.Errorf("test %s started without terminal event", name)
		}
	}
	reqSet := map[string]bool{}
	for _, leaf := range requiredLeaves {
		reqSet[leaf] = true
	}
	for _, leaf := range requiredLeaves {
		st := tests[leaf]
		if st == nil || !st.ran || st.terminal != "pass" {
			return nil, fmt.Errorf("required leaf %s did not run and pass (state=%+v)", leaf, st)
		}
		// Reject any un-manifested child subtests beneath a required leaf.
		prefix := leaf + "/"
		for name := range tests {
			if strings.HasPrefix(name, prefix) && !reqSet[name] {
				return nil, fmt.Errorf("unmanifested child subtest %s under %s", name, leaf)
			}
		}
	}
	slices.Sort(metaLines)
	return metaLines, nil
}

func dumpDiagnostics(stream []byte, w io.Writer) {
	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	for sc.Scan() {
		var ev TestEvent
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Action == "output" {
			if strings.Contains(ev.Output, "FAIL") || strings.Contains(ev.Output, "SKIP") || strings.Contains(ev.Output, ".go:") {
				fmt.Fprint(w, ev.Output)
			}
		}
	}
}
