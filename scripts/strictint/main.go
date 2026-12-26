// strictint runs and strictly judges `go test -json` suites for Phase 5
// strict Docker integration (make test-integration-strict) and real-SSH
// provisioning acceptance (make test-provision-jail).
package main

import (
	"bufio"
	"bytes"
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

// FixtureDescriptor declares the target integration fixture BEFORE execution.
type FixtureDescriptor struct {
	Name               string `json:"name"`
	DeclaredCapability string `json:"declared_capability"` // "capable" | "absent"
	HostNotes          string `json:"host_notes,omitempty"`
}

// StrictManifest specifies the exact required packages and test leaves that
// MUST execute and pass for acceptance.
type StrictManifest struct {
	RequiredPackages []string
	// RequiredTests maps package import path -> exact required test names
	// (including any required child leaves). A parent pass never satisfies a
	// required child leaf.
	RequiredTests map[string][]string
}

// TestEvent mirrors Go's `go test -json` TestEvent.
type TestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

// JudgeReport captures the verified outcomes from a strict go test -json run.
type JudgeReport struct {
	PackagesPassed   []string
	RequiredPassed   []string
	NonRequiredSkips []string
}

var defaultIntegrationManifest = StrictManifest{
	RequiredPackages: []string{
		"github.com/karthikeyan5/sshgate/internal/redteam",
		"github.com/karthikeyan5/sshgate/tests/integration",
	},
	RequiredTests: map[string][]string{
		"github.com/karthikeyan5/sshgate/tests/integration": {
			"TestPhase3Provision_Success",
			"TestPhase3Provision_VerifyFailureRollsBack",
			"TestPhase3Provision_AliasAlreadyRegistered",
			"TestPhase3Provision_IdempotentReAdd",
			"TestPhase3Provision_ReadOnly",
			"TestPhase3Provision_NoGoroutineLeaks",
			"TestPhase3SignedWrite_Executes",
			"TestHostedTier3EndToEnd",
		},
	},
}

func main() {
	fixturePath := flag.String("fixture", "", "path to INTEGRATION_FIXTURE JSON descriptor (required)")
	evidenceOut := flag.String("evidence", "", "optional path to write raw go test -json stream")
	timeout := flag.String("timeout", "1200s", "go test timeout, for each package")
	flag.Parse()

	if err := runIntegrationStrict(*fixturePath, *evidenceOut, *timeout, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "strictint: FAIL: %v\n", err)
		os.Exit(1)
	}
}

func loadFixture(path string) (FixtureDescriptor, error) {
	if strings.TrimSpace(path) == "" {
		return FixtureDescriptor{}, errors.New("INTEGRATION_FIXTURE path is empty (must declare pin-capable or genuine-Absent fixture before execution)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return FixtureDescriptor{}, fmt.Errorf("read fixture %s: %w", path, err)
	}
	var fx FixtureDescriptor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fx); err != nil {
		return FixtureDescriptor{}, fmt.Errorf("parse fixture %s: %w", path, err)
	}
	if strings.TrimSpace(fx.Name) == "" {
		return FixtureDescriptor{}, fmt.Errorf("fixture %s missing name", path)
	}
	if fx.DeclaredCapability != "capable" && fx.DeclaredCapability != "absent" {
		return FixtureDescriptor{}, fmt.Errorf("fixture %s has invalid declared_capability %q (must be 'capable' or 'absent')", path, fx.DeclaredCapability)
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

func runIntegrationStrict(fixturePath, evidenceOut, timeout string, stdout, stderr io.Writer) error {
	absFixture, err := filepath.Abs(fixturePath)
	if err != nil {
		return fmt.Errorf("resolve fixture path: %w", err)
	}
	fx, err := loadFixture(absFixture)
	if err != nil {
		return err
	}

	isoDir, err := os.MkdirTemp("", "sshgate-strictint-iso-")
	if err != nil {
		return fmt.Errorf("create signer isolation dir: %w", err)
	}
	defer os.RemoveAll(isoDir)

	args := []string{
		"test", "-count=1", "-p=1", "-race", "-tags=integration", "-json",
		"./internal/redteam", "./tests/integration/...",
		"-timeout=" + timeout,
	}
	env := append(os.Environ(),
		"SSHGATE_INTEGRATION_STRICT=1",
		"SSHGATE_INTEGRATION_FIXTURE="+absFixture,
		"SSHGATE_SIGNER_SOCK="+filepath.Join(isoDir, "isolated-no-signer.sock"),
	)

	stream, procErr, exitCode := runProducerCommand("go", args, env, stderr)
	if evidenceOut != "" {
		if err := os.MkdirAll(filepath.Dir(evidenceOut), 0o755); err != nil {
			return fmt.Errorf("mkdir evidence dir: %w", err)
		}
		if err := os.WriteFile(evidenceOut, stream, 0o644); err != nil {
			return fmt.Errorf("write evidence %s: %w", evidenceOut, err)
		}
	}

	rep, err := Judge(stream, exitCode, procErr, defaultIntegrationManifest)
	if err != nil {
		// Dump any failing output lines to stderr for diagnostics.
		dumpFailures(stream, stderr)
		return err
	}

	fmt.Fprintf(stdout, "strictint: OK fixture=%s declared_capability=%s source_sha=%s packages_passed=%d required_tests_passed=%d non_required_skips=%d\n",
		fx.Name, fx.DeclaredCapability, gitHeadSHA(), len(rep.PackagesPassed), len(rep.RequiredPassed), len(rep.NonRequiredSkips))
	if len(rep.NonRequiredSkips) > 0 {
		fmt.Fprintf(stdout, "strictint: recorded non-required skips (not counted as coverage): %s\n", strings.Join(rep.NonRequiredSkips, ", "))
	}
	return nil
}

// runProducerCommand runs a test producer directly and captures its complete
// stdout stream and real exit status without any pipeline masking.
func runProducerCommand(name string, args, env []string, stderr io.Writer) (stdout []byte, err error, exitCode int) {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = stderr
	err = cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return outBuf.Bytes(), err, ee.ExitCode()
		}
		return outBuf.Bytes(), err, -1
	}
	return outBuf.Bytes(), nil, 0
}

// Judge strictly validates a `go test -json` event stream plus real producer
// exit status against manifest according to Phase 5 §9 strict rules.
func Judge(stream []byte, exitCode int, procErr error, manifest StrictManifest) (JudgeReport, error) {
	var rep JudgeReport
	if len(bytes.TrimSpace(stream)) == 0 {
		if procErr != nil {
			return rep, fmt.Errorf("empty test stream and producer failed (exit=%d): %w", exitCode, procErr)
		}
		return rep, errors.New("empty go test -json stream")
	}

	type testState struct {
		ran      bool
		terminal string // "pass", "fail", "skip"
	}
	type pkgState struct {
		terminal      string // "pass", "fail", "skip", "build-fail"
		noTestsOutput bool
	}

	tests := map[string]map[string]*testState{}
	pkgs := map[string]*pkgState{}

	ensurePkg := func(p string) *pkgState {
		st, ok := pkgs[p]
		if !ok {
			st = &pkgState{}
			pkgs[p] = st
		}
		return st
	}
	ensureTest := func(p, t string) *testState {
		pm, ok := tests[p]
		if !ok {
			pm = map[string]*testState{}
			tests[p] = pm
		}
		st, ok := pm[t]
		if !ok {
			st = &testState{}
			pm[t] = st
		}
		return st
	}

	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	lineNo := 0
	eventCount := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev TestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return rep, fmt.Errorf("malformed JSON at line %d: %w", lineNo, err)
		}
		if ev.Action == "" {
			return rep, fmt.Errorf("JSON event at line %d missing Action field", lineNo)
		}
		eventCount++

		if ev.Action == "build-fail" {
			p := ev.Package
			if p == "" {
				p = "<build>"
			}
			ensurePkg(p).terminal = "build-fail"
			continue
		}
		if ev.Package == "" {
			continue
		}
		ps := ensurePkg(ev.Package)
		if ev.Test == "" {
			switch ev.Action {
			case "pass", "fail", "skip":
				ps.terminal = ev.Action
			case "output":
				if strings.Contains(ev.Output, "[no tests to run]") || strings.Contains(ev.Output, "testing: warning: no tests to run") {
					ps.noTestsOutput = true
				}
			}
			continue
		}
		ts := ensureTest(ev.Package, ev.Test)
		switch ev.Action {
		case "run":
			ts.ran = true
		case "pass", "fail", "skip":
			ts.terminal = ev.Action
		}
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("scan go test -json stream: %w", err)
	}
	if eventCount == 0 {
		return rep, errors.New("no valid go test -json events parsed")
	}

	// Rule 4: producer must exit normally with status 0.
	if procErr != nil || exitCode != 0 {
		return rep, fmt.Errorf("test producer exited abnormally (exit=%d err=%v)", exitCode, procErr)
	}

	// Rule 3: EVERY invoked package must have a valid passing terminal result;
	// compile fail, package skip, package fail, or missing terminal fails.
	for pkg, ps := range pkgs {
		switch ps.terminal {
		case "pass":
			rep.PackagesPassed = append(rep.PackagesPassed, pkg)
		case "build-fail":
			return rep, fmt.Errorf("package %s failed to build (build-fail)", pkg)
		case "fail":
			return rep, fmt.Errorf("package %s failed", pkg)
		case "skip":
			return rep, fmt.Errorf("package %s skipped (package skips fail strict acceptance)", pkg)
		default:
			return rep, fmt.Errorf("package %s missing terminal pass/fail event (truncated or abnormal run)", pkg)
		}
	}
	slices.Sort(rep.PackagesPassed)

	// Confirm every required package ran and passed without "no tests to run".
	for _, reqPkg := range manifest.RequiredPackages {
		ps, ok := pkgs[reqPkg]
		if !ok || ps.terminal != "pass" {
			return rep, fmt.Errorf("required package %s did not run and pass", reqPkg)
		}
		if ps.noTestsOutput {
			return rep, fmt.Errorf("required package %s reported no tests to run", reqPkg)
		}
	}

	// Check no test failed anywhere, and record non-required skips.
	requiredSet := map[string]bool{}
	for pkg, list := range manifest.RequiredTests {
		for _, name := range list {
			requiredSet[pkg+"#"+name] = true
		}
	}
	for pkg, pm := range tests {
		for name, st := range pm {
			if st.terminal == "fail" {
				return rep, fmt.Errorf("test %s:%s failed", pkg, name)
			}
			if st.ran && st.terminal == "" {
				return rep, fmt.Errorf("test %s:%s started without terminal event (truncated/aborted)", pkg, name)
			}
			if st.terminal == "skip" && !requiredSet[pkg+"#"+name] {
				rep.NonRequiredSkips = append(rep.NonRequiredSkips, pkg+":"+name)
			}
		}
	}
	slices.Sort(rep.NonRequiredSkips)

	// Rules 1 & 2: EVERY required test/descendant has observed run + pass;
	// missing, skipped, or parent-only pass fails.
	for pkg, list := range manifest.RequiredTests {
		pm := tests[pkg]
		for _, reqTest := range list {
			st := pm[reqTest]
			if st == nil || !st.ran {
				return rep, fmt.Errorf("required test %s:%s did not run (missing or parent-only pass)", pkg, reqTest)
			}
			if st.terminal == "skip" {
				return rep, fmt.Errorf("required test %s:%s was skipped", pkg, reqTest)
			}
			if st.terminal != "pass" {
				return rep, fmt.Errorf("required test %s:%s ended with %q (want pass)", pkg, reqTest, st.terminal)
			}
			rep.RequiredPassed = append(rep.RequiredPassed, pkg+":"+reqTest)
		}
	}
	slices.Sort(rep.RequiredPassed)
	return rep, nil
}

func dumpFailures(stream []byte, w io.Writer) {
	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	for sc.Scan() {
		var ev TestEvent
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			if ev.Action == "fail" || (ev.Action == "output" && (strings.Contains(ev.Output, "FAIL") || strings.Contains(ev.Output, "SKIP") || strings.Contains(ev.Output, "Error"))) {
				fmt.Fprintf(w, "[%s %s] %s", ev.Package, ev.Test, ev.Output)
				if !strings.HasSuffix(ev.Output, "\n") {
					fmt.Fprintln(w)
				}
			}
		}
	}
}
