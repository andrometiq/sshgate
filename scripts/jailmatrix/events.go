package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type goTestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

type outerRunSpec struct {
	ConfigID         string
	ProbeID          string
	EvidenceDir      string
	Command          []string
	WantRoots        []string
	WantLeaves       []string
	PublishBaseline  string // optional success-only baseline destination
	InjectLogFail    bool   // test-only fault injection
	InjectExportFail bool   // test-only fault injection
}

type outerRunResult struct {
	EvidenceDir     string   `json:"evidence_dir"`
	ChildExit       int      `json:"child_exit"`
	LoggerOK        bool     `json:"logger_ok"`
	ValidatorOK     bool     `json:"validator_ok"`
	ExportOK        bool     `json:"export_ok"`
	FinalOK         bool     `json:"final_ok"`
	Error           string   `json:"error,omitempty"`
	LeavesPassed    []string `json:"leaves_passed"`
	StdoutSHA256    string   `json:"stdout_sha256"`
	StderrSHA256    string   `json:"stderr_sha256"`
	FinalStatusFile string   `json:"final_status_file"`
}

// executeOuterJSONCommand runs a `go test -json` invocation in a fresh,
// non-reusable evidence directory, preserving raw JSON, stderr, child exit,
// logger status, validator status, and final verdict on BOTH success and
// failure. Publishes success-only baseline + `.status` ONLY after all checks
// succeed (read-jail-p6-p7-plan.md §4).
func executeOuterJSONCommand(spec outerRunSpec) (outerRunResult, error) {
	if strings.TrimSpace(spec.EvidenceDir) == "" {
		return outerRunResult{}, errors.New("outer runner: empty evidence directory")
	}
	absEv, err := filepath.Abs(spec.EvidenceDir)
	if err != nil {
		return outerRunResult{}, err
	}
	if err := ensureFreshDir(absEv); err != nil {
		return outerRunResult{}, err
	}
	if len(spec.Command) == 0 {
		return outerRunResult{}, errors.New("outer runner: empty command")
	}

	cmd := exec.Command(spec.Command[0], spec.Command[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	childExit := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			childExit = ee.ExitCode()
		} else {
			childExit = -1
		}
	}

	res := outerRunResult{
		EvidenceDir:     absEv,
		ChildExit:       childExit,
		FinalStatusFile: filepath.Join(absEv, "final-verdict.json"),
	}

	// 1. Persist raw stdout, stderr, and child exit status BEFORE validation.
	outSum, err := writeExclusiveFile(filepath.Join(absEv, "stdout.jsonl"), stdout.Bytes())
	if err != nil {
		return res, fmt.Errorf("outer runner: persist stdout: %w", err)
	}
	res.StdoutSHA256 = outSum
	errSum, err := writeExclusiveFile(filepath.Join(absEv, "stderr.txt"), stderr.Bytes())
	if err != nil {
		return res, fmt.Errorf("outer runner: persist stderr: %w", err)
	}
	res.StderrSHA256 = errSum
	if _, err := writeExclusiveFile(filepath.Join(absEv, "child.status"), []byte(fmt.Sprintf("%d\n", childExit))); err != nil {
		return res, fmt.Errorf("outer runner: persist child.status: %w", err)
	}

	// 2. Logger check (rendered output must succeed and match raw JSON).
	var loggerErr error
	if spec.InjectLogFail {
		loggerErr = errors.New("injected logger write failure")
	} else {
		var rendered bytes.Buffer
		loggerErr = renderGoTestJSON(stdout.Bytes(), &rendered)
		if loggerErr == nil {
			if _, werr := writeExclusiveFile(filepath.Join(absEv, "rendered.log"), rendered.Bytes()); werr != nil {
				loggerErr = werr
			}
		}
	}
	res.LoggerOK = loggerErr == nil
	logCode := 0
	if loggerErr != nil {
		logCode = 1
	}
	if _, err := writeExclusiveFile(filepath.Join(absEv, "logger.status"), []byte(fmt.Sprintf("%d\n", logCode))); err != nil {
		return res, fmt.Errorf("outer runner: persist logger.status: %w", err)
	}

	// 3. Validate JSON event stream, child exit, zero matches, skips, and required roots/leaves.
	leaves, valErr := validateJSONStream(stdout.Bytes(), stderr.Bytes(), childExit, runErr, spec.WantRoots, spec.WantLeaves)
	if loggerErr != nil && valErr == nil {
		valErr = fmt.Errorf("logger failed: %w", loggerErr)
	}
	res.LeavesPassed = leaves
	res.ValidatorOK = valErr == nil
	valCode := 0
	if valErr != nil {
		valCode = 1
	}
	if _, err := writeExclusiveFile(filepath.Join(absEv, "validator.status"), []byte(fmt.Sprintf("%d\n", valCode))); err != nil {
		return res, fmt.Errorf("outer runner: persist validator.status: %w", err)
	}

	// 4. Success-only baseline export (ONLY if child + logger + validator ALL succeeded).
	var exportErr error
	if valErr == nil && spec.PublishBaseline != "" {
		if spec.InjectExportFail {
			exportErr = errors.New("injected baseline export failure")
		} else {
			if err := publishSuccessBaseline(spec.PublishBaseline, stdout.Bytes()); err != nil {
				exportErr = err
			}
		}
	}
	res.ExportOK = exportErr == nil

	// 5. Record final verdict AFTER all checks and export.
	var finalErr error
	switch {
	case valErr != nil:
		finalErr = valErr
	case exportErr != nil:
		finalErr = fmt.Errorf("baseline export failed: %w", exportErr)
	}
	res.FinalOK = finalErr == nil
	if finalErr != nil {
		res.Error = finalErr.Error()
	}
	verdictBytes, err := json.MarshalIndent(struct {
		Schema     string         `json:"schema"`
		ConfigID   string         `json:"config_id,omitempty"`
		ProbeID    string         `json:"probe_id,omitempty"`
		Result     outerRunResult `json:"result"`
		RecordedAt string         `json:"recorded_at"`
	}{
		Schema:     "sshgate.jailmatrix.verdict.v1",
		ConfigID:   spec.ConfigID,
		ProbeID:    spec.ProbeID,
		Result:     res,
		RecordedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return res, err
	}
	if _, err := writeExclusiveFile(res.FinalStatusFile, append(verdictBytes, '\n')); err != nil {
		return res, fmt.Errorf("outer runner: persist final-verdict.json: %w", err)
	}
	return res, finalErr
}

func ensureFreshDir(dir string) error {
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("outer runner: %s exists and is not a directory", dir)
		}
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			return rerr
		}
		if len(entries) > 0 {
			return fmt.Errorf("outer runner: refusing reuse of non-empty directory %s", dir)
		}
		return os.Chmod(dir, 0o700)
	} else if os.IsNotExist(err) {
		return os.MkdirAll(dir, 0o700)
	} else {
		return err
	}
}

func writeExclusiveFile(path string, data []byte) (string, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	n, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return "", werr
	}
	if cerr != nil {
		return "", cerr
	}
	if n != len(data) {
		return "", fmt.Errorf("short write %s", path)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func publishSuccessBaseline(dst string, jsonBytes []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(dst, jsonBytes, 0o600); err != nil {
		return err
	}
	return os.WriteFile(dst+".status", []byte("0\n"), 0o600)
}

func renderGoTestJSON(stream []byte, out *bytes.Buffer) error {
	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("malformed test JSON: %w", err)
		}
		if ev.Action == "" {
			return errors.New("test JSON event missing Action")
		}
		if ev.Action == "output" {
			out.WriteString(ev.Output)
		}
	}
	return sc.Err()
}

func validateJSONStream(stream, stderr []byte, childExit int, procErr error, wantRoots, wantLeaves []string) ([]string, error) {
	if len(bytes.TrimSpace(stream)) == 0 {
		return nil, fmt.Errorf("empty test JSON stream (child_exit=%d err=%v)", childExit, procErr)
	}
	type tstate struct {
		pkg      string
		name     string
		ran      bool
		terminal string
		sawSkip  bool
		sawFail  bool
	}
	tests := map[string]*tstate{}
	byName := map[string][]*tstate{}
	pkgTerm := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("malformed/truncated JSON at line %d: %w", lineNo, err)
		}
		if ev.Action == "" {
			return nil, fmt.Errorf("missing Action at line %d", lineNo)
		}
		if ev.Action == "build-fail" {
			return nil, fmt.Errorf("build-fail in package %s", ev.Package)
		}
		if ev.Action == "output" && strings.Contains(ev.Output, "no tests to run") {
			return nil, errors.New("zero test matches (no tests to run)")
		}
		if ev.Test == "" {
			if ev.Package != "" && (ev.Action == "pass" || ev.Action == "fail" || ev.Action == "skip") {
				pkgTerm[ev.Package] = ev.Action
			}
			continue
		}
		key := ev.Package + "\x00" + ev.Test
		st, ok := tests[key]
		if !ok {
			st = &tstate{pkg: ev.Package, name: ev.Test}
			tests[key] = st
			byName[ev.Test] = append(byName[ev.Test], st)
		}
		switch ev.Action {
		case "run":
			st.ran = true
		case "pass":
			st.terminal = ev.Action
		case "fail":
			st.terminal = ev.Action
			st.sawFail = true
		case "skip":
			st.terminal = ev.Action
			st.sawSkip = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if procErr != nil || childExit != 0 {
		return nil, fmt.Errorf("child test process failed (exit=%d err=%v stderr=%s)", childExit, procErr, strings.TrimSpace(string(stderr)))
	}
	if len(pkgTerm) == 0 {
		return nil, errors.New("missing package terminal event (truncated stream)")
	}
	for pkg, term := range pkgTerm {
		if term != "pass" {
			return nil, fmt.Errorf("package %s terminal=%q (want pass)", pkg, term)
		}
	}
	if len(tests) == 0 {
		return nil, errors.New("zero tests executed")
	}
	var passed []string
	for _, st := range tests {
		if st.sawFail || st.terminal == "fail" {
			return nil, fmt.Errorf("test %s (%s) failed", st.name, st.pkg)
		}
		if st.sawSkip || st.terminal == "skip" {
			return nil, fmt.Errorf("test %s (%s) skipped (skips forbidden)", st.name, st.pkg)
		}
		if !st.ran || st.terminal != "pass" {
			return nil, fmt.Errorf("test %s (%s) incomplete (ran=%v terminal=%q)", st.name, st.pkg, st.ran, st.terminal)
		}
		passed = append(passed, st.name)
	}
	allPassed := func(name string) bool {
		list := byName[name]
		if len(list) == 0 {
			return false
		}
		for _, st := range list {
			if !st.ran || st.terminal != "pass" || st.sawFail || st.sawSkip {
				return false
			}
		}
		return true
	}
	for _, root := range wantRoots {
		if !allPassed(root) {
			return nil, fmt.Errorf("required root %s did not run and pass", root)
		}
	}
	leafSet := map[string]bool{}
	for _, leaf := range wantLeaves {
		leafSet[leaf] = true
	}
	for _, leaf := range wantLeaves {
		if !allPassed(leaf) {
			return nil, fmt.Errorf("required leaf %s did not run and pass", leaf)
		}
		prefix := leaf + "/"
		for name := range byName {
			if strings.HasPrefix(name, prefix) && !leafSet[name] {
				return nil, fmt.Errorf("unexpected child subtest %s under %s", name, leaf)
			}
		}
	}
	slices.Sort(passed)
	return passed, nil
}
