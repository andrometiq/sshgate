// Single-use signatures end to end, without Docker: this tree's MCP tools and
// signer (see slc_pickup_test.go) in front of a real gate binary, which runs
// each line in a process of its own, as sshd starts it.
package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/gatecandidate"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const replayRefusal = "gate: signature already used\n"

// realGate is the tools' SSH transport to one host, whose gate is a real
// binary with its own gate dir and home.
type realGate struct {
	binary, home string
	// intercept, when set, sees each approved line before the host does.
	intercept func(line string)

	mu       sync.Mutex
	approved []string
}

func (g *realGate) exec(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	command := exec.CommandContext(ctx, g.binary)
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.home, "LOGNAME=ops", "SSH_ORIGINAL_COMMAND=" + line}
	command.Stdin, command.Stdout, command.Stderr = stdin, stdout, stderr
	// The gate passes SIGTERM on to the command it runs.
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = 5 * time.Second
	err := command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

func (g *realGate) Run(ctx context.Context, _, _ string, _ int, line string) ([]byte, []byte, int, error) {
	var stdout, stderr bytes.Buffer
	exit, err := g.exec(ctx, line, nil, &stdout, &stderr)
	return stdout.Bytes(), stderr.Bytes(), exit, err
}

func (g *realGate) RunPhasedTo(ctx context.Context, _, _ string, _ int, line string, stdin io.Reader, preStart func() error, stdout, stderr io.Writer) (int, error) {
	if preStart != nil {
		if err := preStart(); err != nil {
			return -1, err
		}
	}
	g.mu.Lock()
	g.approved = append(g.approved, line)
	g.mu.Unlock()
	if g.intercept != nil {
		g.intercept(line)
	}
	return g.exec(ctx, line, stdin, stdout, stderr)
}

// captured returns the one approved line the tools sent.
func (g *realGate) captured(t *testing.T) string {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.approved) != 1 {
		t.Fatalf("the tools sent %d approved lines, want 1", len(g.approved))
	}
	return g.approved[0]
}

// newRealGateRig is the local signer rig with its server "srv" on a real gate
// built from this tree (or the GATE_TEST_MODE candidate).
func newRealGateRig(t *testing.T, onVoteErr func()) (*slcLocalRig, *realGate) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the gate runs on Linux only")
	}
	// A real gate has no test seams: its host keys are this machine's.
	fingerprints, err := hostkey.LoadHostFingerprints()
	if err != nil || len(fingerprints) == 0 {
		t.Skipf("no OpenSSH host keys to bind a signed command to: %v", err)
	}
	requireFallbackLedgerUnused(t)

	gateDir := t.TempDir()
	host := &realGate{binary: filepath.Join(gateDir, "gate"), home: t.TempDir()}
	config, err := gatecandidate.ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gatecandidate.ResolveOrBuild(config, host.binary, func(out string) error {
		build := exec.Command("go", "build", "-trimpath", "-o", out, "../../src/gate/cmd/sshgate-gate")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("build the gate: %w\n%s", err, output)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	rig := newSLCLocalRig(t, now, 0, 0, onVoteErr)
	if err := os.WriteFile(filepath.Join(gateDir, "gate.pub"), rig.pub, 0o600); err != nil {
		t.Fatal(err)
	}
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("srv", registry.Entry{Host: "127.0.0.1", Port: 22, User: "ops", Fingerprint: fingerprints[0], AddedAt: now}); err != nil {
		t.Fatal(err)
	}
	rig.runner.Servers, rig.runner.SSH, rig.runner.Phased = servers, host, host
	return rig, host
}

// requireFallbackLedgerUnused fails t if it leaves a fallback ledger in /tmp,
// a real gate's fixed path, where there was none.
func requireFallbackLedgerUnused(t *testing.T) {
	t.Helper()
	path := fmt.Sprintf("/tmp/.sshgate-ledger-%d", os.Getuid())
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return
	}
	t.Cleanup(func() {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a gate created the fallback ledger %s although its home ledger was usable (%v)", path, err)
		}
	})
}

func requireNoVoteErrors(t *testing.T, rig *slcLocalRig) {
	t.Helper()
	if _, errs := rig.notifier.snapshot(); len(errs) != 0 {
		t.Fatalf("approval votes failed: %v", errs)
	}
}

// requireReplayRefused sends line to the host by hand, in a new gate process.
func requireReplayRefused(t *testing.T, ctx context.Context, host *realGate, when, line string) {
	t.Helper()
	stdout, stderr, exit, err := host.Run(ctx, "", "", 0, line)
	if err != nil || exit != 65 || len(stdout) != 0 || string(stderr) != replayRefusal {
		t.Errorf("replay %s: exit %d stdout %q stderr %q, %v; want 65 and %q", when, exit, stdout, stderr, err, replayRefusal)
	}
}

func readOrEmpty(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(contents)
}

func TestCapturedApprovalRunsOnlyOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rig, host := newRealGateRig(t, cancel)

	dir := t.TempDir()
	written, release := filepath.Join(dir, "written"), filepath.Join(dir, "release")
	// The write waits for release. It also ends if a second copy of it ran, or
	// if the test removed its directory.
	command := fmt.Sprintf(`echo ran >> %[1]s; while [ "$(cat %[1]s)" = ran ] && [ ! -e %[2]s ]; do sleep 0.02; done; echo finished`, written, release)

	type answer struct {
		out tools.RunOutput
		err error
	}
	answered := make(chan answer, 1)
	go func() {
		out, err := rig.runner.Run(ctx, tools.RunInput{Alias: "srv", Command: command, Reason: "check single use"})
		answered <- answer{out, err}
	}()
	for readOrEmpty(t, written) == "" {
		select {
		case got := <-answered:
			t.Fatalf("the approved write ended before it wrote: %+v, %v", got.out, got.err)
		case <-time.After(10 * time.Millisecond):
		}
	}

	line := host.captured(t)
	if _, payload, err := sigwire.DecodeSigned(line); err != nil || payload.V != sigwire.EnvelopeV2 || payload.Cmd != command {
		t.Fatalf("the tools sent %+v (%v), want a v2 envelope of the write", payload, err)
	}
	requireReplayRefused(t, ctx, host, "while the approved write runs", line)
	select {
	case got := <-answered:
		t.Fatalf("the approved write was over before its replay was: %+v, %v", got.out, got.err)
	default:
	}

	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got := <-answered
	requireNoVoteErrors(t, rig)
	if got.err != nil || got.out.Denial != nil || got.out.ExecutionStatus != "succeeded" || got.out.ExitCode != 0 || got.out.Stdout != "finished\n" {
		t.Fatalf("Run = %+v, %v; want the approved write to succeed", got.out, got.err)
	}
	requireReplayRefused(t, ctx, host, "after the approved write", line)
	if ran := readOrEmpty(t, written); ran != "ran\n" {
		t.Errorf("the write left %q, want it run once", ran)
	}

	// The refusals came from a healthy ledger in the gate dir.
	stdout, stderr, exit, err := host.Run(ctx, "", "", 0, "SSHGATE_KEYSET_STATUS")
	var status struct {
		Ledger struct {
			Home        string `json:"home"`
			LiveRecords int    `json:"live_records"`
		} `json:"ledger"`
	}
	if err != nil || exit != 0 || json.Unmarshal(stdout, &status) != nil || status.Ledger.Home != "ok" || status.Ledger.LiveRecords != 1 {
		t.Errorf("SSHGATE_KEYSET_STATUS: exit %d stdout %q stderr %q, %v; want an ok home ledger with 1 live record", exit, stdout, stderr, err)
	}
}

// Someone who takes the approved line on its way to the host and uses it first
// gets one run. The agent must hear that its command may have run, not that a
// bad signature needs another approval.
func TestToolsReportAnApprovalUsedByAnotherAsAlreadyUsed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rig, host := newRealGateRig(t, cancel)
	written := filepath.Join(t.TempDir(), "written")
	host.intercept = func(line string) {
		if _, stderr, exit, err := host.Run(ctx, "", "", 0, line); err != nil || exit != 0 {
			t.Errorf("first use of the approved line: exit %d stderr %q, %v", exit, stderr, err)
		}
	}

	out, err := rig.runner.Run(ctx, tools.RunInput{Alias: "srv", Command: "echo ran >> " + written, Reason: "check single use"})
	requireNoVoteErrors(t, rig)
	host.captured(t)
	if out.Denial == nil || out.Denial.VerdictClass != "signature_already_used" || out.Denial.Retryable || out.Denial.RequiredAction != tools.ActionStopDoNotRetry {
		t.Fatalf("denial = %+v, %v; want signature_already_used, stop_do_not_retry", out.Denial, err)
	}
	if err == nil || !strings.Contains(err.Error(), "may already have run") {
		t.Errorf("error %v does not say the command may have run", err)
	}
	if out.ExitCode != 65 || out.Stderr != replayRefusal || out.ExecutionStatus != "indeterminate" || !slices.Equal(out.ExecutedOrdinals, []int{1}) {
		t.Errorf("Run = %+v; want the gate's refusal, indeterminate, with step 1 possibly executed", out)
	}
	if ran := readOrEmpty(t, written); ran != "ran\n" {
		t.Errorf("the write left %q, want it run once", ran)
	}
}
