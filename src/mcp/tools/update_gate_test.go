package tools_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// update_gate on the v2 path (spec A13b c5; parity rows for update_gate_test.go):
// a one-step signed_admin job whose approved command carries the staged
// binary's hash, streamed through the phased runner after Claim.

// fakeProbeSSH answers the probes sent on Runner.SSH: "SSHGATE_VERSION" (the
// running-version line on the approval card), "" (the post-update
// SSHGATE_OK liveness probe) and "SSHGATE_JAIL" (the network capability,
// answered by jail with its 1-based call count, outside the lock so it may
// block).
type fakeProbeSSH struct {
	mu          sync.Mutex
	versionOut  []byte
	versionExit int
	versionErr  error
	aliveOut    []byte
	aliveErr    error
	jail        func(n int) []byte
	jailCalls   int
	callHistory []string
}

func (f *fakeProbeSSH) Run(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	f.callHistory = append(f.callHistory, cmd)
	version, versionExit, versionErr, alive, aliveErr, jail := f.versionOut, f.versionExit, f.versionErr, f.aliveOut, f.aliveErr, f.jail
	if cmd == "SSHGATE_JAIL" {
		f.jailCalls++
	}
	n := f.jailCalls
	f.mu.Unlock()
	switch {
	case cmd == "SSHGATE_VERSION":
		return version, nil, versionExit, versionErr
	case cmd == "":
		return alive, nil, 0, aliveErr
	case cmd == "SSHGATE_JAIL" && jail != nil:
		return jail(n), nil, 0, nil
	default:
		return nil, nil, 0, nil
	}
}

func (f *fakeProbeSSH) jailCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jailCalls
}

func (f *fakeProbeSSH) sawCommand(cmd string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.callHistory, cmd)
}

// stageGateFixture writes a plausible staged-gate fixture (a few KB — the MCP
// side does NOT ELF-check; that is the gate's job) and returns its path + the
// bytes + their lowercase SHA-256 hex.
func stageGateFixture(t *testing.T) (path string, body []byte, hexHash string) {
	t.Helper()
	body = bytes.Repeat([]byte("sshgate-gate-binary-fixture\n"), 512) // ~14 KiB
	path = filepath.Join(t.TempDir(), "sshgate-gate-linux-amd64")
	if err := os.WriteFile(path, body, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return path, body, hex.EncodeToString(sum[:])
}

// updateReceipt is the gate's success line for body.
func updateReceipt(body []byte, rev string) string {
	sum := sha256.Sum256(body)
	return fmt.Sprintf("SSHGATE_UPDATED sha256=%x size=%d rev=%s\n", sum, len(body), rev)
}

// updateFixture is a sync fixture whose probes answer as a current gate and
// whose staged binary is stageGateFixture's.
func updateFixture(t *testing.T) (*syncFixture, *fakeProbeSSH, []byte, string) {
	t.Helper()
	fx := newSyncFixture(t)
	path, body, hash := stageGateFixture(t)
	probe := &fakeProbeSSH{versionOut: []byte("SSHGATE_VERSION rev=abc1234\n"), aliveOut: []byte("SSHGATE_OK\n")}
	fx.runner.SSH, fx.runner.StagedGatePath = probe, path
	fx.phased.stdout = updateReceipt(body, "deadbee")
	return fx, probe, body, hash
}

func updateInput() tools.UpdateGateInput {
	return tools.UpdateGateInput{Alias: "h1", Reason: "roll out the gate fix"}
}

// hashInWireCmd extracts the <hex> from a "…SSHGATE_UPDATE <hex>" wire command.
func hashInWireCmd(t *testing.T, wire string) string {
	t.Helper()
	const marker = "SSHGATE_UPDATE "
	i := strings.Index(wire, marker)
	if i < 0 {
		t.Fatalf("wire cmd %q has no %q", wire, marker)
	}
	return strings.TrimSpace(wire[i+len(marker):])
}

// The core success case AND the read-once proof: the staged binary is hashed
// once, the approved command commits to that hash (only in the command bytes,
// E33), the card's metadata is trusted_display, and the SAME buffer is
// streamed. The receipt's fields fill the output; liveness is probed once.
func TestUpdateGate_HappyPathReadOnce(t *testing.T) {
	t.Parallel()
	fx, probe, body, wantHash := updateFixture(t)
	out, err := fx.runner.UpdateGate(context.Background(), updateInput())
	if err != nil {
		t.Fatalf("UpdateGate: %v", err)
	}
	if out.NewHash != wantHash || out.Size != int64(len(body)) || out.Revision != "deadbee" || !out.VerifiedAlive ||
		out.ExecutionStatus != "succeeded" || !slices.Equal(out.ExecutedOrdinals, []int{1}) || out.Denial != nil || out.RequestID == "" {
		t.Fatalf("output = %+v", out)
	}
	a := fx.approvals
	d := a.drafts[0]
	if d.Rationale != updateInput().Reason || len(d.CommandJob.Steps) != 1 {
		t.Fatalf("draft = %+v", d)
	}
	step := d.CommandJob.Steps[0]
	want := approvalplan.TrustedDisplay{StagedBasename: "sshgate-gate-linux-amd64", StagedVersion: "unknown", RunningVersion: "abc1234", Size: int64(len(body))}
	if step.Route != approvalplan.RouteSignedAdmin || step.ExactCommand != "SSHGATE_UPDATE "+wantHash || step.SignatureTTLSeconds != 300 ||
		step.Target.TrustedHostFingerprint != syncFingerprint || step.TrustedDisplay == nil || *step.TrustedDisplay != want {
		t.Fatalf("step = %+v display %+v", step, step.TrustedDisplay)
	}
	if len(fx.phased.execs) != 1 || len(fx.phased.stdins) != 1 {
		t.Fatalf("dispatches = %+v", fx.phased.execs)
	}
	exec := fx.phased.execs[0]
	if exec.Host != "1.2.3.4" || exec.Port != 2222 || exec.User != "u" || exec.Wire != a.signatures[0]+" SSHGATE_UPDATE "+wantHash {
		t.Fatalf("dispatch = %+v", exec)
	}
	streamed := sha256.Sum256(fx.phased.stdins[0])
	if !bytes.Equal(fx.phased.stdins[0], body) || hashInWireCmd(t, exec.Wire) != hex.EncodeToString(streamed[:]) {
		t.Fatal("the streamed bytes are not the approved binary")
	}
	if len(a.reports) != 1 || a.reports[0].Class != approvalplan.ClassSucceeded || !probe.sawCommand("") {
		t.Fatalf("reports %+v; probes %v", a.reports, probe.callHistory)
	}
}

// Read-once (E33): the staged file overwritten while the approval wait
// blocks changes nothing; the gate receives the original bytes, which hash
// to the approved hash.
func TestUpdateGate_StagedFileSwappedDuringWait(t *testing.T) {
	t.Parallel()
	fx, _, body, wantHash := updateFixture(t)
	a := fx.approvals
	a.decision = approvalplan.ApprovalPending
	a.fail = func(kind string, n int) error {
		if kind == "wait" && n == 1 {
			if err := os.WriteFile(fx.runner.StagedGatePath, []byte("swapped binary"), 0o755); err != nil {
				t.Error(err)
			}
			a.decideLocked(approvalplan.ApprovalApproved)
		}
		return nil
	}
	out, err := fx.runner.UpdateGate(context.Background(), updateInput())
	if err != nil || out.NewHash != wantHash {
		t.Fatalf("UpdateGate = %+v, %v", out, err)
	}
	if a.count("wait") == 0 || len(fx.phased.stdins) != 1 || !bytes.Equal(fx.phased.stdins[0], body) {
		t.Fatal("the gate did not receive the bytes read before the wait")
	}
	if got := hashInWireCmd(t, fx.phased.execs[0].Wire); got != wantHash || a.drafts[0].CommandJob.Steps[0].ExactCommand != "SSHGATE_UPDATE "+wantHash {
		t.Fatalf("approved/dispatched hash %s; want %s", got, wantHash)
	}
}

// Local refusals come before any signer call (E11): a read-only alias, a
// missing reason (before the version probe too) and a missing staged binary.
func TestUpdateGate_LocalRefusalsBeforeAnySignerCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		setup   func(fx *syncFixture, in *tools.UpdateGateInput)
		verdict string
		text    string
	}{
		{"read-only alias", func(fx *syncFixture, _ *tools.UpdateGateInput) {
			e, _ := fx.servers.Get("h1")
			e.ReadOnly = true
			fx.servers.Remove("h1")
			fx.servers.Add("h1", e)
		}, tools.VerdictReadOnlyServer, "read-only"},
		{"no reason", func(_ *syncFixture, in *tools.UpdateGateInput) { in.Reason = " " }, tools.VerdictReasonRequired, "needs a reason"},
		{"no staged path", func(fx *syncFixture, _ *tools.UpdateGateInput) { fx.runner.StagedGatePath = "" }, "", "make install-local"},
		{"staged file missing", func(fx *syncFixture, _ *tools.UpdateGateInput) {
			fx.runner.StagedGatePath = filepath.Join(t.TempDir(), "absent")
		}, "", "does not exist"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, probe, _, _ := updateFixture(t)
			in := updateInput()
			tc.setup(fx, &in)
			out, err := fx.runner.UpdateGate(context.Background(), in)
			got := ""
			if out.Denial != nil {
				got = out.Denial.VerdictClass
			}
			if err == nil || !strings.Contains(err.Error(), tc.text) || got != tc.verdict || len(fx.approvals.calls) != 0 || fx.phased.count() != 0 {
				t.Fatalf("UpdateGate = %+v, %v; calls %v", out, err, fx.approvals.calls)
			}
			if tc.verdict != "" && len(probe.callHistory) != 0 {
				t.Fatalf("probes %v before a local refusal", probe.callHistory)
			}
		})
	}
}

// The card shows the running version even when the staged binary carries no
// version marker (downgrade visibility, Finding 4), and an old gate that
// cannot answer the version probe never fails the update (best effort).
func TestUpdateGate_DisplayVersionsBestEffort(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		probe   func(p *fakeProbeSSH)
		running string
	}{
		{"current gate", func(*fakeProbeSSH) {}, "abc1234"},
		{"old gate (exit 77)", func(p *fakeProbeSSH) { p.versionOut, p.versionExit = []byte("write denied\n"), 77 }, "unknown"},
		{"no rev= token", func(p *fakeProbeSSH) { p.versionOut = []byte("SSHGATE_VERSION\n") }, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, probe, _, hash := updateFixture(t)
			tc.probe(probe)
			out, err := fx.runner.UpdateGate(context.Background(), updateInput())
			if err != nil || out.NewHash != hash {
				t.Fatalf("UpdateGate = %+v, %v", out, err)
			}
			display := fx.approvals.drafts[0].CommandJob.Steps[0].TrustedDisplay
			if display.StagedVersion != "unknown" || display.RunningVersion != tc.running {
				t.Fatalf("display = %+v", display)
			}
		})
	}
}

// Exits the gate returns before its write keep jobplan's pre-write texts (A13c,
// design §1.6): 65 names both causes, 70 the failed replace, 77 the denial;
// none advises a retry or claims an expiry. Any other exit says the new
// binary may be installed and never says "refused" (U1d). Every one is
// failed, executed, reported once, with the gate's stderr carried along.
func TestUpdateGate_GateExitTexts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		exit int
		want []string
	}{
		{65, []string{"signature failed the gate's verification", "failed a gate check", "the old gate is unchanged", "binary hash mismatch"}},
		{70, []string{"could not replace its binary", "still in place"}},
		{77, []string{"denied the signed update"}},
		{3, []string{"unexpected exit", "the new binary may be installed", "not confirmed"}},
	} {
		t.Run(fmt.Sprint(tc.exit), func(t *testing.T) {
			fx, probe, _, _ := updateFixture(t)
			fx.phased.stdout, fx.phased.stderr, fx.phased.exit = "", "update: binary hash mismatch", tc.exit
			out, err := fx.runner.UpdateGate(context.Background(), updateInput())
			if err == nil || out.ExecutionStatus != "failed" || !slices.Equal(out.ExecutedOrdinals, []int{1}) || out.NewHash != "" || out.Annotation == "" {
				t.Fatalf("UpdateGate = %+v, %v", out, err)
			}
			msg := strings.ToLower(err.Error())
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v; want %q", err, w)
				}
			}
			if strings.Contains(msg, "retry") || strings.Contains(msg, "expired") || (tc.exit == 3 && strings.Contains(msg, "refused")) {
				t.Errorf("err = %v; must not advise a retry, claim an expiry, or (exit 3) say refused", err)
			}
			if len(fx.approvals.reports) != 1 || fx.approvals.reports[0].Class != approvalplan.ClassFailed || probe.sawCommand("") {
				t.Fatalf("reports %+v; probes %v", fx.approvals.reports, probe.callHistory)
			}
		})
	}
}

const (
	capNetOn  = `{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"label":"ready","reason":""}`
	capNetOff = `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"net_grants":true,"label":"ready","reason":""}`
)

// The network capability cached for the alias is dropped after any update
// that ran (executed_ordinals [1]: succeeded, failed, or indeterminate), so
// the next lookup re-probes; an update where nothing ran keeps it. Other
// aliases keep theirs. Liveness is probed only after succeeded (E29a).
func TestUpdateGate_CapInvalidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		setup      func(fx *syncFixture, body []byte)
		status     string
		invalidate bool
		text       string
	}{
		{"succeeded", func(*syncFixture, []byte) {}, "succeeded", true, ""},
		{"failed (exit 77)", func(fx *syncFixture, _ []byte) { fx.phased.stdout, fx.phased.exit = "", 77 }, "failed", true, "denied the signed update"},
		{"transport lost after start", func(fx *syncFixture, _ []byte) {
			fx.phased.stdout, fx.phased.exit, fx.phased.err = "", -1, &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "channel closed"}
		}, "indeterminate", true, "may have run"},
		{"exit 0 without a receipt (U2)", func(fx *syncFixture, _ []byte) { fx.phased.stdout = "" }, "indeterminate", true, "without the update receipt"},
		{"receipt for another binary (U4)", func(fx *syncFixture, _ []byte) { fx.phased.stdout = updateReceipt([]byte("other"), "x") }, "indeterminate", true, "different binary hash than approved"},
		{"receipt for another size (U5)", func(fx *syncFixture, body []byte) {
			fx.phased.stdout = strings.Replace(updateReceipt(body, "x"), fmt.Sprintf("size=%d", len(body)), "size=1", 1)
		}, "indeterminate", true, "different binary size"},
		{"denied, nothing ran", func(fx *syncFixture, _ []byte) { fx.approvals.decision = approvalplan.ApprovalDenied }, "", false, "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, probe, body, _ := updateFixture(t)
			probe.jail = func(n int) []byte {
				if n <= 2 {
					return []byte(capNetOn)
				}
				return []byte(capNetOff)
			}
			ctx := context.Background()
			if err := fx.servers.Add("other", revokeEntry); err != nil {
				t.Fatal(err)
			}
			entry, _ := fx.servers.Get("h1")
			fx.runner.CapNetForTest(ctx, "h1", entry)
			fx.runner.CapNetForTest(ctx, "other", entry)
			tc.setup(fx, body)
			out, err := fx.runner.UpdateGate(ctx, updateInput())
			if (err == nil) != (tc.status == "succeeded") || out.ExecutionStatus != tc.status || out.VerifiedAlive != (tc.status == "succeeded") ||
				(err != nil && (!strings.Contains(err.Error(), tc.text) || out.NewHash != "")) {
				t.Fatalf("UpdateGate = %+v, %v", out, err)
			}
			if probe.sawCommand("") != (tc.status == "succeeded") {
				t.Fatalf("liveness probed = %v after %s", probe.sawCommand(""), tc.status)
			}
			known, net := fx.runner.CapNetForTest(ctx, "h1", entry)
			if !known || net == tc.invalidate {
				t.Fatalf("after %s: capability known %v net %v; want re-probed = %v", tc.status, known, net, tc.invalidate)
			}
			if _, otherNet := fx.runner.CapNetForTest(ctx, "other", entry); !otherNet {
				t.Fatal("another alias's capability was dropped")
			}
			want := 2
			if tc.invalidate {
				want = 3
			}
			if got := probe.jailCount(); got != want {
				t.Fatalf("capability probes = %d; want %d", got, want)
			}
		})
	}
}

// A capability probe in flight across an update's invalidation does not
// republish its stale answer.
func TestUpdateGate_CapProbeCrossesInvalidation(t *testing.T) {
	t.Parallel()
	fx, probe, _, _ := updateFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	probe.jail = func(n int) []byte {
		if n == 1 {
			close(started)
			<-release
			return []byte(capNetOn)
		}
		return []byte(capNetOff)
	}
	ctx := context.Background()
	entry, _ := fx.servers.Get("h1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		fx.runner.CapNetForTest(ctx, "h1", entry)
	}()
	<-started
	if _, err := fx.runner.UpdateGate(ctx, updateInput()); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	if known, net := fx.runner.CapNetForTest(ctx, "h1", entry); !known || net || probe.jailCount() != 2 {
		t.Fatalf("stale probe republished: known %v net %v probes %d", known, net, probe.jailCount())
	}
}
