package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type readMetaFakeSign struct {
	signCalls int
	signed    string
	err       error
}

func (f *readMetaFakeSign) Sign(_ context.Context, _ string, cmds []signpkg.CmdReq) (signpkg.SignResult, error) {
	f.signCalls++
	if f.err != nil {
		return signpkg.SignResult{}, f.err
	}
	res := make([]signpkg.Signed, len(cmds))
	for i := range cmds {
		sig := f.signed
		if sig == "" {
			sig = "SSHGATE_SIG:test"
		}
		res[i] = signpkg.Signed{Sig: sig}
	}
	return signpkg.SignResult{Signed: res, AuthMode: "human"}, nil
}

func (f *readMetaFakeSign) RequestGrant(context.Context, string, string, string, []string, int64) (string, int64, error) {
	return "", 0, nil
}
func (f *readMetaFakeSign) RevokeGrant(context.Context, string, string) error { return nil }
func (f *readMetaFakeSign) ListGrants(context.Context, string, string) ([]signpkg.GrantInfo, error) {
	return nil, nil
}

func pinnedKernelSnap() *capability.Snapshot {
	return &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              false,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	}
}

func TestRunEnforcementUnknown(t *testing.T) {
	t.Parallel()
	snap := pinnedKernelSnap()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), Fingerprint: "SHA256:fp", HostCapability: snap},
		"ro":   {Host: "192.0.2.2", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), Fingerprint: "SHA256:ro", ReadOnly: true, HostCapability: snap},
	})

	t.Run("ordinary and daemon reads keep literal enforcement unknown", func(t *testing.T) {
		sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
			return []byte("ok\n"), nil, 0, nil
		}}
		r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
		for _, cmd := range []string{"uptime", "systemctl status nginx"} {
			out, err := r.Run(context.Background(), RunInput{Alias: "prod", Command: cmd})
			if err != nil {
				t.Fatalf("Run(%q): %v", cmd, err)
			}
			if out.Enforcement != capability.EnforcementUnknown {
				t.Fatalf("Run(%q) Enforcement=%q; want %q", cmd, out.Enforcement, capability.EnforcementUnknown)
			}
			if out.HostCapability == nil || !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementKernel {
				t.Fatalf("Run(%q) HostCapability=%+v", cmd, out.HostCapability)
			}
		}
	})

	t.Run("transport error on read sets exit_code=-1, Error, and literal enforcement unknown", func(t *testing.T) {
		sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
			return []byte("partial"), nil, 0, errors.New("connection reset by peer")
		}}
		r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
		out, err := r.Run(context.Background(), RunInput{Alias: "prod", Command: "uname -a"})
		if err == nil {
			t.Fatal("expected transport error")
		}
		if out.ExitCode != -1 || !strings.Contains(out.Error, "connection reset") || out.Enforcement != capability.EnforcementUnknown || out.HostCapability == nil {
			t.Fatalf("transport error RunOutput=%+v", out)
		}
	})

	t.Run("network reads (envelope, signed, and pre-exec refusals) keep literal unknown; write on network:true omits read metadata", func(t *testing.T) {
		signFake := &readMetaFakeSign{}
		sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
			if cmd == "SSHGATE_JAIL" {
				return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"label":"kernel-jailed (network open — not read-only)","unmet":[]}`), nil, 0, nil
			}
			return []byte("fetched\n"), nil, 0, nil
		}}
		r := &Runner{Servers: servers, Sign: signFake, SSH: sshFake}

		// Envelope-network read (allow-pinned)
		envOut, err := r.Run(context.Background(), RunInput{Alias: "prod", Command: "curl -s https://example.com", Network: true, Reason: "health check"})
		if err != nil || envOut.Enforcement != capability.EnforcementUnknown || envOut.HostCapability == nil {
			t.Fatalf("envelope network read out=%+v err=%v", envOut, err)
		}

		// Signed-network read (deny-pinned host)
		sshDeny := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
			if cmd == "SSHGATE_JAIL" {
				return []byte(`{"v":1,"enforcement":"kernel","pinned":true,"net":false,"net_grants":true,"label":"kernel-jailed (read-only label not enabled in this build)","unmet":[]}`), nil, 0, nil
			}
			return []byte("signed-net-ok\n"), nil, 0, nil
		}}
		r2 := &Runner{Servers: servers, Sign: signFake, SSH: sshDeny}
		sigOut, err := r2.Run(context.Background(), RunInput{Alias: "prod", Command: "curl -s https://example.com", Network: true, Reason: "health check"})
		if err != nil || !sigOut.Approved || sigOut.Enforcement != capability.EnforcementUnknown || sigOut.HostCapability == nil {
			t.Fatalf("signed network read out=%+v err=%v", sigOut, err)
		}

		// Pre-exec network_needs_reason on a read keeps read metadata
		refOut, err := r2.Run(context.Background(), RunInput{Alias: "prod", Command: "curl -s https://example.com", Network: true})
		if err == nil || refOut.Denial == nil || refOut.Denial.VerdictClass != VerdictNetworkNeedsReason || refOut.Enforcement != capability.EnforcementUnknown || refOut.HostCapability == nil {
			t.Fatalf("network_needs_reason on read out=%+v err=%v", refOut, err)
		}

		// Write command rejected on network:true MUST NOT receive read metadata!
		writeNetOut, err := r2.Run(context.Background(), RunInput{Alias: "prod", Command: "rm -rf /tmp/x", Network: true, Reason: "bad"})
		if err == nil || writeNetOut.Denial == nil || writeNetOut.Denial.VerdictClass != VerdictNetworkGrantReadOnly {
			t.Fatalf("write on network:true out=%+v err=%v", writeNetOut, err)
		}
		if writeNetOut.Enforcement != "" || writeNetOut.HostCapability != nil {
			t.Fatalf("write on network:true got read metadata: %+v", writeNetOut)
		}
	})

	t.Run("read-jail exit 77 populates Denial.Diagnostic even under tight output cap", func(t *testing.T) {
		sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
			return nil, []byte(strings.Repeat("x", 120) + "\ngate: read jail unavailable (command may have started)\n"), 77, nil
		}}
		r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake, DefaultMaxOutputBytes: 32}
		out, err := r.Run(context.Background(), RunInput{Alias: "prod", Command: "uptime"})
		if err != nil || out.Denial == nil || out.Denial.VerdictClass != VerdictReadJailUnavailable {
			t.Fatalf("out=%+v err=%v", out, err)
		}
		if !strings.Contains(out.Denial.Diagnostic, "may have started") {
			t.Fatalf("Denial.Diagnostic=%q; want 'may have started' preserved beyond output cap", out.Denial.Diagnostic)
		}
	})
}

func TestRunBatchEnforcementUnknown(t *testing.T) {
	t.Parallel()
	snap := pinnedKernelSnap()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: snap},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "cat /missing" {
			return nil, []byte("No such file"), 1, nil
		}
		return []byte("ok\n"), nil, 0, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	stop := true
	out, err := r.RunBatch(context.Background(), RunBatchInput{
		Alias:       "prod",
		Commands:    []string{"cat /missing", "uptime"},
		StopOnError: &stop,
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if len(out.Results) != 2 || out.Results[0].Skipped || !out.Results[1].Skipped {
		t.Fatalf("results=%+v", out.Results)
	}
	for i, row := range out.Results {
		if row.Enforcement != capability.EnforcementUnknown || row.HostCapability == nil || row.HostCapability.Enforcement != capability.EnforcementKernel {
			t.Fatalf("row %d read metadata wrong: %+v", i, row)
		}
	}
}

func TestRevealReadEnforcementUnknown(t *testing.T) {
	t.Parallel()
	snap := pinnedKernelSnap()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"ro": {Host: "192.0.2.2", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true, HostCapability: snap},
	})
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: &capFakeSSH{}}

	// Reveal of a read command refused for missing reason -> carries read metadata!
	out1, err := r.Run(context.Background(), RunInput{Alias: "ro", Command: "cat /etc/hostname", Reveal: true})
	if err == nil || out1.Denial == nil || out1.Denial.VerdictClass != VerdictRevealNeedsReason {
		t.Fatalf("reveal missing reason: out=%+v err=%v", out1, err)
	}
	if out1.Enforcement != capability.EnforcementUnknown || out1.HostCapability == nil {
		t.Fatalf("reveal read missing enforcement/host_capability: %+v", out1)
	}

	// Reveal of a read command refused on Tier-1 read_only_server -> carries read metadata!
	out2, err := r.Run(context.Background(), RunInput{Alias: "ro", Command: "cat /etc/hostname", Reveal: true, Reason: "inspect"})
	if err == nil || out2.Denial == nil || out2.Denial.VerdictClass != VerdictReadOnlyServer {
		t.Fatalf("reveal read_only_server: out=%+v err=%v", out2, err)
	}
	if out2.Enforcement != capability.EnforcementUnknown || out2.HostCapability == nil {
		t.Fatalf("reveal read_only_server missing read metadata: %+v", out2)
	}

	// Reveal of a WRITE command MUST NOT carry read metadata!
	out3, err := r.Run(context.Background(), RunInput{Alias: "ro", Command: "rm /tmp/x", Reveal: true, Reason: "delete"})
	if err == nil || out3.Enforcement != "" || out3.HostCapability != nil {
		t.Fatalf("reveal of write command unexpectedly carried read metadata: %+v err=%v", out3, err)
	}
}

func TestRunEnforcementUnknownDoesNotProbe(t *testing.T) {
	t.Parallel()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "SSHGATE_JAIL" {
			t.Errorf("unexpected SSHGATE_JAIL probe during ordinary read")
		}
		return []byte("ok\n"), nil, 0, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.Run(context.Background(), RunInput{Alias: "prod", Command: "uptime"})
	if err != nil || out.Enforcement != capability.EnforcementUnknown || out.HostCapability == nil || out.HostCapability.Enforcement != capability.EnforcementUnknown {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if sshFake.callCount() != 1 {
		t.Fatalf("ssh calls=%d; want 1", sshFake.callCount())
	}
	if _, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "prod", Commands: []string{"uptime", "uname -r"}}); err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if sshFake.callCount() != 3 {
		t.Fatalf("total ssh calls=%d; want 3 (zero extra capability probes)", sshFake.callCount())
	}
}

func TestRunBatchJailDenial(t *testing.T) {
	t.Parallel()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		if cmd == "cat /a" {
			return nil, []byte("gate: read jail unavailable: pin damaged\n"), 77, nil
		}
		return []byte("ok\n"), nil, 0, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.RunBatch(context.Background(), RunBatchInput{
		Alias:    "prod",
		Commands: []string{"cat /a", "uptime"},
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if out.Denied {
		t.Error("Denied=true; want false for per-step read-jail refusal")
	}
	if out.Denial == nil || out.Denial.VerdictClass != VerdictReadJailUnavailable || !strings.Contains(out.Denial.Diagnostic, "pin damaged") {
		t.Fatalf("batch Denial=%+v; want read_jail_unavailable with diagnostic", out.Denial)
	}
	// Non-jail exit 77 must NOT set read_jail_unavailable Denial.
	sshNonJail := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
		return nil, []byte("app exit 77\n"), 77, nil
	}}
	r2 := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshNonJail}
	out2, err := r2.RunBatch(context.Background(), RunBatchInput{Alias: "prod", Commands: []string{"uptime"}})
	if err != nil || out2.Denial != nil {
		t.Fatalf("non-jail exit 77 set Denial: out=%+v err=%v", out2, err)
	}
}

func TestRunBatchJailDenialPreservesOrdering(t *testing.T) {
	t.Parallel()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		switch cmd {
		case "cat /first":
			return nil, []byte("gate: read jail unavailable: first-refusal\n"), 77, nil
		case "cat /second":
			return nil, []byte("gate: read jail unavailable: second-refusal\n"), 77, nil
		default:
			return []byte("ok\n"), nil, 0, nil
		}
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.RunBatch(context.Background(), RunBatchInput{
		Alias:    "prod",
		Commands: []string{"cat /first", "cat /second"},
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if out.Denial == nil || !strings.Contains(out.Denial.Diagnostic, "first-refusal") {
		t.Fatalf("Denial=%+v; want earliest first-refusal diagnostic preserved", out.Denial)
	}
}

// Mandatory 3-read regression (§6):
// row 0: recognized read-jail refusal (exit 77 + "gate: read jail unavailable ... may have started")
// row 1: SSH transport failure
// row 2: never attempted (Skipped: true)
func TestRunBatchPartialFailureMetadata(t *testing.T) {
	t.Parallel()
	snap := pinnedKernelSnap()
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: snap},
	})
	signFake := &readMetaFakeSign{}
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
		switch cmd {
		case "cat /a":
			return nil, []byte("gate: read jail unavailable: setup failed (command may have started)\n"), 77, nil
		case "uptime":
			return []byte("partial-out"), []byte("partial-err"), 0, errors.New("ssh: connection reset by peer")
		default:
			t.Errorf("third command %q should never be executed after transport failure", cmd)
			return nil, nil, 0, nil
		}
	}}
	r := &Runner{Servers: servers, Sign: signFake, SSH: sshFake}
	out, err := r.RunBatch(context.Background(), RunBatchInput{
		Alias:    "prod",
		Commands: []string{"cat /a", "uptime", "df -h"},
	})
	if err == nil || !strings.Contains(err.Error(), "ssh exec [1]") {
		t.Fatalf("err=%v; want wrapped ssh exec [1] transport error", err)
	}
	if sshFake.callCount() != 2 || signFake.signCalls != 0 {
		t.Fatalf("ssh calls=%d sign calls=%d; want 2 and 0", sshFake.callCount(), signFake.signCalls)
	}
	if out.Denied {
		t.Error("Denied=true; want false")
	}
	if out.Denial == nil || out.Denial.VerdictClass != VerdictReadJailUnavailable || !strings.Contains(out.Denial.Diagnostic, "may have started") {
		t.Fatalf("earliest batch Denial lost: %+v", out.Denial)
	}
	if len(out.Results) != 3 {
		t.Fatalf("len(Results)=%d; want 3", len(out.Results))
	}
	// Row 0: attempted read-jail refusal
	if out.Results[0].Skipped || out.Results[0].ExitCode != 77 || out.Results[0].Command != "cat /a" || out.Results[0].Kind != "read" || out.Results[0].Enforcement != capability.EnforcementUnknown || out.Results[0].HostCapability == nil {
		t.Fatalf("row 0=%+v", out.Results[0])
	}
	// Row 1: attempted transport failure (ExitCode=-1, Error populated, partial stdout/stderr kept)
	if out.Results[1].Skipped || out.Results[1].ExitCode != -1 || !strings.Contains(out.Results[1].Error, "connection reset") || out.Results[1].Stdout != "partial-out" || out.Results[1].Enforcement != capability.EnforcementUnknown || out.Results[1].HostCapability == nil {
		t.Fatalf("row 1=%+v", out.Results[1])
	}
	// Row 2: skipped, fully identified, literal enforcement unknown + stored host_capability
	if !out.Results[2].Skipped || out.Results[2].Command != "df -h" || out.Results[2].Kind != "read" || out.Results[2].Enforcement != capability.EnforcementUnknown || out.Results[2].HostCapability == nil {
		t.Fatalf("row 2=%+v", out.Results[2])
	}
	// Verify JSON serialization omits neither enforcement nor host_capability and includes error on row 1.
	raw, merr := json.Marshal(out)
	if merr != nil || !strings.Contains(string(raw), `"error":"ssh: connection reset by peer"`) {
		t.Fatalf("json=%s err=%v", raw, merr)
	}
}

// ---------------------------------------------------------------------
// Standalone srcmut proof leaves for p51-results.json
// ---------------------------------------------------------------------

func TestRunEnforcementUnknownDirect(t *testing.T) {
	if got := singleReadEnforcement(pinnedKernelSnap()); got != capability.EnforcementUnknown {
		t.Fatalf("MUTATION-EFFECT command-enforcement-claimed-direct\nsingleReadEnforcement=%q; want %q", got, capability.EnforcementUnknown)
	}
}

func TestRunEnforcementUnknownEffect(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: pinnedKernelSnap()},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
		return []byte("up\n"), nil, 0, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.Run(context.Background(), RunInput{Alias: "prod", Command: "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Enforcement != capability.EnforcementUnknown {
		t.Fatalf("MUTATION-EFFECT command-enforcement-claimed\nRun.Enforcement=%q; want %q", out.Enforcement, capability.EnforcementUnknown)
	}
}

func TestRunEnforcementUnknownWriteControl(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"ro": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true, HostCapability: pinnedKernelSnap()},
	})
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: &capFakeSSH{}}
	out, err := r.Run(context.Background(), RunInput{Alias: "ro", Command: "rm /tmp/x", Reason: "delete"})
	if err == nil || out.Enforcement != "" || out.HostCapability != nil {
		t.Fatalf("write control failed: out=%+v err=%v", out, err)
	}
}

func TestRunBatchEnforcementUnknownDirect(t *testing.T) {
	if got := batchReadEnforcement(pinnedKernelSnap()); got != capability.EnforcementUnknown {
		t.Fatalf("MUTATION-EFFECT batch-enforcement-claimed-direct\nbatchReadEnforcement=%q; want %q", got, capability.EnforcementUnknown)
	}
}

func TestRunBatchEnforcementUnknownEffect(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), HostCapability: pinnedKernelSnap()},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
		return []byte("up\n"), nil, 0, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "prod", Commands: []string{"uptime"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 1 || out.Results[0].Enforcement != capability.EnforcementUnknown {
		t.Fatalf("MUTATION-EFFECT batch-enforcement-claimed\nrow=%+v", out.Results)
	}
}

func TestRunBatchWriteControl(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"ro": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true, HostCapability: pinnedKernelSnap()},
	})
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: &capFakeSSH{}}
	out, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "ro", Commands: []string{"rm /tmp/x"}, Reason: "del"})
	if err == nil || len(out.Results) != 0 || out.Denial == nil || out.Denial.VerdictClass != VerdictReadOnlyServer {
		t.Fatalf("batch write control failed: out=%+v err=%v", out, err)
	}
}

func TestRevealReadEnforcementUnknownDirect(t *testing.T) {
	if got := revealReadEnforcement(pinnedKernelSnap()); got != capability.EnforcementUnknown {
		t.Fatalf("MUTATION-EFFECT read-enforcement-missing-direct\nrevealReadEnforcement=%q; want %q", got, capability.EnforcementUnknown)
	}
}

func TestRevealReadEnforcementUnknownEffect(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"ro": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true, HostCapability: pinnedKernelSnap()},
	})
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: &capFakeSSH{}}
	out, _ := r.Run(context.Background(), RunInput{Alias: "ro", Command: "cat /etc/hostname", Reveal: true, Reason: "inspect"})
	if out.Enforcement != capability.EnforcementUnknown {
		t.Fatalf("MUTATION-EFFECT read-enforcement-missing\nreveal read Enforcement=%q; want %q", out.Enforcement, capability.EnforcementUnknown)
	}
}

func TestRevealWriteControl(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"ro": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), ReadOnly: true, HostCapability: pinnedKernelSnap()},
	})
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: &capFakeSSH{}}
	out, err := r.Run(context.Background(), RunInput{Alias: "ro", Command: "rm /tmp/x", Reveal: true, Reason: "delete"})
	if err == nil || out.Enforcement != "" || out.HostCapability != nil {
		t.Fatalf("reveal write control failed: out=%+v err=%v", out, err)
	}
}

func TestRunBatchJailDenialDirect(t *testing.T) {
	d := selectBatchReadJailDenial(nil, 77, []byte("gate: read jail unavailable: pin damaged\n"))
	if d == nil || d.VerdictClass != VerdictReadJailUnavailable {
		t.Fatalf("MUTATION-EFFECT jail-denial-missing-direct\nselectBatchReadJailDenial=%+v", d)
	}
}

func TestRunBatchJailDenialEffect(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
		return nil, []byte("gate: read jail unavailable: pin damaged\n"), 77, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "prod", Commands: []string{"uptime"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Denial == nil || out.Denial.VerdictClass != VerdictReadJailUnavailable {
		t.Fatalf("MUTATION-EFFECT jail-denial-missing\nout.Denial=%+v", out.Denial)
	}
}

func TestRunBatchNonJail77Control(t *testing.T) {
	servers, _ := newCapTestServers(t, map[string]registry.Entry{
		"prod": {Host: "192.0.2.1", Port: 22, User: "ops", AddedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)},
	})
	sshFake := &capFakeSSH{fn: func(_ context.Context, _, _ string, _ int, _ string) ([]byte, []byte, int, error) {
		return nil, []byte("plain exit 77\n"), 77, nil
	}}
	r := &Runner{Servers: servers, Sign: &readMetaFakeSign{}, SSH: sshFake}
	out, err := r.RunBatch(context.Background(), RunBatchInput{Alias: "prod", Commands: []string{"uptime"}})
	if err != nil || out.Denial != nil {
		t.Fatalf("non-jail 77 control failed: out=%+v err=%v", out, err)
	}
	_ = sigwire.EnvelopePrefix
}
