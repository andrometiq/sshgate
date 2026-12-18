package tools_test

import (
	"context"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

type fakeProbeSSHWithStderr struct {
	fakeProbeSSH
	versionStderr []byte
}

func (f *fakeProbeSSHWithStderr) Run(ctx context.Context, host, user string, port int, cmd string) ([]byte, []byte, int, error) {
	if cmd == "SSHGATE_VERSION" && len(f.versionStderr) > 0 {
		f.mu.Lock()
		f.callHistory = append(f.callHistory, cmd)
		out, stderr, exit, err := f.versionOut, f.versionStderr, f.versionExit, f.versionErr
		f.mu.Unlock()
		return out, stderr, exit, err
	}
	return f.fakeProbeSSH.Run(ctx, host, user, port, cmd)
}

func TestUpdateGateNetworkTransitionHint(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		preVerOut string
		preExit   int
		newRev    string
		wantHint  bool
	}{
		{name: "v0.1.5_to_v0.2.0_emits", preVerOut: "SSHGATE_VERSION rev=v0.1.5 tier=rw\n", newRev: "v0.2.0", wantHint: true},
		{name: "v0.1.5_to_v0.1.6_emits", preVerOut: "SSHGATE_VERSION rev=v0.1.5\n", newRev: "v0.1.6", wantHint: true},
		{name: "unknown_old_gate_to_v0.2.0_emits", preVerOut: "denied\n", preExit: 77, newRev: "v0.2.0", wantHint: true},
		{name: "legacy_sha_to_v0.2.0_emits", preVerOut: "SSHGATE_VERSION rev=abc1234def56\n", newRev: "v0.2.0", wantHint: true},
		{name: "unknown_to_dev_emits", preVerOut: "SSHGATE_VERSION\n", newRev: "dev", wantHint: true},
		{name: "v0.1.6_to_v0.2.0_omits", preVerOut: "SSHGATE_VERSION rev=v0.1.6 tier=rw\n", newRev: "v0.2.0", wantHint: false},
		{name: "v0.2.0_to_v0.2.1_omits", preVerOut: "SSHGATE_VERSION rev=v0.2.0 tier=rw\n", newRev: "v0.2.1", wantHint: false},
		{name: "dev_to_v0.2.0_omits", preVerOut: "SSHGATE_VERSION rev=dev tier=rw\n", newRev: "v0.2.0", wantHint: false},
		{name: "v0.1.4_to_v0.1.5_omits", preVerOut: "SSHGATE_VERSION rev=v0.1.4\n", newRev: "v0.1.5", wantHint: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fx, probe, body, _ := updateFixture(t)
			probe.versionOut = []byte(tc.preVerOut)
			probe.versionExit = tc.preExit
			fx.phased.stdout = updateReceipt(body, tc.newRev)

			out, err := fx.runner.UpdateGate(context.Background(), updateInput())
			if err != nil {
				t.Fatalf("UpdateGate: %v", err)
			}
			if tc.wantHint {
				if out.NetworkTransitionHint == "" {
					t.Fatalf("NetworkTransitionHint empty; want conditional hint for %s", tc.name)
				}
				lower := strings.ToLower(out.NetworkTransitionHint)
				if !strings.Contains(lower, "if the previous gate predated v0.1.6") {
					t.Errorf("hint not framed conditionally: %q", out.NetworkTransitionHint)
				}
				if !strings.Contains(lower, "net=allow") || !strings.Contains(lower, "network:true") {
					t.Errorf("hint missing net=allow / network:true guidance: %q", out.NetworkTransitionHint)
				}
				if !strings.Contains(lower, "classifier-only") {
					t.Errorf("hint should qualify unconfined classifier-only fallback: %q", out.NetworkTransitionHint)
				}
				if !strings.Contains(lower, "human operator") {
					t.Errorf("hint must leave host pin changes to human operator: %q", out.NetworkTransitionHint)
				}
			} else if out.NetworkTransitionHint != "" {
				t.Errorf("NetworkTransitionHint = %q; want empty for %s", out.NetworkTransitionHint, tc.name)
			}
		})
	}

	t.Run("non_success_never_emits_hint", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"denied", "failed_exit77", "indeterminate"} {
			mode := mode
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				fx, probe, _, _ := updateFixture(t)
				probe.versionOut = []byte("SSHGATE_VERSION rev=v0.1.5\n")
				switch mode {
				case "denied":
					fx.approvals.decision = approvalplan.ApprovalDenied
				case "failed_exit77":
					fx.phased.stdout, fx.phased.exit = "", 77
				case "indeterminate":
					fx.phased.stdout, fx.phased.exit, fx.phased.err = "", -1, &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "eof"}
				}
				out, err := fx.runner.UpdateGate(context.Background(), updateInput())
				if err == nil {
					t.Fatalf("%s unexpectedly succeeded", mode)
				}
				if out.NetworkTransitionHint != "" {
					t.Errorf("%s emitted NetworkTransitionHint=%q; want empty", mode, out.NetworkTransitionHint)
				}
			})
		}
	})

	t.Run("provision_busy_exit75_refuses_before_approval", func(t *testing.T) {
		t.Parallel()
		fx, _, _, _ := updateFixture(t)
		busyProbe := &fakeProbeSSHWithStderr{
			fakeProbeSSH: fakeProbeSSH{
				versionExit: 75,
				aliveOut:    []byte("SSHGATE_OK\n"),
			},
			versionStderr: []byte("gate: provisioning in progress or incomplete\n"),
		}
		fx.runner.SSH = busyProbe

		out, err := fx.runner.UpdateGate(context.Background(), updateInput())
		if err == nil {
			t.Fatal("UpdateGate succeeded despite exit-75 provisioning busy guard")
		}
		if !strings.Contains(err.Error(), "provisioning in progress or incomplete") {
			t.Errorf("err = %v; want provisioning busy diagnostic", err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "do not retry") {
			t.Errorf("err = %v; want explicit no-auto-retry guidance", err)
		}
		if len(fx.approvals.calls) != 0 {
			t.Errorf("approvals called despite exit-75 busy guard: %v", fx.approvals.calls)
		}
		if fx.phased.count() != 0 {
			t.Errorf("phased exec ran despite exit-75 busy guard")
		}
		if out.NetworkTransitionHint != "" {
			t.Errorf("NetworkTransitionHint=%q on refused busy update; want empty", out.NetworkTransitionHint)
		}
	})
}
