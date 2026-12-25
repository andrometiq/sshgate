package tools_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const gateLeaseLine = "gate: " + sigwire.GateDenyLeaseCut

// leaseRefusals are the two ways in which a read ends for want of a lease, with
// the diagnostic that the agent gets.
var leaseRefusals = map[string]struct {
	response   sshResponse
	diagnostic string
}{
	"no lease": {
		sshResponse{match: "cat /etc/hostname", exit: 0, err: gatessh.LeaseError(errors.New("down"))},
		"no read lease: this server wants one for each read, and the signer does not answer. Writes are off too. " + gatessh.ReadLeaseAdvice},
	"gate refused": {
		sshResponse{match: "cat /etc/hostname", exit: 77, stderr: gateLeaseLine + "\n",
			err: &gatessh.PhasedError{Class: "failed_not_started", Phase: "lease", Detail: gatessh.NoReadLease + "the gate refused the read"}},
		gateLeaseLine},
}

func checkLeaseDenial(t *testing.T, d *tools.Denial, diagnostic string) {
	t.Helper()
	if d == nil || d.VerdictClass != "read_lease_unavailable" || d.Diagnostic != diagnostic || d.HowTo[len(d.HowTo)-1] != gatessh.ReadLeaseAdvice {
		t.Fatalf("Denial %+v; want read_lease_unavailable with %q", d, diagnostic)
	}
}

func TestReadLeaseDenial_Run(t *testing.T) {
	t.Parallel()
	for name, tc := range leaseRefusals {
		t.Run(name, func(t *testing.T) {
			fx := newBatchFixture(t, tc.response)
			out, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "cat /etc/hostname"})
			if err == nil || out.ExitCode != -1 || !strings.Contains(out.Error, gatessh.NoReadLease) {
				t.Fatalf("Run = %+v, %v", out, err)
			}
			checkLeaseDenial(t, out.Denial, tc.diagnostic)
		})
	}
}

func TestReadLeaseDenial_AllReadBatchEnds(t *testing.T) {
	t.Parallel()
	for name, tc := range leaseRefusals {
		t.Run(name, func(t *testing.T) {
			fx := newBatchFixture(t, tc.response)
			out, err := fx.runner.RunBatch(context.Background(), tools.RunBatchInput{Alias: "h1", Commands: []string{"cat /etc/hostname", "uptime"}})
			if err == nil || len(fx.ssh.calls) != 1 || !out.Results[1].Skipped {
				t.Fatalf("RunBatch = %+v, %v; ssh %v", out, err, fx.ssh.calls)
			}
			checkLeaseDenial(t, out.Denial, tc.diagnostic)
		})
	}
}

// A write never runs without the look before it, also if the batch goes on after
// errors.
func TestReadLeaseDenial_MixedBatchStopsBeforeItsWrite(t *testing.T) {
	t.Parallel()
	goOn := false
	for name, tc := range leaseRefusals {
		t.Run(name, func(t *testing.T) {
			fx := newBatchFixture(t, tc.response)
			in := batchInput("cat /etc/hostname", "systemctl restart app")
			in.StopOnError = &goOn
			out, err := fx.runner.RunBatch(context.Background(), in)
			rep := fx.approvals.reports
			if err != nil || !slices.Equal(statuses(out), []string{"failed_not_started", "not_run"}) || len(out.ExecutedOrdinals) != 0 ||
				len(fx.ssh.calls) != 1 || !out.Results[1].Skipped || len(rep) != 1 || len(rep[0].ExecutedOrdinals) != 0 {
				t.Fatalf("RunBatch = %+v, %v; ssh %v; reports %+v", out, err, fx.ssh.calls, rep)
			}
			if !strings.HasSuffix(out.Results[0].Stderr, gatessh.ReadLeaseAdvice) {
				t.Errorf("step 1 stderr = %q", out.Results[0].Stderr)
			}
			checkLeaseDenial(t, out.Denial, tc.diagnostic)
		})
	}
}

// ping and status send nothing that needs a lease, so they never wait for a
// signer that is down.
func TestPingAndStatusNeedNoLease(t *testing.T) {
	t.Parallel()
	ssh := newTrackingSSH()
	ssh.setOK("1.2.3.4", "SSHGATE_OK\n")
	runner := &tools.Runner{Servers: newRegistryWith(t, "h1", registry.Entry{Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now()}), Sign: &fakeSign{}, SSH: ssh}
	if out, err := runner.Ping(context.Background(), tools.PingInput{Alias: "h1"}); err != nil || !out.Reachable {
		t.Fatalf("Ping = %+v, %v", out, err)
	}
	if _, err := runner.Status(context.Background(), tools.StatusInput{}); err != nil {
		t.Fatal(err)
	}
	probes := ssh.gotProbes["1.2.3.4"]
	if len(probes) < 4 || slices.ContainsFunc(probes, sigwire.NeedsLease) {
		t.Errorf("probes %q; want at least 4, none of which needs a lease", probes)
	}
}
