package tools

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Only a listing says whether the keys are there. A refused read is not "no".
func TestXferKeysOnHost(t *testing.T) {
	t.Parallel()
	const both = "gate\nxfer-box.key\nxfer-id.key\n"
	for name, c := range map[string]struct {
		stdout         string
		exit           int
		err            error
		present, known bool
	}{
		"both":             {both, 0, nil, true, true},
		"one":              {"gate\nxfer-box.key\n", 0, nil, false, true},
		"another file":     {"xfer-box.key.old\nxfer-id.key\n", 0, nil, false, true},
		"no lease":         {"", 0, sshpkg.LeaseError(errors.New("down")), false, false},
		"refused":          {"", 77, nil, false, false},
		"lease ended":      {both, 77, nil, true, false},
		"no directory":     {"", 2, nil, false, false},
		"connection fails": {"", 0, errors.New("dial"), false, false},
	} {
		host := phasedFunc(func(_ context.Context, host, user string, port int, wire string, _ io.Reader, _ func() error, out, _ io.Writer) (int, error) {
			if host != "h" || user != "u" || port != 23 || wire != "ls ~/.sshgate-gate" {
				t.Errorf("%s: sent %q to %s@%s:%d", name, wire, user, host, port)
			}
			_, _ = io.WriteString(out, c.stdout)
			return c.exit, c.err
		})
		if present, known := XferKeysOnHost(t.Context(), host, registry.Entry{Host: "h", User: "u", Port: 23}); present != c.present || known != c.known {
			t.Errorf("%s: present %v, known %v", name, present, known)
		}
	}
}

// A server that is down is dialled once, not once more for its lease.
func TestServersCheckAsksADeadServerOnce(t *testing.T) {
	t.Parallel()
	f := newEnrollFleet(t, fleetHost{alias: "a", down: true})
	f.signer.has(true, listedAs("a", "deploy", "a"))
	f.wantRun("check", 1, nil, "    read lease: unknown\n")
	if f.reads != 1 {
		t.Errorf("%d connections, want 1", f.reads)
	}
}

// check says for each server whether its reads need a lease, also for one that
// is read-only. Where they do, it does one read, and the reason shows if that fails.
func TestServersCheckReadsWithTheLease(t *testing.T) {
	t.Parallel()
	refuses := func(exit int, err error, stderr string) gateFunc {
		return func(wire string, errOut io.Writer) (string, int, error) {
			if wire == keyset.StatusVerb {
				return leaseState("on")(wire, errOut)
			}
			_, _ = io.WriteString(errOut, stderr)
			return "", exit, err
		}
	}
	answers := func(stdout string, exit int) gateFunc {
		return func(string, io.Writer) (string, int, error) { return stdout, exit, nil }
	}
	noLease := &sshpkg.PhasedError{Class: "failed_not_started", Phase: "lease", Detail: sshpkg.NoReadLease + "the gate refused the read. " + sshpkg.ReadLeaseAdvice}
	for name, c := range map[string]struct {
		gate gateFunc
		exit int
		word string
	}{
		"off":           {leaseState("off"), 0, "off"},
		"on":            {leaseState("on"), 0, "on"},
		"damaged":       {leaseState("damaged"), 1, "damaged"},
		"v0.3 gate":     {answers("", 77), 0, "off"},
		"no lease yet":  {answers(`{"format":"legacy"}`, 0), 0, "off"},
		"bad gate.pub":  {answers(`{"error":"gate.pub cannot be loaded"}`, 70), 1, "unknown"},
		"not JSON":      {answers("Welcome", 0), 1, "unknown"},
		"its own words": {leaseState(`on\u001b[2J`), 1, "unknown"},
		"another key":   {refuses(77, noLease, "gate: "+sigwire.GateDenyLeaseKey+"\n"), 1, "on, but a read fails: its key is not this signer's"},
		"after a cut":   {refuses(77, noLease, "gate: "+sigwire.GateDenyLeaseCut+"\n"), 1, `on, but a read fails: "gate: read lease refused: it was issued before the last revoke: run it again"`},
		"control text":  {refuses(77, noLease, "gate: read lease refused: \x1b[2J\n"), 1, `on, but a read fails: "gate: read lease refused: \x1b[2J"`},
		"reads stopped": {refuses(0, sshpkg.LeaseError(refusalError(approvalplan.RefuseReadsStopped())), ""), 1, "on, but a read fails: the user stopped reads at the signer."},
		"gone":          {refuses(0, errors.New("dial"), ""), 1, `on, but a read fails: unreachable: "dial"`},
		"another exit":  {refuses(1, nil, ""), 1, "on, but a read fails: exit 1"},
	} {
		for _, readOnly := range []bool{false, true} {
			f := newEnrollFleet(t, fleetHost{alias: "a", readOnly: readOnly})
			listed := listedAs("a", "deploy", "a")
			listed.ReadOnly = readOnly
			f.signer.has(true, listed)
			reads := 0
			f.gates["a.example.net"] = func(wire string, errOut io.Writer) (string, int, error) {
				if wire != keyset.StatusVerb {
					reads++
					if !sigwire.NeedsLease(wire) || classify.Classify(wire) != classify.KindRead {
						t.Errorf("%s: %q is no read that needs a lease", name, wire)
					}
				}
				return c.gate(wire, errOut)
			}
			f.wantRun("check", c.exit, nil, "  a: on the list\n    read lease: "+c.word+"\n")
			if want := map[bool]int{true: 1}[strings.HasPrefix(c.word, "on")]; reads != want {
				t.Errorf("%s: %d reads, want %d", name, reads, want)
			}
		}
	}
}
