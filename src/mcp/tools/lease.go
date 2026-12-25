package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// This file is what `sshgate servers check` says about the read lease.

// leaseWord says whether h's reads need a lease, and whether that is as it
// should be. If they do, one read brings the time of the last revoke to h.
func (c *enrollRun) leaseWord(ctx context.Context, h *enrollHost) (word string, fine bool) {
	stdout, exit, err := askGate(ctx, c.Runner.Phased, h.entry, keyset.StatusVerb, capability.MaxWireLineBytes)
	var status struct{ Lease struct{ State string } }
	switch {
	case err == nil && exit == 77:
		return "off", true // a gate from before the question
	case err != nil, exit != 0, json.Unmarshal(stdout, &status) != nil, !slices.Contains([]string{"", "off", "on", "damaged"}, status.Lease.State):
		return "unknown", false
	case status.Lease.State != "on":
		return cmp.Or(status.Lease.State, "off"), status.Lease.State != "damaged"
	}
	if why := c.leasedRead(ctx, h); why != "" {
		return "on, but a read fails: " + why, false
	}
	return "on", true
}

// leasedRead does one read on h, for which the client gets a lease if h wants
// one, and says why it failed, or "".
func (c *enrollRun) leasedRead(ctx context.Context, h *enrollHost) string {
	ctx, cancel := context.WithTimeout(ctx, keysetProbeTimeout)
	defer cancel()
	said := &gateAnswer{limit: capability.MaxWireLineBytes, tooLong: cancel}
	exit, err := c.Runner.Phased.RunPhasedTo(ctx, h.entry.Host, h.entry.User, h.entry.Port, "true", nil, nil, io.Discard, said)
	var phased *sshpkg.PhasedError
	switch refusal := gateLines(said.kept.String()); {
	case err == nil && exit == 0:
		return ""
	case strings.Contains(refusal, sigwire.GateDenyLeaseKey):
		return "its key is not this signer's"
	case refusal != "":
		return fmt.Sprintf("%.300q", refusal)
	case errors.As(err, &phased) && strings.HasPrefix(phased.Detail, sshpkg.NoReadLease):
		// The advice after the cause is for an agent.
		return strings.TrimSuffix(strings.TrimPrefix(phased.Detail, sshpkg.NoReadLease), " "+sshpkg.ReadLeaseAdvice)
	case err != nil:
		return unreachableText(err)
	}
	return fmt.Sprintf("exit %d", exit)
}
