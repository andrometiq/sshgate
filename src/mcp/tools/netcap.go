package tools

import (
	"context"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

type hostCap = capability.Routing

// fetchCap caches even unsupported replies until invalidation. The gate remains
// authoritative; this snapshot only selects the network request route. The
// probe runs unlocked, so a slow host never stalls another host's lookup.
// Persisted Entry.HostCapability snapshots NEVER hydrate this routing cache.
func (r *Runner) fetchCap(ctx context.Context, alias string, entry registry.Entry) *hostCap {
	cap, ok := r.cachedCap(alias)
	if !ok {
		cap = r.probeCap(ctx, alias, entry, true).routing
	}
	if cap == nil {
		return nil
	}
	cp := *cap
	return &cp
}

func (r *Runner) cachedCap(alias string) (cap *hostCap, ok bool) {
	r.capMu.Lock()
	defer r.capMu.Unlock()
	cap, ok = r.caps[alias]
	return cap, ok
}

// capProbe is one SSHGATE_JAIL probe. answered is false when the probe could
// not run or the reply is not a gate's, which says nothing about the gate;
// routing is nil for a gate that answered without the routing fields.
type capProbe struct {
	routing         *hostCap
	answered, sigV2 bool
}

// probeCap asks the gate and caches the routing it reports. With keepFailure it
// caches a probe that was not answered as unsupported; without, it leaves the
// cache alone.
func (r *Runner) probeCap(ctx context.Context, alias string, entry registry.Entry, keepFailure bool) capProbe {
	r.capMu.Lock()
	generation := r.capGeneration[alias]
	r.capMu.Unlock()
	var probe capProbe
	stdout, _, exit, err := r.SSH.Run(ctx, entry.Host, entry.User, entry.Port, "SSHGATE_JAIL")
	switch {
	case err != nil:
	case exit == 0:
		probe.routing = parseCap(stdout)
		probe.sigV2, probe.answered = capability.ParseSigV2(stdout)
	case exit == 77:
		probe.answered = true // a gate older than the verb denies it as a write
	}
	r.capMu.Lock()
	defer r.capMu.Unlock()
	if r.caps == nil {
		r.caps = make(map[string]*hostCap)
	}
	if (probe.answered || keepFailure) && r.capGeneration[alias] == generation {
		r.caps[alias] = probe.routing
	}
	return probe
}

// sigV2ProbeTimeout bounds the check before Submit, so that a host that hangs
// cannot hold the call.
const sigV2ProbeTimeout = 30 * time.Second

// requireSigV2 refuses, before any human is asked, a request whose v2
// signatures alias's gate is too old to accept (v0.4 §3.5). It asks the gate
// every time: another process, or a human, may have replaced the gate since an
// earlier answer. When the probe could not run the request goes on, and an old
// gate still refuses it.
func (r *Runner) requireSigV2(ctx context.Context, alias string, entry registry.Entry) (*Denial, error) {
	if r.SSH == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, sigV2ProbeTimeout)
	defer cancel()
	// A failed check must not answer a network read.
	probe := r.probeCap(ctx, alias, entry, false)
	switch {
	case probe.sigV2:
		return nil, nil
	case !probe.answered:
		return nil, nil
	}
	return newDenial(VerdictGateUpdateRequired), fmt.Errorf(
		"tools: the gate on server %q is older than v0.4 and cannot run this signed request; nothing was submitted for approval and nothing ran. Ask the user to approve sshgate.update_gate for %q, then retry", alias, alias)
}

func (r *Runner) invalidateCap(alias string) {
	r.capMu.Lock()
	defer r.capMu.Unlock()
	delete(r.caps, alias)
	if r.capGeneration == nil {
		r.capGeneration = make(map[string]uint64)
	}
	r.capGeneration[alias]++
}

func parseCap(stdout []byte) *hostCap {
	return capability.ParseRouting(stdout)
}
