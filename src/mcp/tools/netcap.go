package tools

import (
	"context"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

type hostCap = capability.Routing

// fetchCap caches even unsupported replies until invalidation. The gate remains
// authoritative; this snapshot only selects the network request route. The
// probe runs unlocked, so a slow host never stalls another host's lookup.
// Persisted Entry.HostCapability snapshots NEVER hydrate this routing cache.
func (r *Runner) fetchCap(ctx context.Context, alias string, entry registry.Entry) *hostCap {
	r.capMu.Lock()
	cap, ok := r.caps[alias]
	generation := r.capGeneration[alias]
	r.capMu.Unlock()
	if !ok {
		stdout, _, exit, err := r.SSH.Run(ctx, entry.Host, entry.User, entry.Port, "SSHGATE_JAIL")
		if err == nil && exit == 0 {
			cap = parseCap(stdout)
		}
		r.capMu.Lock()
		if r.caps == nil {
			r.caps = make(map[string]*hostCap)
		}
		if r.capGeneration[alias] == generation {
			r.caps[alias] = cap
		}
		r.capMu.Unlock()
	}
	if cap == nil {
		return nil
	}
	cp := *cap
	return &cp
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
