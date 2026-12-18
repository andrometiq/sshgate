package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// probeCapabilityNow runs the unsigned SSHGATE_JAIL probe within the caller's
// shared per-server timeout budget and conditionally persists any complete
// observation via UpdateCapability.
//
// Invariants:
//   - Never holds any registry lock while SSH runs.
//   - A complete enforcement:"unavailable" reply IS a valid timestamped
//     observation (not a failed refresh).
//   - Any refresh, parse, persistence, or CAS failure preserves the prior stored
//     observation and timestamp unchanged and surfaces a bounded transient
//     capability_error.
func (r *Runner) probeCapabilityNow(ctx context.Context, alias string, preEntry registry.Entry) (capability.View, string) {
	now := r.nowUTC()
	stdout, stderr, exit, err := r.SSH.Run(ctx, preEntry.Host, preEntry.User, preEntry.Port, "SSHGATE_JAIL")
	next, capErr, refreshed := decideCapabilityRefresh(preEntry.HostCapability, now, stdout, stderr, exit, err)
	if !refreshed {
		return capability.ViewFromSnapshot(next), capErr
	}

	disp, persistErr := r.Servers.UpdateCapability(alias, registry.IdentityOf(preEntry), preEntry.CapabilityRev, next)
	if persistErr != nil {
		return capability.ViewFromSnapshot(preEntry.HostCapability),
			capability.BoundError(fmt.Sprintf("persist host capability: %v", persistErr))
	}
	switch disp {
	case registry.CapUpdated:
		return capability.ViewFromSnapshot(next), ""
	case registry.CapStaleIdentity:
		// Never attach the old host's probe to a replacement or deleted entry.
		if cur, ok := r.Servers.Get(alias); ok {
			return capability.ViewFromSnapshot(cur.HostCapability),
				capability.BoundError("capability refresh discarded: server registration changed during probe")
		}
		return capability.UnknownView(),
			capability.BoundError("capability refresh discarded: server alias removed during probe")
	case registry.CapStaleObservation:
		if cur, ok := r.Servers.Get(alias); ok {
			return capability.ViewFromSnapshot(cur.HostCapability),
				capability.BoundError("capability refresh superseded by a newer observation")
		}
		return capability.ViewFromSnapshot(preEntry.HostCapability),
			capability.BoundError("capability refresh superseded by a newer observation")
	case registry.CapTimestampRegression:
		if cur, ok := r.Servers.Get(alias); ok {
			return capability.ViewFromSnapshot(cur.HostCapability),
				capability.BoundError("capability refresh discarded: observation timestamp predated stored snapshot")
		}
		return capability.ViewFromSnapshot(preEntry.HostCapability),
			capability.BoundError("capability refresh discarded: observation timestamp predated stored snapshot")
	default:
		return capability.ViewFromSnapshot(preEntry.HostCapability),
			capability.BoundError(fmt.Sprintf("capability refresh rejected (%s)", disp))
	}
}

func decideCapabilityRefresh(prior *capability.Snapshot, now time.Time, stdout, stderr []byte, exit int, runErr error) (*capability.Snapshot, string, bool) {
	if runErr != nil {
		return resolveFailedRefresh(prior, now, fmt.Sprintf("SSHGATE_JAIL probe failed: %v", runErr))
	}
	if exit != 0 {
		detail := strings.TrimSpace(string(stderr))
		if detail != "" {
			return resolveFailedRefresh(prior, now, fmt.Sprintf("SSHGATE_JAIL exited %d: %s", exit, detail))
		}
		return resolveFailedRefresh(prior, now, fmt.Sprintf("SSHGATE_JAIL exited %d", exit))
	}
	snap, perr := capability.ParseSnapshot(stdout, now)
	if perr != nil {
		return resolveFailedRefresh(prior, now, fmt.Sprintf("SSHGATE_JAIL invalid response: %v", perr))
	}
	return snap, "", true
}

// resolveFailedRefresh preserves the prior stored observation and timestamp
// unchanged whenever SSHGATE_JAIL fails or returns malformed/incomplete data.
func resolveFailedRefresh(prior *capability.Snapshot, now time.Time, cause string) (*capability.Snapshot, string, bool) {
	_ = now
	return prior, capability.BoundError(cause), false
}

func (r *Runner) nowUTC() time.Time {
	if r.Clock != nil {
		return r.Clock.Wall().UTC()
	}
	return time.Now().UTC()
}
