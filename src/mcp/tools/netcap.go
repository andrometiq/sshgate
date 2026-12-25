package tools

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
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
	account         *string // what the host calls the login; nil when it did not say
	err             error   // why the probe could not run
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
		probe.err = err
	case exit == 0:
		probe.routing = parseCap(stdout)
		probe.sigV2, probe.account, probe.answered = capability.ParseSigV2(stdout)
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
// signatures alias's gate is too old to accept (v0.4 §3.5), or would refuse
// because it runs as another account than the registered one. It asks the gate
// every time: another process, or a human, may have replaced the gate since an
// earlier answer. When the probe could not run the request goes on, and an old
// gate still refuses it. A changed host key ends it here: the same would stop it
// after the approval.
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
		if probe.account != nil {
			return accountDenial(alias, entry, *probe.account)
		}
	case sshpkg.IsHostKeyChanged(probe.err):
		return nil, fmt.Errorf("tools: nothing was submitted for approval and nothing ran on %q: %s", alias, sshpkg.HostKeyChangedDetail(probe.err))
	case !probe.answered:
		return nil, nil
	}
	return newDenial(VerdictGateUpdateRequired), fmt.Errorf(
		"tools: the gate on server %q is older than v0.4 and cannot run this signed request; nothing was submitted for approval and nothing ran. Ask the user to approve sshgate.update_gate for %q, then retry", alias, alias)
}

// accountDenial refuses when the host calls the login account and the registry
// calls it something else: a v2 signature is for the registered name, so the
// gate would refuse it.
func accountDenial(alias string, entry registry.Entry, account string) (*Denial, error) {
	if account == entry.User {
		return nil, nil
	}
	denial := newDenial(VerdictAccountMismatch)
	if account == "" {
		denial.Summary = "The server doesn't tell its gate which account this is, so the gate accepts no signed commands for it."
	}
	cause, remedy := accountMismatch(alias, entry, account)
	if remedy == "" {
		denial.HowTo = []string{cause}
		return denial, errors.New("tools: " + cause)
	}
	return denial, errors.New("tools: " + cause + " Nothing was submitted. Ask the user to " + remedy)
}

// accountMismatch says that the host calls the login account, and what the user
// does about it; remedy is empty where cause says that too. account comes from
// the host and is shown only if "sshgate add" accepts it.
func accountMismatch(alias string, entry registry.Entry, account string) (cause, remedy string) {
	switch {
	case account == "":
		return "The server doesn't tell its gate which account this is (LOGNAME is empty), so v0.4 can't run writes there. Ask the server's administrator to check its SSH configuration.", ""
	case !usernamePattern.MatchString(account):
		return "The server calls this account by a name that SSHGate can't register. v0.4 can't run writes there: use another account.", ""
	}
	return fmt.Sprintf("The server calls this account %q, but SSHGate has it registered as %q.", account, entry.User),
		fmt.Sprintf("remove %s from servers.json and run \"sshgate add %s %s@%s:%d\". The gate on the server stays as it is. If %q is not a login name on the server, its SSH configuration sets LOGNAME: have that setting removed instead.",
			alias, alias, account, entry.Host, entry.Port, account)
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
