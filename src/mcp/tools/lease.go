package tools

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// This file is the work of `sshgate servers lease on | off`, and what `sshgate
// servers check` says about the read lease. Both are for the person at the
// terminal: no MCP tool may reach LeaseCommand (TestNoToolSubmitsEnroll).

// gateLease is what a gate says about its lease.
type gateLease struct {
	state   string // off, on, damaged or unknown; or "not changed", if nothing ran that could change it
	why     string
	old     bool // the gate is from before the lease
	keys    []string
	account string
}

func (c *enrollRun) askLease(ctx context.Context, h *enrollHost) gateLease {
	stdout, exit, err := askGate(ctx, c.Runner.Phased, h.entry, keyset.StatusVerb, capability.MaxWireLineBytes)
	var status struct {
		Account string
		Lease   struct {
			State string
			Keys  []string
		}
	}
	switch {
	case err != nil:
		return gateLease{state: "unknown", why: unreachableText(err)}
	case exit == 77:
		return gateLease{state: "off", old: true}
	case exit != 0, json.Unmarshal(stdout, &status) != nil, !slices.Contains([]string{"", "off", "on", "damaged"}, status.Lease.State):
		return gateLease{state: "unknown", why: fmt.Sprintf("its gate gave no usable answer (exit %d)", exit)}
	}
	return gateLease{state: cmp.Or(status.Lease.State, "off"), old: status.Lease.State == "", keys: status.Lease.Keys, account: status.Account}
}

// leaseWord says whether h's reads need a lease, and whether that is as it
// should be. If they do, one read brings the time of the last revoke to h.
func (c *enrollRun) leaseWord(ctx context.Context, h *enrollHost) (word string, fine bool) {
	if state := c.askLease(ctx, h).state; state != "on" {
		return state, state == "off"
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
		return leaseCause(phased)
	case err != nil:
		return unreachableText(err)
	}
	return fmt.Sprintf("exit %d", exit)
}

// leaseCause is why there was no lease, without the advice for an agent.
func leaseCause(refused *sshpkg.PhasedError) string {
	return strings.TrimSuffix(strings.TrimPrefix(refused.Detail, sshpkg.NoReadLease), " "+sshpkg.ReadLeaseAdvice)
}

// LeaseSwitch is what `sshgate servers lease` is to do. Add and Replace say what
// becomes of the lease keys that the server has already.
type LeaseSwitch struct{ On, Add, Replace bool }

// LeaseCommand makes the reads of one server need a lease from this signer, or
// need none, and returns the exit code.
func LeaseCommand(ctx context.Context, ceremony ServersCeremony, alias string, want LeaseSwitch) int {
	c := newEnrollRun(ceremony)
	entry, ok := c.Runner.Servers.Get(alias)
	switch h := newEnrollHost(alias, entry); {
	case !ok, !usernamePattern.MatchString(entry.User): // the account goes into a line to paste
		c.tell("Nothing was changed: %.40q is not in %s, or its account there can't be used.", alias, c.Runner.Servers.Path())
		return 1
	case want.On:
		return c.leaseOn(ctx, h, want)
	default:
		return c.leaseOff(ctx, h)
	}
}

func (c *enrollRun) leaseOn(ctx context.Context, h *enrollHost, want LeaseSwitch) int {
	now := c.askLease(ctx, h)
	key, keep, why := c.leaseToWrite(ctx, h, now, want)
	if why != "" {
		c.tell("Nothing was changed on %s: %s", h.name, why)
		return 1
	}
	if key != "" {
		accepts := "this one"
		if keep {
			accepts += ", and those it accepts already"
		}
		c.tell("From now on %s answers reads only from machines that run SSHGate v0.4 and use a signer that it accepts: %s. Restart SSHGate on them first. All others lose their reads.", h.name, accepts)
		now = c.changeLease(ctx, h, "sshgate servers lease on: reads need a lease", h.entry.ReadOnly, writeLeaseKey(key, keep, now.state == "off" && !want.Replace))
	}
	wrong := ""
	switch {
	case now.state != "on":
		wrong = now.state + ": " + now.why
	case key != "" && (!slices.Contains(now.keys, leaseKeyID(key)) || want.Replace && len(now.keys) != 1):
		if wrong = "on, but not with the key asked for: " + now.why; !want.Add && !want.Replace {
			wrong = "another signer's key got there meanwhile, so nothing was written. To accept both signers, use --add. To accept only this one, use --replace"
		}
	default:
		if why := c.leasedRead(ctx, h); why != "" {
			wrong = "on, but a read fails: " + why
		}
	}
	if wrong == "" {
		c.tell("Reads on %s need a lease now, and one just worked.", h.name)
		return 0
	}
	c.tell("Read lease of %s: %s", h.name, wrong)
	if now.state == "on" || now.state == "damaged" {
		c.tell("To turn it off again: sshgate servers lease off %s", h.name)
	} else if now.state == "unknown" { // the line may have run
		c.tell("It may be on now. To look: sshgate servers check %[1]s\nTo turn it off: sshgate servers lease off %[1]s", h.name)
	}
	return 1
}

func leaseKeyID(key string) string {
	public, _ := hex.DecodeString(key)
	return sigwire.KeyID(public)
}

// leaseToWrite returns the signer's lease key if h is to get it, "" if h has it
// already, or why h can't have it. keep says that h's other keys stay.
func (c *enrollRun) leaseToWrite(ctx context.Context, h *enrollHost, now gateLease, want LeaseSwitch) (key string, keep bool, why string) {
	switch {
	case h.cause != "":
		return "", false, h.cause
	case now.state == "unknown":
		return "", false, now.why
	case now.old:
		if h.entry.ReadOnly {
			return "", false, "its gate is older than v0.4. SSHGate can't update the gate of a read-only server: docs/read-lease.md says how to do it by hand"
		}
		return "", false, "its gate is older than v0.4: update it first (sshgate.update_gate)"
	case now.account != h.entry.User:
		cause, remedy := accountMismatch(h.name, h.entry, now.account)
		return "", false, strings.TrimSuffix(cause+" To fix this, "+remedy, " To fix this, ")
	}
	holder, _, _ := ed25519.GenerateKey(nil) // crypto/rand never fails
	answer, err := c.Lease(ctx, h.entry.User, h.entry.Fingerprint, hex.EncodeToString(holder))
	if wire := (*approvalwire.WireError)(nil); errors.As(err, &wire) && strings.HasPrefix(wire.Message, approvalplan.RefusalNotEnrolled+": ") {
		return "", false, "it is not on the signer's list. Enroll it first: sshgate servers enroll " + h.name
	}
	if refused := (*sshpkg.PhasedError)(nil); err != nil && errors.As(sshpkg.LeaseError(err), &refused) {
		return "", false, "the signer gives no lease for it: " + leaseCause(refused)
	}
	has := slices.Contains(now.keys, leaseKeyID(answer.Key))
	switch {
	case now.state == "off" || want.Replace && !(has && len(now.keys) == 1):
		return answer.Key, false, ""
	case now.state == "damaged":
		return "", false, "its lease.pub is damaged, so it refuses all unsigned reads. To write a new one with only this signer's key, use --replace"
	case has:
		return "", false, ""
	case !want.Add:
		return "", false, "its reads need a lease from another signer. To accept both signers, use --add. To accept only this one, use --replace"
	case len(now.keys) >= keyset.MaxKeys:
		return "", false, fmt.Sprintf("it has %d lease keys, and no more fit. To accept only this signer, use --replace", len(now.keys))
	}
	return answer.Key, true, ""
}

const leaseFile = "~/.sshgate-gate/lease.pub"

// writeLeaseKey is the shell line that writes lease.pub whole: key alone, or
// with the keys that are there. If fresh, it fails over a file that has come
// meanwhile. "set -C" makes the new file: it gets its mode from the umask.
func writeLeaseKey(key string, keep, fresh bool) string {
	lines, only := "echo "+key, ""
	if fresh {
		only = "test ! -e " + leaseFile + " && "
	}
	if keep {
		lines = fmt.Sprintf(`{ %s && sed -n "/%s/d;/^[0-9a-f]\{64\}$/p" %s; }`, lines, key, leaseFile)
	}
	return fmt.Sprintf("umask 022; set -C; %[3]srm -f %[1]s.new && %[2]s > %[1]s.new && mv -fT %[1]s.new %[1]s", leaseFile, lines, only)
}

func (c *enrollRun) leaseOff(ctx context.Context, h *enrollHost) int {
	now := c.askLease(ctx, h)
	change := func(byHand bool) {
		now = c.changeLease(ctx, h, "sshgate servers lease off: reads need no lease", byHand, "rm -f "+leaseFile)
	}
	if (now.state == "on" || now.state == "damaged") && !h.entry.ReadOnly {
		if change(false); ctx.Err() != nil {
			c.tell("Read lease of %[1]s: %[2]s: %[3]s\nTo look: sshgate servers check %[1]s", h.name, now.state, now.why)
			return 1
		}
	}
	if now.state != "off" {
		if now.why != "" {
			c.tell("Read lease of %s: %s: %s", h.name, now.state, now.why)
		}
		change(true)
	}
	if now.state != "off" {
		c.tell("Read lease of %s: %s: %s", h.name, now.state, now.why)
		return 1
	}
	c.tell("Reads on %s need no lease.", h.name)
	return 0
}

// changeLease runs command on h after one approval, or lets the person paste it
// and waits for Enter. Then it asks h again: only that answer shows what is so.
func (c *enrollRun) changeLease(ctx context.Context, h *enrollHost, reason string, byHand bool, line string) gateLease {
	ending := "the line did not change it"
	if byHand {
		// Never as root: the account owns the folder and could have put links there.
		login := ""
		if h.entry.User != "root" {
			login = fmt.Sprintf(" If you log in as root, first run: su -s /bin/sh %s", h.entry.User)
		}
		c.tell("Run this line on %s over your own login, as %s.%s\n\n  sh -c '%s'\n\nThen press Enter here.", h.name, h.entry.User, login, line)
		entered := make(chan struct{})
		go func() {
			defer close(entered)
			_, _ = bufio.NewReader(c.In).ReadString('\n')
		}()
		select {
		case <-entered:
		case <-ctx.Done():
			return gateLease{state: "not changed", why: "this command was stopped. If you did run the line, look with: sshgate servers check " + h.name}
		}
	} else {
		job, _, err := c.Runner.newSyncJob(reason, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
			return jobplan.BuildRun(o, registry.Snapshot(h.alias, h.entry), line, false)
		})
		if err != nil {
			return gateLease{state: "not changed", why: "no approval was asked for: " + capability.BoundError(err.Error())}
		}
		c.tell("Asking for approval to run this on %s:\n\n  %s\n\nApprove it only if the card shows the same line. Waiting...", h.name, line)
		res := job.execute(ctx)
		if res.run == nil {
			return gateLease{state: "not changed", why: "the approval did not go through: " + keysetApprovalEnding(res)}
		}
		ending = cmp.Or(keysetStepEnding(res.run, 0), fmt.Sprintf("the command failed: %.300q", res.run.Steps[0].Result.Stderr))
	}
	now := c.askLease(ctx, h)
	now.why = cmp.Or(now.why, ending)
	return now
}
