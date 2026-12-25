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
		c.tell("Every machine and session that reads %s must run v0.4 and use a signer whose lease key it has. Restart them first: the others lose their reads now.", h.name)
		now = c.changeLease(ctx, h, "sshgate servers lease on: reads need a lease", h.entry.ReadOnly, func(gateDir string) string { return writeLeaseKey(gateDir, key, keep) })
	}
	wrong := ""
	switch {
	case now.state != "on":
		wrong = now.state + ": " + now.why
	case key != "" && (!slices.Contains(now.keys, leaseKeyID(key)) || want.Replace && len(now.keys) != 1):
		wrong = "on, but not with the key asked for: " + now.why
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
		return "", false, "its gate is older than v0.4, so update the gate first."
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

// writeLeaseKey is the shell line that writes lease.pub whole: key alone, or
// with the keys that are there. "set -C" makes the new file: it gets its mode
// from the umask, and root follows no link that the account has put there.
func writeLeaseKey(gateDir, key string, keep bool) string {
	file, lines := gateDir+"/lease.pub", "echo "+key
	if keep {
		lines = fmt.Sprintf(`{ %s && sed -n "/%s/d;/^[0-9a-f]\{64\}$/p" %s; }`, lines, key, file)
	}
	return fmt.Sprintf("umask 022; set -C; rm -f %[1]s.new && %[2]s > %[1]s.new && mv -f %[1]s.new %[1]s", file, lines)
}

func (c *enrollRun) leaseOff(ctx context.Context, h *enrollHost) int {
	now := c.askLease(ctx, h)
	change := func(byHand bool) {
		now = c.changeLease(ctx, h, "sshgate servers lease off: reads need no lease", byHand, func(gateDir string) string { return "rm -f " + gateDir + "/lease.pub" })
	}
	if (now.state == "on" || now.state == "damaged") && !h.entry.ReadOnly {
		change(false)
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
func (c *enrollRun) changeLease(ctx context.Context, h *enrollHost, reason string, byHand bool, command func(gateDir string) string) gateLease {
	ending := "the line did not change it"
	if byHand {
		c.tell("Run this line on %s over your own login, as %s or root:\n\n  sh -c '%s'\n\nThen press Enter here.",
			h.name, h.entry.User, command("~"+h.entry.User+"/.sshgate-gate"))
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
		line := command("~/.sshgate-gate")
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
