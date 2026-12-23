package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func ceremonyKey(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func ceremonySet(t *testing.T, seq uint64, pubs []ed25519.PublicKey) *keyset.Keyset {
	t.Helper()
	set := &keyset.Keyset{Seq: seq}
	for _, pub := range pubs {
		key, err := keyset.NewKey(keyset.RoleSign, pub)
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, key)
	}
	return set
}

// ceremonyLine stands in for the signer, which signs no key set change before
// R9: the real line for step, signed with keys 1 and 2.
func ceremonyLine(t *testing.T, step approvalplan.Step, at time.Time, edit func(*keyset.UpdatePayload)) string {
	t.Helper()
	change, ok := approvalplan.ParseKeysetChange(step.ExactCommand)
	if !ok {
		t.Fatalf("not a key set step: %q", step.ExactCommand)
	}
	previous, err := ceremonySet(t, change.Seq, change.From).Digest()
	if err != nil {
		t.Fatal(err)
	}
	payload := keyset.UpdatePayload{Host: step.Target.TrustedHostFingerprint, User: step.Target.ResolvedUser, PrevSeq: change.Seq, PrevDigest: previous,
		Seq: change.Seq + 1, TS: at.Unix(), Exp: at.Unix() + int64(step.SignatureTTLSeconds), Nonce: "keyset-nonce-012345678", Keys: ceremonySet(t, 0, change.To).Keys}
	if edit != nil {
		edit(&payload)
	}
	raw, err := keyset.BuildUpdatePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	var signatures []keyset.UpdateSig
	for n := byte(1); n <= 2; n++ {
		key := ceremonyKey(n)
		signatures = append(signatures, keyset.UpdateSig{Kid: sigwire.KeyID(key.Public().(ed25519.PublicKey)), Sig: ed25519.Sign(key, sigwire.KeysetSigningBytes(raw))})
	}
	line, err := keyset.EncodeUpdateLine(raw, signatures)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// ceremonyHosts is a PhasedRunner that plays each host's gate with the gate's
// own parser, verifier and receipt. The host's port names it.
type ceremonyHosts struct {
	t       *testing.T
	clock   *elapsedtest.Fake
	sets    map[int]*keyset.Keyset
	hosts   map[int]approvalplan.RouteSnapshot
	answer  map[int]func(out io.Writer) (int, error) // replaces the gate
	wires   []string
	ports   []int
	left    time.Duration // until the dispatch's context ends
	started time.Time
}

func (h *ceremonyHosts) RunPhasedTo(ctx context.Context, _, user string, port int, wire string, stdin io.Reader, guard func() error, out, errOut io.Writer) (int, error) {
	if guard == nil || guard() != nil {
		h.t.Error("dispatched without a passing guard")
	}
	h.wires, h.ports = append(h.wires, wire), append(h.ports, port)
	if stdin != nil {
		h.t.Error("a key set line streams no stdin")
	}
	if deadline, ok := ctx.Deadline(); ok {
		h.left = deadline.Sub(h.started)
	}
	if answer := h.answer[port]; answer != nil {
		return answer(out)
	}
	update, err := keyset.ParseUpdateLine(wire)
	if err == nil {
		var next *keyset.Keyset
		if next, err = keyset.VerifyUpdate(h.sets[port], update, h.clock.Wall(), []string{h.hosts[port].TrustedHostFingerprint}, user); err == nil {
			h.sets[port] = next
			digest, _ := next.Digest()
			fmt.Fprintf(out, "SSHGATE_KEYSET_OK seq=%d digest=%s\n", next.Seq, digest)
			return 0, nil
		}
	}
	fmt.Fprintf(errOut, "gate: %v\n", err)
	return 65, nil
}

// ceremony is a coordinator on n hosts that hold key 1, a job that adds key 2
// to each, and an approving signer that answers lines.
type ceremony struct {
	runner    *Runner
	approvals *slcFakeApprovals
	hosts     *ceremonyHosts
	lines     []string
	edit      func(step int, p *keyset.UpdatePayload)
	job       *syncJob
}

func newCeremony(t *testing.T, n int) *ceremony {
	t.Helper()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	servers, _, _ := slcNewRegistry(t, t0)
	clock := elapsedtest.NewFake(t0)
	c := &ceremony{approvals: &slcFakeApprovals{}, hosts: &ceremonyHosts{t: t, clock: clock, sets: map[int]*keyset.Keyset{}, hosts: map[int]approvalplan.RouteSnapshot{},
		answer: map[int]func(io.Writer) (int, error){}, started: time.Now()}}
	c.runner = &Runner{Servers: servers, Approvals: c.approvals, Phased: c.hosts, SSH: slcNoopSSH{}, Sign: slcNoopSign{}, Clock: clock,
		SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }}
	from := []ed25519.PublicKey{ceremonyKey(1).Public().(ed25519.PublicKey)}
	change := approvalplan.KeysetChange{Seq: 0, From: from, To: append(slices.Clone(from), ceremonyKey(2).Public().(ed25519.PublicKey))}
	var targets []approvalplan.RouteSnapshot
	for i := range n {
		// Two accounts of one host differ in the user only.
		entry := registry.Entry{Host: "127.0.0.1", Port: 3001 + i, User: fmt.Sprintf("ops%d", i+1), Fingerprint: "SHA256:" + strings.Repeat("C", 43), AddedAt: t0}
		alias := fmt.Sprintf("k%d", i+1)
		if err := servers.Add(alias, entry); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, registry.Snapshot(alias, entry))
		c.hosts.hosts[entry.Port], c.hosts.sets[entry.Port] = targets[i], ceremonySet(t, 0, from)
	}
	job, denial, err := c.runner.newSyncJob("sshgate keyset init: add a signing key", func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildKeysetChange(o, targets, slices.Repeat([]approvalplan.KeysetChange{change}, n))
	})
	if err != nil || denial != nil {
		t.Fatalf("newSyncJob: %v, %v", denial, err)
	}
	c.job = job
	c.approvals.submit = func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
		now := clock.Wall()
		return approvalplan.Summary{RequestID: d.RequestID, Kind: d.Kind, PlanHash: strings.Repeat("a", 64), Coordinator: d.Coordinator, CreatedAt: now,
			RequestExpiresAt: now.Add(5 * time.Minute), ApprovalStatus: approvalplan.ApprovalApproved, DecidedAt: &now, AuthMode: "human"}, nil
	}
	c.approvals.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
		now := clock.Wall()
		for i, step := range job.draft.CommandJob.Steps {
			c.lines = append(c.lines, ceremonyLine(t, step, now, func(p *keyset.UpdatePayload) {
				if c.edit != nil {
					c.edit(i, p)
				}
			}))
		}
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &now, SignedAt: &now, Signatures: c.lines}, nil
	}
	return c
}

func (c *ceremony) statuses(t *testing.T, res syncResult) []approvalplan.StepStatus {
	t.Helper()
	if res.err != nil || res.run == nil || len(c.approvals.reports) != 1 {
		t.Fatalf("result %+v, %d reports", res, len(c.approvals.reports))
	}
	return res.run.Summary.Steps
}

// Every host gets the signer's bytes and nothing else, applies them with the
// gate's own verifier, and the dispatch can't outlive the approval's limit.
func TestKeysetLineSentUnchanged(t *testing.T) {
	t.Parallel()
	c := newCeremony(t, 3)
	got := c.statuses(t, c.job.execute(context.Background()))
	if ok := approvalplan.StepSucceeded; !slices.Equal(got, []approvalplan.StepStatus{ok, ok, ok}) {
		t.Fatalf("MUTATION-EFFECT keyset-line-not-applied\nsteps %v", got)
	}
	if !slices.Equal(c.hosts.wires, c.lines) || !slices.Equal(c.hosts.ports, []int{3001, 3002, 3003}) {
		t.Fatalf("sent %q to %v; want the signer's %q", c.hosts.wires, c.hosts.ports, c.lines)
	}
	for port, set := range c.hosts.sets {
		if set.Seq != 1 || len(set.Keys) != 2 {
			t.Errorf("host %d holds %+v", port, set)
		}
	}
	if limit := 610 * time.Second; c.hosts.left <= 0 || c.hosts.left > limit+30*time.Second || c.hosts.left < limit {
		t.Errorf("the dispatch may run %v; want about %v", c.hosts.left, limit)
	}
}

// One wrong line among several stops the whole set before any dispatch.
func TestKeysetLineForAnotherStepRefused(t *testing.T) {
	t.Parallel()
	pub := ceremonyKey(3).Public().(ed25519.PublicKey)
	for name, edit := range map[string]func(*keyset.UpdatePayload){
		"host":            func(p *keyset.UpdatePayload) { p.Host = "SHA256:" + strings.Repeat("D", 43) },
		"account":         func(p *keyset.UpdatePayload) { p.User = "ops1" },
		"sequence number": func(p *keyset.UpdatePayload) { p.PrevSeq, p.Seq = 1, 2 },
		"previous set":    func(p *keyset.UpdatePayload) { p.PrevDigest = strings.Repeat("ab", 32) },
		"keys": func(p *keyset.UpdatePayload) {
			p.Keys = append(p.Keys, ceremonySet(t, 0, []ed25519.PublicKey{pub}).Keys...)
		},
		"signing time": func(p *keyset.UpdatePayload) { p.TS++ },
		"expiry":       func(p *keyset.UpdatePayload) { p.Exp-- },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCeremony(t, 2)
			c.edit = func(step int, p *keyset.UpdatePayload) {
				if step == 1 {
					edit(p)
				}
			}
			res := c.job.execute(context.Background())
			if len(c.hosts.wires) != 0 || res.run != nil || res.denial == nil || res.denial.VerdictClass != VerdictSignerIncompatible {
				t.Fatalf("result %+v, %d lines sent; want signer_incompatible and none", res, len(c.hosts.wires))
			}
			if rep := c.approvals.reports; len(rep) != 1 || rep[0].Class != approvalplan.ClassFailedNotStarted {
				t.Fatalf("reports %+v", rep)
			}
		})
	}
}

// A host that refuses doesn't stop the others. A lost answer is unconfirmed and
// ends the batch: the hosts after it are not done.
func TestKeysetFailureDoesNotEndBatch(t *testing.T) {
	t.Parallel()
	c := newCeremony(t, 3)
	c.hosts.sets[3001].Seq = 5 // changed since the probe: the gate itself refuses
	c.hosts.sets[3001].Keys = ceremonySet(t, 5, []ed25519.PublicKey{ceremonyKey(1).Public().(ed25519.PublicKey)}).Keys
	c.hosts.answer[3002] = func(io.Writer) (int, error) { return 70, nil }
	res := c.job.execute(context.Background())
	if got := c.statuses(t, res); !slices.Equal(got, []approvalplan.StepStatus{approvalplan.StepFailed, approvalplan.StepFailed, approvalplan.StepSucceeded}) {
		t.Fatalf("steps %v", got)
	}
	if a, b := res.run.Steps[0].Outcome, res.run.Steps[1].Outcome; a.Annotation != jobplan.AnnKeysetRefused || !strings.Contains(a.Message, "sequence number mismatch") || b.Annotation != jobplan.AnnKeysetReplaceFailed {
		t.Fatalf("outcomes %+v and %+v", a, b)
	}

	c = newCeremony(t, 3)
	c.hosts.answer[3002] = func(io.Writer) (int, error) {
		return -1, &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "context canceled"}
	}
	res = c.job.execute(context.Background())
	if got := c.statuses(t, res); !slices.Equal(got, []approvalplan.StepStatus{approvalplan.StepSucceeded, approvalplan.StepIndeterminate, approvalplan.StepNotRun}) ||
		res.run.Steps[1].Result.Annotation != jobplan.AnnKeysetUnconfirmed {
		t.Fatalf("steps %v, %+v", got, res.run.Steps[1].Result)
	}
}

// Neither write tool takes a key set command, in the approved form or as a
// signed line: nothing reaches the signer or a host.
func TestToolsRefuseKeysetCommands(t *testing.T) {
	t.Parallel()
	c := newCeremony(t, 1)
	step := c.job.draft.CommandJob.Steps[0]
	for _, command := range []string{step.ExactCommand, ceremonyLine(t, step, c.hosts.clock.Wall(), nil)} {
		if out, err := c.runner.Run(context.Background(), RunInput{Alias: "k1", Command: command, Reason: "add a key"}); err == nil {
			t.Errorf("run took %q: %+v", command, out)
		}
		if out, err := c.runner.RunBatch(context.Background(), RunBatchInput{Alias: "k1", Commands: []string{command}, Reason: "add a key"}); err == nil {
			t.Errorf("run_batch took %q: %+v", command, out)
		}
	}
	if len(c.approvals.calls) != 0 || len(c.hosts.wires) != 0 {
		t.Fatalf("signer calls %v, sent %q", c.approvals.calls, c.hosts.wires)
	}
}
