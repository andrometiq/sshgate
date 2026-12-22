package tools_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// request_grant on the v2 path (spec A13b c6; parity row request_grant_test.go):
// a standing_grant draft bound to the alias's trusted host fingerprint and
// registry entry digest, a required reason, and the grant read from the
// approved Summary. A grant has no claim, report or SSH.

type grantFixture struct {
	runner    *tools.Runner
	approvals *fakeApprovals
	phased    *fakePhased
	servers   *registry.Servers
	clock     *elapsedtest.Fake
}

func newGrantFixture(t *testing.T) *grantFixture {
	t.Helper()
	clock := elapsedtest.NewFake(time.Now())
	servers := newRegistryWith(t, "h", registry.Entry{Host: "1.2.3.4", Port: 22, User: "u", Fingerprint: syncFingerprint, AddedAt: time.Now()})
	approvals := newFakeApprovals(t)
	approvals.clock = clock
	phased := &fakePhased{t: t}
	runner := &tools.Runner{Servers: servers, Approvals: approvals, Phased: phased, Clock: clock,
		SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }}
	return &grantFixture{runner: runner, approvals: approvals, phased: phased, servers: servers, clock: clock}
}

func grantInput() tools.RequestGrantInput {
	return tools.RequestGrantInput{Alias: "h", Scope: "commands", Commands: []string{"systemctl stop app", "tar czf bak.tgz /data"},
		DurationHours: 2, Reason: "source shutdown and backup"}
}

func TestRequestGrant_StandingGrantPayload(t *testing.T) {
	t.Parallel()
	for _, in := range []tools.RequestGrantInput{
		grantInput(),
		{Alias: "h", Scope: "all", DurationHours: 8, Reason: "overnight build target"},
	} {
		t.Run(in.Scope, func(t *testing.T) {
			t.Parallel()
			f := newGrantFixture(t)
			out, err := f.runner.RequestGrant(context.Background(), in)
			if err != nil {
				t.Fatalf("RequestGrant: %v", err)
			}
			d := f.approvals.drafts[0]
			g := d.StandingGrant
			entry, _ := f.servers.Get("h")
			if d.Kind != approvalplan.KindStandingGrant || g == nil || d.Rationale != in.Reason || d.ExecutorClaimTokenHash != "" || d.Coordinator != "" {
				t.Fatalf("draft %+v", d)
			}
			if g.Alias != "h" || string(g.Scope) != in.Scope || !slices.Equal(g.Commands, in.Commands) || g.DurationSeconds != in.DurationHours*3600 ||
				g.TrustedHostFingerprint != syncFingerprint || g.RegistryEntryDigest != registry.Snapshot("h", entry).Digest() {
				t.Errorf("standing grant %+v", g)
			}
			s := f.approvals.summary
			if out.GrantID == "" || out.GrantID != s.RequestID || out.ExpiryUnix != s.DecidedAt.Add(time.Duration(in.DurationHours)*time.Hour).Unix() {
				t.Errorf("out %+v; want the Summary's grant id and decided_at + duration", out)
			}
			if out.RequestID != s.RequestID || out.ApprovalStatus != "approved" || out.Denial != nil || out.Alias != "h" || out.Scope != in.Scope {
				t.Errorf("out %+v", out)
			}
			if n := f.approvals.count("claim") + f.approvals.count("report") + f.phased.count(); n != 0 {
				t.Errorf("%d Claims, Reports or SSH runs; a grant has none", n)
			}
		})
	}
}

// TestRequestGrant_LocalRefusalsBeforeAnySignerCall: every malformed request
// is refused before Submit (no tap is wasted); a missing reason and a
// read-only alias carry their Denial.
func TestRequestGrant_LocalRefusalsBeforeAnySignerCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		edit    func(in *tools.RequestGrantInput)
		setup   func(f *grantFixture)
		text    string
		verdict string
	}{
		{"duration 0", func(in *tools.RequestGrantInput) { in.DurationHours = 0 }, nil, "out of range", ""},
		{"duration 25", func(in *tools.RequestGrantInput) { in.DurationHours = 25 }, nil, "out of range", ""},
		{"duration -1", func(in *tools.RequestGrantInput) { in.DurationHours = -1 }, nil, "out of range", ""},
		{"commands scope without commands", func(in *tools.RequestGrantInput) { in.Commands = nil }, nil, "non-empty commands", ""},
		{"empty command", func(in *tools.RequestGrantInput) { in.Commands = []string{"ls", ""} }, nil, "commands[1] is empty", ""},
		{"all scope with commands", func(in *tools.RequestGrantInput) { in.Scope = "all" }, nil, "must not carry a commands list", ""},
		{"invalid scope", func(in *tools.RequestGrantInput) { in.Scope = "everything" }, nil, "invalid scope", ""},
		{"unknown alias", func(in *tools.RequestGrantInput) { in.Alias = "nope" }, nil, "unknown server alias", ""},
		{"empty alias", func(in *tools.RequestGrantInput) { in.Alias = "" }, nil, "alias is empty", ""},
		{"no reason", func(in *tools.RequestGrantInput) { in.Reason = "" }, nil, "needs a reason", tools.VerdictReasonRequired},
		{"blank reason", func(in *tools.RequestGrantInput) { in.Reason = " " }, nil, "needs a reason", tools.VerdictReasonRequired},
		{"read-only alias", nil, func(f *grantFixture) {
			entry, _ := f.servers.Get("h")
			entry.ReadOnly = true
			if err := f.servers.Remove("h"); err != nil {
				t.Error(err)
			}
			if err := f.servers.Add("h", entry); err != nil {
				t.Error(err)
			}
		}, "read-only", tools.VerdictReadOnlyServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newGrantFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			in := grantInput()
			if tc.edit != nil {
				tc.edit(&in)
			}
			out, err := f.runner.RequestGrant(context.Background(), in)
			if err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v; want %q", err, tc.text)
			}
			if got := verdictOf(out.Denial); got != tc.verdict {
				t.Errorf("Denial %q; want %q", got, tc.verdict)
			}
			if n := len(f.approvals.calls); n != 0 || out.GrantID != "" {
				t.Errorf("%d signer calls, grant %q; want none", n, out.GrantID)
			}
		})
	}
}

// Every write under a grant needs a v2 signature, so a grant for a gate that
// cannot take one would waste the tap.
func TestRequestGrant_OldGateRefusedBeforeSubmit(t *testing.T) {
	t.Parallel()
	for reply, submits := range map[string]int{oldGateReply: 0, newGateReply: 1} {
		f := newGrantFixture(t)
		ssh := &jailSSH{}
		ssh.set(22, jailReply{out: reply})
		f.runner.SSH = ssh
		out, err := f.runner.RequestGrant(context.Background(), grantInput())
		if n := f.approvals.count("submit"); n != submits || ssh.probeCount() != 1 || len(ssh.others) != 0 {
			t.Fatalf("MUTATION-EFFECT old-gate-granted\n%s: %d Submit calls, %d probes, other SSH %q; want %d, 1, none", reply, n, ssh.probeCount(), ssh.others, submits)
		}
		if submits == 0 {
			assertGateUpdateRequired(t, out.Denial, err)
		} else if err != nil || out.GrantID == "" {
			t.Fatalf("grant on a v0.4 gate = %+v, %v", out, err)
		}
	}
}

// TestRequestGrant_Endings: no grant escapes a denial, an expiry, a wait that
// ends while pending, or a signer that refuses the kind; each carries its
// Denial and the agent never holds a grant itself.
func TestRequestGrant_Endings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		setup    func(f *grantFixture)
		sentinel error
		verdict  string
		text     []string
		notText  []string
	}{
		{name: "denied", setup: func(f *grantFixture) { f.approvals.decision = approvalplan.ApprovalDenied },
			sentinel: signpkg.ErrDenied, verdict: tools.VerdictApprovalDenied, text: []string{"was denied"}},
		{name: "expired", setup: func(f *grantFixture) { f.approvals.decision = approvalplan.ApprovalExpired },
			sentinel: signpkg.ErrTimeout, verdict: tools.VerdictApprovalTimeout, text: []string{"expired before anyone approved it"}},
		{name: "pending when the wait ends", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity, f.runner.SyncWaitBudget = approvalplan.ApprovalPending, 24*time.Hour, time.Minute
		}, verdict: tools.VerdictApprovalPending,
			text:    []string{"Standing-grant request", "is still pending until", "the grant goes live", "sshgate.list_grants", "Do not resubmit"},
			notText: []string{"will not execute"}},
		{name: "pending, signer unreachable", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity, f.runner.SyncWaitBudget = approvalplan.ApprovalPending, 24*time.Hour, time.Minute
			f.approvals.fail = func(kind string, n int) error {
				if kind == "wait" || kind == "get" {
					return signpkg.ErrUnreachable
				}
				return nil
			}
		}, verdict: tools.VerdictApprovalPending,
			text: []string{"Standing-grant request", "could not be reached", "the grant goes live"}, notText: []string{"will not execute"}},
		// A13b F2: a call that ends early after Submit landed, with the request
		// not known decided, still says a later tap makes the grant live.
		{name: "context ends during Wait", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity = approvalplan.ApprovalPending, 24*time.Hour
			f.approvals.fail = func(kind string, n int) error {
				if kind == "wait" {
					return context.Canceled
				}
				return nil
			}
		}, sentinel: context.Canceled, verdict: tools.VerdictApprovalPending,
			text:    []string{"Standing-grant request", "may still be pending until", "or may already be decided", "the grant goes live", "sshgate.list_grants", "Do not resubmit"},
			notText: []string{"will not execute", "nothing ran", "No grant is live", "ended before it was decided"}},
		{name: "context ends during the pacing sleep", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity, f.approvals.instantWait = approvalplan.ApprovalPending, 24*time.Hour, true
			f.runner.SyncSleep = func(context.Context, time.Duration) error { return context.Canceled }
		}, sentinel: context.Canceled, verdict: tools.VerdictApprovalPending,
			text:    []string{"Standing-grant request", "may still be pending until", "or may already be decided", "the grant goes live", "sshgate.list_grants"},
			notText: []string{"will not execute", "nothing ran", "No grant is live"}},
		// N3: a call that ends after the validity passed does not call the
		// request pending until a past time.
		{name: "context ends after the validity passed", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity, f.approvals.instantWait = approvalplan.ApprovalPending, 24*time.Hour, true
			f.runner.SyncSleep = func(context.Context, time.Duration) error { f.clock.Advance(25 * time.Hour); return context.Canceled }
		}, sentinel: context.Canceled, verdict: tools.VerdictApprovalPending,
			text:    []string{"Standing-grant request", "was still pending when this call last saw it", "its validity ended at", "may already be decided", "If it was approved in time, the grant is live", "sshgate.list_grants", "Do not resubmit"},
			notText: []string{"may still be pending until", "No grant is live", "the grant goes live"}},
		{name: "signer refuses the Wait", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity = approvalplan.ApprovalPending, 24*time.Hour
			f.approvals.fail = func(kind string, n int) error {
				if kind == "wait" {
					return fakeWireError(approvalplan.CodeInvalidRequest)
				}
				return nil
			}
		}, verdict: tools.VerdictApprovalPending, text: []string{"Standing-grant request", "may still be pending until", "the grant goes live"}},
		{name: "the record is gone at Wait", setup: func(f *grantFixture) {
			f.approvals.decision, f.approvals.validity = approvalplan.ApprovalPending, 24*time.Hour
			f.approvals.fail = func(kind string, n int) error {
				if kind == "wait" {
					return fakeWireError(approvalplan.CodeNotFound)
				}
				return nil
			}
		}, verdict: tools.VerdictSignerUnreachable, text: []string{"refused the wait (not_found)"}, notText: []string{"the grant goes live"}},
		{name: "signer refuses the kind", setup: func(f *grantFixture) {
			f.approvals.fail = func(kind string, n int) error {
				if kind == "submit" {
					return fakeWireError(approvalplan.CodeInvalidRequest)
				}
				return nil
			}
		}, verdict: tools.VerdictSignerIncompatible, text: []string{"refused this standing_grant request (invalid_request)", "A hosted signer serves no transfers or standing grants"}},
		{name: "approved without a grant id", setup: func(f *grantFixture) {
			f.approvals.decision = approvalplan.ApprovalPending
			f.approvals.fail = func(kind string, n int) error {
				if kind == "wait" { // an approval whose Summary names no grant
					now := f.clock.Wall()
					f.approvals.summary.ApprovalStatus, f.approvals.summary.DecidedAt = approvalplan.ApprovalApproved, &now
				}
				return nil
			}
		}, verdict: tools.VerdictSignerIncompatible, text: []string{"named no grant id"}},
		{name: "approved with an expiry but no grant id", setup: func(f *grantFixture) {
			f.approvals.decision = approvalplan.ApprovalPending
			f.approvals.fail = func(kind string, n int) error {
				if kind == "wait" {
					now := f.clock.Wall()
					expires := now.Add(2 * time.Hour)
					f.approvals.summary.ApprovalStatus, f.approvals.summary.DecidedAt, f.approvals.summary.GrantExpiresAt = approvalplan.ApprovalApproved, &now, &expires
				}
				return nil
			}
		}, verdict: tools.VerdictSignerIncompatible, text: []string{"named no grant id"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newGrantFixture(t)
			tc.setup(f)
			out, err := f.runner.RequestGrant(context.Background(), grantInput())
			if err == nil || tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Fatalf("err = %v; want %v", err, tc.sentinel)
			}
			if got := verdictOf(out.Denial); got != tc.verdict || out.GrantID != "" || out.ExpiryUnix != 0 || out.RequestID == "" {
				t.Errorf("out %+v (Denial %q); want Denial %q, no grant", out, got, tc.verdict)
			}
			for _, want := range tc.text {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err %q; want %q", err, want)
				}
			}
			for _, unwanted := range tc.notText {
				if strings.Contains(err.Error(), unwanted) {
					t.Errorf("err %q holds %q", err, unwanted)
				}
			}
			if f.approvals.count("claim") != 0 {
				t.Error("a grant was claimed")
			}
		})
	}
}
