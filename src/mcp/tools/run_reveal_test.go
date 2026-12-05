package tools_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// TestRun_RevealThreadsRevealAndReason pins that RunInput.Reveal=true puts
// BOTH the reveal route and the mandatory reason into the approval plan — and
// forces the SIGNED path even for a read-classified command (a reveal of
// `cat secret.env` would otherwise go direct/unsigned and the gate would never
// see the flag). Reveal is signed-only by construction; the claimed envelope
// is what runs.
func TestRun_RevealThreadsRevealAndReason(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	fx.phased.stdout = "SECRET=hunter2\n"
	// cat classifies as a READ; reveal must still route it through approval.
	const cmd = "cat /etc/secret.env"
	out, err := fx.runner.Run(context.Background(), tools.RunInput{
		Alias:   "h1",
		Command: cmd,
		Reveal:  true,
		Reason:  "need to confirm the DB password value",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	a := fx.approvals
	if len(a.drafts) != 1 {
		t.Fatal("reveal must go through the approval path (no Submit)")
	}
	if steps := a.drafts[0].CommandJob.Steps; len(steps) != 1 || steps[0].Route != approvalplan.RouteSignedReveal {
		t.Fatalf("draft steps = %+v; want one signed_reveal step (reveal is single-command only)", steps)
	}
	if a.drafts[0].Rationale != "need to confirm the DB password value" {
		t.Errorf("plan reason = %q; want the supplied reason", a.drafts[0].Rationale)
	}
	if fp := a.drafts[0].CommandJob.Steps[0].Target.TrustedHostFingerprint; fp != syncFingerprint {
		t.Errorf("plan fingerprint = %q; want registry fingerprint %q", fp, syncFingerprint)
	}
	// The SSH side receives the claimed envelope even though cmd is a read.
	if len(fx.phased.execs) != 1 || fx.phased.execs[0].Wire != a.signatures[0]+" "+cmd {
		t.Errorf("dispatches = %+v; want the claimed reveal envelope", fx.phased.execs)
	}
	if out.Kind != "write" {
		t.Errorf("Kind = %q; want write (reveal forces the signed path)", out.Kind)
	}
	// The output MUST carry Revealed=true so downstream audit surfaces (the
	// live log) can blank the raw secret while still recording that a reveal
	// happened.
	if !out.Revealed {
		t.Errorf("RunOutput.Revealed = false; want true for a reveal command")
	}
}

// TestRun_NormalCommandRevealedFalse pins that an ordinary read leaves
// RunOutput.Revealed=false — the indicator is reveal-only, so the live log
// keeps logging normal output verbatim.
func TestRun_NormalCommandRevealedFalse(t *testing.T) {
	t.Parallel()
	r := newRegistryWith(t, "h1", registry.Entry{Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now()})
	sign := &fakeSign{}
	ssh := &fakeSSH{stdout: []byte("ok\n"), exit: 0}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	out, err := runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "df -h"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.Revealed {
		t.Errorf("RunOutput.Revealed = true for a normal read; want false")
	}
}

// TestRun_RevealRequiresReason pins the MCP-side validation: reveal=true with
// an empty (or whitespace) reason is rejected BEFORE any sign call — a reveal
// must always carry a human justification.
func TestRun_RevealRequiresReason(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	sign, runner := &fakeSign{}, fx.runner
	runner.Sign = sign

	for _, reason := range []string{"", "   ", "\t\n"} {
		out, err := runner.Run(context.Background(), tools.RunInput{
			Alias:   "h1",
			Command: "cat /etc/secret.env",
			Reveal:  true,
			Reason:  reason,
		})
		if err == nil {
			t.Fatalf("reveal with reason %q: expected an error, got nil", reason)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "reason") {
			t.Errorf("reveal with reason %q: error %q should mention the missing reason", reason, err)
		}
		// #26-core: structured Denial → reveal_needs_reason / provide_reason.
		if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictRevealNeedsReason ||
			out.Denial.RequiredAction != tools.ActionProvideReason {
			t.Errorf("reveal with reason %q: out.Denial=%+v; want reveal_needs_reason/provide_reason", reason, out.Denial)
		}
		if sign.signCalled || len(fx.approvals.calls) != 0 {
			t.Errorf("reveal with reason %q: no signer call may be made when validation fails", reason)
		}
	}
}

// TestRun_NoRevealLeavesFlagFalse pins that an ordinary write (no reveal) is
// a signed_write step with a reveal=false envelope, and its plan reason is the
// input's — the common path is unchanged apart from the now-required reason.
func TestRun_NoRevealLeavesFlagFalse(t *testing.T) {
	t.Parallel()
	fx := newSyncFixture(t)
	if _, err := fx.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "rm /tmp/x", Reason: "clean up"}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	a := fx.approvals
	if len(a.drafts) != 1 || len(a.signatures) != 1 {
		t.Fatalf("drafts %d, signatures %d; want 1 each", len(a.drafts), len(a.signatures))
	}
	_, payload, err := sigwire.DecodeSigned(a.signatures[0])
	if a.drafts[0].CommandJob.Steps[0].Route != approvalplan.RouteSignedWrite || err != nil || payload.Reveal {
		t.Errorf("ordinary write route %q, envelope reveal %v; want signed_write, false", a.drafts[0].CommandJob.Steps[0].Route, payload.Reveal)
	}
	if a.drafts[0].Rationale != "clean up" {
		t.Errorf("ordinary write plan reason = %q; want the input's", a.drafts[0].Rationale)
	}
}
