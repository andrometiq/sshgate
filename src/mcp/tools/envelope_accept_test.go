package tools

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The coordinator dispatches exactly the envelope version and context its own
// draft asks for (GNK-2): v2 with the command's context for a pickup record,
// v1 for a legacy record and for every admin verb.
func TestSyncAcceptsExactlyTheEnvelopeItAskedFor(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	const (
		command = "systemctl restart app"
		update  = "SSHGATE_UPDATE " + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		kid     = "0123456789abcdef"
	)
	asV2 := func(ctx, kid string) func(*sigwire.SigPayload) {
		return func(p *sigwire.SigPayload) { p.V, p.Ctx, p.Kid = 2, ctx, kid }
	}
	v1 := func(*sigwire.SigPayload) {}
	for _, tc := range []struct {
		name    string
		command string
		pickup  bool
		edit    func(*sigwire.SigPayload)
		accept  bool
		mutant  string // the MUTATION-EFFECT marker of a wrong acceptance
	}{
		{"pickup command, v2 exec", command, true, asV2("exec", kid), true, ""},
		{"legacy command, v1", command, false, v1, true, ""},
		{"update, v1", update, true, v1, true, ""},
		{"pickup command, v1", command, true, v1, false, "sync-v1-accepted-for-pickup"},
		{"legacy command, v2", command, false, asV2("exec", kid), false, "sync-v2-accepted-for-legacy"},
		{"update, v2 admin", update, true, asV2("admin", kid), false, "sync-v2-accepted-for-update"},
		{"pickup command, xfer context", command, true, asV2("xfer", kid), false, "sync-wrong-context-accepted"},
		{"pickup command, admin context", command, true, asV2("admin", kid), false, "sync-wrong-context-accepted"},
		{"pickup command, unknown context", command, true, asV2("other", kid), false, "sync-unknown-context-accepted"},
		{"pickup command, short kid", command, true, asV2("exec", "0123"), false, "sync-malformed-kid-accepted"},
		{"pickup command, no kid", command, true, asV2("exec", ""), false, "sync-malformed-kid-accepted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			j, _, phased, _, _ := slcNewSyncCommandJob(t, t0, tc.pickup, []string{command}, func(d *approvalplan.ApprovalDraft) {
				if tc.command == update {
					d.CommandJob.Steps[0].Route, d.CommandJob.Steps[0].ExactCommand = approvalplan.RouteSignedAdmin, update
				}
			})
			step := j.draft.CommandJob.Steps[0]
			payload := sigwire.SigPayload{Cmd: step.ExactCommand, Host: step.Target.TrustedHostFingerprint, TS: t0.Unix(),
				Exp: t0.Unix() + int64(step.SignatureTTLSeconds), Nonce: "envelope-nonce-0123456"}
			tc.edit(&payload)
			if payload.V == 2 {
				payload.User = step.Target.ResolvedUser
			}
			wire, err := sigwire.EncodeSigned(make([]byte, ed25519.SignatureSize), payload)
			if err != nil {
				t.Fatal(err)
			}
			decided := t0
			claim := approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, Signatures: []string{wire}}
			if tc.pickup {
				claim.SignedAt = &decided
			}
			_, wires, ok := j.acceptSignatures(claim)
			if tc.accept {
				if !ok || len(wires) != 1 || wires[0] != wire {
					t.Fatalf("acceptSignatures refused the envelope the draft asks for: %v, %q", ok, wires)
				}
				return
			}
			if ok {
				t.Fatalf("MUTATION-EFFECT %s\nacceptSignatures accepted %+v for %q (pickup %v)", tc.mutant, payload, step.ExactCommand, tc.pickup)
			}
			res := j.dispatch(context.Background(), j.now(), claim)
			if phased.execs != 0 || res.denial == nil || res.denial.VerdictClass != VerdictSignerIncompatible {
				t.Fatalf("dispatch = %+v, %d dispatches; want signer_incompatible and none", res, phased.execs)
			}
		})
	}
}

// An envelope for another account of the same host, or for none, is refused
// before dispatch.
func TestClientRefusesAnotherAccount(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		pickup bool
		user   func(route string) string
		accept bool
	}{
		{"the route's account", true, func(route string) string { return route }, true},
		{"another account", true, func(string) string { return "root" }, false},
		{"other spelling", true, strings.ToUpper, false},
		{"no account", true, func(string) string { return "" }, false},
		{"v1, no account", false, func(string) string { return "" }, true},
		{"v1 with the route's account", false, func(route string) string { return route }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			j, _, phased, _, _ := slcNewSyncCommandJob(t, t0, tc.pickup, []string{"systemctl restart app"}, nil)
			step := j.draft.CommandJob.Steps[0]
			payload := sigwire.SigPayload{Cmd: step.ExactCommand, Host: step.Target.TrustedHostFingerprint, TS: t0.Unix(),
				Exp: t0.Unix() + int64(step.SignatureTTLSeconds), Nonce: "envelope-nonce-0123456", User: tc.user(step.Target.ResolvedUser)}
			decided := t0
			claim := approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided}
			if tc.pickup {
				payload.V, payload.Ctx, payload.Kid = 2, "exec", "0123456789abcdef"
				claim.SignedAt = &decided
			}
			wire, err := sigwire.EncodeSigned(make([]byte, ed25519.SignatureSize), payload)
			if err != nil {
				t.Fatal(err)
			}
			claim.Signatures = []string{wire}
			if _, _, ok := j.acceptSignatures(claim); ok != tc.accept {
				t.Fatalf("acceptSignatures = %v for account %q on a route to %q, want %v", ok, payload.User, step.Target.ResolvedUser, tc.accept)
			}
			if tc.accept {
				return
			}
			res := j.dispatch(context.Background(), j.now(), claim)
			if phased.execs != 0 || res.denial == nil || res.denial.VerdictClass != VerdictSignerIncompatible {
				t.Fatalf("dispatch = %+v, %d dispatches; want signer_incompatible and none", res, phased.execs)
			}
		})
	}
}

// A signed network read refused as a reuse is not retried either.
func TestNetworkReadWithAReusedSignatureIsNotRetried(t *testing.T) {
	for _, line := range []string{"gate: signature already used\n", "gate: signature predates a ledger reset (ledger) at 2026-12-22T10:00:00Z\n"} {
		r, _, ssh := networkRunner(t, false, networkCap(false, false))
		ssh.exit, ssh.stderr = 65, line
		out, err := r.Run(context.Background(), networkInput())
		if err == nil || networkVerdict(out) != VerdictSignatureAlreadyUsed || out.Denial.Retryable || !strings.Contains(err.Error(), "Do not retry") {
			t.Fatalf("%q: %+v, %v; want signature_already_used", line, out, err)
		}
	}
}

// The network-read part of TestV1BadSignatureNamesTheKey.
func TestV1BadSignatureOnANetworkReadNamesTheKey(t *testing.T) {
	r, _, ssh := networkRunner(t, false, networkCap(false, false))
	ssh.exit, ssh.stderr = 65, "gate: signature verification failed\n"
	out, err := r.Run(context.Background(), networkInput())
	if err == nil || networkVerdict(out) != VerdictBadSignature || !strings.Contains(strings.Join(out.Denial.HowTo, " "), jobplan.RepeatedRefusalAdvice) {
		t.Fatalf("%+v, %v; want bad_signature that names the key", out, err)
	}
	if !strings.Contains(err.Error(), "retry once. "+jobplan.RepeatedRefusalAdvice) {
		t.Errorf("error %q", err)
	}
}

// The boot form's advice reaches the denial; every other form's does not.
func TestReusedSignatureDenialCarriesTheBootAdvice(t *testing.T) {
	t.Parallel()
	for stderr, want := range map[string]bool{
		"gate: signature predates a ledger reset (boot) at 2026-12-22T10:00:00Z; wait until the host has been up 30 s, then resubmit\n": true,
		"gate: signature predates a ledger reset (ledger) at 2026-12-22T10:00:00Z\n":                                                    false,
		"gate: signature already used\n": false,
	} {
		d := reusedSignatureDenial(jobplan.SignatureReuseNote(65, stderr))
		if got := strings.Contains(strings.Join(d.HowTo, " "), "wait until the host has been up 30 s"); got != want || d.Retryable {
			t.Errorf("%q: how_to %q, retryable %v; want boot advice %v, not retryable", stderr, d.HowTo, d.Retryable, want)
		}
	}
}
