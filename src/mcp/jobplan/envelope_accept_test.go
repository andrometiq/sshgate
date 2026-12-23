package jobplan

import (
	"errors"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Each leg must be the envelope the draft asks for (GNK-2): v2 with the xfer
// context for a pickup record, v1 for a legacy one.
func TestTransferLegsAcceptExactlyTheEnvelopeAskedFor(t *testing.T) {
	t.Parallel()
	r := newTransferRig(t, defaultRig())
	const kid = "0123456789abcdef"
	for _, tc := range []struct {
		name          string
		pickup        bool
		v             int
		ctx, kid      string
		field, mutant string // "" when the leg is accepted
	}{
		{"pickup, v2 xfer", true, 2, "xfer", kid, "", ""},
		{"legacy, v1", false, 0, "", "", "", ""},
		{"pickup, v1", true, 0, "", "", "v", "transfer-v1-accepted-for-pickup"},
		{"legacy, v2", false, 2, "xfer", kid, "v", "transfer-v2-accepted-for-legacy"},
		{"pickup, exec context", true, 2, "exec", kid, "ctx", "transfer-wrong-context-accepted"},
		{"pickup, admin context", true, 2, "admin", kid, "ctx", "transfer-wrong-context-accepted"},
		{"pickup, unknown context", true, 2, "other", kid, "envelope", "transfer-unknown-context-accepted"},
		{"pickup, malformed kid", true, 2, "xfer", "0123456789ABCDEF", "envelope", "transfer-malformed-kid-accepted"},
	} {
		for i, leg := range []string{"send", "recv"} {
			t.Run(tc.name+"/"+leg, func(t *testing.T) {
				d := r.draft
				d.MintAtPickup = tc.pickup
				spec := r.spec(t)
				for j := range spec.payloads {
					p := &spec.payloads[j]
					switch {
					case j == i:
						p.V, p.Ctx, p.Kid = tc.v, tc.ctx, tc.kid
						if p.V == 0 {
							p.User = ""
						}
					case !tc.pickup:
						p.V, p.Ctx, p.Kid, p.User = 0, "", "", ""
					}
				}
				// Only the gate checks the signature itself.
				var sigs []string
				for _, p := range spec.payloads {
					wire, err := sigwire.EncodeSigned(make([]byte, 64), p)
					if err != nil {
						t.Fatal(err)
					}
					sigs = append(sigs, wire)
				}
				legs, err := VerifyTransferLegs(d, r.decidedAt, sigs)
				if tc.field == "" {
					if err != nil || legs.sendWire != sigs[0] || legs.recvWire != sigs[1] {
						t.Fatalf("legs %+v, %v; want them accepted", legs, err)
					}
					return
				}
				if err == nil {
					t.Fatalf("MUTATION-EFFECT %s\naccepted %+v (pickup %v)", tc.mutant, spec.payloads[i], tc.pickup)
				}
				var mismatch *LegMismatch
				if !errors.As(err, &mismatch) || mismatch.Field != leg+"."+tc.field || legs != (TransferLegs{}) {
					t.Fatalf("error %v, legs %+v; want a mismatch of %s.%s", err, legs, leg, tc.field)
				}
			})
		}
	}
}

// Each leg must name its own endpoint's account. The accounts differ, so a pair
// with the two swapped is refused too.
func TestClientRefusesAnotherAccount(t *testing.T) {
	t.Parallel()
	r := newTransferRig(t, defaultRig())
	d := r.draft
	transfer := *d.Transfer
	transfer.Source.Target.ResolvedUser, transfer.Destination.Target.ResolvedUser = "sender", "receiver"
	d.Transfer = &transfer
	for _, tc := range []struct {
		name       string
		send, recv string
		field      string // "" when the legs are accepted
	}{
		{"own accounts", "sender", "receiver", ""},
		{"swapped", "receiver", "sender", "send.user"},
		{"send for another account", "root", "receiver", "send.user"},
		{"recv for the sender's account", "sender", "sender", "recv.user"},
		{"send without an account", "", "receiver", "send.envelope"},
		{"recv without an account", "sender", "", "recv.envelope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := r.spec(t)
			spec.payloads[0].User, spec.payloads[1].User = tc.send, tc.recv
			var sigs []string
			for _, p := range spec.payloads {
				wire, err := sigwire.EncodeSigned(make([]byte, 64), p)
				if err != nil {
					t.Fatal(err)
				}
				sigs = append(sigs, wire)
			}
			legs, err := VerifyTransferLegs(d, r.decidedAt, sigs)
			if tc.field == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var mismatch *LegMismatch
			if !errors.As(err, &mismatch) || mismatch.Field != tc.field || legs != (TransferLegs{}) {
				t.Fatalf("error %v, legs %+v; want a mismatch of %s", err, legs, tc.field)
			}
		})
	}
}

// sigwire and approvalplan each state the rule for an account name: no approved
// route may have one that an envelope cannot carry.
func TestRouteUserFitsTheEnvelope(t *testing.T) {
	t.Parallel()
	if sigwire.MaxUserLen != approvalplan.MaxUserBytes {
		t.Fatalf("sigwire allows %d bytes, approvalplan %d", sigwire.MaxUserLen, approvalplan.MaxUserBytes)
	}
	_, route := draftFixture()
	names := []string{"", strings.Repeat("a", sigwire.MaxUserLen), strings.Repeat("a", sigwire.MaxUserLen+1)}
	for b := range 256 {
		names = append(names, "a"+string([]byte{byte(b)}))
	}
	for _, name := range names {
		route.ResolvedUser = name
		if inRoute := approvalplan.ValidateRouteSnapshot(route) == nil; inRoute != sigwire.ValidUser(name) {
			t.Errorf("user %q: route %v, envelope %v", name, inRoute, sigwire.ValidUser(name))
		}
	}
}
