package jobplan

import (
	"errors"
	"testing"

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
					case !tc.pickup:
						p.V, p.Ctx, p.Kid = 0, "", ""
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
