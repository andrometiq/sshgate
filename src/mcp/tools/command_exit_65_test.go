package tools

import (
	"context"
	"fmt"
	"testing"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
)

// The gate's own texts are recognised. The other sentinels of exit 65 have
// their own advice, and no retry.
func TestSignatureRefusedKnowsTheGatesTexts(t *testing.T) {
	t.Parallel()
	for _, err := range []error{gate.ErrBadSig, gate.ErrExpired, gate.ErrNotYetValid, gate.ErrValidityTooLong, gate.ErrEmptyCmd,
		gate.ErrHostMismatch, gate.ErrNetUnsupported, gate.ErrContext, gate.ErrBadFormat, fmt.Errorf("%w: unknown field", gate.ErrBadFormat)} {
		if !jobplan.SignatureRefused(65, "", "gate: "+err.Error()+"\n") {
			t.Errorf("%v: not recognised", err)
		}
	}
	for _, err := range []error{gate.ErrReplay, gate.ErrLedgerFloor, gate.ErrUnknownKid, gate.ErrAccountMismatch, gate.ErrOldEnvelope} {
		if jobplan.SignatureRefused(65, "", "gate: "+err.Error()+"\n") {
			t.Errorf("%v: taken for a refusal that one retry can change", err)
		}
	}
}

// The command of an approved network read has its own exit 65 too.
func TestNetworkReadThatExits65ItselfIsNotRetried(t *testing.T) {
	for name, stderr := range map[string]string{
		"silent":         "",
		"own text":       "curl: bad data\n",
		"two lines":      "waiting\ngate: signature expired\n",
		"another's line": "gate: closed for the day\n",
	} {
		t.Run(name, func(t *testing.T) {
			r, _, ssh := networkRunner(t, false, networkCap(false, false))
			ssh.exit, ssh.stderr = 65, stderr
			out, err := r.Run(context.Background(), networkInput())
			if err != nil || out.Denial != nil || out.ExitCode != 65 {
				t.Logf("%+v, %v; want the command's own result", out, err)
				t.Error("MUTATION-EFFECT own-exit-65-network")
			}
		})
	}
}
