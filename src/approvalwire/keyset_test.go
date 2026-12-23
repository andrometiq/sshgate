package approvalwire_test

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
)

func TestClaimCarriesKeysetLines(t *testing.T) {
	t.Parallel()
	entry := " 93151626bd44c0d8:" + strings.Repeat("Ab-_", 21) + "Qg"
	line := "SSHGATE_KEYSET eyJ2IjoxfQ" + entry
	marshal := func(sig string) error {
		decided := t0
		resp := approvalwire.Response{ApprovalProto: approvalwire.Proto, OK: true,
			Claim: &approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, Signatures: []string{signature, sig}}}
		_, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, resp)
		return err
	}
	for _, good := range []string{line, line + entry} {
		if err := marshal(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for name, bad := range map[string]string{
		"no signature":        "SSHGATE_KEYSET eyJ2IjoxfQ",
		"three signatures":    line + entry + entry,
		"double space":        strings.Replace(line, " 93", "  93", 1),
		"trailing newline":    line + "\n",
		"command appended":    line + " id",
		"spaced envelope":     signature + " id",
		"command, not a line": "SSHGATE_KEYSET seq=0 from=a to=b",
	} {
		if err := marshal(bad); err == nil {
			t.Errorf("%s: accepted %q", name, bad)
		}
	}
}
