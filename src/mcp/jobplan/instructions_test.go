package jobplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// A grant without instructions keeps the bytes, and so the hash, that every
// older signer accepts.
func TestGrantInstructionsInTheDraft(t *testing.T) {
	options, target := draftFixture()
	options.Coordinator, options.ClaimTokenHash = "", ""
	encode := func() string {
		d, err := BuildGrant(options, target, approvalplan.GrantScopeAll, nil, 3600)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(d.StandingGrant)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	plain := `{"alias":"` + target.ServerAlias + `","scope":"all","duration_seconds":3600,"trusted_host_fingerprint":"` + target.TrustedHostFingerprint +
		`","registry_entry_digest":"` + target.Digest() + `","resolved_user":"` + target.ResolvedUser + `"}`
	if got := encode(); got != plain {
		t.Fatalf("MUTATION-EFFECT plain-grant-changed\n%s\nwant %s", got, plain)
	}
	options.Instructions = "Only restart nginx."
	if got, want := encode(), strings.TrimSuffix(plain, "}")+`,"instructions":"Only restart nginx."}`; got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
	target.ResolvedUser = ""
	if _, err := BuildGrant(options, target, approvalplan.GrantScopeAll, nil, 3600); err == nil {
		t.Fatal("instructions without an account were accepted")
	}
}
