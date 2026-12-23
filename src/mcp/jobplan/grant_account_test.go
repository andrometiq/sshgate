package jobplan

import (
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

func TestBuildGrantNamesTheAccount(t *testing.T) {
	t.Parallel()
	options, target := draftFixture()
	options.Coordinator, options.ClaimTokenHash = "", ""
	d, err := BuildGrant(options, target, approvalplan.GrantScopeAll, nil, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.StandingGrant.ResolvedUser; got == "" || got != target.ResolvedUser {
		t.Fatalf("the grant names %q, want %q", got, target.ResolvedUser)
	}
}
