package approvalreview

import (
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// TestKindWithoutACardIsRefused: nobody is asked to approve a request whose
// payload no card shows.
func TestKindWithoutACardIsRefused(t *testing.T) {
	t.Parallel()
	plan := statetest.Freeze(statetest.EnrollDraft(statetest.ID(1), statetest.T0, true, "web-1"), statetest.PrincipalA, statetest.T0, approvalplan.ValidityMin)
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	if s, err := BuildSnapshot(plan, saltPointer(), testRules); !IsUnrenderable(err) {
		t.Fatalf("snapshot %+v, %v", s, err)
	}
}
