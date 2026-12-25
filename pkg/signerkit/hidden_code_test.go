package signerkit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	"github.com/karthikeyan5/sshgate/src/redact"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
)

// The local signer refuses a command whose hidden part could run, before a card
// exists, and tells the agent what to do.
func TestLocalSignerRefusesHiddenCode(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../src/redact/testdata/commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Refused []string
		Shown   []struct{ Command string }
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Refused) == 0 || len(cases.Shown) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	builder := (&Service{daemon: &Daemon{RedactRules: redactrules.Combined()}}).ApprovalSnapshotBuilder()
	for _, cmd := range cases.Refused {
		snapshot, _, err := builder.BuildSnapshot(context.Background(), adapterReviewPlan(cmd))
		var coded *ap.CodeError
		if snapshot != nil || !errors.Is(err, redact.ErrHiddenCode) || !errors.As(err, &coded) || coded.Code != ap.CodeRequestUnrenderable {
			t.Errorf("%q: %v", cmd, err)
		}
		if message := RefusalMessage(ap.CodeRequestUnrenderable, err); !strings.Contains(message, "the display hides bytes ") || len(message) > 512 {
			t.Fatalf("MUTATION-EFFECT hidden-code-unexplained\nthe agent reads %q", message)
		}
	}
	for _, tc := range cases.Shown {
		raw, _, err := builder.BuildSnapshot(context.Background(), adapterReviewPlan(tc.Command))
		if err != nil {
			t.Errorf("%q: %v", tc.Command, err)
			continue
		}
		snapshot, err := approvalreview.DecodeSnapshot(raw)
		if err != nil {
			t.Fatal(err)
		}
		view, err := approvalreview.BuildView(snapshot, approvalreview.Assist{State: ap.AssistPreparing})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvalreview.PackParts(view, "k7m2q3x4c5v6"); err != nil {
			t.Fatal(err)
		}
	}
}
