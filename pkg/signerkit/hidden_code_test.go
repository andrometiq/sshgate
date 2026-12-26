package signerkit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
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

// The answer on the socket names the command, not only the code.
func TestLocalAnswerNamesHiddenCode(t *testing.T) {
	t.Parallel()
	h := newApprovalDispatchHarness(t, true)
	h.service.daemon.RedactRules = redactrules.Combined()
	draft := approvalDispatchDraft(st.ID(2), ap.CoordinatorExecutor, st.T0, st.Write(`APP_TOKEN="$(reboot)" true`, 60))
	frame := h.socket(t, approvalRequestFrame(t, aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: draft}), nil)
	response := approvalResponse(t, aw.KindSubmit, frame, ap.CodeRequestUnrenderable)
	if !strings.Contains(response.Error.Message, "steps[0].exact_command") {
		t.Fatalf("the agent reads %q", response.Error.Message)
	}
}

// The wire takes the longest refusal: the end of the longest command, in the
// last place of a grant.
func TestLongestHiddenCodeAnswerFits(t *testing.T) {
	t.Parallel()
	err := &redact.HiddenCodeError{Start: 4090, End: 4096, Field: "exact_allowed_commands[31]"}
	message := RefusalMessage(ap.CodeRequestUnrenderable, err)
	if _, err := aw.MarshalLocalResponse(aw.KindSubmit, aw.ErrorResponse(ap.CodeRequestUnrenderable, message)); err != nil || !strings.Contains(message, "bytes 4090 to 4096 of exact_allowed_commands[31] ") {
		t.Fatalf("%d bytes: %q: %v", len(message), message, err)
	}
}
