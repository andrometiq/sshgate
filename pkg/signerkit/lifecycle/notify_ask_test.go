package lifecycle

import (
	"testing"

	"github.com/karthikeyan5/sshgate/internal/srcmut"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestNotifierSaysThatTheAgentCanceled(t *testing.T) {
	t.Parallel()
	e, clock, _, _ := engineFixture(t)
	submitDraft(t, e, st.PrincipalA, st.AskDraft(st.ID(1), clock.Wall(), "systemctl reload nginx"))
	readyCard(t, e, 1, true)
	command(t, e, 1, ap.CancelAsk{Token: st.Token(st.ID(1))})
	displays := make(chan StatusDisplay, 4)
	runNotifier(t, e, statusNotifier(displays))
	if got, want := receiveNotify(t, displays), (StatusDisplay{State: ap.CanceledByAgent, Text: "Canceled by the agent that asked."}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
		srcmut.Effect(t, "ask-status-text")
	}
}
