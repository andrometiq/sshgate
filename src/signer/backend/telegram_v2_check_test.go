package backend

import (
	"strings"
	"testing"
	"time"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
)

// The card of a request that the AI check of a grant stopped says so first and last,
// and the card of a plain grant names the checked one that it would replace.
func TestCardOfTheAICheck(t *testing.T) {
	t.Parallel()
	card := func(d ap.ApprovalDraft, change func(*lc.Notification)) string {
		t.Helper()
		raw, _, err := approvalTestSnapshotter{}.BuildSnapshot(t.Context(), st.Freeze(d, st.PrincipalA, st.T0, time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		n := lc.Notification{Snapshot: raw, Handle: "abcdefghijkl", PartsHandle: "abcdefghijkl", Challenge: "0123456789abcdef", AssistState: ap.AssistUnavailable, Revision: 1}
		change(&n)
		text, _, err := approvalCard(n)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	stopped := card(slcPickupJobDraft(1, st.T0), func(n *lc.Notification) {
		n.Check = &ar.Check{State: ap.GrantCheckVeto, Number: 3, Instructions: "Only restart nginx.", GrantExpiresAt: st.T0.Add(time.Hour)}
	})
	if !strings.HasPrefix(stopped, "STOPPED BY THE AI CHECK. ") || !strings.HasSuffix(stopped, "AI check: veto. Stop 3 of 5.") || !strings.Contains(stopped, "Only restart nginx.") {
		t.Fatalf("MUTATION-EFFECT telegram-card-without-check\n%s", stopped)
	}
	const replaces = "It replaces a grant whose requests an AI checks."
	for _, checked := range []bool{false, true} {
		text := card(slcGrantDraft(2, "web-1", time.Hour, st.T0), func(n *lc.Notification) { n.ReplacesChecked = checked })
		if strings.Contains(text, replaces) != checked {
			t.Fatalf("MUTATION-EFFECT telegram-replacement-not-named\n%s", text)
		}
	}
}
