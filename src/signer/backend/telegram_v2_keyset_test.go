package backend

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
)

func planNotification(t *testing.T, plan ap.ApprovalPlanV1) lc.Notification {
	t.Helper()
	salt := slcTestSalt()
	snap, err := ar.BuildSnapshot(plan, &salt, redactrules.Combined())
	if err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	if raw, err = snap.Encode(); err != nil {
		t.Fatal(err)
	}
	n := lc.Notification{
		Snapshot: raw, AssistState: ap.AssistUnavailable, Revision: 1,
		Handle: "k7m2q3x4c5v6", PartsHandle: "k7m2q3x4c5v6", Challenge: "0123456789abcdef", PartMessageIDs: []int64{1},
	}
	if plan.MintAtPickup && plan.Kind.ExecutionApplicable() {
		n.PickupSeconds = ap.PickupWindowSeconds
	}
	return n
}

func TestV1CardNamesTheAccountGap(t *testing.T) {
	t.Parallel()
	const line = "Not bound to one account: the signature is valid for every account of this server that trusts this signer."
	for _, c := range []struct {
		plan   string
		pickup bool
		want   bool
	}{
		{"write", false, true}, {"reveal", false, true}, {"update", false, true}, {"transfer", false, true},
		{"write", true, false}, {"reveal", true, false}, {"transfer", true, false},
		{"update", true, true}, {"revoke", false, true}, {"revoke", true, true},
		{"grant-all", false, false},
	} {
		plan := slcLoadPlan(t, c.plan)
		plan.MintAtPickup = c.pickup
		n := planNotification(t, plan)
		card, _, err := approvalCard(n)
		if err != nil {
			t.Fatal(err)
		}
		view, err := approvalView(n)
		if err != nil {
			t.Fatal(err)
		}
		parts, err := ar.PackParts(view, n.Handle)
		if err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"card": card, "part 1": parts[0]} {
			if n := strings.Count(text, line); (n == 1) != c.want || n > 1 {
				t.Errorf("%s, pickup=%v: the %s carries the account line %d times, want it: %v\n%s", c.plan, c.pickup, name, n, c.want, text)
			}
			if strings.Contains(text, "picks it up") != c.pickup {
				t.Errorf("%s, pickup=%v: wrong pickup line on the %s", c.plan, c.pickup, name)
			}
		}
	}
}

// TestKeysetCardOnTelegram checks what the backend adds around the shared
// review: the button names the change and both full keys are on the card.
func TestKeysetCardOnTelegram(t *testing.T) {
	t.Parallel()
	const (
		a = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
		b = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="
	)
	step := st.StepSpec{Route: ap.RouteSignedAdmin, Command: "SSHGATE_KEYSET seq=0 from=" + a + " to=" + a + "," + b, TTL: 300, Alias: "web-1"}
	draft := slcPickupJobDraft(3, st.T0, step)
	draft.Coordinator, draft.CommandJob.StopPolicy, draft.CommandJob.MaxOutputBytes = ap.CoordinatorInProcessSync, ap.StopNever, 0
	plan := st.Freeze(draft, st.PrincipalA, st.T0, time.Hour)
	card, keyboard, err := approvalCard(planNotification(t, plan))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(card, ar.LineNoAccount) {
		t.Errorf("a key set step is bound to its account, but the card says it is not:\n%s", card)
	}
	for _, want := range []string{
		"⚠️ SIGNING KEY CHANGE — approving this makes 1 server(s) ACCEPT a new signing key. Only approve a rotation you started.\nADD key: " + b + "\n",
		"After this they accept signatures by: " + a + " and " + b + "\n",
		"is then valid for 300 s.",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("the card lacks %q:\n%s", want, card)
		}
	}
	for _, row := range keyboard.InlineKeyboard {
		if row[0].Text != ar.DenyLabel && !strings.HasSuffix(row[0].Text, " (SIGNING KEY CHANGE)") {
			t.Errorf("button %q does not name the change", row[0].Text)
		}
	}
}
