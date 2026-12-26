package backend

import (
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/srcmut"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
)

// TestApproveHasItsOwnRow: a phone cuts the text of a button that shares its
// row, and Approve names the servers.
func TestApproveHasItsOwnRow(t *testing.T) {
	t.Parallel()
	const handle, challenge = "k7m2q3x4c5v6", "0123456789abcdef"
	plan := slcLoadPlan(t, "write")
	plan.ServerCheck = &ap.ServerCheck{Digest: strings.Repeat("a", 64), Targets: []ap.CheckedServer{{Step: 1, Names: []string{"production"}}}}
	salt := slcTestSalt()
	snapshot, err := ar.BuildSnapshot(plan, &salt, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := snapshot.Encode()
	if err != nil {
		t.Fatal(err)
	}
	note := lc.Notification{Snapshot: raw, Assist: slcReadyAssist(), AssistState: ap.AssistReady, Revision: 1,
		Handle: handle, PartsHandle: handle, Challenge: challenge, PartMessageIDs: []int64{1}, MinEffTTL: 60}
	pickup, preparing := note, note
	pickup.PickupSeconds = ap.PickupWindowSeconds
	preparing.Revision, preparing.AssistState, preparing.Assist = 0, ap.AssistPreparing, nil
	approve, deny := "✓ Approve on production v:a:"+handle+":"+challenge, "✗ Deny v:d:"+handle+":"+challenge
	for name, c := range map[string]struct {
		note lc.Notification
		want []string
	}{
		"no pickup": {note, []string{approve, deny}},
		"pickup": {pickup, []string{approve, deny, "Approve · valid 30 s v:a1:" + handle + ":" + challenge,
			"Approve · valid 15 s v:a0:" + handle + ":" + challenge}},
		"preparing": {preparing, []string{deny}},
	} {
		text, keyboard, err := approvalCard(c.note)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, row := range keyboard.InlineKeyboard {
			if len(row) != 1 {
				t.Errorf("%s: a row of %d buttons", name, len(row))
			}
			for _, button := range row {
				got = append(got, button.Text+" "+*button.CallbackData)
			}
		}
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s: buttons\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
		// The surface's own lines come after the server, never before it.
		end := "\n\nSERVER: production"
		if c.note.Assist != nil {
			end += "\nAI advice: serious concern."
		}
		if !strings.HasPrefix(text, "SERVER: production\nRecord: ") || !strings.HasSuffix(text, end) {
			t.Errorf("%s: the card doesn't open and end with the server:\n%s", name, text)
		}
	}
}

// TestLiveShowsAnUnlistedName: the name is what an operator needs to revoke the
// right removal, so "not on your list" takes none of its room.
func TestLiveShowsAnUnlistedName(t *testing.T) {
	t.Parallel()
	for alias, want := range map[string]string{
		"not on your list: old-web":                         "not on your list: old-web",
		"not on your list: old-web-with-a-very-long-name-1": "not on your list: old-web-with-a-very-…",
		"production-with-a-very-long-name":                  "production-with-a-ve…",
	} {
		line := liveItemLine(1, ap.Live{RecordHandle: "abcdefghij234567", Aliases: []string{alias}, State: ap.LiveAwaitingPickup, TimeLeftSeconds: 40, Headline: "SSHGATE_REVOKE"})
		if want := "1. Record abcdefghij234567 · awaiting pickup · 40 s left · " + want + " · SSHGATE_REVOKE"; line != want {
			t.Errorf("%q, want %q", line, want)
		}
	}
}

// TestOwnLinesFitTheReserve: the freeze keeps 250 bytes free on a card for what
// this backend adds. More could make a card that was accepted too large to send.
func TestOwnLinesFitTheReserve(t *testing.T) {
	t.Parallel()
	const handle = "k7m2q3x4c5v6"
	for name, c := range map[string]struct{ text, longest string }{
		"a program's": {"", "for 15–60 s."},
		"an agent's": {ar.AskPickup(ap.R1Header{Coordinator: ap.CoordinatorAgent, PickupSeconds: ap.PickupWindow(ap.CoordinatorAgent), StepTTLs: []int{ap.MaxWriteTTLSeconds}}),
			"within 60 s."},
	} {
		plan := st.Freeze(slcPickupJobDraft(7, st.T0, st.Write("echo a", 15), st.Write("echo b", 60)), st.PrincipalA, st.T0, time.Hour)
		note := planNotification(t, plan)
		note.Handle, note.PartsHandle, note.PickupText = handle, "k7m2q3x4c5v7", c.text
		snapshot, err := ar.DecodeSnapshot(note.Snapshot)
		if err != nil {
			t.Fatal(err)
		}
		bare, err := ar.BuildView(snapshot, ar.Assist{State: note.AssistState, Result: note.Assist})
		if err != nil {
			t.Fatal(err)
		}
		without, err := ar.DecisionCard(bare, handle, len(note.PartMessageIDs))
		if err != nil {
			t.Fatal(err)
		}
		with, _, err := approvalCard(note)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(with, c.longest) {
			t.Fatalf("not the longest lines:\n%s", with)
		}
		if n := len(with) - len(without); n > 250 {
			t.Errorf("%s request: the backend adds %d bytes", name, n)
			srcmut.Effect(t, "own-lines-over-the-reserve")
		} else {
			t.Logf("%s request: the backend adds %d bytes", name, n)
		}
	}
}

// TestEnrollStatusStates: every outcome that the record can have has its text, as
// has none, and only a saved list reads as a success.
func TestEnrollStatusStates(t *testing.T) {
	t.Parallel()
	for state, want := range map[string]string{
		ap.StateEnrollApplied:     "Approval: approved. The server list is saved.",
		ap.StateEnrollListChanged: "Approval: approved, but NOT applied. The list changed: ask again.",
		ap.StateEnrollWriteFailed: "Approval: approved, but the server list is NOT saved. New transfer keys on the card may be: ask again.",
		ap.StateEnrollRestart:     "Approval: approved, but the server list is NOT saved: the signer restarted. New transfer keys on the card may be: ask again.",
		ap.StateEnrollNoOutcome:   "Approval: approved. Not known yet whether the list was saved.",
	} {
		if got, err := approvalStatusText(lc.StatusDisplay{State: state}); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", state, got, err, want)
		}
		for _, label := range []string{lc.LabelClientReported, lc.LabelSignerDerived} {
			if got, err := approvalStatusText(lc.StatusDisplay{State: state, Label: label}); err == nil {
				t.Errorf("%s with the label %q: %q", state, label, got)
			}
		}
	}
	if got, err := approvalStatusText(lc.StatusDisplay{State: "enroll_other"}); err == nil {
		t.Errorf("an unknown outcome reads %q", got)
	}
}

func TestEnrollTapAnswer(t *testing.T) {
	t.Parallel()
	failed := func(reason string) *ap.EnrollOutcome {
		return &ap.EnrollOutcome{State: ap.EnrollFailed, Reason: reason}
	}
	for _, c := range []struct {
		answer   ap.Answer
		decision string
		want     string
	}{
		{ap.Answer{Enrollment: &ap.EnrollOutcome{State: ap.EnrollApplied}}, ap.VoteApprove, "approved"},
		{ap.Answer{Enrollment: failed(ap.EnrollListChanged)}, ap.VoteApprove, "approved, not applied"},
		{ap.Answer{Enrollment: failed(ap.EnrollWriteFailed)}, ap.VoteApprove, "approved, not applied"},
		{ap.Answer{Enrollment: failed(ap.EnrollRestart)}, ap.VoteApprove, "approved, not applied"},
		{ap.Answer{Enrollment: &ap.EnrollOutcome{}}, ap.VoteApprove, "approved, not applied"},
		{ap.Answer{}, ap.VoteApprove, "approved"},
		{ap.Answer{}, ap.VoteDeny, "denied"},
		{ap.Answer{Reason: "already_resolved", Enrollment: failed(ap.EnrollRestart)}, ap.VoteApprove, lc.LegacyTapRefused},
	} {
		if got := approvalVoteAnswer(c.answer, nil, c.decision); got != c.want {
			t.Errorf("%+v, %s: %q, want %q", c.answer, c.decision, got, c.want)
		}
	}
}
