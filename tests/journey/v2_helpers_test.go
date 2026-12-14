//go:build journey

package journey

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	tg "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/tests/journey/faketg"
)

func TestV2JourneyHelpers(t *testing.T) {
	t.Run("parseCardRequestID_and_Expires", func(t *testing.T) {
		text := strings.Join([]string{
			"Record: abcd1234efgh5678",
			"Review the 1 numbered part(s) above before deciding; Approve covers every displayed command.",
			"Request: a2_0123456789abcdef · Card: card01234567",
			"Plan hash: deadbeef",
			"Requester: local-uid:1000",
			"Submitted: 2026-10-15T12:00:00Z",
			"Expires: 2026-10-15T12:05:00Z",
		}, "\n")
		if got := parseCardRequestID(text); got != "a2_0123456789abcdef" {
			t.Fatalf("parseCardRequestID = %q; want a2_0123456789abcdef", got)
		}
		exp, ok := parseCardExpires(text)
		if !ok || !exp.Equal(time.Date(2026, 10, 15, 12, 5, 0, 0, time.UTC)) {
			t.Fatalf("parseCardExpires = (%v, %v); want 2026-10-15T12:05:00Z", exp, ok)
		}
	})

	t.Run("cards_parses_v2_revision1_and_skips_revision0", func(t *testing.T) {
		t0 := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
		rev0Markup, _ := json.Marshal(tg.NewInlineKeyboardMarkup(
			tg.NewInlineKeyboardRow(tg.NewInlineKeyboardButtonData("✗ Deny", "v:d:h1:c0")),
		))
		rev1Markup, _ := json.Marshal(tg.NewInlineKeyboardMarkup(
			tg.NewInlineKeyboardRow(
				tg.NewInlineKeyboardButtonData("✓ Approve all displayed commands", "v:a:h1:c1"),
				tg.NewInlineKeyboardButtonData("✗ Deny", "v:d:h1:c1"),
			),
		))
		rev1Text := "Request: a2_req_one · Card: h1\nExpires: 2026-10-15T12:05:00Z"
		msg0, _ := json.Marshal(tg.Message{MessageID: 42, Text: "Request: a2_req_one · Card: h1\nPreparing..."})
		msg1, _ := json.Marshal(tg.Message{MessageID: 42, Text: rev1Text})

		events := []faketg.Event{
			{Sequence: 1, Time: t0, Method: "sendMessage", Fields: map[string]string{"reply_markup": string(rev0Markup)}, Result: msg0},
			{Sequence: 2, Time: t0.Add(time.Second), Method: "editMessageText", Fields: map[string]string{"reply_markup": string(rev1Markup), "text": rev1Text}, Result: msg1},
		}
		got := cards(events)
		if len(got) != 1 {
			t.Fatalf("cards = %d; want 1", len(got))
		}
		c := got[42]
		if c.requestID != "a2_req_one" || c.approveData != "v:a:h1:c1" || c.denyData != "v:d:h1:c1" || !c.at.Equal(t0.Add(time.Second)) || !c.fromEdit {
			t.Fatalf("parsed card = %+v", c)
		}
	})

	t.Run("hasCardConfirmedRow", func(t *testing.T) {
		rows := []map[string]any{
			{"request_id": "a2_send", "approval": map[string]any{"request_id": "a2_send", "transition": "card_outcome{sent}"}},
			{"request_id": "a2_edit", "approval": map[string]any{"request_id": "a2_edit", "transition": "card_outcome{sent}"}},
			{"request_id": "a2_edit", "approval": map[string]any{"request_id": "a2_edit", "transition": "card_confirmed"}},
		}
		if !hasCardConfirmedRow(rows, 0, "a2_send", false) || hasCardConfirmedRow(rows, 0, "a2_send", true) {
			t.Fatal("fromEdit=false confirmation mismatch")
		}
		if !hasCardConfirmedRow(rows, 0, "a2_edit", true) || hasCardConfirmedRow(rows, 3, "a2_edit", true) {
			t.Fatal("fromEdit=true confirmation mismatch")
		}
	})

	t.Run("checkV2DecisionRows_concurrent_and_invariants", func(t *testing.T) {
		rows := []map[string]any{
			{"request_id": "a2_old", "approval": map[string]any{"request_id": "a2_old", "kind": "command_job", "transition": "decision", "decision": "denied"}},
			// Concurrent requests after index 1: a2_app (approved + minted) and a2_exp (expired, no mint) + replay noise.
			{"request_id": "a2_app", "approval": map[string]any{"request_id": "a2_app", "kind": "command_job", "transition": "submitted"}},
			// Wire-level refusal during a signer restart carries wire verb kind; must not fail record-kind check.
			{"request_id": "a2_app", "approval": map[string]any{"request_id": "a2_app", "kind": "approval_get_v2", "transition": "refused{lifecycle_unavailable}"}},
			{"request_id": "a2_exp", "approval": map[string]any{"request_id": "a2_exp", "kind": "command_job", "transition": "decision{timeout}", "decision": "expired"}},
			{"request_id": "a2_app", "approval": map[string]any{"request_id": "a2_app", "kind": "command_job", "transition": "decision", "decision": "approved", "decided_by": "telegram:424242"}},
			{"request_id": "a2_app", "approval": map[string]any{"request_id": "a2_app", "kind": "command_job", "transition": "decision", "decision": "approved", "replay": true}},
			{"request_id": "a2_app", "approval": map[string]any{"request_id": "a2_app", "kind": "command_job", "transition": "mint{signatures}"}},
		}
		if done, err := checkV2DecisionRows(rows, 1, "a2_app", "command_job", "approved"); err != nil || !done {
			t.Fatalf("approved check = (%v, %v); want (true, nil)", done, err)
		}
		if done, err := checkV2DecisionRows(rows, 1, "a2_exp", "command_job", "expired"); err != nil || !done {
			t.Fatalf("expired check = (%v, %v); want (true, nil)", done, err)
		}
		// Grant-decided approval must fail human check.
		grantRows := []map[string]any{
			{"request_id": "a2_g", "approval": map[string]any{"request_id": "a2_g", "kind": "command_job", "transition": "decision", "decision": "approved", "decided_by": "grant:g1"}},
			{"request_id": "a2_g", "approval": map[string]any{"request_id": "a2_g", "kind": "command_job", "transition": "mint{signatures}"}},
		}
		if _, err := checkV2DecisionRows(grantRows, 0, "a2_g", "command_job", "approved"); err == nil {
			t.Fatal("grant decided_by was accepted as human approval")
		}
		// Spurious mint on denied request must fail.
		badDenied := []map[string]any{
			{"request_id": "a2_d", "approval": map[string]any{"request_id": "a2_d", "kind": "transfer", "transition": "decision", "decision": "denied"}},
			{"request_id": "a2_d", "approval": map[string]any{"request_id": "a2_d", "kind": "transfer", "transition": "mint{signatures}"}},
		}
		if _, err := checkV2DecisionRows(badDenied, 0, "a2_d", "transfer", "denied"); err == nil {
			t.Fatal("spurious mint on denied transfer was accepted")
		}
		// Genuine wrong record kind and forged wire-verb decision rows must still fail.
		wrongKind := []map[string]any{
			{"request_id": "a2_wk", "approval": map[string]any{"request_id": "a2_wk", "kind": "transfer", "transition": "decision", "decision": "denied"}},
		}
		if _, err := checkV2DecisionRows(wrongKind, 0, "a2_wk", "command_job", "denied"); err == nil {
			t.Fatal("wrong record kind was accepted")
		}
		forgedWire := []map[string]any{
			{"request_id": "a2_fw", "approval": map[string]any{"request_id": "a2_fw", "kind": "approval_get_v2", "transition": "decision", "decision": "denied"}},
		}
		if _, err := checkV2DecisionRows(forgedWire, 0, "a2_fw", "command_job", "denied"); err == nil {
			t.Fatal("forged wire-verb decision row was accepted")
		}
	})
}
