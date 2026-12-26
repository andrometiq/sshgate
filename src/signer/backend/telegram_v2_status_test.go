package backend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// One golden per E49 display state (spec :2211), each with the label the
// lifecycle gives it (lifecycle statusLabel, D1a): approval terminals none,
// execution reports client-reported, the signer's inferences signer-derived.
var approvalStatusGoldens = []struct {
	state, reason, label, text string
}{
	{"approved", "", "", "Approval: approved"},
	{"denied", "", "", "Approval: denied"},
	{"canceled", "", "", "Approval: canceled"},
	{"expired", "", "", "Approval: expired"},
	{"error", "", "", "Approval: error"},
	{"executing", "", lifecycle.LabelClientReported, "client-reported: executing"},
	{"succeeded", "", lifecycle.LabelClientReported, "client-reported: succeeded"},
	{"failed", "", lifecycle.LabelClientReported, "client-reported: failed"},
	{"failed_not_started", "", lifecycle.LabelClientReported, "client-reported: failed_not_started"},
	{"indeterminate", "", lifecycle.LabelClientReported, "client-reported: indeterminate"},
	{"expired_unexecuted", "", lifecycle.LabelClientReported, "client-reported: expired_unexecuted"},
	{"stale_target", "", lifecycle.LabelClientReported, "client-reported: stale_target"},
	{"expired_unclaimed", "", lifecycle.LabelSignerDerived, "signer-derived: approved — not executed: nothing claimed it before its signatures expired"},
	{"not_executable", ap.MintReasonGrantNotLive, lifecycle.LabelSignerDerived, "signer-derived: not_executable: grant_not_live — approved by a standing grant that was revoked, replaced or lost before execution"},
	{"not_executable", ap.MintReasonStaleTransferKey, lifecycle.LabelSignerDerived, "signer-derived: not_executable: stale_transfer_key"},
	{"not_executable", ap.MintReasonReservedVerb, lifecycle.LabelSignerDerived, "signer-derived: not_executable: reserved_verb"},
	{"not_executable", ap.MintReasonClockSkew, lifecycle.LabelSignerDerived, "signer-derived: not_executable: clock_skew"},
	{"not_executable", ap.MintReasonSigningFailed, lifecycle.LabelSignerDerived, "signer-derived: not_executable: signing_failed"},
	{"unreported", "", lifecycle.LabelSignerDerived, "signer-derived: approved and claimed — no execution report arrived; outcome unknown"},
	{ap.StateEnrollApplied, "", "", "Approval: approved. The server list is saved."},
	{ap.StateEnrollListChanged, "", "", "Approval: approved, but NOT applied. The list changed: ask again."},
	{ap.StateEnrollWriteFailed, "", "", "Approval: approved, but the server list is NOT saved. New transfer keys on the card may be: ask again."},
	{ap.StateEnrollRestart, "", "", "Approval: approved, but the server list is NOT saved: the signer restarted. New transfer keys on the card may be: ask again."},
	{ap.StateEnrollNoOutcome, "", "", "Approval: approved. Not known yet whether the list was saved."},
	{ap.StateCanceledListChanged, "", "", "Approval: canceled. The server list changed: ask again."},
}

func TestApprovalStatusTextGoldenPerE49State(t *testing.T) {
	t.Parallel()
	states := map[string]bool{}
	for _, golden := range approvalStatusGoldens {
		states[golden.state] = true
		text, err := approvalStatusText(lifecycle.StatusDisplay{State: golden.state, Reason: golden.reason, Label: golden.label})
		if err != nil || text != golden.text {
			t.Errorf("%s %s: %q, %v; want %q", golden.state, golden.reason, text, err, golden.text)
		}
	}
	if len(states) != 15+6 {
		t.Fatalf("goldens cover %d display states, E49 has 15 and the server list adds 6", len(states))
	}
}

// An execution state is never shown unlabelled, nor a terminal with a label.
func TestApprovalStatusTextRefusesBrokenPairs(t *testing.T) {
	t.Parallel()
	for _, display := range []lifecycle.StatusDisplay{
		{State: "pending"}, {State: "final", Label: lifecycle.LabelClientReported}, {State: "none", Label: lifecycle.LabelSignerDerived},
		{State: "completed", Label: lifecycle.LabelClientReported}, {State: "Succeeded", Label: lifecycle.LabelClientReported},
		{State: "not_executable", Label: lifecycle.LabelSignerDerived},
		{State: "not_executable", Reason: "unknown", Label: lifecycle.LabelSignerDerived},
		{State: "not_executable", Reason: ap.MintReasonWindowClosed, Label: lifecycle.LabelSignerDerived},
		{State: "succeeded", Label: "client-reported "}, {State: "unreported", Label: "Signer-derived"},
		{State: "succeeded", Label: lifecycle.LabelSignerDerived}, {State: "executing", Label: lifecycle.LabelSignerDerived},
		{State: "unreported", Label: lifecycle.LabelClientReported}, {State: "expired_unclaimed", Label: lifecycle.LabelClientReported},
		{State: "not_executable", Reason: ap.MintReasonClockSkew, Label: lifecycle.LabelClientReported},
	} {
		if text, err := approvalStatusText(display); err == nil {
			t.Errorf("%+v rendered %q", display, text)
		}
	}
	for _, golden := range approvalStatusGoldens {
		display := lifecycle.StatusDisplay{State: golden.state, Reason: golden.reason}
		if golden.label == "" {
			display.Label = lifecycle.LabelClientReported
		}
		if text, err := approvalStatusText(display); err == nil {
			t.Errorf("%+v rendered %q", display, text)
		}
	}
}

func TestApprovalEditStatusGoldensReachTheAPI(t *testing.T) {
	t.Parallel()
	backend, api := newApprovalAPI(t)
	var logged bytes.Buffer
	backend.logger = log.New(&logged, "", 0)
	for _, golden := range approvalStatusGoldens {
		before := len(api.snapshot())
		if err := backend.EditStatus(context.Background(), 3, lifecycle.StatusDisplay{State: golden.state, Reason: golden.reason, Label: golden.label}); err != nil {
			t.Fatalf("%s: %v", golden.state, err)
		}
		calls := api.snapshot()[before:]
		if len(calls) != 1 || calls[0].method != "editMessageText" {
			t.Fatalf("%s: %+v", golden.state, calls)
		}
		form := calls[0].form
		if form.Get("text") != golden.text || form.Get("chat_id") != "42" || form.Get("message_id") != "3" || form.Get("reply_markup") != `{"inline_keyboard":[]}` {
			t.Fatalf("%s: %v", golden.state, form)
		}
	}
	if logged.Len() != 0 {
		t.Fatalf("logged a success: %s", logged.String())
	}
	before := len(api.snapshot())
	if err := backend.EditStatus(context.Background(), 3, lifecycle.StatusDisplay{State: "succeeded"}); err == nil {
		t.Fatal("unlabelled execution state accepted")
	}
	if len(api.snapshot()) != before || !strings.Contains(logged.String(), "approval status edit failed") {
		t.Fatalf("refusal: %d calls, log %q", len(api.snapshot())-before, logged.String())
	}
}

// A status edit honors 429 inside the 60 s budget (E50), fails at once when
// retry_after cannot fit it (any size, never converted unbounded), stops at
// once on cancellation (the owner's stop), retries nothing else, and logs a
// failure without the bot token.
func TestApprovalEditStatusRateLimitAndFailures(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"retry", "cancel", "budget", "huge", "server", "transport", "unchanged"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				legacy, api, _ := legacyNotifierFixture(t)
				backend := legacy.backend
				var logged bytes.Buffer
				backend.logger = log.New(&logged, "", 0)
				if err := backend.chatStore.Save(42); err != nil {
					t.Fatal(err)
				}
				retryAfter := map[string]int{"budget": 61, "huge": 1 << 40}[mode]
				if retryAfter == 0 {
					retryAfter = 30
				}
				api.hook = func(r *http.Request, i int) (string, error) {
					switch {
					case i > 1:
					case mode == "server":
						return `{"ok":false,"error_code":500,"description":"server failure"}`, nil
					case mode == "transport":
						return "", &url.Error{Op: "Post", URL: r.URL.String(), Err: errors.New("connection reset")}
					case mode == "unchanged":
						return `{"ok":false,"error_code":400,"description":"Bad Request: message is not modified"}`, nil
					default:
						return fmt.Sprintf(`{"ok":false,"error_code":429,"description":"retry","parameters":{"retry_after":%d}}`, retryAfter), nil
					}
					return fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, i), nil
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				started := time.Now()
				done := make(chan error, 1)
				go func() {
					done <- backend.EditStatus(ctx, 3, lifecycle.StatusDisplay{State: "canceled"})
				}()
				synctest.Wait()
				switch mode {
				case "cancel":
					cancel()
				case "retry":
					time.Sleep(29 * time.Second)
					synctest.Wait()
					if len(api.snapshot()) != 1 || len(done) != 0 {
						t.Fatal("retried or settled before retry_after")
					}
					// The spread wait ends before the budget does.
					time.Sleep(31*time.Second - time.Nanosecond)
				}
				synctest.Wait()
				var err error
				select {
				case err = <-done:
				default:
					t.Fatal("status edit did not settle")
				}
				calls := len(api.snapshot())
				switch mode {
				case "retry":
					if err != nil || calls != 2 {
						t.Fatalf("retry: %v, %d calls, %s", err, calls, time.Since(started))
					}
				case "unchanged":
					if err != nil || calls != 1 {
						t.Fatalf("unchanged: %v, %d calls", err, calls)
					}
				case "cancel":
					if !errors.Is(err, context.Canceled) || calls != 1 || time.Since(started) != 0 {
						t.Fatalf("cancel: %v, %d calls, %s", err, calls, time.Since(started))
					}
				case "budget", "huge":
					if !errors.Is(err, errApprovalSendBudget) || calls != 1 || time.Since(started) != 0 {
						t.Fatalf("%s: %v, %d calls, %s", mode, err, calls, time.Since(started))
					}
				default:
					if err == nil || calls != 1 {
						t.Fatalf("%s: %v, %d calls", mode, err, calls)
					}
				}
				failed := mode != "retry" && mode != "unchanged"
				if strings.Contains(logged.String(), "approval status edit failed") != failed || strings.Contains(logged.String(), approvalTestToken) {
					t.Fatalf("log %q", logged.String())
				}
			})
		})
	}
}
