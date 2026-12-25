package hosted

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/srcmut"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// TestUIV2WordsOfAnAgentsRequest: what the pages say about an agent's request
// before the decision and after it, and that no other request gets these fields.
func TestUIV2WordsOfAnAgentsRequest(t *testing.T) {
	t.Parallel()
	const (
		pickup = "Asked by an agent that sends the command itself.\nIt is signed only when the agent picks it up, within 15 min of your approval, and then runs once, within "
		waits  = "Approved. It will be signed when the agent picks it up (within 15 min)."
		taken  = "Signed and picked up at 12:02:00 UTC. SSHGate doesn't hear whether it ran; the server's audit log does."
		lapsed = "Approved, but the agent didn't pick it up in time. Nothing was signed."
	)
	agent, program := ap.CoordinatorAgent, ap.CoordinatorExecutor
	for name, c := range map[string]struct {
		coordinator     ap.Coordinator
		reach           []string
		pickup, outcome string
		execution       ap.ExecutionStatus
	}{
		"waiting":               {agent, nil, pickup + "60 s.", "", ""},
		"approved":              {agent, []string{"approve"}, pickup + "60 s.", waits, ""},
		"capped":                {agent, []string{"cap"}, pickup + "15 s.", waits, ""},
		"picked up":             {agent, []string{"approve", "2m", "claim"}, pickup + "60 s.", taken, ap.ExecutionPickedUp},
		"picked up and pruned":  {agent, []string{"approve", "2m", "claim", "2m", "shed"}, pickup + "60 s.", taken, ap.ExecutionPickedUp},
		"too late, not swept":   {agent, []string{"approve", "15m"}, pickup + "60 s.", lapsed, ""},
		"never picked up":       {agent, []string{"approve", "15m", "tick"}, pickup + "60 s.", lapsed, ap.ExecutionExpiredUnclaimed},
		"canceled by the agent": {agent, []string{"take back"}, pickup + "60 s.", "Canceled by the agent that asked.", ""},
		"canceled by an admin":  {agent, []string{"admin cancel"}, pickup + "60 s.", "", ""},
		"taken back":            {agent, []string{"approve", "take back"}, pickup + "60 s.", "", ap.ExecutionNotExecutable},
		"program waiting":       {program, nil, "", "", ""},
		"program approved":      {program, []string{"approve"}, "", "", ""},
		"program claimed":       {program, []string{"approve", "claim"}, "", "", ap.ExecutionExecuting},
		"program too late":      {program, []string{"approve", "15m", "tick"}, "", "", ap.ExecutionExpiredUnclaimed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			e, db, clock := approvalEngineFixture(t, false)
			s := lifecycleUI(t, e, db)
			draft := approvalDraft(1)
			draft.Coordinator, draft.MintAtPickup = c.coordinator, true
			if _, err := e.Submit(ctx, "client", "", draft); err != nil {
				t.Fatal(err)
			}
			do := func(cmd ap.Command) {
				t.Helper()
				if _, answer, err := e.mutate(ctx, approvalKey(1), cmd, ap.Inputs{}); err != nil || answer.Code != "" {
					t.Fatalf("%T: %+v, %v", cmd, answer, err)
				}
			}
			do(ap.AssistDone{Unavailable: "test unavailable"})
			flush := func() { do(ap.Flush{Through: readApproval(t, db, 1).Record.Header.OutboxSeq}) }
			hash := readApproval(t, db, 1).Record.Header.PlanHash
			for _, step := range c.reach {
				switch step {
				case "approve":
					approvalVote(t, e, db, "operator", ap.VoteApprove, ap.VoteFlags{})
				case "cap":
					header := readApproval(t, db, 1).Record.Header
					if _, err := e.Vote(ctx, approvalKey(1), ap.CastVote{Operator: "operator", Decision: ap.VoteApprove, Authn: "webauthn", ValidityCap: 15,
						Hosted: &ap.HostedTap{PlanHash: hash, Revision: 1, Digest: header.Assist.Digest, Actions: ap.ActionsAt(1)}}); err != nil {
						t.Fatal(err)
					}
				case "claim":
					flush()
					if a, err := e.Claim(ctx, approvalKey(1), ap.Claim{Token: statetest.Token(statetest.ID(1)), PlanHash: hash}); err != nil || a.Claim != ap.ClaimSignatures {
						t.Fatalf("claim: %+v, %v", a, err)
					}
				case "take back":
					do(ap.CancelAsk{Token: statetest.Token(statetest.ID(1))})
				case "admin cancel":
					do(ap.AdminCancel{Admin: "root", PlanHash: hash})
				case "tick":
					do(ap.Tick{})
				case "shed":
					flush()
					do(ap.ShedRecord{Pressure: true})
				default:
					d, err := time.ParseDuration(step)
					if err != nil {
						t.Fatal(err)
					}
					clock.Advance(d)
				}
			}
			view := listJSON(t, s, "/ui/v2/request/"+readApproval(t, db, 1).RecordHandle)
			for field, want := range map[string]string{"pickup_text": c.pickup, "outcome": c.outcome} {
				raw, there := view[field]
				var got string
				if there {
					if err := json.Unmarshal(raw, &got); err != nil {
						t.Fatal(err)
					}
				}
				if got != want || there != (want != "") {
					t.Errorf("%s: %q, want %q", field, got, want)
					srcmut.Effect(t, "ask-page-"+field)
				}
			}
			var execution uiV2Execution
			if raw, there := view["execution"]; there {
				if err := json.Unmarshal(raw, &execution); err != nil {
					t.Fatal(err)
				}
			}
			if execution.Status != c.execution || c.execution == ap.ExecutionPickedUp && execution.Label != "signer-derived" {
				t.Errorf("execution: %+v, want %q", execution, c.execution)
			}
			if len(c.reach) == 0 {
				rows, _ := pendingPage(t, s, "")
				if len(rows) != 1 || string(rows[0]["pickup_text"]) != string(view["pickup_text"]) {
					t.Errorf("the list: %s", rows)
				}
			}
			if name == "approved" {
				clock.Advance(140 * time.Second)
				var items []ap.Live
				if err := json.Unmarshal(listJSON(t, s, "/ui/live")["live"], &items); err != nil {
					t.Fatal(err)
				}
				if len(items) != 1 || items[0].State != ap.LiveAwaitingPickup || items[0].TimeLeftSeconds != 760 {
					t.Errorf("live: %+v", items)
				}
			}
		})
	}
}
