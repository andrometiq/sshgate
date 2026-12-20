//go:build journey

package journey

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	tool "github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// installExecutor enables lingering for sgop, restarts user@<uid> so the user
// manager inherits the sshgatesigner group added by installSigner, runs the
// documented scripts/install-executor.sh installer as sgop, and waits for the
// executor service and socket to come up.
func (r *journeyRig) installExecutor(t *testing.T) {
	t.Helper()
	uid := strings.TrimSpace(r.exec(t, "controller", "id", "-u", "sgop"))
	if uid == "" {
		t.Fatal("empty sgop uid")
	}
	r.exec(t, "controller", "loginctl", "enable-linger", "sgop")
	r.exec(t, "controller", "systemctl", "restart", "user@"+uid+".service")
	r.wait(t, "controller", "systemctl", "is-active", "user@"+uid+".service")
	r.wait(t, "controller", "test", "-S", "/run/user/"+uid+"/bus")

	// Ensure every fresh login shell (including r.mcp) exports XDG_RUNTIME_DIR
	// pointing at the user manager's runtime directory.
	r.exec(t, "controller", "bash", "-ec", fmt.Sprintf(`
if ! grep -q '^export XDG_RUNTIME_DIR=' /home/sgop/.bash_profile; then
    printf 'export XDG_RUNTIME_DIR="/run/user/%s"\n' >> /home/sgop/.bash_profile
fi
chown sgop:sgop /home/sgop/.bash_profile
`, uid))

	r.operator(t, fmt.Sprintf(`export XDG_RUNTIME_DIR="/run/user/%s"
export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/%s/bus"
~/src/SSHGate/scripts/install-executor.sh
systemctl --user is-active sshgate-executor.service`, uid, uid))
	r.wait(t, "controller", "test", "-S", "/run/user/"+uid+"/sshgate/executor.sock")
}

func journeyResultText(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func awaitJourneyFinal(t *testing.T, client *journeyMCP, evidence *journeyEvidence, requestID string, timeout time.Duration) tool.AwaitApprovalItem {
	t.Helper()
	var item tool.AwaitApprovalItem
	pollJourney(t, "await_approvals final "+requestID, timeout, func() bool {
		var out tool.AwaitApprovalsOutput
		finishCall(t, evidence, startCall(client, "await_approvals", map[string]any{
			"request_ids":     []string{requestID},
			"timeout_seconds": 5,
		}), &out, false)
		if len(out.Items) != 1 {
			t.Fatalf("await_approvals returned %d items, want 1", len(out.Items))
		}
		item = out.Items[0]
		return item.ExecutionStatus == string(ap.JobFinal)
	})
	return item
}

type journeyAsyncLate struct {
	requestID   string
	card        journeyCard
	auditBefore int
	counter     string
	marker      string
	cmd         string
}

func prepareJourneyAsync(t *testing.T, r *journeyRig, evidence *journeyEvidence) (*journeyMCP, bool) {
	r.installExecutor(t)
	client := r.mcp(t)

	var st tool.StatusOutput
	if res := client.call(t, "status", map[string]any{}, &st); res.IsError || st.ExecutorSocket == nil || !st.ExecutorSocket.Configured || !st.ExecutorSocket.Reachable {
		t.Fatalf("executor status not reachable after install-executor.sh: %+v", st.ExecutorSocket)
	}

	if !t.Run("async_reveal_refusal", func(t *testing.T) {
		before := cards(r.events(t))
		marker := "/home/user/async-reveal-must-not-exist"
		cmd := "touch " + marker
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{"write_classified", cmd},
			{"read_classified", "cat /home/user/health.conf"},
		} {
			call := finishCall(t, evidence, startCall(client, "run", map[string]any{
				"alias":   "web1",
				"command": tc.cmd,
				"reason":  "journey OQ2 async reveal refusal test",
				"async":   true,
				"reveal":  true,
			}), nil, true)
			text := strings.ToLower(journeyResultText(call.result))
			if !strings.Contains(text, "reveal") || !strings.Contains(text, "synchronously") {
				t.Fatalf("async+reveal (%s) refusal text = %q; want reveal + synchronous advice", tc.name, text)
			}
		}
		r.absent(t, "target-a", marker)
		r.auditCount(t, "target-a", cmd, "", 0)
		if jobs := strings.TrimSpace(r.operator(t, `find ~/.config/sshgate/executor -maxdepth 1 -type f ! -name '.*' ! -name lock 2>/dev/null || true`)); jobs != "" {
			t.Fatalf("async+reveal created executor jobs: %s", jobs)
		}
		if len(cards(r.events(t))) != len(before) {
			t.Fatal("async+reveal created an approval card")
		}

		// Verify run_batch schema omits reveal and rejects an unexpected reveal argument.
		listCtx, listCancel := context.WithTimeout(context.Background(), 15*time.Second)
		listed, err := client.session.ListTools(listCtx, &mcp.ListToolsParams{})
		listCancel()
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		foundBatch := false
		for _, tl := range listed.Tools {
			if tl.Name != "run_batch" {
				continue
			}
			foundBatch = true
			rawSchema, _ := json.Marshal(tl.InputSchema)
			if strings.Contains(string(rawSchema), `"reveal"`) {
				t.Fatalf("run_batch input schema unexpectedly exposes reveal: %s", rawSchema)
			}
		}
		if !foundBatch {
			t.Fatal("run_batch missing from tools/list")
		}

		batchMarker := "/home/user/batch-reveal-must-not-exist"
		batchCmd := "touch " + batchMarker
		done := startCall(client, "run_batch", map[string]any{
			"alias":    "web1",
			"commands": []string{batchCmd},
			"reason":   "journey batch reveal rejection test",
			"async":    true,
			"reveal":   true,
		})
		res := <-done
		switch {
		case res.err != nil:
			lowerErr := strings.ToLower(res.err.Error())
			if !strings.Contains(lowerErr, "reveal") && !strings.Contains(lowerErr, "additional") && !strings.Contains(lowerErr, "invalid") {
				t.Fatalf("run_batch with reveal returned unexpected transport error: %v", res.err)
			}
		case res.result != nil && res.result.IsError:
			lowerText := strings.ToLower(journeyResultText(res.result))
			if !strings.Contains(lowerText, "reveal") && !strings.Contains(lowerText, "additional") && !strings.Contains(lowerText, "invalid") {
				t.Fatalf("run_batch with reveal returned unexpected tool error: %q", lowerText)
			}
		default:
			t.Fatalf("run_batch with unexpected reveal field succeeded: %+v", res.result)
		}
		r.absent(t, "target-a", batchMarker)
		r.auditCount(t, "target-a", batchCmd, "", 0)
		if jobs := strings.TrimSpace(r.operator(t, `find ~/.config/sshgate/executor -maxdepth 1 -type f ! -name '.*' ! -name lock 2>/dev/null || true`)); jobs != "" {
			t.Fatalf("run_batch with reveal created executor jobs: %s", jobs)
		}
		if len(cards(r.events(t))) != len(before) {
			t.Fatal("run_batch with reveal created an approval card")
		}
	}) {
		return nil, false
	}

	if !t.Run("async_signer_restart_durable", func(t *testing.T) {
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		before := cards(r.events(t))
		auditBefore := len(r.audit(t, "controller"))
		counter := "/home/user/async-restart-counter"
		marker := "/home/user/async-restart-marker"
		cmd := fmt.Sprintf("printf '1\\n' >> %s; printf 'restarted-async\\n' > %s; printf 'async-restarted\\n'", counter, marker)

		var sub tool.RunOutput
		finishCall(t, evidence, startCall(client, "run", map[string]any{
			"alias":   "web1",
			"command": cmd,
			"reason":  "journey durable async restart test",
			"async":   true,
		}), &sub, false)
		if !sub.Async || sub.RequestID == "" {
			t.Fatalf("async submit = %+v; want async request_id", sub)
		}
		card := r.nextCard(t, before)
		if card.requestID != sub.RequestID {
			t.Fatalf("card request_id %q != async submit request_id %q", card.requestID, sub.RequestID)
		}
		r.waitCardConfirmed(t, auditBefore, card)
		r.absent(t, "target-a", marker)

		seqBeforeRestart := r.lastEventSeq(t)
		r.exec(t, "controller", "systemctl", "restart", "sshgate-signer-telegram")
		r.wait(t, "controller", "systemctl", "is-active", "sshgate-signer-telegram")
		r.waitSignerPolledAfter(t, seqBeforeRestart)
		r.absent(t, "target-a", marker)

		// Approve the ORIGINAL card after signer restart; executor runs the same job once.
		r.tap(t, card, "approve", false)
		item := awaitJourneyFinal(t, client, evidence, sub.RequestID, 60*time.Second)
		if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 1 ||
			item.Results[0].ExitCode == nil || *item.Results[0].ExitCode != 0 ||
			item.Results[0].Stdout != "async-restarted\n" || item.Results[0].Stderr != "" ||
			!slices.Equal(item.ExecutedOrdinals, []int{1}) {
			t.Fatalf("async restart item = %+v; want succeeded exit 0 async-restarted", item)
		}
		if r.exec(t, "target-a", "cat", marker) != "restarted-async\n" {
			t.Fatal("async restart marker bytes differ")
		}
		if r.exec(t, "target-a", "cat", counter) != "1\n" {
			t.Fatal("async restart counter != 1 line")
		}
		r.v2Decision(t, auditBefore, card, "command_job", "approved")
		r.auditCount(t, "target-a", cmd, "signed", 1)
		r.cardEdit(t, card, "client-reported: succeeded")
		if len(cards(r.events(t))) != len(before)+1 {
			t.Fatal("async restart created a duplicate approval card")
		}
	}) {
		return nil, false
	}

	return client, true
}

func startJourneyAsyncLate(t *testing.T, r *journeyRig, client *journeyMCP, evidence *journeyEvidence) *journeyAsyncLate {
	t.Helper()
	r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
	before := cards(r.events(t))
	auditBefore := len(r.audit(t, "controller"))
	counter := "/home/user/async-late-counter"
	marker := "/home/user/async-late"
	cmd := fmt.Sprintf("printf 'once\\n' >> %s; printf 'late-payload\\n' > %s; printf 'async-late-out\\n'; printf 'async-late-err\\n' >&2", counter, marker)

	submitStart := time.Now()
	var sub tool.RunOutput
	finishCall(t, evidence, startCall(client, "run", map[string]any{
		"alias":   "web1",
		"command": cmd,
		"reason":  "journey async late approval beyond 300s test",
		"async":   true,
	}), &sub, false)
	if !sub.Async || sub.RequestID == "" {
		t.Fatalf("async late submit = %+v; want async request_id", sub)
	}
	if time.Since(submitStart) > 30*time.Second {
		t.Fatalf("async submit took %s; want prompt return before tap", time.Since(submitStart))
	}
	card := r.nextCard(t, before)
	if card.requestID != sub.RequestID {
		t.Fatalf("card request_id %q != submit request_id %q", card.requestID, sub.RequestID)
	}
	r.absent(t, "target-a", marker)
	r.absent(t, "target-a", counter)
	return &journeyAsyncLate{
		requestID:   sub.RequestID,
		card:        card,
		auditBefore: auditBefore,
		counter:     counter,
		marker:      marker,
		cmd:         cmd,
	}
}

func finishJourneyAsyncLate(t *testing.T, r *journeyRig, client *journeyMCP, evidence *journeyEvidence, pending *journeyAsyncLate) {
	// Keep pending beyond 300 seconds (the sync window cap) while proving
	// nothing executes before approval. Because testJourneyWindow ran while
	// this request aged, this completes immediately once >=305s have elapsed.
	pollJourneyEvery(t, "305 seconds after async card delivery", 320*time.Second, 3*time.Second, func() bool {
		r.absent(t, "target-a", pending.marker)
		r.absent(t, "target-a", pending.counter)
		return time.Since(pending.card.at) >= 305*time.Second
	})

	r.tap(t, pending.card, "approve", false)
	item := awaitJourneyFinal(t, client, evidence, pending.requestID, 60*time.Second)
	if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 1 ||
		item.Results[0].ExitCode == nil || *item.Results[0].ExitCode != 0 ||
		item.Results[0].Stdout != "async-late-out\n" || item.Results[0].Stderr != "async-late-err\n" ||
		!slices.Equal(item.ExecutedOrdinals, []int{1}) {
		t.Fatalf("async late item = %+v; want succeeded with exact stdout/stderr", item)
	}
	if r.exec(t, "target-a", "cat", pending.marker) != "late-payload\n" {
		t.Fatal("async late target bytes differ")
	}
	if r.exec(t, "target-a", "cat", pending.counter) != "once\n" {
		t.Fatal("async late counter != 1 line")
	}

	// Restart MCP process and collect again: result bytes must be identical
	// and execution counter must remain exactly one line.
	client.close(t)
	client = r.mcp(t)
	again := awaitJourneyFinal(t, client, evidence, pending.requestID, 30*time.Second)
	if again.Class != item.Class || len(again.Results) != 1 ||
		again.Results[0].ExitCode == nil || *again.Results[0].ExitCode != 0 ||
		again.Results[0].Stdout != item.Results[0].Stdout ||
		again.Results[0].Stderr != item.Results[0].Stderr ||
		!slices.Equal(again.ExecutedOrdinals, item.ExecutedOrdinals) {
		t.Fatalf("await after MCP restart differed:\nfirst=%+v\nagain=%+v", item, again)
	}
	if r.exec(t, "target-a", "cat", pending.counter) != "once\n" {
		t.Fatal("MCP restart caused re-execution")
	}

	r.v2Decision(t, pending.auditBefore, pending.card, "command_job", "approved")
	r.auditCount(t, "target-a", pending.cmd, "signed", 1)
	// Final card identifies the client-reported execution outcome (E49, C5b).
	r.cardEdit(t, pending.card, "client-reported: succeeded")
}
