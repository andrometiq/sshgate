//go:build journey

package journey

import (
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	tool "github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// testJourneyExtendedE2E exercises critical MCP features end-to-end against the
// already-booted systemd + sshd + gate + executor rig so CI covers standing
// grants, live gate redaction + sync reveal, list_pending_approvals + async
// run_batch, and revoke_server without an extra rig boot.
func testJourneyExtendedE2E(t *testing.T, r *journeyRig, client *journeyMCP, evidence *journeyEvidence) {
	t.Run("standing_grant_lifecycle", func(t *testing.T) {
		const grantCmd = "printf 'grant-ok\\n' > /home/user/grant-marker; printf 'grant-ok\\n'"
		r.absent(t, "target-a", "/home/user/grant-marker")

		// 1. Request a commands-scoped standing grant and approve via Telegram.
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		beforeGrant := cards(r.events(t))
		grantDone := startCall(client, "request_grant", map[string]any{
			"alias":          "web1",
			"scope":          "commands",
			"commands":       []string{grantCmd},
			"duration_hours": 1,
			"reason":         "journey standing grant E2E test",
		})
		grantCard := r.nextCard(t, beforeGrant)
		r.tap(t, grantCard, "approve", false)
		var grantOut tool.RequestGrantOutput
		finishCall(t, evidence, grantDone, &grantOut, false)
		if grantOut.Alias != "web1" || grantOut.Scope != "commands" || grantOut.GrantID == "" || grantOut.Denial != nil {
			t.Fatalf("request_grant output: %+v", grantOut)
		}

		// 2. list_grants shows the active grant.
		var listed tool.ListGrantsOutput
		if res := client.call(t, "list_grants", map[string]any{"alias": "web1"}, &listed); res.IsError {
			t.Fatal("list_grants returned tool error")
		}
		if len(listed.Grants) != 1 || listed.Grants[0].Alias != "web1" || listed.Grants[0].GrantID != grantOut.GrantID {
			t.Fatalf("list_grants = %+v; want grant %s on web1", listed.Grants, grantOut.GrantID)
		}

		// 3. Running the granted command auto-signs with ZERO new Telegram cards.
		cardsBeforeAuto := len(cards(r.events(t)))
		var autoOut tool.RunOutput
		finishCall(t, evidence, startCall(client, "run", writeArgs(grantCmd, "journey grant auto-sign run")), &autoOut, false)
		if !autoOut.Approved || !strings.HasPrefix(autoOut.AuthMode, "grant:") || autoOut.ExitCode != 0 || autoOut.Stdout != "grant-ok\n" || autoOut.Denial != nil {
			t.Fatalf("grant auto-signed run: %+v", autoOut)
		}
		if len(cards(r.events(t))) != cardsBeforeAuto {
			t.Fatalf("grant auto-signed run unexpectedly sent a Telegram card (%d -> %d)", cardsBeforeAuto, len(cards(r.events(t))))
		}
		if r.exec(t, "target-a", "cat", "/home/user/grant-marker") != "grant-ok\n" {
			t.Fatal("grant marker bytes differ")
		}

		// 4. revoke_grant removes the grant; list_grants is empty; next write prompts Telegram.
		var revOut tool.RevokeGrantOutput
		if res := client.call(t, "revoke_grant", map[string]any{"alias": "web1"}, &revOut); res.IsError || !revOut.Revoked {
			t.Fatalf("revoke_grant = %+v (isErr=%v)", revOut, res.IsError)
		}
		var afterRev tool.ListGrantsOutput
		if res := client.call(t, "list_grants", map[string]any{"alias": "web1"}, &afterRev); res.IsError || len(afterRev.Grants) != 0 {
			t.Fatalf("list_grants after revoke = %+v (isErr=%v)", afterRev.Grants, res.IsError)
		}
		r.telegramAdmin(t, "/policy", `{"policy":"deny"}`)
		beforePostRev := cards(r.events(t))
		var deniedOut tool.RunOutput
		finishCall(t, evidence, startCall(client, "run", writeArgs(grantCmd, "journey post-revoke prompt check")), &deniedOut, true)
		assertDenial(t, deniedOut, "approval_denied")
		_ = r.nextCard(t, beforePostRev)
	})

	t.Run("redaction_and_sync_reveal", func(t *testing.T) {
		// Low-entropy synthetic value matching SSHGate's sensitive-assignment
		// redactor rule without triggering static secret scanners.
		const synthVal = "hunter2journey"
		r.exec(t, "target-a", "runuser", "-u", "user", "--", "sh", "-c",
			"printf 'PASSWORD="+synthVal+"\\n' > /home/user/journey-secret.env")

		// 1. Normal read MUST redact the synthetic secret via the real deployed gate.
		var normalOut tool.RunOutput
		res := client.call(t, "run", runArgs("cat /home/user/journey-secret.env"), &normalOut)
		if res.IsError || normalOut.ExitCode != 0 || normalOut.Revealed || normalOut.Denial != nil {
			t.Fatalf("normal secret read failed: %+v", normalOut)
		}
		if strings.Contains(normalOut.Stdout, synthVal) || !strings.Contains(normalOut.Stdout, redact.MarkerPrefix) {
			t.Fatalf("gate failed to redact normal read stdout=%q", normalOut.Stdout)
		}

		// 2. Approved sync run(reveal:true) returns the exact unredacted bytes.
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		beforeReveal := cards(r.events(t))
		revealDone := startCall(client, "run", map[string]any{
			"alias":   "web1",
			"command": "cat /home/user/journey-secret.env",
			"reveal":  true,
			"reason":  "journey sync reveal E2E test",
		})
		revealCard := r.nextCard(t, beforeReveal)
		r.tap(t, revealCard, "approve", false)
		var revealOut tool.RunOutput
		finishCall(t, evidence, revealDone, &revealOut, false)
		if revealOut.ExitCode != 0 || !revealOut.Approved || !revealOut.Revealed || revealOut.Denial != nil {
			t.Fatalf("sync reveal output: %+v", revealOut)
		}
		if !strings.Contains(revealOut.Stdout, synthVal) {
			t.Fatalf("sync reveal missing secret stdout=%q", revealOut.Stdout)
		}
	})

	t.Run("async_batch_and_list_pending_approvals", func(t *testing.T) {
		r.absent(t, "target-a", "/home/user/async-batch-1")
		r.absent(t, "target-a", "/home/user/async-batch-2")
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		beforeBatch := cards(r.events(t))

		var sub tool.RunBatchOutput
		finishCall(t, evidence, startCall(client, "run_batch", map[string]any{
			"alias": "web1",
			"commands": []string{
				"printf 'b1\\n' > /home/user/async-batch-1; printf 'b1\\n'",
				"printf 'b2\\n' > /home/user/async-batch-2; printf 'b2\\n'",
			},
			"async":  true,
			"reason": "journey async run_batch + list_pending_approvals E2E test",
		}), &sub, false)
		if !sub.Async || sub.RequestID == "" || sub.ExecutionStatus != string(ap.JobAcknowledged) || sub.Denial != nil {
			t.Fatalf("async run_batch submit: %+v", sub)
		}
		batchCard := r.nextCard(t, beforeBatch)

		// Verify list_pending_approvals reports the pending async batch.
		var pending tool.ListPendingApprovalsOutput
		if res := client.call(t, "list_pending_approvals", map[string]any{}, &pending); res.IsError {
			t.Fatal("list_pending_approvals returned tool error")
		}
		found := false
		for _, it := range pending.Items {
			if it.RequestID == sub.RequestID && it.ApprovalStatus == "pending" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("list_pending_approvals missing pending %s: %+v", sub.RequestID, pending.Items)
		}

		// Approve and verify executor completes both steps.
		r.tap(t, batchCard, "approve", false)
		item := awaitJourneyFinal(t, client, evidence, sub.RequestID, 45*time.Second)
		if item.Class != string(ap.ClassSucceeded) || len(item.Results) != 2 ||
			!slices.Equal(item.ExecutedOrdinals, []int{1, 2}) ||
			item.Results[0].ExitCode == nil || *item.Results[0].ExitCode != 0 || item.Results[0].Stdout != "b1\n" || item.Results[0].Stderr != "" ||
			item.Results[1].ExitCode == nil || *item.Results[1].ExitCode != 0 || item.Results[1].Stdout != "b2\n" || item.Results[1].Stderr != "" {
			t.Fatalf("async batch final item: %+v", item)
		}
		if r.exec(t, "target-a", "cat", "/home/user/async-batch-1") != "b1\n" || r.exec(t, "target-a", "cat", "/home/user/async-batch-2") != "b2\n" {
			t.Fatal("async batch markers differ")
		}
	})

	t.Run("revoke_server", func(t *testing.T) {
		// Snapshot target-b's gate audit log before revoke_server deletes ~/.sshgate-gate.
		r.audit(t, "target-b")
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		beforeRev := cards(r.events(t))
		revDone := startCall(client, "revoke_server", map[string]any{
			"alias":  "web2",
			"reason": "journey revoke_server E2E test",
		})
		revCard := r.nextCard(t, beforeRev)
		r.tap(t, revCard, "approve", false)
		var out tool.RevokeServerOutput
		finishCall(t, evidence, revDone, &out, false)
		if !out.RemoteCleaned || !out.RegistryRemoved {
			t.Fatalf("revoke_server output: %+v", out)
		}
		if r.revokedHosts == nil {
			r.revokedHosts = map[string]bool{}
		}
		r.revokedHosts["target-b"] = true
		r.absent(t, "target-b", "/home/user/.sshgate-gate")
		var listed tool.ListServersOutput
		if res := client.call(t, "list_servers", map[string]any{}, &listed); res.IsError {
			t.Fatal("list_servers after revoke_server failed")
		}
		var sawWeb1, sawWeb2 bool
		for _, srv := range listed.Servers {
			switch srv.Alias {
			case "web1":
				sawWeb1 = true
			case "web2":
				sawWeb2 = true
			}
		}
		if !sawWeb1 || sawWeb2 {
			t.Fatalf("list_servers after revoke_server: sawWeb1=%v sawWeb2=%v servers=%+v", sawWeb1, sawWeb2, listed.Servers)
		}
	})
}
