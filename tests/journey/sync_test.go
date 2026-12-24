//go:build journey

package journey

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	tg "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	tool "github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/tests/journey/faketg"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type journeyCall struct {
	result    *mcp.CallToolResult
	err       error
	completed time.Time
}
type journeyCard struct {
	id          int
	at          time.Time
	requestID   string
	text        string
	approveData string
	denyData    string
	fromEdit    bool
}

func startCall(c *journeyMCP, name string, args map[string]any) <-chan journeyCall {
	done := make(chan journeyCall, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
		defer cancel()
		result, err := c.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		completed := time.Now()
		if c.evidence != nil {
			if captureErr := c.evidence.append(name, map[string]any{"result": result, "transport_error": fmt.Sprint(err), "completed_at": completed}); captureErr != nil {
				err = captureErr
			}
		}
		done <- journeyCall{result, err, completed}
	}()
	return done
}
func finishCall(t *testing.T, e *journeyEvidence, done <-chan journeyCall, output any, wantError bool) journeyCall {
	t.Helper()
	select {
	case call := <-done:
		if call.err != nil {
			t.Fatalf("MCP transport: %v", call.err)
		}
		e.record(t, call.result)
		if call.result.IsError != wantError {
			t.Fatalf("MCP isError=%v, want %v", call.result.IsError, wantError)
		}
		if output != nil {
			data, err := json.Marshal(call.result.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) == "null" {
				t.Fatal("missing structured result")
			}
			if err = json.Unmarshal(data, output); err != nil {
				t.Fatal(err)
			}
		}
		return call
	case <-time.After(7 * time.Minute):
		t.Fatal("MCP completion deadline")
	}
	return journeyCall{}
}
func (r *journeyRig) events(t *testing.T) []faketg.Event {
	t.Helper()
	raw := r.exec(t, "controller", "curl", "--fail", "--silent", "--max-time", "5", "http://127.0.0.1:18081/events")
	var response struct {
		OK     bool
		Result struct {
			Events   []faketg.Event
			Failures []string
		}
	}
	if err := json.Unmarshal([]byte(raw), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || len(response.Result.Failures) != 0 {
		t.Fatalf("fake Telegram failures: %v", response.Result.Failures)
	}
	if r.evidence != nil {
		for _, event := range response.Result.Events {
			if event.Sequence > r.eventSequence {
				r.evidence.record(t, map[string]any{"telegram": event})
				r.eventSequence = event.Sequence
			}
		}
	}
	return response.Result.Events
}

// parseCardRequestID extracts the v2 request ID from the decision card line
// "Request: <request_id> · Card: <handle>" (approvalreview/telegram.go:227).
func parseCardRequestID(text string) string {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(trimmed, "Request:")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		if idx := strings.Index(rest, "·"); idx >= 0 {
			rest = strings.TrimSpace(rest[:idx])
		}
		if fields := strings.Fields(rest); len(fields) > 0 {
			return fields[0]
		}
	}
	return ""
}

// parseCardExpires extracts the RFC 3339 timestamp from the v2 decision card
// line "Expires: <rfc3339>" (approvalreview/telegram.go:239).
func parseCardExpires(text string) (time.Time, bool) {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(trimmed, "Expires:")
		if !ok {
			continue
		}
		ts, err := time.Parse(time.RFC3339, strings.TrimSpace(rest))
		if err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func cards(events []faketg.Event) map[int]journeyCard {
	found := map[int]journeyCard{}
	for _, event := range events {
		if event.Method != "sendMessage" && event.Method != "editMessageText" && event.Method != "editMessageReplyMarkup" {
			continue
		}
		var keyboard tg.InlineKeyboardMarkup
		if json.Unmarshal([]byte(event.Fields["reply_markup"]), &keyboard) != nil {
			continue
		}
		approve, deny := false, false
		legacyReqID := ""
		approveData, denyData := "", ""
		for _, row := range keyboard.InlineKeyboard {
			for _, button := range row {
				if button.CallbackData == nil {
					continue
				}
				data := *button.CallbackData
				if strings.HasPrefix(data, "approve:") {
					legacyReqID = strings.TrimPrefix(data, "approve:")
				}
				switch faketg.Action(button.Text) {
				case "approve":
					approve = true
					approveData = data
				case "deny":
					deny = true
					denyData = data
				}
			}
		}
		if !approve || !deny {
			continue
		}
		var message tg.Message
		if json.Unmarshal(event.Result, &message) != nil {
			continue
		}
		text := message.Text
		if text == "" {
			text = event.Fields["text"]
		}
		requestID := parseCardRequestID(text)
		if requestID == "" {
			requestID = legacyReqID
		}
		if message.MessageID != 0 {
			if _, ok := found[message.MessageID]; !ok {
				found[message.MessageID] = journeyCard{
					id:          message.MessageID,
					at:          event.Time,
					requestID:   requestID,
					text:        text,
					approveData: approveData,
					denyData:    denyData,
					fromEdit:    event.Method != "sendMessage",
				}
			}
		}
	}
	return found
}
func pollJourney(t *testing.T, description string, timeout time.Duration, predicate func() bool) {
	t.Helper()
	pollJourneyEvery(t, description, timeout, 250*time.Millisecond, predicate)
}

func pollJourneyEvery(t *testing.T, description string, timeout, interval time.Duration, predicate func() bool) {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if predicate() {
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("deadline: %s", description)
		}
	}
}
func (r *journeyRig) nextCard(t *testing.T, before map[int]journeyCard) journeyCard {
	t.Helper()
	var card journeyCard
	pollJourney(t, "actionable card", 30*time.Second, func() bool {
		for id, value := range cards(r.events(t)) {
			if _, ok := before[id]; !ok {
				card = value
				return true
			}
		}
		return false
	})
	return card
}
func (r *journeyRig) cardEdit(t *testing.T, card journeyCard, text string) {
	t.Helper()
	pollJourney(t, "terminal card "+text, 30*time.Second, func() bool {
		for _, event := range r.events(t) {
			if event.Method == "editMessageText" && event.Fields["message_id"] == fmt.Sprint(card.id) && strings.Contains(event.Fields["text"], text) {
				return true
			}
		}
		return false
	})
}
func (r *journeyRig) tap(t *testing.T, card journeyCard, action string, replay bool) {
	if r.evidence != nil {
		r.evidence.record(t, map[string]any{"timeline": "tap", "message_id": card.id, "action": action, "replay": replay})
	}
	route := "/release"
	if replay {
		route = "/replay"
	}
	r.telegramAdmin(t, route, fmt.Sprintf(`{"message_id":%d,"action":%q}`, card.id, action))
}
func (r *journeyRig) lastEventSeq(t *testing.T) int {
	t.Helper()
	events := r.events(t)
	if len(events) == 0 {
		return 0
	}
	return events[len(events)-1].Sequence
}

// waitSignerPolledAfter waits until the restarted signer has completed startup
// store recovery and begun polling (getMe followed by its initial offset=0
// getUpdates) after sequence seqBefore.
func (r *journeyRig) waitSignerPolledAfter(t *testing.T, seqBefore int) {
	t.Helper()
	pollJourney(t, "restarted signer startup poll", 30*time.Second, func() bool {
		sawGetMe := false
		for _, event := range r.events(t) {
			if event.Sequence <= seqBefore {
				continue
			}
			if event.Method == "getMe" {
				sawGetMe = true
				continue
			}
			if sawGetMe && event.Method == "getUpdates" && event.Fields["offset"] == "0" {
				return true
			}
		}
		return false
	})
}

// hasCardConfirmedRow reports whether controller audit rows from index since
// onward contain the durable delivery confirmation for card's Revision-1
// message (card_outcome{sent} after CardDone, or card_confirmed after EditDone).
func hasCardConfirmedRow(rows []map[string]any, since int, requestID string, fromEdit bool) bool {
	if requestID == "" {
		return false
	}
	if since < 0 {
		since = 0
	}
	if since > len(rows) {
		since = len(rows)
	}
	want := "card_outcome{sent}"
	if fromEdit {
		want = "card_confirmed"
	}
	for _, row := range rows[since:] {
		apObj, ok := row["approval"].(map[string]any)
		if !ok || apObj == nil {
			continue
		}
		if replay, _ := apObj["replay"].(bool); replay {
			continue
		}
		rowReqID, _ := apObj["request_id"].(string)
		if rowReqID == "" {
			rowReqID, _ = row["request_id"].(string)
		}
		if rowReqID != requestID {
			continue
		}
		if tr, _ := apObj["transition"].(string); tr == want {
			return true
		}
	}
	return false
}

// waitCardConfirmed waits until the signer has persisted and flushed the
// Revision-1 card confirmation before a disruptive restart so the restarted
// signer keeps the original card handle/challenge active.
func (r *journeyRig) waitCardConfirmed(t *testing.T, since int, card journeyCard) {
	t.Helper()
	pollJourney(t, "card delivery confirmed "+card.requestID, 30*time.Second, func() bool {
		return hasCardConfirmedRow(r.audit(t, "controller"), since, card.requestID, card.fromEdit)
	})
}

func (r *journeyRig) replayRefused(t *testing.T, card journeyCard, action, wantDecision string) {
	t.Helper()
	sequence := r.lastEventSeq(t)
	wantData := action + ":" + card.requestID
	if action == "approve" && card.approveData != "" {
		wantData = card.approveData
	} else if action == "deny" && card.denyData != "" {
		wantData = card.denyData
	}
	r.tap(t, card, action, true)
	pollJourney(t, "stale callback refusal", 30*time.Second, func() bool {
		events := r.events(t)
		callbackID := ""
		for _, event := range events {
			if event.Sequence <= sequence || event.Method != "getUpdates" {
				continue
			}
			var updates []tg.Update
			if json.Unmarshal(event.Result, &updates) != nil {
				t.Fatal("invalid callback delivery evidence")
			}
			for _, update := range updates {
				cb := update.CallbackQuery
				if cb != nil && cb.Message != nil && cb.Message.MessageID == card.id && cb.Data == wantData {
					callbackID = cb.ID
				}
			}
		}
		if callbackID == "" {
			return false
		}
		for _, event := range events {
			if event.Sequence > sequence && event.Method == "answerCallbackQuery" && event.Fields["callback_query_id"] == callbackID {
				ans := event.Fields["text"]
				if strings.Contains(ans, "expired or already resolved") || (wantDecision != "" && ans == wantDecision) {
					return true
				}
			}
		}
		return false
	})
}
func (r *journeyRig) absent(t *testing.T, host, path string) {
	t.Helper()
	r.exec(t, host, "test", "!", "-e", path)
}
func (r *journeyRig) health(t *testing.T, want string) {
	t.Helper()
	got := r.exec(t, "target-a", "curl", "--silent", "--show-error", "--max-time", "5", "-w", "%{http_code}", "http://127.0.0.1:8080/")
	if got != want {
		t.Fatalf("health=%q, want %q", got, want)
	}
}
func (r *journeyRig) audit(t *testing.T, host string) []map[string]any {
	t.Helper()
	path := "/home/user/.sshgate-gate/audit.log"
	if host == "controller" {
		path = "/var/lib/sshgatesigner/log/approvals.log"
	}
	raw := r.exec(t, host, "cat", path)
	var rows []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if r.evidence != nil && raw != r.auditSnapshots[host] {
		r.evidence.record(t, map[string]any{"audit_host": host, "rows": rows})
		if r.auditSnapshots == nil {
			r.auditSnapshots = make(map[string]string)
		}
		r.auditSnapshots[host] = raw
	}
	return rows
}

// auditCount counts gate audit entries for command on a target host.
// Controller v2 approval assertions use v2Decision instead.
func (r *journeyRig) auditCount(t *testing.T, host, command, status string, want int) {
	t.Helper()
	if host == "controller" {
		t.Fatalf("controller v2 audits must use v2Decision, not auditCount")
	}
	pollJourney(t, "audit "+host+" "+command, 30*time.Second, func() bool {
		count := 0
		for _, row := range r.audit(t, host) {
			if row["command"] != command {
				continue
			}
			if status == "" || row["approval_status"] == status {
				if status == "signed" && row["exit_code"] != float64(0) {
					t.Fatal("signed gate execution failed")
				}
				count++
			}
		}
		if count > want {
			t.Fatalf("%s audit count=%d, want %d", host, count, want)
		}
		return count == want
	})
}
func assertRun(t *testing.T, out tool.RunOutput, stdout string) {
	t.Helper()
	if out.Stdout != stdout || out.Stderr != "" || out.ExitCode != 0 || !out.Approved || out.AuthMode != "human" || out.Denial != nil {
		t.Fatalf("unexpected approved result: %+v", out)
	}
}
func assertDenial(t *testing.T, out tool.RunOutput, verdict string) {
	t.Helper()
	if out.Denial == nil || out.Denial.VerdictClass != verdict || out.Approved {
		t.Fatalf("unexpected denial: %+v", out)
	}
	if verdict == "approval_denied" && out.Denial.Retryable {
		t.Fatal("denial must not be retryable")
	}
}
func runArgs(command string) map[string]any {
	return map[string]any{"alias": "web1", "command": command}
}

func writeArgs(command, reason string) map[string]any {
	return map[string]any{"alias": "web1", "command": command, "reason": reason}
}

// Re-tiering follows the documented human-only deprovision/re-add procedure.
func (r *journeyRig) signedCandidate(t *testing.T) {
	publicKey := strings.TrimSpace(r.operator(t, "sshgate pubkey 2>/dev/null"))
	if strings.ContainsAny(publicKey, "'\r\n") {
		t.Fatal("invalid public key")
	}
	r.exec(t, "target-a", "bash", "-ec", "printf '%s\\n' '"+publicKey+"' > /home/user/.ssh/authorized_keys; rm -rf /home/user/.sshgate-gate")
	r.operator(t, `python3 - <<'PY'
import json
from pathlib import Path
p = Path.home()/".config/sshgate/servers.json"
data = json.loads(p.read_text())
del data["web1"]
p.write_text(json.dumps(data))
PY`)
	r.telegramAdmin(t, "/policy", `{"policy":"approve_now"}`)
	enrollment := r.operator(t, "SSHGATE_GATE_BIN=$HOME/src/SSHGate/bin/sshgate-gate-linux-amd64 sshgate add web1 user@target-a --accept-classifier-only")
	// web2's card also enrolled web1, as read-only. That setting alone sends no card.
	if !strings.Contains(enrollment, "web1 is already on the signer's list") {
		t.Fatalf("web1 is not on the signer's list:\n%s", enrollment)
	}
	r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
	// update_gate tests the candidate on the already enrolled second target.
	client := r.mcp(t)
	r.operator(t, "cp ~/src/SSHGate/bin/sshgate-gate-linux-amd64 ~/.config/sshgate/bin/sshgate-gate-linux-amd64")
	r.telegramAdmin(t, "/policy", `{"policy":"approve_now"}`)
	if res := client.call(t, "update_gate", map[string]any{"alias": "web2", "reason": "install candidate gate on web2"}, nil); res.IsError {
		t.Fatal("update_gate on web2 returned a tool error")
	}
	r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
	client.close(t)
	expected := strings.Fields(r.operator(t, "sha256sum ~/src/SSHGate/bin/sshgate-gate-linux-amd64"))[0]
	for _, host := range []string{"target-a", "target-b"} {
		got := strings.Fields(r.exec(t, host, "sha256sum", "/home/user/.sshgate-gate/gate"))[0]
		if got != expected {
			t.Fatal("candidate gate hash mismatch")
		}
		r.exec(t, host, "runuser", "-u", "user", "--", "sh", "-c", "printf 'all\\n' > /home/user/.sshgate-gate/audit-level")
	}
}

func TestJourneyMain(t *testing.T) {
	evidence := &journeyEvidence{directory: os.Getenv("JOURNEY_ARTIFACT_DIR")}
	evidence.record(t, map[string]any{"timeline": "starting rig"})
	t.Cleanup(func() { evidence.summary(t) })
	r := newJourneyRig(t)
	r.evidence = evidence
	// Keyless startup & tool-surface checks (folded from TestJourneyRig so
	// default `make test-journey` covers them in a single rig boot).
	r.operator(t, "test ! -e ~/.config/sshgate/ssh/sshgate_ed25519")
	client := r.mcp(t)
	client.assertTools(t)
	if result := client.call(t, "list_servers", map[string]any{}, nil); result.IsError {
		t.Fatal("list_servers returned a tool error")
	}
	client.close(t)
	r.operator(t, "test ! -e ~/.config/sshgate/ssh/sshgate_ed25519")
	r.addReadOnly(t)
	r.candidateReadOnly(t)
	client = r.mcp(t)
	if !t.Run("useful_diagnosis", func(t *testing.T) {
		r.exec(t, "controller", "test", "!", "-e", "/etc/systemd/system/sshgate-signer-telegram.service")
		var status tool.StatusOutput
		if result := client.call(t, "status", map[string]any{}, &status); result.IsError || status.SignerSocket.Configured || status.SignerSocket.Reachable {
			t.Fatal("diagnosis requires a signer-free installation")
		}
		r.wait(t, "target-a", "curl", "--silent", "--max-time", "2", "http://127.0.0.1:8080/")
		r.health(t, "disabled: enabled=0\n503")
		for _, read := range []struct{ command, contains string }{
			{"cat /home/user/health.conf", "enabled=0"},
			{"cat /home/user/health.log", "unhealthy: enabled=0"},
			{"df -h", "Filesystem"}, {"ps -ef", "sshd"},
		} {
			var out tool.RunOutput
			result := client.call(t, "run", runArgs(read.command), &out)
			evidence.record(t, result)
			if result.IsError || out.Denial != nil || out.Stderr != "" || out.ExitCode != 0 || out.Kind != "read" || out.Approved || !strings.Contains(out.Stdout, read.contains) {
				t.Fatalf("diagnostic result: %+v", out)
			}
		}
		var denied tool.RunOutput
		finishCall(t, evidence, startCall(client, "run", writeArgs("touch /home/user/tier1-marker", "journey tier-1 read-only refusal test")), &denied, true)
		assertDenial(t, denied, "read_only_server")
		r.absent(t, "target-a", "/home/user/tier1-marker")
		r.operator(t, `set +e
ssh -o UserKnownHostsFile=$HOME/.config/sshgate/known_hosts -o BatchMode=yes -o StrictHostKeyChecking=yes -i ~/.config/sshgate/ssh/sshgate_ed25519 user@target-a 'touch /home/user/unsigned-marker'
code=$?
test "$code" = 77`)
		r.absent(t, "target-a", "/home/user/unsigned-marker")
	}) {
		return
	}
	client.close(t)
	r.installSigner(t)
	// Signed-tier tool surface and reachability checks (folded from TestJourneyRig).
	client = r.mcp(t)
	client.assertTools(t)
	for _, alias := range []string{"web1", "web2"} {
		var pingRes map[string]any
		if response := client.call(t, "ping", map[string]any{"alias": alias}, &pingRes); response.IsError {
			t.Fatalf("ping %s returned a tool error", alias)
		}
		if fmt.Sprint(pingRes["reachable"]) != "true" {
			t.Fatalf("%s unreachable: %v", alias, pingRes)
		}
	}
	client.close(t)
	t.Cleanup(func() {
		r.events(t)
		for _, host := range []string{"target-a", "target-b", "controller"} {
			if r.revokedHosts[host] {
				continue
			}
			r.audit(t, host)
		}
	})
	r.signedCandidate(t)
	client = r.mcp(t)
	// Candidate doctor and actual read audit must agree on the intentional fallback.
	doctor := r.exec(t, "target-a", "runuser", "-u", "user", "--", "/home/user/.sshgate-gate/gate", "doctor", "--json")
	var report map[string]any
	if err := json.Unmarshal([]byte(doctor), &report); err != nil {
		t.Fatal(err)
	}
	if report["enforcement"] != "classifier" || report["pinned"] != false {
		t.Fatalf("unexpected doctor fallback: %s", doctor)
	}
	evidence.record(t, report)
	var read tool.RunOutput
	result := client.call(t, "run", runArgs("head -n 1 /home/user/health.conf"), &read)
	if result.IsError || read.ExitCode != 0 || read.Stdout != "enabled=0\n" || read.Stderr != "" || read.Denial != nil {
		t.Fatal("candidate head failed")
	}
	pollJourney(t, "successful candidate read audit", 30*time.Second, func() bool {
		found := false
		for _, row := range r.audit(t, "target-a") {
			if row["command"] == "head -n 1 /home/user/health.conf" {
				found = true
				if row["exit_code"] != float64(0) || row["enforcement"] != "classifier" || row["pinned"] != false || row["jail_absent"] == nil || row["jail_absent"] == "" {
					t.Fatal("read audit does not establish classifier fallback")
				}
			}
		}
		return found
	})
	if !t.Run("approve_immediately", func(t *testing.T) {
		command := "printf 'marker\\n' > /home/user/immediate; printf 'approved\\n'"
		r.absent(t, "target-a", "/home/user/immediate")
		before := cards(r.events(t))
		auditBefore := len(r.audit(t, "controller"))
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		done := startCall(client, "run", writeArgs(command, "journey immediate approval test"))
		card := r.nextCard(t, before)
		r.absent(t, "target-a", "/home/user/immediate")
		select {
		case <-done:
			t.Fatal("call completed before tap")
		default:
		}
		r.tap(t, card, "approve", false)
		var out tool.RunOutput
		finishCall(t, evidence, done, &out, false)
		assertRun(t, out, "approved\n")
		r.cardEdit(t, card, "client-reported: succeeded")
		if len(cards(r.events(t))) != len(before)+1 {
			t.Fatal("expected one decision")
		}
		if r.exec(t, "target-a", "cat", "/home/user/immediate") != "marker\n" {
			t.Fatal("marker bytes differ")
		}
		r.v2Decision(t, auditBefore, card, "command_job", "approved")
		r.auditCount(t, "target-a", command, "signed", 1)
	}) {
		return
	}
	if !t.Run("deny_and_replay", func(t *testing.T) {
		command := "touch /home/user/denied"
		before := cards(r.events(t))
		auditBefore := len(r.audit(t, "controller"))
		r.telegramAdmin(t, "/policy", `{"policy":"deny"}`)
		var out tool.RunOutput
		finishCall(t, evidence, startCall(client, "run", writeArgs(command, "journey deny and replay test")), &out, true)
		assertDenial(t, out, "approval_denied")
		card := r.nextCard(t, before)
		r.cardEdit(t, card, "Approval: denied")
		r.replayRefused(t, card, "deny", "denied")
		r.absent(t, "target-a", "/home/user/denied")
		r.v2Decision(t, auditBefore, card, "command_job", "denied")
		r.auditCount(t, "target-a", command, "", 0)
		if len(cards(r.events(t))) != len(before)+1 {
			t.Fatal("duplicate decision")
		}
	}) {
		return
	}
	if !t.Run("restart_pending", func(t *testing.T) {
		// WI2 Phase B: pending v2 records and delivered card identity survive
		// a signer restart, so tapping the original card after restart approves
		// the waiting synchronous request once without resubmission.
		r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
		command := "printf 'restarted\\n' > /home/user/restart-marker; printf 'restarted\\n'"
		before := cards(r.events(t))
		auditBefore := len(r.audit(t, "controller"))
		done := startCall(client, "run", writeArgs(command, "journey durable restart test"))
		card := r.nextCard(t, before)
		r.waitCardConfirmed(t, auditBefore, card)
		r.absent(t, "target-a", "/home/user/restart-marker")
		seqBeforeRestart := r.lastEventSeq(t)
		r.exec(t, "controller", "systemctl", "restart", "sshgate-signer-telegram")
		r.wait(t, "controller", "systemctl", "is-active", "sshgate-signer-telegram")
		r.waitSignerPolledAfter(t, seqBeforeRestart)
		r.absent(t, "target-a", "/home/user/restart-marker")
		select {
		case <-done:
			t.Fatal("pending request completed across restart before tap")
		default:
		}
		r.tap(t, card, "approve", false)
		var out tool.RunOutput
		finishCall(t, evidence, done, &out, false)
		assertRun(t, out, "restarted\n")
		r.cardEdit(t, card, "client-reported: succeeded")
		if r.exec(t, "target-a", "cat", "/home/user/restart-marker") != "restarted\n" {
			t.Fatal("restart-marker bytes differ")
		}
		r.v2Decision(t, auditBefore, card, "command_job", "approved")
		r.auditCount(t, "target-a", command, "signed", 1)
		r.replayRefused(t, card, "approve", "approved")
		r.auditCount(t, "target-a", command, "signed", 1)
		if len(cards(r.events(t))) != len(before)+1 {
			t.Fatal("restart created a duplicate approval card")
		}
	}) {
		return
	}
	if !t.Run("secret_transfer", func(t *testing.T) { testJourneyTransfer(t, r, client, evidence) }) {
		return
	}
	// Install the executor and run its pre-window scenarios before overlapping
	// the real 305s async-late wait with the real 300s sync approval window.
	asyncClient, ok := prepareJourneyAsync(t, r, evidence)
	if !ok {
		return
	}
	asyncLate := startJourneyAsyncLate(t, r, asyncClient, evidence)
	if !t.Run("concurrent_approval_window", func(t *testing.T) { testJourneyWindow(t, r, asyncClient, evidence, asyncLate) }) {
		return
	}
	t.Run("async_late_approval_and_mcp_restart", func(t *testing.T) { finishJourneyAsyncLate(t, r, asyncClient, evidence, asyncLate) })
	t.Run("extended_e2e", func(t *testing.T) {
		extClient := r.mcp(t)
		defer extClient.close(t)
		testJourneyExtendedE2E(t, r, extClient, evidence)
	})
}

func testJourneyWindow(t *testing.T, r *journeyRig, client *journeyMCP, evidence *journeyEvidence, asyncLate *journeyAsyncLate) {
	r.telegramAdmin(t, "/policy", `{"policy":"hold"}`)
	before := cards(r.events(t))
	auditBefore := len(r.audit(t, "controller"))
	commands := []string{"printf 'enabled=1\\n' > /home/user/health.conf; printf 'configured\\n'", "printf 'once\\n' >> /home/user/fix-counter; printf 'counted\\n'"}
	late := startCall(client, "run_batch", map[string]any{"alias": "web1", "commands": commands, "reason": "enable health service and record fix"})
	lateCard := r.nextCard(t, before)
	r.telegramAdmin(t, "/policy", `{"policy":"never"}`)
	beforeNever := cards(r.events(t))
	neverCommand := "touch /home/user/never-marker"
	never := startCall(client, "run", writeArgs(neverCommand, "journey unanswered timeout test"))
	neverCard := r.nextCard(t, beforeNever)
	r.telegramAdmin(t, "/policy", `{"policy":"approve_after_sync_wait"}`)
	beforeExpired := cards(r.events(t))
	expiredCommand := "touch /home/user/expired-marker"
	expired := startCall(client, "run", writeArgs(expiredCommand, "journey post-expiry tap refusal test"))
	expiredCard := r.nextCard(t, beforeExpired)
	// Continuously observe invariants; the timer is anchored to delivered-card evidence.
	pollJourneyEvery(t, "240 seconds after card delivery", 250*time.Second, 3*time.Second, func() bool {
		r.health(t, "disabled: enabled=0\n503")
		if r.exec(t, "target-a", "cat", "/home/user/health.conf") != "enabled=0\n" {
			t.Fatal("configuration changed before approval")
		}
		r.absent(t, "target-a", "/home/user/fix-counter")
		r.absent(t, "target-a", "/home/user/never-marker")
		r.absent(t, "target-a", "/home/user/expired-marker")
		if asyncLate != nil {
			r.absent(t, "target-a", asyncLate.marker)
			r.absent(t, "target-a", asyncLate.counter)
		}
		return time.Since(lateCard.at) >= 240*time.Second
	})
	r.tap(t, lateCard, "approve", false)
	var batch tool.RunBatchOutput
	finishCall(t, evidence, late, &batch, false)
	if !batch.Approved || batch.AuthMode != "human" || len(batch.Results) != 2 {
		t.Fatalf("batch result: %+v", batch)
	}
	for i, want := range []string{"configured\n", "counted\n"} {
		result := batch.Results[i]
		if result.Stdout != want || result.Stderr != "" || result.ExitCode != 0 || result.Skipped {
			t.Fatalf("batch command: %+v", result)
		}
		r.auditCount(t, "target-a", commands[i], "signed", 1)
	}
	r.v2Decision(t, auditBefore, lateCard, "command_job", "approved")
	r.health(t, "ok\n200")
	if r.exec(t, "target-a", "cat", "/home/user/health.conf") != "enabled=1\n" || r.exec(t, "target-a", "cat", "/home/user/fix-counter") != "once\n" {
		t.Fatal("repair effects differ")
	}
	r.cardEdit(t, lateCard, "client-reported: succeeded")
	for _, request := range []struct {
		done          <-chan journeyCall
		card          journeyCard
		command, path string
	}{
		{never, neverCard, neverCommand, "/home/user/never-marker"},
		{expired, expiredCard, expiredCommand, "/home/user/expired-marker"},
	} {
		var out tool.RunOutput
		call := finishCall(t, evidence, request.done, &out, true)
		assertWindow(t, request.card, call.completed)
		evidence.record(t, map[string]any{"request_id": request.card.requestID, "card_at": request.card.at, "completed_at": call.completed})
		assertDenial(t, out, "approval_timeout")
		r.cardEdit(t, request.card, "Approval: expired")
		for _, event := range r.events(t) {
			if event.Method == "editMessageText" && event.Fields["message_id"] == fmt.Sprint(request.card.id) && strings.Contains(event.Fields["text"], "Approval: expired") {
				assertWindow(t, request.card, event.Time)
			}
		}
		r.absent(t, "target-a", request.path)
		r.auditCount(t, "target-a", request.command, "", 0)
		r.v2Decision(t, auditBefore, request.card, "command_job", "expired")
	}
	r.replayRefused(t, expiredCard, "approve", "expired")
	r.absent(t, "target-a", "/home/user/expired-marker")
	r.v2Decision(t, auditBefore, expiredCard, "command_job", "expired")
	r.auditCount(t, "target-a", expiredCommand, "", 0)
	if len(cards(r.events(t))) != len(before)+3 {
		t.Fatal("expected one decision per independent request")
	}
}

func assertWindow(t *testing.T, card journeyCard, completed time.Time) {
	t.Helper()
	expires, ok := parseCardExpires(card.text)
	if !ok {
		t.Fatalf("card missing RFC 3339 Expires line: %q", card.text)
	}
	if advertised := expires.Sub(card.at); advertised < 285*time.Second || advertised > 315*time.Second {
		t.Fatalf("card Expires line advertises %s from delivery, want ~300s (OQ1)", advertised)
	}
	elapsed := completed.Sub(card.at)
	if elapsed < 295*time.Second || elapsed > 330*time.Second {
		t.Fatalf("approval window elapsed %s, want 300s with transport tolerance", elapsed)
	}
}

// checkV2DecisionRows inspects controller audit rows from index since onward
// for a single v2 requestID/kind and asserts the decision + mint invariants
// (q3-tool-port-design.md §4.3a and §8 R3-1). Returns (false, nil) while the
// outbox flusher has not yet written the expected decision/mint rows.
func checkV2DecisionRows(rows []map[string]any, since int, requestID, kind, decision string) (bool, error) {
	if requestID == "" {
		return false, fmt.Errorf("v2 decision check requires non-empty request_id")
	}
	if since < 0 {
		since = 0
	}
	if since > len(rows) {
		since = len(rows)
	}
	decisions := 0
	mints := 0
	for _, row := range rows[since:] {
		apObj, ok := row["approval"].(map[string]any)
		if !ok || apObj == nil {
			continue
		}
		if replay, _ := apObj["replay"].(bool); replay {
			continue
		}
		rowReqID, _ := apObj["request_id"].(string)
		if rowReqID == "" {
			rowReqID, _ = row["request_id"].(string)
		}
		if rowReqID != requestID {
			continue
		}
		rowKind, _ := apObj["kind"].(string)
		tr, _ := apObj["transition"].(string)
		// Wire-level refusals (for example approval_get_v2 during a signer
		// restart) carry the wire verb in approval.kind rather than the record
		// kind; ignore them here while still enforcing kind on record rows.
		if strings.HasPrefix(tr, "refused{") && strings.HasPrefix(rowKind, "approval_") {
			continue
		}
		if rowKind != kind {
			return false, fmt.Errorf("request %s audit kind=%q, want %q", requestID, rowKind, kind)
		}
		if tr == "decision" || strings.HasPrefix(tr, "decision{") {
			decisions++
			gotDec, _ := apObj["decision"].(string)
			if gotDec != decision {
				return false, fmt.Errorf("request %s decision=%q, want %q", requestID, gotDec, decision)
			}
			if decision == "approved" {
				decidedBy, _ := apObj["decided_by"].(string)
				if decidedBy == "" || strings.HasPrefix(decidedBy, "grant:") {
					return false, fmt.Errorf("request %s approved with non-human decided_by=%q", requestID, decidedBy)
				}
			}
		}
		if strings.HasPrefix(tr, "mint{signatures") {
			mints++
		}
	}
	if decisions > 1 {
		return false, fmt.Errorf("request %s recorded %d decision rows, want 1", requestID, decisions)
	}
	if decision != "approved" && mints > 0 {
		return false, fmt.Errorf("request %s (%s) unexpectedly minted %d signature rows", requestID, decision, mints)
	}
	if decision == "approved" && mints > 1 {
		return false, fmt.Errorf("request %s recorded %d mint rows, want 1", requestID, mints)
	}
	if decisions != 1 {
		return false, nil
	}
	if decision == "approved" && mints != 1 {
		return false, nil
	}
	return true, nil
}

func (r *journeyRig) v2Decision(t *testing.T, since int, card journeyCard, kind, decision string) {
	t.Helper()
	if card.requestID == "" {
		t.Fatal("v2 card has no Request: identity")
	}
	pollJourney(t, fmt.Sprintf("v2 signer decision %s %s (%s)", kind, decision, card.requestID), 30*time.Second, func() bool {
		done, err := checkV2DecisionRows(r.audit(t, "controller"), since, card.requestID, kind, decision)
		if err != nil {
			t.Fatal(err)
		}
		return done
	})
}

func (r *journeyRig) candidateReadOnly(t *testing.T) {
	publicKey := strings.TrimSpace(r.operator(t, "sshgate pubkey 2>/dev/null"))
	if strings.ContainsAny(publicKey, "'\r\n") {
		t.Fatal("invalid public key")
	}
	r.exec(t, "target-a", "bash", "-ec", "printf '%s\\n' '"+publicKey+"' > /home/user/.ssh/authorized_keys; rm -rf /home/user/.sshgate-gate")
	r.operator(t, `python3 - <<'PYTHON'
import json
from pathlib import Path
p=Path.home()/".config/sshgate/servers.json"
data=json.loads(p.read_text()); del data["web1"]; p.write_text(json.dumps(data))
PYTHON`)
	r.operator(t, "SSHGATE_GATE_BIN=$HOME/src/SSHGate/bin/sshgate-gate-linux-amd64 sshgate add web1 user@target-a --read-only --accept-classifier-only")
	r.exec(t, "target-a", "test", "!", "-e", "/home/user/.sshgate-gate/gate.pub")
	expected := strings.Fields(r.operator(t, "sha256sum ~/src/SSHGate/bin/sshgate-gate-linux-amd64"))[0]
	if strings.Fields(r.exec(t, "target-a", "sha256sum", "/home/user/.sshgate-gate/gate"))[0] != expected {
		t.Fatal("Tier-1 candidate hash mismatch")
	}
}
