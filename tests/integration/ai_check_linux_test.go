//go:build integration

// The AI check of a standing grant with instructions, end to end: what counts is
// whether the command's file is on the server. The gate, sshd, the signer and the MCP
// server are real; Telegram and the AI provider are stand-ins.
package integration_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const (
	grantRule  = "Only make new files in the home folder."
	checkedFor = "set up the web server"
	// aiWord is in every answer of the AI. The person may read it, the agent not.
	aiWord     = "zebra"
	fakeSecret = "q8Zr41LmXw72Kp05Vt"
)

// aiProvider speaks OpenAI chat completions. It answers a check as the test says,
// and finds nothing wrong with anything that is on a card.
type aiProvider struct {
	*httptest.Server
	mu     sync.Mutex
	asked  []string         // every message about a request
	checks []map[string]any // those that are checks
	answer http.HandlerFunc
}

func newAIProvider(t *testing.T) *aiProvider {
	p := &aiProvider{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct{ Role, Content string }
		}
		var message map[string]any
		data, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(data, &body) != nil || len(body.Messages) != 2 || json.Unmarshal([]byte(body.Messages[1].Content), &message) != nil {
			t.Errorf("not a question to an AI: %v %s", err, data)
			return
		}
		commands, _ := message["commands"].([]any)
		p.mu.Lock()
		p.asked = append(p.asked, body.Messages[1].Content)
		answer := p.answer
		if message["kind"] == "command_job" && message["standing_instructions"] != nil {
			p.checks = append(p.checks, message)
		} else {
			effects, _ := json.Marshal(append([]string{}, strings.Fields(strings.Repeat(aiWord+" ", len(commands)))...))
			answer = says(fmt.Sprintf(`{"alignment":"aligned","summary":"A %s.","effects":%s,"mismatches":[],"concerns":[]}`, aiWord, effects))
		}
		p.mu.Unlock()
		answer(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func says(content string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"role": "assistant", "content": content}}}})
	}
}

// finds is the answer to a check, with these mismatches.
func finds(instructions, alignment, mismatches string) http.HandlerFunc {
	return says(fmt.Sprintf(`{"instructions":%q,"alignment":%q,"summary":"A %s makes a file.","mismatches":[%s],"concerns":[]}`, instructions, alignment, aiWord, mismatches))
}

const oneMismatch = `{"command":1,"quote":"touch","why":"The ` + aiWord + ` forbids it."}`

var (
	clears = finds("followed", "aligned", "")
	vetoes = finds("broken", "mismatch", oneMismatch)
)

func (p *aiProvider) answers(answer http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answer = answer
}

func (p *aiProvider) heard() (asked string, checks []map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.asked, "\n"), append(checks, p.checks...)
}

// checked is an agent on a server whose signer has an AI provider.
type checked struct {
	*agent
	signer *localSigner
	web    *server
	ai     *aiProvider
}

func newChecked(t *testing.T) *checked {
	t.Helper()
	c := &checked{signer: newLocalSigner(t, ""), web: newServer(t), ai: newAIProvider(t)}
	c.signer.stop()
	c.signer.write("ai-key", "made-up-key")
	c.signer.ai = fmt.Sprintf("[backend.telegram.explainer]\nenabled = true\nendpoint = %q\nmodel = \"made-up\"\napi_key_path = %q\n", c.ai.URL, c.signer.path("ai-key"))
	c.signer.start("")
	l := newLogin(t, c.signer)
	l.hasServer("", "web-1", c.web)
	l.enrolled("web-1")
	l.startExecutor()
	c.agent = l.agent("")
	return c
}

func grantFor(instructions string) map[string]any {
	grant := map[string]any{"alias": "web-1", "scope": "all", "duration_hours": 1, "reason": checkedFor}
	if instructions != "" {
		grant["instructions"] = instructions
	}
	return grant
}

// granted gets a grant that the person approves on a card with these texts.
func (c *checked) granted(instructions string, texts ...string) {
	c.t.Helper()
	asked := c.start("request_grant", grantFor(instructions))
	card := nextCard(c.t, c.signer)
	requireTexts(c.t, card.text, texts...)
	card.approve()
	if got := c.ends(asked); got.failed || got.written["grant_id"] == "" {
		c.t.Fatalf("the grant: %s%v", got.text, got.written)
	}
}

func (c *checked) runs(command string) *toolCall {
	return c.start("run", map[string]any{"alias": "web-1", "command": command, "reason": checkedFor})
}

// ends waits for a tool's answer, which must not have the AI's own words.
func (c *checked) ends(call *toolCall) toolAnswer {
	c.t.Helper()
	got := call.wait()
	data, err := json.Marshal(got.written)
	if err != nil {
		c.t.Fatal(err)
	}
	requireNoText(c.t, got.text+string(data), aiWord)
	return got
}

func (c *checked) requireFile(name string, want bool) {
	c.t.Helper()
	requireFile(c.t, c.web.machine, c.web.account, name, want)
}

// stopped waits for the card of a request that made no file yet.
func (c *checked) stopped(file string, texts ...string) *card {
	c.t.Helper()
	card := nextCard(c.t, c.signer)
	c.requireFile(file, false)
	requireTexts(c.t, card.text, texts...)
	return card
}

func TestAICheckStates(t *testing.T) {
	t.Parallel()
	c := newChecked(t)
	c.granted("", "No standing instructions: no AI checks the requests under this grant")
	c.ends(c.runs("touch plain")).requireRan(t)
	c.requireFile("plain", true)

	c.granted(grantRule, "Standing instructions, proposed by the agent. You approve them with this grant:", grantRule)
	c.ai.answers(clears)
	c.ends(c.runs("touch clear && true")).requireRan(t) // nobody taps
	c.requireFile("clear", true)
	requireNoCard(t, c.signer)
	_, checks := c.ai.heard()
	if len(checks) != 1 {
		t.Fatalf("%d checks, want 1", len(checks))
	}
	// Exactly this, so neither the server's name nor the account.
	want := map[string]any{"plan_hash": checks[0]["plan_hash"], "kind": "command_job", "reason": checkedFor,
		"commands": []any{"touch clear && true"}, "standing_instructions": grantRule}
	if !reflect.DeepEqual(checks[0], want) {
		t.Errorf("the AI got %v, want %v", checks[0], want)
	}

	// An async job, and what the agent reads while the person decides.
	c.ai.answers(vetoes)
	job := c.ends(c.start("run", map[string]any{"alias": "web-1", "command": "touch later", "reason": checkedFor, "async": true}))
	id, _ := job.written["request_id"].(string)
	card := c.stopped("later", "STOPPED BY THE AI CHECK.")
	awaited := func(seconds int) string {
		t.Helper()
		got := c.ends(c.start("await_approvals", map[string]any{"request_ids": []string{id}, "timeout_seconds": seconds}))
		return got.text
	}
	requireTexts(t, awaited(1), "ai_check=veto", "The AI check of your standing grant did not clear this request (veto). Nothing ran. A person has been asked and decides now.")
	c.ends(c.start("list_pending_approvals", map[string]any{}))
	card.approve()
	done := awaited(55)
	requireTexts(t, done, "class=succeeded")
	requireNoText(t, done, "Nothing ran")
	c.requireFile("later", true)

	// The person approves each stop, so none of them counts.
	const firstStop = "Stop 1 of 5 for this grant."
	for _, test := range []struct {
		file, command, state string
		answer               http.HandlerFunc // nil: the provider is gone
		card                 []string
	}{
		{"broken", "touch broken", "veto", vetoes, []string{"STOPPED BY THE AI CHECK.", firstStop, grantRule, aiWord}},
		{"listed", "touch listed", "veto", finds("followed", "aligned", oneMismatch), []string{"STOPPED BY THE AI CHECK.", firstStop, aiWord}},
		{"hidden", "API_TOKEN=" + fakeSecret + " touch hidden", "unsure", clears, []string{"its AI check isn't sure.", "A part of the reason or a command was hidden from the AI", firstStop}},
		{"unusable", "touch unusable", "unusable", says("The " + aiWord + " says yes."), []string{"its AI check gave no usable answer.", firstStop}},
		{"slow", "touch slow", "unavailable", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, []string{"its AI check couldn't be made."}},
		{"down", "touch down", "unavailable", nil, []string{"its AI check couldn't be made."}},
	} {
		if test.answer == nil {
			c.ai.Close()
		}
		c.ai.answers(test.answer)
		call := c.runs(test.command)
		c.stopped(test.file, test.card...).approve()
		got := c.ends(call)
		got.requireRan(t)
		c.requireFile(test.file, true)
		note := "The AI check had stopped this; a person approved it."
		if test.state == "unavailable" {
			note = "The AI check had not cleared this; a person approved it."
		}
		if got.written["ai_check"] != test.state || got.written["note"] != note {
			t.Errorf("%s: the agent got ai_check %v and note %v, want %s and %q", test.file, got.written["ai_check"], got.written["note"], test.state, note)
		}
	}

	asked, checks := c.ai.heard()
	requireTexts(t, asked, "⟦hidden", "touch hidden")
	requireNoText(t, asked, fakeSecret, "touch plain", "web-1")
	if len(checks) != 7 { // one for each request but the first and the last
		t.Errorf("%d checks, want 7", len(checks))
	}
}

func TestAICheckFifthStop(t *testing.T) {
	t.Parallel()
	c := newChecked(t)
	c.granted(grantRule)
	c.ai.answers(vetoes)
	for n := 1; n <= 5; n++ {
		file := fmt.Sprint("stop", n)
		end := " for this grant."
		if n == 5 {
			end = ": this grant has ended. Each change asks you again."
		}
		call := c.runs("touch " + file)
		c.stopped(file, "STOPPED BY THE AI CHECK.", fmt.Sprintf("Stop %d of 5%s", n, end)).deny()
		c.ends(call).requireRefused(t, "approval_denied")
		c.requireFile(file, false)
	}

	c.ai.answers(clears)
	call := c.runs("touch sixth")
	card := c.stopped("sixth")
	requireNoText(t, card.text, "AI CHECK", "AI check")
	// The AI still gives its advice for the card, but it checks nothing.
	if _, checks := c.ai.heard(); len(checks) != 5 {
		t.Errorf("%d checks, want 5", len(checks))
	}
	card.approve()
	c.ends(call).requireRan(t)
	c.requireFile("sixth", true)
}

func TestAICheckGrantRevokedMeanwhile(t *testing.T) {
	t.Parallel()
	c := newChecked(t)
	c.granted(grantRule)
	thinks := make(chan struct{})
	c.ai.answers(func(w http.ResponseWriter, r *http.Request) { <-thinks; clears(w, r) })
	think := sync.OnceFunc(func() { close(thinks) })
	t.Cleanup(think)
	call := c.runs("touch ended")
	eventually(t, "the question to the AI", func() bool { _, checks := c.ai.heard(); return len(checks) == 1 })
	if got := c.ends(c.start("revoke_grant", map[string]any{"alias": "web-1"})); got.failed {
		t.Fatalf("revoke: %s", got.text)
	}
	if cards := c.signer.open(); len(cards) != 0 {
		t.Errorf("a card during the check: %s", cards[0].text)
	}
	think()
	c.stopped("ended", "Your grant ended while the AI check ran. Nothing is signed unless you approve.").deny()
	c.ends(call).requireRefused(t, "approval_denied")
	c.requireFile("ended", false)
}

func TestAICheckWithoutAProvider(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("", "web-1", web)
	l.enrolled("web-1")
	l.agent("").call("request_grant", grantFor(grantRule)).requireRefused(t, "ai_check_unavailable", "can't check standing instructions. Ask the user.")
	requireNoCard(t, l.signer)
}
