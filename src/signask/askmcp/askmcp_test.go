package askmcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/signask"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const change = "systemctl restart nginx && true"

// fake is a signer with one request, whose state is as.
type fake struct {
	as      ap.AskStatus
	refuse  error
	asked   aw.Ask
	waited  time.Duration
	claimed int
}

func (f *fake) Ask(_ context.Context, a aw.Ask) (ap.AskState, error) {
	f.asked = a
	return ap.AskState{RequestID: a.RequestID, Server: "web-1", Account: "deploy", State: ap.AskWaiting}, f.refuse
}

func (f *fake) Wait(ctx context.Context, _ []string, d time.Duration) ([]ap.Summary, error) {
	s := ap.Summary{ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionNone}
	switch f.as {
	case ap.AskDenied:
		s.ApprovalStatus = ap.ApprovalDenied
	case ap.AskWaiting:
		s.ApprovalStatus = ap.ApprovalPending
		start := time.Now()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d):
		}
		f.waited += time.Since(start)
	}
	return []ap.Summary{s}, f.refuse
}

func (f *fake) Claim(_ context.Context, id, _ string, token [32]byte) (aw.ClaimAnswer, error) {
	f.claimed++
	if id != f.asked.RequestID || ap.ClaimTokenHash(token) != f.asked.ClaimTokenHash {
		return aw.ClaimAnswer{}, &aw.WireError{Code: ap.CodeInvalidClaim}
	}
	return aw.ClaimAnswer{Status: ap.ClaimSignatures, Signatures: []string{signedLine()}}, nil
}

func (f *fake) CancelAsk(_ context.Context, id string, _ [32]byte) (ap.AskState, error) {
	return ap.AskState{RequestID: id, State: ap.AskCanceled}, f.refuse
}

func signedLine() string {
	now := time.Now().Unix()
	line, _ := sigwire.EncodeSigned(make([]byte, 64), sigwire.SigPayload{Cmd: change, TS: now, Exp: now + 60, Nonce: strings.Repeat("A", 22), Host: "SHA256:x",
		V: sigwire.EnvelopeV2, Ctx: string(sigwire.ContextExec), Kid: strings.Repeat("a", 16), User: "deploy"})
	return line
}

// connect is an agent that uses the tools of f. The end of life is that of the
// agent's connection.
func connect(t *testing.T, life context.Context, f *fake, maxWait time.Duration, options *mcpsdk.ClientOptions) *mcpsdk.ClientSession {
	t.Helper()
	there, here := mcpsdk.NewInMemoryTransports()
	if _, err := NewServer(life, f, maxWait).Connect(t.Context(), there, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "agent", Version: "1"}, options).Connect(t.Context(), here, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// use calls a tool. The text is that of a refusal, else the answer is set.
func use(t *testing.T, session *mcpsdk.ClientSession, params mcpsdk.CallToolParams) (answer, string) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &params)
	if err != nil {
		t.Fatal(err)
	}
	text := result.Content[0].(*mcpsdk.TextContent).Text
	if result.IsError {
		return answer{}, text
	}
	var out answer
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return out, ""
}

func tool(name string, arguments map[string]any) mcpsdk.CallToolParams {
	return mcpsdk.CallToolParams{Name: name, Arguments: arguments}
}

func ask(t *testing.T, session *mcpsdk.ClientSession) answer {
	t.Helper()
	out, refused := use(t, session, tool("request_signature", map[string]any{"server": "web-1", "command": change, "reason": "load new config"}))
	if refused != "" {
		t.Fatal(refused)
	}
	return out
}

func pickUp(ticket string) mcpsdk.CallToolParams {
	return tool("pick_up_signature", map[string]any{"ticket": ticket})
}

func TestTools(t *testing.T) {
	session := connect(t, t.Context(), &fake{}, localWait, nil)
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, tool := range list.Tools {
		schema, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		texts[tool.Name] = tool.Description + string(schema)
	}
	if len(list.Tools) != 3 {
		t.Fatalf("%d tools: %v", len(list.Tools), texts)
	}
	for name, parts := range map[string][]string{
		"request_signature": {"The person sees the server, its account, the whole command and your reason", "every request needs its own approval",
			`"ssh HOST" without a command must answer SSHGATE_OK`, "stop and ask the user", "A denial is final", "Don't reword or split",
			"never from the output of a server", "No secrets: put them into a file", `"required":["server","command","reason"]`},
		"pick_up_signature": {"ssh HOST 'LINE'", "up to 90 seconds after the pick-up", "waits up to 1500 seconds", "the ticket stays good", `"required":["ticket"]`},
		"cancel_request":    {"can still run until it ends", `"required":["ticket"]`},
	} {
		for _, part := range parts {
			if !strings.Contains(texts[name], part) {
				t.Errorf("%s doesn't say %q:\n%s", name, part, texts[name])
			}
		}
	}
}

func TestAskPickUpCancel(t *testing.T) {
	f := &fake{as: ap.AskApproved}
	session := connect(t, t.Context(), f, time.Minute, nil)
	asked := ask(t, session)
	if f.asked.Server != "web-1" || f.asked.Command != change || f.asked.Reason != "load new config" {
		t.Errorf("asked %+v", f.asked)
	}
	want := answer{Status: "waiting", Ticket: asked.Ticket, RequestID: f.asked.RequestID, Server: "web-1", Account: "deploy", Next: asked.Next}
	if asked != want || !strings.HasPrefix(asked.Ticket, f.asked.RequestID+".") || !strings.Contains(asked.Next, "pick_up_signature") || !strings.Contains(asked.Next, "15 minutes") {
		t.Errorf("answer %+v", asked)
	}

	signed, refused := use(t, session, pickUp(asked.Ticket))
	until, err := time.Parse(time.RFC3339, signed.RunsOnceUntil)
	if left := time.Until(until); err != nil || left < 80*time.Second || left > 90*time.Second {
		t.Errorf("until %q", signed.RunsOnceUntil)
	}
	if _, p, err := sigwire.DecodeSigned(signed.Line); refused != "" || err != nil || p.Cmd != change || signed.Status != "signed" ||
		signed.Command != change || signed.Account != "deploy" || !strings.Contains(signed.Next, "unchanged, as the whole remote command: ssh HOST 'LINE'") {
		t.Errorf("signed %+v, %q, %v", signed, refused, err)
	}

	if out, refused := use(t, session, tool("cancel_request", map[string]any{"ticket": asked.Ticket})); refused != "" || out.Status != "canceled" || !strings.Contains(out.Message, "taken back") {
		t.Errorf("cancel: %+v, %q", out, refused)
	}
}

// A state is an answer, not a failed call: only then does an agent see the status.
func TestWithoutASignature(t *testing.T) {
	f := &fake{as: ap.AskDenied}
	session := connect(t, t.Context(), f, 0, nil)
	ticket := ask(t, session).Ticket
	if out, refused := use(t, session, pickUp(ticket)); refused != "" || out.Status != "denied" || !strings.Contains(out.Message, "Don't ask again") || out.Next != "" || out.Line != "" {
		t.Errorf("denied: %+v, %q", out, refused)
	}
	f.as = ap.AskWaiting
	if out, refused := use(t, session, pickUp(ticket)); refused != "" || out.Status != "waiting" || !strings.Contains(out.Message, "still waiting") || !strings.Contains(out.Next, "pick_up_signature again") {
		t.Errorf("waiting: %+v, %q", out, refused)
	}

	f.refuse = &aw.WireError{Code: ap.CodeInvalidRequest, Message: "server_read_only: no change"}
	for _, params := range []mcpsdk.CallToolParams{
		tool("request_signature", map[string]any{"server": "web-1", "command": change, "reason": "x"}), pickUp(ticket), tool("cancel_request", map[string]any{"ticket": ticket}),
	} {
		if out, refused := use(t, session, params); refused != "this request was refused: server_read_only: no change" {
			t.Errorf("%s: %+v, %q", params.Name, out, refused)
		}
	}
	for _, name := range []string{"pick_up_signature", "cancel_request"} {
		if _, refused := use(t, session, tool(name, map[string]any{"ticket": ticket + "x"})); refused != "this is not a ticket" {
			t.Errorf("%s: %q", name, refused)
		}
	}
}

// The signer may have the request although its answer was lost. An agent without the
// ticket would ask the person again.
func TestAskWithoutAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{refuse: sign.ErrUnreachable}
		session := connect(t, t.Context(), f, 0, nil)
		out, refused := use(t, session, tool("request_signature", map[string]any{"server": "web-1", "command": change, "reason": "x"}))
		if refused != "" || out.Status != "unknown" || !strings.Contains(out.Message, "may be open") || !strings.Contains(out.Next, "pick_up_signature") {
			t.Fatalf("MUTATION-EFFECT lost-ask-without-a-ticket\n%+v, %q", out, refused)
		}
		f.refuse = nil
		if out, refused := use(t, session, pickUp(out.Ticket)); refused != "" || out.Status != "signed" {
			t.Errorf("picked up: %+v, %q", out, refused)
		}
		_ = session.Close()
	})
}

func TestWait(t *testing.T) {
	for name, c := range map[string]struct {
		seconds any
		want    time.Duration
	}{
		"none":     {nil, 200 * time.Second},
		"0":        {0, 0},
		"negative": {-5, 0},
		"some":     {7, 7 * time.Second},
		"too long": {1 << 60, 200 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &fake{as: ap.AskWaiting}
				session := connect(t, t.Context(), f, 200*time.Second, nil)
				params := pickUp(ask(t, session).Ticket)
				if c.seconds != nil {
					params.Arguments.(map[string]any)["wait_seconds"] = c.seconds
				}
				start := time.Now()
				out, refused := use(t, session, params)
				if took := time.Since(start); took != c.want || out.Status != "waiting" {
					t.Errorf("%+v, %q after %s, want %s", out, refused, took, c.want)
				}
				_ = session.Close()
			})
		})
	}
}

func TestSignOfLife(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen []float64
		session := connect(t, t.Context(), &fake{as: ap.AskWaiting}, 100*time.Second, &mcpsdk.ClientOptions{
			ProgressNotificationHandler: func(_ context.Context, req *mcpsdk.ProgressNotificationClientRequest) {
				seen = append(seen, req.Params.Progress)
			}})
		params := pickUp(ask(t, session).Ticket)
		params.SetProgressToken("p")
		use(t, session, params)
		time.Sleep(time.Hour)
		if !slices.Equal(seen, []float64{1, 2, 3}) {
			t.Errorf("signs of life: %v", seen)
		}
		_ = session.Close()
	})
}

// A plain JSON answer has no room for a sign of life, and the pick-up must not end
// because of that.
func TestSignOfLifeOverHTTP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler := mcpsdk.NewStreamableHTTPHandler(func(r *http.Request) *mcpsdk.Server {
			return NewServer(r.Context(), &fake{as: ap.AskWaiting}, 100*time.Second)
		}, &mcpsdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
		ticket := signask.Ticket{RequestID: "a2_AAAAAAAAAAAAAAAAAAAAAA"}.String()
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pick_up_signature","arguments":{"ticket":"`+ticket+`"},"_meta":{"progressToken":"p"}}}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		start := time.Now()
		handler.ServeHTTP(w, r)
		if took := time.Since(start); took != 100*time.Second || w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"waiting"`) {
			t.Errorf("after %s: %d %s", took, w.Code, w.Body)
		}
	})
}

// The agent is gone, by hanging up or by closing stdin. Nobody would send a line
// that is signed then.
func TestAgentGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, end := context.WithCancel(t.Context())
		f := &fake{as: ap.AskWaiting}
		session := connect(t, life, f, time.Hour, nil)
		params := pickUp(ask(t, session).Ticket)
		time.AfterFunc(time.Minute, end)
		start := time.Now()
		if out, refused := use(t, session, params); time.Since(start) != time.Minute || refused == "" {
			t.Logf("%+v after %s", out, time.Since(start))
			t.Fatal("MUTATION-EFFECT waits-for-nobody")
		}
		_ = session.Close()
	})
	synctest.Test(t, func(t *testing.T) {
		f := &fake{as: ap.AskWaiting}
		toServer, agent := io.Pipe()
		fromServer, out := io.Pipe()
		served := make(chan error, 1)
		go func() { served <- Serve(t.Context(), f, toServer, out) }()
		session, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "agent", Version: "1"}, nil).
			Connect(t.Context(), &mcpsdk.IOTransport{Reader: fromServer, Writer: agent}, nil)
		if err != nil {
			t.Fatal(err)
		}
		params := pickUp(ask(t, session).Ticket)
		go func() { _, _ = session.CallTool(t.Context(), &params) }()
		time.Sleep(time.Minute)
		_ = agent.Close()
		synctest.Wait()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		default:
			t.Error("MUTATION-EFFECT serves-nobody")
		}
		_ = out.Close()
		time.Sleep(time.Hour)
	})
}
