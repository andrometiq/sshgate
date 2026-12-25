package hosted

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const ciKey, otherAgentKey = sqlitestore.AgentTokenPrefix + "ci", sqlitestore.AgentTokenPrefix + "other"

// newAgentFixture is newAskFixture with two keys for agents. The clock shows the
// real time, which an agent's side takes for its ask and for the signature's end.
func newAgentFixture(t *testing.T) machineFixture {
	t.Helper()
	f := newAskFixture(t)
	f.clock.Advance(time.Since(statetest.T0))
	for id, key := range map[string]string{"ci": ciKey, "other-agent": otherAgentKey} {
		if err := f.db.AddAgentClient(context.Background(), id, tokenSHA256(key), "other", f.clock.Wall()); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// post is one JSON body to /mcp, as curl sends it.
func (f machineFixture) post(ctx context.Context, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, "POST", "/mcp", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	return w
}

type toolAnswer struct{ Status, Message, Ticket, Line, Refused string }

func toolCall(name string, arguments map[string]any) string {
	params, _ := json.Marshal(mcpsdk.CallToolParams{Name: name, Arguments: arguments})
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + string(params) + `}`
}

// use calls a tool. Refused is the text of a call that failed.
func (f machineFixture) use(t *testing.T, key, name string, arguments map[string]any) toolAnswer {
	t.Helper()
	w := f.post(context.Background(), key, toolCall(name, arguments))
	var body struct {
		Result struct {
			IsError           bool
			StructuredContent toolAnswer
			Content           []struct{ Text string }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || len(body.Result.Content) != 1 {
		t.Errorf("%s: %d %s", name, w.Code, w.Body)
		return toolAnswer{}
	}
	if body.Result.IsError {
		return toolAnswer{Refused: body.Result.Content[0].Text}
	}
	return body.Result.StructuredContent
}

var webChange = map[string]any{"server": "web-1", "command": "systemctl restart nginx", "reason": "load new config"}

// askedBy is the ticket of a request of key.
func (f machineFixture) askedBy(t *testing.T, key string) string {
	t.Helper()
	asked := f.use(t, key, "request_signature", webChange)
	if asked.Status != "waiting" || asked.Ticket == "" {
		t.Fatalf("asked: %+v", asked)
	}
	return asked.Ticket
}

// approveTicket is a person's yes to the request of ticket, and a signer that counts.
func (f machineFixture) approveTicket(t *testing.T, client, ticket string) (minted *int) {
	t.Helper()
	id, _, _ := strings.Cut(ticket, ".")
	f.decideKey(t, sqlitestore.V2Key{ClientID: client, RequestID: id}, ap.VoteApprove)
	minted = new(int)
	f.e.config.Minter = approvalMintFunc(func(_ context.Context, plan ap.ApprovalPlanV1, _ ap.MintSpec) ([]string, error) {
		*minted++
		now := time.Now().Unix()
		line, err := sigwire.EncodeSigned(make([]byte, 64), sigwire.SigPayload{Cmd: plan.CommandJob.Steps[0].ExactCommand, TS: now, Exp: now + 60, Nonce: strings.Repeat("A", 22),
			Host: "SHA256:x", V: sigwire.EnvelopeV2, Ctx: string(sigwire.ContextExec), Kid: strings.Repeat("a", 16), User: "deploy"})
		return []string{line}, err
	})
	return minted
}

type agentTransport string

func (key agentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = "signer.example"
	r.Header.Set("Authorization", "Bearer "+string(key))
	return http.DefaultTransport.RoundTrip(r)
}

// The whole way with a real client. Like the TLS proxy, it reaches the signer at a
// loopback address under a public name.
func TestAgentTools(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	server := httptest.NewServer(f.s)
	defer server.Close()
	session, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "agent", Version: "1"}, nil).
		Connect(t.Context(), &mcpsdk.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTransport(ciKey)}}, nil)
	if err != nil {
		mutationEffect(t, "tools-behind-a-proxy", "%v", err)
	}
	defer session.Close()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if tool.Name == "pick_up_signature" && !strings.Contains(tool.Description, "waits up to 55 seconds") {
			t.Errorf("%s: %s", tool.Name, tool.Description)
		}
	}
	if want := []string{"cancel_request", "pick_up_signature", "request_signature"}; !slices.Equal(names, want) {
		t.Errorf("tools %v, want %v", names, want)
	}
	call := func(name string, arguments map[string]any) (out toolAnswer) {
		t.Helper()
		result, err := session.CallTool(t.Context(), &mcpsdk.CallToolParams{Name: name, Arguments: arguments})
		if err != nil || result.IsError {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		if err := json.Unmarshal([]byte(result.Content[0].(*mcpsdk.TextContent).Text), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ticket := map[string]any{"ticket": call("request_signature", webChange).Ticket, "wait_seconds": 0}
	if out := call("pick_up_signature", ticket); out.Status != "waiting" || out.Line != "" {
		t.Errorf("before the decision: %+v", out)
	}
	f.approveTicket(t, "ci", ticket["ticket"].(string))
	signed := call("pick_up_signature", ticket)
	if _, p, err := sigwire.DecodeSigned(signed.Line); signed.Status != "signed" || err != nil || p.Cmd != webChange["command"] {
		t.Errorf("signed %+v, %v", signed, err)
	}
	delete(ticket, "wait_seconds")
	if out := call("cancel_request", ticket); out.Status != "picked_up" || !strings.Contains(out.Message, "too late") {
		t.Errorf("cancel: %+v", out)
	}
}

func TestAgentToolsRefusals(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	for want, change := range map[string]map[string]any{
		"is read-only on the signer's list":  {"server": "mirror"},
		"is not a name on the signer's list": {"server": "web-9"},
		"the command is blank":               {"command": ""},
		"command is 4097 bytes":              {"command": strings.Repeat("x", 4097)},
	} {
		arguments := map[string]any{"server": "web-1", "command": "true", "reason": "x"}
		for k, v := range change {
			arguments[k] = v
		}
		if got := f.use(t, ciKey, "request_signature", arguments); !strings.Contains(got.Refused, want) {
			t.Errorf("%v: %+v, want %q", change, got, want)
		}
	}

	small := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	deep := func(n int) string {
		return `{"jsonrpc":"2.0","id":1,"method":"ping","x":` + strings.Repeat("[", n) + strings.Repeat("]", n) + "}"
	}
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"one call": {small, 200},
		"64 KiB":   {small + strings.Repeat(" ", 64<<10-len(small)), 200},
		"65 KiB":   {small + strings.Repeat(" ", 65<<10-len(small)), 413},
		"batch":    {"\r\n\t [" + small + "," + small + "]", 400},
		"not JSON": {"x", 400},
		"empty":    {"", 400},
		"depth 32": {deep(31), 200},
		"depth 33": {deep(32), 400},
		// Two braces, four names, three values, two brackets.
		"256 values": {`{"jsonrpc":"2.0","id":1,"method":"ping","x":[0` + strings.Repeat(",0", 244) + "]}", 200},
		"257 values": {`{"jsonrpc":"2.0","id":1,"method":"ping","x":[0` + strings.Repeat(",0", 245) + "]}", 400},
		"batch end":  {small + "[" + small + "]", 200}, // the SDK reads one value
	} {
		if w := f.post(context.Background(), ciKey, c.body); w.Code != c.want {
			t.Logf("%s: %d %s, want %d", name, w.Code, w.Body, c.want)
			t.Errorf("MUTATION-EFFECT mcp-body-%s", strings.ReplaceAll(name, " ", "-"))
		}
	}
}

func TestAgentToolsLimit(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	for i := range 600 {
		if w := f.post(context.Background(), ciKey, "["); w.Code != 400 {
			t.Fatalf("call %d: %d %s", i, w.Code, w.Body)
		}
	}
	if w := f.post(context.Background(), ciKey, "["); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		mutationEffect(t, "mcp-without-a-limit", "call 601: %d %s", w.Code, w.Body)
	}
	if w := f.post(context.Background(), otherAgentKey, "["); w.Code != 400 {
		t.Errorf("another key: %d %s", w.Code, w.Body)
	}
}

// A key for agents opens /mcp and nothing else, and no other key opens /mcp.
func TestAgentKeys(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	closed := func(key string) {
		t.Helper()
		for _, target := range []string{"POST /v1/sign", "GET /v1/poll/x", "GET /v1/audit", "GET /v2/x", "GET " + aw.HostedRoot, "POST " + aw.HostedRoot,
			"POST " + aw.HostedRoot + "/wait", "GET " + aw.HostedRoot + "/signing-keys", "POST " + aw.HostedRoot + "/server-lookup", "POST " + aw.HostedRoot + "/server-report",
			"POST " + aw.HostedRoot + "/read-lease", "POST " + askTarget, "GET " + aw.HostedRoot + "/" + statetest.ID(1), "POST " + aw.HostedRoot + "/" + statetest.ID(1) + "/claim",
			"POST " + aw.HostedRoot + "/" + statetest.ID(1) + "/report", "POST " + aw.HostedRoot + "/" + statetest.ID(1) + "/cancel", "GET /ui/clients", "GET /ui/pending"} {
			method, path, _ := strings.Cut(target, " ")
			if w := f.do(key, method, path, nil); w.Code != 401 {
				mutationEffect(t, "agent-key-on-another-route", "%s: %d %s", target, w.Code, w.Body)
			}
		}
	}
	closed(ciKey)
	f.rotate(t, "ci", ciKey+"-new")
	closed(ciKey + "-new")
	if w := f.post(context.Background(), ciKey+"-new", ping); w.Code != 200 {
		t.Errorf("the new key: %d %s", w.Code, w.Body)
	}
	f.revoke(t, "other-agent")
	for name, key := range map[string]string{"none": "", "unknown": sqlitestore.AgentTokenPrefix + "x", "of the key file": clientKey, "of a machine": laptopKey,
		"replaced": ciKey, "revoked": otherAgentKey, "a hash": tokenSHA256(ciKey + "-new")} {
		w := f.post(context.Background(), key, ping)
		if w.Code == 200 {
			mutationEffect(t, "mcp-opens-to-any-key", "%s: %s", name, w.Body)
		}
		requirePlain401(t, w)
	}
}

// Whoever holds the ticket owns the request, but only with the key that asked.
func TestAgentTicketsOfOthers(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	ticket := f.askedBy(t, ciKey)
	minted := f.approveTicket(t, "ci", ticket)
	arguments := map[string]any{"ticket": ticket}
	for _, name := range []string{"pick_up_signature", "cancel_request"} {
		if got := f.use(t, otherAgentKey, name, arguments); !strings.HasPrefix(got.Refused, "the signer doesn't know this ticket") {
			mutationEffect(t, "ticket-with-another-key", "%s: %+v", name, got)
		}
	}
	if got := f.use(t, ciKey, "cancel_request", map[string]any{"ticket": ticket[:len(ticket)-64] + strings.Repeat("0", 64)}); !strings.HasPrefix(got.Refused, "the signer doesn't know this ticket") {
		t.Errorf("the right ID with a wrong token: %+v", got)
	}
	if got := f.use(t, ciKey, "pick_up_signature", arguments); got.Status != "signed" || *minted != 1 {
		t.Errorf("the owner: %+v, %d signed", got, *minted)
	}
}

// A key that is shut out during a pick-up gets no signature and no state.
func TestAgentKeyEndsDuringPickUp(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*testing.T, machineFixture, string){
		"revoked": func(t *testing.T, f machineFixture, _ string) {
			f.revoke(t, "ci")
			if err := f.e.endRevokedClients(context.Background()); err != nil { // the worker, every second
				t.Error(err)
			}
		},
		"rotated": func(t *testing.T, f machineFixture, ticket string) {
			f.rotate(t, "ci", ciKey+"-new")
			f.approveTicket(t, "ci", ticket)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAgentFixture(t)
			ticket := f.askedBy(t, ciKey)
			answer := make(chan toolAnswer, 1)
			go func() {
				answer <- f.use(t, ciKey, "pick_up_signature", map[string]any{"ticket": ticket, "wait_seconds": 12})
			}()
			f.awaitWaiter(t)
			end(t, f, ticket)
			if got := <-answer; !strings.Contains(got.Refused, "no longer accepts this login") {
				mutationEffect(t, "pick-up-with-a-dead-key", "%+v", got)
			}
		})
	}
}

// Nobody would send the line that a pick-up gets for an agent that hung up.
func TestAgentHangsUp(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	server := httptest.NewServer(f.s)
	defer server.Close()
	ticket := f.askedBy(t, ciKey)
	ctx, hangUp := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		r, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/mcp", strings.NewReader(toolCall("pick_up_signature", map[string]any{"ticket": ticket, "wait_seconds": 12})))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := (&http.Client{Transport: agentTransport(ciKey)}).Do(r)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			err = fmt.Errorf("answered: %d %s", resp.StatusCode, body)
		}
		done <- err
	}()
	f.awaitWaiter(t)
	hangUp()
	if err := <-done; !strings.Contains(err.Error(), "canceled") {
		t.Fatal(err)
	}
	waits := func() int {
		f.e.mu.Lock()
		defer f.e.mu.Unlock()
		return len(f.e.waiters)
	}
	for deadline := time.Now().Add(5 * time.Second); waits() > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			mutationEffect(t, "signs-for-nobody", "the pick-up still waits")
		}
	}
}
