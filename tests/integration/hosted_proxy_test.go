// The MCP tools through a backend=hosted daemon (spec A12 Tests, S:1933-1934;
// A12 contract, L:335; C-61).
//
// The local daemon is built as main.go builds backend=hosted: a signerkit
// Service on a HostedServerBackend with an ApprovalRuntime whose forwarder is
// that backend, behind the daemon socket. The MCP tools reach it through the
// real sign.ApprovalClient. Two tests:
//
//   - Older hosted server: A12's captured answers of an older server to
//     POST /v2/approvals (policy plane attached and not) are replayed behind
//     the daemon. Every tool that submits ends signer_incompatible, with one
//     HTTP call, one refused{signer_incompatible} audit row, and nothing
//     dispatched.
//   - Contention (C-61): an in-process hosted.Server on a file-backed store,
//     with a second connection holding the writer once during each of
//     Submit, Claim and Report. The run tool's own coordinator resends after
//     each busy answer; the recording transport under the proxy shows every
//     resent body byte-identical; there is one record, one signature set and
//     one accepted report, and the proxy wrote one refused{busy} row per busy.
//
// Neither test needs Docker. All components are built through public
// constructors; the hosted pieces are test-only imports (A12's reference
// harness is tests/hostedproxy/harness_test.go).
package integration_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	sk "github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	hostedFingerprint  = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	hostedFingerprint2 = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

// --- the backend=hosted daemon ------------------------------------------------

type hostedDaemon struct {
	socket, audit string
}

// startHostedDaemon serves a backend=hosted daemon on a socket, its HTTP
// going through rt to baseURL.
func startHostedDaemon(t *testing.T, baseURL string, rt http.RoundTripper) hostedDaemon {
	t.Helper()
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	audit, err := sk.OpenAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backend := &sk.HostedServerBackend{BaseURL: baseURL, APIKey: "test-key", ClientID: "client", HTTPClient: &http.Client{Transport: rt}}
	svc, err := sk.New(sk.Config{Signer: key, Backend: backend, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := sk.NewApprovalRuntime(sk.ApprovalRuntimeConfig{Forwarder: backend})
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.AttachApprovals(runtime); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "daemon.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- (&sk.Server{Path: socket, Handler: svc, HandlerTimeout: sigwire.SignerHandlerTimeout}).Listen(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		runtime.Close()
		svc.Close()
		audit.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hosted daemon socket did not become ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return hostedDaemon{socket: socket, audit: auditPath}
}

// awaitTransitions waits until the proxy's audit holds n rows (a handler may
// still be writing its fail-open row after the client has its frame), then
// returns their transitions.
func (d hostedDaemon) awaitTransitions(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := d.transitions(t)
		if len(got) >= n || time.Now().After(deadline) {
			time.Sleep(50 * time.Millisecond) // a row beyond n would show here
			return d.transitions(t)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// transitions lists the proxy's audit rows' approval transitions.
func (d hostedDaemon) transitions(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(d.audit)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var ev sk.AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("audit row %s: %v", line, err)
		}
		if ev.Approval == nil {
			t.Fatalf("audit row without approval metadata: %s", line)
		}
		out = append(out, ev.Approval.Transition)
	}
	return out
}

// countingPhased honours the pre-start guard, prints "done" and exits 0.
type countingPhased struct {
	calls atomic.Int32
	mu    sync.Mutex
	wires []string
}

func (p *countingPhased) RunPhasedTo(_ context.Context, _, _ string, _ int, wire string, _ io.Reader, guard func() error, stdout, _ io.Writer) (int, error) {
	p.calls.Add(1)
	p.mu.Lock()
	p.wires = append(p.wires, wire)
	p.mu.Unlock()
	if guard != nil {
		if err := guard(); err != nil {
			return 0, err
		}
	}
	io.WriteString(stdout, "done\n")
	return 0, nil
}

// noSSH records and fails any unsigned SSH call: no host is reachable in
// these tests.
type noSSH struct {
	mu   sync.Mutex
	cmds []string
}

func (s *noSSH) Run(_ context.Context, _, _ string, _ int, cmd string) ([]byte, []byte, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)
	return nil, nil, 0, errors.New("no unsigned SSH in this test")
}

func (s *noSSH) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.cmds)
}

// hostedRunner is a Runner on two registered hosts whose approvals go through
// the daemon socket.
func hostedRunner(t *testing.T, socket string, approvals tools.ApprovalClient) (*tools.Runner, *countingPhased, *noSSH) {
	t.Helper()
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	hosts := []struct {
		alias string
		host  string
		fp    string
	}{
		{"h1", "192.0.2.10", hostedFingerprint},
		{"h2", "192.0.2.11", hostedFingerprint2},
	}
	for _, h := range hosts {
		if err := servers.Add(h.alias, registry.Entry{Host: h.host, Port: 22, User: "deploy", Fingerprint: h.fp, AddedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	gate := filepath.Join(t.TempDir(), "gate")
	if err := os.WriteFile(gate, []byte("gate binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	phased, ssh := &countingPhased{}, &noSSH{}
	if approvals == nil {
		approvals = &signpkg.ApprovalClient{SocketPath: socket}
	}
	return &tools.Runner{
		Servers:        servers,
		Sign:           &signpkg.Client{SocketPath: socket, Timeout: 15 * time.Second},
		Approvals:      approvals,
		SSH:            ssh,
		Phased:         phased,
		WriteTTLSec:    60,
		SignerSockPath: socket,
		StagedGatePath: gate,
	}, phased, ssh
}

// --- older hosted server through the MCP tools --------------------------------

type olderAnswer struct {
	Method string      `json:"method"`
	Target string      `json:"target"`
	Status int         `json:"status"`
	Header http.Header `json:"header"`
	Body   string      `json:"body"`
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestHostedProxyOlderServerThroughMCPTools runs A12's older-server fixtures
// through every MCP tool that submits (S:1933-1934): the tools only reach the
// other five routes after a Submit that an older server cannot accept. The
// command_job tools (run, run_batch, revoke_server, update_gate) are forwarded
// and meet the older answer; the proxy refuses the grant and the transfer
// itself (hosted v2 serves command_job only) before any HTTP call. Either way
// the agent gets signer_incompatible and nothing runs.
func TestHostedProxyOlderServerThroughMCPTools(t *testing.T) {
	raw, err := os.ReadFile("../hostedproxy/testdata/older-a8fc4d5.json")
	if err != nil {
		t.Fatal(err)
	}
	var captured map[string][]olderAnswer
	if err = json.Unmarshal(raw, &captured); err != nil {
		t.Fatal(err)
	}
	if len(captured) != 2 || len(captured["policy-absent"]) != 6 || len(captured["policy-attached"]) != 6 {
		t.Fatalf("fixture shape: %d modes", len(captured))
	}
	const reason = "older hosted server check"
	calls := []struct {
		tool      string
		forwarded bool
		call      func(context.Context, *tools.Runner) (*tools.Denial, error)
	}{
		{"run", true, func(ctx context.Context, r *tools.Runner) (*tools.Denial, error) {
			out, err := r.Run(ctx, tools.RunInput{Alias: "h1", Command: "systemctl restart app", Reason: reason})
			return out.Denial, err
		}},
		{"run_batch", true, func(ctx context.Context, r *tools.Runner) (*tools.Denial, error) {
			out, err := r.RunBatch(ctx, tools.RunBatchInput{Alias: "h1", Commands: []string{"systemctl restart app", "systemctl restart worker"}, Reason: reason})
			return out.Denial, err
		}},
		{"revoke_server", true, func(ctx context.Context, r *tools.Runner) (*tools.Denial, error) {
			out, err := r.RevokeServer(ctx, tools.RevokeServerInput{Alias: "h1", Reason: reason})
			return out.Denial, err
		}},
		{"update_gate", true, func(ctx context.Context, r *tools.Runner) (*tools.Denial, error) {
			out, err := r.UpdateGate(ctx, tools.UpdateGateInput{Alias: "h1", Reason: reason})
			return out.Denial, err
		}},
		{"request_grant", false, func(ctx context.Context, r *tools.Runner) (*tools.Denial, error) {
			out, err := r.RequestGrant(ctx, tools.RequestGrantInput{Alias: "h1", Scope: "commands", Commands: []string{"systemctl restart app"}, DurationHours: 1, Reason: reason})
			return out.Denial, err
		}},
		{"transfer", false, func(ctx context.Context, r *tools.Runner) (*tools.Denial, error) {
			out, err := r.Transfer(ctx, tools.TransferInput{SrcAlias: "h1", SrcPath: "/etc/app/secret", DestAlias: "h2", DestPath: "/etc/app/secret", Reason: reason})
			return out.Denial, err
		}},
	}
	for mode, answers := range captured {
		submit := answers[0] // A12's order: submit-write, get, list-first, wait, claim, report
		target, err := url.Parse(submit.Target)
		if err != nil || submit.Method != http.MethodPost || target.Path != aw.HostedRoot {
			t.Fatalf("%s: first capture is %s %s; want POST %s", mode, submit.Method, submit.Target, aw.HostedRoot)
		}
		for _, c := range calls {
			t.Run(mode+"/"+c.tool, func(t *testing.T) {
				var hits atomic.Int32
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					hits.Add(1)
					if r.Method != submit.Method || r.URL.Path != target.Path {
						t.Errorf("route %s %s; want %s %s", r.Method, r.URL.Path, submit.Method, target.Path)
					}
					return &http.Response{StatusCode: submit.Status, Header: submit.Header.Clone(), Body: io.NopCloser(strings.NewReader(submit.Body)), Request: r}, nil
				})
				d := startHostedDaemon(t, "https://signer.example", rt)
				runner, phased, ssh := hostedRunner(t, d.socket, nil)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				denial, err := c.call(ctx, runner)
				// run_batch keeps its never-dispatched contract: Denied with a
				// nil error (D21).
				if (err == nil && c.tool != "run_batch") || denial == nil || denial.VerdictClass != tools.VerdictSignerIncompatible {
					t.Fatalf("%s: denial %+v err %v; want %s", c.tool, denial, err, tools.VerdictSignerIncompatible)
				}
				code, calls := ap.CodeSignerIncompatible, int32(1)
				if !c.forwarded {
					code, calls = ap.CodeInvalidRequest, 0
				}
				if n := hits.Load(); n != calls {
					t.Errorf("HTTP calls %d; want %d", n, calls)
				}
				// Gate reads before the Submit: update_gate's unsigned
				// SSHGATE_VERSION probe (the running revision, update_gate.go), and
				// for requests that need v2 signatures one SSHGATE_JAIL probe per
				// host (v0.4 §3.5).
				probes := []string{}
				switch c.tool {
				case "update_gate":
					probes = []string{"SSHGATE_VERSION"}
				case "run", "run_batch", "request_grant":
					probes = []string{"SSHGATE_JAIL"}
				case "transfer":
					probes = []string{"SSHGATE_JAIL", "SSHGATE_JAIL"}
				}
				if phased.calls.Load() != 0 || !slices.Equal(append([]string{}, ssh.seen()...), probes) {
					t.Errorf("dispatches %d, unsigned SSH %q; want none and %q", phased.calls.Load(), ssh.seen(), probes)
				}
				want := []string{"refused{" + string(code) + "}"}
				if got := d.awaitTransitions(t, 1); !slices.Equal(got, want) {
					t.Errorf("proxy audit %v; want %v", got, want)
				}
			})
		}
	}
}

// --- contention through the proxy (C-61) --------------------------------------

type hpFreezer struct{}

func (hpFreezer) Freeze(_ context.Context, d ap.ApprovalDraft, client, sub string, now time.Time, _ lifecycle.ServerView) (ap.ApprovalPlanV1, error) {
	return ap.FreezeDraft(d, ap.FreezeInputs{RequesterPrincipal: client, RequesterSub: sub, Now: now, Validity: ap.ValidityMin})
}

type hpSnapshot struct{}

func (hpSnapshot) BuildSnapshot(_ context.Context, p ap.ApprovalPlanV1) ([]byte, string, error) {
	snapshot, err := hosted.BuildApprovalSnapshot(p)
	if err != nil {
		return nil, "", err
	}
	view, err := approvalreview.BuildView(snapshot, approvalreview.Assist{State: ap.AssistPreparing})
	if err != nil {
		return nil, "", err
	}
	body, err := snapshot.Encode()
	return body, view.Reason, err
}

type hpMinter struct {
	lifecycle.Minter
	count atomic.Int32
}

func (m *hpMinter) Mint(ctx context.Context, p ap.ApprovalPlanV1, spec ap.MintSpec) ([]string, error) {
	m.count.Add(1)
	return m.Minter.Mint(ctx, p, spec)
}

type hpRecorder struct {
	next   http.RoundTripper
	mu     sync.Mutex
	bodies map[string][][]byte
}

func (r *hpRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
		req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	r.mu.Lock()
	r.bodies[req.Method+" "+req.URL.Path] = append(r.bodies[req.Method+" "+req.URL.Path], bytes.Clone(body))
	r.mu.Unlock()
	return r.next.RoundTrip(req)
}

func (r *hpRecorder) recorded(key string) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.bodies[key]...)
}

// hostedAuthority is an in-process hosted.Server on a file-backed store.
type hostedAuthority struct {
	t        *testing.T
	db       *sqlitestore.DB
	database string
	clock    *elapsedtest.Fake
	server   *hosted.Server
	http     *httptest.Server
	rec      *hpRecorder
	minter   *hpMinter
	session  string
}

func newHostedAuthority(t *testing.T) *hostedAuthority {
	t.Helper()
	h := &hostedAuthority{t: t, database: filepath.Join(t.TempDir(), "hosted.db"), clock: elapsedtest.NewFake(time.Now().UTC().Truncate(time.Second))}
	var err error
	if h.db, err = sqlitestore.Open(h.database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.db.Close() })
	for _, id := range []string{"client", "operator"} {
		if err = h.db.CreateUser(context.Background(), &store.User{ID: id, Username: id, Role: "operator", CreatedAt: h.clock.Wall()}); err != nil {
			t.Fatal(err)
		}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := sk.New(sk.Config{Signer: key, Audit: sk.NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	h.minter = &hpMinter{Minter: core.ApprovalMinter()}
	engine, err := hosted.NewApprovalV2Engine(hosted.ApprovalV2Config{Store: h.db, Clock: h.clock, Freezer: hpFreezer{}, SnapshotBuilder: hpSnapshot{}, Minter: h.minter, AuditSink: sk.NewAppendOnlySink(io.Discard), Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	h.server = hosted.NewServer("test-key", h.db, log.New(io.Discard, "", 0))
	h.server.MachineClientID = "client"
	h.server.RequiredApprovals = 1
	if err = h.server.AttachApprovals(engine); err != nil {
		t.Fatal(err)
	}
	auth, err := hosted.NewAuthManager(h.db, hosted.AuthConfig{RPID: "localhost", RPOrigins: []string{"https://localhost"}, SessionTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	session, err := auth.IssueSession(context.Background(), "operator")
	if err != nil {
		t.Fatal(err)
	}
	h.session = session.ID
	h.server.AttachHuman(&hosted.HumanAPI{Auth: auth, Store: h.db})
	if err = h.server.StartOrdinaryWorkers(engine); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.server.Close() })
	h.http = httptest.NewServer(h.server)
	t.Cleanup(h.http.Close)
	h.rec = &hpRecorder{next: h.http.Client().Transport, bodies: make(map[string][][]byte)}
	return h
}

func (h *hostedAuthority) row(id string) *sqlitestore.V2Row {
	h.t.Helper()
	r, err := h.db.ReadV2(context.Background(), sqlitestore.V2Key{ClientID: "client", SubPrincipal: fmt.Sprintf("local-uid:%d", os.Geteuid()), RequestID: id})
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

// approve casts the human's vote through the hosted UI once the advisory has
// frozen (A12's harness).
func (h *hostedAuthority) approve(id string) error {
	h.clock.Advance(6 * time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for h.row(id).Record.Header.Assist == nil {
		if time.Now().After(deadline) {
			return errors.New("assist did not freeze")
		}
		time.Sleep(10 * time.Millisecond)
	}
	path := "/ui/v2/request/" + h.row(id).RecordHandle
	request := func(method, path string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Origin", "https://localhost")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: hosted.SessionCookieName, Value: h.session})
		w := httptest.NewRecorder()
		h.server.ServeHTTP(w, r)
		return w
	}
	detail := request("GET", path, nil)
	if detail.Code != 200 {
		return fmt.Errorf("human detail: %d %s", detail.Code, detail.Body)
	}
	var view struct {
		VoteChallenge struct {
			Challenge string `json:"challenge"`
		} `json:"vote_challenge"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &view); err != nil {
		return err
	}
	if view.VoteChallenge.Challenge == "" {
		return errors.New("missing vote challenge")
	}
	body, _ := json.Marshal(map[string]string{"challenge": view.VoteChallenge.Challenge})
	if vote := request("POST", path+"/approve", body); vote.Code != 200 {
		return fmt.Errorf("human vote: %d %s", vote.Code, vote.Body)
	}
	return nil
}

// holdWriter holds the store's writer lock from a second connection until the
// returned release is called.
func (h *hostedAuthority) holdWriter() func() {
	h.t.Helper()
	db, err := sqlitestore.Open(h.database)
	if err != nil {
		h.t.Fatal(err)
	}
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		db.Close()
		h.t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if err := tx.Rollback(); err != nil {
				h.t.Error(err)
			}
			db.Close()
		})
	}
	h.t.Cleanup(release)
	return release
}

// contendedApprovals is the real MCP approval client; the first Claim and the
// first Report each start while the hosted writer is held. It also hands the
// submitted request id to the test, which plays the human.
type contendedApprovals struct {
	*signpkg.ApprovalClient
	h         *hostedAuthority
	submitted chan string
	mu        sync.Mutex
	held      func()
	claimed   bool
	reported  bool
	// released is the signature set the successful Claim returned; stored is
	// the hosted record's set read at that moment (a report later scrubs it).
	released, stored []string
	storeErr         error
}

func (c *contendedApprovals) hold() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held = c.h.holdWriter()
}

// release ends the current hold; the coordinator's backoff sleep calls it, so
// each busy answer is followed by a free writer.
func (c *contendedApprovals) release() {
	c.mu.Lock()
	held := c.held
	c.held = nil
	c.mu.Unlock()
	if held != nil {
		held()
	}
}

func (c *contendedApprovals) Submit(ctx context.Context, d ap.ApprovalDraft) (ap.Summary, error) {
	select {
	case c.submitted <- d.RequestID:
	default:
	}
	return c.ApprovalClient.Submit(ctx, d)
}

func (c *contendedApprovals) Claim(ctx context.Context, id, plan string, token [32]byte) (aw.ClaimAnswer, error) {
	c.mu.Lock()
	first := !c.claimed
	c.claimed = true
	c.mu.Unlock()
	if first {
		// The decision's audit event must have left the record's outbox
		// before the writer is held: until then Claim answers not_ready
		// without minting, and the held writer keeps the outbox worker from
		// ever flushing it, so the busy Claim would mint nothing (fix round N1).
		c.awaitDecisionAudited(id)
		c.hold()
	}
	answer, err := c.ApprovalClient.Claim(ctx, id, plan, token)
	if err == nil {
		row, rerr := c.h.db.ReadV2(context.Background(), sqlitestore.V2Key{ClientID: "client", SubPrincipal: fmt.Sprintf("local-uid:%d", os.Geteuid()), RequestID: id})
		c.mu.Lock()
		c.released, c.storeErr = slices.Clone(answer.Signatures), rerr
		if rerr == nil && row.Record.Payload != nil {
			c.stored = slices.Clone(row.Record.Payload.Signatures)
		}
		c.mu.Unlock()
	}
	return answer, err
}

// awaitDecisionAudited waits until id's decision is set and its audit event
// has left the outbox (approvalplan's decisionAudited), the state in which
// the hosted Claim reaches the minter.
func (c *contendedApprovals) awaitDecisionAudited(id string) {
	c.h.t.Helper()
	key := sqlitestore.V2Key{ClientID: "client", SubPrincipal: fmt.Sprintf("local-uid:%d", os.Geteuid()), RequestID: id}
	deadline := time.Now().Add(30 * time.Second)
	for {
		row, err := c.h.db.ReadV2(context.Background(), key)
		if err == nil && row.Record.Header.Decision != nil &&
			!slices.ContainsFunc(row.Record.Header.Outbox, func(e ap.OutboxEvent) bool { return e.Kind == ap.EventDecision }) {
			return
		}
		if time.Now().After(deadline) {
			c.h.t.Errorf("request %s: the decision's audit event never left the outbox (%v)", id, err)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *contendedApprovals) Report(ctx context.Context, id, plan string, token [32]byte, rep aw.Report) error {
	c.mu.Lock()
	first := !c.reported
	c.reported = true
	c.mu.Unlock()
	if first {
		c.hold()
	}
	return c.ApprovalClient.Report(ctx, id, plan, token, rep)
}

// TestHostedProxyContentionThroughRun is C-61 through A12's harness, driven by
// the run tool's own coordinator: the busy answers are resent by the
// coordinator, not by hand.
func TestHostedProxyContentionThroughRun(t *testing.T) {
	h := newHostedAuthority(t)
	d := startHostedDaemon(t, h.http.URL, h.rec)
	approvals := &contendedApprovals{ApprovalClient: &signpkg.ApprovalClient{SocketPath: d.socket}, h: h, submitted: make(chan string, 1)}
	runner, phased, _ := hostedRunner(t, d.socket, approvals)
	// One time source for the coordinator and the hosted authority, so the
	// draft's submit window is measured on the clock that checks it.
	runner.Clock = h.clock
	var sleeps atomic.Int32
	runner.SyncSleep = func(context.Context, time.Duration) error {
		sleeps.Add(1)
		approvals.release()
		return nil
	}

	approvals.hold() // Submit starts against a held writer
	type result struct {
		out tools.RunOutput
		err error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		out, err := runner.Run(ctx, tools.RunInput{Alias: "h1", Command: "systemctl restart app", Reason: "contention through the hosted proxy"})
		done <- result{out, err}
	}()

	var id string
	select {
	case id = <-approvals.submitted:
	case r := <-done:
		t.Fatalf("Run ended before submitting: %+v %v", r.out, r.err)
	case <-time.After(30 * time.Second):
		t.Fatal("no Submit")
	}
	// The human approves once the record exists (after the resent Submit).
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := h.db.ReadV2(context.Background(), sqlitestore.V2Key{ClientID: "client", SubPrincipal: fmt.Sprintf("local-uid:%d", os.Geteuid()), RequestID: id}); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the hosted record never appeared")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := h.approve(id); err != nil {
		t.Fatal(err)
	}
	var r result
	select {
	case r = <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("Run did not return")
	}
	out := r.out
	if r.err != nil || out.Denial != nil || out.ApprovalStatus != "approved" || out.ExecutionStatus != "succeeded" ||
		!slices.Equal(out.ExecutedOrdinals, []int{1}) || out.RequestID != id {
		t.Fatalf("Run = %+v, %v", out, r.err)
	}
	if phased.calls.Load() != 1 {
		t.Errorf("dispatches %d; want 1", phased.calls.Load())
	}
	if n := sleeps.Load(); n < 3 {
		t.Errorf("coordinator backoffs %d; want one per busy answer (3)", n)
	}
	for _, path := range []string{aw.HostedRoot, aw.HostedRoot + "/" + id + "/claim", aw.HostedRoot + "/" + id + "/report"} {
		bodies := h.rec.recorded("POST " + path)
		if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
			t.Errorf("POST %s: %d bodies, identical=%v; want the busy request and one byte-identical resend",
				path, len(bodies), len(bodies) == 2 && bytes.Equal(bodies[0], bodies[1]))
		}
	}
	// One signature set: the busy Claim's mint was never stored or released
	// (the minter may count it); the set the resend released is the stored
	// one, and it is what was dispatched.
	approvals.mu.Lock()
	released, stored, storeErr := approvals.released, approvals.stored, approvals.storeErr
	approvals.mu.Unlock()
	phased.mu.Lock()
	wires := slices.Clone(phased.wires)
	phased.mu.Unlock()
	if storeErr != nil || len(released) != 1 || !slices.Equal(released, stored) ||
		len(wires) != 1 || !strings.HasPrefix(wires[0], released[0]+" ") {
		t.Errorf("released %d signatures, stored %d (%v), dispatched %d; want one set, stored and dispatched",
			len(released), len(stored), storeErr, len(wires))
	}
	// With the decision audited before the first Claim (awaitDecisionAudited),
	// the hosted authority mints once per Claim it serves: the busy Claim's
	// set (minted before the store refused it, never stored or released) and
	// the resend's. Two Claims reached it, so two mints and no more; one set
	// was released (above).
	if mints, claims := h.minter.count.Load(), len(h.rec.recorded("POST "+aw.HostedRoot+"/"+id+"/claim")); mints != 2 || claims != 2 {
		t.Errorf("hosted mints %d for %d Claims; want 2 for 2 (the busy Claim's discarded set and the released one)", mints, claims)
	}
	row := h.row(id)
	if final := row.Record.Header.FinalReport; final == nil || !slices.Equal(final.ExecutedOrdinals, []int{1}) {
		t.Errorf("accepted report %+v; want one with executed [1]", final)
	}
	busy := "refused{" + string(ap.CodeBusy) + "}"
	if got := d.awaitTransitions(t, 3); !slices.Equal(got, []string{busy, busy, busy}) {
		t.Errorf("proxy audit %v; want one %s per busy answer and none for the resends", got, busy)
	}
}
