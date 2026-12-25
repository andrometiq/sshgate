package hosted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

const factorStepUpBody = `{"error":"factor step-up required"}` + "\n"

// newClientsHarness is newCancelStepUpHarness with three machines: "client-1"
// from the key file, and "laptop" and "desk", both owned by "operator". The
// admin root and the operator bob have a TOTP secret.
func newClientsHarness(t *testing.T) (h *cancelStepUpHarness, bobSecret string) {
	t.Helper()
	h = newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "clients.db"), lockoutStart())
	h.admin()
	bobSecret = h.user("bob", "bob")
	h.attachClients()
	return h, bobSecret
}

// attachClients gives the harness's server its machine clients.
func (h *cancelStepUpHarness) attachClients() {
	h.t.Helper()
	ctx := context.Background()
	h.srv.machineClients = h.db
	h.srv.Human.Engine.MachineClients = h.db
	if _, err := h.db.ImportMachineClient(ctx, "client-1", tokenSHA256("test-key"), h.now); err != nil {
		h.t.Fatal(err)
	}
	for _, name := range []string{"laptop", "desk"} {
		if err := h.db.AddMachineClient(ctx, name, tokenSHA256("key-"+name), "operator", h.now); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *cancelStepUpHarness) revokeClient(session, id, code string) *httptest.ResponseRecorder {
	body := map[string]string{}
	if code != "" {
		body["step_up_totp"] = code
	}
	return h.do("POST", "/ui/clients/"+id+"/revoke", session, body)
}

// revokedBy names who revoked each client, "" for one that works.
func (h *cancelStepUpHarness) revokedBy() string {
	h.t.Helper()
	clients, err := h.db.ListMachineClients(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	by := map[string]string{}
	for _, client := range clients {
		by[client.ID] = client.RevokedBy
	}
	return fmt.Sprintf("client-1:%s laptop:%s desk:%s", by["client-1"], by["laptop"], by["desk"])
}

// dropRole leaves id with a role that is neither operator nor admin, which the
// database refuses today.
func (h *cancelStepUpHarness) dropRole(id string) {
	h.t.Helper()
	execSQL(h.t, h.db, `DROP TRIGGER IF EXISTS users_role_update`)
	h.setRole(id, "former")
}

func (h *cancelStepUpHarness) bearer(key, method, path string) *httptest.ResponseRecorder {
	r := h.request(method, path, "", map[string]string{})
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return w
}

func requireAnswer(t *testing.T, what string, w *httptest.ResponseRecorder, code int, message string) {
	t.Helper()
	if w.Code != code || w.Body.String() != `{"error":"`+message+`"}`+"\n" {
		t.Errorf("%s: %d %s; want %d %s", what, w.Code, w.Body, code, message)
	}
}

func TestUIClientsList(t *testing.T) {
	t.Parallel()
	h, _ := newClientsHarness(t)
	ctx := context.Background()
	h.user("gone", "gone")
	bob, root, gone := h.session("bob"), h.session("root"), h.session("gone")
	h.dropRole("gone")
	expires := h.now.Add(time.Hour)
	if err := h.db.Insert(ctx, &store.Request{RequestID: "r1", ClientID: "laptop", ClientTokenSHA256: tokenSHA256("key-laptop"), Status: store.StatusPending,
		Commands: []byte(`[]`), CreatedAt: h.now, ExpiresAt: &expires, RequiredApprovals: 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.db.RevokeMachineClient(ctx, "desk", "root", h.now, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.db.AddAgentClient(ctx, "tools", tokenSHA256("sgm_key"), "operator", h.now); err != nil {
		t.Fatal(err)
	}
	at := h.now.Format(time.RFC3339)
	want := `[{"id":"client-1","owner":"","created_at":"` + at + `","token_at":"` + at + `","open_requests":0,"notice":"client-1 uses the key in the key file. Other machines that have that key count as this client, and other people can approve their own requests. If any do, give each its own key, then rotate this one."},` +
		`{"id":"desk","owner":"operator","created_at":"` + at + `","token_at":"` + at + `","open_requests":0,"revoked_at":"` + at + `","revoked_by":"root"},` +
		`{"id":"laptop","owner":"operator","created_at":"` + at + `","token_at":"` + at + `","open_requests":1},` +
		`{"id":"tools","owner":"operator","created_at":"` + at + `","token_at":"` + at + `","open_requests":0,"for_agent":true}]`
	list := func(session string) string {
		t.Helper()
		w := h.do("GET", "/ui/clients", session, nil)
		var body struct {
			Clients json.RawMessage `json:"clients"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
			t.Fatalf("list: %d %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), tokenSHA256("key-laptop")) {
			t.Error("the list holds the hash of a key")
		}
		return string(body.Clients)
	}
	for _, session := range []string{bob, root} {
		if got := list(session); got != want {
			t.Errorf("clients:\n%s\nwant\n%s", got, want)
		}
	}
	requireAnswer(t, "neither operator nor admin", h.do("GET", "/ui/clients", gone, nil), 403, "reader role required")
	requireAnswer(t, "no session", h.do("GET", "/ui/clients", "", nil), 401, "unauthorized")

	// Only with the policy plane does revoking the configured client end it.
	h.srv.policy = &PolicyAPIConfig{}
	if got := list(bob); strings.Count(got, `"policy_requester":true`) != 1 || !strings.Contains(got, `"open_requests":0,"policy_requester":true,"notice":"client-1 uses`) {
		t.Errorf("with the policy plane: %s", got)
	}
	h.srv.policy = nil

	h.srv.Human.Engine.MachineClients = nil
	requireAnswer(t, "no machine clients", h.do("GET", "/ui/clients", bob, nil), 404, "this signer has no machine clients")
	requireAnswer(t, "revoke without machine clients", h.revokeClient(bob, "laptop", ""), 404, "this signer has no machine clients")
}

func TestUIClientRevoke(t *testing.T) {
	t.Parallel()
	h, bobSecret := newClientsHarness(t)
	h.user("gone", "gone")
	bob, root, gone := h.session("bob"), h.session("root"), h.session("gone")
	h.dropRole("gone")
	bobCode := func() string { return lockoutCode(t, bobSecret, h.now) }
	next := func() { h.now = h.now.Add(31 * time.Second) } // a code works once
	open := h.revokedBy()

	unchanged := func(what string, w *httptest.ResponseRecorder, code int, message string) {
		t.Helper()
		requireAnswer(t, what, w, code, message)
		if got := h.revokedBy(); got != open {
			t.Fatalf("%s revoked: %s", what, got)
		}
	}
	unspent := func(what string, send func() *httptest.ResponseRecorder, code int, message string) {
		t.Helper()
		before := dbSnapshot(t, h.db)
		unchanged(what, send(), code, message)
		if dbSnapshot(t, h.db) != before {
			t.Errorf("%s changed the database or spent the code", what)
		}
	}
	unspent("no session", func() *httptest.ResponseRecorder { return h.revokeClient("", "laptop", bobCode()) }, 401, "unauthorized")
	unspent("another origin", func() *httptest.ResponseRecorder {
		r := h.request("POST", "/ui/clients/laptop/revoke", bob, map[string]string{"step_up_totp": bobCode()})
		r.Header.Set("Origin", "https://evil.example.com")
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, r)
		return w
	}, 403, "forbidden origin")
	unspent("neither operator nor admin", func() *httptest.ResponseRecorder { return h.revokeClient(gone, "laptop", bobCode()) }, 403, "operator or admin role required")
	unspent("unknown", func() *httptest.ResponseRecorder { return h.revokeClient(bob, "Laptop", bobCode()) }, 404, "unknown client")
	unspent("two factors", func() *httptest.ResponseRecorder {
		return h.do("POST", "/ui/clients/laptop/revoke", bob, map[string]any{"step_up_totp": bobCode(), "step_up_webauthn": map[string]any{"challenge_id": "x", "response": map[string]any{}}})
	}, 400, "supply only one step-up method")
	for _, stepUp := range []bool{true, false} {
		h.srv.Human.Cfg.RequireStepUp = stepUp
		unspent(fmt.Sprintf("no code, --require-step-up=%v", stepUp), func() *httptest.ResponseRecorder { return h.revokeClient(bob, "laptop", "") }, 401, "factor step-up required")
	}
	unchanged("wrong code", h.revokeClient(bob, "laptop", wrongLockoutCode(t, bobSecret, h.now)), 401, "factor step-up required")
	unchanged("another person's code", h.revokeClient(bob, "laptop", h.code()), 401, "factor step-up required")

	// bob doesn't own the laptop; its owner may be locked out.
	if w := h.bearer("key-laptop", "GET", "/v1/audit"); w.Code != 200 {
		t.Fatalf("the laptop before: %d %s", w.Code, w.Body)
	}
	if w := h.revokeClient(bob, "laptop", bobCode()); w.Code != 200 || w.Body.String() != `{"id":"laptop","revoked":true}`+"\n" {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	requirePlain401(t, h.bearer("key-laptop", "GET", "/v1/audit"))
	open = "client-1: laptop:bob desk:"
	if got := h.revokedBy(); got != open {
		t.Fatalf("after the revoke: %s", got)
	}
	if w := h.bearer("key-desk", "GET", "/v1/audit"); w.Code != 200 {
		t.Errorf("another machine: %d %s", w.Code, w.Body)
	}
	requireAnswer(t, "one code for two machines", h.revokeClient(bob, "desk", bobCode()), 401, "factor step-up required")
	next()
	unspent("twice", func() *httptest.ResponseRecorder { return h.revokeClient(root, "laptop", h.code()) }, 409, "already_revoked")
	if w := h.revokeClient(root, "client-1", h.code()); w.Code != 200 || h.revokedBy() != "client-1:root laptop:bob desk:" {
		t.Fatalf("an admin's revoke: %d %s, %s", w.Code, w.Body, h.revokedBy())
	}
	requirePlain401(t, h.bearer("test-key", "GET", "/v1/audit"))

	// A role taken away while the code was checked counts in the transaction.
	next()
	open = h.revokedBy()
	after := func() { h.dropRole("bob") }
	h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &after}
	unchanged("a role lost meanwhile", h.revokeClient(bob, "desk", bobCode()), 403, "operator or admin role required")
	if after != nil {
		t.Fatal("the hook never ran")
	}

	// Two people at once: one revokes, the other hears that it is done.
	next()
	after = func() {
		if err := h.db.RevokeMachineClient(context.Background(), "desk", "operator", h.now, nil); err != nil {
			t.Error(err)
		}
	}
	requireAnswer(t, "a race", h.revokeClient(root, "desk", h.code()), 409, "already_revoked")
	if got := h.revokedBy(); got != "client-1:root laptop:bob desk:operator" {
		t.Errorf("after the race: %s", got)
	}
}

func TestUIClientRevokeWithPasskey(t *testing.T) {
	t.Parallel()
	h, _ := newClientsHarness(t)
	bob := h.session("bob")
	rp, auth, cred, _ := testWA(t, h, "bob", bob)
	proof := makeStepUpPayload(t, h, bob, rp, auth, cred)
	send := func(id string) *httptest.ResponseRecorder {
		return h.do("POST", "/ui/clients/"+id+"/revoke", bob, map[string]any{"step_up_webauthn": proof})
	}
	requireAnswer(t, "unknown", send("nothing"), 404, "unknown client")
	if w := send("laptop"); w.Code != 200 || h.revokedBy() != "client-1: laptop:bob desk:" {
		t.Fatalf("passkey: %d %s, %s", w.Code, w.Body, h.revokedBy())
	}
	requireAnswer(t, "the same proof again", send("desk"), 401, "factor step-up required")
}

// A busy database must say whether the code is spent: the page keeps an unspent
// one in its box, and a spent one sent again would count as wrong.
func TestUIClientRevokeBusy(t *testing.T) {
	t.Parallel()
	for name, message := range map[string]string{
		"before the code": "busy — retry",
		"after the code":  "busy — retry with a fresh code",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, bobSecret := newClientsHarness(t)
			bob := h.session("bob")
			other, err := sqlitestore.Open(h.path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close() })
			var lock *sql.Tx
			hold := func() {
				if lock, err = other.BeginV2(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if name == "before the code" {
				hold()
			} else {
				h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &hold}
			}
			requireAnswer(t, name, h.revokeClient(bob, "laptop", lockoutCode(t, bobSecret, h.now)), 503, message)
			if err := lock.Rollback(); err != nil {
				t.Fatal(err)
			}
			if got := h.revokedBy(); got != "client-1: laptop: desk:" {
				t.Errorf("revoked: %s", got)
			}
		})
	}
}

// A stolen session within a cancel's five minutes must not lock out machines.
func TestClientRevokeIgnoresGrace(t *testing.T) {
	t.Parallel()
	h, _ := newClientsHarness(t)
	root := h.session("root")
	request := h.target("v1")
	if w := request.send(root, h.code()); w.Code != 200 {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	if w := h.target("v1").send(root, ""); w.Code != 200 {
		t.Fatalf("the grace doesn't cover a second cancel, so this test proves nothing: %d %s", w.Code, w.Body)
	}
	w := h.revokeClient(root, "laptop", "")
	if w.Code == 200 {
		mutationEffect(t, "grace-covers-revoke", "revoked without a code: %s", h.revokedBy())
	}
	if w.Code != 401 || w.Body.String() != factorStepUpBody || h.revokedBy() != "client-1: laptop: desk:" {
		t.Fatalf("revoke in the grace: %d %s, %s", w.Code, w.Body, h.revokedBy())
	}
	// Nor does a revoke open the grace.
	h.now = h.now.Add(cancelGraceFor + 31*time.Second)
	if w := h.revokeClient(root, "laptop", h.code()); w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if w := h.target("v1").send(root, ""); w.Code != 401 {
		t.Errorf("a cancel after a revoke: %d %s", w.Code, w.Body)
	}
}

// uiGet asks for a page's data as operator.
func (f machineFixture) uiGet(t *testing.T, operator, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: f.session(t, operator).ID})
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	return w
}

// jsonField returns the value at path in raw, taking the first of each list.
func jsonField(t *testing.T, raw []byte, path ...string) string {
	t.Helper()
	for _, name := range path {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
			raw = list[0]
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatalf("%s: %v in %s", name, err, raw)
		}
		raw = object[name]
	}
	return string(raw)
}

func (f machineFixture) uiField(t *testing.T, page string, path ...string) string {
	t.Helper()
	w := f.uiGet(t, "operator", page)
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", page, w.Code, w.Body)
	}
	return jsonField(t, w.Body.Bytes(), path...)
}

func TestOwnVoteHint(t *testing.T) {
	t.Parallel()
	f := ownedRequests(t)
	hint := func(operator, client string) (v1, v2 string) {
		t.Helper()
		return jsonField(t, f.uiGet(t, operator, "/ui/request/"+client).Body.Bytes(), "viewer_approval_ignored"),
			jsonField(t, f.uiGet(t, operator, "/ui/v2/request/"+f.read(t, client, 1).RecordHandle).Body.Bytes(), "viewer_approval_ignored")
	}
	for client, owner := range ownerOf {
		for _, viewer := range []string{"client", "other", "operator", "root"} {
			want := ""
			if viewer == owner {
				want = "true"
			}
			if v1, v2 := hint(viewer, client); v1 != want || v2 != want {
				t.Errorf("%s looks at %s: v1 %q, v2 %q, want %q", viewer, client, v1, v2, want)
			}
		}
	}

	// Without machine clients only the operator with the client's name is known.
	f.s.Human.Engine.MachineClients = nil
	if v1, v2 := hint("client", "client"); v1 != "true" || v2 != "true" {
		t.Errorf("without machine clients: %q, %q", v1, v2)
	}
	if v1, v2 := hint("other", "laptop"); v1 != "" || v2 != "" {
		t.Errorf("an owner nobody knows of: %q, %q", v1, v2)
	}
	f.s.Human.Engine.MachineClients = f.db

	f.s.Human.Cfg.ApprovalPolicy.AllowSelfApprove = true
	if v1, v2 := hint("other", "laptop"); v1 != "" || v2 != "" {
		t.Errorf("self-approval allowed: %q, %q", v1, v2)
	}
	f.s.Human.Cfg.ApprovalPolicy.AllowSelfApprove = false

	// The counts of the list and of the request's page.
	counts := func() string {
		t.Helper()
		type tally struct{ Approvals, Denials int }
		var rows []struct {
			RequestID string `json:"request_id"`
			Tally     *tally
		}
		if err := json.Unmarshal([]byte(f.uiField(t, "/ui/pending", "pending")), &rows); err != nil {
			t.Fatal(err)
		}
		list := "gone"
		for _, row := range rows {
			if row.RequestID == "laptop" && row.Tally != nil {
				list = fmt.Sprint(*row.Tally)
			}
		}
		detail := []byte(f.uiField(t, "/ui/request/laptop", "tally"))
		var one *tally
		if err := json.Unmarshal(detail, &one); err != nil {
			t.Fatal(err)
		}
		if one == nil {
			return list + " gone"
		}
		if !bytes.Contains(detail, []byte(`"operator":"other"`)) {
			t.Errorf("the owner's vote isn't in the list of voters: %s", detail)
		}
		return list + " " + fmt.Sprint(*one)
	}
	if err := f.db.SetRequiredApprovals(context.Background(), "laptop", 2); err != nil {
		t.Fatal(err)
	}
	f.voteV1(t, "other", "approve", "laptop")
	if got := counts(); got != "{0 0} {0 0}" {
		t.Errorf("the owner's approval is counted: %s", got)
	}
	f.voteV1(t, "operator", "approve", "laptop")
	if got := counts(); got != "{1 0} {1 0}" {
		t.Errorf("with another approval: %s", got)
	}

	// A hint that can't be read must not look like "your approval counts".
	f.exec(t, `ALTER TABLE machine_clients RENAME COLUMN owner TO gone`)
	for _, path := range []string{"/ui/request/laptop", "/ui/v2/request/" + f.read(t, "laptop", 1).RecordHandle} {
		requireAnswer(t, path+" with an unreadable owner", f.uiGet(t, "other", path), 500, "get request")
	}
}

func TestDecidedV1TallyCountsAtDecision(t *testing.T) {
	t.Parallel()
	readTally := func(t *testing.T, f machineFixture, id string) (status string, required, approvals, denials, voters int) {
		t.Helper()
		w := f.uiGet(t, "operator", "/ui/request/"+id)
		if w.Code != 200 {
			t.Fatalf("GET /ui/request/%s: %d %s", id, w.Code, w.Body)
		}
		var out struct {
			Status string `json:"status"`
			Tally  *struct {
				Required  int               `json:"required"`
				Approvals int               `json:"approvals"`
				Denials   int               `json:"denials"`
				Voters    []json.RawMessage `json:"voters"`
			} `json:"tally"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Tally == nil {
			t.Fatalf("decode tally: %v %s", err, w.Body)
		}
		return out.Status, out.Tally.Required, out.Tally.Approvals, out.Tally.Denials, len(out.Tally.Voters)
	}

	t.Run("approved with self-approval on, viewed with it off", func(t *testing.T) {
		t.Parallel()
		f := ownedRequests(t)
		f.s.Human.Cfg.ApprovalPolicy.AllowSelfApprove = true
		if w := f.voteV1(t, "other", "approve", "laptop"); w.Code != 200 {
			t.Fatalf("vote: %d %s", w.Code, w.Body)
		}
		f.s.Human.Cfg.ApprovalPolicy.AllowSelfApprove = false
		status, req, app, den, voters := readTally(t, f, "laptop")
		if status != "approved" || req != 1 || app != 1 || den != 0 || voters != 1 {
			t.Fatalf("got status=%q %d/%d denials=%d voters=%d; want approved 1/1 denials=0 voters=1", status, app, req, den, voters)
		}
		// An approved row needs no owner.
		f.exec(t, `ALTER TABLE machine_clients RENAME COLUMN owner TO gone`)
		status, req, app, den, voters = readTally(t, f, "laptop")
		if status != "approved" || req != 1 || app != 1 || den != 0 || voters != 1 {
			t.Fatalf("after owner column removed: status=%q %d/%d denials=%d voters=%d", status, app, req, den, voters)
		}
	})

	t.Run("approved with self-approval off after ignored owner vote, viewed with it on", func(t *testing.T) {
		t.Parallel()
		f := ownedRequests(t)
		if w := f.voteV1(t, "other", "approve", "laptop"); w.Code != 200 {
			t.Fatalf("owner vote: %d %s", w.Code, w.Body)
		}
		if w := f.voteV1(t, "operator", "approve", "laptop"); w.Code != 200 {
			t.Fatalf("operator vote: %d %s", w.Code, w.Body)
		}
		for _, allowSelf := range []bool{false, true} {
			f.s.Human.Cfg.ApprovalPolicy.AllowSelfApprove = allowSelf
			status, req, app, den, voters := readTally(t, f, "laptop")
			if status != "approved" || req != 1 || app != 1 || den != 0 || voters != 2 {
				t.Fatalf("allowSelf=%v: status=%q %d/%d denials=%d voters=%d; want approved 1/1 denials=0 voters=2", allowSelf, status, app, req, den, voters)
			}
		}
	})

	t.Run("not approved: an ignored vote is still left out", func(t *testing.T) {
		t.Parallel()
		f := ownedRequests(t)
		if err := f.db.SetRequiredApprovals(context.Background(), "laptop", 2); err != nil {
			t.Fatal(err)
		}
		if w := f.voteV1(t, "other", "approve", "laptop"); w.Code != 200 {
			t.Fatalf("owner approve: %d %s", w.Code, w.Body)
		}
		if w := f.voteV1(t, "operator", "deny", "laptop"); w.Code != 200 {
			t.Fatalf("operator deny: %d %s", w.Code, w.Body)
		}
		status, req, app, den, voters := readTally(t, f, "laptop")
		if status != "denied" || req != 2 || app != 0 || den != 1 || voters != 2 {
			t.Fatalf("got status=%q %d/%d denials=%d voters=%d; want denied 0/2 denials=1 voters=2", status, app, req, den, voters)
		}
	})
}

type submitAudit struct {
	signerkit.AuditSink
	lines []string
}

func (a *submitAudit) Call(_ context.Context, call signerkit.AuditCall) error {
	line, err := json.Marshal(call)
	a.lines = append(a.lines, string(line))
	return err
}

func TestClientNameShown(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	const machine, claimed, sub = "bobs-laptop", "some-other-name", "local-uid:1000" // v1Body claims the second
	f.add(t, machine, "key-bob", "other")
	audit := &submitAudit{AuditSink: signerkit.NewAppendOnlySink(io.Discard)}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if f.s.Signer, err = signerkit.New(signerkit.Config{Signer: key, Audit: audit}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.s.Signer.Close() })
	shown := func(where, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, want %s", where, got, want)
		}
	}
	const name, both = `"` + machine + `"`, `"` + machine + `\\x20sub=` + sub + `"`

	v1 := f.signV1(t, "key-bob")
	if len(audit.lines) != 1 || !strings.Contains(audit.lines[0], "submit_attempt") {
		t.Fatalf("audit log: %v", audit.lines)
	}
	shown("the audit log's v1 submit", jsonField(t, []byte(audit.lines[0]), "client_id"), name)
	shown("the v1 list", f.uiField(t, "/ui/pending", "pending", "client_id"), name)
	shown("the v1 page", f.uiField(t, "/ui/request/"+v1, "client_id"), name)

	f.submitV2(t, "key-bob", sub, 1)
	rowKey := sqlitestore.V2Key{ClientID: machine, SubPrincipal: sub, RequestID: statetest.ID(1)}
	if _, _, err := f.e.mutate(context.Background(), rowKey, ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	row, err := f.db.ReadV2(context.Background(), rowKey)
	if err != nil {
		t.Fatal(err)
	}
	page := "/ui/v2/request/" + row.RecordHandle
	shown("the v2 list", f.uiField(t, "/ui/pending", "v2_pending", "review", "requester"), both)
	shown("the v2 page", f.uiField(t, page, "review", "requester"), both)

	// The outside reviewer reads the commands, not who asks.
	if row.Record.Payload.Plan.RequesterPrincipal != machine {
		t.Fatalf("the plan is from %q", row.Record.Payload.Plan.RequesterPrincipal)
	}
	input, err := hostedAssistInputBuilder{}.BuildAssistInput(row.Record.Payload.Plan)
	if err != nil || len(input.Commands) == 0 {
		t.Fatalf("reviewer's input: %+v %v", input, err)
	}
	if told := fmt.Sprintf("%+v", input); strings.Contains(told, machine) || strings.Contains(told, sub) {
		t.Errorf("the outside reviewer is told who asks: %s", told)
	}

	if w := f.vote(t, "operator", "approve", page, v2VoteBinding(row, "operator"), row.Record.Header.RequestExpiresAt); w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	if w := f.voteV1(t, "operator", "deny", v1); w.Code != 200 {
		t.Fatalf("deny: %d %s", w.Code, w.Body)
	}
	shown("the live list", f.uiField(t, "/ui/live", "live", "requester"), name)
	shown("the audit page's v2 row", f.uiField(t, "/ui/audit", "v2_entries", "client_id"), name)
	shown("the audit page's v1 row", f.uiField(t, "/ui/audit", "entries", "client_id"), name)

	for _, page := range []string{"/ui/pending", "/ui/audit", "/ui/live", "/ui/clients", "/ui/request/" + v1, page} {
		if body := f.uiGet(t, "operator", page).Body.String(); strings.Contains(body, claimed) {
			t.Errorf("%s shows the name that the machine claims: %s", page, body)
		}
	}
	if strings.Contains(audit.lines[0], claimed) {
		t.Errorf("the audit log has the claimed name: %s", audit.lines[0])
	}
}
