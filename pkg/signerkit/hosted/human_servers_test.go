package hosted

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// newServersHarness is newClientsHarness with web-1 and web-2 on the list.
func newServersHarness(t *testing.T) (h *cancelStepUpHarness, bobSecret string) {
	t.Helper()
	h, bobSecret = newClientsHarness(t)
	h.lists().setList(t, true, "web-1", "web-2")
	return h, bobSecret
}

// lists lends the harness the list helpers of machineFixture.
func (h *cancelStepUpHarness) lists() machineFixture { return machineFixture{db: h.db, clock: h.clock} }

func (h *cancelStepUpHarness) removeServer(session, name string, revision int64, code string) *httptest.ResponseRecorder {
	body := map[string]any{"revision": revision}
	if code != "" {
		body["step_up_totp"] = code
	}
	return h.do("POST", "/ui/servers/"+name+"/remove", session, body)
}

func (h *cancelStepUpHarness) listed() string {
	h.t.Helper()
	list, state := readServerList(h.t, h.db)
	var names []string
	for _, entry := range list.Entries {
		names = append(names, entry.Name)
	}
	return fmt.Sprintf("%d: %s", state.Revision, strings.Join(names, " "))
}

func TestServersPageRoles(t *testing.T) {
	t.Parallel()
	h, bobSecret := newServersHarness(t)
	h.user("gone", "gone")
	bob, root, gone := h.session("bob"), h.session("root"), h.session("gone")
	h.dropRole("gone")
	at := h.clock.Wall().Format(time.RFC3339)
	line := func(name string) string {
		return `{"name":"` + name + `","account":"deploy","read_only":false,"host":"` + name + `.example.net","port":22,"fingerprints":["` +
			listEntry(name).Fingerprints[0] + `"],"enrolled_by":"root","enrolled_at":"` + at + `"}`
	}
	want := `{"checks":true,"revision":1,"servers":[` + line("web-1") + "," + line("web-2") + `],"step_up":true,"viewer_has_passkey":false}` + "\n"
	for _, session := range []string{bob, root} {
		if w := h.do("GET", "/ui/servers", session, nil); w.Code != 200 || w.Body.String() != want {
			t.Errorf("list: %d %s\nwant %s", w.Code, w.Body, want)
		}
	}
	requireAnswer(t, "list, neither operator nor admin", h.do("GET", "/ui/servers", gone, nil), 403, "reader role required")
	requireAnswer(t, "list, no session", h.do("GET", "/ui/servers", "", nil), 401, "unauthorized")

	code := lockoutCode(t, bobSecret, h.now)
	requireAnswer(t, "remove, neither operator nor admin", h.removeServer(gone, "web-1", 1, code), 403, "operator or admin role required")
	requireAnswer(t, "remove, no session", h.removeServer("", "web-1", 1, code), 401, "unauthorized")
	r := h.request("POST", "/ui/servers/web-1/remove", bob, map[string]any{"revision": 1, "step_up_totp": code})
	r.Header.Set("Origin", "https://evil.example.com")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	requireAnswer(t, "remove from another origin", w, 403, "forbidden origin")
	if got := h.listed(); got != "1: web-1 web-2" {
		mutationEffect(t, "server-removed-without-role", "%s", got)
	}

	// A role taken away while the code was checked counts in the transaction.
	after := func() { h.dropRole("bob") }
	h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &after}
	requireAnswer(t, "a role lost meanwhile", h.removeServer(bob, "web-1", 1, code), 403, "operator or admin role required")
	if got := h.listed(); after != nil || got != "1: web-1 web-2" {
		mutationEffect(t, "server-removed-without-role", "%s", got)
	}
	h.srv.Human.Auth.store = h.db
	h.setRole("bob", "operator")
	h.now = h.now.Add(31 * time.Second)
	if w := h.removeServer(bob, "web-1", 1, lockoutCode(t, bobSecret, h.now)); w.Code != 200 || w.Body.String() != `{"name":"web-1","removed":true}`+"\n" || h.listed() != "2: web-2" {
		t.Errorf("an operator: %d %s, %s", w.Code, w.Body, h.listed())
	}
	if w := h.removeServer(root, "web-2", 2, h.code()); w.Code != 200 || h.listed() != "3: " {
		t.Errorf("an admin: %d %s, %s", w.Code, w.Body, h.listed())
	}
	if w := h.do("GET", "/ui/servers", bob, nil); !strings.Contains(w.Body.String(), `"servers":[]`) {
		t.Errorf("an empty list: %s", w.Body)
	}
}

// "approved" alone would read as enrolled.
func TestAuditPageShowsEnrollmentOutcome(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	want := map[string]string{}
	for id, outcome := range map[int]string{1: `{"state":"applied",`, 2: `{"state":"failed","reason":"list_changed",`, 3: ""} {
		draft := f.jobFor(3, "web-1")
		if id != 3 {
			draft = f.enrollDraft(id, false, "web-1")
		}
		f.mustSend(t, draft)
		want[f.read(t, "laptop", id).RecordHandle] = outcome
	}
	for id := 1; id <= 3; id++ { // the first one leaves nothing to do for the second
		f.decide(t, "laptop", id, ap.VoteApprove)
	}
	r := httptest.NewRequest("GET", "/ui/audit", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: f.session(t, "operator").ID})
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	var page struct {
		Entries []map[string]json.RawMessage `json:"v2_entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Entries) != 3 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, entry := range page.Entries {
		var handle string
		if err := json.Unmarshal(entry["record_handle"], &handle); err != nil {
			t.Fatal(err)
		}
		if got := string(entry["enrollment"]); !strings.HasPrefix(got, want[handle]) || (got == "") != (want[handle] == "") {
			t.Errorf("enrollment %s, want %s…", got, want[handle])
		}
	}
}

func TestServersPageUnusableList(t *testing.T) {
	t.Parallel()
	h, bobSecret := newServersHarness(t)
	bob := h.session("bob")
	execSQL(t, h.db, breakList)
	before := dbSnapshot(t, h.db)
	for what, w := range map[string]*httptest.ResponseRecorder{
		"list":   h.do("GET", "/ui/servers", bob, nil),
		"remove": h.removeServer(bob, "web-1", 1, lockoutCode(t, bobSecret, h.now)),
	} {
		requireAnswer(t, what, w, 503, ap.RefuseListUnusable().Error())
	}
	if dbSnapshot(t, h.db) != before {
		t.Error("the database changed, or the code is spent")
	}
}

func TestServersRemoveNeedsFreshStepUp(t *testing.T) {
	t.Parallel()
	h, _ := newServersHarness(t)
	root := h.session("root")
	kept := func(what string) {
		t.Helper()
		if got := h.listed(); got != "1: web-1 web-2" {
			mutationEffect(t, "server-removed-without-code", "%s: %s", what, got)
		}
	}
	if w := h.target("v1").send(root, h.code()); w.Code != 200 {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	if w := h.target("v1").send(root, ""); w.Code != 200 {
		t.Fatalf("no grace, so this test proves nothing: %d %s", w.Code, w.Body)
	}
	for what, code := range map[string]string{"in the grace of a cancel": "", "a wrong code": h.wrong(), "a spent code": h.code()} {
		w := h.removeServer(root, "web-1", 1, code)
		kept(what)
		requireAnswer(t, what, w, 401, "factor step-up required")
	}
	h.now = h.now.Add(31 * time.Second)
	if w := h.removeServer(root, "web-1", 1, h.code()); w.Code != 200 || h.listed() != "2: web-2" {
		t.Fatalf("a fresh code: %d %s, %s", w.Code, w.Body, h.listed())
	}
	// One code removes one server.
	if w := h.removeServer(root, "web-2", 2, h.code()); w.Code != 401 || h.listed() != "2: web-2" {
		mutationEffect(t, "server-removed-without-code", "the same code again: %d, %s", w.Code, h.listed())
	}
	rp, auth, cred, _ := testWA(t, h, "root", root)
	proof := makeStepUpPayload(t, h, root, rp, auth, cred)
	remove := func(body map[string]any) *httptest.ResponseRecorder {
		body["revision"] = 2
		return h.do("POST", "/ui/servers/web-2/remove", root, body)
	}
	requireAnswer(t, "two proofs", remove(map[string]any{"step_up_totp": h.code(), "step_up_webauthn": proof}), 400, "supply only one step-up method")
	if w := remove(map[string]any{"step_up_webauthn": proof}); w.Code != 200 || h.listed() != "3: " {
		t.Errorf("a passkey: %d %s, %s", w.Code, w.Body, h.listed())
	}

	// Without --require-step-up a session is enough, as for a vote.
	h.lists().setList(t, true, "web-1")
	h.srv.Human.Cfg.RequireStepUp = false
	if w := h.removeServer(root, "web-1", 4, ""); w.Code != 200 || h.listed() != "5: " {
		t.Errorf("without --require-step-up: %d %s, %s", w.Code, w.Body, h.listed())
	}
}

func TestServersRemoveStaleRevision(t *testing.T) {
	t.Parallel()
	h, _ := newServersHarness(t)
	root := h.session("root")
	h.lists().setList(t, true, "web-1", "web-2", "web-3")
	before := dbSnapshot(t, h.db)
	requireAnswer(t, "an older page", h.removeServer(root, "web-1", 1, h.code()), 409, "view changed")
	requireAnswer(t, "unknown server", h.removeServer(root, "web-9", 2, h.code()), 404, "unknown server")
	requireAnswer(t, "no revision", h.do("POST", "/ui/servers/web-1/remove", root, map[string]any{"step_up_totp": h.code()}), 400, "revision is required")
	if dbSnapshot(t, h.db) != before {
		mutationEffect(t, "stale-page-spends-code", "the database changed, or the code is spent")
	}
	// The list changes while the code is checked.
	after := func() { h.lists().setList(t, true, "web-1") }
	h.srv.Human.Auth.store = cancelAttemptHook{Store: h.db, after: &after}
	requireAnswer(t, "changed meanwhile", h.removeServer(root, "web-1", 2, h.code()), 409, "view changed")
	if got := h.listed(); after != nil || got != "3: web-1" {
		mutationEffect(t, "stale-page-removes", "%s", got)
	}
}

func TestServersRemoveAuditInSameTransaction(t *testing.T) {
	t.Parallel()
	h, _ := newServersHarness(t)
	root := h.session("root")
	execSQL(t, h.db, `CREATE TRIGGER fault BEFORE INSERT ON legacy_expiry_outbox BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if w := h.removeServer(root, "web-1", 1, h.code()); w.Code != 500 || h.listed() != "1: web-1 web-2" {
		mutationEffect(t, "removal-without-audit", "%d %s, %s", w.Code, w.Body, h.listed())
	}
	execSQL(t, h.db, `DROP TRIGGER fault`)
	h.now = h.now.Add(31 * time.Second)
	if w := h.removeServer(root, "web-1", 1, h.code()); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	rows := outboxRows(t, h.db)
	var got sqlitestore.ServerRemovedEvidence
	if err := json.Unmarshal([]byte(rows["server-removed:2"]), &got); err != nil || got.By != "root" || fmt.Sprint(got.Server) != fmt.Sprint(listEntry("web-1")) {
		t.Errorf("outbox %v", rows)
	}
}

func TestServersRemoveBusy(t *testing.T) {
	t.Parallel()
	for name, message := range map[string]string{
		"before the code": "busy — retry",
		"after the code":  "busy — retry with a fresh code",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := newServersHarness(t)
			root := h.session("root")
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
			requireAnswer(t, name, h.removeServer(root, "web-1", 1, h.code()), 503, message)
			if err := lock.Rollback(); err != nil {
				t.Fatal(err)
			}
			if got := h.listed(); got != "1: web-1 web-2" {
				t.Errorf("list %s", got)
			}
		})
	}
}

// The key of a machine opens its own routes and none of these.
func TestMachineKeyCannotReachServers(t *testing.T) {
	t.Parallel()
	h, _ := newServersHarness(t)
	h.srv.Human.Cfg.RequireStepUp = false
	if w := h.bearer("key-laptop", "GET", "/v1/audit"); w.Code != 200 {
		t.Fatalf("the key opens nothing at all: %d %s", w.Code, w.Body)
	}
	r := h.request("POST", "/ui/servers/web-1/remove", "", map[string]any{"revision": 1})
	r.Header.Set("Authorization", "Bearer key-laptop")
	remove := httptest.NewRecorder()
	h.srv.ServeHTTP(remove, r)
	for what, w := range map[string]*httptest.ResponseRecorder{
		"list": h.bearer("key-laptop", "GET", "/ui/servers"), "remove": remove,
	} {
		if w.Code != 401 || strings.Contains(w.Body.String(), "web-1") || h.listed() != "1: web-1 web-2" {
			mutationEffect(t, "machine-key-opens-servers", "%s: %d %s, %s", what, w.Code, w.Body, h.listed())
		}
	}
}
