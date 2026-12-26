package hosted

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
)

// Four of the requests in testdata/state-v0.2.0.sql.
const (
	v020Written  = "a2_Hc-dsYJV92jWvsdxn_zuCQ" // approved and run
	v020Waiting  = "a2_7NqqnO0S_-CaMdQlsd9cAQ" // open
	v020V1Signed = "r_jN940Ckb-fkc"            // v1, approved
	v020V1Open   = "r_ROL0QNRtNHW5"            // v1, open
)

// TestUpgradeFromV020 starts this version on the database of a real v0.2.0
// server: what people had there still works.
func TestUpgradeFromV020(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dump, err := os.ReadFile("testdata/state-v0.2.0.sql")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// Sessions and v1 requests follow the real clock, and v2 requests the fake
	// one below, which stands just after the upgrade. So the open v1 request
	// gets more time. Everything else is as v0.2.0 left it.
	for _, statement := range []string{string(dump), `UPDATE requests SET request_expires_at = 4102444800 WHERE status = 'pending'`} {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	secrets := map[string]string{}
	for _, name := range []string{"alice", "bob", "carol"} {
		var secret string
		if err := raw.QueryRow(`SELECT secret FROM totp_secrets WHERE user_id = ?`, name).Scan(&secret); err != nil {
			t.Fatal(err)
		}
		secrets[name] = secret
	}
	var before int
	if err := raw.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&before); err != nil || before != 9 {
		t.Fatalf("the dump has schema %d (%v); want 9, as v0.2.0 made it", before, err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatalf("the v0.2.0 database doesn't open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	clock := elapsedtest.NewFake(time.Date(2026, 12, 26, 5, 28, 5, 0, time.UTC))
	e, err := NewApprovalV2Engine(ApprovalV2Config{Store: db, Clock: clock, Freezer: &approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshot{}})
	if err != nil {
		t.Fatal(err)
	}
	approvalWorkerSink(e)
	config := machineConfig(t, db, clientKey)
	config.MachineClientID = "alice"
	config.Human.RequireStepUp = true
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	e.config.MachineClients = db
	if err := s.AttachApprovals(e); err != nil {
		t.Fatal(err)
	}
	var skew time.Duration
	now := func() time.Time { return time.Now().Add(skew) }
	s.Human.Auth.now = now
	s.Human.ordinaryEngine = func() *ApprovalV2Engine { return e }
	f := machineFixture{s: s, e: e, db: db, clock: clock}

	call := func(cookie, method, target string, body map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, target, bytes.NewReader(data))
		r.Header.Set("Origin", "https://localhost")
		r.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	signIn := func(name string) string {
		t.Helper()
		w := call("", "POST", "/auth/login", map[string]string{"username": name, "totp_code": lockoutCode(t, secrets[name], now())})
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == SessionCookieName && w.Code == http.StatusOK {
				return cookie.Value
			}
		}
		t.Fatalf("%s can't sign in with the authenticator of v0.2.0: %d %s", name, w.Code, w.Body)
		return ""
	}
	shows := func(cookie, page string, want ...string) string {
		t.Helper()
		w := call(cookie, "GET", page, nil)
		for _, text := range want {
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), text) {
				t.Errorf("%s doesn't show %s: %d %s", page, text, w.Code, w.Body)
			}
		}
		return w.Body.String()
	}

	key := func(id string) sqlitestore.V2Key {
		return sqlitestore.V2Key{ClientID: "alice", SubPrincipal: "local-uid:1000", RequestID: id}
	}

	bob, carol := signIn("bob"), signIn("carol")
	signIn("alice")
	shows(bob, "/ui/pending", v020Waiting, v020V1Open)
	shows(bob, "/ui/live", "touch /home/ops/approved") // approved, not picked up; its window ends at 05:28:30
	shows(carol, "/ui/audit", "made and run on v0.2.0", "denied on v0.2.0", v020V1Signed)
	shows(bob, "/ui/clients", `"id":"alice"`)
	if row := f.readKey(t, key(v020Written)); row.Record.Header.Decision == nil || row.Record.Header.Decision.DecidedBy != "bob" {
		t.Errorf("who approved %s is lost: %+v", v020Written, row.Record.Header.Decision)
	}
	if w := f.do(clientKey, "GET", "/v1/poll/"+v020V1Signed, nil); !strings.Contains(w.Body.String(), "SSHGATE_SIG:") {
		t.Errorf("the machine can't read its signed answer: %d %s", w.Code, w.Body)
	}

	// The open requests can still be decided.
	waiting := key(v020Waiting)
	handle := f.readKey(t, waiting).RecordHandle
	challenge := regexp.MustCompile(`"challenge":"([^"]+)"`)
	for _, request := range []string{"/ui/v2/request/" + handle, "/ui/request/" + v020V1Open} {
		skew += 30 * time.Second // a code works once
		found := challenge.FindStringSubmatch(shows(bob, request))
		if found == nil {
			t.Fatalf("%s offers no vote", request)
		}
		w := call(bob, "POST", request+"/approve", map[string]string{"challenge": found[1], "step_up_totp": lockoutCode(t, secrets["bob"], now())})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"decision":"approved"`) {
			t.Fatalf("approve %s: %d %s", request, w.Code, w.Body)
		}
	}
	if decision := f.readKey(t, waiting).Record.Header.Decision; decision == nil || decision.DecidedBy != "bob" {
		t.Errorf("%s has no decision: %+v", v020Waiting, decision)
	}
	if w := f.do(clientKey, "GET", "/v1/poll/"+v020V1Open, nil); !strings.Contains(w.Body.String(), "SSHGATE_SIG:") {
		t.Errorf("%s isn't signed: %d %s", v020V1Open, w.Code, w.Body)
	}

	// New requests work next to the old ones, and the database opens again.
	f.submitV2(t, clientKey, "local-uid:1000", 1)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, err := again.ReadV2(ctx, waiting); err != nil {
		t.Error(err)
	}
}
