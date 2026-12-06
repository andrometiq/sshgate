package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted/refapp"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

// An admin made by the real bootstrap path signs in, reads and cancels, but
// is offered no vote actions and is refused a vote by role.
func TestBootstrappedAdminCancelsButNeverVotes(t *testing.T) {
	requireNonRoot(t)
	ctx := context.Background()
	dir := t.TempDir()
	if code, _, stderr := runCaptured(t, bootstrapArgs(dir, "bootstrap-admin", "root-admin")...); code != 0 {
		t.Fatalf("bootstrap: %d %s", code, stderr)
	}
	secret := readArtifactSecret(t, filepath.Join(dir, "bootstrap-root-admin.txt"))
	db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
	if err := db.Insert(ctx, &store.Request{RequestID: "r-admin", Status: store.StatusPending, ClientID: "machine",
		Commands: []byte(`[{"server":"web","cmd":"true","ttl_seconds":60}]`), RequiredApprovals: 1}); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close() })
	// As buildServer does, with a plain-HTTP cookie for httptest.
	srv, err := hosted.New(hosted.Config{Core: core, Store: db, APIKey: "test-key", MachineClientID: "machine", RequiredApprovals: 1,
		Logger: log.New(io.Discard, "", 0), Auth: bootstrapTestConfig(), Human: hosted.HumanAPIConfig{SecureCookie: false}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(hostedHTTPHandler(true, srv, refapp.Handler()))
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	call := func(method, path string, body any) (int, map[string]json.RawMessage) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			data, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(data)
		}
		req, err := http.NewRequest(method, ts.URL+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", "https://signer.example.com")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]json.RawMessage
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status, out := call("POST", "/auth/login", map[string]string{"username": "root-admin", "totp_code": code}); status != http.StatusOK {
		t.Fatalf("login: %d %s", status, out)
	}
	if status, out := call("GET", "/ui/pending", nil); status != http.StatusOK || !strings.Contains(string(out["pending"]), "r-admin") {
		t.Fatalf("pending: %d %s", status, out["pending"])
	}
	status, detail := call("GET", "/ui/request/r-admin", nil)
	var challenge struct {
		Challenge      string   `json:"challenge"`
		AllowedActions []string `json:"allowed_actions"`
	}
	if status != http.StatusOK || json.Unmarshal(detail["vote_challenge"], &challenge) != nil || challenge.Challenge == "" {
		t.Fatalf("detail: %d %s", status, detail)
	}
	if len(challenge.AllowedActions) != 0 {
		t.Logf("admin offered %v", challenge.AllowedActions)
		t.Fatalf("MUTATION-EFFECT admin-view-actions")
	}
	if string(detail["viewer_can_cancel"]) != "true" {
		t.Fatalf("cancel hint: %s", detail)
	}
	status, out := call("POST", "/ui/request/r-admin/approve", map[string]string{"challenge": challenge.Challenge})
	if status != http.StatusForbidden || string(out["error"]) != `"operator role required"` {
		t.Logf("approve: %d %s", status, out)
		t.Fatalf("MUTATION-EFFECT admin-vote-v1")
	}
	if votes, err := db.ListVotes(ctx, "r-admin"); err != nil || len(votes) != 0 {
		t.Logf("votes: %v %v", votes, err)
		t.Fatalf("MUTATION-EFFECT admin-vote-v1")
	}
	if status, out := call("POST", "/ui/request/r-admin/cancel", map[string]string{}); status != http.StatusOK || string(out["terminal_reason"]) != `"canceled"` {
		t.Fatalf("cancel: %d %s", status, out)
	}
	if row, err := db.GetByID(ctx, "r-admin"); err != nil || row.Status != store.StatusDenied || row.TerminalReason != "canceled" {
		t.Fatalf("row after cancel: %+v %v", row, err)
	}
}

func rosterLines(stderr string) []string {
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, "account roster:") {
			out = append(out, line)
		}
	}
	return out
}

func TestStartupLogsAccountRoster(t *testing.T) {
	requireNonRoot(t)
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	for _, account := range []struct{ flag, name string }{{"bootstrap-operator", "machine"}, {"bootstrap-admin", "root-admin"}} {
		if code, _, stderr := runCaptured(t, bootstrapArgs(dir, account.flag, account.name)...); code != 0 {
			t.Fatalf("bootstrap %s: %d %s", account.name, code, stderr)
		}
	}
	db := openBootstrapStore(t, dbPath)
	// A row written straight into the database, shaped to forge a journal line.
	forged := "ghost\nsigner-server: account roster: operators=0 admins=0"
	if err := db.CreateUser(ctx, &store.User{ID: forged, Username: "ghost", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	apiKey := filepath.Join(dir, "api-key")
	if err := os.WriteFile(apiKey, []byte("test-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signingKey := filepath.Join(dir, "signing.key")
	if err := signerkit.GenerateKeyPair(signingKey, filepath.Join(dir, "signing.pub")); err != nil {
		t.Fatal(err)
	}
	start := func() []string {
		t.Helper()
		code, _, stderr := runCaptured(t, "--ui", "--db", dbPath, "--api-key-file", apiKey, "--signing-key-file", signingKey,
			"--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com", "--machine-client-id", "machine",
			"--allow-self-approve", "--addr", "not-an-address")
		if code != 1 || !strings.Contains(stderr, "listen:") {
			t.Fatalf("start did not reach listen: %d %s", code, stderr)
		}
		return rosterLines(stderr)
	}

	lines := start()
	if len(lines) == 0 {
		t.Fatalf("MUTATION-EFFECT account-roster")
	}
	want := `account roster: operators=1 "machine" admins=2 "ghost\nsigner-server: account roster: operators=0 admins=0" "root-admin"`
	if len(lines) != 1 || !strings.HasSuffix(lines[0], want) {
		t.Logf("roster lines %q", lines)
		t.Fatalf("MUTATION-EFFECT roster-quote")
	}

	// One oversized ID must not make the line vanish (the transport drops a
	// line over 64 KiB whole).
	long := strings.Repeat("x", 70000)
	if err := db.CreateUser(ctx, &store.User{ID: long, Username: "long", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	lines = start()
	if len(lines) != 1 || !strings.HasSuffix(lines[0], fmt.Sprintf(` "root-admin" %q...(70000 bytes)`, long[:128])) || len(lines[0]) >= 48<<10 {
		t.Logf("roster lines: %d", len(lines))
		t.Fatalf("MUTATION-EFFECT roster-bounded")
	}
}

// The worst case, 32 IDs per role of escaped bytes, stays under journald's
// 48 KiB line limit.
func TestAccountRosterLineStaysBounded(t *testing.T) {
	db := openBootstrapStore(t, filepath.Join(t.TempDir(), "state.db"))
	for i := 0; i < 40; i++ {
		for _, role := range []store.Role{"operator", "admin"} {
			id := fmt.Sprintf("%.1s%03d", role, i) + strings.Repeat("\x01", 300)
			if err := db.CreateUser(context.Background(), &store.User{ID: id, Username: id, Role: role}); err != nil {
				t.Fatal(err)
			}
		}
	}
	line, err := accountRoster(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if len("2006/01/02 15:04:05 signer-server: "+line+"\n") >= 48<<10 {
		t.Logf("line is %d bytes", len(line))
		t.Fatalf("MUTATION-EFFECT roster-bounded")
	}
	if !strings.Contains(line, "operators=40 ") || !strings.Contains(line, "admins=40 ") || strings.Count(line, "...(304 bytes)") != 64 || strings.Count(line, " +8 more") != 2 {
		t.Fatalf("roster content: %.300q", line)
	}
}
