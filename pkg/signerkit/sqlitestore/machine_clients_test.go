package sqlitestore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/policystore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

var clientT0 = time.Unix(1_800_000_000, 0).UTC()

// clientDB opens a store with the operators alice and bob and the admin root.
func clientDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, user := range []store.User{{ID: "alice", Role: "operator"}, {ID: "bob", Role: "operator"}, {ID: "root", Role: "admin"}} {
		user.Username = user.ID
		if err := db.CreateUser(context.Background(), &user); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func keySum(key string) string { return machineTokenSum(key) }

func importClient(t *testing.T, db *DB, id, key string) MachineClientImport {
	t.Helper()
	result, err := db.ImportMachineClient(context.Background(), id, keySum(key), clientT0)
	if err != nil {
		t.Fatalf("import %s: %v", id, err)
	}
	return result
}

func addClient(t *testing.T, db *DB, id, key, owner string) {
	t.Helper()
	if err := db.AddMachineClient(context.Background(), id, keySum(key), owner, clientT0); err != nil {
		t.Fatalf("add %s: %v", id, err)
	}
}

func rotateClient(t *testing.T, db *DB, id, key string) {
	t.Helper()
	if err := db.RotateMachineClient(context.Background(), id, keySum(key), clientT0.Add(time.Minute)); err != nil {
		t.Fatalf("rotate %s: %v", id, err)
	}
}

func revokeClient(t *testing.T, db *DB, id string) {
	t.Helper()
	if err := db.RevokeMachineClient(context.Background(), id, "root", clientT0.Add(time.Hour), nil); err != nil {
		t.Fatalf("revoke %s: %v", id, err)
	}
}

func clientOf(t *testing.T, db *DB, id string) MachineClient {
	t.Helper()
	clients, err := db.ListMachineClients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range clients {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no client %q in %+v", id, clients)
	return MachineClient{}
}

// wantToken checks which client the key opens; "" is none.
func wantToken(t *testing.T, db *DB, key, want string) {
	t.Helper()
	got, err := db.MachineClientByToken(context.Background(), keySum(key))
	if want == "" {
		if !errors.Is(err, store.ErrNotFound) || got != "" {
			t.Fatalf("key %q opens %q, %v; want none", key, got, err)
		}
		return
	}
	if err != nil || got != want {
		t.Fatalf("key %q opens %q, %v; want %q", key, got, err, want)
	}
}

func clientEvents(t *testing.T, db *DB) []MachineClientEvidence {
	t.Helper()
	rows, err := db.db.Query(`SELECT event_key, request_id, evidence FROM legacy_expiry_outbox ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []MachineClientEvidence
	for rows.Next() {
		var key, request string
		var evidence []byte
		if err := rows.Scan(&key, &request, &evidence); err != nil {
			t.Fatal(err)
		}
		var e MachineClientEvidence
		if err := json.Unmarshal(evidence, &e); err != nil {
			t.Fatal(err)
		}
		pattern := fmt.Sprintf(`^machine-client:%s:%x:[0-9a-f]{16}$`, e.Event, sha256.Sum256([]byte(e.Client)))
		if request != "" || !regexp.MustCompile(pattern).MatchString(key) {
			t.Fatalf("event row %q %q for %s", key, request, evidence)
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func TestMigration12(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, db *DB) {
		t.Helper()
		var name string
		if err := db.db.QueryRow(`SELECT name FROM schema_migrations WHERE version = 12`).Scan(&name); err != nil || name != "machine_clients" {
			t.Fatalf("ledger row 12: %q, %v", name, err)
		}
		for _, object := range []string{"machine_clients", "machine_client_keys", "idx_machine_clients_name", "idx_requests_client"} {
			var count int
			if err := db.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = ?`, object).Scan(&count); err != nil || count != 1 {
				t.Fatalf("%s: %d, %v", object, count, err)
			}
		}
	}
	t.Run("fresh", func(t *testing.T) {
		db := clientDB(t)
		check(t, db)
		if clients, err := db.ListMachineClients(context.Background()); err != nil || clients == nil || len(clients) != 0 {
			t.Fatalf("a fresh database has the clients %+v, %v", clients, err)
		}
	})
	t.Run("from 11, run twice", func(t *testing.T) {
		raw, path := migration7Fixture(t)
		for _, m := range migrations {
			if m.Version >= 7 && m.Version < 12 {
				if err := applyOne(raw, m); err != nil {
					t.Fatal(err)
				}
			}
		}
		migration7Exec(t, raw, `INSERT INTO users VALUES ('alice','alice','operator',1)`)
		migration7Exec(t, raw, `INSERT INTO requests(request_id,status,client_id,commands,created_at,request_expires_at) VALUES ('old','pending','alice','[]',1,2)`)
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		check(t, db)
		if clients, err := db.ListMachineClients(context.Background()); err != nil || len(clients) != 0 {
			t.Fatalf("the migration made clients: %+v, %v", clients, err)
		}
		if row, err := db.GetByID(context.Background(), "old"); err != nil || row.ClientID != "alice" || row.Status != store.StatusPending {
			t.Fatalf("old request: %+v, %v", row, err)
		}
		importClient(t, db, "alice", "k1")
		migration7Exec(t, db.db, `DELETE FROM schema_migrations WHERE version = 12`)
		if err := runMigrations(db.db); err != nil {
			t.Fatal(err)
		}
		check(t, db)
		if got := clientOf(t, db, "alice"); got.Open != 1 || got.Owner != "alice" {
			t.Fatalf("after the second run: %+v", got)
		}
		wantToken(t, db, "k1", "alice")
	})
}

func TestMachineClientConstraints(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	a, b, c := hex64("a"), hex64("b"), hex64("c")
	for _, sum := range []string{a, b, c} {
		migration7Exec(t, db.db, `INSERT INTO machine_client_keys VALUES (?, 'x')`, sum)
	}
	const insert = `INSERT INTO machine_clients (id, token_sha256, key_file_sha256, owner, created_at, token_at, revoked_at, revoked_by) VALUES (?,?,?,?,1,1,?,?)`
	migration7Exec(t, db.db, insert, "laptop", a, nil, "alice", nil, nil)
	for _, row := range []struct {
		name, want string
		args       []any
	}{
		{"empty name", "CHECK", []any{"", b, nil, "alice", nil, nil}},
		{"same name", "UNIQUE", []any{"laptop", b, nil, "alice", nil, nil}},
		{"same name, other case", "UNIQUE", []any{"LapTop", b, nil, "alice", nil, nil}},
		{"same token", "UNIQUE", []any{"other", a, nil, "alice", nil, nil}},
		{"token not remembered", "FOREIGN KEY", []any{"other", hex64("d"), nil, "alice", nil, nil}},
		{"file key not remembered", "FOREIGN KEY", []any{"other", b, hex64("d"), "alice", nil, nil}},
		{"no owner, by command", "CHECK", []any{"other", b, nil, nil, nil, nil}},
		{"unknown owner", "FOREIGN KEY", []any{"other", b, nil, "nobody", nil, nil}},
		{"revoked by nobody", "CHECK", []any{"other", b, nil, "alice", 1, nil}},
		{"revoker without a date", "CHECK", []any{"other", b, nil, "alice", nil, "bob"}},
		{"unknown revoker", "FOREIGN KEY", []any{"other", b, nil, "alice", 1, "nobody"}},
	} {
		if _, err := db.db.Exec(insert, row.args...); err == nil || !strings.Contains(err.Error(), row.want+" constraint failed") {
			t.Errorf("%s: %v; want a failed %s constraint", row.name, err, row.want)
		}
	}
	migration7Exec(t, db.db, insert, "from-file", b, b, nil, nil, nil)
	migration7Exec(t, db.db, insert, "gone", c, nil, "alice", 1, "bob")
	for name, sum := range map[string]string{"a raw key": "k", "upper case": strings.ToUpper(a), "not hex": hex64("g"), "a used one": a} {
		if _, err := db.db.Exec(`INSERT INTO machine_client_keys VALUES (?, 'x')`, sum); err == nil {
			t.Errorf("key table took %s", name)
		}
	}
}

func TestTypedKeyWarning(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 33)
	for i := range raw {
		raw[i] = byte(200 + i)
	}
	token, sum, err := NewMachineToken()
	if err != nil || len(token) != 43 || sum != keySum(token) {
		t.Fatalf("token %d characters, hash ok %v, %v", len(token), sum == keySum(token), err)
	}
	if again, _, _ := NewMachineToken(); again == token {
		t.Fatal("two tokens are the same")
	}
	for name, key := range map[string]string{"deploy script": base64.StdEncoding.EncodeToString(raw[:32]), "token": token} {
		if warning := TypedKeyWarning(key); warning != "" {
			t.Errorf("%s: %s", name, warning)
		}
	}
	for name, key := range map[string]string{
		"empty": "", "typed": "correct horse battery staple", "44 typed characters": strings.Repeat("pass word!!", 4),
		"31 bytes": base64.StdEncoding.EncodeToString(raw[:31]), "33 bytes": base64.StdEncoding.EncodeToString(raw),
	} {
		if warning := TypedKeyWarning(key); !strings.Contains(warning, "isn't 32 random bytes") || key != "" && strings.Contains(warning, key) {
			t.Errorf("%s: %q", name, warning)
		}
	}
}

func TestImportMachineClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	refused := func(t *testing.T, db *DB, id, key, want string) {
		t.Helper()
		before, events := clientRows(t, db), len(clientEvents(t, db))
		result, err := db.ImportMachineClient(ctx, id, keySum(key), clientT0)
		if err == nil || !strings.Contains(err.Error(), want) || result != (MachineClientImport{}) {
			t.Fatalf("import %s: %+v, %v; want %q", id, result, err, want)
		}
		if after := clientRows(t, db); after != before || len(clientEvents(t, db)) != events {
			t.Fatalf("a refused import changed\n%s\nto\n%s", before, after)
		}
	}
	quiet := func(t *testing.T, db *DB, id, key string, want MachineClientImport) {
		t.Helper()
		before, events := clientRows(t, db), len(clientEvents(t, db))
		if got := importClient(t, db, id, key); got != want {
			t.Fatalf("import %s: %+v; want %+v", id, got, want)
		}
		if after := clientRows(t, db); after != before || len(clientEvents(t, db)) != events {
			t.Fatalf("the import changed\n%s\nto\n%s", before, after)
		}
	}
	t.Run("new, again, and a new key", func(t *testing.T) {
		db := clientDB(t)
		if got := importClient(t, db, "alice", "k1"); got != (MachineClientImport{Added: true, Owner: "alice"}) {
			t.Fatalf("first import: %+v", got)
		}
		if c := clientOf(t, db, "alice"); !c.FromKeyFile || !c.FirstKey || c.Owner != "alice" || !c.CreatedAt.Equal(clientT0) {
			t.Fatalf("client: %+v", c)
		}
		quiet(t, db, "alice", "k1", MachineClientImport{Owner: "alice"})
		if got := importClient(t, db, "alice", "k2"); got != (MachineClientImport{KeyReplaced: true, Owner: "alice"}) {
			t.Fatalf("new key: %+v", got)
		}
		wantToken(t, db, "k1", "")
		wantToken(t, db, "k2", "alice")
		refused(t, db, "alice", "k1", `the key in the key file was used before, by client "alice". Put a new one there: openssl rand -base64 32.`)
		want := []MachineClientEvidence{{"imported", "alice", "alice", "key file"}, {"key-replaced", "alice", "alice", "key file"}}
		if got := clientEvents(t, db); !slices.Equal(got, want) {
			t.Fatalf("events: %+v", got)
		}
	})
	t.Run("a rotated token stays", func(t *testing.T) {
		db := clientDB(t)
		importClient(t, db, "alice", "k1")
		rotateClient(t, db, "alice", "k2")
		quiet(t, db, "alice", "k1", MachineClientImport{Owner: "alice"})
		wantToken(t, db, "k1", "")
		wantToken(t, db, "k2", "alice")
		if clientOf(t, db, "alice").FirstKey {
			t.Fatal("a rotated token counts as the first key")
		}
		// The rotated token is put into the file, then replaced by command.
		if got := importClient(t, db, "alice", "k2"); got != (MachineClientImport{Owner: "alice"}) {
			t.Fatalf("own token in the file: %+v", got)
		}
		if !clientOf(t, db, "alice").FirstKey {
			t.Fatal("the file's key wasn't noted")
		}
		rotateClient(t, db, "alice", "k3")
		quiet(t, db, "alice", "k2", MachineClientImport{Owner: "alice"})
		wantToken(t, db, "k3", "alice")
		wantToken(t, db, "k2", "")
	})
	t.Run("revoked, then a new name", func(t *testing.T) {
		db := clientDB(t)
		importClient(t, db, "alice", "k1")
		refused(t, db, "bob", "k2", `the key file was already taken as client "alice". Keep --machine-client-id alice, or revoke it on the clients page and start with a new name and a new key. With the policy plane, keep the name and use --add-client.`)
		refused(t, db, "Alice", "k2", `already taken as client "alice"`)
		revokeClient(t, db, "alice")
		quiet(t, db, "alice", "k1", MachineClientImport{Revoked: true, Owner: "alice"})
		quiet(t, db, "alice", "k2", MachineClientImport{Revoked: true, Owner: "alice"})
		refused(t, db, "Alice", "k2", `differs from client "alice" only in upper and lower case`)
		refused(t, db, "bob", "k1", `was used before, by client "alice"`)
		if got := importClient(t, db, "bob", "k2"); got != (MachineClientImport{Added: true, Owner: "bob"}) {
			t.Fatalf("new name and key: %+v", got)
		}
		wantToken(t, db, "k1", "")
	})
	t.Run("added by command", func(t *testing.T) {
		db := clientDB(t)
		addClient(t, db, "laptop", "k1", "alice")
		refused(t, db, "laptop", "k2", "was added by command")
		refused(t, db, "Laptop", "k2", "only in upper and lower case")
		refused(t, db, "alice", "k1", `was used before, by client "laptop"`)
		importClient(t, db, "alice", "k2")
		refused(t, db, "", "k3", "empty name")
	})
	t.Run("no operator of that name", func(t *testing.T) {
		db := clientDB(t)
		if got := importClient(t, db, "fleet", "k1"); got != (MachineClientImport{Added: true}) {
			t.Fatalf("import: %+v", got)
		}
		if err := db.CreateUser(ctx, &store.User{ID: "fleet", Username: "fleet", Role: "operator"}); err != nil {
			t.Fatal(err)
		}
		if owner := clientOf(t, db, "fleet").Owner; owner != "fleet" {
			t.Fatalf("shown owner %q", owner)
		}
		if owner, err := db.MachineClientOwner(ctx, nil, "fleet"); err != nil || owner != "" {
			t.Fatalf("stored owner %q, %v", owner, err)
		}
		// An admin votes on nothing, so an admin's name is no owner.
		other := clientDB(t)
		if got := importClient(t, other, "root", "k1"); got.Owner != "" || clientOf(t, other, "root").Owner != "" {
			t.Fatalf("an admin became the owner: %+v", got)
		}
	})
}

func clientRows(t *testing.T, db *DB) string {
	t.Helper()
	var clients, keys string
	if err := db.db.QueryRow(`SELECT
		(SELECT coalesce(group_concat(quote(id)||quote(token_sha256)||quote(key_file_sha256)||quote(owner)||token_at||quote(revoked_at)||quote(revoked_by), char(10)), '') FROM (SELECT * FROM machine_clients ORDER BY id)),
		(SELECT coalesce(group_concat(sha256||client, char(10)), '') FROM (SELECT * FROM machine_client_keys ORDER BY sha256))`).Scan(&clients, &keys); err != nil {
		t.Fatal(err)
	}
	return clients + "\n" + keys
}

func TestAddRotateRevokeMachineClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	importClient(t, db, "alice", "k1")
	addClient(t, db, "laptop", "k2", "bob")
	wantToken(t, db, "k2", "laptop")
	addClient(t, db, "gone", "k3", "bob")
	revokeClient(t, db, "gone")
	addClient(t, db, "desk", "retired", "bob")
	rotateClient(t, db, "desk", "k6")

	before := clientRows(t, db)
	for _, add := range []struct{ name, key, owner, want string }{
		{"laptop", "n", "bob", `client "laptop"`}, {"LAPTOP", "n", "bob", `client "laptop"`}, {"Gone", "n", "bob", `client "gone"`},
		{"bob", "n", "bob", "account of a person"}, {"BOB", "n", "alice", "account of a person"}, {"Root", "n", "bob", "account of a person"},
		{"new", "n", "nobody", "no operator"}, {"new", "n", "", "no operator"}, {"new", "n", "root", "must be an operator"},
		{"new", "k1", "bob", `used before, by client "alice"`}, {"new", "k3", "bob", `used before, by client "gone"`}, {"", "n", "bob", "name"},
		{"new", "retired", "bob", `used before, by client "desk"`},
	} {
		err := db.AddMachineClient(ctx, add.name, keySum(add.key), add.owner, clientT0)
		if err == nil {
			t.Logf("added %+v", add)
			t.Fatal("MUTATION-EFFECT used-key-added")
		}
		if !strings.Contains(err.Error(), add.want) {
			t.Errorf("add %+v: %v", add, err)
		}
	}
	if err := db.AddMachineClient(ctx, "new", "k9", "bob", clientT0); err == nil {
		t.Error("a raw key was stored in place of its hash")
	}
	for id, want := range map[string]error{"nobody": store.ErrNotFound, "Laptop": store.ErrNotFound, "gone": store.ErrClientRevoked} {
		if err := db.RotateMachineClient(ctx, id, keySum("n"), clientT0); !errors.Is(err, want) {
			t.Errorf("rotate %s: %v", id, err)
		}
		if err := db.RevokeMachineClient(ctx, id, "bob", clientT0, nil); !errors.Is(err, want) {
			t.Errorf("revoke %s: %v", id, err)
		}
	}
	for _, key := range []string{"k1", "k2", "k3", "retired"} {
		if err := db.RotateMachineClient(ctx, "laptop", keySum(key), clientT0); err == nil {
			t.Errorf("rotated to the used key %s", key)
		}
	}
	denied := errors.New("denied")
	for _, id := range []string{"laptop", "nobody"} {
		if err := db.RevokeMachineClient(ctx, id, "bob", clientT0, func(*sql.Tx) error { return denied }); !errors.Is(err, denied) {
			t.Errorf("revoke %s without the right: %v", id, err)
		}
	}
	if err := db.RevokeMachineClient(ctx, "laptop", "nobody", clientT0, nil); err == nil {
		t.Error("revoked by an unknown person")
	}
	if after := clientRows(t, db); after != before {
		t.Fatalf("refused changes changed\n%s\nto\n%s", before, after)
	}

	// Two rotations in one second are two events.
	rotateClient(t, db, "laptop", "k4")
	rotateClient(t, db, "laptop", "k5")
	wantToken(t, db, "k2", "")
	wantToken(t, db, "k4", "")
	wantToken(t, db, "k5", "laptop")
	if c := clientOf(t, db, "laptop"); c.FromKeyFile || c.FirstKey || !c.CreatedAt.Equal(clientT0) || !c.TokenAt.Equal(clientT0.Add(time.Minute)) || c.RevokedAt != nil {
		t.Fatalf("rotated: %+v", c)
	}
	revokeClient(t, db, "laptop")
	wantToken(t, db, "k5", "")
	if c := clientOf(t, db, "laptop"); c.RevokedBy != "root" || c.RevokedAt == nil || !c.RevokedAt.Equal(clientT0.Add(time.Hour)) {
		t.Fatalf("revoked: %+v", c)
	}
	want := []MachineClientEvidence{{"imported", "alice", "alice", "key file"}, {"added", "laptop", "bob", "command"}, {"added", "gone", "bob", "command"},
		{"revoked", "gone", "bob", "root"}, {"added", "desk", "bob", "command"}, {"rotated", "desk", "bob", "command"}, {"rotated", "laptop", "bob", "command"}, {"rotated", "laptop", "bob", "command"}, {"revoked", "laptop", "bob", "root"}}
	if got := clientEvents(t, db); !slices.Equal(got, want) {
		t.Fatalf("events: %+v", got)
	}
	for id, want := range map[string]string{"alice": "alice", "laptop": "bob", "Laptop": "", "nobody": ""} {
		if owner, err := db.MachineClientOwner(ctx, nil, id); err != nil || owner != want {
			t.Errorf("owner of %s: %q, %v", id, owner, err)
		}
	}
	_ = db.Close()
	if _, err := db.MachineClientByToken(ctx, keySum("k1")); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a closed database reads as an unknown token: %v", err)
	}
	if owner, err := db.MachineClientOwner(ctx, nil, "alice"); err == nil {
		t.Fatalf("a closed database gives the owner %q", owner)
	}
}

// What a key is for stays with the client: the command that makes a new one asks
// the list.
func TestAgentClient(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	importClient(t, db, "alice", "k1")
	addClient(t, db, "laptop", "k2", "bob")
	token, sum, err := NewAgentToken()
	if err != nil || !strings.HasPrefix(token, AgentTokenPrefix) || len(token) != 47 || sum != keySum(token) {
		t.Fatalf("token of %d bytes, %v", len(token), err)
	}
	if err := db.AddAgentClient(context.Background(), "ci", sum, "bob", clientT0); err != nil {
		t.Fatal(err)
	}
	wantToken(t, db, token, "ci")
	check := func(when string) {
		t.Helper()
		for id, want := range map[string]bool{"alice": false, "laptop": false, "ci": true} {
			if c := clientOf(t, db, id); c.ForAgent != want {
				t.Logf("%s: %+v", when, c)
				t.Fatal("MUTATION-EFFECT kind-of-key-lost")
			}
		}
	}
	check("added")
	for i, id := range []string{"alice", "laptop", "ci", "ci"} {
		rotateClient(t, db, id, fmt.Sprintf("new-%d", i))
	}
	wantToken(t, db, token, "")
	check("rotated")
	revokeClient(t, db, "ci")
	check("revoked")
	if err := db.AddMachineClient(context.Background(), "new", sum, "bob", clientT0); err == nil || !strings.Contains(err.Error(), "used before") {
		t.Errorf("the key of an agent again: %v", err)
	}
}

func TestMachineClientChangeNeedsItsEvent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	importClient(t, db, "alice", "k1")
	addClient(t, db, "laptop", "k2", "bob")
	before := clientRows(t, db)
	migration7Exec(t, db.db, `DROP TABLE legacy_expiry_outbox`)
	if _, err := db.ImportMachineClient(ctx, "alice", keySum("n"), clientT0); err == nil {
		t.Error("key replaced without its event")
	}
	if err := db.AddMachineClient(ctx, "new", keySum("n"), "bob", clientT0); err == nil {
		t.Error("added without its event")
	}
	if err := db.RotateMachineClient(ctx, "laptop", keySum("n"), clientT0); err == nil {
		t.Error("rotated without its event")
	}
	if err := db.RevokeMachineClient(ctx, "laptop", "bob", clientT0, nil); err == nil {
		t.Error("revoked without its event")
	}
	if after := clientRows(t, db); after != before {
		t.Fatalf("changed without an event:\n%s\nto\n%s", before, after)
	}
}

func TestMachineClientCommandsCheckSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tc := range map[string]struct{ change, want string }{
		"newer": {`INSERT INTO schema_migrations(version,name,applied_at) SELECT max(version)+1,'future',1 FROM schema_migrations`, "does not know the database's schema"},
		"older": {`DROP TABLE machine_clients; DROP TABLE machine_client_keys; DELETE FROM schema_migrations WHERE version = 12`, "predates machine clients (schema version 12)"},
	} {
		t.Run(name, func(t *testing.T) {
			db := clientDB(t)
			addClient(t, db, "laptop", "k1", "bob")
			migration7Exec(t, db.db, tc.change)
			_, list := db.ListMachineClients(ctx)
			for what, err := range map[string]error{
				"add":    db.AddMachineClient(ctx, "new", keySum("n"), "bob", clientT0),
				"rotate": db.RotateMachineClient(ctx, "laptop", keySum("n"), clientT0),
				"list":   list,
			} {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: %v", what, err)
				}
			}
		})
	}
}

func TestCheckMachineTokenTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	addClient(t, db, "rotated", "r1", "bob")
	addClient(t, db, "revoked", "v1", "bob")
	addClient(t, db, "laptop", "k1", "bob")
	rotateClient(t, db, "rotated", "r2")
	revokeClient(t, db, "revoked")
	tx, err := db.BeginV2(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, tc := range []struct {
		id, key string
		want    error
	}{
		{"laptop", "k1", nil}, {"rotated", "r2", nil}, {"no row", "k1", nil},
		{"rotated", "r1", store.ErrClientRevoked}, {"revoked", "v1", store.ErrClientRevoked}, {"laptop", "r2", store.ErrClientRevoked},
	} {
		err := db.CheckMachineTokenTx(ctx, tx, tc.id, keySum(tc.key))
		if err == nil && tc.want != nil {
			t.Logf("%s with %s", tc.id, tc.key)
			t.Fatal("MUTATION-EFFECT shut-out-token-passes")
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("%s with %s: %v; want %v", tc.id, tc.key, err, tc.want)
		}
	}
	if err := db.CheckMachineTokenTx(ctx, tx, "laptop", ""); !errors.Is(err, store.ErrClientRevoked) {
		t.Errorf("no token: %v", err)
	}
	if owner, err := db.MachineClientOwner(ctx, tx, "laptop"); err != nil || owner != "bob" {
		t.Errorf("owner in the transaction: %q, %v", owner, err)
	}
}

func TestInsertChecksMachineClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	addClient(t, db, "rotated", "r1", "bob")
	addClient(t, db, "revoked", "v1", "bob")
	insert := func(client, id, sum string) error {
		return db.Insert(ctx, &store.Request{RequestID: id, Status: store.StatusPending, ClientID: client, Commands: []byte(`[]`), ClientTokenSHA256: sum})
	}
	if err := insert("rotated", "before", keySum("r1")); err != nil {
		t.Fatal(err)
	}
	if err := insert("revoked", "open", keySum("v1")); err != nil {
		t.Fatal(err)
	}
	rotateClient(t, db, "rotated", "r2")
	revokeClient(t, db, "revoked")
	for _, tc := range []struct{ name, client, id, sum string }{
		{"old token", "rotated", "n1", keySum("r1")},
		{"no token", "rotated", "n2", ""},
		{"revoked", "revoked", "n3", keySum("v1")},
		{"revoked, a repeated id", "revoked", "open", keySum("v1")},
	} {
		err := insert(tc.client, tc.id, tc.sum)
		if err == nil {
			t.Log(tc.name)
			t.Fatal("MUTATION-EFFECT shut-out-token-inserts")
		}
		if !errors.Is(err, store.ErrClientRevoked) {
			t.Errorf("%s: %v; want ErrClientRevoked", tc.name, err)
		}
		if tc.id == "open" {
			continue
		}
		if _, err := db.GetByID(ctx, tc.id); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: a row was stored: %v", tc.name, err)
		}
	}
	// A terminal row has no quota, but its client is checked too.
	if err := db.Insert(ctx, &store.Request{RequestID: "n4", Status: store.StatusDenied, ClientID: "revoked", Commands: []byte(`[]`), ClientTokenSHA256: keySum("v1")}); !errors.Is(err, store.ErrClientRevoked) {
		t.Errorf("terminal row: %v", err)
	}
	if err := insert("rotated", "n5", keySum("r2")); err != nil {
		t.Errorf("new token: %v", err)
	}
	if row, err := db.GetByID(ctx, "n5"); err != nil || row.ClientTokenSHA256 != "" {
		t.Errorf("the token's hash came back: %+v, %v", row, err)
	}
	if err := insert("no row", "n6", ""); err != nil {
		t.Errorf("a name without a row: %v", err)
	}
	// A full queue is reported as such only to a client that may ask.
	seedV2Quota(t, db, maxPendingPerClient, "rotated")
	if err := insert("rotated", "n7", keySum("r2")); !errors.Is(err, store.ErrQueueFull) {
		t.Errorf("full queue: %v", err)
	}
	if err := insert("rotated", "n8", keySum("r1")); !errors.Is(err, store.ErrClientRevoked) {
		t.Errorf("full queue, old token: %v", err)
	}
	if err := insert("rotated", "n5", keySum("r2")); !errors.Is(err, store.ErrDuplicateID) {
		t.Errorf("full queue, repeated id: %v", err)
	}
}

func TestCreateUserRefusesMachineClientName(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	importClient(t, db, "fleet", "k1")
	addClient(t, db, "laptop", "k2", "bob")
	addClient(t, db, "gone", "k3", "bob")
	revokeClient(t, db, "gone")
	create := func(id string, role store.Role) error {
		return db.CreateUser(context.Background(), &store.User{ID: id, Username: "name-" + id, Role: role})
	}
	for _, id := range []string{"laptop", "LapTop", "gone", "Gone", "Fleet"} {
		for _, role := range []store.Role{"operator", "admin"} {
			if err := create(id, role); !errors.Is(err, store.ErrDuplicate) || !strings.Contains(err.Error(), "machine client") {
				t.Errorf("%s %s: %v", role, id, err)
			}
		}
	}
	for _, id := range []string{"fleet", "carol"} {
		if err := create(id, "operator"); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	if err := create("carol", "operator"); !errors.Is(err, store.ErrDuplicate) || strings.Contains(err.Error(), "machine client") {
		t.Errorf("the same person twice: %v", err)
	}
}

func TestPolicyVoteRefusedForRevokedRequester(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	database, pstore, public, _, keyID, _ := newPolicyStoreHarness(t, 2, false)
	for _, voter := range []string{"voter-a", "voter-b", "root"} {
		addPolicyVoter(t, database, voter)
	}
	importClient(t, database, "machine", "k1")
	input := policyBootstrapInput(t, public, keyID, authorityID("a"), "machine", "4", 1, time.Unix(4000, 0))
	begin, err := pstore.Begin(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	request, err := pstore.MarkSubmissionAudited(ctx, begin.Request.Key(), begin.Request.StateVersion)
	if err != nil {
		t.Fatal(err)
	}
	if request, err = pstore.ActivateSubmission(ctx, request.Key(), request.StateVersion, input.Now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	vote := func(voter string, decision policystore.Decision) error {
		_, err := pstore.PrepareVote(ctx, policystore.VoteInput{ReviewID: request.ReviewID, Operator: voter,
			Decision: decision, AuthnMethod: policystore.AuthnSession, Now: input.Now.Add(2 * time.Second)})
		return err
	}
	if err := vote("voter-a", policystore.DecisionApprove); err != nil {
		t.Fatalf("vote before the revoke: %v", err)
	}
	revokeClient(t, database, "machine")
	// voter-a's repeat would otherwise carry on with the vote it cast before.
	for _, voter := range []string{"voter-a", "voter-b"} {
		for _, decision := range []policystore.Decision{policystore.DecisionApprove, policystore.DecisionDeny} {
			if err := vote(voter, decision); !errors.Is(err, policystore.ErrRequesterRevoked) {
				t.Errorf("%s %s after the revoke: %v", voter, decision, err)
			}
		}
	}
	var votes int
	if err := database.db.QueryRow(`SELECT count(*) FROM policy_votes`).Scan(&votes); err != nil || votes != 1 {
		t.Fatalf("%d votes stored, %v", votes, err)
	}
}

func TestOpenOfRevokedClients(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	addClient(t, db, "laptop", "k1", "bob")
	addClient(t, db, "other", "k2", "bob")
	for i, client := range []string{"laptop", "other", "no-row"} {
		putV2(t, db, fixtureV2(t, 10*i+1, client, "local-uid:1000"))
		putV2(t, db, fixtureV2(t, 10*i+2, client, ""))
		putV2(t, db, decidedV2(t, 10*i+3, client, ap.VoteApprove))
		putV2(t, db, decidedV2(t, 10*i+4, client, ap.VoteDeny))
		for _, status := range []store.Status{store.StatusPending, store.StatusApproved} {
			sum := map[string]string{"laptop": keySum("k1"), "other": keySum("k2")}[client]
			if err := db.Insert(ctx, &store.Request{RequestID: client + "-" + string(status), Status: status, ClientID: client, Commands: []byte(`[]`), ClientTokenSHA256: sum}); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := []RevokedOpen{
		{V2: V2Key{"laptop", "", statetest.ID(2)}, By: "root"},
		{V2: V2Key{"laptop", "local-uid:1000", statetest.ID(1)}, By: "root"},
		{V2: V2Key{"laptop", "", statetest.ID(3)}, By: "root"},
		{LegacyID: "laptop-pending", By: "root"},
	}
	if open, err := db.OpenOfRevokedClients(ctx, 256); err != nil || len(open) != 0 {
		t.Fatalf("before the revoke: %+v, %v", open, err)
	}
	if got := clientOf(t, db, "laptop").Open; got != len(want) {
		t.Fatalf("open count %d, want %d", got, len(want))
	}
	revokeClient(t, db, "laptop")
	open, err := db.OpenOfRevokedClients(ctx, 256)
	if err != nil || !reflect.DeepEqual(open, want) {
		t.Fatalf("open %+v, %v\nwant %+v", open, err, want)
	}
	if one, err := db.OpenOfRevokedClients(ctx, 1); err != nil || len(one) != 3 {
		t.Fatalf("with limit 1, one of each kind: %+v, %v", one, err)
	}
	if got := clientOf(t, db, "other").Open; got != len(want) {
		t.Fatalf("open count of the other client %d", got)
	}
}

// decidedV2 is a request of client with one vote on it.
func decidedV2(t *testing.T, id int, client, decision string) ap.R1 {
	t.Helper()
	return votedV2(t, fixtureV2(t, id, client, ""), id, decision)
}

// votedV2 is rec with bob's decision, id seconds after T0.
func votedV2(t *testing.T, rec ap.R1, id int, decision string) ap.R1 {
	t.Helper()
	in := ap.Inputs{Epoch: statetest.Epoch(1), Settings: v2TestSettings()}
	now := ap.Now{Wall: statetest.T0.Add(time.Duration(id) * time.Second)}
	rec, ans := ap.Apply(&rec, ap.AssistDone{Unavailable: "test"}, now, in)
	if ans.Code != "" {
		t.Fatalf("assist: %+v", ans)
	}
	rec, ans = ap.Apply(&rec, ap.CastVote{Operator: "bob", Decision: decision, Authn: "session", Flags: ap.VoteFlags{DenyVeto: true},
		Hosted: &ap.HostedTap{PlanHash: rec.Header.PlanHash, Revision: 1, Digest: rec.Header.Assist.Digest, Actions: ap.ActionsAt(1)}}, now, in)
	if ans.Code != "" || rec.Header.Decision == nil {
		t.Fatalf("vote: %+v", ans)
	}
	return rec
}

func TestClientShare(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	// seed adds count decided rows, of which the last shed have no details.
	next := 0
	seed := func(client string, count, shed int) {
		t.Helper()
		for i := range count {
			next++
			rec := decidedV2(t, next, client, ap.VoteDeny)
			putV2(t, db, rec)
			migration7Exec(t, db.db, `UPDATE approvals_v2 SET audited_complete = 1 WHERE request_id = ?`, rec.Header.RequestID)
			if i >= count-shed {
				migration7Exec(t, db.db, `UPDATE approvals_v2 SET shed = 1 WHERE request_id = ?`, rec.Header.RequestID)
			}
		}
	}
	over := func(ceiling int64, full bool) string {
		t.Helper()
		keys, err := db.OverShareV2(ctx, ceiling, full, time.Unix(1<<40, 0))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		last := ""
		for _, key := range keys {
			if key.RequestID <= last {
				t.Fatalf("not oldest first: %+v", keys)
			}
			last = key.RequestID
			out = append(out, key.ClientID)
		}
		return strings.Join(out, " ")
	}
	addClient(t, db, "big", "k1", "bob")
	addClient(t, db, "small", "k2", "bob")
	seed("big", 4, 1)
	seed("small", 1, 0)
	putV2(t, db, fixtureV2(t, 90, "big", "")) // pending: counted, never returned
	for _, tc := range []struct {
		ceiling int64
		full    bool
		want    string
	}{
		{8, true, "big big big"},       // share 4: big has 3 decided and 1 pending with details
		{9, true, "big big big"},       // rounded down
		{10, true, ""},                 // share 5
		{10, false, "big big big big"}, // all rows: 5
		{12, false, ""},                // share 6
		{1, true, "big big big small"}, // a share is at least 1
		{0, true, "big big big small"}, //
		{2, false, "big big big big small"},
	} {
		if got := over(tc.ceiling, tc.full); got != tc.want {
			t.Errorf("ceiling %d, full %v: %q; want %q", tc.ceiling, tc.full, got, tc.want)
		}
	}
	use := func(id string) ClientUse {
		t.Helper()
		tx, err := db.BeginV2(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		use, err := db.ClientUseTx(ctx, tx, id)
		if err != nil {
			t.Fatal(err)
		}
		return use
	}
	if got := use("big"); got != (ClientUse{Full: 4, All: 5, Clients: 2, Live: true}) {
		t.Errorf("use of big: %+v", got)
	}
	if got := use("no-row"); got != (ClientUse{Clients: 2}) {
		t.Errorf("use of a name without a row: %+v", got)
	}
	// A revoked client has no share, and the others share the ceiling.
	revokeClient(t, db, "small")
	seed("no-row", 1, 0)
	if got := over(1000, true); got != "small no-row" {
		t.Errorf("without a share: %q", got)
	}
	if got := over(4, true); got != "big big big small no-row" {
		t.Errorf("alone, at the ceiling: %q", got)
	}
	if got := over(5, true); got != "small no-row" {
		t.Errorf("alone, under the ceiling: %q", got)
	}
	if got := use("small"); got != (ClientUse{Full: 1, All: 1, Clients: 1}) {
		t.Errorf("use of a revoked client: %+v", got)
	}
	revokeClient(t, db, "big")
	if got := over(1000, true); got != "big big big small no-row" {
		t.Errorf("nobody left: %q", got)
	}
}

func TestRecentAuditByClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	for i, client := range []string{"a", "b", "a", "a", "A"} {
		if err := db.Insert(ctx, &store.Request{RequestID: fmt.Sprint(i), Status: store.StatusPending, ClientID: client, Commands: []byte(`[]`), CreatedAt: clientT0.Add(time.Duration(i/3) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	for limit, want := range map[int]string{0: "3 2 0", 2: "3 2"} {
		rows, err := db.RecentAuditByClient(ctx, "a", limit)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.RequestID)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("limit %d: %v; want %s", limit, got, want)
		}
	}
}

// The queries of every request and of the worker. The insert counts pending rows
// and must not do it over idx_requests_client, a client's whole history.
func TestMachineClientQueryPlans(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	for _, tc := range []struct {
		query string
		args  []any
		index string
	}{
		{`SELECT id FROM machine_clients WHERE token_sha256 = ? AND revoked_at IS NULL`, []any{"x"}, "sqlite_autoindex_machine_clients_2 (token_sha256=?)"},
		{recentAuditByClientSQL, []any{"x", 1}, "idx_requests_client (client_id=?)"},
		{revokedPendingV2SQL, []any{1}, "idx_approvals_v2_pending"},
		{revokedLiveV2SQL, []any{1}, "idx_approvals_v2_live"},
		{revokedPendingV1SQL, []any{1}, "idx_requests_status (status=?)"},
		{insertRequestSQL, make([]any, strings.Count(insertRequestSQL, "?")), "idx_requests_status (status=?)"},
		{countV2SQL, nil, "USING COVERING INDEX idx_approvals_v2_full"},
		{clientUseSQL, []any{"x"}, "USING INDEX idx_approvals_v2_full"},
	} {
		rows, err := db.db.Query("EXPLAIN QUERY PLAN "+tc.query, tc.args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		if joined := strings.Join(plan, "\n"); !strings.Contains(joined, tc.index) || strings.Contains(joined, "TEMP B-TREE") ||
			tc.query == insertRequestSQL && (strings.Contains(joined, "idx_requests_client") || strings.Count(joined, "idx_approvals_v2_open") != 2) {
			t.Errorf("%s\nplan:\n%s\nwant %s", tc.query, joined, tc.index)
		}
		if tc.query == countV2SQL || tc.query == clientUseSQL {
			// Neither count may scan the approvals_v2 table without an index:
			// CountV2 uses two covering indexes and ClientUseTx counts per-client
			// totals through a covering index.
			joined := strings.Join(plan, "\n")
			for _, line := range plan {
				if strings.HasSuffix(line, "SCAN approvals_v2") {
					t.Errorf("%s scans approvals_v2 without an index:\n%s", tc.query, joined)
				}
			}
			if tc.query == countV2SQL && strings.Count(joined, "USING COVERING INDEX") < 2 {
				t.Errorf("%s does not use covering indexes for both counts:\n%s", tc.query, joined)
			}
			if tc.query == clientUseSQL && !strings.Contains(joined, "USING COVERING INDEX") {
				t.Errorf("%s does not count client rows through a covering index:\n%s", tc.query, joined)
			}
		}
	}
}

// A new key after a theft cuts read leases like a revoke. The key a client
// starts with cuts nothing.
func TestLastClientRevokeCountsNewKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	last := func(now time.Time) int64 {
		t.Helper()
		at, err := db.LastClientRevoke(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	later := clientT0.Add(24 * time.Hour)
	addClient(t, db, "laptop", "k1", "bob")
	addClient(t, db, "desk", "k2", "bob")
	importClient(t, db, "alice", "k3")
	if at := last(later); at != 0 {
		t.Errorf("new clients: %d; want 0", at)
	}
	rotated := clientT0.Add(time.Minute).Unix()
	rotateClient(t, db, "laptop", "k4")
	if at := last(later); at != rotated {
		t.Errorf("MUTATION-EFFECT read-lease-cut: after a new key: %d; want %d", at, rotated)
	}
	if at := last(clientT0); at != 0 {
		t.Errorf("a new key that lies ahead: %d; want 0", at)
	}
	revokeClient(t, db, "desk")
	if at, want := last(later), clientT0.Add(time.Hour).Unix(); at != want {
		t.Errorf("after a revoke: %d; want %d", at, want)
	}
	replaced := clientT0.Add(2 * time.Hour)
	if _, err := db.ImportMachineClient(ctx, "alice", keySum("k5"), replaced); err != nil {
		t.Fatal(err)
	}
	if at := last(later); at != replaced.Unix() {
		t.Errorf("after a new key in the key file: %d; want %d", at, replaced.Unix())
	}
}

// The client can still get leases while its revoke waits for the write lock, so
// the revoke must carry the time after the wait.
func TestRevokeAndRotateCountTheWaitForTheLock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, change := range map[string]func(*DB) error{
		"revoke": func(db *DB) error { return db.RevokeMachineClient(ctx, "laptop", "root", clientT0, nil) },
		"rotate": func(db *DB) error { return db.RotateMachineClient(ctx, "laptop", keySum("k2"), clientT0) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := clientDB(t)
			if err := db.AddMachineClient(ctx, "laptop", keySum("k1"), "bob", clientT0.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			other, err := db.BeginV2(ctx)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- change(db) }()
			time.Sleep(2 * time.Second)
			if err := other.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			at, err := db.LastClientRevoke(ctx, clientT0.Add(time.Hour))
			if err != nil || at < clientT0.Unix()+1 {
				t.Errorf("MUTATION-EFFECT read-lease-cut: at %d, %v; want at least 1 s after %d", at, err, clientT0.Unix())
			}
		})
	}
}
