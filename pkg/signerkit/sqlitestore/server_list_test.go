package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

var listT0 = time.Unix(1_800_000_000, 0).UTC()

func listFP(c string) string { return "SHA256:" + strings.Repeat(c, 43) }

func listEntry(name, account string, keys ...string) ap.ServerEntry {
	e := ap.ServerEntry{Name: name, Account: account, Host: "203.0.113.7", Port: 22}
	for _, k := range keys {
		e.Fingerprints = append(e.Fingerprints, listFP(k))
	}
	return e
}

func listOf(on bool, entries ...ap.ServerEntry) serverlist.List {
	return serverlist.List{On: on, Entries: entries}
}

func readList(t *testing.T, db *DB) (serverlist.List, ListState) {
	t.Helper()
	list, state, err := db.ServerList(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return list, state
}

func trySaveList(db *DB, old, new serverlist.List, by string, at time.Time) error {
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := db.SaveServerList(context.Background(), tx, old, new, by, at); err != nil {
		return err
	}
	return tx.Commit()
}

func saveList(t *testing.T, db *DB, new serverlist.List, by string, at time.Time) {
	t.Helper()
	old, _ := readList(t, db)
	if err := trySaveList(db, old, new, by, at); err != nil {
		t.Fatal(err)
	}
}

func checkMigration13(t *testing.T, db *DB) {
	t.Helper()
	var name string
	if err := db.db.QueryRow(`SELECT name FROM schema_migrations WHERE version = 13`).Scan(&name); err != nil || name != "server_list" {
		t.Fatalf("ledger row 13: %q, %v", name, err)
	}
	for _, object := range []string{"server_list_state", "servers", "server_host_keys", "idx_server_host_keys_name", "server_reports"} {
		var count int
		if err := db.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = ?`, object).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s: %d, %v", object, count, err)
		}
	}
}

func TestMigration13FromEveryVersion(t *testing.T) {
	t.Parallel()
	for from := range 13 {
		t.Run(fmt.Sprint(from), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "old.db")
			if err := openOldSchema(path, from); err != nil {
				t.Fatal(err)
			}
			db, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			checkMigration13(t, db)
			if list, state := readList(t, db); !reflect.DeepEqual(list, serverlist.List{}) || !reflect.DeepEqual(state, ListState{}) {
				t.Fatalf("an upgraded database has the list %+v, %+v", list, state)
			}
		})
	}
}

// openOldSchema makes a database that ends at an earlier version.
func openOldSchema(path string, version int) error {
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return err
	}
	defer raw.Close()
	for _, m := range migrations {
		if m.Version <= version {
			if err := applyOne(raw, m); err != nil {
				return err
			}
		}
	}
	if version == 0 {
		return nil // no file yet
	}
	return os.Chmod(path, 0o600)
}

func TestMigration13Twice(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	want := listOf(true, listEntry("web-1", "deploy", "a", "b"))
	saveList(t, db, want, "alice", listT0)
	_, before := readList(t, db)
	migration7Exec(t, db.db, `DELETE FROM schema_migrations WHERE version = 13`)
	for range 2 {
		if err := runMigrations(db.db); err != nil {
			t.Fatal(err)
		}
	}
	checkMigration13(t, db)
	if list, state := readList(t, db); !reflect.DeepEqual(list, want) || !reflect.DeepEqual(state, before) {
		t.Fatalf("after the second run: %+v, %+v", list, state)
	}
}

// TestOldBinaryRefusesNewerVersion shortens the package's own list of
// migrations, so it must not run beside other tests.
func TestOldBinaryRefusesNewerVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:len(all)-1]
	if db, err := Open(path); err == nil || !strings.Contains(err.Error(), "unsupported version 13") {
		if db != nil {
			db.Close()
		}
		t.Fatalf("a program without the server list opens the database: %v", err)
	}
}

func TestMigration13Constraints(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	const server = `INSERT INTO servers (name_key, name, account, read_only, host, port, enrolled_by, enrolled_at) VALUES (?,?,?,?,?,?,'alice',1)`
	const key = `INSERT INTO server_host_keys (fingerprint, account, name_key) VALUES (?,?,?)`
	const report = `INSERT INTO server_reports (fingerprint, account, key_ids, reported_by, reported_at) VALUES (?,?,'[]','laptop',1)`
	migration7Exec(t, db.db, server, "web-1", "Web-1", "deploy", 0, "h", 22)
	migration7Exec(t, db.db, server, "web-2", "web-2", "deploy", 0, "h", 22)
	migration7Exec(t, db.db, key, listFP("a"), "deploy", "web-1")
	migration7Exec(t, db.db, report, listFP("a"), "deploy")
	long := strings.Repeat("n", 65)
	for _, tc := range []struct {
		name, want, query string
		args              []any
	}{
		{"second state row", "CHECK", `INSERT INTO server_list_state(id) VALUES (2)`, nil},
		{"rule neither on nor off", "CHECK", `UPDATE server_list_state SET enabled = 2`, nil},
		{"change without a name", "CHECK", `UPDATE server_list_state SET revision = 1, changed_at = 1`, nil},
		{"change without a time", "CHECK", `UPDATE server_list_state SET revision = 1, changed_by = 'alice'`, nil},
		{"name without a change", "CHECK", `UPDATE server_list_state SET changed_by = 'alice', changed_at = 1`, nil},
		{"swept a change to come", "CHECK", `UPDATE server_list_state SET swept_revision = 1`, nil},
		{"key is not the name", "CHECK", server, []any{"web-3", "web-4", "deploy", 0, "h", 22}},
		{"key in upper case", "CHECK", server, []any{"Web-3", "Web-3", "deploy", 0, "h", 22}},
		{"same name, other case", "UNIQUE", server, []any{"web-1", "WEB-1", "root", 0, "h", 22}},
		{"empty name", "CHECK", server, []any{"", "", "deploy", 0, "h", 22}},
		{"long name", "CHECK", server, []any{long, long, "deploy", 0, "h", 22}},
		{"empty account", "CHECK", server, []any{"web-3", "web-3", "", 0, "h", 22}},
		{"read_only is 2", "CHECK", server, []any{"web-3", "web-3", "deploy", 2, "h", 22}},
		{"no host", "CHECK", server, []any{"web-3", "web-3", "deploy", 0, "", 22}},
		{"port 0", "CHECK", server, []any{"web-3", "web-3", "deploy", 0, "h", 0}},
		{"port too high", "CHECK", server, []any{"web-3", "web-3", "deploy", 0, "h", 65536}},
		{"host key of two servers", "UNIQUE", key, []any{listFP("a"), "deploy", "web-2"}},
		{"host key of no server", "FOREIGN KEY", key, []any{listFP("b"), "deploy", "web-3"}},
		{"host key under another account", "FOREIGN KEY", key, []any{listFP("b"), "root", "web-1"}},
		{"short fingerprint", "CHECK", key, []any{"SHA256:x", "deploy", "web-1"}},
		{"another hash", "CHECK", key, []any{"SHA512:" + strings.Repeat("a", 43), "deploy", "web-1"}},
		{"report for an unknown host key", "FOREIGN KEY", report, []any{listFP("b"), "deploy"}},
	} {
		if _, err := db.db.Exec(tc.query, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want+" constraint failed") {
			t.Errorf("%s: %v; want a failed %s constraint", tc.name, err, tc.want)
		}
	}
	migration7Exec(t, db.db, `DELETE FROM servers WHERE name_key = 'web-1'`)
	for _, table := range []string{"server_host_keys", "server_reports"} {
		var left int
		if err := db.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&left); err != nil || left != 0 {
			t.Errorf("%s keeps %d rows of a removed server, %v", table, left, err)
		}
	}
}

func TestServerListRoundTrip(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	first := listOf(false, listEntry("App", "deploy", "a", "b"), listEntry("db", "deploy", "c"), listEntry("web-1", "deploy", "d"))
	first.Entries[1].ReadOnly = true
	saveList(t, db, first, "alice", listT0)
	if list, state := readList(t, db); !reflect.DeepEqual(list, first) || state.Revision != 1 || state.SweptRevision != 0 || state.ChangedBy != "alice" || !state.ChangedAt.Equal(listT0) {
		t.Fatalf("read back %+v, %+v", list, state)
	}
	migration7Exec(t, db.db, `INSERT INTO server_reports SELECT fingerprint, account, '[]', 'laptop', 1 FROM server_host_keys`)

	// Host keys move between entries, one entry gets another name, one stays.
	second := listOf(true, listEntry("App", "deploy", "c"), listEntry("cache", "deploy", "a", "b"), listEntry("web-1", "deploy", "d"))
	saveList(t, db, second, "bob", listT0.Add(time.Hour))
	list, state := readList(t, db)
	if !reflect.DeepEqual(list, second) || state.Revision != 2 || state.ChangedBy != "bob" {
		t.Fatalf("read back %+v, %+v", list, state)
	}
	late := Enrolled{"bob", listT0.Add(time.Hour)}
	if want := []Enrolled{late, late, {"alice", listT0}}; !reflect.DeepEqual(state.Enrolled, want) {
		t.Fatalf("enrolled %+v, want %+v", state.Enrolled, want)
	}
	var reported string
	if err := db.db.QueryRow(`SELECT group_concat(name_key) FROM server_reports JOIN server_host_keys USING (fingerprint, account)`).Scan(&reported); err != nil || reported != "web-1" {
		t.Fatalf("reports are left for %q, %v; want only the entry that didn't change", reported, err)
	}
	// Only the rule changes: every entry keeps its row.
	second.On = false
	saveList(t, db, second, "carol", listT0.Add(2*time.Hour))
	if list, state := readList(t, db); !reflect.DeepEqual(list, second) || state.Revision != 3 || slices.ContainsFunc(state.Enrolled, func(e Enrolled) bool { return e.By == "carol" }) {
		t.Fatalf("read back %+v, %+v", list, state)
	}

	for name, err := range map[string]error{
		"list nobody read":  trySaveList(db, first, second, "alice", listT0),
		"not an operator":   trySaveList(db, second, listOf(true), "", listT0),
		"a list with rules": trySaveList(db, second, listOf(true, listEntry("a", "x", "a"), listEntry("b", "x", "a")), "alice", listT0),
	} {
		if err == nil {
			t.Errorf("%s: saved", name)
		}
	}
	if list, state := readList(t, db); !reflect.DeepEqual(list, second) || state.Revision != 3 {
		t.Fatalf("a refused change left %+v, %+v", list, state)
	}
}

// The worker reads the list every second, and every submit and claim reads it
// under the write lock, so a full one must not cost a search of all host keys
// for each server.
func TestFullServerListIsReadByIndex(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	full := listOf(true)
	for i := range serverlist.MaxEntries {
		entry := listEntry(fmt.Sprintf("web-%04d", i), "deploy")
		for key := range 3 {
			entry.Fingerprints = append(entry.Fingerprints, fmt.Sprintf("SHA256:%043d", 3*i+key))
		}
		full.Entries = append(full.Entries, entry)
	}
	saveList(t, db, full, "alice", listT0)
	if list, _ := readList(t, db); !reflect.DeepEqual(list, full) {
		t.Fatalf("read back %d entries", len(list.Entries))
	}
	rows, err := db.db.Query("EXPLAIN QUERY PLAN " + serverListSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if joined := strings.Join(plan, "\n"); rows.Err() != nil || strings.Contains(joined, "AUTOMATIC") ||
		!strings.Contains(joined, "COVERING INDEX idx_server_host_keys_name (name_key=? AND account=?)") {
		t.Fatalf("%v, plan:\n%s", rows.Err(), joined)
	}
}

// TestServerListUnusable breaks the stored list in ways that the constraints
// let through. None may read as an empty or a shorter list.
func TestServerListUnusable(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"no state row":            `DELETE FROM server_list_state`,
		"a server without a key":  `DELETE FROM server_host_keys WHERE name_key = 'web-1'`,
		"a name outside the rule": `UPDATE servers SET name = 'web 1', name_key = 'web 1' WHERE name_key = 'spare'`,
		"a key outside the rule":  `UPDATE server_host_keys SET fingerprint = 'SHA256:' || replace(hex(zeroblob(21)), '0', ' ') || ' '  WHERE name_key = 'web-1'`,
	} {
		t.Run(name, func(t *testing.T) {
			db := clientDB(t)
			saveList(t, db, listOf(true, listEntry("web-1", "deploy", "a")), "alice", listT0)
			migration7Exec(t, db.db, `INSERT INTO servers VALUES ('spare','spare','deploy',0,'h',22,'alice',1)`)
			migration7Exec(t, db.db, change)
			list, _, err := db.ServerList(context.Background(), nil)
			if err == nil && name == "no state row" {
				t.Fatalf("MUTATION-EFFECT missing-state-row-reads-as-off\nread %+v without error", list)
			}
			var refusal *ap.Refusal
			if !errors.As(err, &refusal) || refusal.Name != ap.RefusalListUnusable || list.On || len(list.Entries) != 0 {
				t.Fatalf("read %+v, %v", list, err)
			}
		})
	}
	db := clientDB(t)
	migration7Exec(t, db.db, `DROP TABLE server_list_state`)
	var refusal *ap.Refusal
	if _, _, err := db.ServerList(context.Background(), nil); err == nil || errors.As(err, &refusal) {
		t.Fatalf("a database that can't be read: %v", err)
	}
}

func TestRemoveServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	saveList(t, db, listOf(true, listEntry("db", "deploy", "c"), listEntry("Web-1", "deploy", "a", "b")), "alice", listT0)
	refused := errors.New("not allowed")
	for name, tc := range map[string]struct {
		server   string
		revision int64
		check    error
		want     error
	}{
		"refused by the check": {"Web-1", 1, refused, refused},
		"a stale page":         {"Web-1", 0, nil, store.ErrListChanged},
		"an unknown name":      {"web-9", 1, nil, store.ErrNotFound},
	} {
		if _, err := db.RemoveServer(ctx, tc.server, tc.revision, "bob", listT0, func(*sql.Tx) error { return tc.check }); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	gone, err := db.RemoveServer(ctx, "web-1", 1, "bob", listT0.Add(time.Minute), nil)
	if err != nil || !reflect.DeepEqual(gone, listEntry("Web-1", "deploy", "a", "b")) {
		t.Fatalf("removed %+v, %v", gone, err)
	}
	if list, state := readList(t, db); !reflect.DeepEqual(list, listOf(true, listEntry("db", "deploy", "c"))) || state.Revision != 2 || state.ChangedBy != "bob" {
		t.Fatalf("left %+v, %+v", list, state)
	}
	var key string
	var evidence []byte
	if err := db.db.QueryRow(`SELECT event_key, evidence FROM legacy_expiry_outbox`).Scan(&key, &evidence); err != nil || key != "server-removed:2" {
		t.Fatalf("audit row %q, %v", key, err)
	}
	var e ServerRemovedEvidence
	if err := json.Unmarshal(evidence, &e); err != nil || e.By != "bob" || !reflect.DeepEqual(e.Server, gone) {
		t.Fatalf("evidence %s, %v", evidence, err)
	}
}

func TestMarkServerListSwept(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := clientDB(t)
	saveList(t, db, listOf(false, listEntry("db", "deploy", "c")), "alice", listT0)
	saveList(t, db, listOf(true, listEntry("db", "deploy", "c")), "alice", listT0)
	for _, step := range []struct{ mark, want int64 }{{1, 1}, {2, 2}, {1, 2}} {
		if err := db.MarkServerListSwept(ctx, step.mark); err != nil {
			t.Fatal(err)
		}
		if _, state := readList(t, db); state.SweptRevision != step.want {
			t.Fatalf("after %d: swept %d, want %d", step.mark, state.SweptRevision, step.want)
		}
	}
	if err := db.MarkServerListSwept(ctx, 3); err == nil {
		t.Fatal("swept a change that was never made")
	}
}
