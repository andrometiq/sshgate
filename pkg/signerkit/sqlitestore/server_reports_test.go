package sqlitestore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func reportOf(key, account, by string, at time.Time, ids ...string) serverlist.Report {
	return serverlist.Report{Account: account, Fingerprint: listFP(key), KeyIDs: ids, By: by, At: at}
}

func saveReports(t *testing.T, db *DB, want []bool, reports ...serverlist.Report) {
	t.Helper()
	if stored, err := db.SaveServerReports(context.Background(), reports); err != nil || !reflect.DeepEqual(stored, want) {
		t.Fatalf("stored %v, %v; want %v", stored, err, want)
	}
}

func readReports(t *testing.T, path string) (serverlist.List, []serverlist.Report) {
	t.Helper()
	list, reports, err := ReadServerReports(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return list, reports
}

// A report replaces the one before it, an unlisted server has none, and a
// removed or changed entry takes its reports with it, also if it comes back.
func TestServerReportsFollowTheList(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := listT0.Add(time.Minute)
	both := listOf(true, listEntry("db", "deploy", "c"), listEntry("web-1", "deploy", "a", "b"))
	saveList(t, db, both, "alice", listT0)
	saveReports(t, db, []bool{true, false, false, true},
		reportOf("a", "deploy", "laptop", listT0, "00000000000000aa"),
		reportOf("a", "root", "laptop", listT0, "00000000000000aa"),
		reportOf("x", "deploy", "laptop", listT0, "00000000000000aa"),
		reportOf("c", "deploy", "laptop", listT0, "00000000000000aa"))
	latest := reportOf("a", "deploy", "desktop", at, "00000000000000bb", "00000000000000aa")
	saveReports(t, db, []bool{true}, latest)
	list, reports := readReports(t, path)
	if want := []serverlist.Report{latest, reportOf("c", "deploy", "laptop", listT0, "00000000000000aa")}; !reflect.DeepEqual(reports, want) || !reflect.DeepEqual(list, both) {
		t.Fatalf("read %+v and %+v, want %+v", list, reports, want)
	}
	if _, state := readList(t, db); state.Revision != 1 || state.SweptRevision != 0 {
		t.Fatalf("a report counts as a change of the list: %+v", state)
	}

	gone := listOf(true, both.Entries[0])
	saveList(t, db, gone, "alice", at)
	saveList(t, db, both, "alice", at)
	if _, reports := readReports(t, path); len(reports) != 1 || reports[0].Fingerprint != listFP("c") {
		t.Fatalf("MUTATION-EFFECT report-survives-removal\nafter a removal and a new enrollment: %+v", reports)
	}
	moved := listOf(true, both.Entries[0], both.Entries[1])
	moved.Entries[0].Host = "203.0.113.8"
	saveList(t, db, moved, "alice", at)
	if _, reports := readReports(t, path); len(reports) != 0 {
		t.Fatalf("a changed entry keeps %+v", reports)
	}
}

func TestServerReportsNeedAUsableList(t *testing.T) {
	t.Parallel()
	db := clientDB(t)
	saveList(t, db, listOf(true, listEntry("web-1", "deploy", "a")), "alice", listT0)
	migration7Exec(t, db.db, `UPDATE servers SET host = 'a b'`)
	if stored, err := db.SaveServerReports(context.Background(), []serverlist.Report{reportOf("a", "deploy", "laptop", listT0, "00000000000000aa")}); err == nil {
		t.Fatalf("stored %v beside a list that can't be used", stored)
	}
}

// Each doubt about the database is an error, and the file stays as it is.
func TestReadServerReportsRefuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		want  string
		spoil func(t *testing.T, path string)
	}{
		"missing":     {"no such file", func(t *testing.T, path string) { must(t, os.Remove(path)) }},
		"no database": {"not a database", func(t *testing.T, path string) { must(t, os.WriteFile(path, bytes.Repeat([]byte("x"), 4096), 0o600)) }},
		"empty file":  {"schema_migrations", func(t *testing.T, path string) { must(t, os.Truncate(path, 0)) }},
		"link": {"not a regular file", func(t *testing.T, path string) {
			must(t, os.Rename(path, path+".real"))
			must(t, os.Symlink(path+".real", path))
		}},
		"cut-off change":  {"unfinished change", func(t *testing.T, path string) { must(t, os.WriteFile(path+"-journal", []byte("x"), 0o600)) }},
		"wal without shm": {"start the service once", func(t *testing.T, path string) { must(t, os.WriteFile(path+"-wal", nil, 0o600)) }},
		"older": {"older than the server list", func(t *testing.T, path string) {
			spoilDB(t, path, `DELETE FROM schema_migrations WHERE version = 13`)
		}},
		"newer": {"unsupported version 99", func(t *testing.T, path string) {
			spoilDB(t, path, `INSERT INTO schema_migrations (version, name, applied_at) VALUES (99, 'x', 1)`)
		}},
		"bad list":   {"server_list_unusable", func(t *testing.T, path string) { spoilDB(t, path, `UPDATE servers SET host = 'a b'`) }},
		"bad report": {"key ids", func(t *testing.T, path string) { spoilDB(t, path, `UPDATE server_reports SET key_ids = '{'`) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "state.db")
			db, err := Open(path)
			must(t, err)
			saveList(t, db, listOf(true, listEntry("web-1", "deploy", "a")), "alice", listT0)
			saveReports(t, db, []bool{true}, reportOf("a", "deploy", "laptop", listT0, "00000000000000aa"))
			must(t, db.Close())
			c.spoil(t, path)
			before, _ := os.ReadFile(path)
			names := dirNames(t, path)
			if list, reports, err := ReadServerReports(context.Background(), path); err == nil || !strings.Contains(err.Error(), c.want) || list.On || reports != nil {
				t.Fatalf("read %+v, %+v, %v; want an error with %q", list, reports, err, c.want)
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(before, after) || dirNames(t, path) != names {
				t.Fatalf("the files changed: %s, then %s", names, dirNames(t, path))
			}
		})
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func spoilDB(t *testing.T, path, statement string) {
	t.Helper()
	db, err := Open(path)
	must(t, err)
	migration7Exec(t, db.db, statement)
	must(t, db.Close())
}

func dirNames(t *testing.T, path string) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	must(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

// What a revoked machine said about servers confirms nothing any more, and it
// can say nothing new.
func TestRevokeEmptiesReports(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateUser(ctx, &store.User{ID: "root", Username: "root", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"laptop", "desktop"} {
		if err := db.AddMachineClient(ctx, id, keySum(id), "root", listT0); err != nil {
			t.Fatal(err)
		}
	}
	saveList(t, db, listOf(true, listEntry("db", "deploy", "c"), listEntry("web-1", "deploy", "a")), "alice", listT0)
	kept := reportOf("c", "deploy", "desktop", listT0, "00000000000000aa")
	revoked := reportOf("a", "deploy", "laptop", listT0, "00000000000000aa")
	saveReports(t, db, []bool{true, true}, revoked, kept)
	if err := db.RevokeMachineClient(ctx, "laptop", "root", listT0, nil); err != nil {
		t.Fatal(err)
	}
	if stored, err := db.SaveServerReports(ctx, []serverlist.Report{revoked}); !errors.Is(err, store.ErrClientRevoked) {
		t.Errorf("MUTATION-EFFECT report-saved-after-revoke\nstored %v, %v", stored, err)
	}
	revoked.KeyIDs = []string{}
	if _, reports := readReports(t, path); !reflect.DeepEqual(reports, []serverlist.Report{revoked, kept}) {
		t.Errorf("MUTATION-EFFECT report-survives-revoke\nafter the revoke: %+v", reports)
	}
}
