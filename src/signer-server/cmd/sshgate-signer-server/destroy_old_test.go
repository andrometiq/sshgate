package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func enrolledServer(name string) ap.ServerEntry {
	return statetest.EnrollDraft(statetest.ID(1), statetest.T0, false, name).EnrollServers.Servers[0].ServerEntry
}

func enrollServers(t *testing.T, db *sqlitestore.DB, names ...string) {
	t.Helper()
	var next serverlist.List
	for _, name := range names {
		next.Entries = append(next.Entries, enrolledServer(name))
	}
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := errors.Join(db.SaveServerList(context.Background(), tx, serverlist.List{}, next, "alice", time.Now()), tx.Commit()); err != nil {
		t.Fatal(err)
	}
}

// switchedKey is a signing key whose switch was an hour ago.
func switchedKey(t *testing.T) (keyPath, activeID string) {
	t.Helper()
	keyPath, _ = newSigningKey(t)
	switchKey(t, keyPath)
	return keyPath, sigwire.KeyID(readKeyFiles(t, keyPath).Active)
}

func switchKey(t *testing.T, keyPath string) {
	t.Helper()
	for _, action := range []string{"new", "use-next"} {
		if code, _, stderr := runCapturedAsRoot(t, "--signing-key-file", keyPath, "--rotate-key="+action); code != 0 {
			t.Fatalf("%s: exit %d\n%s", action, code, stderr)
		}
	}
	at := time.Now().Add(-time.Hour)
	if err := os.Chtimes(keyPath+".old.pub", at, at); err != nil {
		t.Fatal(err)
	}
}

func directoryContent(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(data)
	}
	return files
}

func destroyOld(t *testing.T, want int, keyPath, dbPath string, flags ...string) (stdout, stderr string) {
	t.Helper()
	code, stdout, stderr := runCapturedAsRoot(t, append([]string{"--signing-key-file", keyPath, "--db", dbPath, "--rotate-key=destroy-old"}, flags...)...)
	if _, err := os.Lstat(keyPath + ".old"); code != want || (err == nil) != (want != 0) {
		t.Fatalf("exit %d, want %d; the old key: %v\n%s%s", code, want, err, stdout, stderr)
	}
	return stdout, stderr
}

func requireTexts(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
}

// destroy-old runs as root on a database that belongs to the service: whatever
// it decides, the folder of the database is the same after it.
func TestDestroyOldNeverMigrates(t *testing.T) {
	keyPath, activeID := switchedKey(t)
	db, path := clientStore(t)
	enrollServers(t, db, "web-1", "web-2")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	untouched := func(want int, flags ...string) (string, string) {
		t.Helper()
		before := directoryContent(t, filepath.Dir(path))
		stdout, stderr := destroyOld(t, want, keyPath, path, flags...)
		if after := directoryContent(t, filepath.Dir(path)); !reflect.DeepEqual(before, after) {
			t.Fatalf("MUTATION-EFFECT destroy-old-writes-database\nthe folder held %d files, and now %d", len(before), len(after))
		}
		return stdout, stderr
	}
	stdout, stderr := untouched(1)
	requireTexts(t, stdout, "web-1 (", "web-2 (", ": never reported\n", "add --force")
	requireTexts(t, stderr, "nothing was destroyed")

	old := openBootstrapStore(t, path)
	tx, err := old.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, statement := range []string{`DROP TABLE server_reports`, `DROP TABLE server_host_keys`, `DROP TABLE servers`, `DROP TABLE server_list_state`, `DELETE FROM schema_migrations WHERE version = 13`} {
		if _, err := tx.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tx.Commit(), old.Close()); err != nil {
		t.Fatal(err)
	}
	stdout, _ = untouched(1)
	requireTexts(t, stdout, "Nothing was checked: ", path+" (set by --db)", "older than the server list")

	missing := filepath.Join(t.TempDir(), "state.db")
	stdout, _ = destroyOld(t, 1, keyPath, missing)
	requireTexts(t, stdout, "Nothing was checked: ", missing)
	if files := directoryContent(t, filepath.Dir(missing)); len(files) != 0 {
		t.Fatalf("it made a database: %d files", len(files))
	}

	stdout, _ = untouched(0, "--force")
	requireTexts(t, stdout, "older than the server list", "Going on because of --force.")
	if activeID != sigwire.KeyID(readKeyFiles(t, keyPath).Active) {
		t.Error("another key signs now")
	}
}

// The service runs, a machine reports, and root destroys the old key beside it.
func TestDestroyOldWhileDaemonRuns(t *testing.T) {
	d := newDeployment(t, "alice", "bob")
	db := openBootstrapStore(t, d.db)
	enrollServers(t, db, "web-1")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(d.dir, "signing.key")
	d.start()
	switchKey(t, keyPath)
	d.restart()
	report := func(keyID string) {
		t.Helper()
		entry := enrolledServer("web-1")
		got, err := d.machine("api-key").ask(aw.ServerReportRequest{ApprovalProto: aw.Proto, Kind: aw.KindServerReport,
			Reports: []aw.ServerReport{{Account: entry.Account, Fingerprint: entry.Fingerprints[0], KeyIDs: []string{keyID}}}})
		if err != nil || got.ServerReport == nil || !got.ServerReport.Stored[0] {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	files := readKeyFiles(t, keyPath)
	report(sigwire.KeyID(files.Other))
	stdout, _ := destroyOld(t, 1, keyPath, d.db)
	requireTexts(t, stdout, "last reported by alice at ", ", without the new key\n")
	report(sigwire.KeyID(files.Active))
	stdout, _ = destroyOld(t, 0, keyPath, d.db)
	requireTexts(t, stdout, "Checked: every server")
	report(sigwire.KeyID(files.Active)) // the service still writes
	d.restart()
	report(sigwire.KeyID(files.Active))
}

func TestForceOnlyWithDestroyOld(t *testing.T) {
	keyPath, _ := newSigningKey(t)
	for _, flags := range [][]string{{"--rotate-key=new"}, {"--rotate-key=destroy-next"}, nil} {
		code, _, stderr := runCapturedAsRoot(t, append([]string{"--signing-key-file", keyPath, "--force"}, flags...)...)
		if code != 1 || !strings.Contains(stderr, "--force goes only with --rotate-key=destroy-old") {
			t.Errorf("%v: exit %d, %s", flags, code, stderr)
		}
	}
	if files := readKeyFiles(t, keyPath); files.Other != nil {
		t.Errorf("a refused flag made a key: %+v", files)
	}
}
