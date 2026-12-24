package sqlitestore

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

// migration9WayBack is the CHANGELOG's way back to version 8, run with the
// service stopped.
const migration9WayBack = `DROP TABLE totp_lockout; DELETE FROM schema_migrations WHERE version = 9;`

func TestMigration9UpgradeCascadeWayBack(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	database := lockoutDB(t, path, "alice")
	mustAttempt(t, database, "alice", store.TOTPClassSignIn, -1, lockoutT0)

	// Step down from version 13 to version 9, then apply migration 9's way
	// back to leave a version-8 database: ledger max 8, no table.
	if _, err := database.db.Exec(`DROP TABLE server_reports; DROP TABLE server_host_keys; DROP TABLE servers; DROP TABLE server_list_state; DELETE FROM schema_migrations WHERE version = 13; DROP TABLE machine_clients; DROP TABLE machine_client_keys; DROP INDEX idx_requests_client; DELETE FROM schema_migrations WHERE version = 12; DROP INDEX IF EXISTS idx_approvals_v2_live; DELETE FROM schema_migrations WHERE version = 11; DROP INDEX IF EXISTS idx_approvals_v2_pending; DELETE FROM schema_migrations WHERE version = 10;`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(migration9WayBack); err != nil {
		t.Fatal(err)
	}
	var maxVersion, tables int
	if err := database.db.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&maxVersion); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'totp_lockout'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if maxVersion != 8 || tables != 0 {
		t.Fatalf("after the way back: ledger max %d, %d totp_lockout tables", maxVersion, tables)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	// From version 8, Open applies migration 9 to an empty table.
	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upgraded.Close() })
	var name string
	if err := upgraded.db.QueryRow(`SELECT name FROM schema_migrations WHERE version = 9`).Scan(&name); err != nil || name != "totp_lockout" {
		t.Fatalf("ledger row 9: %q, %v", name, err)
	}
	if _, _, found := lockoutRow(t, upgraded, "alice", store.TOTPClassSignIn); found {
		t.Fatal("migration 9 backfilled a bucket")
	}

	// Deleting an account deletes its buckets and only its buckets. The
	// account to delete has no factor, so only totp_lockout refers to it.
	ctx := context.Background()
	if err := upgraded.CreateUser(ctx, &store.User{ID: "id-gone", Username: "gone", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	for _, class := range []store.TOTPClass{store.TOTPClassSignIn, store.TOTPClassSession} {
		for _, name := range []string{"gone", "alice"} {
			if _, err := lockoutAttempt(upgraded, name, class, -1, lockoutT0); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := upgraded.db.Exec(`DELETE FROM users WHERE id = 'id-gone'`); err != nil {
		t.Logf("delete an account with buckets: %v", err)
		t.Fatal("MUTATION-EFFECT fk-no-cascade")
	}
	var left, kept int
	if err := upgraded.db.QueryRow(`SELECT count(*) FROM totp_lockout WHERE user_id = 'id-gone'`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.QueryRow(`SELECT count(*) FROM totp_lockout WHERE user_id = 'id-alice'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if left != 0 || kept != 2 {
		t.Fatalf("after deleting an account: %d of its buckets left, %d of another's kept", left, kept)
	}
}
