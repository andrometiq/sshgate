package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

var lockTestBucket = store.TOTPBucket{Size: 10, Refill: 8640 * time.Second}

// lockedStore holds alice (both classes empty) and bob (signin empty) in a
// migrated database; the handle stays open, as a running service's would.
func lockedStore(t *testing.T) (*sqlitestore.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	db := openBootstrapStore(t, path)
	ctx := context.Background()
	for _, name := range []string{"alice", "bob"} {
		if err := db.CreateUser(ctx, &store.User{ID: "id-" + name, Username: name, Role: "operator"}); err != nil {
			t.Fatal(err)
		}
		if err := db.SetTOTP(ctx, "id-"+name, knownSecret); err != nil {
			t.Fatal(err)
		}
	}
	for _, bucket := range []struct {
		user  string
		class store.TOTPClass
	}{{"id-alice", store.TOTPClassSignIn}, {"id-alice", store.TOTPClassSession}, {"id-bob", store.TOTPClassSignIn}} {
		for i := 0; i < lockTestBucket.Size; i++ {
			if _, err := db.AttemptTOTP(ctx, bucket.user, bucket.class, knownSecret, -1, time.Now(), lockTestBucket); err != nil {
				t.Fatal(err)
			}
		}
	}
	return db, path
}

// runCapturedAsRoot is runCaptured for a process whose effective uid is 0.
func runCapturedAsRoot(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	files := [2]*os.File{}
	for i, name := range []string{"stdout", "stderr"} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files[i] = f
	}
	code := func() int {
		previousOut, previousErr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = files[0], files[1]
		defer func() { os.Stdout, os.Stderr = previousOut, previousErr }()
		return runAs(args, 0)
	}()
	var out [2]string
	for i, f := range files {
		data, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		out[i] = string(data)
	}
	return code, out[0], out[1]
}

// lockOutcome reports what a wrong code meets: 0 for a locked bucket, else the
// tries it left. Refusals write nothing, so probing a lock does not change it.
func lockOutcome(t *testing.T, db *sqlitestore.DB, user string, class store.TOTPClass) int {
	t.Helper()
	got, err := db.AttemptTOTP(context.Background(), user, class, knownSecret, -1, time.Now(), lockTestBucket)
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome == store.TOTPLocked {
		return 0
	}
	return got.TriesLeft
}

func clearArgs(path, name string, extra ...string) []string {
	return append([]string{"--clear-totp-lock", name, "--db", path}, extra...)
}

func TestClearTOTPLockCommand(t *testing.T) {
	requireNonRoot(t)
	db, path := lockedStore(t)

	code, stdout, stderr := runCaptured(t, clearArgs(path, "alice")...)
	if code != 0 {
		t.Fatalf("clear alice: %d %q %s", code, stdout, stderr)
	}
	if lockOutcome(t, db, "id-bob", store.TOTPClassSignIn) != 0 {
		mutationEffect(t, "clear-all-rows", "bob's lock was cleared with alice's: %q", stdout)
	}
	if stdout != "totp lock cleared: account=\"alice\" buckets=2\n" {
		t.Fatalf("clear alice printed %q", stdout)
	}
	for _, class := range []store.TOTPClass{store.TOTPClassSignIn, store.TOTPClassSession} {
		if left := lockOutcome(t, db, "id-alice", class); left != 9 {
			t.Fatalf("alice %s after the clear: %d tries left, want a full bucket less this probe", class, left)
		}
	}
	if code, stdout, stderr := runCaptured(t, clearArgs(path, "alice")...); code != 0 || stdout != "totp lock cleared: account=\"alice\" buckets=2\n" {
		t.Fatalf("second clear (the probes wrote rows): %d %q %s", code, stdout, stderr)
	}
	if code, stdout, stderr := runCaptured(t, clearArgs(path, "alice")...); code != 0 || stdout != "totp lock cleared: account=\"alice\" buckets=0\n" {
		t.Fatalf("clear with nothing locked: %d %q %s", code, stdout, stderr)
	}

	code, stdout, stderr = runCaptured(t, clearArgs(path, "nobody")...)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "clear totp lock: no account named") || !strings.Contains(stderr, "nobody") {
		t.Fatalf("unknown name: %d %q %s", code, stdout, stderr)
	}
	if lockOutcome(t, db, "id-bob", store.TOTPClassSignIn) != 0 {
		t.Fatal("a refused clear changed bob's lock")
	}
}

func TestClearTOTPLockRefusals(t *testing.T) {
	requireNonRoot(t)
	db, path := lockedStore(t)
	dir := t.TempDir()
	for _, tc := range []struct {
		name, marker, want string
		args               []string
	}{
		{"blank", "clear-blank", "--clear-totp-lock is set but blank", clearArgs(path, "")},
		{"spaces", "clear-blank", "--clear-totp-lock is set but blank", clearArgs(path, "  ")},
		{"bootstrap", "clear-exclusive", "mutually exclusive", clearArgs(path, "alice", "--bootstrap-admin", "root-admin",
			"--bootstrap-output-file", filepath.Join(dir, "bootstrap-root-admin.txt"), "--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com")},
		{"init-signing-key", "clear-exclusive", "mutually exclusive", clearArgs(path, "alice", "--init-signing-key",
			"--signing-key-file", filepath.Join(dir, "signing.key"), "--signing-public-key-file", filepath.Join(dir, "signing.pub"))},
		{"compact-policy-before", "clear-exclusive", "mutually exclusive", clearArgs(path, "alice", "--compact-policy-before", "2026-01-01T00:00:00Z")},
		{"clear-policy-recovery-lease", "clear-exclusive", "mutually exclusive", clearArgs(path, "alice", "--clear-policy-recovery-lease", "review-1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCaptured(t, tc.args...)
			if code != 1 || !strings.Contains(stderr, tc.want) {
				mutationEffect(t, tc.marker, "%d %q %s", code, stdout, stderr)
			}
			if stdout != "" || lockOutcome(t, db, "id-alice", store.TOTPClassSignIn) != 0 {
				t.Fatalf("refusal cleared a lock or printed: %q", stdout)
			}
			assertNoEntries(t, tc.marker, dir)
		})
	}

	t.Run("root", func(t *testing.T) {
		code, stdout, stderr := runCapturedAsRoot(t, clearArgs(path, "alice")...)
		if code != 1 || stdout != "" || lockOutcome(t, db, "id-alice", store.TOTPClassSignIn) != 0 {
			mutationEffect(t, "clear-allows-root", "%d %q %s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "refuses to run as root") {
			t.Fatalf("root refusal: %s", stderr)
		}
	})

	t.Run("missing-database", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.db")
		code, stdout, stderr := runCaptured(t, clearArgs(missing, "alice")...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "clear totp lock: open store") {
			t.Fatalf("missing database: %d %q %s", code, stdout, stderr)
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatalf("the clear created a database: %v", err)
		}
	})
}

// TestClearTOTPLockPredatesMigration9 runs the CHANGELOG's way back, then the
// clear: a v8 database is refused in plain words, not with "no such table".
func TestClearTOTPLockPredatesMigration9(t *testing.T) {
	requireNonRoot(t)
	db, path := lockedStore(t)
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`DROP TABLE totp_lockout; DELETE FROM schema_migrations WHERE version = 9;`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCaptured(t, clearArgs(path, "alice")...)
	if code != 1 || stdout != "" {
		mutationEffect(t, "clear-opens-new", "v8 database: %d %q %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "this database predates TOTP lockout (schema version 9)") || strings.Contains(stderr, "no such table") {
		t.Fatalf("v8 database: %s", stderr)
	}
}

func TestClearTOTPLockNewerSchema(t *testing.T) {
	requireNonRoot(t)
	db, path := lockedStore(t)
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO schema_migrations(version,name,applied_at) SELECT max(version)+1,'future',1 FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCaptured(t, clearArgs(path, "alice")...)
	if code != 1 || stdout != "" || lockOutcome(t, db, "id-alice", store.TOTPClassSignIn) != 0 {
		t.Fatalf("newer database: %d %q %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "does not know the database's schema") {
		t.Fatalf("newer database: %s", stderr)
	}
}

// TestClearTOTPLockoutHasNoHTTPCaller scans the binary's closure: only the
// offline command may reach the clear, so no route can hold it.
func TestClearTOTPLockoutHasNoHTTPCaller(t *testing.T) {
	const allowed = signerServerCmd + "clearTOTPLock"
	var reached bool
	for _, f := range closureFiles(t) {
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f.Path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			owner := ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = funcOwner(f.ImportPath, fn)
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "ClearTOTPLockout" {
					if owner != allowed {
						t.Logf("ClearTOTPLockout reached from %s at %s", owner, fs.Position(sel.Pos()))
						t.Fatal("MUTATION-EFFECT clear-http-caller")
					}
					reached = true
				}
				return true
			})
		}
	}
	if !reached {
		t.Fatalf("scan never reached ClearTOTPLockout in %s", allowed)
	}
}
