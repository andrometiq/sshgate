package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

const knownSecret = "JBSWY3DPEHPK3PXP"

func requireNonRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("signer-server refuses root before account bootstrap")
	}
}

func bootstrapTestConfig() hosted.AuthConfig {
	return hosted.AuthConfig{RPID: "signer.example.com", RPOrigins: []string{"https://signer.example.com"}, SessionTTL: time.Hour}
}

func openBootstrapStore(t *testing.T, path string) *sqlitestore.DB {
	t.Helper()
	db, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func bootstrapArgs(dir, flagName, name string, extra ...string) []string {
	return append([]string{
		"--" + flagName, name,
		"--db", filepath.Join(dir, "state.db"),
		"--bootstrap-output-file", filepath.Join(dir, "bootstrap-"+name+".txt"),
		"--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com",
	}, extra...)
}

// runCaptured runs the binary's entry point with stdout and stderr captured.
func runCaptured(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	code := func() int {
		previousOut, previousErr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = stdout, stderr
		defer func() { os.Stdout, os.Stderr = previousOut, previousErr }()
		return run(args)
	}()
	out, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := os.ReadFile(stderr.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(out), string(errOut)
}

// outcomeLines returns the outcome of every "bootstrap <role> <name>: " line.
func outcomeLines(stderr string, role store.Role, name string) []string {
	prefix := "signer-server: bootstrap " + string(role) + " " + name + ": "
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		if i := strings.Index(line, prefix); i >= 0 {
			out = append(out, line[i+len(prefix):])
		}
	}
	return out
}

func readArtifactSecret(t *testing.T, path string) string {
	t.Helper()
	artifact, err := readBootstrapArtifact(path)
	if err != nil {
		t.Fatal(err)
	}
	return artifact.Secret
}

func assertNoEntries(t *testing.T, marker, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		mutationEffect(t, marker, "refusal wrote state: %v %v", entries, err)
	}
}

func TestBootstrapAdminCreatesAccount(t *testing.T) {
	requireNonRoot(t)
	ctx := context.Background()
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "bootstrap-root-admin.txt")
	code, _, stderr := runCaptured(t, bootstrapArgs(dir, "bootstrap-admin", "root-admin")...)
	if code != 0 {
		mutationEffect(t, "admin-enable", "exit %d: %s", code, stderr)
	}
	db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
	user, err := db.GetUserByName(ctx, "root-admin")
	if err != nil || user.Role != "admin" {
		mutationEffect(t, "admin-enable", "account: %+v %v", user, err)
	}
	secret, err := db.GetTOTP(ctx, "root-admin")
	raw, readErr := os.ReadFile(artifactPath)
	info, statErr := os.Stat(artifactPath)
	if err != nil || readErr != nil || statErr != nil || info.Mode().Perm() != 0o600 ||
		!strings.HasPrefix(string(raw), "admin=root-admin\n") || !strings.Contains(string(raw), "totp_secret="+secret+"\n") {
		mutationEffect(t, "admin-enable", "factor or artifact: %v %v %v", err, readErr, statErr)
	}
	if got := outcomeLines(stderr, "admin", "root-admin"); !slices.Equal(got, []string{"created"}) {
		mutationEffect(t, "outcome-line", "first run outcome %q in %s", got, stderr)
	}

	code, _, stderr = runCaptured(t, bootstrapArgs(dir, "bootstrap-admin", "root-admin")...)
	if got := outcomeLines(stderr, "admin", "root-admin"); code != 0 || !slices.Equal(got, []string{"unchanged"}) {
		mutationEffect(t, "outcome-line", "rerun %d outcome %q in %s", code, got, stderr)
	}

	// Row and artifact, no factor: the state a crash after the artifact write leaves.
	if err := db.CreateUser(ctx, &store.User{ID: "second-admin", Username: "second-admin", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := writeBootstrapArtifact(filepath.Join(dir, "bootstrap-second-admin.txt"), bootstrapArtifact{Role: "admin", Account: "second-admin", Secret: knownSecret, URI: "otpauth://totp/x?secret=" + knownSecret}); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCaptured(t, bootstrapArgs(dir, "bootstrap-admin", "second-admin")...)
	if got := outcomeLines(stderr, "admin", "second-admin"); code != 0 || !slices.Equal(got, []string{"resumed"}) {
		mutationEffect(t, "outcome-line", "resume %d outcome %q in %s", code, got, stderr)
	}
	if got, err := db.GetTOTP(ctx, "second-admin"); err != nil || got != knownSecret {
		t.Fatalf("resume stored %q %v", got, err)
	}

	code, _, stderr = runCaptured(t, "--bootstrap-admin", "third-admin", "--db", filepath.Join(dir, "state.db"), "--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com")
	if code != 1 || !strings.Contains(stderr, "--bootstrap-output-file is required with --bootstrap-admin") {
		t.Fatalf("missing artifact flag: %d %s", code, stderr)
	}
}

func TestBootstrapBlankNameRefused(t *testing.T) {
	for _, flagName := range []string{"bootstrap-admin", "bootstrap-operator"} {
		for _, value := range []string{"", " "} {
			dir := t.TempDir()
			code, _, stderr := runCaptured(t, "--"+flagName, value, "--db", filepath.Join(dir, "state.db"),
				"--bootstrap-output-file", filepath.Join(dir, "enrollment"), "--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com")
			if code != 1 || !strings.Contains(stderr, "--"+flagName+" is set but blank") {
				mutationEffect(t, "bootstrap-blank", "--%s %q: %d %s", flagName, value, code, stderr)
			}
			assertNoEntries(t, "bootstrap-blank", dir)
		}
	}
}

func TestBootstrapAdminFlagExclusions(t *testing.T) {
	for _, tc := range []struct {
		name, marker string
		extra        func(dir string) []string
	}{
		{"other-bootstrap", "bootstrap-exclusive", func(string) []string { return []string{"--bootstrap-operator", "alice"} }},
		{"init-signing-key", "bootstrap-signing-key", func(dir string) []string {
			return []string{"--init-signing-key", "--signing-key-file", filepath.Join(dir, "signing.key"), "--signing-public-key-file", filepath.Join(dir, "signing.pub")}
		}},
		{"compact-policy-before", "bootstrap-maintenance", func(string) []string { return []string{"--compact-policy-before", "2026-01-01T00:00:00Z"} }},
		{"clear-policy-recovery-lease", "bootstrap-maintenance", func(string) []string { return []string{"--clear-policy-recovery-lease", "review-1"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			code, stdout, stderr := runCaptured(t, bootstrapArgs(dir, "bootstrap-admin", "root-admin", tc.extra(dir)...)...)
			if code != 1 || !strings.Contains(stderr, "mutually exclusive") {
				mutationEffect(t, tc.marker, "%d %s %s", code, stdout, stderr)
			}
			assertNoEntries(t, tc.marker, dir)
		})
	}
}

func TestBootstrapRoleNeverChanges(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
	for _, account := range []struct {
		name     string
		role     store.Role
		artifact string
	}{{"alice", "operator", filepath.Join(dir, "bootstrap-alice.txt")}, {"root-admin", "admin", filepath.Join(dir, "bootstrap-root-admin.txt")}} {
		if _, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), account.name, account.artifact, account.role); err != nil {
			t.Fatal(err)
		}
		secret, err := db.GetTOTP(ctx, account.name)
		if err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(account.artifact)
		if err != nil {
			t.Fatal(err)
		}
		other := store.Role("admin")
		if account.role == "admin" {
			other = "operator"
		}
		if _, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), account.name, account.artifact, other); err == nil || !strings.Contains(err.Error(), "different role") {
			mutationEffect(t, "role-change", "%s %s -> %s: %v", account.name, account.role, other, err)
		}
		user, err := db.GetUserByName(ctx, account.name)
		after, readErr := os.ReadFile(account.artifact)
		got, factorErr := db.GetTOTP(ctx, account.name)
		if err != nil || user.Role != account.role || readErr != nil || string(after) != string(before) || factorErr != nil || got != secret {
			t.Fatalf("%s changed: %+v %v %v %v", account.name, user, err, readErr, factorErr)
		}
	}
}

func TestBootstrapSecretIsFresh(t *testing.T) {
	requireNonRoot(t)
	// Identical argv, relative paths, two fresh directories.
	args := []string{"--bootstrap-admin", "root-admin", "--db", "state.db", "--bootstrap-output-file", "bootstrap-root-admin.txt",
		"--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com"}
	var secrets []string
	for i := 0; i < 2; i++ {
		dir := t.TempDir()
		t.Chdir(dir)
		if code, _, stderr := runCaptured(t, args...); code != 0 {
			t.Fatalf("bootstrap %d: %d %s", i, code, stderr)
		}
		secret, err := openBootstrapStore(t, filepath.Join(dir, "state.db")).GetTOTP(context.Background(), "root-admin")
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, secret)
	}
	if secrets[0] == secrets[1] {
		mutationEffect(t, "secret-derived", "identical argv produced the same secret")
	}
}

// addTOTPInsertFailure makes every factor write fail until the returned func runs.
func addTOTPInsertFailure(t *testing.T, path string) (drop func()) {
	t.Helper()
	exec := func(statement string) {
		t.Helper()
		raw, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER test_totp_insert_fails BEFORE INSERT ON totp_secrets BEGIN SELECT RAISE(ABORT, 'test store failure'); END`)
	return func() { exec(`DROP TRIGGER test_totp_insert_fails`) }
}

func TestBootstrapSecretNeverPrinted(t *testing.T) {
	requireNonRoot(t)
	var printed strings.Builder
	capture := func(want int, args ...string) {
		t.Helper()
		code, stdout, stderr := runCaptured(t, args...)
		if code != want {
			t.Fatalf("exit %d, want %d: %s", code, want, stderr)
		}
		printed.WriteString(stdout)
		printed.WriteString(stderr)
	}
	dir := t.TempDir()
	capture(0, bootstrapArgs(dir, "bootstrap-admin", "root-admin")...)
	capture(0, bootstrapArgs(dir, "bootstrap-admin", "root-admin")...)
	created, err := readBootstrapArtifact(filepath.Join(dir, "bootstrap-root-admin.txt"))
	if err != nil {
		t.Fatal(err)
	}

	failing := t.TempDir()
	db, err := sqlitestore.Open(filepath.Join(failing, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	addTOTPInsertFailure(t, filepath.Join(failing, "state.db"))
	capture(1, bootstrapArgs(failing, "bootstrap-admin", "root-admin")...)
	retained, err := readBootstrapArtifact(filepath.Join(failing, "bootstrap-root-admin.txt"))
	if err != nil {
		t.Fatal(err)
	}

	for _, secret := range []string{created.Secret, created.URI, retained.Secret, retained.URI, "otpauth://"} {
		if strings.Contains(printed.String(), secret) {
			mutationEffect(t, "secret-printed", "secret material on stdout or stderr")
		}
	}
}

func TestBootstrapPlantedArtifactRefused(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
	if err := db.CreateUser(ctx, &store.User{ID: "root-admin", Username: "root-admin", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	content := []byte("admin=root-admin\ntotp_secret=" + knownSecret + "\ntotp_uri=otpauth://totp/x?secret=" + knownSecret + "\n")
	open := filepath.Join(dir, "open.txt")
	if err := os.WriteFile(open, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, content, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{open, link} {
		if _, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", path, "admin"); err == nil {
			mutationEffect(t, "planted-artifact", "planted artifact %s accepted", filepath.Base(path))
		}
		if _, err := db.GetTOTP(ctx, "root-admin"); !errors.Is(err, store.ErrNotFound) {
			mutationEffect(t, "planted-artifact", "factor stored from %s: %v", filepath.Base(path), err)
		}
	}
	if _, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", open, "admin"); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("insecure-mode refusal gives no remedy: %v", err)
	}
}

func TestBootstrapArtifactBeforeAccountRefused(t *testing.T) {
	ctx := context.Background()
	t.Run("existing-file", func(t *testing.T) {
		dir := t.TempDir()
		db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
		path := filepath.Join(dir, "bootstrap-root-admin.txt")
		if err := writeBootstrapArtifact(path, bootstrapArtifact{Role: "admin", Account: "root-admin", Secret: knownSecret, URI: "otpauth://totp/x?secret=" + knownSecret}); err != nil {
			t.Fatal(err)
		}
		for attempt := 0; attempt < 2; attempt++ {
			_, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", path, "admin")
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "remove it and rerun") {
				mutationEffect(t, "fresh-artifact", "attempt %d: %v", attempt, err)
			}
			if _, err := db.GetUserByName(ctx, "root-admin"); !errors.Is(err, store.ErrNotFound) {
				mutationEffect(t, "fresh-artifact", "attempt %d wrote the account: %v", attempt, err)
			}
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		outcome, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", path, "admin")
		if err != nil || outcome != "created" {
			t.Fatalf("after removal: %q %v", outcome, err)
		}
		if secret, err := db.GetTOTP(ctx, "root-admin"); err != nil || secret == knownSecret || secret != readArtifactSecret(t, path) {
			t.Fatalf("after removal stored %v", err)
		}
	})
	t.Run("uninspectable-path", func(t *testing.T) {
		requireNonRoot(t)
		dir := t.TempDir()
		db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
		locked := filepath.Join(dir, "locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		_, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", filepath.Join(locked, "bootstrap-root-admin.txt"), "admin")
		if err == nil || !errors.Is(err, os.ErrPermission) {
			mutationEffect(t, "fresh-artifact", "uninspectable path: %v", err)
		}
		if _, err := db.GetUserByName(ctx, "root-admin"); !errors.Is(err, store.ErrNotFound) {
			mutationEffect(t, "fresh-artifact", "uninspectable path wrote the account: %v", err)
		}
	})
}

func TestBootstrapCrashStates(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*sqlitestore.DB, string) {
		t.Helper()
		dir := t.TempDir()
		db := openBootstrapStore(t, filepath.Join(dir, "state.db"))
		if err := db.CreateUser(ctx, &store.User{ID: "root-admin", Username: "root-admin", Role: "admin"}); err != nil {
			t.Fatal(err)
		}
		return db, filepath.Join(dir, "bootstrap-root-admin.txt")
	}
	bootstrap := func(t *testing.T, db *sqlitestore.DB, path string) (string, error) {
		t.Helper()
		return bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", path, "admin")
	}
	enrolled := func(t *testing.T) (*sqlitestore.DB, string, string) {
		t.Helper()
		db, path := setup(t)
		if outcome, err := bootstrap(t, db, path); err != nil || outcome != "created" {
			t.Fatalf("enroll: %q %v", outcome, err)
		}
		secret, err := db.GetTOTP(ctx, "root-admin")
		if err != nil {
			t.Fatal(err)
		}
		return db, path, secret
	}

	t.Run("row-only", func(t *testing.T) {
		db, path := setup(t)
		auth, err := hosted.NewAuthManager(db, bootstrapTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		if err := auth.VerifyTOTP(ctx, "root-admin", "000000", store.TOTPClassSignIn); !errors.Is(err, hosted.ErrTOTPNotEnrolled) {
			t.Fatalf("factorless account passed TOTP: %v", err)
		}
		if _, _, err := auth.BeginLogin(ctx, "root-admin"); err == nil {
			t.Fatal("factorless account began passkey login")
		}
		outcome, err := bootstrap(t, db, path)
		secret, factorErr := db.GetTOTP(ctx, "root-admin")
		if err != nil || outcome != "created" || factorErr != nil {
			mutationEffect(t, "crash-regenerate", "row only: %q %v %v", outcome, err, factorErr)
		}
		if secret != readArtifactSecret(t, path) {
			t.Fatal("stored factor differs from the artifact")
		}
	})
	t.Run("partial-artifact", func(t *testing.T) {
		db, path := setup(t)
		if err := os.WriteFile(path, []byte("admin=root-admin\ntotp_sec"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap(t, db, path); err == nil || !strings.Contains(err.Error(), "incomplete") || !strings.Contains(err.Error(), path) {
			t.Fatalf("partial artifact: %v", err)
		}
		if _, err := db.GetTOTP(ctx, "root-admin"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("partial artifact stored a factor: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		outcome, err := bootstrap(t, db, path)
		secret, factorErr := db.GetTOTP(ctx, "root-admin")
		if err != nil || outcome != "created" || factorErr != nil {
			mutationEffect(t, "crash-regenerate", "after removal: %q %v %v", outcome, err, factorErr)
		}
		if secret != readArtifactSecret(t, path) {
			t.Fatal("stored factor differs from the artifact")
		}
	})
	t.Run("artifact-no-factor", func(t *testing.T) {
		db, path := setup(t)
		if err := writeBootstrapArtifact(path, bootstrapArtifact{Role: "admin", Account: "root-admin", Secret: knownSecret, URI: "otpauth://totp/x?secret=" + knownSecret}); err != nil {
			t.Fatal(err)
		}
		outcome, err := bootstrap(t, db, path)
		secret, factorErr := db.GetTOTP(ctx, "root-admin")
		if err != nil || outcome != "resumed" || factorErr != nil || secret != knownSecret {
			mutationEffect(t, "crash-resume", "resume: %q %v %v", outcome, err, factorErr)
		}
	})
	t.Run("other-role-artifact", func(t *testing.T) {
		db, path := setup(t)
		if err := writeBootstrapArtifact(path, bootstrapArtifact{Role: "operator", Account: "root-admin", Secret: knownSecret, URI: "otpauth://totp/x?secret=" + knownSecret}); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap(t, db, path); err == nil || !strings.Contains(err.Error(), `belongs to operator "root-admin"`) {
			mutationEffect(t, "artifact-role", "operator artifact on the admin path: %v", err)
		}
		if _, err := db.GetTOTP(ctx, "root-admin"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("operator artifact stored a factor: %v", err)
		}
	})
	t.Run("enrolled-with-artifact", func(t *testing.T) {
		db, path, secret := enrolled(t)
		outcome, err := bootstrap(t, db, path)
		got, factorErr := db.GetTOTP(ctx, "root-admin")
		if err != nil || outcome != "unchanged" || factorErr != nil || got != secret {
			t.Fatalf("rerun: %q %v %v", outcome, err, factorErr)
		}
	})
	t.Run("enrolled-artifact-removed", func(t *testing.T) {
		db, path, secret := enrolled(t)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		outcome, err := bootstrap(t, db, path)
		got, factorErr := db.GetTOTP(ctx, "root-admin")
		_, statErr := os.Lstat(path)
		if err != nil || outcome != "unchanged" || factorErr != nil || got != secret || !errors.Is(statErr, os.ErrNotExist) {
			mutationEffect(t, "crash-rotate", "rerun after removal: %q %v %v %v", outcome, err, factorErr, statErr)
		}
	})
	t.Run("mismatched-artifact", func(t *testing.T) {
		db, path, secret := enrolled(t)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := writeBootstrapArtifact(path, bootstrapArtifact{Role: "admin", Account: "root-admin", Secret: knownSecret, URI: "otpauth://totp/x?secret=" + knownSecret}); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap(t, db, path); err == nil || !strings.Contains(err.Error(), "does not match") || !strings.Contains(err.Error(), path) ||
			!strings.Contains(err.Error(), "remove the artifact if the factor was rotated") {
			t.Fatalf("mismatched artifact: %v", err)
		}
		if got, err := db.GetTOTP(ctx, "root-admin"); err != nil || got != secret {
			t.Fatalf("mismatched artifact changed the factor: %v", err)
		}
	})
}

func TestBootstrapStoreFailureKeepsArtifact(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	db := openBootstrapStore(t, dbPath)
	drop := addTOTPInsertFailure(t, dbPath)
	path := filepath.Join(dir, "bootstrap-root-admin.txt")
	_, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", path, "admin")
	if err == nil || !strings.Contains(err.Error(), "artifact retained at "+path) {
		mutationEffect(t, "store-first", "store failure: %v", err)
	}
	retained, readErr := readBootstrapArtifact(path)
	if readErr != nil {
		mutationEffect(t, "store-first", "artifact lost: %v", readErr)
	}
	if _, err := db.GetTOTP(ctx, "root-admin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("factor stored despite the failure: %v", err)
	}
	drop()
	outcome, err := bootstrapAccount(ctx, db, bootstrapTestConfig(), "root-admin", path, "admin")
	if secret, factorErr := db.GetTOTP(ctx, "root-admin"); err != nil || outcome != "resumed" || factorErr != nil || secret != retained.Secret {
		t.Fatalf("rerun: %q %v %v", outcome, err, factorErr)
	}
}
