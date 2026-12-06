package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

// These tests pin the owner-only file reader on its own, so its fix can be
// carried to a release branch without the admin bootstrap work.

// mutationEffect logs the detail, then fails with the bare marker line that
// scripts/srcmut matches.
func mutationEffect(t *testing.T, marker, format string, args ...any) {
	t.Helper()
	t.Logf(format, args...)
	t.Fatalf("MUTATION-EFFECT %s", marker)
}

func presentForeignOwner(t *testing.T) (restore func()) {
	t.Helper()
	previous := expectedOwnerUID
	foreign := os.Geteuid() + 1
	expectedOwnerUID = func() int { return foreign }
	restore = func() { expectedOwnerUID = previous }
	t.Cleanup(restore)
	return restore
}

func ownerFileTestStore(t *testing.T) (*sqlitestore.DB, hosted.AuthConfig) {
	t.Helper()
	db, err := sqlitestore.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, hosted.AuthConfig{RPID: "signer.example.com", RPOrigins: []string{"https://signer.example.com"}, SessionTTL: time.Hour}
}

func TestReadOwnerFileRefusesForeignOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api-key")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := presentForeignOwner(t)
	if _, err := loadAPIKey(path); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("owned by uid %d", os.Geteuid())) {
		mutationEffect(t, "artifact-owner", "foreign-owned 0600 file read: %v", err)
	}
	restore()
	if got, err := loadAPIKey(path); err != nil || got != "secret" {
		t.Fatalf("own file refused: %q %v", got, err)
	}
}

// Only the owner check stands between a foreign-owned artifact and the resume
// path: the account exists, the file is regular, 0600 and names the account.
func TestBootstrapResumeRefusesForeignOwnedArtifact(t *testing.T) {
	db, cfg := ownerFileTestStore(t)
	ctx := context.Background()
	if err := db.CreateUser(ctx, &store.User{ID: "alice", Username: "alice", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bootstrap-alice.txt")
	planted := bootstrapArtifact{Role: "operator", Account: "alice", Secret: "JBSWY3DPEHPK3PXP", URI: "otpauth://totp/SSHGate:alice?secret=JBSWY3DPEHPK3PXP"}
	if err := writeBootstrapArtifact(path, planted); err != nil {
		t.Fatal(err)
	}
	restore := presentForeignOwner(t)
	if err := bootstrapOperator(ctx, db, cfg, "alice", path); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		mutationEffect(t, "foreign-resume", "foreign-owned artifact accepted: %v", err)
	}
	if _, err := db.GetTOTP(ctx, "alice"); !errors.Is(err, store.ErrNotFound) {
		mutationEffect(t, "foreign-resume", "factor stored from a foreign-owned artifact: %v", err)
	}
	restore()
	if err := bootstrapOperator(ctx, db, cfg, "alice", path); err != nil {
		t.Fatalf("own artifact refused: %v", err)
	}
	if secret, err := db.GetTOTP(ctx, "alice"); err != nil || secret != planted.Secret {
		t.Fatalf("own artifact not resumed: %q %v", secret, err)
	}
}

func TestBootstrapArtifactFIFORefusedWithoutBlocking(t *testing.T) {
	db, cfg := ownerFileTestStore(t)
	ctx := context.Background()
	if err := db.CreateUser(ctx, &store.User{ID: "alice", Username: "alice", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bootstrap-alice.txt")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- bootstrapOperator(ctx, db, cfg, "alice", path) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("FIFO artifact accepted: %v", err)
		}
	case <-time.After(20 * time.Second):
		// Release the blocked reader so the test can finish.
		for i := 0; i < 100; i++ {
			if w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				_ = w.Close()
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		<-done
		mutationEffect(t, "fifo-blocks", "opening a planted FIFO blocked the bootstrap")
	}
	if _, err := db.GetTOTP(ctx, "alice"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("factor stored from a FIFO: %v", err)
	}
}
