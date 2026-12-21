//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadOwnerSecretFileHardening(t *testing.T) {
	// Not parallel: swaps package-level expectedOwnerUID in wrong-owner subtest.
	dir := t.TempDir()

	t.Run("valid_0600_owner_file", func(t *testing.T) {
		p := filepath.Join(dir, "ok.key")
		if err := os.WriteFile(p, []byte("secret-value\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readOwnerSecretFile(p)
		if err != nil || string(got) != "secret-value\n" {
			t.Fatalf("readOwnerSecretFile(ok) = (%q, %v)", got, err)
		}
	})

	t.Run("group_world_mode_refused", func(t *testing.T) {
		p := filepath.Join(dir, "loose.key")
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readOwnerSecretFile(p); err == nil || !strings.Contains(err.Error(), "insecure mode") {
			t.Fatalf("expected insecure mode error, got %v", err)
		}
	})

	t.Run("symlink_refused", func(t *testing.T) {
		target := filepath.Join(dir, "real.key")
		if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.key")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := readOwnerSecretFile(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("expected symlink error, got %v", err)
		}
	})

	t.Run("fifo_refused_without_blocking", func(t *testing.T) {
		fifo := filepath.Join(dir, "secret.fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := readOwnerSecretFile(fifo)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("expected irregular-file error on FIFO, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("readOwnerSecretFile blocked on FIFO instead of failing via O_NONBLOCK")
		}
	})

	t.Run("foreign_owner_uid_refused", func(t *testing.T) {
		p := filepath.Join(dir, "foreign.key")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := expectedOwnerUID
		expectedOwnerUID = func() int { return os.Geteuid() + 1 }
		t.Cleanup(func() { expectedOwnerUID = orig })
		if _, err := readOwnerSecretFile(p); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("expected wrong-owner error, got %v", err)
		}
	})

	t.Run("oversize_refused", func(t *testing.T) {
		p := filepath.Join(dir, "huge.key")
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), 64*1024+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readOwnerSecretFile(p); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected oversize error, got %v", err)
		}
	})
}
