package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// TestSigningKeysLoggedAtStartup also shows that the daemon knows its key
// files, which key set changes need.
func TestSigningKeysLoggedAtStartup(t *testing.T) {
	configPath, sockPath, keyPath := rotateKeyTree(t)
	if code, _, stderr := runForOutput(t, "--config", configPath, "--rotate-key=new"); code != 0 {
		t.Fatalf("--rotate-key=new: exit %d\n%s", code, stderr)
	}
	files := readKeyFiles(t, keyPath)
	captured, restore := captureStderr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runContext(ctx, []string{"--config", configPath}) }()
	waitForFile(t, sockPath)
	cancel()
	code := <-done
	restore()
	want := "signing key " + sigwire.KeyID(files.Active) + " active; " + sigwire.KeyID(files.Other) + " in slot next\n"
	if code != 0 || strings.Count(captured.String(), want) != 1 {
		t.Errorf("exit %d, no line %q in:\n%s", code, want, captured.String())
	}

	// The read lease key is beside the signing key, and a damaged one ends the start.
	leaseKey := filepath.Join(filepath.Dir(keyPath), "lease.key")
	if _, err := signerkit.LoadKey(leaseKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leaseKey, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runForOutput(t, "--config", configPath); code != 1 || !strings.Contains(stderr, "read lease key: ") {
		t.Errorf("exit %d with a damaged lease key:\n%s", code, stderr)
	}
}
