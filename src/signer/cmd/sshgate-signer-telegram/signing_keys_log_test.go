package main

import (
	"context"
	"strings"
	"testing"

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
}
