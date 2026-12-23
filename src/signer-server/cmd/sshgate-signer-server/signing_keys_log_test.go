package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// TestSigningKeysLoggedAtStartup also shows that the core knows its key files,
// which key set changes need.
func TestSigningKeysLoggedAtStartup(t *testing.T) {
	requireNonRoot(t)
	dir := t.TempDir()
	apiKey, signingKey, pub := filepath.Join(dir, "api-key"), filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.pub")
	if err := os.WriteFile(apiKey, []byte("test-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signerkit.GenerateKeyPair(signingKey, pub); err != nil {
		t.Fatal(err)
	}
	files, err := signerkit.RotateKeyFiles(signingKey, pub, signerkit.RotateKeyNew)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCaptured(t, "--db", filepath.Join(dir, "state.db"), "--api-key-file", apiKey, "--signing-key-file", signingKey,
		"--machine-client-id", "machine", "--addr", "not-an-address")
	want := "signing key " + sigwire.KeyID(files.Active) + " active; " + sigwire.KeyID(files.Other) + " in slot next\n"
	if code != 1 || !strings.Contains(stderr, "listen:") || strings.Count(stderr, want) != 1 {
		t.Errorf("exit %d, no line %q in:\n%s", code, want, stderr)
	}
}
