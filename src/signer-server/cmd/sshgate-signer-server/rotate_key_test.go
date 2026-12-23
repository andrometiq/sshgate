package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
)

func newSigningKey(t *testing.T) (keyPath, pubPath string) {
	t.Helper()
	keyPath = filepath.Join(t.TempDir(), "signing-key.ed25519")
	pubPath = keyPath + ".pub"
	if err := signerkit.GenerateKeyPair(keyPath, pubPath); err != nil {
		t.Fatal(err)
	}
	return keyPath, pubPath
}

func readKeyFiles(t *testing.T, keyPath string) signerkit.KeyFiles {
	t.Helper()
	files, err := signerkit.ReadKeyFiles(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestRotateKeyFlagRunsBeforeNonRootCheck(t *testing.T) {
	keyPath, _ := newSigningKey(t)
	if code, _, stderr := runCapturedAsRoot(t, "--signing-key-file", keyPath, "--rotate-key=new"); code != 0 {
		t.Fatalf("root gets exit %d:\n%s", code, stderr)
	}
	if files := readKeyFiles(t, keyPath); !files.OtherPrivate || files.OtherSlot != "next" {
		t.Errorf("new left %+v", files)
	}
}

func TestRotateKeyFlagPrintsBothKeys(t *testing.T) {
	keyPath, pubPath := newSigningKey(t)
	elsewhere := filepath.Join(t.TempDir(), "public")
	for _, test := range []struct {
		action, pubPath string
		flags           []string
	}{
		{"new", "", nil},
		{"use-next", pubPath, nil}, // the default path
		{"use-old", elsewhere, []string{"--signing-public-key-file", elsewhere}},
		{"destroy-next", "", nil},
		{"destroy-old", "", nil},
	} {
		code, stdout, stderr := runCapturedAsRoot(t, append([]string{"--signing-key-file", keyPath, "--rotate-key", test.action}, test.flags...)...)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s", test.action, code, stderr)
		}
		files := readKeyFiles(t, keyPath)
		for _, want := range []string{"Signs after a restart: " + base64.StdEncoding.EncodeToString(files.Active), base64.StdEncoding.EncodeToString(files.Other)} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in:\n%s", test.action, want, stdout)
			}
		}
		if isSwitch := test.pubPath != ""; isSwitch != strings.Contains(stdout, "sudo systemctl restart sshgate-signer-server\n") {
			t.Errorf("%s: restart command shown = %v in:\n%s", test.action, !isSwitch, stdout)
		}
		if test.pubPath != "" {
			if public, err := os.ReadFile(test.pubPath); err != nil || string(public) != string(files.Active) {
				t.Errorf("%s: the public key file is not the signing key's (%v)", test.action, err)
			}
		}
	}
}

func TestRotateKeyFlagExcludesOtherActions(t *testing.T) {
	keyPath, _ := newSigningKey(t)
	newPath := filepath.Join(t.TempDir(), "other.pub")
	for _, flags := range [][]string{
		{"--init-signing-key", "--signing-public-key-file", newPath},
		{"--bootstrap-admin", "name"},
		{"--bootstrap-operator", "name"},
		{"--clear-totp-lock", "name"},
		{"--compact-policy-before", "2026-01-01T00:00:00Z"},
		{"--clear-policy-recovery-lease", "review"},
	} {
		code, _, stderr := runCapturedAsRoot(t, append([]string{"--signing-key-file", keyPath, "--rotate-key=new"}, flags...)...)
		if code != 1 || !strings.Contains(stderr, "--rotate-key is mutually exclusive") {
			t.Errorf("with %s: exit %d, stderr %q", flags[0], code, stderr)
		}
	}
	for _, value := range []string{"", "next"} {
		if code, _, stderr := runCapturedAsRoot(t, "--signing-key-file", keyPath, "--rotate-key="+value); code != 2 || !strings.Contains(stderr, "want new, use-next") {
			t.Errorf("--rotate-key=%q: exit %d, stderr %q", value, code, stderr)
		}
	}
	if code, _, stderr := runCapturedAsRoot(t, "--rotate-key=new"); code != 1 || !strings.Contains(stderr, "--signing-key-file is required") {
		t.Errorf("without a key file: exit %d, stderr %q", code, stderr)
	}
	if files := readKeyFiles(t, keyPath); files.Other != nil {
		t.Errorf("a refused flag made a key: %+v", files)
	}
}

func TestRotateKeyFlagPrintsTheStateAfterAFailure(t *testing.T) {
	keyPath, pubPath := newSigningKey(t)
	for _, action := range []string{"new", "use-next"} {
		if code, _, stderr := runCapturedAsRoot(t, "--signing-key-file", keyPath, "--rotate-key="+action); code != 0 {
			t.Fatalf("%s: exit %d\n%s", action, code, stderr)
		}
	}
	// The switch is done, and the public file can't follow.
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pubPath, 0o755); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCapturedAsRoot(t, "--signing-key-file", keyPath, "--rotate-key=use-next")
	signs := "after a restart " + base64.StdEncoding.EncodeToString(readKeyFiles(t, keyPath).Active) + " signs"
	if code != 1 || stdout != "" || !strings.Contains(stderr, signs) || !strings.Contains(stderr, "run the same command again") {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 1 and %q", code, stdout, stderr, signs)
	}
}
