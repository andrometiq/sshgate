package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateVersionProvisionBusy(t *testing.T) {
	t.Run("absent marker succeeds on both tiers", func(t *testing.T) {
		home := t.TempDir()
		withHomeDir(t, home)
		dir := t.TempDir()
		withGateDir(t, dir)

		code, out, errOut := runWith(t, "SSHGATE_VERSION")
		if code != exitOK {
			t.Fatalf("exit = %d, stderr = %q; want 0", code, errOut)
		}
		if strings.TrimSpace(out) != "SSHGATE_VERSION rev=dev tier=ro" || errOut != "" {
			t.Fatalf("out=%q err=%q", out, errOut)
		}
	})

	t.Run("lock directory returns exit 75 with empty stdout and exact stderr", func(t *testing.T) {
		home := t.TempDir()
		withHomeDir(t, home)
		dir := t.TempDir()
		withGateDir(t, dir)
		if err := os.Mkdir(filepath.Join(home, provisionLockName), 0o700); err != nil {
			t.Fatal(err)
		}

		code, out, errOut := runWith(t, "SSHGATE_VERSION")
		if code != exitTempFail {
			t.Fatalf("exit = %d; want %d", code, exitTempFail)
		}
		if out != "" {
			t.Fatalf("stdout = %q; want empty", out)
		}
		wantErr := "gate: " + provisionBusyMessage + "\n"
		if errOut != wantErr {
			t.Fatalf("stderr = %q; want %q", errOut, wantErr)
		}

		// Empty-command liveness and capability probes stay available to the
		// owner while the provisioning marker is held.
		okCode, okOut, okErr := runWith(t, "")
		if okCode != exitOK || strings.TrimSpace(okOut) != "SSHGATE_OK" || okErr != "" {
			t.Fatalf("empty probe while busy: code=%d out=%q err=%q", okCode, okOut, okErr)
		}
		jailCode, jailOut, jailErr := runWith(t, "SSHGATE_JAIL")
		if jailCode != exitOK || jailErr != "" {
			t.Fatalf("capability probe while busy: code=%d out=%q err=%q", jailCode, jailOut, jailErr)
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(jailOut)), &decoded); err != nil {
			t.Fatalf("capability probe while busy invalid JSON %q: %v", jailOut, err)
		}
	})

	t.Run("lock regular file and dangling symlink fail closed", func(t *testing.T) {
		for _, kind := range []string{"file", "dangling-symlink"} {
			home := t.TempDir()
			withHomeDir(t, home)
			dir := t.TempDir()
			withGateDir(t, dir)
			lockPath := filepath.Join(home, provisionLockName)
			switch kind {
			case "file":
				if err := os.WriteFile(lockPath, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "dangling-symlink":
				if err := os.Symlink(filepath.Join(home, "missing-target"), lockPath); err != nil {
					t.Fatal(err)
				}
			}
			code, out, errOut := runWith(t, "SSHGATE_VERSION")
			if code != exitTempFail || out != "" || errOut != "gate: "+provisionBusyMessage+"\n" {
				t.Fatalf("%s: code=%d out=%q err=%q", kind, code, out, errOut)
			}
		}
	})

	t.Run("ambiguous home lookup fails closed", func(t *testing.T) {
		prev := homeDirFn
		homeDirFn = func() (string, error) { return "", errors.New("no home") }
		t.Cleanup(func() { homeDirFn = prev })
		dir := t.TempDir()
		withGateDir(t, dir)

		code, out, errOut := runWith(t, "SSHGATE_VERSION")
		if code != exitTempFail || out != "" || errOut != "gate: "+provisionBusyMessage+"\n" {
			t.Fatalf("ambiguous home: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("lstat EACCES on parent directory fails closed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			return
		}
		home := t.TempDir()
		sub := filepath.Join(home, "blocked")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sub, 0o700) })

		withHomeDir(t, sub)
		dir := t.TempDir()
		withGateDir(t, dir)

		code, out, errOut := runWith(t, "SSHGATE_VERSION")
		if code != exitTempFail || out != "" || errOut != "gate: "+provisionBusyMessage+"\n" {
			t.Fatalf("EACCES: code=%d out=%q err=%q", code, out, errOut)
		}
	})
}

// Standalone srcmut proof leaves for P-G-PROVISION-VERSION-BUSY / bypass.

func TestProvisionVersionBusyDirect(t *testing.T) {
	home := t.TempDir()
	withHomeDir(t, home)
	if err := os.Mkdir(filepath.Join(home, provisionLockName), 0o700); err != nil {
		t.Fatal(err)
	}
	if !provisioningBusy() {
		t.Fatalf("MUTATION-EFFECT provision-busy-bypassed-direct\nprovisioningBusy returned false while %s existed", provisionLockName)
	}
}

func TestProvisionVersionBusyEffect(t *testing.T) {
	home := t.TempDir()
	withHomeDir(t, home)
	dir := t.TempDir()
	withGateDir(t, dir)
	if err := os.Mkdir(filepath.Join(home, provisionLockName), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runWith(t, "SSHGATE_VERSION")
	if code != exitTempFail || out != "" || strings.Contains(out, "SSHGATE_VERSION") || errOut != "gate: "+provisionBusyMessage+"\n" {
		t.Fatalf("MUTATION-EFFECT provisional-version-published\ncode=%d out=%q err=%q", code, out, errOut)
	}
}

func TestProvisionVersionReadyControl(t *testing.T) {
	home := t.TempDir()
	withHomeDir(t, home)
	dir := t.TempDir()
	withGateDir(t, dir)
	code, out, errOut := runWith(t, "SSHGATE_VERSION")
	if code != exitOK || strings.TrimSpace(out) != "SSHGATE_VERSION rev=dev tier=ro" || errOut != "" {
		t.Fatalf("ready control failed: code=%d out=%q err=%q", code, out, errOut)
	}
}
