//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type legacyGateMetadata struct {
	Schema       string `json:"schema"`
	Version      string `json:"version"`
	OriginCommit string `json:"origin_commit"`
	File         string `json:"file"`
	SHA256       string `json:"sha256"`
	Note         string `json:"note"`
}

func legacyGateFixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "..", "..", "tests", "testdata", "gate-legacy")
}

func loadLegacyGateMetadata(t *testing.T) (legacyGateMetadata, string) {
	t.Helper()
	return loadGateFixtureMetadata(t, legacyGateFixtureDir(t))
}

func loadGateFixtureMetadata(t *testing.T, dir string) (legacyGateMetadata, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		t.Fatalf("read gate fixture metadata.json in %s: %v", dir, err)
	}
	var meta legacyGateMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("parse gate fixture metadata.json in %s: %v", dir, err)
	}
	if meta.Schema != "sshgate.gate-legacy-fixture.v1" {
		t.Fatalf("unexpected gate fixture schema %q", meta.Schema)
	}
	if len(meta.OriginCommit) != 40 || !isLowerHex(meta.OriginCommit) {
		t.Fatalf("gate fixture origin_commit %q is not 40 lowercase hex characters", meta.OriginCommit)
	}
	if len(meta.SHA256) != 64 || !isLowerHex(meta.SHA256) || meta.File == "" {
		t.Fatalf("incomplete gate fixture metadata: %+v", meta)
	}
	return meta, filepath.Join(dir, meta.File)
}

func readVerifiedLegacyGateBytes(t *testing.T) []byte {
	t.Helper()
	return readVerifiedGateFixtureBytes(t, legacyGateFixtureDir(t))
}

func readVerifiedGateFixtureBytes(t *testing.T, dir string) []byte {
	t.Helper()
	meta, binPath := loadGateFixtureMetadata(t, dir)
	data, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read gate fixture %s: %v", binPath, err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != meta.SHA256 {
		t.Fatalf("gate fixture digest mismatch: got %s, metadata wants %s", got, meta.SHA256)
	}
	return data
}

// TestLegacyGateFixtureDigest verifies the immutable pre-network legacy gate
// fixture under tests/testdata/gate-legacy/ matches its recorded SHA-256
// metadata and contains no mutation build settings.
func TestLegacyGateFixtureDigest(t *testing.T) {
	meta, binPath := loadLegacyGateMetadata(t)
	data := readVerifiedLegacyGateBytes(t)
	if len(data) < 1024*1024 {
		t.Fatalf("legacy gate fixture unexpectedly small: %d bytes", len(data))
	}
	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		t.Fatalf("buildinfo.ReadFile(%s): %v", binPath, err)
	}
	for _, setting := range info.Settings {
		if (setting.Key == "-tags" && strings.Contains(setting.Value, "jail_mutation")) ||
			(setting.Key == "-ldflags" && strings.Contains(setting.Value, "jailmut")) {
			t.Errorf("legacy gate fixture %s carries mutation setting %s=%s", meta.File, setting.Key, setting.Value)
		}
	}
}

// TestLegacyGateFixtureRejectsNetworkWire proves the preserved pre-network
// v0.1.6 gate binary rejects both the unsigned SSHGATE_READ1 envelope (exit 77)
// and a validly signed SigPayload carrying Net=true (exit 65) without executing
// the inner command.
func TestLegacyGateFixtureRejectsNetworkWire(t *testing.T) {
	legacyBytes := readVerifiedLegacyGateBytes(t)

	t.Run("unsigned_envelope_exit_77", func(t *testing.T) {
		for _, signedHost := range []bool{false, true} {
			dir := t.TempDir()
			if signedHost {
				pub, _ := genKey(t)
				seedPub(t, dir, pub, 0o600)
			}
			target := filepath.Join(dir, "secret.txt")
			if err := os.WriteFile(target, []byte("legacy-sentinel\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "gate")
			if err := os.WriteFile(bin, legacyBytes, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin)
			cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=SSHGATE_READ1 confined,net cat "+target)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 77 {
				t.Fatalf("signedHost=%t: got err=%v out=%q, want exit 77", signedHost, err, string(out))
			}
			if strings.Contains(string(out), "legacy-sentinel") {
				t.Fatalf("signedHost=%t: inner command ran: out=%q", signedHost, string(out))
			}
		}
	})

	t.Run("signed_net_payload_exit_65", func(t *testing.T) {
		dir := t.TempDir()
		pub, priv := genKey(t)
		seedPub(t, dir, pub, 0o600)
		bin := filepath.Join(dir, "gate")
		if err := os.WriteFile(bin, legacyBytes, 0o700); err != nil {
			t.Fatal(err)
		}
		now := time.Now().Unix()
		payload := sigwire.SigPayload{
			Cmd:   "echo legacy-net-ran",
			TS:    now,
			Exp:   now + 120,
			Nonce: "legacy-net-nonce-1",
			Net:   true,
		}
		pb, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, pb)
		wire, err := sigwire.EncodeSigned(sig, payload)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND="+wire)
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 65 {
			t.Fatalf("signed Net=true against legacy gate: got err=%v out=%q, want exit 65", err, string(out))
		}
		if strings.Contains(string(out), "legacy-net-ran") {
			t.Fatalf("signed Net=true executed on legacy gate: out=%q", string(out))
		}
	})
}
