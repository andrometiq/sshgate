//go:build linux

package main

import (
	"debug/buildinfo"
	"path/filepath"
	"strings"
	"testing"
)

const (
	v020GateVersion      = "v0.2.0"
	v020GateOriginCommit = "f09a7ecd89a9b59e17e6c44cf2be22505e27317e"
	v020GateSHA256       = "fe8272cd30f70631f5beeae5e075f8d39bd99cef16dc4eb711b90dec2844207c"
)

func v020GateFixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "..", "..", "tests", "testdata", "gate-v020")
}

func loadV020GateMetadata(t *testing.T) (legacyGateMetadata, string) {
	t.Helper()
	return loadGateFixtureMetadata(t, v020GateFixtureDir(t))
}

func readVerifiedV020GateBytes(t *testing.T) []byte {
	t.Helper()
	return readVerifiedGateFixtureBytes(t, v020GateFixtureDir(t))
}

// TestV020GateFixtureDigest verifies the immutable v0.2.0 gate fixture under
// tests/testdata/gate-v020/ matches its recorded SHA-256 metadata, carries a
// valid 40-character lowercase hex origin_commit, and contains no mutation
// build settings.
func TestV020GateFixtureDigest(t *testing.T) {
	meta, binPath := loadV020GateMetadata(t)
	if meta.Version != v020GateVersion {
		t.Fatalf("v0.2.0 gate fixture version mismatch: got %q, want %q", meta.Version, v020GateVersion)
	}
	if len(meta.OriginCommit) != 40 || !isLowerHex(meta.OriginCommit) {
		t.Fatalf("v0.2.0 gate fixture origin_commit %q is not 40 lowercase hex characters", meta.OriginCommit)
	}
	if meta.OriginCommit != v020GateOriginCommit {
		t.Fatalf("v0.2.0 gate fixture origin_commit mismatch: got %s, want %s", meta.OriginCommit, v020GateOriginCommit)
	}
	if meta.SHA256 != v020GateSHA256 {
		t.Fatalf("v0.2.0 gate fixture sha256 metadata mismatch: got %s, want %s", meta.SHA256, v020GateSHA256)
	}
	data := readVerifiedV020GateBytes(t)
	if len(data) < 1024*1024 {
		t.Fatalf("v0.2.0 gate fixture unexpectedly small: %d bytes", len(data))
	}
	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		t.Fatalf("buildinfo.ReadFile(%s): %v", binPath, err)
	}
	for _, setting := range info.Settings {
		if (setting.Key == "-tags" && strings.Contains(setting.Value, "jail_mutation")) ||
			(setting.Key == "-ldflags" && strings.Contains(setting.Value, "jailmut")) {
			t.Errorf("v0.2.0 gate fixture %s carries mutation setting %s=%s", meta.File, setting.Key, setting.Value)
		}
	}
}
