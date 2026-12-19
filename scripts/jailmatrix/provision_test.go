package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProvisioningRejectsUnverifiedInput(t *testing.T) {
	root := repoRoot(t)
	m, err := loadProvisionInputs(filepath.Join(root, "tests/testdata/jail-provision-inputs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateProvisionInputs(m); err != nil {
		t.Fatalf("validateProvisionInputs: %v", err)
	}

	// Unverified image (verify_before_boot=false or HTTP source) must be rejected.
	bad := m
	bad.Images = append([]ProvisionImage(nil), m.Images...)
	bad.Images[0].VerifyBeforeBoot = false
	if err := validateProvisionInputs(bad); err == nil {
		t.Fatal("accepted image with verify_before_boot=false")
	}
	badHTTP := m
	badHTTP.Images = append([]ProvisionImage(nil), m.Images...)
	badHTTP.Images[0].SourceURL = "http://insecure.example/img.qcow2"
	if err := validateProvisionInputs(badHTTP); err == nil {
		t.Fatal("accepted non-HTTPS image URL")
	}
	badCreds := m
	badCreds.DisposableGuestPolicy.ForbidHostSignerSock = false
	if err := validateProvisionInputs(badCreds); err == nil {
		t.Fatal("accepted guest policy allowing host signer sock")
	}

	// Verify recipes exist on disk.
	for fam, rel := range m.PackageRecipes {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("missing recipe for %s (%s): %v", fam, rel, err)
		}
	}
}

func TestProvisioningStopsBeforeExecution(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "go1.26.4.tar.gz")
	payload := []byte("real-verified-tarball-bytes")
	if err := os.WriteFile(art, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])
	badHex := strings.Repeat("0", 64)

	executed := false
	err := GuardedProvisionStep(art, badHex, func() error {
		executed = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
	if executed {
		t.Fatal("provisioning step executed despite verification failure")
	}

	// Missing artifact must also stop before execution.
	if err := GuardedProvisionStep(filepath.Join(dir, "missing"), goodHex, func() error {
		executed = true
		return nil
	}); err == nil {
		t.Fatal("missing artifact succeeded")
	}
	if executed {
		t.Fatal("missing artifact invoked execution")
	}

	// Matching digest allows execution.
	if err := GuardedProvisionStep(art, goodHex, func() error {
		executed = true
		return nil
	}); err != nil || !executed {
		t.Fatalf("verified artifact failed to execute: err=%v executed=%v", err, executed)
	}
}
