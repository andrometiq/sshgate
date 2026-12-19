package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type DisposableGuestPolicy struct {
	TestOnlyKeys              bool `json:"test_only_keys"`
	ForbidHostSignerSock      bool `json:"forbid_host_signer_sock"`
	ForbidOperatorCredentials bool `json:"forbid_operator_credentials"`
}

type ProvisionImage struct {
	ID                 string `json:"id"`
	SourceURL          string `json:"source_url"`
	ChecksumSource     string `json:"checksum_source"`
	VerifyBeforeBoot   bool   `json:"verify_before_boot"`
	VerificationMethod string `json:"verification_method"` // sha256 | sha512 | gpg
}

type ProvisionInputs struct {
	Schema                string                `json:"schema"`
	GoVersion             string                `json:"go_version"`
	GoLinuxAMD64SHA256    string                `json:"go_linux_amd64_sha256"`
	RootToolchainPath     string                `json:"root_toolchain_path"`
	DisposableGuestPolicy DisposableGuestPolicy `json:"disposable_guest_policy"`
	Images                []ProvisionImage      `json:"images"`
	PackageRecipes        map[string]string     `json:"package_recipes"`
}

func loadProvisionInputs(path string) (ProvisionInputs, error) {
	var m ProvisionInputs
	if err := decodeStrictJSON(path, &m); err != nil {
		return ProvisionInputs{}, err
	}
	return m, nil
}

func isLowerHex(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func validateProvisionInputs(m ProvisionInputs) error {
	if m.Schema != "sshgate.jail.provision-inputs.v1" {
		return fmt.Errorf("unexpected provision inputs schema %q", m.Schema)
	}
	if strings.TrimSpace(m.GoVersion) == "" || !isLowerHex(m.GoLinuxAMD64SHA256, 64) {
		return errors.New("provisioning: go_version and 64-hex go_linux_amd64_sha256 are required")
	}
	if !strings.HasPrefix(m.RootToolchainPath, "/usr/local/go/bin:") {
		return fmt.Errorf("provisioning: root_toolchain_path %q must pin /usr/local/go/bin first", m.RootToolchainPath)
	}
	if !m.DisposableGuestPolicy.TestOnlyKeys || !m.DisposableGuestPolicy.ForbidHostSignerSock || !m.DisposableGuestPolicy.ForbidOperatorCredentials {
		return errors.New("provisioning: disposable_guest_policy must enforce test-only keys and forbid host signer/operator credentials")
	}
	if len(m.Images) == 0 {
		return errors.New("provisioning: no images declared")
	}
	seen := map[string]bool{}
	for _, img := range m.Images {
		if img.ID == "" || seen[img.ID] {
			return fmt.Errorf("provisioning: invalid or duplicate image id %q", img.ID)
		}
		seen[img.ID] = true
		if !strings.HasPrefix(img.SourceURL, "https://") || !strings.HasPrefix(img.ChecksumSource, "https://") {
			return fmt.Errorf("provisioning: image %s requires HTTPS source_url and checksum_source", img.ID)
		}
		if !img.VerifyBeforeBoot {
			return fmt.Errorf("provisioning: image %s must set verify_before_boot=true", img.ID)
		}
		switch img.VerificationMethod {
		case "sha256", "sha512", "gpg":
		default:
			return fmt.Errorf("provisioning: image %s has unsupported verification_method %q", img.ID, img.VerificationMethod)
		}
	}
	for _, fam := range []string{"debian", "rpm"} {
		if strings.TrimSpace(m.PackageRecipes[fam]) == "" {
			return fmt.Errorf("provisioning: missing package_recipes[%q]", fam)
		}
	}
	return nil
}

// VerifyArtifactBeforeUse hashes artifactPath and rejects any missing, empty,
// or mismatched digest BEFORE boot, install, or execution.
func VerifyArtifactBeforeUse(artifactPath, expectedSHA256 string) error {
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if !isLowerHex(expectedSHA256, 64) {
		return fmt.Errorf("provisioning verification: invalid expected sha256 %q", expectedSHA256)
	}
	f, err := os.Open(artifactPath)
	if err != nil {
		return fmt.Errorf("provisioning verification: open %s: %w", artifactPath, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("provisioning verification: read %s: %w", artifactPath, err)
	}
	if n == 0 {
		return fmt.Errorf("provisioning verification: %s is empty", artifactPath)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedSHA256 {
		return fmt.Errorf("provisioning verification: digest mismatch for %s: got %s want %s", artifactPath, got, expectedSHA256)
	}
	return nil
}

// GuardedProvisionStep verifies an artifact before executing execFn; if
// verification fails, execFn is NEVER invoked.
func GuardedProvisionStep(artifactPath, expectedSHA256 string, execFn func() error) error {
	if err := VerifyArtifactBeforeUse(artifactPath, expectedSHA256); err != nil {
		return err
	}
	if execFn == nil {
		return nil
	}
	return execFn()
}
