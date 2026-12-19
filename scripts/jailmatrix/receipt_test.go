package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func sampleValidReceipt(cfg MatrixConfigSpec) MatrixReceipt {
	sha := strings.Repeat("a", 64)
	zero := 0
	makeDiags := func(priv string) []DirectDiagnosticRecord {
		var out []DirectDiagnosticRecord
		for _, abi := range []string{"native", "abi1"} {
			for _, id := range []string{"diag-pidof-argv", "diag-pidof-exe", "diag-sqlite-tables", "diag-sqlite-query", "diag-sqlite-write-denied"} {
				out = append(out, DirectDiagnosticRecord{
					RowID:            id,
					Route:            "direct-confinement",
					ClassifierResult: "WRITE",
					ABI:              abi,
					Privilege:        priv,
					Executable:       ExecutableIdentity{Role: "source-derived-direct-diagnostic", Path: "/tmp/confine.test", SHA256: sha},
					ClientIdentity:   "system-bin",
					Passed:           true,
				})
			}
		}
		return out
	}
	var lanes []LaneReceipt
	for _, priv := range []string{"non-root", "root"} {
		want := cfg.Lanes[priv]
		lr := LaneReceipt{
			Privilege:          priv,
			DeclaredCapability: want.Capability,
			ObservedCapability: want.Capability,
			AbsentReason:       want.ExpectedAbsentReason,
			FinalVerdictOK:     true,
		}
		if want.Capability == "capable" {
			lr.BaselineStatus = &zero
			lr.Executables = []ExecutableIdentity{{Role: "source-built-production", Path: "/tmp/gate", SHA256: sha}}
			lr.DirectDiagnostics = makeDiags(priv)
			lr.NestedEvidenceIndex = []ReceiptArtifact{{RelPath: priv + "/jailmut/evidence-index.json", Size: 10, SHA256: sha, Kind: "nested-jailmut"}}
			lr.Artifacts = []ReceiptArtifact{
				{RelPath: priv + "/baseline.json", Size: 10, SHA256: sha, Kind: "baseline"},
				{RelPath: priv + "/baseline.json.status", Size: 2, SHA256: sha, Kind: "baseline-status"},
			}
			if cfg.AppArmorMode == "scoped-operator-profile" && priv == "non-root" {
				lr.AppArmor = &AppArmorAttachmentEvidence{
					ClampBefore:       1,
					ClampAfter:        1,
					ProductionPath:    "/home/sg/.sshgate-gate/gate",
					HelperPath:        "/tmp/confine-helper",
					ObservedProfile:   "sshgate-gate (unconfined)",
					ReadyWitness:      true,
					UnprofiledRefused: true,
					CleanupOK:         true,
				}
			}
		}
		lanes = append(lanes, lr)
	}
	return MatrixReceipt{
		Schema:              "sshgate.jailmatrix.receipt.v1",
		SourceSHA:           "1111111111111111111111111111111111111111",
		IntendedEnabled:     false,
		ConfigID:            cfg.ID,
		ManifestSHA256:      sha,
		ImageIdentity:       "ubuntu-24.04-noble@sha256:" + sha,
		KernelRelease:       "6.8.0-155-generic",
		LandlockABI:         4,
		RegistryFingerprint: sha,
		LocalUnionVerdictOK: cfg.UnionHost,
		Lanes:               lanes,
	}
}

func loadConfigByID(t *testing.T, id string) MatrixConfigSpec {
	t.Helper()
	m, err := loadMatrixManifest(filepath.Join(repoRoot(t), "tests/testdata/jail-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range m.Configurations {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("config %q not found", id)
	return MatrixConfigSpec{}
}

func TestMatrixReceiptRejectsMismatch(t *testing.T) {
	cfg := loadConfigByID(t, "ubuntu-24.04-apparmor-profile")
	rec := sampleValidReceipt(cfg)
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err != nil {
		t.Fatalf("valid receipt rejected: %v", err)
	}
	bad := rec
	bad.SourceSHA = "2222222222222222222222222222222222222222"
	if err := ValidateMatrixReceipt(bad, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil {
		t.Fatal("accepted mismatched source_sha")
	}
	badManifest := rec
	badManifest.ManifestSHA256 = strings.Repeat("b", 64)
	if err := ValidateMatrixReceipt(badManifest, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil {
		t.Fatal("accepted mismatched manifest_sha256")
	}
}

func TestMatrixReceiptRequiresEveryLane(t *testing.T) {
	cfg := loadConfigByID(t, "arch-abi9plus")
	rec := sampleValidReceipt(cfg)
	rec.Lanes = rec.Lanes[:1]
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "missing required lane") {
		t.Fatalf("accepted receipt missing root lane: %v", err)
	}
}

func TestMatrixReceiptRejectsUnexpectedAbsent(t *testing.T) {
	cfg := loadConfigByID(t, "debian-12")
	rec := sampleValidReceipt(cfg)
	rec.Lanes[0].ObservedCapability = "absent"
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "unexpected capability") {
		t.Fatalf("accepted unexpected absent on capable config: %v", err)
	}
}

func TestMatrixReceiptRequiresBaselineStatus(t *testing.T) {
	cfg := loadConfigByID(t, "debian-12")
	rec := sampleValidReceipt(cfg)
	rec.Lanes[0].BaselineStatus = nil
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "baseline_status") {
		t.Fatalf("accepted receipt missing baseline_status: %v", err)
	}
}

func TestMatrixReceiptRequiresNestedEvidence(t *testing.T) {
	cfg := loadConfigByID(t, "debian-12")
	rec := sampleValidReceipt(cfg)
	rec.Lanes[0].NestedEvidenceIndex = nil
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "nested mutation evidence") {
		t.Fatalf("accepted receipt missing nested mutation evidence: %v", err)
	}
}

func TestMatrixReceiptRequiresDirectDiagnostics(t *testing.T) {
	cfg := loadConfigByID(t, "debian-12")
	rec := sampleValidReceipt(cfg)
	// Drop one mandatory direct diagnostic (abi1 sqlite3-query).
	rec.Lanes[0].DirectDiagnostics = rec.Lanes[0].DirectDiagnostics[:len(rec.Lanes[0].DirectDiagnostics)-1]
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "direct-confinement diagnostic") {
		t.Fatalf("accepted receipt missing mandatory direct diagnostic: %v", err)
	}
	// Direct diagnostic claiming release-candidate role or READ classification must be rejected.
	rec2 := sampleValidReceipt(cfg)
	rec2.Lanes[0].DirectDiagnostics[0].Executable.Role = "release-candidate"
	if err := ValidateMatrixReceipt(rec2, cfg, rec2.SourceSHA, rec2.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "release-candidate") {
		t.Fatalf("accepted direct diagnostic claiming release-candidate role: %v", err)
	}
	rec3 := sampleValidReceipt(cfg)
	rec3.Lanes[0].DirectDiagnostics[0].ClassifierResult = "READ"
	if err := ValidateMatrixReceipt(rec3, cfg, rec3.SourceSHA, rec3.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "classifier_result") {
		t.Fatalf("accepted direct diagnostic claiming READ class: %v", err)
	}
}

func TestMatrixAppArmorProfileCoverage(t *testing.T) {
	cfg := loadConfigByID(t, "ubuntu-24.04-apparmor-profile")
	rec := sampleValidReceipt(cfg)
	if err := ValidateMatrixReceipt(rec, cfg, rec.SourceSHA, rec.ManifestSHA256); err != nil {
		t.Fatalf("valid AppArmor receipt rejected: %v", err)
	}
	// Disabling clamp fails validation.
	badClamp := sampleValidReceipt(cfg)
	badClamp.Lanes[0].AppArmor.ClampAfter = 0
	if err := ValidateMatrixReceipt(badClamp, cfg, badClamp.SourceSHA, badClamp.ManifestSHA256); err == nil {
		t.Fatal("accepted AppArmor evidence with clamp_after=0")
	}
	// Observing unconfined profile fails validation.
	badProf := sampleValidReceipt(cfg)
	badProf.Lanes[0].AppArmor.ObservedProfile = "unconfined"
	if err := ValidateMatrixReceipt(badProf, cfg, badProf.SourceSHA, badProf.ManifestSHA256); err == nil {
		t.Fatal("accepted unconfined observed profile")
	}
	// Conflating production and helper path fails validation.
	badPaths := sampleValidReceipt(cfg)
	badPaths.Lanes[0].AppArmor.HelperPath = badPaths.Lanes[0].AppArmor.ProductionPath
	if err := ValidateMatrixReceipt(badPaths, cfg, badPaths.SourceSHA, badPaths.ManifestSHA256); err == nil {
		t.Fatal("accepted identical production and helper paths")
	}
	// Missing unprofiled_refused fails validation.
	noUnprof := sampleValidReceipt(cfg)
	noUnprof.Lanes[0].AppArmor.UnprofiledRefused = false
	if err := ValidateMatrixReceipt(noUnprof, cfg, noUnprof.SourceSHA, noUnprof.ManifestSHA256); err == nil {
		t.Fatal("accepted AppArmor evidence with unprofiled_refused=false")
	}
}
