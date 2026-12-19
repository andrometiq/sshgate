package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatrixRootEvidenceExport(t *testing.T) {
	srcRoot := t.TempDir()
	writeArt := func(rel, body string) ReceiptArtifact {
		abs := filepath.Join(srcRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		return ReceiptArtifact{
			RelPath: rel,
			Size:    int64(len(body)),
			SHA256:  hex.EncodeToString(sum[:]),
			Kind:    "nested-jailmut",
		}
	}

	a1 := writeArt("root/baseline.json", `{"Action":"pass","Package":"p"}`+"\n")
	a2 := writeArt("root/jailmut/evidence-index.json", `{"schema":"sshgate.jailmut.evidence.v1"}`+"\n")
	cfg := loadConfigByID(t, "arch-abi9plus")
	rec := sampleValidReceipt(cfg)
	rec.Lanes = []LaneReceipt{{
		Privilege:           "root",
		DeclaredCapability:  "capable",
		ObservedCapability:  "capable",
		FinalVerdictOK:      true,
		Artifacts:           []ReceiptArtifact{a1},
		NestedEvidenceIndex: []ReceiptArtifact{a2},
	}}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	b, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(receiptPath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	exportDir := filepath.Join(t.TempDir(), "exported")
	rep, err := ExportVerifiedArtifacts(receiptPath, srcRoot, exportDir)
	if err != nil {
		t.Fatalf("ExportVerifiedArtifacts: %v", err)
	}
	if rep.ExportedCount != 2 {
		t.Fatalf("exported=%d; want 2", rep.ExportedCount)
	}
	// Export directory must be 0700 and copied files 0600, originals untouched at 0600.
	di, err := os.Stat(exportDir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("exportDir mode=%o; want 0700", di.Mode().Perm())
	}
	fi, err := os.Stat(filepath.Join(exportDir, "root", "baseline.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("exported file mode=%o; want 0600", fi.Mode().Perm())
	}
	origInfo, err := os.Stat(filepath.Join(srcRoot, "root", "baseline.json"))
	if err != nil || origInfo.Mode().Perm() != 0o600 {
		t.Fatalf("original file mode altered: %o", origInfo.Mode().Perm())
	}

	// Tampering with source bytes must be rejected as substitution/corruption.
	if err := os.WriteFile(filepath.Join(srcRoot, "root", "baseline.json"), []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportVerifiedArtifacts(receiptPath, srcRoot, filepath.Join(t.TempDir(), "exported-bad")); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("accepted tampered source artifact: %v", err)
	}

	// Path traversal in receipt must be rejected.
	badRec := rec
	badRec.Lanes[0].Artifacts = []ReceiptArtifact{{RelPath: "../etc/passwd", Size: 1, SHA256: a1.SHA256}}
	badPath := filepath.Join(t.TempDir(), "bad-receipt.json")
	bb, _ := json.Marshal(badRec)
	_ = os.WriteFile(badPath, bb, 0o600)
	if _, err := ExportVerifiedArtifacts(badPath, srcRoot, filepath.Join(t.TempDir(), "exported-trav")); err == nil || !strings.Contains(err.Error(), "unsafe artifact path") {
		t.Fatalf("accepted path traversal artifact: %v", err)
	}
}
