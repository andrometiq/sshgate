package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ExportReport struct {
	ExportedCount        int      `json:"exported_count"`
	ExportedRelPaths     []string `json:"exported_rel_paths"`
	ExportManifestSHA256 string   `json:"export_manifest_sha256"`
}

// ExportVerifiedArtifacts copies every receipt-listed artifact (including
// nested mutation evidence) from sourceRoot into a fresh collector-owned
// exportDir (0700, files 0600), verifying copied bytes against the original
// receipt SHA-256 digests and refusing missing, substituted, escaping, or
// incomplete artifacts without altering source permissions (plan §9).
func ExportVerifiedArtifacts(receiptPath, sourceRoot, exportDir string) (ExportReport, error) {
	var rec MatrixReceipt
	if err := decodeStrictJSON(receiptPath, &rec); err != nil {
		return ExportReport{}, fmt.Errorf("collect: decode receipt: %w", err)
	}
	absSrc, err := filepath.Abs(sourceRoot)
	if err != nil {
		return ExportReport{}, err
	}
	absDst, err := filepath.Abs(exportDir)
	if err != nil {
		return ExportReport{}, err
	}
	if err := ensureFreshDir(absDst); err != nil {
		return ExportReport{}, fmt.Errorf("collect: %w", err)
	}

	var all []ReceiptArtifact
	for _, lane := range rec.Lanes {
		all = append(all, lane.Artifacts...)
		all = append(all, lane.NestedEvidenceIndex...)
	}
	if len(all) == 0 {
		return ExportReport{}, errors.New("collect: receipt lists zero artifacts")
	}

	seen := map[string]bool{}
	var manifestEntries []ReceiptArtifact
	for _, art := range all {
		cleanRel := filepath.Clean(filepath.FromSlash(art.RelPath))
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
			return ExportReport{}, fmt.Errorf("collect: unsafe artifact path %q", art.RelPath)
		}
		if seen[cleanRel] {
			continue
		}
		seen[cleanRel] = true
		if !isLowerHex(art.SHA256, 64) {
			return ExportReport{}, fmt.Errorf("collect: invalid expected sha256 for %s", art.RelPath)
		}

		srcPath := filepath.Join(absSrc, cleanRel)
		info, err := os.Lstat(srcPath)
		if err != nil {
			return ExportReport{}, fmt.Errorf("collect: missing artifact %s: %w", art.RelPath, err)
		}
		if !info.Mode().IsRegular() {
			return ExportReport{}, fmt.Errorf("collect: artifact %s is not a regular file", art.RelPath)
		}
		// Reject any intermediate symlink inside sourceRoot that escapes absSrc.
		realSrcRoot, err := filepath.EvalSymlinks(absSrc)
		if err != nil {
			return ExportReport{}, fmt.Errorf("collect: eval source root: %w", err)
		}
		realFile, err := filepath.EvalSymlinks(srcPath)
		if err != nil {
			return ExportReport{}, fmt.Errorf("collect: eval artifact %s: %w", art.RelPath, err)
		}
		if !strings.HasPrefix(realFile, realSrcRoot+string(filepath.Separator)) {
			return ExportReport{}, fmt.Errorf("collect: artifact %s resolves outside source root (%s)", art.RelPath, realFile)
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return ExportReport{}, fmt.Errorf("collect: read %s: %w", art.RelPath, err)
		}
		if art.Size > 0 && int64(len(data)) != art.Size {
			return ExportReport{}, fmt.Errorf("collect: size mismatch for %s: got %d want %d", art.RelPath, len(data), art.Size)
		}
		sum := sha256.Sum256(data)
		gotSHA := hex.EncodeToString(sum[:])
		if gotSHA != art.SHA256 {
			return ExportReport{}, fmt.Errorf("collect: digest mismatch (substituted/corrupt) for %s: got %s want %s", art.RelPath, gotSHA, art.SHA256)
		}

		dstPath := filepath.Join(absDst, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			return ExportReport{}, fmt.Errorf("collect: mkdir for %s: %w", cleanRel, err)
		}
		wroteSum, err := writeExclusiveFile(dstPath, data)
		if err != nil {
			return ExportReport{}, fmt.Errorf("collect: write %s: %w", cleanRel, err)
		}
		if wroteSum != art.SHA256 {
			return ExportReport{}, fmt.Errorf("collect: copied bytes drifted for %s", cleanRel)
		}
		manifestEntries = append(manifestEntries, ReceiptArtifact{
			RelPath: filepath.ToSlash(cleanRel),
			Size:    int64(len(data)),
			SHA256:  wroteSum,
			Kind:    art.Kind,
		})
	}

	mBytes, err := json.MarshalIndent(struct {
		Schema    string            `json:"schema"`
		ConfigID  string            `json:"config_id"`
		SourceSHA string            `json:"source_sha"`
		Artifacts []ReceiptArtifact `json:"artifacts"`
	}{
		Schema:    "sshgate.jailmatrix.export.v1",
		ConfigID:  rec.ConfigID,
		SourceSHA: rec.SourceSHA,
		Artifacts: manifestEntries,
	}, "", "  ")
	if err != nil {
		return ExportReport{}, err
	}
	mSum, err := writeExclusiveFile(filepath.Join(absDst, "export-manifest.json"), append(mBytes, '\n'))
	if err != nil {
		return ExportReport{}, err
	}
	var rels []string
	for _, e := range manifestEntries {
		rels = append(rels, e.RelPath)
	}
	return ExportReport{
		ExportedCount:        len(manifestEntries),
		ExportedRelPaths:     rels,
		ExportManifestSHA256: mSum,
	}, nil
}
