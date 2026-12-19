package gatecandidate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeELF(t *testing.T, dir, name string, payload []byte) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	data := append([]byte("\x7fELF"), payload...)
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return p, hex.EncodeToString(sum[:])
}

func TestCandidateRequiresCompleteInputs(t *testing.T) {
	dir := t.TempDir()
	bin, sum := writeFakeELF(t, dir, "gate", []byte("candidate-v0.2"))

	badCases := []struct {
		name, mode, path, sha string
	}{
		{"missing_both", ModeCandidate, "", ""},
		{"missing_sha", ModeCandidate, bin, ""},
		{"missing_path", ModeCandidate, "", sum},
		{"relative_path", ModeCandidate, "dist/gate/sshgate-gate-linux-amd64", sum},
		{"short_sha", ModeCandidate, bin, "deadbeef"},
		{"non_hex_sha", ModeCandidate, bin, strings.Repeat("z", 64)},
		{"unknown_mode", "hybrid", bin, sum},
		{"source_with_candidate_path", ModeSource, bin, ""},
		{"source_with_candidate_sha", ModeSource, "", sum},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig(tc.mode, tc.path, tc.sha); err == nil {
				t.Fatalf("ParseConfig(%q,%q,%q) succeeded; want error", tc.mode, tc.path, tc.sha)
			}
		})
	}
	cfg, err := ParseConfig(ModeCandidate, bin, sum)
	if err != nil {
		t.Fatalf("valid candidate config rejected: %v", err)
	}
	if cfg.Mode != ModeCandidate || cfg.CandidatePath != bin || cfg.ExpectedSHA256 != sum {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}

func TestCandidateRejectsWrongHash(t *testing.T) {
	dir := t.TempDir()
	bin, sum := writeFakeELF(t, dir, "gate", []byte("candidate-bytes-A"))
	wrongSum := strings.Repeat("a", 64)
	if wrongSum == sum {
		wrongSum = strings.Repeat("b", 64)
	}
	stage := filepath.Join(dir, "staged", "gate")
	cfg := Config{Mode: ModeCandidate, CandidatePath: bin, ExpectedSHA256: wrongSum}
	if _, err := ResolveOrBuild(cfg, stage, func(string) error {
		t.Fatal("buildFn must not run on wrong hash")
		return nil
	}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("wrong hash err=%v; want sha256 mismatch", err)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("stage file created despite hash mismatch: %v", err)
	}

	// Non-ELF artifact must also be rejected even if its hash matches.
	nonELF := filepath.Join(dir, "script")
	body := []byte("#!/bin/sh\necho fake\n")
	if err := os.WriteFile(nonELF, body, 0o755); err != nil {
		t.Fatal(err)
	}
	ns := sha256.Sum256(body)
	if _, err := ResolveOrBuild(Config{
		Mode:           ModeCandidate,
		CandidatePath:  nonELF,
		ExpectedSHA256: hex.EncodeToString(ns[:]),
	}, stage, nil); err == nil || !strings.Contains(err.Error(), "not a Linux ELF") {
		t.Fatalf("non-ELF artifact err=%v; want ELF rejection", err)
	}
}

func TestCandidateNoRebuildOrFallback(t *testing.T) {
	dir := t.TempDir()
	bin, sum := writeFakeELF(t, dir, "gate", []byte("immutable-release-bytes"))
	stage := filepath.Join(dir, "exec", "gate")

	built := false
	cfg, err := ParseConfig(ModeCandidate, bin, sum)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := ResolveOrBuild(cfg, stage, func(out string) error {
		built = true
		return errors.New("must never be called in candidate mode")
	})
	if err != nil {
		t.Fatalf("ResolveOrBuild candidate: %v", err)
	}
	if built {
		t.Fatal("candidate mode invoked source buildFn")
	}
	if staged.Role != RoleReleaseCandidate || staged.SHA256 != sum || staged.Path != stage {
		t.Fatalf("unexpected staged metadata: %+v", staged)
	}

	// Missing candidate file must fail without falling back to buildFn.
	missingCfg, err := ParseConfig(ModeCandidate, filepath.Join(dir, "missing-gate"), sum)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveOrBuild(missingCfg, filepath.Join(dir, "exec2", "gate"), func(string) error {
		built = true
		return nil
	}); err == nil {
		t.Fatal("missing candidate succeeded")
	}
	if built {
		t.Fatal("missing candidate fell back to buildFn")
	}

	// Source mode builds normally and tags RoleSourceBuiltProd.
	srcStage := filepath.Join(dir, "src", "gate")
	srcStaged, err := ResolveOrBuild(Config{Mode: ModeSource}, srcStage, func(out string) error {
		built = true
		_, _ = writeFakeELF(t, filepath.Dir(out), filepath.Base(out), []byte("source-built"))
		return nil
	})
	if err != nil {
		t.Fatalf("source mode failed: %v", err)
	}
	if !built || srcStaged.Role != RoleSourceBuiltProd || srcStaged.Path != srcStage {
		t.Fatalf("unexpected source staged metadata: %+v", srcStaged)
	}
}
