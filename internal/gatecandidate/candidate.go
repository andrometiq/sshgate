// Package gatecandidate implements the test-harness-only candidate execution
// contract for Phase 6/7 native gate checks (read-jail-p6-p7-plan.md §4).
//
// Environment inputs (test tooling only; never production gate policy inputs):
//
//	GATE_TEST_MODE=source|candidate
//	GATE_CANDIDATE_PATH=<absolute path>
//	GATE_CANDIDATE_SHA256=<independently frozen expected hex SHA-256>
//
// In candidate mode, both path and expected digest are mandatory. Bytes are
// verified before staging and re-verified after staging; candidate selection
// never rebuilds a substitute binary or falls back to a source build.
package gatecandidate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	EnvMode   = "GATE_TEST_MODE"
	EnvPath   = "GATE_CANDIDATE_PATH"
	EnvSHA256 = "GATE_CANDIDATE_SHA256"

	ModeSource    = "source"
	ModeCandidate = "candidate"

	RoleReleaseCandidate   = "release-candidate"
	RoleSourceBuiltProd    = "source-built-production"
	RoleGuardedTest        = "guarded-test"
	RoleMutant             = "mutant"
	RoleLegacyFixture      = "legacy-fixture"
	RoleDirectConfinement  = "source-derived-direct-diagnostic"
)

// Config holds the parsed test-harness gate selection inputs.
type Config struct {
	Mode           string
	CandidatePath  string
	ExpectedSHA256 string
}

// Staged records the verified executable staged for execution.
type Staged struct {
	Role   string `json:"role"`
	Source string `json:"source"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ConfigFromEnv reads GATE_TEST_MODE, GATE_CANDIDATE_PATH, and GATE_CANDIDATE_SHA256.
func ConfigFromEnv() (Config, error) {
	return ParseConfig(os.Getenv(EnvMode), os.Getenv(EnvPath), os.Getenv(EnvSHA256))
}

// ParseConfig validates the mode and candidate parameters.
func ParseConfig(mode, path, sha string) (Config, error) {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		mode = ModeSource
	}
	path = strings.TrimSpace(path)
	sha = strings.ToLower(strings.TrimSpace(sha))

	switch mode {
	case ModeSource:
		if path != "" || sha != "" {
			return Config{}, fmt.Errorf("gatecandidate: %s=%q must not set %s or %s", EnvMode, mode, EnvPath, EnvSHA256)
		}
		return Config{Mode: ModeSource}, nil
	case ModeCandidate:
		if path == "" || sha == "" {
			return Config{}, fmt.Errorf("gatecandidate: %s=candidate requires both %s and %s", EnvMode, EnvPath, EnvSHA256)
		}
		if !filepath.IsAbs(path) {
			return Config{}, fmt.Errorf("gatecandidate: %s=%q must be an absolute path", EnvPath, path)
		}
		if !isHexSHA256(sha) {
			return Config{}, fmt.Errorf("gatecandidate: %s=%q must be a 64-char lowercase hex SHA-256", EnvSHA256, sha)
		}
		return Config{Mode: ModeCandidate, CandidatePath: path, ExpectedSHA256: sha}, nil
	default:
		return Config{}, fmt.Errorf("gatecandidate: invalid %s=%q (want %q or %q)", EnvMode, mode, ModeSource, ModeCandidate)
	}
}

// ResolveOrBuild resolves the gate binary according to cfg.
//
//   - In candidate mode, buildFn is NEVER called. The candidate bytes at
//     cfg.CandidatePath are verified against cfg.ExpectedSHA256, copied atomically
//     to stagePath (if stagePath != "" and stagePath != cfg.CandidatePath), and
//     re-verified at the executed path. Any mismatch, missing file, or non-ELF
//     executable fails loudly without rebuild or fallback.
//   - In source mode, buildFn(stagePath) builds the source-derived production
//     binary at stagePath and returns its verified hash and role.
func ResolveOrBuild(cfg Config, stagePath string, buildFn func(outPath string) error) (Staged, error) {
	if stagePath == "" {
		return Staged{}, errors.New("gatecandidate: stagePath must not be empty")
	}
	switch cfg.Mode {
	case ModeCandidate:
		if cfg.CandidatePath == "" || !filepath.IsAbs(cfg.CandidatePath) || !isHexSHA256(cfg.ExpectedSHA256) {
			return Staged{}, errors.New("gatecandidate: incomplete candidate config")
		}
		return stageVerifiedCandidate(cfg.CandidatePath, cfg.ExpectedSHA256, stagePath)
	case ModeSource, "":
		if buildFn == nil {
			return Staged{}, errors.New("gatecandidate: source mode requires a build function")
		}
		if err := os.MkdirAll(filepath.Dir(stagePath), 0o755); err != nil {
			return Staged{}, fmt.Errorf("gatecandidate: mkdir stage dir: %w", err)
		}
		if err := buildFn(stagePath); err != nil {
			return Staged{}, err
		}
		sum, size, err := hashRegularExecutable(stagePath)
		if err != nil {
			return Staged{}, err
		}
		return Staged{
			Role:   RoleSourceBuiltProd,
			Source: stagePath,
			Path:   stagePath,
			SHA256: sum,
			Size:   size,
		}, nil
	default:
		return Staged{}, fmt.Errorf("gatecandidate: unknown mode %q", cfg.Mode)
	}
}

func stageVerifiedCandidate(srcPath, wantSHA, dstPath string) (Staged, error) {
	srcSum, srcSize, err := hashRegularExecutable(srcPath)
	if err != nil {
		return Staged{}, fmt.Errorf("gatecandidate: verify source %s: %w", srcPath, err)
	}
	if srcSum != wantSHA {
		return Staged{}, fmt.Errorf("gatecandidate: candidate sha256 mismatch for %s: got %s, want %s", srcPath, srcSum, wantSHA)
	}
	cleanSrc, err := filepath.EvalSymlinks(srcPath)
	if err != nil {
		return Staged{}, fmt.Errorf("gatecandidate: resolve %s: %w", srcPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return Staged{}, fmt.Errorf("gatecandidate: mkdir stage dir: %w", err)
	}
	samePath := cleanSrc == dstPath
	if !samePath {
		if err := copyAtomicVerified(srcPath, dstPath, wantSHA); err != nil {
			return Staged{}, err
		}
	}
	dstSum, dstSize, err := hashRegularExecutable(dstPath)
	if err != nil {
		return Staged{}, fmt.Errorf("gatecandidate: verify staged %s: %w", dstPath, err)
	}
	if dstSum != wantSHA || dstSize != srcSize {
		return Staged{}, fmt.Errorf("gatecandidate: staged bytes drifted at %s: got %s (%d bytes), want %s (%d bytes)", dstPath, dstSum, dstSize, wantSHA, srcSize)
	}
	return Staged{
		Role:   RoleReleaseCandidate,
		Source: srcPath,
		Path:   dstPath,
		SHA256: dstSum,
		Size:   dstSize,
	}, nil
}

func copyAtomicVerified(srcPath, dstPath, wantSHA string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("gatecandidate: open %s: %w", srcPath, err)
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".gate-candidate-*")
	if err != nil {
		return fmt.Errorf("gatecandidate: create temp in %s: %w", filepath.Dir(dstPath), err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gatecandidate: copy candidate: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gatecandidate: chmod staged candidate: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gatecandidate: sync staged candidate: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("gatecandidate: close staged candidate: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA {
		return fmt.Errorf("gatecandidate: candidate changed during copy: got %s, want %s", got, wantSHA)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("gatecandidate: stage rename %s: %w", dstPath, err)
	}
	cleanup = false
	return nil
}

func hashRegularExecutable(path string) (string, int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() < 4 {
		return "", 0, fmt.Errorf("%s is too small (%d bytes) to be a valid executable", path, info.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return "", 0, fmt.Errorf("read header of %s: %w", path, err)
	}
	if string(magic[:]) != "\x7fELF" {
		return "", 0, fmt.Errorf("%s is not a Linux ELF executable", path)
	}
	h := sha256.New()
	h.Write(magic[:])
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n + 4, nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
