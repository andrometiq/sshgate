// Nested source-mutation evidence retention for Phase 6 P6.0-1 (read-jail-p6-p7-plan.md §4).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

type srcArtifactDigest struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

type srcEntryEvidenceRecord struct {
	EntryID       string              `json:"entry_id"`
	EntryName     string              `json:"entry_name"`
	Phase         string              `json:"phase"` // "baseline", "mutated", or "overlay"
	Attempt       int                 `json:"attempt"`
	Dir           string              `json:"dir"`
	LauncherExit  int                 `json:"launcher_exit"`
	TimedOut      bool                `json:"timed_out"`
	ChildMissing  bool                `json:"child_missing"`
	SkippedReason string              `json:"skipped_reason,omitempty"`
	JudgmentOK    bool                `json:"judgment_ok"`
	JudgmentErr   string              `json:"judgment_err,omitempty"`
	Artifacts     []srcArtifactDigest `json:"artifacts"`
}

type srcEvidenceIndex struct {
	Schema    string                   `json:"schema"`
	Runner    string                   `json:"runner"`
	SourceSHA string                   `json:"source_sha"`
	Filter    string                   `json:"filter,omitempty"`
	CreatedAt string                   `json:"created_at"`
	Records   []srcEntryEvidenceRecord `json:"records"`
}

type srcFinalStatus struct {
	Schema              string `json:"schema"`
	OK                  bool   `json:"ok"`
	Error               string `json:"error,omitempty"`
	EvidenceIndexSHA256 string `json:"evidence_index_sha256"`
	FinishedAt          string `json:"finished_at"`
}

type srcEvidenceStore struct {
	mu       sync.Mutex
	rootDir  string
	source   string
	filter   string
	attempts map[string]int
	records  []srcEntryEvidenceRecord
}

var srcSafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func srcSanitize(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unnamed"
	}
	s = srcSafeChars.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._")
	if s == "" {
		return "unnamed"
	}
	return s
}

func srcGitHead(root string) string {
	cmd := exec.Command("git", "-c", "safe.directory=*", "rev-parse", "HEAD")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func newSrcEvidenceStore(dir, repoRoot, filter string) (*srcEvidenceStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("evidence persistence: empty evidence directory")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("evidence persistence: resolve %q: %w", dir, err)
	}
	if info, statErr := os.Stat(absDir); statErr == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("evidence persistence: %s exists and is not a directory", absDir)
		}
		entries, rerr := os.ReadDir(absDir)
		if rerr != nil {
			return nil, fmt.Errorf("evidence persistence: read %s: %w", absDir, rerr)
		}
		if len(entries) > 0 {
			return nil, fmt.Errorf("evidence persistence: refusing reuse of non-empty directory %s", absDir)
		}
		if err := os.Chmod(absDir, 0o700); err != nil {
			return nil, fmt.Errorf("evidence persistence: chmod %s: %w", absDir, err)
		}
	} else if os.IsNotExist(statErr) {
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			return nil, fmt.Errorf("evidence persistence: mkdir %s: %w", absDir, err)
		}
	} else {
		return nil, fmt.Errorf("evidence persistence: stat %s: %w", absDir, statErr)
	}
	return &srcEvidenceStore{
		rootDir:  absDir,
		source:   srcGitHead(repoRoot),
		filter:   filter,
		attempts: map[string]int{},
	}, nil
}

func srcWriteChecked(path string, data []byte) (string, int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	n, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return "", 0, werr
	}
	if cerr != nil {
		return "", 0, cerr
	}
	if n != len(data) {
		return "", 0, fmt.Errorf("short write %s: %d of %d", path, n, len(data))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data)), nil
}

func (s *srcEvidenceStore) allocPhaseDir(entryName, phase string) (int, string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := entryName + "|" + phase
	attempt := s.attempts[key] + 1
	s.attempts[key] = attempt
	rel := filepath.Join("entries", srcSanitize(entryName), srcSanitize(phase), fmt.Sprintf("attempt-%d", attempt))
	abs := filepath.Join(s.rootDir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return 0, "", "", fmt.Errorf("evidence persistence: mkdir %s: %w", rel, err)
	}
	if err := os.Mkdir(abs, 0o700); err != nil {
		return 0, "", "", fmt.Errorf("evidence persistence: refusing overwrite at %s: %w", rel, err)
	}
	return attempt, rel, abs, nil
}

func (s *srcEvidenceStore) persistRunRaw(e entry, phase string, run result) (*srcEntryEvidenceRecord, string, error) {
	attempt, relDir, absDir, err := s.allocPhaseDir(e.Name, phase)
	if err != nil {
		return nil, "", err
	}
	var childRaw []byte
	childMissing := true
	if run.status != "" {
		if b, rerr := os.ReadFile(run.status); rerr == nil {
			childRaw = b
			childMissing = false
		}
	}
	rec := &srcEntryEvidenceRecord{
		EntryID:      e.ID,
		EntryName:    e.Name,
		Phase:        phase,
		Attempt:      attempt,
		Dir:          filepath.ToSlash(relDir),
		LauncherExit: run.code,
		TimedOut:     run.timedOut,
		ChildMissing: childMissing,
	}
	addFile := func(name string, content []byte) error {
		sum, sz, werr := srcWriteChecked(filepath.Join(absDir, name), content)
		if werr != nil {
			return fmt.Errorf("evidence persistence: write %s/%s: %w", relDir, name, werr)
		}
		rec.Artifacts = append(rec.Artifacts, srcArtifactDigest{
			RelPath: filepath.ToSlash(filepath.Join(relDir, name)),
			Size:    sz,
			SHA256:  sum,
		})
		return nil
	}
	if err := addFile("stdout.jsonl", run.stream); err != nil {
		return nil, "", err
	}
	if err := addFile("stderr.txt", run.stderr); err != nil {
		return nil, "", err
	}
	launcherBytes, err := json.MarshalIndent(struct {
		LauncherExit int    `json:"launcher_exit"`
		TimedOut     bool   `json:"timed_out"`
		ChildMissing bool   `json:"child_missing"`
		CapturedAt   string `json:"captured_at"`
	}{
		LauncherExit: run.code,
		TimedOut:     run.timedOut,
		ChildMissing: childMissing,
		CapturedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("evidence persistence: marshal launcher status: %w", err)
	}
	if err := addFile("launcher-status.json", append(launcherBytes, '\n')); err != nil {
		return nil, "", err
	}
	childPayload := childRaw
	if childMissing {
		childPayload = []byte(`{"missing":true}` + "\n")
	}
	if err := addFile("child-status.json", childPayload); err != nil {
		return nil, "", err
	}
	return rec, absDir, nil
}

func (s *srcEvidenceStore) persistJudgment(rec *srcEntryEvidenceRecord, absDir string, judgeErr error) error {
	rec.JudgmentOK = judgeErr == nil
	if judgeErr != nil {
		rec.JudgmentErr = judgeErr.Error()
	}
	jBytes, err := json.MarshalIndent(struct {
		OK            bool   `json:"ok"`
		Error         string `json:"error,omitempty"`
		SkippedReason string `json:"skipped_reason,omitempty"`
		JudgedAt      string `json:"judged_at"`
	}{
		OK:            rec.JudgmentOK,
		Error:         rec.JudgmentErr,
		SkippedReason: rec.SkippedReason,
		JudgedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence persistence: marshal judgment: %w", err)
	}
	sum, sz, err := srcWriteChecked(filepath.Join(absDir, "judgment.json"), append(jBytes, '\n'))
	if err != nil {
		return fmt.Errorf("evidence persistence: write judgment.json: %w", err)
	}
	rec.Artifacts = append(rec.Artifacts, srcArtifactDigest{
		RelPath: filepath.ToSlash(filepath.Join(rec.Dir, "judgment.json")),
		Size:    sz,
		SHA256:  sum,
	})
	s.mu.Lock()
	s.records = append(s.records, *rec)
	s.mu.Unlock()
	return nil
}

func (s *srcEvidenceStore) persistSkippedPhase(e entry, phase, reason string, cause error) error {
	attempt, relDir, absDir, err := s.allocPhaseDir(e.Name, phase)
	if err != nil {
		return err
	}
	rec := &srcEntryEvidenceRecord{
		EntryID:       e.ID,
		EntryName:     e.Name,
		Phase:         phase,
		Attempt:       attempt,
		Dir:           filepath.ToSlash(relDir),
		LauncherExit:  -1,
		ChildMissing:  true,
		SkippedReason: reason,
	}
	return s.persistJudgment(rec, absDir, cause)
}

func (s *srcEvidenceStore) finalize(runErr error) error {
	s.mu.Lock()
	records := append([]srcEntryEvidenceRecord(nil), s.records...)
	s.mu.Unlock()
	slices.SortFunc(records, func(a, b srcEntryEvidenceRecord) int {
		if c := strings.Compare(a.EntryID, b.EntryID); c != 0 {
			return c
		}
		if c := strings.Compare(a.EntryName, b.EntryName); c != 0 {
			return c
		}
		if c := strings.Compare(a.Phase, b.Phase); c != 0 {
			return c
		}
		return a.Attempt - b.Attempt
	})

	idx := srcEvidenceIndex{
		Schema:    "sshgate.srcmut.evidence.v1",
		Runner:    "scripts/srcmut",
		SourceSHA: s.source,
		Filter:    s.filter,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Records:   records,
	}
	idxBytes, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence persistence: marshal index: %w", err)
	}
	idxSum, _, err := srcWriteChecked(filepath.Join(s.rootDir, "evidence-index.json"), append(idxBytes, '\n'))
	if err != nil {
		return fmt.Errorf("evidence persistence: write evidence-index.json: %w", err)
	}
	st := srcFinalStatus{
		Schema:              "sshgate.srcmut.final-status.v1",
		OK:                  runErr == nil,
		EvidenceIndexSHA256: idxSum,
		FinishedAt:          time.Now().UTC().Format(time.RFC3339Nano),
	}
	if runErr != nil {
		st.Error = runErr.Error()
	}
	stBytes, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence persistence: marshal final-status: %w", err)
	}
	if _, _, err := srcWriteChecked(filepath.Join(s.rootDir, "final-status.json"), append(stBytes, '\n')); err != nil {
		return fmt.Errorf("evidence persistence: write final-status.json: %w", err)
	}
	return nil
}
