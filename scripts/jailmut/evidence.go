// Nested runtime-leg evidence retention for Phase 6 P6.0-1 (read-jail-p6-p7-plan.md §4).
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

type artifactDigest struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

type legEvidenceRecord struct {
	Set          string           `json:"set"`
	ABI          string           `json:"abi"`
	Privilege    string           `json:"privilege"`
	Leg          string           `json:"leg"`
	Attempt      int              `json:"attempt"`
	Dir          string           `json:"dir"`
	LauncherExit int              `json:"launcher_exit"`
	ChildExit    int              `json:"child_exit"`
	ChildMissing bool             `json:"child_missing"`
	CaptureError string           `json:"capture_error,omitempty"`
	JudgmentOK   bool             `json:"judgment_ok"`
	JudgmentErr  string           `json:"judgment_err,omitempty"`
	Artifacts    []artifactDigest `json:"artifacts"`
}

type evidenceIndex struct {
	Schema     string              `json:"schema"`
	Runner     string              `json:"runner"`
	SourceSHA  string              `json:"source_sha"`
	Root       bool                `json:"root"`
	CI         bool                `json:"ci"`
	Mutate     string              `json:"mutate,omitempty"`
	CreatedAt  string              `json:"created_at"`
	Records    []legEvidenceRecord `json:"records"`
}

type finalStatus struct {
	Schema              string `json:"schema"`
	OK                  bool   `json:"ok"`
	Error               string `json:"error,omitempty"`
	EvidenceIndexSHA256 string `json:"evidence_index_sha256"`
	FinishedAt          string `json:"finished_at"`
}

type evidenceStore struct {
	mu       sync.Mutex
	rootDir  string
	source   string
	rootLane bool
	ci       bool
	mutate   string
	attempts map[string]int
	records  []legEvidenceRecord
}

var safePathChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func sanitizeSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unnamed"
	}
	s = safePathChars.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._")
	if s == "" {
		return "unnamed"
	}
	return s
}

func currentSourceSHA() string {
	out, err := exec.Command("git", "-c", "safe.directory=*", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// newEvidenceStore initializes a fresh invocation evidence directory at dir and
// refuses reuse if dir already exists and is non-empty.
func newEvidenceStore(dir string, rootLane, ci bool, mutate string) (*evidenceStore, error) {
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
	return &evidenceStore{
		rootDir:  absDir,
		source:   currentSourceSHA(),
		rootLane: rootLane,
		ci:       ci,
		mutate:   mutate,
		attempts: map[string]int{},
	}, nil
}

func writeFileChecked(path string, data []byte) (string, int64, error) {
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
		return "", 0, ioErrShortWrite(path, n, len(data))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data)), nil
}

func ioErrShortWrite(path string, wrote, want int) error {
	return fmt.Errorf("short write %s: wrote %d of %d", path, wrote, want)
}

func (s *evidenceStore) allocAttemptDir(setName, abi, priv, legName string) (int, string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := setName + "|" + abi + "|" + priv + "|" + legName
	attempt := s.attempts[key] + 1
	s.attempts[key] = attempt
	rel := filepath.Join("legs", sanitizeSegment(setName), sanitizeSegment(abi), sanitizeSegment(priv), sanitizeSegment(legName), fmt.Sprintf("attempt-%d", attempt))
	abs := filepath.Join(s.rootDir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return 0, "", "", fmt.Errorf("evidence persistence: mkdir parent for %s: %w", rel, err)
	}
	if err := os.Mkdir(abs, 0o700); err != nil {
		return 0, "", "", fmt.Errorf("evidence persistence: refusing attempt overwrite at %s: %w", rel, err)
	}
	return attempt, rel, abs, nil
}

type rawLegCapture struct {
	Set          string
	ABI          string
	Privilege    string
	Leg          string
	Args         []string
	Stdout       []byte
	Stderr       []byte
	LauncherExit int
	ChildRaw     []byte
	ChildExit    int
	ChildMissing bool
	CaptureError string
}

// persistRaw persists raw JSON stdout, stderr, launcher/child statuses, and
// capture metadata BEFORE judgment runs.
func (s *evidenceStore) persistRaw(c rawLegCapture) (*legEvidenceRecord, string, error) {
	attempt, relDir, absDir, err := s.allocAttemptDir(c.Set, c.ABI, c.Privilege, c.Leg)
	if err != nil {
		return nil, "", err
	}
	rec := &legEvidenceRecord{
		Set:          c.Set,
		ABI:          c.ABI,
		Privilege:    c.Privilege,
		Leg:          c.Leg,
		Attempt:      attempt,
		Dir:          filepath.ToSlash(relDir),
		LauncherExit: c.LauncherExit,
		ChildExit:    c.ChildExit,
		ChildMissing: c.ChildMissing,
		CaptureError: c.CaptureError,
	}
	addFile := func(name string, content []byte) error {
		sum, sz, werr := writeFileChecked(filepath.Join(absDir, name), content)
		if werr != nil {
			return fmt.Errorf("evidence persistence: write %s/%s: %w", relDir, name, werr)
		}
		rec.Artifacts = append(rec.Artifacts, artifactDigest{
			RelPath: filepath.ToSlash(filepath.Join(relDir, name)),
			Size:    sz,
			SHA256:  sum,
		})
		return nil
	}
	if err := addFile("stdout.jsonl", c.Stdout); err != nil {
		return nil, "", err
	}
	if err := addFile("stderr.txt", c.Stderr); err != nil {
		return nil, "", err
	}
	if err := addFile("launcher-status.txt", []byte(fmt.Sprintf("%d\n", c.LauncherExit))); err != nil {
		return nil, "", err
	}
	childPayload := c.ChildRaw
	if c.ChildMissing {
		childPayload = []byte("missing\n")
	}
	if err := addFile("child-status.txt", childPayload); err != nil {
		return nil, "", err
	}
	metaBytes, err := json.MarshalIndent(struct {
		Set          string   `json:"set"`
		ABI          string   `json:"abi"`
		Privilege    string   `json:"privilege"`
		Leg          string   `json:"leg"`
		Attempt      int      `json:"attempt"`
		Args         []string `json:"args"`
		LauncherExit int      `json:"launcher_exit"`
		ChildExit    int      `json:"child_exit"`
		ChildMissing bool     `json:"child_missing"`
		CaptureError string   `json:"capture_error,omitempty"`
		CapturedAt   string   `json:"captured_at"`
	}{
		Set: c.Set, ABI: c.ABI, Privilege: c.Privilege, Leg: c.Leg,
		Attempt: attempt, Args: c.Args, LauncherExit: c.LauncherExit,
		ChildExit: c.ChildExit, ChildMissing: c.ChildMissing,
		CaptureError: c.CaptureError, CapturedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("evidence persistence: marshal meta: %w", err)
	}
	if err := addFile("meta.json", append(metaBytes, '\n')); err != nil {
		return nil, "", err
	}
	return rec, absDir, nil
}

func (s *evidenceStore) persistJudgment(rec *legEvidenceRecord, absDir string, judgeErr error) error {
	rec.JudgmentOK = judgeErr == nil
	if judgeErr != nil {
		rec.JudgmentErr = judgeErr.Error()
	}
	jBytes, err := json.MarshalIndent(struct {
		OK        bool   `json:"ok"`
		Error     string `json:"error,omitempty"`
		JudgedAt  string `json:"judged_at"`
	}{
		OK:       rec.JudgmentOK,
		Error:    rec.JudgmentErr,
		JudgedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence persistence: marshal judgment: %w", err)
	}
	sum, sz, err := writeFileChecked(filepath.Join(absDir, "judgment.json"), append(jBytes, '\n'))
	if err != nil {
		return fmt.Errorf("evidence persistence: write judgment.json: %w", err)
	}
	rec.Artifacts = append(rec.Artifacts, artifactDigest{
		RelPath: filepath.ToSlash(filepath.Join(rec.Dir, "judgment.json")),
		Size:    sz,
		SHA256:  sum,
	})
	s.mu.Lock()
	s.records = append(s.records, *rec)
	s.mu.Unlock()
	return nil
}

// finalize writes evidence-index.json and final-status.json (in that order).
// Any write/hash error returns non-nil so persistence failure always fails acceptance.
func (s *evidenceStore) finalize(runErr error) error {
	s.mu.Lock()
	records := append([]legEvidenceRecord(nil), s.records...)
	s.mu.Unlock()
	slices.SortFunc(records, func(a, b legEvidenceRecord) int {
		if c := strings.Compare(a.Set, b.Set); c != 0 {
			return c
		}
		if c := strings.Compare(a.ABI, b.ABI); c != 0 {
			return c
		}
		if c := strings.Compare(a.Privilege, b.Privilege); c != 0 {
			return c
		}
		if c := strings.Compare(a.Leg, b.Leg); c != 0 {
			return c
		}
		return a.Attempt - b.Attempt
	})

	idx := evidenceIndex{
		Schema:    "sshgate.jailmut.evidence.v1",
		Runner:    "scripts/jailmut",
		SourceSHA: s.source,
		Root:      s.rootLane,
		CI:        s.ci,
		Mutate:    s.mutate,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Records:   records,
	}
	idxBytes, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("evidence persistence: marshal index: %w", err)
	}
	idxSum, _, err := writeFileChecked(filepath.Join(s.rootDir, "evidence-index.json"), append(idxBytes, '\n'))
	if err != nil {
		return fmt.Errorf("evidence persistence: write evidence-index.json: %w", err)
	}

	st := finalStatus{
		Schema:              "sshgate.jailmut.final-status.v1",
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
	if _, _, err := writeFileChecked(filepath.Join(s.rootDir, "final-status.json"), append(stBytes, '\n')); err != nil {
		return fmt.Errorf("evidence persistence: write final-status.json: %w", err)
	}
	return nil
}
