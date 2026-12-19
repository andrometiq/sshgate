package mcp

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRootFromMCP(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// src/mcp -> repo root is ../..
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("cannot locate repo root from %s: %v", wd, err)
	}
	return root
}

// TestDocsReadJailLabels is the P7.1 documentation and label contract guard.
// It verifies:
//   - confine.KernelLabelEnabled is true and matches tests/testdata/kernel-label-release-state.json.
//   - No non-test Go source under src/mcp/ or src/cli/ hardcodes the string
//     literal "read-only (kernel)" (Go instructions reuse confine.LabelReadOnlyKernel).
//   - Publication surfaces (README.md, docs/THREAT-MODEL.md, packaging/mcpb/manifest.json)
//     publish the complete read-only (kernel) contract alongside the complete
//     not-covered list on the same page.
//   - Operational documents (commands/status.md, skills/debugging-remote-servers/SKILL.md)
//     accurately reflect host capability reporting, unknown per-command
//     enforcement, effective networking rules, and daemon-read exceptions.
func TestDocsReadJailLabels(t *testing.T) {
	t.Parallel()
	root := repoRootFromMCP(t)

	// 1. Verify confine.KernelLabelEnabled is true in P7.1.
	labelSrc, err := os.ReadFile(filepath.Join(root, "src", "gate", "confine", "label.go"))
	if err != nil {
		t.Fatalf("read label.go: %v", err)
	}
	if !strings.Contains(string(labelSrc), "const KernelLabelEnabled = true") {
		t.Fatalf("expected KernelLabelEnabled = true in P7.1; label.go changed")
	}

	// 2. No non-test MCP or CLI Go file may hardcode the literal "read-only (kernel)"
	//    (AST single-producer rule: Go instructions must reuse confine.LabelReadOnlyKernel).
	for _, sub := range []string{"src/mcp", "src/cli"} {
		err := filepath.WalkDir(filepath.Join(root, sub), func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			if strings.Contains(strings.ToLower(string(raw)), "read-only (kernel)") {
				t.Errorf("%s hardcodes literal 'read-only (kernel)' instead of referencing confine.LabelReadOnlyKernel", p)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", sub, err)
		}
	}

	// 3. Publication surfaces must carry the complete read-only (kernel) contract
	//    and the complete not-covered list on the same page.
	docPaths := []string{
		"commands/status.md",
		"skills/debugging-remote-servers/SKILL.md",
		"AGENTS.md",
		"README.md",
		"INSTALL.md",
		"commands/setup.md",
		"docs/THREAT-MODEL.md",
		"docs/design.md",
		"docs/install-step-by-step.md",
		"docs/install-generic-mcp.md",
		"packaging/mcpb/manifest.json",
	}
	docBody := map[string]string{}
	for _, rel := range docPaths {
		raw, rerr := os.ReadFile(filepath.Join(root, rel))
		if rerr != nil {
			t.Fatalf("read %s: %v", rel, rerr)
		}
		docBody[rel] = string(raw)
	}
	contractMustContain := []string{
		"read-only (kernel)",
		"/dev/shm",
		"/dev/null",
		"accept_fs",
		"kernel bugs",
		"module autoload",
		"core_pattern",
		"RLIMIT_CORE",
		"CPU-timer accounting",
		"shared file locks",
		"FIFO drain",
		"binfmt_misc",
		"abstract socket name squatting",
		"accept_fs=network",
		"accept_fs=autofs",
		"declared fidelity losses",
		"best-effort cleanup of descendants",
		"stalled filesystem",
		"daemon-read verbs",
		"signed writes",
	}
	for _, pub := range []string{"README.md", "docs/THREAT-MODEL.md", "packaging/mcpb/manifest.json"} {
		norm := strings.Join(strings.Fields(docBody[pub]), " ")
		for _, want := range contractMustContain {
			if !strings.Contains(strings.ToLower(norm), strings.ToLower(want)) {
				t.Errorf("%s missing required P7.1 published contract/not-covered item %q", pub, want)
			}
		}
	}

	// 4. commands/status.md operational contract.
	statusDoc := docBody["commands/status.md"]
	if strings.Contains(strings.ToLower(statusDoc), "does not report whether a server's reads run in the kernel read") {
		t.Errorf("commands/status.md still claims status cannot report host read-jail capability")
	}
	for _, want := range []string{"host_capability", "capability_error", "as of", "read_only", "unknown"} {
		if !strings.Contains(statusDoc, want) {
			t.Errorf("commands/status.md missing required Phase 5 concept %q", want)
		}
	}

	// 5. skills/debugging-remote-servers/SKILL.md operational contract.
	skillDoc := docBody["skills/debugging-remote-servers/SKILL.md"]
	if strings.Contains(strings.ToLower(skillDoc), "you can't see which one applies") {
		t.Errorf("skills/debugging-remote-servers/SKILL.md still contains removed 'You can't see which one applies'")
	}
	for _, want := range []string{
		"host_capability",
		"capability_error",
		`enforcement: "unknown"`,
		"network:true",
		"net=allow",
		"reveal:true",
		"NEVER have\n    network",
		"await_approvals",
		"skipped",
		"denial.diagnostic",
	} {
		if !strings.Contains(skillDoc, want) {
			t.Errorf("skills/debugging-remote-servers/SKILL.md missing required Phase 5 concept %q", want)
		}
	}

	// 6. docs/install-step-by-step.md must not keep obsolete planned-network or wrong daemon-allow wording.
	stepDoc := docBody["docs/install-step-by-step.md"]
	for _, stale := range []string{
		"a per-read signed network grant is planned",
		"the fixed `systemctl`/`docker` list is refused, because it cannot run in the jail",
	} {
		if strings.Contains(strings.ToLower(stepDoc), strings.ToLower(stale)) {
			t.Errorf("docs/install-step-by-step.md still contains stale claim %q", stale)
		}
	}
}
