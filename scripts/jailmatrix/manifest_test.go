package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMatrixManifest(t *testing.T) {
	root := repoRoot(t)
	m, err := loadMatrixManifest(filepath.Join(root, "tests/testdata/jail-matrix.json"))
	if err != nil {
		t.Fatalf("loadMatrixManifest: %v", err)
	}
	// Mutating a required configuration or removing a union host must fail.
	bad := m
	bad.Configurations = append([]MatrixConfigSpec(nil), m.Configurations[:len(m.Configurations)-1]...)
	if err := validateMatrixManifest(bad); err == nil {
		t.Fatal("accepted matrix manifest missing arch-abi9plus")
	}
	badAbsent := m
	badAbsent.Configurations = append([]MatrixConfigSpec(nil), m.Configurations...)
	badAbsent.Configurations[1].Lanes = map[string]LaneExpectation{
		"non-root": {Capability: "absent", ExpectedAbsentReason: ""},
		"root":     {Capability: "capable"},
	}
	if err := validateMatrixManifest(badAbsent); err == nil {
		t.Fatal("accepted absent lane without jail:absent:* reason")
	}
}

func TestP60ProbeManifest(t *testing.T) {
	root := repoRoot(t)
	pm, err := loadProbeManifest(filepath.Join(root, "tests/testdata/p60-probes.json"))
	if err != nil {
		t.Fatalf("loadProbeManifest: %v", err)
	}
	if len(pm.Probes) != 4 {
		t.Fatalf("probes=%d; want 4", len(pm.Probes))
	}
	bad := pm
	bad.Probes = pm.Probes[:3]
	if err := validateProbeManifest(bad); err == nil {
		t.Fatal("accepted probe manifest missing p60-socket-core")
	}
}

func TestReadSafeReviewInventory(t *testing.T) {
	root := repoRoot(t)
	codeList, err := parseReadSafeFstypesFromSource(filepath.Join(root, "src/gate/confine/fstypes_linux.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(codeList) != 23 {
		t.Fatalf("readSafeFstypes count=%d; want 23", len(codeList))
	}
	var inv ReadSafeInventory
	if err := decodeStrictJSON(filepath.Join(root, "tests/testdata/readsafe-review-inventory.json"), &inv); err != nil {
		t.Fatal(err)
	}
	if err := ValidateReadSafeInventory(inv, codeList); err != nil {
		t.Fatalf("ValidateReadSafeInventory: %v", err)
	}
	// Missing an fstype or marking a code-present fstype removed must fail.
	bad := inv
	bad.Rows = inv.Rows[:len(inv.Rows)-1]
	if err := ValidateReadSafeInventory(bad, codeList); err == nil {
		t.Fatal("accepted inventory missing an fstype")
	}
	badRemoved := inv
	badRemoved.Rows = append([]ReadSafeRow(nil), inv.Rows...)
	badRemoved.Rows[0].Disposition = "removed"
	if err := ValidateReadSafeInventory(badRemoved, codeList); err == nil {
		t.Fatal("accepted code-present fstype marked removed")
	}
}

func TestMatrixRequiredSelectors(t *testing.T) {
	root := repoRoot(t)
	m, err := loadMatrixManifest(filepath.Join(root, "tests/testdata/jail-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Verify every frozen selector declared in jail-matrix.json actually exists
	// as a Test* declaration in its declared package (prevents silent drift).
	for _, sel := range m.RequiredFrozenSelectors {
		pkgDir := filepath.Join(root, filepath.FromSlash(sel.Package))
		entries, err := os.ReadDir(pkgDir)
		if err != nil {
			t.Fatalf("read frozen selector package %s: %v", sel.Package, err)
		}
		var combined strings.Builder
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), "_test.go") {
				b, rerr := os.ReadFile(filepath.Join(pkgDir, e.Name()))
				if rerr != nil {
					t.Fatal(rerr)
				}
				combined.Write(b)
				combined.WriteByte('\n')
			}
		}
		src := combined.String()
		for _, testName := range sel.Tests {
			if !strings.Contains(src, "func "+testName+"(") {
				t.Fatalf("frozen selector %s:%s not found in %s", sel.Package, testName, pkgDir)
			}
		}
	}
}

func TestMatrixPathFilterCoverage(t *testing.T) {
	root := repoRoot(t)
	m, err := loadMatrixManifest(filepath.Join(root, "tests/testdata/jail-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	// 1. Cross-check actual transitive local imports of ./src/gate/cmd/sshgate-gate
	//    via `go list -deps` so no gate dependency can silently skip CI!
	depsCmd := exec.Command("go", "list", "-deps", "./src/gate/cmd/sshgate-gate")
	depsCmd.Dir = root
	depsOut, err := depsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, depsOut)
	}
	const modPrefix = "github.com/karthikeyan5/sshgate/"
	coveredBy := func(filters []string, relPkg string) bool {
		for _, f := range filters {
			f = strings.Trim(strings.TrimSpace(f), `'"`)
			if f == relPkg {
				return true
			}
			if prefix, ok := strings.CutSuffix(f, "/**"); ok {
				if relPkg == prefix || strings.HasPrefix(relPkg, prefix+"/") {
					return true
				}
			}
		}
		return false
	}

	// 2. Parse .github/workflows/jail.yml push & pull_request path filters.
	ymlBytes, err := os.ReadFile(filepath.Join(root, ".github/workflows/jail.yml"))
	if err != nil {
		t.Fatalf("read jail.yml: %v", err)
	}
	sectionFilters := map[string][]string{"push": nil, "pull_request": nil}
	curEvent := ""
	inPaths := false
	for _, raw := range strings.Split(string(ymlBytes), "\n") {
		trim := strings.TrimSpace(raw)
		if raw == "  push:" {
			curEvent, inPaths = "push", false
			continue
		}
		if raw == "  pull_request:" {
			curEvent, inPaths = "pull_request", false
			continue
		}
		if curEvent != "" && !strings.HasPrefix(raw, "  ") && trim != "" && !strings.HasPrefix(trim, "#") {
			curEvent, inPaths = "", false
			continue
		}
		if curEvent != "" && trim == "paths:" {
			inPaths = true
			continue
		}
		if curEvent != "" && inPaths && strings.HasPrefix(trim, "- ") {
			p := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trim, "- ")), `'"`)
			sectionFilters[curEvent] = append(sectionFilters[curEvent], p)
		}
	}
	for _, ev := range []string{"push", "pull_request"} {
		if len(sectionFilters[ev]) == 0 {
			t.Fatalf(".github/workflows/jail.yml missing paths under %s", ev)
		}
		// Every required_ci_path_filters entry in jail-matrix.json must be in jail.yml!
		have := map[string]bool{}
		for _, f := range sectionFilters[ev] {
			have[f] = true
		}
		for _, req := range m.RequiredCIPathFilters {
			if !have[req] {
				t.Errorf(".github/workflows/jail.yml %s.paths missing required filter %q", ev, req)
			}
		}
		// Every transitive local package imported by sshgate-gate must be covered!
		for _, dep := range strings.Split(strings.TrimSpace(string(depsOut)), "\n") {
			if !strings.HasPrefix(dep, modPrefix) {
				continue
			}
			rel := strings.TrimPrefix(dep, modPrefix)
			if !coveredBy(m.RequiredCIPathFilters, rel) {
				t.Errorf("jail-matrix.json required_ci_path_filters does not cover gate dependency %q", rel)
			}
			if !coveredBy(sectionFilters[ev], rel) {
				t.Errorf(".github/workflows/jail.yml %s.paths does not cover gate dependency %q", ev, rel)
			}
		}
	}
}
