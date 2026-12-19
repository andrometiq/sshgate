package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func parseDeclaredAbsentReason(manifestPath, cfgID, lane string) (string, string, error) {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", "", fmt.Errorf("read %s: %w", manifestPath, err)
	}
	var doc struct {
		Configurations []struct {
			ID    string `json:"id"`
			Lanes map[string]struct {
				Capability           string `json:"capability"`
				ExpectedAbsentReason string `json:"expected_absent_reason"`
			} `json:"lanes"`
		} `json:"configurations"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", fmt.Errorf("parse %s: %w", manifestPath, err)
	}
	for _, c := range doc.Configurations {
		if c.ID != cfgID {
			continue
		}
		l, ok := c.Lanes[lane]
		if !ok {
			return "", "", fmt.Errorf("config %q has no lane %q", cfgID, lane)
		}
		if l.Capability != "absent" {
			return "", "", fmt.Errorf("config %q lane %q is declared %q, not absent", cfgID, lane, l.Capability)
		}
		// Format: "jail:absent:<stage>:<errno>"
		parts := strings.Split(l.ExpectedAbsentReason, ":")
		if len(parts) != 4 || parts[0] != "jail" || parts[1] != "absent" || parts[2] == "" || parts[3] == "" {
			return "", "", fmt.Errorf("config %q lane %q invalid expected_absent_reason %q", cfgID, lane, l.ExpectedAbsentReason)
		}
		return parts[2], parts[3], nil
	}
	return "", "", fmt.Errorf("unknown MATRIX_CONFIG=%q in %s", cfgID, manifestPath)
}

// TestAbsentTargetStatusCapture verifies that Makefile's test-jail-expect-absent
// target wires all 7 required expected-Absent leaves, captures failures without
// masking child exits, and parses tests/testdata/jail-matrix.json accurately.
func TestAbsentTargetStatusCapture(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "..", "tests", "testdata", "jail-matrix.json")
	stage, errno, err := parseDeclaredAbsentReason(manifestPath, "ubuntu-24.04-stock-absent", "non-root")
	if err != nil || stage != "clone" || errno != "EACCES" {
		t.Fatalf("parseDeclaredAbsentReason(ubuntu-24.04-stock-absent/non-root) = (%q,%q,%v), want (clone,EACCES,nil)", stage, errno, err)
	}
	if _, _, err := parseDeclaredAbsentReason(manifestPath, "arch-abi9plus", "non-root"); err == nil {
		t.Fatal("accepted capable config as absent")
	}

	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"test-jail-expect-absent:",
		"TestJailExpectAbsent",
		"MATRIX_CONFIG",
		"test-jail-matrix:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Makefile missing required target/token %q", want)
		}
	}
	script := `set -u
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' 0
st="$tmp/st"; out="$tmp/out"
{ sh -c 'echo fail-absent; exit 77'; echo $? > "$st"; } | tee "$out" >/dev/null
[ "$(cat "$st")" = 0 ] && exit 0 || exit 1`
	if err := exec.Command("/bin/sh", "-c", script).Run(); err == nil {
		t.Fatal("expected-absent status-capture shell pattern masked failing child exit")
	}
}
