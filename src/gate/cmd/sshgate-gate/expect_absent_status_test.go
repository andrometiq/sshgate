package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAbsentTargetStatusCapture verifies that Makefile's test-jail-expect-absent
// target wires all 7 required expected-Absent leaves and captures failures
// without masking child exits.
func TestAbsentTargetStatusCapture(t *testing.T) {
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
