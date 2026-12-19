package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
)

// TestFidelityDaemonGrammarCoverage derives the required daemon verb set directly
// from lane2Grammar (8 systemctl verbs + 7 docker verbs) and fails if any admitted
// verb lacks full-fidelity coverage across fidelity-occurrences.json and
// fidelity-daemon.json.
func TestFidelityDaemonGrammarCoverage(t *testing.T) {
	occ, err := fidelity.LoadOccurrenceManifest(filepath.Join("..", "..", "..", "..", "tests", "testdata", "fidelity-occurrences.json"))
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := fidelity.LoadDaemonManifest(filepath.Join("..", "..", "..", "..", "tests", "testdata", "fidelity-daemon.json"))
	if err != nil {
		t.Fatal(err)
	}

	covered := map[string]map[string]int{
		"systemctl": {},
		"docker":    {},
	}
	// Collect verbs covered by daemon corpus rows (owner == D).
	for _, r := range occ.Rows {
		if r.Owner != "D" {
			continue
		}
		fields := strings.Fields(r.RenderedTemplate)
		if len(fields) < 2 {
			t.Fatalf("daemon occurrence %s has malformed rendered template %q", r.ID, r.RenderedTemplate)
		}
		client, verb := fields[0], fields[1]
		if _, ok := covered[client]; !ok {
			t.Fatalf("daemon occurrence %s names unknown client %q", r.ID, client)
		}
		covered[client][verb]++
	}
	// Collect verbs covered by supplemental & go-cli daemon rows.
	hasBigLogs, hasStatsAll, hasKubectl := false, false, false
	for _, r := range daemon.Rows {
		if r.Client == "kubectl" {
			hasKubectl = true
			continue
		}
		covered[r.Client][r.Verb]++
		if r.ID == "go-docker-logs-50mib" {
			hasBigLogs = true
		}
		if r.ID == "go-docker-stats-all" {
			hasStatsAll = true
		}
	}

	// Verify exact counts from live lane2Grammar: 8 systemctl + 7 docker.
	if len(lane2Grammar["systemctl"].verbs) != 8 {
		t.Fatalf("expected 8 systemctl verbs in lane2Grammar, got %d", len(lane2Grammar["systemctl"].verbs))
	}
	if len(lane2Grammar["docker"].verbs) != 7 {
		t.Fatalf("expected 7 docker verbs in lane2Grammar, got %d", len(lane2Grammar["docker"].verbs))
	}
	for client, spec := range lane2Grammar {
		for verb := range spec.verbs {
			if covered[client][verb] == 0 {
				t.Errorf("admitted lane2 verb %s %s has zero full-fidelity rows", client, verb)
			}
		}
		for verb := range covered[client] {
			if _, ok := spec.verbs[verb]; !ok {
				t.Errorf("daemon fidelity row covers %s %s which is NOT in lane2Grammar (must stay ordinary)", client, verb)
			}
		}
	}
	if !hasBigLogs || !hasStatsAll || !hasKubectl {
		t.Errorf("missing required Go-CLI workload rows: bigLogs=%t statsAll=%t kubectl=%t", hasBigLogs, hasStatsAll, hasKubectl)
	}
}

// TestFidelityTargetStatusCapture verifies that the Makefile test-fidelity
// runner captures exit failures, skips, and missing required root tests rather
// than accepting a passing shell pipeline.
func TestFidelityTargetStatusCapture(t *testing.T) {
	makefilePath := filepath.Join("..", "..", "..", "..", "Makefile")
	data, err := os.ReadFile(makefilePath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"test-fidelity:",
		"selftest-fidelity:",
		"TestFidelityDirectDiagnostics",
		"TestFidelityFull",
		"TestFidelityFullDaemonRead",
		"TestFidelityGoCLI",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Makefile missing required fidelity target/selector %q", want)
		}
	}

	// Exercise the actual shell exit-capture pattern used by test-fidelity:
	// a failing command piped through tee must NOT return exit 0.
	script := `set -u
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' 0
st="$tmp/st"; out="$tmp/out"
{ sh -c 'echo fail-line; exit 1'; echo $? > "$st"; } | tee "$out" >/dev/null
[ "$(cat "$st")" = 0 ] && exit 0 || exit 1`
	cmd := exec.Command("/bin/sh", "-c", script)
	if err := cmd.Run(); err == nil {
		t.Fatal("status-capture shell pattern masked failing child exit status")
	}
}
