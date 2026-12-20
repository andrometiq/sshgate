package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/gate/confine/jailmut/harness"
)

func fixtureLeg() harness.Leg {
	return harness.Leg{Name: "L-RED", Package: "./testdata/fixture", Names: map[string]string{"native": "TestFixture/native/L-RED", "abi1": "TestFixture/abi1/L-RED"}, Markers: []string{"MUTATION-EFFECT write"}}
}

func TestHarnessFixtures(t *testing.T) {
	for _, mode := range []string{"red", "marker-plain-failure", "marker-unfinalized", "wrong-markers", "marker-setup", "marker-unexpected", "panic", "timeout", "setup", "pass", "missing", "extra", "sibling", "ancestor", "skip", "build"} {
		t.Run(mode, func(t *testing.T) {
			path := "./testdata/fixture"
			if mode == "build" {
				path = "./testdata/buildfail"
			}
			timeout := "10s"
			if mode == "timeout" {
				timeout = "100ms"
			}
			command := exec.Command("go", "test", "-count=1", "-json", "-timeout", timeout, "-run", "^TestFixture$/^native$", path)
			command.Env = append(os.Environ(), "JAILMUT_FIXTURE="+mode)
			var stdout, stderr bytes.Buffer
			command.Stdout = &stdout
			command.Stderr = &stderr
			status := 0
			if err := command.Run(); err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					status = exit.ExitCode()
				} else {
					t.Fatal(err)
				}
			}
			err := harness.Judge(&stdout, stderr.String(), status, []harness.Leg{fixtureLeg()}, "native")
			if mode == "red" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatalf("accepted %s infrastructure/undetected mutation", mode)
			}
			if (mode == "marker-setup" || mode == "marker-unexpected") && !strings.Contains(err.Error(), "infrastructure") {
				t.Fatalf("wrong marker-plus-infrastructure diagnostic: %v", err)
			}
			if mode == "pass" && !strings.Contains(err.Error(), "mutation not detected") {
				t.Fatalf("wrong diagnostic: %v", err)
			}
		})
	}
}

func TestHarnessInvalidStreams(t *testing.T) {
	for _, stream := range []string{"not json\n", `{"Action":"fail","Package":"fixture"}` + "\n", ""} {
		if err := harness.Judge(strings.NewReader(stream), "", 1, []harness.Leg{fixtureLeg()}, "native"); err == nil {
			t.Fatal("accepted invalid/missing test events")
		}
	}
	if err := harness.Judge(strings.NewReader(""), "", -1, nil, "native"); err == nil {
		t.Fatal("accepted signal")
	}
}

func TestHarnessLaneUnion(t *testing.T) {
	leg := fixtureLeg()
	leg.Root = true
	leg.CIOnly = true
	set := harness.MutationSet{IDs: []string{"P-FIXTURE"}, Legs: []harness.Leg{leg}}
	registry := []harness.Protection{{ID: "P-FIXTURE", Site: "fixture", Class: "single", MutationSets: []harness.MutationSet{set}}}
	legs, omitted := harness.Select(set, false, true)
	if len(legs) != 0 || len(omitted) != 1 || !strings.Contains(omitted[0], "MUTATE-OMITTED(root)") {
		t.Fatal("wrong non-root CI omission")
	}
	legs, omitted = harness.Select(set, true, false)
	if len(legs) != 0 || len(omitted) != 1 || !strings.Contains(omitted[0], "MUTATE-OMITTED(ci-only)") {
		t.Fatal("ciOnly red must be NOT-RUN off CI")
	}
	legs, omitted = harness.Select(set, true, true)
	if len(legs) != 1 || len(omitted) != 0 {
		t.Fatal("root CI omitted leg")
	}
	nonroot := harness.Report{CI: true}
	root := harness.Report{CI: true, Root: true}
	for _, abi := range []string{"native", "abi1"} {
		root.Outcomes = append(root.Outcomes, harness.Outcome{Set: set.Name(), ABI: abi, Leg: leg.Name, Red: true})
	}
	if err := harness.CheckUnion(registry, []harness.Report{nonroot, root}); err != nil {
		t.Fatal(err)
	}
	if err := harness.CheckUnion(registry, []harness.Report{nonroot}); err == nil {
		t.Fatal("accepted missing root run")
	}
	missing := root
	missing.Outcomes = nil
	if err := harness.CheckUnion(registry, []harness.Report{nonroot, missing}); err == nil {
		t.Fatal("accepted missing root coverage")
	}
	registry[0].MutationSets[0].Legs[0].Root = false
	if err := harness.CheckUnion(registry, []harness.Report{nonroot, root}); err == nil {
		t.Fatal("accepted ciOnly omission in non-root CI")
	}
}

// TestHarnessNonRootLaneUnion: a non-root-only leg is omitted in the root lane
// and must be red in the non-root lane.
func TestHarnessNonRootLaneUnion(t *testing.T) {
	leg := fixtureLeg()
	leg.NonRoot = true
	set := harness.MutationSet{IDs: []string{"P-FIXTURE"}, Legs: []harness.Leg{leg}}
	registry := []harness.Protection{{ID: "P-FIXTURE", Site: "fixture", Class: "single", MutationSets: []harness.MutationSet{set}}}
	if err := harness.Validate(registry); err != nil {
		t.Fatal(err)
	}
	legs, omitted := harness.Select(set, true, true)
	if len(legs) != 0 || len(omitted) != 1 || !strings.Contains(omitted[0], "MUTATE-OMITTED(non-root)") {
		t.Fatal("wrong root CI omission")
	}
	if legs, omitted = harness.Select(set, false, true); len(legs) != 1 || len(omitted) != 0 {
		t.Fatal("non-root CI omitted leg")
	}
	nonroot := harness.Report{CI: true}
	root := harness.Report{CI: true, Root: true}
	for _, abi := range []string{"native", "abi1"} {
		nonroot.Outcomes = append(nonroot.Outcomes, harness.Outcome{Set: set.Name(), ABI: abi, Leg: leg.Name, Red: true})
	}
	if err := harness.CheckUnion(registry, []harness.Report{nonroot, root}); err != nil {
		t.Fatal(err)
	}
	if err := harness.CheckUnion(registry, []harness.Report{{CI: true}, root}); err == nil {
		t.Fatal("accepted missing non-root coverage")
	}
	root.Outcomes = nonroot.Outcomes
	if err := harness.CheckUnion(registry, []harness.Report{nonroot, root}); err == nil {
		t.Fatal("accepted a non-root-only leg run as root")
	}
	registry[0].MutationSets[0].Legs[0].Root = true
	if err := harness.Validate(registry); err == nil {
		t.Fatal("accepted a leg that is both root-only and non-root-only")
	}
}

func TestHarnessLaneExecution(t *testing.T) {
	leg := fixtureLeg()
	leg.CIOnly = true
	set := harness.MutationSet{IDs: []string{"P-FIXTURE"}, Legs: []harness.Leg{leg}}
	var output bytes.Buffer
	report := harness.Report{}
	if err := runSet(set, &report, &output); err != nil {
		t.Fatal(err)
	}
	if strings.Count(output.String(), "NOT-RUN:") != 2 || !strings.Contains(output.String(), "MUTATE-OMITTED(ci-only)") || len(report.Outcomes) != 0 {
		t.Fatalf("off-CI report: %s %+v", &output, report)
	}
	output.Reset()
	report.CI = true
	if err := runSet(set, &report, &output); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "NOT-RUN") || len(report.Outcomes) != 2 {
		t.Fatalf("CI omitted leg: %s %+v", &output, report)
	}
}

func TestHarnessMutationSelection(t *testing.T) {
	interaction := harness.MutationSet{IDs: []string{"P-A", "P-B"}}
	registry := []harness.Protection{
		{ID: "P-A", MutationSets: []harness.MutationSet{{IDs: []string{"P-A"}}, interaction}},
		{ID: "P-B", MutationSets: []harness.MutationSet{{IDs: []string{"P-B"}}, interaction}},
	}
	sets, err := selectMutationSets(registry, "P-B")
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 || sets[0].Name() != "P-A,P-B" || sets[1].Name() != "P-B" {
		t.Fatalf("selection omitted interaction or duplicated set: %+v", sets)
	}
	sets, err = selectMutationSets(registry, "")
	if err != nil || len(sets) != 3 {
		t.Fatalf("full selection: %+v %v", sets, err)
	}
	if _, err := selectMutationSets(registry, "P-B,P-UNKNOWN"); err == nil {
		t.Fatal("accepted unknown MUTATE ID")
	}
}

func TestBaselineRequiresCapturedStatus(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	if _, err := baselineStatus(path); err == nil {
		t.Fatal("accepted absent producer status")
	}
	for _, value := range []string{"", "pass", "0 1"} {
		if err := os.WriteFile(path+".status", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := baselineStatus(path); err == nil {
			t.Fatalf("accepted malformed status %q", value)
		}
	}
	if err := os.WriteFile(path+".status", []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if status, err := baselineStatus(path); err != nil || status != 0 {
		t.Fatalf("captured zero status: %d %v", status, err)
	}
}

func TestRenderJSONPreservesChildFramesAsOutput(t *testing.T) {
	var stream bytes.Buffer
	encoder := json.NewEncoder(&stream)
	output := "=== RUN   TestNested\n--- PASS: TestNested (0.00s)\nPASS\n"
	if err := encoder.Encode(harness.Event{Action: "output", Package: "parent", Test: "TestParent", Output: output}); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Encode(harness.Event{Action: "pass", Package: "parent", Test: "TestParent"}); err != nil {
		t.Fatal(err)
	}
	var rendered bytes.Buffer
	if err := renderJSON(&stream, &rendered); err != nil {
		t.Fatal(err)
	}
	if rendered.String() != output {
		t.Fatalf("render altered nested frames: %q", rendered.String())
	}
	if err := renderJSON(strings.NewReader("not json\n"), &rendered); err == nil {
		t.Fatal("accepted corrupt producer stream")
	}
	if err := renderJSON(strings.NewReader(`{"Action":"output","Output":"text"}`), rejectOutput{}); err == nil {
		t.Fatal("ignored renderer write failure")
	}
}

type rejectOutput struct{}

func (rejectOutput) Write([]byte) (int, error) { return 0, fmt.Errorf("fixture writer closed") }

func verifyDigestMatchesDisk(t *testing.T, rootDir string, d artifactDigest) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(d.RelPath)))
	if err != nil {
		t.Fatalf("read retained artifact %s: %v", d.RelPath, err)
	}
	if int64(len(b)) != d.Size {
		t.Fatalf("artifact %s size=%d want %d", d.RelPath, len(b), d.Size)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != d.SHA256 {
		t.Fatalf("artifact %s sha256 mismatch", d.RelPath)
	}
	return b
}

func makeFixtureJSONStream(leg harness.Leg, abi, mode string) []byte {
	testName := leg.Names[abi]
	switch mode {
	case "red":
		return []byte(
			`{"Action":"run","Package":"` + leg.Package + `","Test":"` + testName + `"}` + "\n" +
				`{"Action":"output","Package":"` + leg.Package + `","Test":"` + testName + `","Output":"MUTATION-EFFECT write\nPROOF-COMPLETE ` + leg.Name + ` ` + abi + ` markers=EFFECT:write\n"}` + "\n" +
				`{"Action":"pass","Package":"` + leg.Package + `","Test":"` + testName + `"}` + "\n" +
				`{"Action":"pass","Package":"` + leg.Package + `"}` + "\n",
		)
	case "pass":
		return []byte(
			`{"Action":"run","Package":"` + leg.Package + `","Test":"` + testName + `"}` + "\n" +
				`{"Action":"output","Package":"` + leg.Package + `","Test":"` + testName + `","Output":"PROOF-COMPLETE ` + leg.Name + ` ` + abi + ` markers=\n"}` + "\n" +
				`{"Action":"pass","Package":"` + leg.Package + `","Test":"` + testName + `"}` + "\n" +
				`{"Action":"pass","Package":"` + leg.Package + `"}` + "\n",
		)
	case "malformed":
		return []byte(`{"Action":"run","Package":"` + leg.Package + `"` + "\ntruncated-not-json")
	default:
		return nil
	}
}

func TestHarnessEvidenceRetention(t *testing.T) {
	leg := fixtureLeg()
	set := harness.MutationSet{IDs: []string{"P-FIXTURE"}, Legs: []harness.Leg{leg}}
	origExec := execLegFunc
	t.Cleanup(func() { execLegFunc = origExec })

	cases := []struct {
		name         string
		mode         string
		stderr       string
		childExit    int
		childMissing bool
		captureErr   error
		wantOK       bool
		wantErrSub   string
	}{
		{"expected_red", "red", "", 0, false, nil, true, ""},
		{"undetected_pass", "pass", "", 0, false, nil, false, "mutation not detected"},
		{"malformed_json", "malformed", "", 0, false, nil, false, ""},
		{"missing_child_status", "red", "capture failed", -1, true, fmt.Errorf("infrastructure: status capture: missing"), false, "status capture"},
		{"build_failure", "", "compile error", 2, false, nil, false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evDir := filepath.Join(t.TempDir(), "ev")
			store, err := newEvidenceStore(evDir, false, true, "P-FIXTURE")
			if err != nil {
				t.Fatal(err)
			}
			wantStream := makeFixtureJSONStream(leg, "native", tc.mode)
			execLegFunc = func(_ []string) ([]byte, []byte, []byte, int, int, bool, error) {
				var raw []byte
				if !tc.childMissing {
					raw = []byte(fmt.Sprintf("%d\n", tc.childExit))
				}
				return wantStream, []byte(tc.stderr), raw, 0, tc.childExit, tc.childMissing, tc.captureErr
			}

			_, runErr := runLegProofWithEvidence(store, set, leg, "native", "non-root")
			if tc.wantOK && runErr != nil {
				t.Fatalf("want OK, got %v", runErr)
			}
			if !tc.wantOK {
				if runErr == nil {
					t.Fatalf("want error for %s, got nil", tc.name)
				}
				if tc.wantErrSub != "" && !strings.Contains(runErr.Error(), tc.wantErrSub) {
					t.Fatalf("err=%v; want substring %q", runErr, tc.wantErrSub)
				}
			}
			if err := store.finalize(runErr); err != nil {
				t.Fatalf("finalize: %v", err)
			}

			var idx evidenceIndex
			idxBytes, err := os.ReadFile(filepath.Join(evDir, "evidence-index.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(idxBytes, &idx); err != nil {
				t.Fatal(err)
			}
			if len(idx.Records) != 1 {
				t.Fatalf("records=%d; want 1", len(idx.Records))
			}
			rec := idx.Records[0]
			if rec.JudgmentOK != tc.wantOK {
				t.Fatalf("record JudgmentOK=%v; want %v", rec.JudgmentOK, tc.wantOK)
			}
			if len(rec.Artifacts) < 6 {
				t.Fatalf("expected >=6 retained artifacts, got %d", len(rec.Artifacts))
			}
			sawStdout := false
			for _, art := range rec.Artifacts {
				data := verifyDigestMatchesDisk(t, evDir, art)
				if strings.HasSuffix(art.RelPath, "/stdout.jsonl") {
					sawStdout = true
					if !bytes.Equal(data, wantStream) {
						t.Fatalf("retained stdout bytes differ from raw capture")
					}
				}
			}
			if !sawStdout {
				t.Fatal("missing stdout.jsonl in retained artifact index")
			}

			var fin finalStatus
			finBytes, err := os.ReadFile(filepath.Join(evDir, "final-status.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(finBytes, &fin); err != nil {
				t.Fatal(err)
			}
			if fin.OK != tc.wantOK {
				t.Fatalf("final-status ok=%v; want %v", fin.OK, tc.wantOK)
			}
			idxSum := sha256.Sum256(idxBytes)
			if fin.EvidenceIndexSHA256 != hex.EncodeToString(idxSum[:]) {
				t.Fatalf("final-status index sha256 mismatch")
			}
		})
	}
}

func TestHarnessEvidenceIsolation(t *testing.T) {
	leg := fixtureLeg()
	set := harness.MutationSet{IDs: []string{"P-FIXTURE"}, Legs: []harness.Leg{leg}}
	origExec := execLegFunc
	t.Cleanup(func() { execLegFunc = origExec })

	evDir := filepath.Join(t.TempDir(), "ev-iso")
	store, err := newEvidenceStore(evDir, false, true, "P-FIXTURE")
	if err != nil {
		t.Fatal(err)
	}

	// Attempt 1 fails (undetected mutation); Attempt 2 passes (expected red).
	// Attempt 2 must allocate attempt-2 and preserve attempt-1 verbatim.
	failStream := makeFixtureJSONStream(leg, "native", "pass")
	passStream := makeFixtureJSONStream(leg, "native", "red")
	execLegFunc = func(_ []string) ([]byte, []byte, []byte, int, int, bool, error) {
		return failStream, []byte("first-attempt-stderr"), []byte("0\n"), 0, 0, false, nil
	}
	if _, err := runLegProofWithEvidence(store, set, leg, "native", "non-root"); err == nil {
		t.Fatal("attempt 1 unexpectedly passed")
	}
	execLegFunc = func(_ []string) ([]byte, []byte, []byte, int, int, bool, error) {
		return passStream, nil, []byte("0\n"), 0, 0, false, nil
	}
	if _, err := runLegProofWithEvidence(store, set, leg, "native", "non-root"); err != nil {
		t.Fatalf("attempt 2 failed: %v", err)
	}
	if err := store.finalize(nil); err != nil {
		t.Fatal(err)
	}
	if len(store.records) != 2 || store.records[0].Dir == store.records[1].Dir {
		t.Fatalf("attempts did not isolate dirs: %+v", store.records)
	}
	b1, err := os.ReadFile(filepath.Join(evDir, filepath.FromSlash(store.records[0].Dir), "stdout.jsonl"))
	if err != nil || !bytes.Equal(b1, failStream) {
		t.Fatalf("attempt 1 failure evidence overwritten or missing: err=%v", err)
	}
	b2, err := os.ReadFile(filepath.Join(evDir, filepath.FromSlash(store.records[1].Dir), "stdout.jsonl"))
	if err != nil || !bytes.Equal(b2, passStream) {
		t.Fatalf("attempt 2 pass evidence missing: err=%v", err)
	}

	// Reusing a non-empty evidence directory must be refused.
	if _, err := newEvidenceStore(evDir, false, true, "P-FIXTURE"); err == nil || !strings.Contains(err.Error(), "refusing reuse") {
		t.Fatalf("expected reuse refusal, got %v", err)
	}
}

func TestHarnessEvidencePersistenceFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0500 read-only dir check requires non-root")
	}
	leg := fixtureLeg()
	set := harness.MutationSet{IDs: []string{"P-FIXTURE"}, Legs: []harness.Leg{leg}}
	origExec := execLegFunc
	t.Cleanup(func() { execLegFunc = origExec })

	evDir := filepath.Join(t.TempDir(), "ro-ev")
	store, err := newEvidenceStore(evDir, false, true, "P-FIXTURE")
	if err != nil {
		t.Fatal(err)
	}
	// Make evidence root read-only so persisting raw artifacts fails EVEN THOUGH
	// the leg itself would judge green.
	if err := os.Chmod(evDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(evDir, 0o700) })

	execLegFunc = func(_ []string) ([]byte, []byte, []byte, int, int, bool, error) {
		return makeFixtureJSONStream(leg, "native", "red"), nil, []byte("0\n"), 0, 0, false, nil
	}
	if _, err := runLegProofWithEvidence(store, set, leg, "native", "non-root"); err == nil || !strings.Contains(err.Error(), "evidence persistence") {
		t.Fatalf("expected evidence persistence failure despite red judgment, got %v", err)
	}

	// Non-directory path must also fail initialization.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newEvidenceStore(filePath, false, true, ""); err == nil {
		t.Fatal("accepted regular file as evidence directory")
	}
}

func TestHarnessShardPartitionAndMerge(t *testing.T) {
	var sets []harness.MutationSet
	for i := 0; i < 11; i++ {
		name := fmt.Sprintf("P-%02d", i)
		leg := harness.Leg{
			Name:    fmt.Sprintf("L-%02d", i),
			Package: "./src/gate/confine",
			Names:   map[string]string{"native": fmt.Sprintf("TestX/native/L-%02d", i), "abi1": fmt.Sprintf("TestX/abi1/L-%02d", i)},
		}
		sets = append(sets, harness.MutationSet{IDs: []string{name}, Legs: []harness.Leg{leg}})
	}
	seen := map[string]bool{}
	for k := 1; k <= 3; k++ {
		part := selectShardSets(sets, k, 3)
		if len(part) == 0 {
			t.Fatalf("shard %d/3 empty", k)
		}
		for _, s := range part {
			if seen[s.Name()] {
				t.Fatalf("set %s appeared in multiple shards", s.Name())
			}
			seen[s.Name()] = true
		}
	}
	if len(seen) != len(sets) {
		t.Fatalf("shards covered %d of %d sets", len(seen), len(sets))
	}

	s1 := harness.Report{
		Root: false, CI: true, SourceSHA: "deadbeef", ShardIndex: 1, ShardTotal: 2,
		Outcomes: []harness.Outcome{{Set: "P-A", ABI: "native", Leg: "L-A", Red: true}},
	}
	s2 := harness.Report{
		Root: false, CI: true, SourceSHA: "deadbeef", ShardIndex: 2, ShardTotal: 2,
		Outcomes: []harness.Outcome{{Set: "P-B", ABI: "native", Leg: "L-B", Red: true}},
	}
	merged, err := combineShardReports([]harness.Report{s2, s1})
	if err != nil {
		t.Fatalf("valid shard merge failed: %v", err)
	}
	if len(merged.Outcomes) != 2 || merged.Outcomes[0].Set != "P-A" || merged.Outcomes[1].Set != "P-B" {
		t.Fatalf("unexpected merged outcomes: %+v", merged.Outcomes)
	}

	// Fail-closed checks: missing shard, duplicate shard, SHA/Root/CI mismatch, duplicate outcome.
	badCases := map[string][]harness.Report{
		"missing-shard":     {s1},
		"duplicate-shard":   {s1, s1},
		"wrong-shard-total": {s1, {Root: false, CI: true, SourceSHA: "deadbeef", ShardIndex: 2, ShardTotal: 3}},
		"sha-mismatch":      {s1, {Root: false, CI: true, SourceSHA: "cafebabe", ShardIndex: 2, ShardTotal: 2}},
		"unknown-sha":       {{Root: false, CI: true, SourceSHA: "unknown", ShardIndex: 1, ShardTotal: 1}},
		"root-mismatch":     {s1, {Root: true, CI: true, SourceSHA: "deadbeef", ShardIndex: 2, ShardTotal: 2}},
		"ci-mismatch":       {s1, {Root: false, CI: false, SourceSHA: "deadbeef", ShardIndex: 2, ShardTotal: 2}},
		"duplicate-outcome": {s1, {Root: false, CI: true, SourceSHA: "deadbeef", ShardIndex: 2, ShardTotal: 2, Outcomes: s1.Outcomes}},
	}
	for name, reps := range badCases {
		if _, err := combineShardReports(reps); err == nil {
			t.Errorf("%s: combineShardReports unexpectedly succeeded", name)
		}
	}

	// Union SHA consistency: matching or all-empty pass; mismatch, partial, or unknown fail.
	if err := checkUnionSourceSHAs([]harness.Report{{SourceSHA: "deadbeef"}, {SourceSHA: "deadbeef"}}); err != nil {
		t.Fatalf("matching union SHAs failed: %v", err)
	}
	if err := checkUnionSourceSHAs([]harness.Report{{}, {}}); err != nil {
		t.Fatalf("legacy empty union SHAs failed: %v", err)
	}
	for name, reps := range map[string][]harness.Report{
		"mismatch": {{SourceSHA: "deadbeef"}, {SourceSHA: "cafebabe"}},
		"partial":  {{SourceSHA: "deadbeef"}, {}},
		"unknown":  {{SourceSHA: "unknown"}, {SourceSHA: "unknown"}},
	} {
		if err := checkUnionSourceSHAs(reps); err == nil {
			t.Errorf("union %s: checkUnionSourceSHAs unexpectedly succeeded", name)
		}
	}

	// Build-failure capture in compiled path must fail closed and retain evidence.
	evDir := filepath.Join(t.TempDir(), "build-fail-ev")
	store, err := newEvidenceStore(evDir, false, true, "P-BUILDFAIL")
	if err != nil {
		t.Fatal(err)
	}
	leg := fixtureLeg()
	set := harness.MutationSet{IDs: []string{"P-BUILDFAIL"}, Legs: []harness.Leg{leg}}
	cp := &compiledPkg{buildOut: []byte("compile error"), buildExit: 2, buildErr: fmt.Errorf("exit status 2")}
	if _, err := runLegProofCompiled(store, set, leg, "native", "non-root", cp, nil); err == nil || !strings.Contains(err.Error(), "precompile") {
		t.Fatalf("expected precompile failure, got %v", err)
	}
	if err := store.finalize(fmt.Errorf("precompile failed")); err != nil {
		t.Fatalf("finalize build-fail evidence: %v", err)
	}
}
