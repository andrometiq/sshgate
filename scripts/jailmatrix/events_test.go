package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeFakeProducerScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOuterRunnerEvents(t *testing.T) {
	binDir := t.TempDir()

	t.Run("success_publishes_baseline_and_verdict", func(t *testing.T) {
		script := makeFakeProducerScript(t, binDir, "ok.sh", `
printf '{"Action":"run","Package":"p","Test":"TestP60BlockTransport"}\n'
printf '{"Action":"run","Package":"p","Test":"TestP60BlockTransport/direct-control"}\n'
printf '{"Action":"output","Package":"p","Test":"TestP60BlockTransport/direct-control","Output":"--- PASS: TestP60BlockTransport/direct-control (0.00s)\\n"}\n'
printf '{"Action":"pass","Package":"p","Test":"TestP60BlockTransport/direct-control"}\n'
printf '{"Action":"pass","Package":"p","Test":"TestP60BlockTransport"}\n'
printf '{"Action":"pass","Package":"p"}\n'
`)
		ev := filepath.Join(t.TempDir(), "ev-ok")
		base := filepath.Join(t.TempDir(), "baseline.json")
		res, err := executeOuterJSONCommand(outerRunSpec{
			ConfigID:        "arch-abi9plus",
			ProbeID:         "p60-block-transport",
			EvidenceDir:     ev,
			Command:         []string{script},
			WantRoots:       []string{"TestP60BlockTransport"},
			WantLeaves:      []string{"TestP60BlockTransport/direct-control"},
			PublishBaseline: base,
		})
		if err != nil || !res.FinalOK || !res.LoggerOK || !res.ValidatorOK || !res.ExportOK {
			t.Fatalf("want OK, got res=%+v err=%v", res, err)
		}
		if _, err := os.Stat(base); err != nil {
			t.Fatalf("missing published baseline: %v", err)
		}
		if b, err := os.ReadFile(base + ".status"); err != nil || strings.TrimSpace(string(b)) != "0" {
			t.Fatalf("bad published baseline status: %q %v", string(b), err)
		}
		// Refuses reuse of non-empty directory.
		if _, err := executeOuterJSONCommand(outerRunSpec{EvidenceDir: ev, Command: []string{script}}); err == nil || !strings.Contains(err.Error(), "refusing reuse") {
			t.Fatalf("expected reuse refusal, got %v", err)
		}
	})

	negCases := []struct {
		name             string
		body             string
		wantLeaves       []string
		injectLogFail    bool
		injectExportFail bool
		wantErrSub       string
	}{
		{
			name:       "zero_matches",
			body:       `printf '{"Action":"output","Package":"p","Output":"testing: warning: no tests to run\\n"}\n{"Action":"pass","Package":"p"}\n'`,
			wantErrSub: "zero test matches",
		},
		{
			name: "skipped_test",
			body: `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"skip","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p"}\n'`,
			wantErrSub: "skipped",
		},
		{
			name:       "malformed_truncated_json",
			body:       `printf '{"Action":"run","Package":"p"\n'`,
			wantErrSub: "malformed",
		},
		{
			name:       "child_failure",
			body:       `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p"}\n'; exit 2`,
			wantErrSub: "child test process failed",
		},
		{
			name:          "logger_failure",
			body:          `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p"}\n'`,
			injectLogFail: true,
			wantErrSub:    "logger failed",
		},
		{
			name:             "validator_pass_export_failure",
			body:             `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p"}\n'`,
			injectExportFail: true,
			wantErrSub:       "baseline export failed",
		},
		{
			name:       "missing_required_leaf",
			body:       `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p"}\n'`,
			wantLeaves: []string{"TestA/missing"},
			wantErrSub: "required leaf",
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			script := makeFakeProducerScript(t, binDir, tc.name+".sh", tc.body)
			ev := filepath.Join(t.TempDir(), "ev-"+tc.name)
			base := filepath.Join(t.TempDir(), "baseline-"+tc.name+".json")
			res, err := executeOuterJSONCommand(outerRunSpec{
				EvidenceDir:      ev,
				Command:          []string{script},
				WantLeaves:       tc.wantLeaves,
				PublishBaseline:  base,
				InjectLogFail:    tc.injectLogFail,
				InjectExportFail: tc.injectExportFail,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("case %s: err=%v; want substring %q", tc.name, err, tc.wantErrSub)
			}
			if res.FinalOK {
				t.Fatalf("case %s: FinalOK=true on failure", tc.name)
			}
			// Failed run MUST retain raw stdout, stderr, statuses, and final-verdict.json,
			// AND MUST NOT publish the success-only baseline interface!
			for _, f := range []string{"stdout.jsonl", "stderr.txt", "child.status", "logger.status", "validator.status", "final-verdict.json"} {
				if _, serr := os.Stat(filepath.Join(ev, f)); serr != nil {
					t.Fatalf("case %s missing retained failure file %s: %v", tc.name, f, serr)
				}
			}
			if _, serr := os.Stat(base); !os.IsNotExist(serr) {
				t.Fatalf("case %s published success baseline on failure", tc.name)
			}
		})
	}

	t.Run("later_pass_preserves_earlier_failure", func(t *testing.T) {
		root := t.TempDir()
		failScript := makeFakeProducerScript(t, binDir, "fail1.sh", `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"fail","Package":"p","Test":"TestA"}\n{"Action":"fail","Package":"p"}\n'; exit 1`)
		passScript := makeFakeProducerScript(t, binDir, "pass2.sh", `printf '{"Action":"run","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"pass","Package":"p"}\n'`)

		ev1 := filepath.Join(root, "attempt-1")
		ev2 := filepath.Join(root, "attempt-2")
		if _, err := executeOuterJSONCommand(outerRunSpec{EvidenceDir: ev1, Command: []string{failScript}}); err == nil {
			t.Fatal("attempt-1 unexpectedly passed")
		}
		if _, err := executeOuterJSONCommand(outerRunSpec{EvidenceDir: ev2, Command: []string{passScript}}); err != nil {
			t.Fatalf("attempt-2 failed: %v", err)
		}
		v1, err := os.ReadFile(filepath.Join(ev1, "final-verdict.json"))
		if err != nil || !strings.Contains(string(v1), `"final_ok": false`) {
			t.Fatalf("earlier failure verdict lost or overwritten: %q %v", string(v1), err)
		}
	})
}
