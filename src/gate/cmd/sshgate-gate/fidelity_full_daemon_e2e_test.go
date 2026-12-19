//go:build linux && jail_e2e

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// TestFidelityFullDaemonRead runs all 8 daemon-route corpus occurrences (owner D)
// plus all 7 supplemental grammar rows completing all 8 systemctl verbs and all
// 7 docker verbs at native ABI (real production/candidate gate binary) and forced
// ABI 1 (guarded product route).
func TestFidelityFullDaemonRead(t *testing.T) {
	f := setupDaemonFidelityFixture(t, false)

	occManifest, err := fidelity.LoadOccurrenceManifest(filepath.Join("..", "..", "..", "..", "tests", "testdata", "fidelity-occurrences.json"))
	if err != nil {
		t.Fatalf("SETUP: load occurrences: %v", err)
	}
	daemonManifest, err := fidelity.LoadDaemonManifest(filepath.Join("..", "..", "..", "..", "tests", "testdata", "fidelity-daemon.json"))
	if err != nil {
		t.Fatalf("SETUP: load daemon manifest: %v", err)
	}

	type dRow struct {
		id, renderedTpl, expectedExit, witness, comparator, expectedDiff string
	}
	var rows []dRow
	for _, r := range occManifest.Rows {
		if r.Owner != "D" {
			continue
		}
		rows = append(rows, dRow{
			id: r.ID, renderedTpl: r.RenderedTemplate, expectedExit: r.ExpectedExit,
			witness: r.Witness, comparator: r.Comparator, expectedDiff: r.ExpectedDiff,
		})
	}
	for _, r := range daemonManifest.Rows {
		if r.Kind != "supplemental" {
			continue
		}
		rows = append(rows, dRow{
			id: r.ID, renderedTpl: r.RenderedTemplate, expectedExit: r.ExpectedExit,
			witness: r.Witness, comparator: r.Comparator, expectedDiff: r.ExpectedDiff,
		})
	}

	prevRedact := redactRules
	redactRules = []redact.Rule{}
	t.Cleanup(func() { redactRules = prevRedact })

	priv := "non-root"
	if os.Getuid() == 0 {
		priv = "root"
	}

	repl := strings.NewReplacer(
		"{{DOCKER_CONTAINER}}", f.SteadyContainer,
		"{{DOCKER_LOG_NONCE}}", f.SteadyLogNonce,
	)

	for _, abi := range []string{"native", "abi1"} {
		t.Run(abi, func(t *testing.T) {
			for _, row := range rows {
				row := row
				t.Run(row.id, func(t *testing.T) {
					cmdStr := repl.Replace(row.renderedTpl)
					witness := repl.Replace(row.witness)

					if abi == "native" {
						t.Logf("PROVENANCE %s mode=%s route=daemon abi=native priv=%s candidate_bytes=%t sha256=%s",
							row.id, map[bool]string{true: "candidate", false: "source"}[f.NativeIsCandidate], priv, f.NativeIsCandidate, f.NativeGateSHA)
					} else {
						t.Logf("PROVENANCE %s mode=source route=daemon abi=abi1 priv=%s candidate_bytes=false", row.id, priv)
					}

					// Control run: unjailed client with identical clean daemon env.
					// Match lane2grammar's canonical `--format={{json .}}` expansion so
					// older Docker CLIs (e.g. Debian 12 docker.io 20.10) emit JSON on the
					// control just as the jailed lane2 route does.
					ctrlCmdStr := strings.ReplaceAll(cmdStr, "--format json", "--format '{{json .}}'")
					ctrlCmd := exec.Command("/bin/sh", "-c", ctrlCmdStr)
					ctrlCmd.Dir = "/"
					ctrlCmd.Env = []string{
						"PATH=/usr/bin:/bin",
						"LANG=C",
						"SYSTEMD_COLORS=0",
						"TERM=dumb",
						"DOCKER_HOST=unix:///run/docker.sock",
					}
					ctrlRes, err := fidelity.RunBounded(t.Context(), ctrlCmd, 30*time.Second)
					if err != nil {
						t.Fatalf("SETUP: daemon control %q failed: %v", cmdStr, err)
					}

					jailedRes := f.runDaemonProduct(t, abi, cmdStr, true, false, 30*time.Second)

					opts := fidelity.CompareOptions{
						RowID:         row.id,
						Comparator:    row.comparator,
						ExpectedDiff:  row.expectedDiff,
						ExpectedExit:  row.expectedExit,
						WitnessTokens: []string{witness},
					}
					if err := fidelity.Compare(ctrlRes, jailedRes, opts); err != nil {
						t.Fatalf("daemon fidelity failed for %q: %v", cmdStr, err)
					}
				})
			}
		})
	}
}
