//go:build linux && jail_e2e

package confine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
	"github.com/karthikeyan5/sshgate/src/classify"
)

// TestFidelityDirectDiagnostics executes the mandatory non-READ direct-confinement
// diagnostics (both pidof modes + SQLite .tables, committed query nonce, and
// readonly write denial with unchanged-data witness) at native ABI and ABI 1,
// in both root and non-root lanes. These rows stay WRITE-classified and execute
// directly through the confinement layer with source-derived provenance (never
// reported as candidate gate bytes).
func TestFidelityDirectDiagnostics(t *testing.T) {
	manifest, err := fidelity.LoadDiagnosticManifest("../../../tests/testdata/fidelity-diagnostics.json")
	mutationSetup(t, err)
	cats, err := fidelity.ParseExpectedCategories("../../../tests/testdata/fidelity-expected.txt")
	mutationSetup(t, err)
	if err := fidelity.ValidateDiagnosticManifest(manifest, cats); err != nil {
		t.Fatalf("SETUP: diagnostic manifest invalid: %v", err)
	}
	for _, tool := range []string{"pidof", "sqlite3", "readlink", "sleep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("SETUP: required direct-diagnostic tool %s missing: %v", tool, err)
		}
	}

	dir, err := os.MkdirTemp("/tmp", "sshgate-diag-fid-")
	mutationSetup(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })

	// Held sleeper binary copy with overridden argv[0] to exercise both pidof modes.
	sleepPath, err := exec.LookPath("sleep")
	mutationSetup(t, err)
	sleepBytes, err := os.ReadFile(sleepPath)
	mutationSetup(t, err)
	victim, err := os.CreateTemp(dir, "sg")
	mutationSetup(t, err)
	mutationSetup(t, victim.Close())
	mutationSetup(t, os.WriteFile(victim.Name(), sleepBytes, 0o755))
	mutationSetup(t, os.Chmod(victim.Name(), 0o755))
	victimName := filepath.Base(victim.Name())
	sleeper := exec.Command(victim.Name(), "600")
	sleeper.Args[0] = victimName + "-argv"
	mutationSetup(t, sleeper.Start())
	t.Cleanup(func() {
		_ = sleeper.Process.Kill()
		_, _ = sleeper.Process.Wait()
	})
	victimPID := strconv.Itoa(sleeper.Process.Pid)

	// Committed nonempty SQLite database + nonce.
	sqliteNonce := fmt.Sprintf("sq-nonce-%d", os.Getpid())
	dbPath := filepath.Join(dir, "db.sqlite")
	initSQL := fmt.Sprintf(
		"CREATE TABLE smoke (id integer); CREATE TABLE items (id integer primary key, token text); INSERT INTO items(id,token) VALUES(1,'%s');",
		sqliteNonce,
	)
	if out, err := exec.Command("sqlite3", dbPath, initSQL).CombinedOutput(); err != nil {
		t.Fatalf("SETUP: init sqlite3 db: %v: %s", err, out)
	}
	dbBytes, err := os.ReadFile(dbPath)
	mutationSetup(t, err)

	priv := "non-root"
	if os.Getuid() == 0 {
		priv = "root"
	}

	for _, cfg := range []struct {
		name string
		abi  int
	}{{"native", 0}, {"abi1", 1}} {
		t.Run(cfg.name, func(t *testing.T) {
			for _, row := range manifest.Rows {
				row := row
				t.Run(row.ID, func(t *testing.T) {
					// Fresh writable DB copies for the write-denied row so control & jailed stay independent.
					dbWritableJail := filepath.Join(dir, fmt.Sprintf("dbw-jail-%s-%s.sqlite", cfg.name, row.ID))
					dbWritableCtrl := filepath.Join(dir, fmt.Sprintf("dbw-ctrl-%s-%s.sqlite", cfg.name, row.ID))
					if row.ID == "diag-sqlite-write-denied" {
						mutationSetup(t, os.WriteFile(dbWritableJail, dbBytes, 0o644))
						mutationSetup(t, os.WriteFile(dbWritableCtrl, dbBytes, 0o644))
					}

					repl := func(dbW string) *strings.Replacer {
						return strings.NewReplacer(
							"{{VICTIM_ARGV0}}", sleeper.Args[0],
							"{{VICTIM_EXE}}", victim.Name(),
							"{{VICTIM_PID}}", victimPID,
							"{{SQLITE_DB}}", dbPath,
							"{{SQLITE_DB_WRITABLE}}", dbW,
							"{{SQLITE_NONCE}}", sqliteNonce,
						)
					}

					jailCmd := repl(dbWritableJail).Replace(row.RenderedTemplate)
					ctrlCmd := repl(dbWritableCtrl).Replace(row.RenderedTemplate)
					cwd := repl(dbWritableJail).Replace(row.CwdTemplate)
					witness := repl(dbWritableJail).Replace(row.Witness)

					// Preserve WRITE classification — never expand READ allowlist for diagnostics.
					if got := classify.Classify(jailCmd); got != classify.KindWrite {
						t.Fatalf("route preservation failed: %s (%q) classified %v, want KindWrite", row.ID, jailCmd, got)
					}

					// Source-derived provenance explicitly recorded (never candidate gate bytes).
					exePath, _ := os.Executable()
					prov := fidelity.ExecutionProvenance{
						Mode:       "source",
						Executable: exePath,
						Route:      "direct-confinement",
						ABI:        cfg.name,
						Privilege:  priv,
						IsCandByte: false,
					}
					t.Logf("PROVENANCE %s mode=%s route=%s abi=%s priv=%s candidate_bytes=%t",
						row.ID, prov.Mode, prov.Route, prov.ABI, prov.Privilege, prov.IsCandByte)

					// Unjailed control run (separate stdout/stderr/exit).
					ctrlExec := exec.Command("/bin/sh", "-c", ctrlCmd)
					ctrlExec.Dir = cwd
					ctrlRes, err := fidelity.RunBounded(t.Context(), ctrlExec, 0)
					if err != nil {
						t.Fatalf("SETUP: direct diagnostic control failed: %v", err)
					}
					if row.ID == "diag-sqlite-write-denied" {
						// Verify control write actually mutated its independent copy.
						checkOut, err := exec.Command("sqlite3", dbWritableCtrl, "SELECT count(*) FROM items;").CombinedOutput()
						if err != nil || strings.TrimSpace(string(checkOut)) != "2" {
							t.Fatalf("SETUP: control sqlite write did not persist: err=%v out=%q", err, checkOut)
						}
						// Carry nonce witness into control stdout check via query verification.
						ctrlRes.Stdout = sqliteNonce + "\n"
					}

					// Jailed direct-confinement run via runP12 (ProfileROv1, Net: false).
					j := runP12(t, Spec{Profile: ProfileROv1, Net: false, ForceABI: cfg.abi, Cwd: cwd}, jailCmd, nil)
					if j.setupErr != nil {
						t.Fatalf("SETUP: direct diagnostic jail setup error: %+v", j)
					}
					jailedRes := fidelity.ChannelResult{Exit: j.exit, Stdout: j.stdout, Stderr: j.stderr}

					opts := fidelity.CompareOptions{
						RowID:         row.ID,
						Comparator:    row.Comparator,
						ExpectedDiff:  row.ExpectedDiff,
						ExpectedExit:  row.ExpectedExit,
						WitnessTokens: []string{witness},
					}
					if row.ID == "diag-pidof-exe" {
						opts.ExtraDiffCheck = func(_, _ fidelity.ChannelResult) error {
							link := fmt.Sprintf("/proc/%s/exe", victimPID)
							resolved, err := os.Readlink(link)
							if err != nil || resolved != victim.Name() {
								return fmt.Errorf("outside /proc/%s/exe=%q err=%v, want %q", victimPID, resolved, err, victim.Name())
							}
							denied := runP12(t, Spec{Profile: ProfileROv1, Net: false, ForceABI: cfg.abi, Cwd: "/"}, "LC_ALL=C readlink -v "+link, nil)
							wantErr := "readlink: " + link + ": Permission denied\n"
							if denied.setupErr != nil || denied.exit != 1 || denied.stdout != "" || denied.stderr != wantErr {
								return fmt.Errorf("/proc/<pid>/exe denial not established: %+v", denied)
							}
							return nil
						}
					}
					if row.ID == "diag-sqlite-write-denied" {
						opts.ExtraDiffCheck = func(_, _ fidelity.ChannelResult) error {
							cnt, err := exec.Command("sqlite3", dbWritableJail, "SELECT count(*) FROM items;").CombinedOutput()
							if err != nil || strings.TrimSpace(string(cnt)) != "1" {
								return fmt.Errorf("jailed sqlite write altered DB row count: err=%v count=%q", err, cnt)
							}
							tok, err := exec.Command("sqlite3", dbWritableJail, "SELECT token FROM items WHERE id=1;").CombinedOutput()
							if err != nil || strings.TrimSpace(string(tok)) != sqliteNonce {
								return fmt.Errorf("jailed sqlite DB content corrupted: err=%v tok=%q", err, tok)
							}
							return nil
						}
					}
					if err := fidelity.Compare(ctrlRes, jailedRes, opts); err != nil {
						t.Fatalf("direct diagnostic fidelity failed: %v", err)
					}
				})
			}
		})
	}
}
