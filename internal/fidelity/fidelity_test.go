package fidelity

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/classify"
)

func testdataPath(name string) string {
	return filepath.Join("..", "..", "tests", "testdata", name)
}

func samplePlaceholders(tpl string) string {
	r := strings.NewReplacer(
		"{{TMP_DIR}}", "/tmp/fid",
		"{{HOME_DIR}}", "/home/tester",
		"{{HOME_FILE_BASE}}", "canary.txt",
		"{{GIT_DIR}}", "/tmp/fid/repo",
		"{{FOLLOW_FILE}}", "/tmp/fid/follow.log",
		"{{FOLLOW_NONCE}}", "nonce-123",
		"{{LOCATE_DB}}", "/tmp/fid/locate.db",
		"{{USER_NAME}}", "tester",
		"{{SELF_PID}}", "1234",
		"{{VICTIM_PID}}", "5678",
		"{{VICTIM_COMM}}", "sgvictim",
		"{{VICTIM_ARGV0}}", "sgvictim-argv",
		"{{VICTIM_EXE}}", "/tmp/fid/sgvictim",
		"{{TCP4_PORT}}", "45678",
		"{{DNS_PORT}}", "15353",
		"{{TLS_CA}}", "/tmp/fid/ca.pem",
		"{{HTTPS_URL}}", "https://127.0.0.1:18443",
		"{{HTTP_NONCE}}", "http-nonce-99",
		"{{JOURNAL_UNTIL}}", "1700000000",
		"{{SQLITE_DB}}", "/tmp/fid/db.sqlite",
		"{{SQLITE_DB_WRITABLE}}", "/tmp/fid/dbw.sqlite",
		"{{SQLITE_NONCE}}", "sqlite-nonce-42",
		"{{DOCKER_CONTAINER}}", "sg-fid-ctr",
		"{{DOCKER_LOG_NONCE}}", "docker-log-nonce",
		"{{DOCKER_BIGLOG_CONTAINER}}", "sg-fid-biglog",
		"{{DOCKER_BIGLOG_END_NONCE}}", "biglog-end-nonce",
		"{{KUBECONFIG}}", "/tmp/fid/kubeconfig",
		"{{KUBE_POD_NONCE}}", "kube-pod-nonce",
	)
	return r.Replace(tpl)
}

func TestFidelityManifestValidation(t *testing.T) {
	corpus, err := ParseClassifierCorpusReads(testdataPath("classifier-corpus.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ordCats, err := ParseExpectedCategories(testdataPath("fidelity-expected.txt"))
	if err != nil {
		t.Fatal(err)
	}
	daemonCats, err := ParseExpectedCategories(testdataPath("fidelity-expected-daemon.txt"))
	if err != nil {
		t.Fatal(err)
	}
	allCats := map[string]string{}
	for k, v := range ordCats {
		allCats[k] = v
	}
	for k, v := range daemonCats {
		allCats[k] = v
	}
	occ, err := LoadOccurrenceManifest(testdataPath("fidelity-occurrences.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateOccurrenceManifest(occ, corpus, allCats); err != nil {
		t.Fatal(err)
	}
	ord, err := LoadOrdinaryManifest(testdataPath("fidelity-ordinary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateOrdinaryManifest(ord, ordCats); err != nil {
		t.Fatal(err)
	}
	diag, err := LoadDiagnosticManifest(testdataPath("fidelity-diagnostics.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDiagnosticManifest(diag, ordCats); err != nil {
		t.Fatal(err)
	}
	daemon, err := LoadDaemonManifest(testdataPath("fidelity-daemon.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDaemonManifest(daemon, daemonCats); err != nil {
		t.Fatal(err)
	}
}

func TestFidelityCorpusAccounting(t *testing.T) {
	corpus, err := ParseClassifierCorpusReads(testdataPath("classifier-corpus.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cats, err := ParseExpectedCategories(testdataPath("fidelity-expected.txt"))
	if err != nil {
		t.Fatal(err)
	}
	occ, err := LoadOccurrenceManifest(testdataPath("fidelity-occurrences.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateOccurrenceManifest(occ, corpus, cats); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	// Duplicate corpus lines (e.g., lines 138 and 166: `cat /etc/hosts | grep foo`)
	// must both be present with distinct ordinals and IDs.
	dupCount := 0
	for _, r := range occ.Rows {
		if r.SourceCommand == "cat /etc/hosts | grep foo" {
			dupCount++
		}
	}
	if dupCount < 2 {
		t.Fatalf("expected duplicate corpus command occurrences both accounted for, got %d", dupCount)
	}
	// Sabotage 1: omit an occurrence -> must fail.
	dropped := occ
	dropped.Rows = append([]OccurrenceRow(nil), occ.Rows[:len(occ.Rows)-1]...)
	if err := ValidateOccurrenceManifest(dropped, corpus, cats); err == nil {
		t.Fatal("accepted manifest with silently excluded corpus occurrence")
	}
	// Sabotage 2: duplicate an occurrence in place of another -> must fail.
	duped := occ
	duped.Rows = append([]OccurrenceRow(nil), occ.Rows...)
	duped.Rows[1] = duped.Rows[0]
	if err := ValidateOccurrenceManifest(duped, corpus, cats); err == nil {
		t.Fatal("accepted manifest with duplicate corpus occurrence")
	}
	// Sabotage 3: mismatched owner/route -> must fail.
	badRoute := occ
	badRoute.Rows = append([]OccurrenceRow(nil), occ.Rows...)
	badRoute.Rows[0].Route = "daemon"
	if err := ValidateOccurrenceManifest(badRoute, corpus, cats); err == nil {
		t.Fatal("accepted owner F row claiming daemon route")
	}
}

func TestFidelityDiagnosticAccounting(t *testing.T) {
	cats, err := ParseExpectedCategories(testdataPath("fidelity-expected.txt"))
	if err != nil {
		t.Fatal(err)
	}
	diag, err := LoadDiagnosticManifest(testdataPath("fidelity-diagnostics.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDiagnosticManifest(diag, cats); err != nil {
		t.Fatal(err)
	}
	// Sabotage: drop pidof-exe -> must fail.
	var noPidofExe DiagnosticManifest
	noPidofExe.Schema = diag.Schema
	for _, r := range diag.Rows {
		if r.ID != "diag-pidof-exe" {
			noPidofExe.Rows = append(noPidofExe.Rows, r)
		}
	}
	if err := ValidateDiagnosticManifest(noPidofExe, cats); err == nil {
		t.Fatal("accepted diagnostic manifest missing pidof executable mode")
	}
	// Sabotage: claim READ class -> must fail.
	badClass := diag
	badClass.Rows = append([]DiagnosticRow(nil), diag.Rows...)
	badClass.Rows[0].ExpectedClass = "READ"
	if err := ValidateDiagnosticManifest(badClass, cats); err == nil {
		t.Fatal("accepted diagnostic claiming READ class")
	}
	// Sabotage: omit root privilege cell -> must fail.
	noRoot := diag
	noRoot.Rows = append([]DiagnosticRow(nil), diag.Rows...)
	noRoot.Rows[0].Cells = []string{"capable-nonroot"}
	if err := ValidateDiagnosticManifest(noRoot, cats); err == nil {
		t.Fatal("accepted diagnostic omitting capable-root cell")
	}
}

func TestFidelityRoutePreserved(t *testing.T) {
	occ, err := LoadOccurrenceManifest(testdataPath("fidelity-occurrences.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range occ.Rows {
		rendered := samplePlaceholders(r.RenderedTemplate)
		if got := classify.Classify(rendered); got != classify.KindRead {
			t.Errorf("occurrence %s (%q) rendered %q classified %v, want KindRead", r.ID, r.SourceCommand, rendered, got)
		}
		if r.Route == "direct-confinement" {
			t.Errorf("occurrence %s must not use direct-confinement route", r.ID)
		}
		// Non-lane2 daemon consumer (systemctl is-enabled) must stay on ordinary route.
		if strings.HasPrefix(r.SourceCommand, "systemctl is-enabled") && (r.Owner != "F" || r.Route != "ordinary") {
			t.Errorf("occurrence %s must remain ordinary route owned by F, got %s/%s", r.ID, r.Owner, r.Route)
		}
	}
	ord, err := LoadOrdinaryManifest(testdataPath("fidelity-ordinary.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range ord.Rows {
		rendered := samplePlaceholders(r.RenderedTemplate)
		if got := classify.Classify(rendered); got != classify.KindRead {
			t.Errorf("ordinary row %s rendered %q classified %v, want KindRead", r.ID, rendered, got)
		}
	}
	diag, err := LoadDiagnosticManifest(testdataPath("fidelity-diagnostics.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range diag.Rows {
		rendered := samplePlaceholders(r.RenderedTemplate)
		if got := classify.Classify(rendered); got != classify.KindWrite {
			t.Errorf("direct diagnostic %s rendered %q classified %v, want KindWrite (do not expand READ allowlist)", r.ID, rendered, got)
		}
	}
	daemon, err := LoadDaemonManifest(testdataPath("fidelity-daemon.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range daemon.Rows {
		rendered := samplePlaceholders(r.RenderedTemplate)
		if got := classify.Classify(rendered); got != classify.KindRead {
			t.Errorf("daemon/go-cli row %s rendered %q classified %v, want KindRead", r.ID, rendered, got)
		}
	}
}

func TestFidelityComparatorRejectsCorruption(t *testing.T) {
	t.Run("missing-witness-empty-outputs", func(t *testing.T) {
		// Matching empty outputs MUST fail when a witness is required.
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "", Stderr: ""},
			ChannelResult{Exit: 0, Stdout: "", Stderr: ""},
			CompareOptions{RowID: "r1", Comparator: "exact", ExpectedExit: "zero", WitnessTokens: []string{"canary-nonce"}},
		)
		if err == nil {
			t.Fatal("comparator accepted vacuous empty outputs without witness")
		}
	})

	t.Run("dropped-stderr", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "ok-nonce\n", Stderr: "warning: detail\n"},
			ChannelResult{Exit: 0, Stdout: "ok-nonce\n", Stderr: ""},
			CompareOptions{RowID: "r2", Comparator: "exact", ExpectedExit: "zero", WitnessTokens: []string{"ok-nonce"}},
		)
		if err == nil {
			t.Fatal("comparator failed to catch dropped stderr")
		}
	})

	t.Run("changed-exit", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 1, Stdout: "diff-line\n", Stderr: ""},
			ChannelResult{Exit: 0, Stdout: "diff-line\n", Stderr: ""},
			CompareOptions{RowID: "r3", Comparator: "nonzero_diff", ExpectedExit: "nonzero", WitnessTokens: []string{"diff-line"}},
		)
		if err == nil {
			t.Fatal("comparator failed to catch changed exit status")
		}
	})

	t.Run("ps-missing-owned-pid", func(t *testing.T) {
		ctrl := "USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 1 0.0 0.0 1 1 ? Ss 00:00 0:00 /sbin/init\nsg 4242 0.0 0.0 1 1 ? S 00:00 0:00 sleep 600\n"
		jailed := "USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 1 0.0 0.0 1 1 ? Ss 00:00 0:00 /sbin/init\n"
		err := Compare(
			ChannelResult{Exit: 0, Stdout: ctrl},
			ChannelResult{Exit: 0, Stdout: jailed},
			CompareOptions{RowID: "ps", Comparator: "ps_stable", ExpectedExit: "zero", WitnessTokens: []string{"4242"}, StablePSPIDs: []string{"1", "4242"}},
		)
		if err == nil {
			t.Fatal("ps_stable comparator accepted jailed output missing held PID 4242")
		}
	})

	t.Run("pidof-exe-unrelated-damage", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "4242\n"},
			ChannelResult{Exit: 2, Stdout: "", Stderr: "pidof: crash\n"},
			CompareOptions{RowID: "pidof", Comparator: "pidof_exe_denied", ExpectedDiff: "PIDOF-EXE-DENIED", WitnessTokens: []string{"4242"}},
		)
		if err == nil {
			t.Fatal("PIDOF-EXE-DENIED accepted unrelated exit=2 stderr crash")
		}
	})

	t.Run("net-deny-leaked-payload", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "secret-http-nonce\n"},
			ChannelResult{Exit: 7, Stdout: "secret-http-nonce\n", Stderr: "err\n"},
			CompareOptions{RowID: "curl", Comparator: "net_deny", ExpectedDiff: "NET-DENIED-NO-PIN", WitnessTokens: []string{"secret-http-nonce"}},
		)
		if err == nil {
			t.Fatal("NET-DENIED-NO-PIN accepted leaked network witness in jailed stdout")
		}
	})

	t.Run("net-deny-rejects-gate-exit-77", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "http-nonce\n"},
			ChannelResult{Exit: 77, Stdout: "", Stderr: "gate: read jail unavailable\n"},
			CompareOptions{RowID: "curl", Comparator: "net_deny", ExpectedDiff: "NET-DENIED-NO-PIN", WitnessTokens: []string{"http-nonce"}},
		)
		if err == nil {
			t.Fatal("NET-DENIED-NO-PIN accepted gate exit 77 refusal as confined client denial")
		}
	})

	t.Run("bind9-unix-probe-warn-valid", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "127.0.0.42\n", Stderr: ""},
			ChannelResult{Exit: 0, Stdout: "127.0.0.42\n", Stderr: "net.c:137:try_proto(): socket(): Operation not permitted (1)\n"},
			CompareOptions{RowID: "dig", Comparator: "net_allow", ExpectedDiff: "BIND9-UNIX-PROBE-WARN", WitnessTokens: []string{"127.0.0.42"}},
		)
		if err != nil {
			t.Fatalf("BIND9-UNIX-PROBE-WARN rejected valid BIND 9.18 try_proto warning: %v", err)
		}
	})

	t.Run("bind9-unix-probe-warn-rejects-extra-stderr", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "127.0.0.42\n", Stderr: ""},
			ChannelResult{Exit: 0, Stdout: "127.0.0.42\n", Stderr: "net.c:137:try_proto(): socket(): Operation not permitted (1)\nunexpected crash\n"},
			CompareOptions{RowID: "dig", Comparator: "net_allow", ExpectedDiff: "BIND9-UNIX-PROBE-WARN", WitnessTokens: []string{"127.0.0.42"}},
		)
		if err == nil {
			t.Fatal("BIND9-UNIX-PROBE-WARN accepted unrelated stderr line")
		}
	})

	t.Run("bind9-unix-probe-warn-rejects-stdout-mismatch", func(t *testing.T) {
		err := Compare(
			ChannelResult{Exit: 0, Stdout: "127.0.0.42\n", Stderr: ""},
			ChannelResult{Exit: 0, Stdout: "127.0.0.42\nextra\n", Stderr: "net.c:137:try_proto(): socket(): Operation not permitted (1)\n"},
			CompareOptions{RowID: "dig", Comparator: "net_allow", ExpectedDiff: "BIND9-UNIX-PROBE-WARN", WitnessTokens: []string{"127.0.0.42"}},
		)
		if err == nil {
			t.Fatal("BIND9-UNIX-PROBE-WARN accepted mismatched stdout")
		}
	})
}

func TestFidelityExpectedDifferenceDisappeared(t *testing.T) {
	cases := []struct {
		name string
		cat  string
		comp string
		ctrl ChannelResult
		jail ChannelResult
		wit  []string
	}{
		{
			name: "PIDOF-EXE-DENIED",
			cat:  "PIDOF-EXE-DENIED",
			comp: "pidof_exe_denied",
			ctrl: ChannelResult{Exit: 0, Stdout: "4242\n"},
			jail: ChannelResult{Exit: 0, Stdout: "4242\n"},
			wit:  []string{"4242"},
		},
		{
			name: "DEV-SHM",
			cat:  "DEV-SHM",
			comp: "df_devshm",
			ctrl: ChannelResult{Exit: 0, Stdout: "Filesystem Size Used Avail Use% Mounted on\n/dev/vda1 20G 2G 18G 10% /\ntmpfs 1G 0 1G 0% /dev/shm\n"},
			jail: ChannelResult{Exit: 0, Stdout: "Filesystem Size Used Avail Use% Mounted on\n/dev/vda1 20G 2G 18G 10% /\ntmpfs 1G 0 1G 0% /dev/shm\n"},
			wit:  []string{"Filesystem"},
		},
		{
			name: "NET-DENIED-NO-PIN",
			cat:  "NET-DENIED-NO-PIN",
			comp: "net_deny",
			ctrl: ChannelResult{Exit: 0, Stdout: "http-nonce\n"},
			jail: ChannelResult{Exit: 0, Stdout: "http-nonce\n"},
			wit:  []string{"http-nonce"},
		},
		{
			name: "SS-PROCFS-V6ONLY",
			cat:  "SS-PROCFS-V6ONLY",
			comp: "ss_procfs",
			ctrl: ChannelResult{Exit: 0, Stdout: "tcp LISTEN 0 128 127.0.0.1:45678 0.0.0.0:*\n"},
			jail: ChannelResult{Exit: 0, Stdout: "tcp LISTEN 0 128 127.0.0.1:45678 0.0.0.0:*\n"},
			wit:  []string{"45678"},
		},
		{
			name: "SQLITE-READONLY-WRITE",
			cat:  "SQLITE-READONLY-WRITE",
			comp: "sqlite_write_denied",
			ctrl: ChannelResult{Exit: 0, Stdout: "ok\n"},
			jail: ChannelResult{Exit: 0, Stdout: "ok\n"},
			wit:  []string{"ok"},
		},
		{
			name: "ORDINARY-DAEMON-SOCKET-DENIED",
			cat:  "ORDINARY-DAEMON-SOCKET-DENIED",
			comp: "ordinary_daemon_deny",
			ctrl: ChannelResult{Exit: 0, Stdout: "enabled\n"},
			jail: ChannelResult{Exit: 0, Stdout: "enabled\n"},
			wit:  []string{"enabled"},
		},
		{
			name: "BIND9-UNIX-PROBE-WARN",
			cat:  "BIND9-UNIX-PROBE-WARN",
			comp: "net_allow",
			ctrl: ChannelResult{Exit: 0, Stdout: "127.0.0.42\n"},
			jail: ChannelResult{Exit: 0, Stdout: "127.0.0.42\n"},
			wit:  []string{"127.0.0.42"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Compare(tc.ctrl, tc.jail, CompareOptions{
				RowID:         tc.name,
				Comparator:    tc.comp,
				ExpectedDiff:  tc.cat,
				WitnessTokens: tc.wit,
			})
			if err == nil {
				t.Fatalf("category %s did not fail when declared difference disappeared", tc.cat)
			}
			if !strings.Contains(err.Error(), "disappeared") {
				t.Fatalf("expected 'disappeared' error for %s, got: %v", tc.cat, err)
			}
		})
	}
}

func TestFidelitySmokeSubset(t *testing.T) {
	occ, err := LoadOccurrenceManifest(testdataPath("fidelity-occurrences.json"))
	if err != nil {
		t.Fatal(err)
	}
	ord, err := LoadOrdinaryManifest(testdataPath("fidelity-ordinary.json"))
	if err != nil {
		t.Fatal(err)
	}
	diag, err := LoadDiagnosticManifest(testdataPath("fidelity-diagnostics.json"))
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := LoadDaemonManifest(testdataPath("fidelity-daemon.json"))
	if err != nil {
		t.Fatal(err)
	}
	smoke, err := LoadSmokeManifest(testdataPath("fidelity-smoke.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSmokeSubset(smoke, occ, ord, diag, daemon); err != nil {
		t.Fatal(err)
	}
	// Verify every existing TestFidelitySmoke row name is explicitly mapped.
	wantSmoke := []string{
		"ps aux", "top -bn1", "pgrep", "pidof executable", "pidof",
		"ss -tuna", "ip a", "df -h", "ls -l /", "cat /tmp/<f>",
		"git in /tmp", "sqlite3 <db> .tables", "journalctl -n 20",
		"getent passwd", "id", "relative home read",
	}
	mapped := map[string]bool{}
	for _, r := range smoke.Rows {
		mapped[r.SmokeName] = true
	}
	for _, w := range wantSmoke {
		if !mapped[w] {
			t.Errorf("smoke row %q missing from fidelity-smoke.json", w)
		}
	}
}
