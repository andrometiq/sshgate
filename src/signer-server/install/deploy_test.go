package install_test

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

//go:embed deploy.sh
var deployScript string

// runDeploy feeds the script to bash with an empty PATH, so any external
// command fails: what it prints shows how far the builtins-only checks got.
func runDeploy(t *testing.T, env ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", "-s")
	cmd.Env = append([]string{"PATH=" + filepath.Join(t.TempDir(), "empty")}, env...)
	cmd.Stdin = strings.NewReader(deployScript)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// The admin name is checked as given, and kept out of the operator roster,
// before root and before any external command.
func TestDeployValidatesBeforePreflight(t *testing.T) {
	valid := []string{"SIGNER_SERVER_RP_ID=signer.example.com", "SIGNER_SERVER_RP_ORIGIN=https://signer.example.com",
		"SIGNER_SERVER_BOOTSTRAP_OPERATORS=alice,bob", "SIGNER_SERVER_MACHINE_CLIENT_ID=alice"}
	const grammar, separate = "invalid bootstrap admin name", "bootstrap admin must be a separate account from the operator roster"
	if output, err := runDeploy(t); err == nil || !strings.Contains(output, "set SIGNER_SERVER_RP_ID") {
		t.Fatalf("configuration not checked before root: %v %s", err, output)
	}
	for _, tc := range []struct{ name, want, marker string }{
		{" ", grammar, "install-admin-grammar"},
		{"bad name", grammar, "install-admin-grammar"},
		{"alice", separate, "install-admin-roster"},
	} {
		output, err := runDeploy(t, append(valid, "SIGNER_SERVER_BOOTSTRAP_ADMIN="+tc.name)...)
		if err == nil || !strings.Contains(output, tc.want) {
			t.Logf("admin %q: %v %s", tc.name, err, output)
			t.Fatalf("MUTATION-EFFECT %s", tc.marker)
		}
	}
	output, err := runDeploy(t, append(valid, "SIGNER_SERVER_BOOTSTRAP_ADMIN=root-admin")...)
	if strings.Contains(output, grammar) || strings.Contains(output, separate) || strings.Contains(output, "ERROR: set ") {
		t.Fatalf("valid admin refused: %v %s", err, output)
	}
	if os.Geteuid() != 0 && (err == nil || !strings.Contains(output, "run as root")) {
		t.Fatalf("valid admin did not reach the root check: %v %s", err, output)
	}
}

// bash's [A-Za-z0-9] follows the locale's collation, so under a UTF-8 locale
// it matches letters such as é that the binary refuses. sudo keeps LANG and
// LC_*, so the script pins the C locale before checking names.
func TestDeployNameCheckIgnoresLocale(t *testing.T) {
	locale := ""
	for _, candidate := range []string{"en_US.UTF-8", "en_GB.UTF-8", "de_DE.UTF-8"} {
		probe := exec.Command("bash", "-c", "[[ é =~ ^[A-Za-z0-9]$ ]]")
		probe.Env = []string{"LC_ALL=" + candidate}
		if probe.Run() == nil {
			locale = candidate
			break
		}
	}
	if locale == "" {
		t.Skip("no installed UTF-8 locale where [A-Za-z] matches é")
	}
	valid := []string{"LC_ALL=" + locale, "LANG=" + locale, "SIGNER_SERVER_RP_ID=signer.example.com",
		"SIGNER_SERVER_RP_ORIGIN=https://signer.example.com", "SIGNER_SERVER_MACHINE_CLIENT_ID=alice"}
	for _, tc := range []struct{ operators, admin, want string }{
		{"alice,bob", "écarol", "invalid bootstrap admin name"},
		{"alice,josé", "", "invalid bootstrap operator name"},
	} {
		output, err := runDeploy(t, append(valid, "SIGNER_SERVER_BOOTSTRAP_OPERATORS="+tc.operators, "SIGNER_SERVER_BOOTSTRAP_ADMIN="+tc.admin)...)
		if err == nil || !strings.Contains(output, tc.want) {
			t.Logf("%s, admin %q under %s: %v %s", tc.operators, tc.admin, locale, err, output)
			t.Fatalf("MUTATION-EFFECT install-name-locale")
		}
	}
}

// If the run fails after stopping a serving unit, the exit trap starts it
// again (on the binary step 4 installed); a completed restart clears that.
func TestDeployStartsStoppedServiceOnFailure(t *testing.T) {
	lines := strings.Split(deployScript, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	find := func(want string) int { return slices.Index(lines, want) }
	trap := find("trap start_service_again EXIT")
	guard := find(`[[ "${service_stopped_by_us}" == true ]] || return 0`)
	start := find(`systemctl start sshgate-signer-server.service || log "could not start it; check 'journalctl -u sshgate-signer-server -n 50'"`)
	active := find("if systemctl is-active --quiet sshgate-signer-server.service; then")
	stop := find("systemctl stop sshgate-signer-server.service")
	restart := find("systemctl restart sshgate-signer-server.service")
	if trap < 0 || guard < 0 || start != guard+2 || trap > stop || active < 0 || lines[active+1] != "service_stopped_by_us=true" ||
		active > stop || restart < 0 || lines[restart+1] != "service_stopped_by_us=false" {
		t.Logf("trap %d guard %d start %d active %d stop %d restart %d", trap, guard, start, active, stop, restart)
		t.Fatalf("MUTATION-EFFECT install-restart-on-failure")
	}
}

// A textual proof, like TestDeployScriptSyntaxAndRequiredUnitWiring: the
// running unit is stopped before any bootstrap, and the admin is bootstrapped
// as the service account after the operators, before the unit is rendered.
func TestDeployBootstrapsAdminAsServiceAccount(t *testing.T) {
	lines := strings.Split(deployScript, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	only := func(want string) int {
		at := -1
		for i, line := range lines {
			if line == want {
				if at >= 0 {
					t.Fatalf("%q appears twice", want)
				}
				at = i
			}
		}
		return at
	}
	// enclosingIf returns the "if" whose block holds line at, skipping blocks
	// that open and close in between, or "" if a loop holds it first.
	enclosingIf := func(at int) (string, int) {
		depth := 0
		for i := at - 1; i >= 0; i-- {
			switch {
			case lines[i] == "fi" || lines[i] == "done":
				depth++
			case strings.HasPrefix(lines[i], "if ") || strings.HasPrefix(lines[i], "for ") || strings.HasPrefix(lines[i], "while "):
				if depth > 0 {
					depth--
				} else if strings.HasPrefix(lines[i], "if ") {
					return lines[i], i
				} else {
					return "", -1
				}
			}
		}
		return "", -1
	}
	operator := only(`--bootstrap-operator "${name}" \`)
	unit := only("# ----- 6. systemd unit -----")
	stop := only("systemctl stop sshgate-signer-server.service")
	if opening, _ := enclosingIf(stop); stop < 0 || opening != `if [[ -e "${UNIT_PATH}" ]]; then` || stop > operator {
		t.Logf("stop at %d (%q), operator bootstrap at %d", stop, opening, operator)
		t.Fatalf("MUTATION-EFFECT install-stop-first")
	}
	admin := only(`--bootstrap-admin "${BOOTSTRAP_ADMIN}" \`)
	if admin < 0 || admin < operator || admin > unit || operator < 0 {
		t.Logf("admin bootstrap at %d, operator %d, unit %d", admin, operator, unit)
		t.Fatalf("MUTATION-EFFECT install-admin-run")
	}
	if lines[admin-1] != `runuser -u "${SERVICE_USER}" -- "${INSTALL_DIR}/sshgate-signer-server" \` {
		t.Logf("admin bootstrap runs as: %s", lines[admin-1])
		t.Fatalf("MUTATION-EFFECT install-admin-user")
	}
	opening, at := enclosingIf(admin)
	block := strings.Join(lines[at+1:admin], "\n")
	end := admin
	for strings.HasSuffix(lines[end], `\`) {
		end++
	}
	if opening != `if [[ -n "${BOOTSTRAP_ADMIN}" ]]; then` || lines[end+1] != "fi" || strings.Contains(strings.Join(lines[admin-1:end+1], "\n"), "||") ||
		!strings.Contains(block, `artifact="${STATE_DIR}/bootstrap-${BOOTSTRAP_ADMIN}.txt"`+"\n"+`refuse_symlink "${artifact}"`) ||
		!strings.Contains(strings.Join(lines[admin:end+1], "\n"), `--bootstrap-output-file "${artifact}" \`) {
		t.Logf("admin block:\n%s", strings.Join(lines[max(at, 0):end+2], "\n"))
		t.Fatalf("MUTATION-EFFECT install-admin-run")
	}
}
