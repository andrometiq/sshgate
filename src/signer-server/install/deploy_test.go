package install_test

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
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
	// enclosingIf returns the nearest "if" opening above line at, or "" if a
	// block closes in between.
	enclosingIf := func(at int) (string, int) {
		for i := at - 1; i >= 0; i-- {
			if lines[i] == "fi" || lines[i] == "done" {
				return "", -1
			}
			if strings.HasPrefix(lines[i], "if ") {
				return lines[i], i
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
