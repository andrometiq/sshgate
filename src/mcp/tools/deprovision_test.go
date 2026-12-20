package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRevokeGuide_RepeatStripPreservesLiveKeys verifies that executing the
// printed 1b strip commands twice with an admin key added and an old key
// removed in between never restores a stale authorized_keys snapshot.
func TestRevokeGuide_RepeatStripPreservesLiveKeys(t *testing.T) {
	t.Parallel()
	const sgKey = "AAAAC3NzaC1lZDI1NTE5AAAAITestSSHGateKeyBlobOnly"
	guide := RevokeGuide(RevokeGuideInput{
		Alias:       "prod",
		Host:        "prod.example.com",
		Port:        22,
		User:        "deploy",
		ReadOnly:    true,
		Base64Key:   sgKey,
		ServersPath: "/tmp/servers.json",
	})

	// Extract the exact indented shell commands printed under 1b.
	var cmdLines []string
	in1b := false
	for _, line := range strings.Split(guide, "\n") {
		if strings.Contains(line, "1b. Back up") {
			in1b = true
			continue
		}
		if in1b && strings.Contains(line, "1c. Remove") {
			break
		}
		if in1b && strings.HasPrefix(line, "        ") {
			cmdLines = append(cmdLines, strings.TrimSpace(line))
		}
	}
	if len(cmdLines) < 2 {
		t.Fatalf("failed to extract 1b commands from guide:\n%s", guide)
	}
	script := strings.Join(cmdLines, "\n")

	tmp := t.TempDir()
	authPath := filepath.Join(tmp, "authorized_keys")
	script = strings.ReplaceAll(script, "~deploy/.ssh/authorized_keys", authPath)

	runStrip := func() {
		t.Helper()
		c := exec.Command("sh", "-e", "-c", script)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("strip script failed: %v\nscript:\n%s\noutput:\n%s", err, script, out)
		}
	}

	// Run 1: initial admin1 + old-revoked + sshgate key.
	initial := strings.Join([]string{
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminOne admin1",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldKey old-revoked",
		`restrict,command="~/.sshgate-gate/gate" ssh-ed25519 ` + sgKey + " sshgate",
		"",
	}, "\n")
	if err := os.WriteFile(authPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	runStrip()

	// Between run 1 and run 2: admin removes old-revoked, adds admin2, and re-adds sshgate.
	updated := strings.Join([]string{
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminOne admin1",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminTwo admin2",
		`restrict,command="~/.sshgate-gate/gate" ssh-ed25519 ` + sgKey + " sshgate",
		"",
	}, "\n")
	if err := os.WriteFile(authPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	runStrip()

	gotBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	if !strings.Contains(got, "admin1") || !strings.Contains(got, "admin2") {
		t.Fatalf("live admin keys lost on second strip:\n%s", got)
	}
	if strings.Contains(got, "old-revoked") {
		t.Fatalf("previously removed key resurrected from stale backup:\n%s", got)
	}
	if strings.Contains(got, sgKey) {
		t.Fatalf("sshgate key survived second strip:\n%s", got)
	}
	fi, err := os.Stat(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("authorized_keys mode = %o; want 0600", fi.Mode().Perm())
	}

	// Run 3: only SSHGate's key present (grep exits 1 -> empty file succeeds with mode 0600).
	onlySG := `restrict,command="~/.sshgate-gate/gate" ssh-ed25519 ` + sgKey + " sshgate\n"
	if err := os.WriteFile(authPath, []byte(onlySG), 0o600); err != nil {
		t.Fatal(err)
	}
	runStrip()
	emptyBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(emptyBytes) != 0 {
		t.Fatalf("expected empty authorized_keys after removing sole key; got %q", string(emptyBytes))
	}

	// Run 4: grep exit 2 (I/O or read error) MUST abort without clobbering live authorized_keys.
	adminOnly := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminOne admin1\n"
	if err := os.WriteFile(authPath, []byte(adminOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	// Replace only grep's input operand with a missing path so cp succeeds, grep exits 2.
	brokenScript := strings.Replace(script, "'"+sgKey+"' "+authPath, "'"+sgKey+"' "+filepath.Join(tmp, "nonexistent-file"), 1)
	if brokenScript == script {
		t.Fatalf("failed to inject missing grep operand into script:\n%s", script)
	}
	if out, err := exec.Command("sh", "-c", brokenScript).CombinedOutput(); err == nil {
		t.Fatalf("expected grep exit-2 error to fail script; output=%s", out)
	}
	afterErr, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterErr) != adminOnly {
		t.Fatalf("grep exit-2 clobbered authorized_keys! got=%q want=%q", string(afterErr), adminOnly)
	}
}
