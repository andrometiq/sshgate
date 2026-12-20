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
}
