package tools

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// seedServer writes a servers.json under cfg.ServersPath with one alias.
func seedServer(t *testing.T, cfg provisionCfg, alias, hostKey string, readOnly bool) {
	t.Helper()
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(alias, registry.Entry{
		Host: "h.example.com", Port: 22, User: "u",
		AddedAt: time.Now(), Fingerprint: madeFingerprint(hostKey), ReadOnly: readOnly,
	}); err != nil {
		t.Fatal(err)
	}
}

// TestRotateXferKeys_HappyPath: on a re-opened plain window (no gate answers),
// RotateXferKeys re-locks, runs genkeys --rotate, verifies, and returns the new
// public lines under the SAME fingerprint.
func TestRotateXferKeys_HappyPath(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	block, wantBox, wantID := genKeysReadbackBlock(t)
	spec.GenKeysOut = string(block)
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	// Prove rotation does NOT read local GateBinaryPath or GatePubPath.
	cfg.GateBinaryPath = "/nonexistent/gate-bin"
	cfg.GatePubPath = "/nonexistent/gate.pub"

	seedServer(t, cfg, "prod", "SHA256:rot", false)
	host := newLocalShellHost(t, pub, "SHA256:rot")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=allow\naccept_fs=network\n"))
	host.install()

	out, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
	if err != nil {
		t.Fatalf("RotateXferKeys: %v", err)
	}
	if out.Fingerprint != madeFingerprint("SHA256:rot") {
		t.Errorf("Fingerprint = %q; want the unchanged servers.json fp", out.Fingerprint)
	}
	if out.XferBoxPub != wantBox || out.XferIDPub != wantID {
		t.Error("rotate did not return the parsed genkeys public lines")
	}
	if host.lockExists() {
		t.Error("provisioning lock still present after successful rotate")
	}
	if au, err := host.readAuthKeys(); err != nil || !strings.HasSuffix(string(au), " "+keyComment(machineName())+"\n") {
		t.Errorf("the key line doesn't end with this machine's name: %q, %v", au, err)
	}
	ranGenkeys := false
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "run" && strings.Contains(ev.Cmd, "genkeys --rotate") {
			ranGenkeys = true
		}
	}
	if !ranGenkeys {
		t.Error("genkeys --rotate did not run on the plain shell")
	}
}

// TestRotateXferKeys_StillLockedRefused: if a gate still answers (forced command
// active), rotate refuses with a remediation and runs no genkeys.
func TestRotateXferKeys_StillLockedRefused(t *testing.T) {
	cfg, pub := provisionMaterials(t)
	seedServer(t, cfg, "prod", "SHA256:rot", false)
	sess := &fakeBootstrapSession{
		catAuthKeys:     plainPastedLine(t, pub),
		versionProbeOut: []byte("SSHGATE_VERSION rev=abc123\n"), // a gate answers
	}
	installFakeBootstrapSession(t, sess, madeFingerprint("SHA256:rot"))

	_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
	if err == nil {
		t.Fatal("RotateXferKeys = nil; want a still-locked refusal")
	}
	if !strings.Contains(err.Error(), "still locked") {
		t.Errorf("err = %v; want a 'still locked' remediation", err)
	}
	if sess.ranContaining("genkeys") {
		t.Error("genkeys ran despite the gate still being locked")
	}

	// Each account has its own file. The text for root's must not lead to that of
	// the account in servers.json.
	_, err = RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod", User: "root", Host: "h.example.net", Port: 2222})
	for _, want := range []string{"still locked for root ", "from root@h.example.net:~/.ssh/authorized_keys", "`sshgate xfer-rotate prod root@h.example.net:2222`"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("another login: %v; want %q", err, want)
		}
	}
}

// TestRotateXferKeys_Tier1Rejected: a read-only alias has no transfer keys.
func TestRotateXferKeys_Tier1Rejected(t *testing.T) {
	cfg, _ := provisionMaterials(t)
	seedServer(t, cfg, "edge", "SHA256:ro", true)
	_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "edge"})
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("err = %v; want a Tier-1 read-only refusal", err)
	}
}

// TestRotateXferKeys_FingerprintMismatchAborts: a host whose captured fp differs
// from the stored one aborts (never rotate against a new identity).
func TestRotateXferKeys_FingerprintMismatchAborts(t *testing.T) {
	cfg, pub := provisionMaterials(t)
	seedServer(t, cfg, "prod", "SHA256:expected", false)
	sess := &fakeBootstrapSession{catAuthKeys: plainPastedLine(t, pub)}
	installFakeBootstrapSession(t, sess, "SHA256:different") // dialed fp != stored

	_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
	if err == nil {
		t.Fatal("RotateXferKeys = nil; want a host-key-change abort")
	}
	if !strings.Contains(err.Error(), "changed") {
		t.Errorf("err = %v; want a host-key-changed abort", err)
	}
	if sess.ranContaining("genkeys") {
		t.Error("genkeys ran despite a fingerprint mismatch")
	}
}

// TestRotateXferKeys_UnknownAlias errors cleanly.
func TestRotateXferKeys_UnknownAlias(t *testing.T) {
	cfg, _ := provisionMaterials(t)
	seedServer(t, cfg, "prod", "SHA256:rot", false)
	_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "ghost"})
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Errorf("err = %v; want a not-registered error", err)
	}
}
