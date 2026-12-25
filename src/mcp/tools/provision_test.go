package tools

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"golang.org/x/crypto/ssh"
)

// errSSHUnableToAuthenticate returns a representative golang.org/x/crypto/ssh
// handshake error so the dial-auth-failure remediation branch is exercised
// without a live sshd.
func errSSHUnableToAuthenticate() error {
	return errors.New("tools: bootstrap dial: ssh handshake: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey]")
}

// White-box tests for the human-only CLI provisioning path. They reuse the
// fakeBootstrapSession / khSSH / installFakeBootstrapSession seams defined in
// add_server_bootstrap_test.go so the dial-upload-rewrite-rollback flow is
// reachable without a live sshd or sudo.
//
// The ONE behavioural delta from AddServer is that Provision dials with the
// SSHGate dedicated PRIVATE key (the human pasted the plain public key first),
// and the rewrite REPLACES that same key's plain line with the restricted
// forced-command line. We test that delta carefully.

// ---------------------------------------------------------------------
// EnsureSSHGateKeypair
// ---------------------------------------------------------------------

// TestEnsureSSHGateKeypair_GeneratesWhenAbsent: a fresh key path gets a new
// ed25519 keypair with the right perms (priv 0600, pub 0644, dir 0700), and
// the returned line is the bare ssh-ed25519 public-key line.
func TestEnsureSSHGateKeypair_GeneratesWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ssh", "sshgate_ed25519")

	line, err := EnsureSSHGateKeypair(keyPath)
	if err != nil {
		t.Fatalf("EnsureSSHGateKeypair: %v", err)
	}
	if !strings.HasPrefix(line, "ssh-ed25519 ") {
		t.Errorf("public-key line = %q; want an ssh-ed25519 line", line)
	}
	if strings.Contains(line, "command=") {
		t.Errorf("public-key line %q must be the BARE key, not the restricted line", line)
	}
	if strings.Contains(line, "\n") {
		t.Errorf("public-key line %q must be a single line (no trailing newline)", line)
	}

	// Private key perms 0600.
	pi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if pi.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %#o; want 0600", pi.Mode().Perm())
	}
	// Public key perms 0644.
	pubInfo, err := os.Stat(keyPath + ".pub")
	if err != nil {
		t.Fatalf("stat public key: %v", err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Errorf("public key mode = %#o; want 0644", pubInfo.Mode().Perm())
	}
	// Dir perms 0700.
	di, err := os.Stat(filepath.Dir(keyPath))
	if err != nil {
		t.Fatalf("stat ssh dir: %v", err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("ssh dir mode = %#o; want 0700", di.Mode().Perm())
	}

	// The private key must parse as a valid OpenSSH ed25519 key, and its
	// public half must match the printed line.
	body, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(body)
	if err != nil {
		t.Fatalf("private key does not parse: %v", err)
	}
	wantKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	// The printed line is the bare key plus the canonical comment.
	if line != wantKey+" sshgate-dedicated" {
		t.Errorf("printed line %q does not match the private key's public half %q (+comment)", line, wantKey)
	}
}

// TestEnsureSSHGateKeypair_Idempotent: a second call must NOT regenerate the
// key (same bytes returned), so re-running `sshgate pubkey` is safe.
func TestEnsureSSHGateKeypair_Idempotent(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "ssh", "sshgate_ed25519")

	first, err := EnsureSSHGateKeypair(keyPath)
	if err != nil {
		t.Fatalf("first EnsureSSHGateKeypair: %v", err)
	}
	privBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	second, err := EnsureSSHGateKeypair(keyPath)
	if err != nil {
		t.Fatalf("second EnsureSSHGateKeypair: %v", err)
	}
	if first != second {
		t.Errorf("idempotent call returned a different line:\n first=%q\nsecond=%q", first, second)
	}
	privAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(privBefore) != string(privAfter) {
		t.Error("private key was regenerated on the second call; must be idempotent")
	}
}

// ---------------------------------------------------------------------
// Provision — helper to write a real SSHGate private key
// ---------------------------------------------------------------------

// writeSSHGateKeypair writes a real 0600 OpenSSH ed25519 private key plus its
// 0644 .pub at <dir>/ssh/sshgate_ed25519[.pub] and returns the private path
// and the parsed public key (so tests can seed the pasted plain line / the
// canonical restricted line).
func writeSSHGateKeypair(t *testing.T) (privPath string, pub ssh.PublicKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(dir, "sshgate_ed25519")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath+".pub", ssh.MarshalAuthorizedKey(sshPub), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, sshPub
}

// provisionMaterials writes the gate binary + gate.pub locally and returns a
// provisionCfg pointing the gate-material paths and the SSHGate private key
// path at real files.
func provisionMaterials(t *testing.T) (provisionCfg, ssh.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	gateBin := filepath.Join(dir, "sshgate-gate-linux-amd64")
	if err := os.WriteFile(gateBin, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gatePub := filepath.Join(dir, "gate.pub")
	if err := os.WriteFile(gatePub, []byte("gate-signing-pubkey-bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	privPath, pub := writeSSHGateKeypair(t)
	cfg := provisionCfg{
		GateBinaryPath: gateBin,
		GatePubPath:    gatePub,
		SSHGateKeyPath: privPath,
		SSHGatePubPath: privPath + ".pub",
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		ServersPath:    filepath.Join(t.TempDir(), "servers.json"),
	}
	return cfg, pub
}

// plainPastedLine builds the bare (unrestricted) authorized_keys line a human
// would paste from `sshgate pubkey`, optionally surrounded by other keys.
func plainPastedLine(t *testing.T, pub ssh.PublicKey) []byte {
	t.Helper()
	return ssh.MarshalAuthorizedKey(pub) // ssh-ed25519 AAAA... comment\n
}

// ---------------------------------------------------------------------
// Provision — happy paths
// ---------------------------------------------------------------------

// TestProvision_ReadOnlyHappyPath drives the tier-1 CLI add: dial with the
// SSHGate key, upload gate (NO gate.pub), doctor --pin, rewrite the pasted
// plain line into the restricted line, verify, register read_only=true.
func TestProvision_ReadOnlyHappyPath(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	// Point gate.pub at a nonexistent file to PROVE tier-1 never reads it.
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-gate-pub")

	host := newLocalShellHost(t, pub, "SHA256:ro")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "ro1",
		Host:     "ro.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("Provision (read-only): %v", err)
	}
	if !out.ReadOnlyMode {
		t.Error("ReadOnlyMode = false; want true for tier-1")
	}
	if out.Fingerprint != madeFingerprint("SHA256:ro") {
		t.Errorf("Fingerprint = %q; want the captured dial fingerprint", out.Fingerprint)
	}
	if !out.VerifiedOK {
		t.Error("VerifiedOK = false; want true")
	}
	// gate.pub must NOT exist on the host in tier-1 read-only mode.
	if _, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "gate.pub")); !os.IsNotExist(err) {
		t.Errorf("gate.pub present in tier-1 read-only mode (err=%v)", err)
	}
	// gate binary + pin + authorized_keys rewrite must be in place, lock released.
	if _, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "gate")); err != nil {
		t.Errorf("gate binary missing in tier-1: %v", err)
	}
	if host.lockExists() {
		t.Error("provisioning lock still exists after successful add")
	}
	auBody, err := host.readAuthKeys()
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if !hasRestrictedEntryForKey(auBody, pub, remoteGateBin) {
		t.Error("rewritten authorized_keys lacks the canonical forced-command entry")
	}
	if host := keyComment(machineName()); host == "" || !strings.HasSuffix(string(auBody), " "+host+"\n") {
		t.Errorf("the key line doesn't end with this machine's name %q", host)
	}
	if hasPlainLineForKey(auBody, pub) {
		t.Error("rewritten authorized_keys still has a PLAIN (unrestricted) line for the sshgate key")
	}

	// Registry on disk holds the read-only entry with complete capability snapshot.
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatalf("reload registry: %v", err)
	}
	if e, ok := reg.Get("ro1"); !ok {
		t.Error("registry missing tier-1 alias")
	} else if !e.ReadOnly {
		t.Error("registry entry not marked read-only for tier-1 add")
	} else if e.Fingerprint != madeFingerprint("SHA256:ro") {
		t.Errorf("registry entry Fingerprint = %q; want the pinned dial fingerprint SHA256:ro", e.Fingerprint)
	} else if e.HostCapability == nil || !e.HostCapability.Pinned {
		t.Errorf("registry entry missing pinned HostCapability: %+v", e.HostCapability)
	}
}

// genKeysReadbackBlock builds a valid SSHGATE_XFER_PUBKEYS_BEGIN/END readback
// block (with a leading motd line, to prove the parser tolerates banner noise)
// from a fresh box+id keypair, returning the block bytes plus the two canonical
// public lines so a test can assert the parsed ProvisionOutput fields.
func genKeysReadbackBlock(t *testing.T) (block []byte, boxLine, idLine string) {
	t.Helper()
	bk, err := xfer.GenerateBoxKey()
	if err != nil {
		t.Fatalf("gen box: %v", err)
	}
	ik, err := xfer.GenerateIDKey()
	if err != nil {
		t.Fatalf("gen id: %v", err)
	}
	boxLine = bk.PublicText()
	idLine = ik.PublicText()
	block = []byte("Welcome to the host (motd noise)\n" +
		"SSHGATE_XFER_PUBKEYS_BEGIN\n" + boxLine + "\n" + idLine + "\n" + "SSHGATE_XFER_PUBKEYS_END\n")
	return block, boxLine, idLine
}

// TestProvision_WriteHappyPath drives the tier-2 CLI add: gate.pub IS uploaded
// and read_only=false, and the genkeys leg's readback populates the transfer
// pubkey fields.
func TestProvision_WriteHappyPath(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	block, wantBox, wantID := genKeysReadbackBlock(t)
	spec.GenKeysOut = string(block)
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:rw")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "prod",
		Host:  "h.example.com",
		Port:  2222,
		User:  "deploy",
	})
	if err != nil {
		t.Fatalf("Provision (write): %v", err)
	}
	if out.ReadOnlyMode {
		t.Error("ReadOnlyMode = true; want false for tier-2")
	}
	if out.XferBoxPub != wantBox {
		t.Errorf("XferBoxPub = %q; want %q", out.XferBoxPub, wantBox)
	}
	if out.XferIDPub != wantID {
		t.Errorf("XferIDPub = %q; want %q", out.XferIDPub, wantID)
	}
	if info, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "gate.pub")); err != nil {
		t.Errorf("gate.pub was not installed (tier-2 must push it): %v", err)
	} else if info.Mode().Perm() != 0o644 {
		t.Errorf("gate.pub mode = %#o; want 0644", info.Mode().Perm())
	}
	if out.Port != 2222 {
		t.Errorf("output Port = %d; want 2222", out.Port)
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := reg.Get("prod"); !ok {
		t.Error("registry missing alias")
	} else if e.ReadOnly {
		t.Error("registry entry marked read-only for a tier-2 add")
	} else if e.Port != 2222 || e.User != "deploy" || e.Host != "h.example.com" {
		t.Errorf("registry entry fields wrong: %+v", e)
	} else if e.Fingerprint != madeFingerprint("SHA256:rw") {
		t.Errorf("registry entry Fingerprint = %q; want the pinned dial fingerprint SHA256:rw", e.Fingerprint)
	}
	if out.Fingerprint != madeFingerprint("SHA256:rw") {
		t.Errorf("output Fingerprint = %q; want SHA256:rw", out.Fingerprint)
	}
}

// TestProvision_WriteRequiresGatePub: tier-2 (write) fresh install with the
// local gate.pub absent must error clearly before staging anything remotely.
func TestProvision_WriteRequiresGatePub(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent-gate-pub")

	host := newLocalShellHost(t, pub, "SHA256:nogatepub")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "needpub",
		Host:  "h.example.com",
		User:  "u",
	})
	if err == nil {
		t.Fatal("Provision = nil; want an error for missing gate.pub in write mode")
	}
	if !strings.Contains(err.Error(), "gate signing public key") && !strings.Contains(err.Error(), "read-only") {
		t.Errorf("err = %v; want a clear missing-gate.pub / pass-read-only message", err)
	}
	if host.gateDirExists() {
		t.Error("~/.sshgate-gate was created despite missing gate.pub")
	}
	if host.lockExists() {
		t.Error("unused lock was left behind after missing gate.pub fail-fast")
	}
}

// ---------------------------------------------------------------------
// Provision — rewrite correctness (plain -> restricted, others untouched)
// ---------------------------------------------------------------------

// TestProvision_RewriteReplacesPlainKeepsOthers: an authorized_keys containing
// the pasted PLAIN sshgate line PLUS an unrelated key must come out with the
// sshgate key restricted, the plain duplicate gone, and the unrelated key
// verbatim.
func TestProvision_RewriteReplacesPlainKeepsOthers(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))

	otherPubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := ssh.NewPublicKey(otherPubRaw)
	if err != nil {
		t.Fatal(err)
	}
	otherLine := ssh.MarshalAuthorizedKey(otherPub)

	existing := append(append([]byte(nil), otherLine...), plainPastedLine(t, pub)...)

	host := newLocalShellHost(t, pub, "SHA256:rewrite")
	host.writeAuthKeys(existing)
	host.install()

	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent")
	_, err = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "rw",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	auBody, err := host.readAuthKeys()
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if !hasRestrictedEntryForKey(auBody, pub, remoteGateBin) {
		t.Error("sshgate key is not restricted in the rewritten file")
	}
	if hasPlainLineForKey(auBody, pub) {
		t.Error("plain sshgate line survived the rewrite")
	}
	if !strings.Contains(string(auBody), strings.TrimRight(string(otherLine), "\n")) {
		t.Error("unrelated authorized_keys line was not preserved verbatim")
	}
}

// TestProvision_Idempotent: re-running against an already-gated host whose
// authorized_keys has the restricted entry must skip staging/rewrite and just
// verify + register.
func TestProvision_Idempotent(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:idem")
	host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "again",
		Host:  "h.example.com",
		User:  "u",
	})
	if err != nil {
		t.Fatalf("Provision (idempotent): %v", err)
	}
	if !out.Idempotent {
		t.Error("Idempotent = false; want true when the restricted entry already exists")
	}
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "upload" || ev.Kind == "run_stdin" {
			t.Errorf("idempotent re-run performed upload %+v; want 0 uploads", ev)
		}
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("again"); !ok {
		t.Error("registry missing alias after idempotent re-run")
	}
}

// TestProvision_ProbeIdempotent_GateAnswers: when the SSHGATE_VERSION probe on
// the dedicated-key dial is answered by a live gate, Provision takes the
// nonmutating recovery path without reading authorized_keys or uploading files.
func TestProvision_ProbeIdempotent_GateAnswers(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.VersionRev = "abc123def456"
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)

	host := newLocalShellHost(t, pub, "SHA256:probeidem")
	host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "readd",
		Host:  "h.example.com",
		User:  "u",
	})
	if err != nil {
		t.Fatalf("Provision (probe-idempotent): %v", err)
	}
	if !out.Idempotent {
		t.Error("Idempotent = false; want true when a gate answers the version probe")
	}
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "upload" || ev.Kind == "run_stdin" {
			t.Errorf("probe-idempotent re-run uploaded %+v; want 0", ev)
		}
		if ev.Kind == "run" && strings.Contains(ev.Cmd, "authorized_keys") {
			t.Errorf("probe-idempotent path touched authorized_keys: %q", ev.Cmd)
		}
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := reg.Get("readd"); !ok {
		t.Error("registry missing alias after probe-idempotent re-run")
	} else if e.Fingerprint != madeFingerprint("SHA256:probeidem") {
		t.Errorf("registry entry Fingerprint = %q; want the pinned dial fingerprint SHA256:probeidem", e.Fingerprint)
	}
	if out.Fingerprint != madeFingerprint("SHA256:probeidem") {
		t.Errorf("output Fingerprint = %q; want SHA256:probeidem", out.Fingerprint)
	}
}

// TestProvision_ReconcileTierToHost is the #62 tier-reconcile.
func TestProvision_ReconcileTierToHost(t *testing.T) {
	cases := []struct {
		name         string
		omitTier     bool
		forceTier    string
		flagReadOnly bool
		wantReadOnly bool
		wantNote     bool
		noteContains string
	}{
		{
			name:         "host ro overrides absent flag",
			forceTier:    "ro",
			flagReadOnly: false,
			wantReadOnly: true,
			wantNote:     true,
			noteContains: "read-only (Tier-1)",
		},
		{
			name:         "host rw overrides --read-only",
			forceTier:    "rw",
			flagReadOnly: true,
			wantReadOnly: false,
			wantNote:     true,
			noteContains: "signed-write (Tier-2)",
		},
		{
			name:         "matching tier: no note, no override",
			forceTier:    "ro",
			flagReadOnly: true,
			wantReadOnly: true,
			wantNote:     false,
		},
		{
			name:         "old gate omits tier=: faith-based, no reconcile",
			omitTier:     true,
			flagReadOnly: false,
			wantReadOnly: false,
			wantNote:     false,
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.OmitTierToken = c.omitTier
			spec.ForceTier = c.forceTier
			cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:reconcile")
			host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
			if c.forceTier == "ro" {
				gatePub = nil
			}
			host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
			host.install()

			out, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:    "recon",
				Host:     "h.example.com",
				User:     "u",
				ReadOnly: c.flagReadOnly,
			})
			if err != nil {
				t.Fatalf("Provision: %v", err)
			}
			if !out.Idempotent {
				t.Fatal("Idempotent = false; want true (gate answered the probe)")
			}
			if out.ReadOnlyMode != c.wantReadOnly {
				t.Errorf("out.ReadOnlyMode = %v; want %v", out.ReadOnlyMode, c.wantReadOnly)
			}
			reg, err := registry.New(cfg.ServersPath)
			if err != nil {
				t.Fatal(err)
			}
			e, ok := reg.Get("recon")
			if !ok {
				t.Fatal("registry missing alias after reconcile re-add")
			}
			if e.ReadOnly != c.wantReadOnly {
				t.Errorf("registered ReadOnly = %v; want %v (host truth)", e.ReadOnly, c.wantReadOnly)
			}
			if c.wantNote {
				if out.TierNote == "" {
					t.Fatal("TierNote is empty; want a loud override NOTE")
				}
				if !strings.Contains(out.TierNote, "recon") {
					t.Errorf("TierNote %q does not name the alias", out.TierNote)
				}
				if c.noteContains != "" && !strings.Contains(out.TierNote, c.noteContains) {
					t.Errorf("TierNote %q missing %q", out.TierNote, c.noteContains)
				}
				if strings.Contains(out.TierNote, "/sshgate:revoke") {
					t.Errorf("TierNote %q gives circular /sshgate:revoke advice", out.TierNote)
				}
			} else if out.TierNote != "" {
				t.Errorf("TierNote = %q; want empty (tiers matched or no tier token)", out.TierNote)
			}
		})
	}
}

// TestProvision_ProbeFails_FreshFlowUnchanged: when the SSHGATE_VERSION probe
// returns a confirmed plain-shell exit 127 ("command not found"), Provision
// proceeds with the fresh-provision flow cleanly.
func TestProvision_ProbeFails_FreshFlowUnchanged(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:fresh")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "fresh",
		Host:  "h.example.com",
		User:  "u",
	})
	if err != nil {
		t.Fatalf("Provision (probe fails → fresh flow): %v", err)
	}
	if out.Idempotent {
		t.Error("Idempotent = true; want false on a fresh host")
	}
	if _, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "gate")); err != nil {
		t.Errorf("gate binary missing on the fresh flow: %v", err)
	}
	auBody, err := host.readAuthKeys()
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if !hasRestrictedEntryForKey(auBody, pub, remoteGateBin) {
		t.Error("rewritten authorized_keys lacks the canonical forced-command entry")
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("fresh"); !ok {
		t.Error("registry missing alias after fresh provision")
	}
}

// ---------------------------------------------------------------------
// Provision — rollback
// ---------------------------------------------------------------------

// TestProvision_VerifyFailureRollsBack: setup completes but the verify probe
// does not return SSHGATE_OK; Provision must roll back authorized_keys from
// the attempt-private backup and remove the owned gate dir, and NOT register.
func TestProvision_VerifyFailureRollsBack(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.ProbeOut = "nope"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent")

	origAuth := plainPastedLine(t, pub)
	host := newLocalShellHost(t, pub, "SHA256:verifyfail")
	host.writeAuthKeys(origAuth)
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "bad",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision = nil; want a verify-probe failure")
	}
	if !strings.Contains(err.Error(), "SSHGATE_OK") {
		t.Errorf("err = %v; want a verify-probe SSHGATE_OK failure", err)
	}
	afterAuth, rerr := host.readAuthKeys()
	if rerr != nil || string(afterAuth) != string(origAuth) {
		t.Errorf("authorized_keys not restored verbatim: got=%q want=%q err=%v", afterAuth, origAuth, rerr)
	}
	if host.gateDirExists() {
		t.Error("rollback did not remove the owned gate dir")
	}
	if host.lockExists() {
		t.Error("provisioning lock not released after clean rollback")
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("bad"); ok {
		t.Error("registry holds the alias after a failed verify; it must be untouched")
	}
}

// ---------------------------------------------------------------------
// Provision — bad-bootstrap (did you paste the key?)
// ---------------------------------------------------------------------

// TestProvision_DialAuthFailureActionable: a dial/auth failure must surface the
// "did you paste the sshgate pubkey into the host's authorized_keys" hint
// rather than a bare SSH error.
func TestProvision_DialAuthFailureActionable(t *testing.T) {
	cfg, _ := provisionMaterials(t)
	installFailingBootstrapDial(t, errSSHUnableToAuthenticate())

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "authfail",
		Host:     "h.example.com",
		User:     "deploy",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision = nil; want an actionable dial-auth failure")
	}
	if !strings.Contains(err.Error(), "authorized_keys") {
		t.Errorf("err = %v; want the 'paste the key into authorized_keys' hint", err)
	}
	if !strings.Contains(err.Error(), "sshgate pubkey") {
		t.Errorf("err = %v; want a reference to `sshgate pubkey`", err)
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("authfail"); ok {
		t.Error("registry holds the alias after a dial failure")
	}
}

// ---------------------------------------------------------------------
// Provision — validation + already-registered
// ---------------------------------------------------------------------

func TestProvision_BadAlias(t *testing.T) {
	cfg, _ := provisionMaterials(t)
	for _, bad := range []string{"", "1abc", "Abc", "has space", "way-too-long-alias-name-exceeding-the-cap-x"} {
		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    bad,
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		})
		if err == nil {
			t.Errorf("Provision(alias=%q) = nil; want an alias validation error", bad)
		}
	}
}

func TestProvision_AlreadyRegistered(t *testing.T) {
	cfg, _ := provisionMaterials(t)
	// Pre-seed the registry on disk.
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add("dup", registry.Entry{Host: "old", Port: 22, User: "u"}); err != nil {
		t.Fatal(err)
	}

	_, err = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "dup",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision = nil; want an already-registered refusal")
	}
	if !strings.Contains(err.Error(), "already registered") {
		t.Errorf("err = %v; want an 'already registered' refusal", err)
	}
}

// ---------------------------------------------------------------------
// Adversarial security regressions (review findings)
// ---------------------------------------------------------------------

// countRestrictedEntries returns how many lines in authorized_keys carry the
// canonical forced-command prefix for pub. The rewrite must always leave
// EXACTLY one — never zero (key unusable) and never more (duplicate gate lines).
func countRestrictedEntries(t *testing.T, authKeys []byte, pub ssh.PublicKey) int {
	t.Helper()
	wantBytes := pub.Marshal()
	wantPrefix := fmtCommandPrefix()
	n := 0
	for _, line := range strings.Split(string(authKeys), "\n") {
		if !strings.HasPrefix(line, wantPrefix) {
			continue
		}
		if lineMatchesKey(line, wantBytes) {
			n++
		}
	}
	return n
}

// fmtCommandPrefix mirrors the exact restricted-line prefix the rewrite emits.
func fmtCommandPrefix() string {
	return strings.Replace(commandForcingFmt, "%s", remoteGateBin, 1)
}

// TestProvision_HIGH1_RestrictedPlusPlainForcesRewrite is the HIGH-1
// regression. authorized_keys contains BOTH the canonical restricted line AND
// a stray PLAIN duplicate of the SAME sshgate key (the human pasted twice, or
// a prior partial run left both). The old idempotency probe (restricted-entry
// present => skip) would treat this as "already set up" and leave the plain
// line LIVE — a full-shell credential — while registering the server verified.
//
// Provision MUST instead force the rewrite, producing authorized_keys with NO
// plain line for the key and EXACTLY ONE restricted entry.
func TestProvision_HIGH1_RestrictedPlusPlainForcesRewrite(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent")

	// Seed BOTH: a stray plain duplicate FIRST (so sshd authenticates plain)
	// plus the canonical restricted line, with an existing gate (O3 repair).
	restricted := canonicalAuthKeysLine(t, pub)
	plain := plainPastedLine(t, pub)
	existing := append(append([]byte(nil), plain...), restricted...)

	if !hasRestrictedEntryForKey(existing, pub, remoteGateBin) {
		t.Fatal("test seed lacks the restricted entry")
	}
	if !hasPlainLineForKey(existing, pub) {
		t.Fatal("test seed lacks the coexisting plain duplicate")
	}

	host := newLocalShellHost(t, pub, "SHA256:high1")
	host.writeAuthKeys(existing)
	host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "high1",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if out.Idempotent {
		t.Fatal("Idempotent = true despite a coexisting PLAIN line; the rewrite was skipped and the full-shell key survives (HIGH-1)")
	}
	if !out.PreservationRepair {
		t.Fatal("PreservationRepair = false; want true for existing gate + duplicate key")
	}
	auBody, err := host.readAuthKeys()
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if hasPlainLineForKey(auBody, pub) {
		t.Error("PLAIN (full-shell) sshgate line survived; HIGH-1 not fixed")
	}
	if !hasRestrictedEntryForKey(auBody, pub, remoteGateBin) {
		t.Error("restricted entry missing after the forced rewrite")
	}
	if n := countRestrictedEntries(t, auBody, pub); n != 1 {
		t.Errorf("restricted entries = %d; want exactly 1 after the rewrite", n)
	}
}

func TestProvision_HIGH2_VerifyFailureSurfacesPlainKeyRemediation(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.ProbeOut = "nope"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent")

	host := newLocalShellHost(t, pub, "SHA256:high2verify")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "high2",
		Host:     "target.example.com",
		User:     "deploy",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision = nil; want a verify failure with remediation")
	}
	msg := err.Error()
	if !strings.Contains(msg, "target.example.com") {
		t.Errorf("err = %v; want the host named for actionability", err)
	}
	if !strings.Contains(msg, "FULL SHELL") {
		t.Errorf("err = %v; want the explicit FULL SHELL warning", err)
	}
	if !strings.Contains(msg, "PLAIN") {
		t.Errorf("err = %v; want the PLAIN pasted-line remediation", err)
	}
	if !strings.Contains(msg, "authorized_keys") {
		t.Errorf("err = %v; want the authorized_keys file referenced", err)
	}
	if !strings.Contains(msg, "SSHGATE_OK") {
		t.Errorf("err = %v; want the underlying verify cause preserved", err)
	}
}

func TestProvision_HIGH2_RollbackRestoreFailureEscalates(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.ProbeOut = "nope"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent")

	host := newLocalShellHost(t, pub, "SHA256:high2restore")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
		if strings.Contains(cmd, `authkeys.restore.tmp`) {
			return true, nil, []byte("restore failed"), &RemoteExitError{Code: 1, Stderr: "restore failed"}
		}
		return false, nil, nil, nil
	}
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "high2b",
		Host:     "danger.example.com",
		User:     "deploy",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision = nil; want an escalated rollback-failure error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "ROLLBACK ALSO FAILED") {
		t.Errorf("err = %v; want the escalated 'ROLLBACK ALSO FAILED' message", err)
	}
	if !strings.Contains(msg, "manually inspect") {
		t.Errorf("err = %v; want the 'manually inspect' instruction", err)
	}
	if !strings.Contains(msg, "danger.example.com") {
		t.Errorf("err = %v; want the host named for actionability", err)
	}
	if !strings.Contains(msg, "un-restricted") {
		t.Errorf("err = %v; want the un-restricted-key warning", err)
	}
}

func TestProvision_RewriteRobustness_CRLFOptionsDuplicate(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	cfg.GatePubPath = filepath.Join(t.TempDir(), "absent")

	otherRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := ssh.NewPublicKey(otherRaw)
	if err != nil {
		t.Fatal(err)
	}
	otherLine := strings.TrimRight(string(ssh.MarshalAuthorizedKey(otherPub)), "\n")
	bare := strings.TrimRight(string(ssh.MarshalAuthorizedKey(pub)), "\n")

	withOptions := `from="10.0.0.0/8" ` + bare
	seed := withOptions + "\r\n" +
		otherLine + "\r\n" +
		bare + "\r\n"
	existing := []byte(seed)

	if !hasPlainLineForKey(existing, pub) {
		t.Fatal("seed should contain at least one plain sshgate line")
	}

	host := newLocalShellHost(t, pub, "SHA256:robust")
	host.writeAuthKeys(existing)
	host.install()

	_, err = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "robust",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	auBody, err := host.readAuthKeys()
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if hasPlainLineForKey(auBody, pub) {
		t.Error("a PLAIN sshgate line (CRLF / options / duplicate) survived the rewrite")
	}
	if !hasRestrictedEntryForKey(auBody, pub, remoteGateBin) {
		t.Error("restricted entry missing after the rewrite")
	}
	if n := countRestrictedEntries(t, auBody, pub); n != 1 {
		t.Errorf("restricted entries = %d; want exactly 1 (both pastes collapse to one)", n)
	}
	if !lineSetHasKey(auBody, otherPub) {
		t.Error("unrelated authorized_keys key was not preserved")
	}
}

// lineSetHasKey reports whether any line in authKeys parses to otherPub.
func lineSetHasKey(authKeys []byte, otherPub ssh.PublicKey) bool {
	want := otherPub.Marshal()
	for _, line := range strings.Split(string(authKeys), "\n") {
		if lineMatchesKey(line, want) {
			return true
		}
	}
	return false
}
