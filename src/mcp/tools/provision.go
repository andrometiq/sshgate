package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// This file implements the HUMAN-ONLY CLI provisioning path (the `sshgate`
// binary's `pubkey` and `add` subcommands). It lives in the tools package so
// it can reuse the shared auto-setup machinery — runAutoSetup,
// rewriteAuthorizedKeys, hasRestrictedEntryForKey, the backup + rollback, and
// the bootstrapSession seam — rather than duplicating any of it.
//
// Provision dials with the SSHGate dedicated key itself — the human has
// already pasted its PLAIN public key into the target's authorized_keys
// out-of-band — and the rewrite REPLACES that same key's plain line with the
// restricted forced-command line, locking the key down. From then on the key
// is gated. rewriteAuthorizedKeys removes ANY line matching the key (plain or
// restricted) and re-emits exactly one restricted line, so the
// plain→restricted replacement falls out for free.

// EnsureSSHGateKeypair makes sure the SSHGate dedicated ed25519 keypair exists
// at keyPath (private, mode 0600) and keyPath+".pub" (mode 0644), generating
// it if absent. The parent directory is created mode 0700. It returns the
// bare authorized_keys public-key LINE (e.g. "ssh-ed25519 AAAA... sshgate-dedicated")
// with no trailing newline — this is exactly what the human pastes into a
// target server's ~/.ssh/authorized_keys.
//
// Idempotent: if the private key already exists, it is parsed (not
// regenerated) and its public half is returned; a missing or stale .pub is
// re-derived from the private key. No sudo, no key rotation.
func EnsureSSHGateKeypair(keyPath string) (string, error) {
	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", dir, err)
	}

	// Existing key: parse and return its public half (idempotent).
	if body, err := os.ReadFile(keyPath); err == nil {
		signer, perr := ssh.ParsePrivateKey(body)
		if perr != nil {
			return "", fmt.Errorf("parse existing key %s: %w", keyPath, perr)
		}
		return ensurePubFile(keyPath, signer.PublicKey())
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("read %s: %w", keyPath, err)
	}

	// Generate a fresh ed25519 keypair (matches `ssh-keygen -t ed25519 -C
	// sshgate-dedicated` the setup flow used to shell out to).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "sshgate-dedicated")
	if err != nil {
		return "", fmt.Errorf("marshal private key: %w", err)
	}
	// Write the private key with 0600 from creation (O_EXCL so we never
	// clobber a key that appeared between the stat and the write).
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create %s: %w", keyPath, err)
	}
	if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
		f.Close()
		return "", fmt.Errorf("write %s: %w", keyPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", keyPath, err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return ensurePubFile(keyPath, sshPub)
}

// ensurePubFile writes the OpenSSH-format public-key line for pub to
// keyPath+".pub" (mode 0644) with the canonical "sshgate-dedicated" comment,
// and returns the line (trimmed of the trailing newline).
func ensurePubFile(keyPath string, pub ssh.PublicKey) (string, error) {
	// MarshalAuthorizedKey emits "ssh-ed25519 AAAA...\n" with no comment;
	// append the canonical comment so the pasted line is self-describing.
	raw := strings.TrimRight(string(ssh.MarshalAuthorizedKey(pub)), "\n")
	line := raw + " sshgate-dedicated"
	if err := os.WriteFile(keyPath+".pub", []byte(line+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("write %s.pub: %w", keyPath, err)
	}
	return line, nil
}

// hasPlainLineForKey reports whether existing contains a line for pubkey that
// is NOT the canonical restricted forced-command entry — i.e. a plain
// (unrestricted) duplicate of the SSHGate key that the rewrite must remove.
// Used by Provision's tests to assert the plain line is gone after the
// rewrite, and a useful internal invariant.
func hasPlainLineForKey(existing []byte, pubkey ssh.PublicKey) bool {
	if pubkey == nil {
		return false
	}
	wantBytes := pubkey.Marshal()
	wantPrefix := fmt.Sprintf(commandForcingFmt, remoteGateBin)

	sc := bufio.NewScanner(bytes.NewReader(existing))
	buf := make([]byte, 0, 256*1024)
	sc.Buffer(buf, 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !lineMatchesKey(line, wantBytes) {
			continue
		}
		if !strings.HasPrefix(line, wantPrefix) {
			return true
		}
	}
	return false
}

// provisionCfg gathers the local paths the CLI consults. Unlike addServerCfg
// (which leans on the Runner's wired SSH client + registry), Provision is a
// standalone entry point invoked by the `sshgate` binary, so it carries every
// path it needs explicitly. The binary's command layer fills these from
// configRoot()/$XDG_CONFIG_HOME before calling Provision.
type provisionCfg struct {
	// GateBinaryPath is the local cross-compiled gate binary
	// (sshgate-gate-linux-amd64).
	GateBinaryPath string
	// GatePubPath is the local signer public key (pubkey-distrib/gate.pub).
	// Required for write (tier-2) adds; ignored for --read-only.
	GatePubPath string
	// SSHGateKeyPath is the SSHGate dedicated PRIVATE key — the credential
	// the CLI dials with (mode 0600).
	SSHGateKeyPath string
	// SSHGatePubPath is the SSHGate dedicated PUBLIC key, used to locate +
	// rewrite the pasted plain line into the restricted line.
	SSHGatePubPath string
	// KnownHostsPath is the TOFU known_hosts store (shared with the MCP).
	KnownHostsPath string
	// ServersPath is the registry the CLI writes (the SAME servers.json the
	// MCP reads).
	ServersPath string
}

// ProvisionConfig is the exported alias the binary uses to build a provisionCfg.
type ProvisionConfig = provisionCfg

// ProvisionInput is the parsed `sshgate add` request.
type ProvisionInput struct {
	Alias    string
	Host     string
	Port     int
	User     string
	ReadOnly bool
	// Net is the explicitly requested jail network policy ("deny" or "allow"),
	// or "" when --net was omitted. Fresh installs default "" to "deny";
	// already-gated recovery and preservation repair never silently apply that
	// default to an existing pin.
	Net string
	// AcceptClassifierOnly opts in to classifier-only reads when a genuine
	// unpinned Absent host cannot run the kernel read jail (O1/O2).
	AcceptClassifierOnly bool
}

// ProvisionOutput summarises a successful `sshgate add`.
type ProvisionOutput struct {
	Alias              string
	Host               string
	Port               int
	User               string
	Fingerprint        string
	BinaryPath         string
	VerifiedOK         bool
	Idempotent         bool
	PreservationRepair bool
	ReadOnlyMode       bool
	// ClassifierOnlyAccepted is true when O1/O2 classifier-only admission was
	// used on a host without a usable kernel read jail.
	ClassifierOnlyAccepted bool
	// HostCapability is the final forced-session SSHGATE_JAIL observation
	// persisted for this host (complete or {"enforcement":"unknown"}).
	HostCapability capability.View
	// XferBoxPub / XferIDPub are the canonical box/id transfer PublicText lines
	// generated on the host by `gate genkeys` during a fresh Tier-2 add (parsed +
	// validated from the readback). Both are "" on a Tier-1, recovery, or
	// preservation-repair add.
	XferBoxPub string
	XferIDPub  string
	// TierNote is a loud, human-facing NOTE set ONLY on a recovery/repair re-add
	// whose --read-only flag disagreed with host truth (#62).
	TierNote string
	// PolicyNote describes noteworthy admission context (e.g., classifier-only
	// effective networking with no pin established, or O2 signed-repair recovery).
	PolicyNote string
	// CleanupPending is non-empty when registry insertion committed cleanly but
	// releasing ~/.sshgate-provision.lock afterwards failed. The registration
	// and remote installation are preserved (never rolled back).
	CleanupPending string
}

// Provision is the human-only CLI add. It dials the target with the SSHGate
// dedicated key, distinguishes already-gated recovery from fresh setup or
// narrow O3 duplicate-key preservation repair, enforces account-wide remote
// ownership and doctor pinning admission (O1/O2/O3), verifies via a fresh
// forced-command dial (SSHGATE_OK + SSHGATE_JAIL), and inserts the alias
// atomically via InsertNew.
func Provision(ctx context.Context, cfg provisionCfg, in ProvisionInput) (ProvisionOutput, error) {
	if !aliasPattern.MatchString(in.Alias) {
		return ProvisionOutput{}, fmt.Errorf("invalid alias %q (must match %s)", in.Alias, aliasPattern)
	}
	if err := validateHost(in.Host); err != nil {
		return ProvisionOutput{}, err
	}
	if err := validateUser(in.User); err != nil {
		return ProvisionOutput{}, err
	}
	if in.Net != "" && in.Net != "deny" && in.Net != "allow" {
		return ProvisionOutput{}, fmt.Errorf("invalid --net value %q (must be deny or allow)", in.Net)
	}
	port := in.Port
	if port == 0 {
		port = 22
	}

	servers, err := registry.New(cfg.ServersPath)
	if err != nil {
		return ProvisionOutput{}, fmt.Errorf("registry: %w", err)
	}
	if _, exists := servers.Get(in.Alias); exists {
		return ProvisionOutput{}, fmt.Errorf("alias %q already registered — de-provision it first: for a signed-write (Tier-2) server the agent can tear it down with /sshgate:revoke %s; a read-only (Tier-1) gate has no signer pubkey so a signed remote revoke cannot run — remove its entry from the local registry (%s) by hand (and strip SSHGate's forced command=\"...\" line from the host's ~/.ssh/authorized_keys) before re-adding. Run `sshgate revoke %s` for the exact copy-pasteable strip + local-forget steps (print-only; it changes nothing)", in.Alias, in.Alias, cfg.ServersPath, in.Alias)
	}

	// Step 2: Load ONLY connection credentials and SSHGate's own public key
	// identity before path detection. Installation materials (gate binary and
	// signer gate.pub) are loaded ONLY after selecting a path that uploads them,
	// so already-gated recovery and preservation repair work without unused
	// local installation files.
	sshgatePubBytes, err := readLocalFile(cfg.SSHGatePubPath, "SSHGate dedicated SSH public key",
		"run `sshgate pubkey` first to generate it")
	if err != nil {
		return ProvisionOutput{}, err
	}
	sshgatePub, _, _, _, err := ssh.ParseAuthorizedKey(sshgatePubBytes)
	if err != nil {
		return ProvisionOutput{}, fmt.Errorf("parse %s: %w", cfg.SSHGatePubPath, err)
	}

	auth, err := bootstrapAuthMethod(AddServerInput{BootstrapKeyPath: cfg.SSHGateKeyPath})
	if err != nil {
		return ProvisionOutput{}, fmt.Errorf("load SSHGate key %s: %w", cfg.SSHGateKeyPath, err)
	}
	if cfg.KnownHostsPath == "" {
		return ProvisionOutput{}, errors.New("known_hosts path is empty; cannot pin host key")
	}
	bootCfg := &ssh.ClientConfig{
		User:            in.User,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: sshpkg.TOFU(cfg.KnownHostsPath),
		Timeout:         bootstrapDialTimeout,
	}

	dialCtx, cancel := context.WithTimeout(ctx, bootstrapDialTimeout)
	defer cancel()
	firstCfg := *bootCfg
	bootSess, hostFingerprint, err := newBootstrapSession(dialCtx, in.Host, port, &firstCfg)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return ProvisionOutput{}, fmt.Errorf(
				"SSH auth to %s@%s:%d with the SSHGate key failed — paste the `sshgate pubkey` output into %s's ~/.ssh/authorized_keys first (or the line is already locked down / wrong): %w",
				in.User, in.Host, port, in.Host, err)
		}
		return ProvisionOutput{}, fmt.Errorf("dial %s@%s:%d with the SSHGate key: %w", in.User, in.Host, port, err)
	}
	defer bootSess.Close()

	// Step 3: Probe SSHGATE_VERSION with typed outcomes. Busy and uncertain
	// outcomes are terminal and never collapse into plain-shell setup.
	probe := probeGateVersionTyped(ctx, bootSess)
	switch probe.kind {
	case versionProbeBusy:
		return ProvisionOutput{}, fmt.Errorf("provisioning or rotation is in progress or incomplete on %s@%s (%s); refusing without staging or recovery", in.User, in.Host, probe.stderr)
	case versionProbeUncertain:
		return ProvisionOutput{}, fmt.Errorf("initial SSHGATE_VERSION probe uncertain on %s@%s: %w", in.User, in.Host, probe.err)
	}

	// Step 4: Nonmutating live-gate recovery (O2) — zero installation materials
	// loaded, zero remote writes.
	if isLiveGateRecovery(probe) {
		return completeLiveGateRecovery(ctx, servers, in, port, bootCfg, hostFingerprint, probe)
	}

	// Step 5: Plain bootstrap path — capture pre-lock observation, then acquire
	// account-wide exclusive remote ownership and revalidate before acting.
	preLock := observePreLockPlainState(ctx, bootSess)
	if provisionBeforeAcquireHook != nil {
		provisionBeforeAcquireHook(ctx, "fresh")
	}
	own, err := acquireRemoteOwnership(ctx, bootSess, "fresh")
	if err != nil {
		return ProvisionOutput{}, err
	}

	st, err := revalidateAfterOwnership(ctx, bootSess, own, preLock)
	if err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	hasRestr := hasRestrictedEntryForKey(st.authBytes, sshgatePub, remoteGateBin)
	hasPlain := hasPlainLineForKey(st.authBytes, sshgatePub)

	// Case A: Stale plain bootstrap connection now observes a completed
	// installation (another attempt finished before we acquired the lock).
	// Release ONLY our own unused lock, close the stale connection, and redial
	// for nonmutating recovery.
	if hasRestr && !hasPlain && st.gateDirState == "ok" && st.gateBinState == "ok" {
		if relErr := releaseRemoteOwnership(ctx, bootSess, own, true); relErr != nil {
			return ProvisionOutput{}, fmt.Errorf("stale plain connection saw completed installation, and releasing unused lock failed: %w", relErr)
		}
		_ = bootSess.Close()

		redialCtx, redialCancel := context.WithTimeout(ctx, bootstrapDialTimeout)
		defer redialCancel()
		redialCfg := *bootCfg
		freshSess, freshFP, derr := newBootstrapSession(redialCtx, in.Host, port, &redialCfg)
		if derr != nil {
			return ProvisionOutput{}, fmt.Errorf("redial for recovery after stale bootstrap: %w", derr)
		}
		defer freshSess.Close()
		freshProbe := probeGateVersionTyped(ctx, freshSess)
		switch freshProbe.kind {
		case versionProbeBusy:
			return ProvisionOutput{}, fmt.Errorf("provisioning busy on %s@%s after redial (%s)", in.User, in.Host, freshProbe.stderr)
		case versionProbeLiveGate:
			return completeLiveGateRecovery(ctx, servers, in, port, bootCfg, freshFP, freshProbe)
		default:
			return ProvisionOutput{}, fmt.Errorf("remote host %s@%s appears locked in authorized_keys after revalidation, but live gate did not answer SSHGATE_VERSION", in.User, in.Host)
		}
	}

	// Case B: Narrow O3 duplicate-key preservation repair (both canonical
	// restricted and plain entries for our key, plus safe existing gate).
	if hasRestr && hasPlain && st.gateDirState == "ok" && st.gateBinState == "ok" {
		return runPreservationRepair(ctx, servers, bootSess, own, st, in, port, bootCfg, hostFingerprint, sshgatePub)
	}

	// Case C: Existing ~/.sshgate-gate without a completely validated admissible
	// state — refuse without overwriting or deleting existing installation.
	if st.gateDirState != "absent" {
		relErr := releaseRemoteOwnership(ctx, bootSess, own, true)
		cause := fmt.Errorf("existing %s on %s@%s is not in a validated admissible state (dir=%s bin=%s pub=%s); refusing without overwrite or deletion",
			remoteGateDir, in.User, in.Host, st.gateDirState, st.gateBinState, st.gatePubState)
		if relErr != nil {
			return ProvisionOutput{}, fmt.Errorf("%w (also failed to release unused lock: %v)", cause, relErr)
		}
		return ProvisionOutput{}, cause
	}

	// Case D: Fresh installation. Load local installation materials ONLY now.
	gateBin, err := readLocalFile(cfg.GateBinaryPath, "gate binary",
		"run `make install-local` to install the committed, CI-verified sshgate-gate-linux-amd64 (copied from dist/gate/, never rebuilt) into ~/.config/sshgate/bin/")
	if err != nil {
		_ = releaseRemoteOwnership(ctx, bootSess, own, true)
		return ProvisionOutput{}, err
	}
	var gatePubBytes []byte
	if !in.ReadOnly {
		gatePubBytes, err = readLocalFile(cfg.GatePubPath, "gate signing public key",
			"no signer pubkey found; run /sshgate:setup tier-2 to generate it, or pass --read-only")
		if err != nil {
			_ = releaseRemoteOwnership(ctx, bootSess, own, true)
			return ProvisionOutput{}, err
		}
	}

	// Stage gate binary (+ gate.pub for Tier-2) into exclusively created gate dir.
	if err := stageFreshGateOwned(ctx, bootSess, own, gateBin, gatePubBytes); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	// Prove staged binary implements the exit-75 VERSION busy guard BEFORE
	// doctor or forced-key finalization.
	if err := proveFreshGateBusyGuard(ctx, bootSess, own); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	// Run doctor --pin --net=<deny|allow> --json BEFORE forced-key finalization.
	wantNet := in.Net
	if wantNet == "" {
		wantNet = "deny"
	}
	doctorCode, doctorRep, doctorErr := runDoctorPinOwned(ctx, bootSess, own, wantNet)
	if doctorErr != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(doctorErr, own, rb, in.User, in.Host)
	}
	admit, admitErr := admitFreshDoctor(doctorCode, doctorRep, wantNet, in.AcceptClassifierOnly)
	if admitErr != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(admitErr, own, rb, in.User, in.Host)
	}
	doctorSnap := doctorEmbeddedSnapshot(doctorRep, time.Now().UTC())

	if ctx.Err() != nil {
		own.uncertain = true
		return ProvisionOutput{}, formatOwnedFailure(ctx.Err(), own, rollbackReport{}, in.User, in.Host)
	}

	// Finalize forced-command authorized_keys with pre-mutation SHA assertion
	// and planned written_auth_sha256 committed to owner.json before mv.
	rewritten, err := rewriteAuthorizedKeys(st.authBytes, sshgatePub, remoteGateBin)
	if err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(fmt.Errorf("build authorized_keys: %w", err), own, rb, in.User, in.Host)
	}
	if err := finalizeAuthorizedKeysOwned(ctx, bootSess, own, rewritten); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	// On-host transfer-key generation (fresh Tier-2 only) over the still-plain
	// bootstrap connection, protected by the ownership guard.
	var boxPubLine, idPubLine string
	if !in.ReadOnly {
		genCmd := ownershipGuardShell(own.token) + `"$HOME/.sshgate-gate/gate" genkeys`
		outBytes, _, gerr := bootSess.Run(ctx, genCmd)
		if gerr != nil {
			if !isConfirmedRemoteOutcome(ctx, gerr) {
				own.uncertain = true
			}
			rb := rollbackOwnedAttempt(ctx, bootSess, own)
			return ProvisionOutput{}, formatOwnedFailure(fmt.Errorf("generate transfer keys: %w", gerr), own, rb, in.User, in.Host)
		}
		boxPubLine, idPubLine, gerr = parseGenKeysReadback(outBytes)
		if gerr != nil {
			rb := rollbackOwnedAttempt(ctx, bootSess, own)
			return ProvisionOutput{}, formatOwnedFailure(gerr, own, rb, in.User, in.Host)
		}
	}

	// Redial forced session while remote ownership remains held: verify
	// SSHGATE_OK and capture the authoritative post-pin SSHGATE_JAIL snapshot.
	finalCap, capErr, verr := verifyForcedSession(ctx, in.Host, port, bootCfg)
	if verr != nil {
		if ctx.Err() != nil {
			own.uncertain = true
		}
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(verr, own, rb, in.User, in.Host)
	}
	if capErr != nil {
		if ctx.Err() != nil {
			own.uncertain = true
		}
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(capErr, own, rb, in.User, in.Host)
	}
	if err := validateFreshFinalCapability(admit, wantNet, finalCap); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}
	persistedSnap := selectProvisionSnapshot(doctorSnap, finalCap)

	if provisionBeforeInsertHook != nil {
		provisionBeforeInsertHook(ctx, own.op, own.token)
	}
	if ctx.Err() != nil {
		own.uncertain = true
		return ProvisionOutput{}, formatOwnedFailure(ctx.Err(), own, rollbackReport{}, in.User, in.Host)
	}

	// Insert-only registration while remote ownership remains held.
	insOut, insErr := servers.InsertNew(in.Alias, registry.Entry{
		Host:           in.Host,
		Port:           port,
		User:           in.User,
		AddedAt:        time.Now().UTC(),
		Fingerprint:    hostFingerprint,
		ReadOnly:       in.ReadOnly,
		HostCapability: persistedSnap,
	})
	if insErr != nil {
		if shouldRollbackAfterInsert(insOut) {
			rb := rollbackOwnedAttempt(ctx, bootSess, own)
			return ProvisionOutput{}, formatOwnedFailure(fmt.Errorf("registry add: %w", insErr), own, rb, in.User, in.Host)
		}
		// Post-rename uncertain registration: never roll back remote state and
		// keep ~/.sshgate-provision.lock for manual reconciliation.
		own.uncertain = true
		return ProvisionOutput{}, fmt.Errorf("registry insertion outcome uncertain (%w); remote installation and ~/.sshgate-provision.lock were preserved — inspect %s and ~/.sshgate-provision.lock manually", insErr, cfg.ServersPath)
	}

	// Registration committed cleanly: NEVER undo it even if lock release fails.
	var cleanupPending string
	if relErr := releaseRemoteOwnership(ctx, bootSess, own, true); relErr != nil {
		if shouldRollbackAfterInsert(insOut) {
			_ = rollbackOwnedAttempt(ctx, bootSess, own)
		}
		cleanupPending = fmt.Sprintf("registration committed, but releasing ~/.sshgate-provision.lock failed (%v); remove ~/.sshgate-provision.lock manually on %s@%s once verified", relErr, in.User, in.Host)
	}

	var policyNote string
	if admit == freshAdmitClassifierOnly {
		policyNote = fmt.Sprintf("NOTE: classifier-only reads accepted (--accept-classifier-only) on %q; effective probe networking is open and the requested --net=%s pin policy was NOT established.", in.Alias, wantNet)
	}

	return ProvisionOutput{
		Alias:                  in.Alias,
		Host:                   in.Host,
		Port:                   port,
		User:                   in.User,
		Fingerprint:            hostFingerprint,
		BinaryPath:             remoteGateBin,
		VerifiedOK:             true,
		Idempotent:             false,
		ReadOnlyMode:           in.ReadOnly,
		ClassifierOnlyAccepted: admit == freshAdmitClassifierOnly,
		HostCapability:         capability.ViewFromSnapshot(persistedSnap),
		XferBoxPub:             boxPubLine,
		XferIDPub:              idPubLine,
		PolicyNote:             policyNote,
		CleanupPending:         cleanupPending,
	}, nil
}

func completeLiveGateRecovery(
	ctx context.Context,
	servers *registry.Servers,
	in ProvisionInput,
	port int,
	bootCfg *ssh.ClientConfig,
	hostFingerprint string,
	probe versionProbeOutcome,
) (ProvisionOutput, error) {
	affirmativeTierRW := probe.tier == "rw"
	effectiveReadOnly := in.ReadOnly
	var tierNote string
	if probe.tier != "" {
		hostReadOnly := probe.tier == "ro"
		if hostReadOnly != in.ReadOnly {
			tierNote = tierReconcileNote(in.Alias, hostReadOnly, in.ReadOnly)
			effectiveReadOnly = hostReadOnly
		}
	}

	capSnap, _, verr := verifyForcedSession(ctx, in.Host, port, bootCfg)
	if verr != nil {
		return ProvisionOutput{}, verr
	}
	if err := evaluateRecoveryAdmission(effectiveReadOnly, affirmativeTierRW, in.Net, in.AcceptClassifierOnly, capSnap); err != nil {
		return ProvisionOutput{}, err
	}
	if ctx.Err() != nil {
		return ProvisionOutput{}, ctx.Err()
	}

	insOut, insErr := servers.InsertNew(in.Alias, registry.Entry{
		Host:           in.Host,
		Port:           port,
		User:           in.User,
		AddedAt:        time.Now().UTC(),
		Fingerprint:    hostFingerprint,
		ReadOnly:       effectiveReadOnly,
		HostCapability: capSnap,
	})
	if insErr != nil {
		if insOut.Uncertain {
			return ProvisionOutput{}, fmt.Errorf("registry insertion outcome uncertain (%w); inspect servers.json manually", insErr)
		}
		return ProvisionOutput{}, fmt.Errorf("registry add: %w", insErr)
	}

	return ProvisionOutput{
		Alias:                  in.Alias,
		Host:                   in.Host,
		Port:                   port,
		User:                   in.User,
		Fingerprint:            hostFingerprint,
		BinaryPath:             remoteGateBin,
		VerifiedOK:             true,
		Idempotent:             true,
		ReadOnlyMode:           effectiveReadOnly,
		ClassifierOnlyAccepted: capSnap != nil && capSnap.Enforcement == capability.EnforcementClassifier,
		HostCapability:         capability.ViewFromSnapshot(capSnap),
		TierNote:               tierNote,
		PolicyNote:             recoveryPolicyNote(in.Alias, capSnap),
	}, nil
}

func runPreservationRepair(
	ctx context.Context,
	servers *registry.Servers,
	bootSess bootstrapSession,
	own *remoteOwnership,
	st revalidatedRemoteState,
	in ProvisionInput,
	port int,
	bootCfg *ssh.ClientConfig,
	hostFingerprint string,
	sshgatePub ssh.PublicKey,
) (ProvisionOutput, error) {
	own.op = "repair"
	if err := syncOwnerJournal(ctx, bootSess, own); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	// Establish actual host tier directly from ~/.sshgate-gate/gate.pub under
	// ownership (SSHGATE_VERSION exits 75 while ~/.sshgate-provision.lock is held).
	var hostReadOnly, affirmativeTierRW bool
	switch st.gatePubState {
	case "absent":
		hostReadOnly = true
		affirmativeTierRW = false
	case "valid_rw":
		hostReadOnly = false
		affirmativeTierRW = true
	default:
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(
			errors.New("existing ~/.sshgate-gate/gate.pub is corrupt, symlink, or group/world writable; refusing preservation repair without mutating"),
			own, rb, in.User, in.Host)
	}

	effectiveReadOnly := hostReadOnly
	var tierNote string
	if hostReadOnly != in.ReadOnly {
		tierNote = tierReconcileNote(in.Alias, hostReadOnly, in.ReadOnly)
	}

	// Prove existing canonical gate binary implements the busy guard BEFORE
	// touching authorized_keys. Never replace the binary just to qualify.
	if err := proveRepairGateBusyGuard(ctx, bootSess, own); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	rewritten, err := rewriteAuthorizedKeys(st.authBytes, sshgatePub, remoteGateBin)
	if err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(fmt.Errorf("build authorized_keys: %w", err), own, rb, in.User, in.Host)
	}
	if err := finalizeAuthorizedKeysOwned(ctx, bootSess, own, rewritten); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	capSnap, _, verr := verifyForcedSession(ctx, in.Host, port, bootCfg)
	if verr != nil {
		if ctx.Err() != nil {
			own.uncertain = true
		}
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(verr, own, rb, in.User, in.Host)
	}
	if err := evaluateRecoveryAdmission(effectiveReadOnly, affirmativeTierRW, in.Net, in.AcceptClassifierOnly, capSnap); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return ProvisionOutput{}, formatOwnedFailure(err, own, rb, in.User, in.Host)
	}

	if provisionBeforeInsertHook != nil {
		provisionBeforeInsertHook(ctx, own.op, own.token)
	}
	if ctx.Err() != nil {
		own.uncertain = true
		return ProvisionOutput{}, formatOwnedFailure(ctx.Err(), own, rollbackReport{}, in.User, in.Host)
	}

	insOut, insErr := servers.InsertNew(in.Alias, registry.Entry{
		Host:           in.Host,
		Port:           port,
		User:           in.User,
		AddedAt:        time.Now().UTC(),
		Fingerprint:    hostFingerprint,
		ReadOnly:       effectiveReadOnly,
		HostCapability: capSnap,
	})
	if insErr != nil {
		if shouldRollbackAfterInsert(insOut) {
			rb := rollbackOwnedAttempt(ctx, bootSess, own)
			return ProvisionOutput{}, formatOwnedFailure(fmt.Errorf("registry add: %w", insErr), own, rb, in.User, in.Host)
		}
		own.uncertain = true
		return ProvisionOutput{}, fmt.Errorf("registry insertion outcome uncertain (%w); preserved installation and ~/.sshgate-provision.lock kept for manual reconciliation", insErr)
	}

	var cleanupPending string
	if relErr := releaseRemoteOwnership(ctx, bootSess, own, true); relErr != nil {
		cleanupPending = fmt.Sprintf("registration committed, but releasing ~/.sshgate-provision.lock failed (%v); remove ~/.sshgate-provision.lock manually on %s@%s once verified", relErr, in.User, in.Host)
	}

	return ProvisionOutput{
		Alias:                  in.Alias,
		Host:                   in.Host,
		Port:                   port,
		User:                   in.User,
		Fingerprint:            hostFingerprint,
		BinaryPath:             remoteGateBin,
		VerifiedOK:             true,
		Idempotent:             false,
		PreservationRepair:     true,
		ReadOnlyMode:           effectiveReadOnly,
		ClassifierOnlyAccepted: capSnap != nil && capSnap.Enforcement == capability.EnforcementClassifier,
		HostCapability:         capability.ViewFromSnapshot(capSnap),
		TierNote:               tierNote,
		PolicyNote:             recoveryPolicyNote(in.Alias, capSnap),
		CleanupPending:         cleanupPending,
	}, nil
}

func recoveryPolicyNote(alias string, snap *capability.Snapshot) string {
	if snap == nil {
		return fmt.Sprintf("NOTE: %q recovered for signed repairs (Tier-2) with unknown read-jail capability; usable reads and jail policy are unverified.", alias)
	}
	switch snap.Enforcement {
	case capability.EnforcementClassifier:
		return fmt.Sprintf("NOTE: %q recovered classifier-only (--accept-classifier-only); effective probe networking is open and no jail pin is active.", alias)
	case capability.EnforcementUnavailable:
		return fmt.Sprintf("NOTE: %q recovered for signed repairs (Tier-2) while its read jail is unavailable; reads may be refused until the pin/host jail is repaired.", alias)
	default:
		return ""
	}
}

// tierReconcileNote is the loud NOTE surfaced (and printed by the CLI) on an
// idempotent re-add whose --read-only flag disagreed with the gate's
// self-reported tier (#62). The registry follows host truth — gate.pub presence
// is the enforcement point, not the registry flag — so the note tells the
// operator the flag was overridden and how to actually change the tier if that
// was the intent.
func tierReconcileNote(alias string, hostReadOnly, flagReadOnly bool) string {
	tierName := func(ro bool) string {
		if ro {
			return "read-only (Tier-1)"
		}
		return "signed-write (Tier-2)"
	}
	flagDesc := "you did not pass --read-only"
	if flagReadOnly {
		flagDesc = "you passed --read-only"
	}
	return fmt.Sprintf(
		"NOTE: %q is already provisioned %s on the host, but %s. Registering it as %s to match host truth — the gate (gate.pub presence) is the enforcement point, not the registry flag. %s",
		alias, tierName(hostReadOnly), flagDesc, tierName(hostReadOnly), retierManualPath(alias))
}

// parseGenKeysReadback extracts the two canonical PUBLIC transfer-key lines from
// a `gate genkeys` stdout readback. It tolerates motd/banner noise BEFORE the
// BEGIN marker, requires exactly one box line and one id line between the
// markers, and VALIDATES each through xfer.ParseBoxPublicText/ParseIDPublicText
// so a malformed line is a hard error (the CLI never registers an unvalidated
// line). It returns the raw canonical text lines (the signer re-parses them).
//
// It lives in tools (next to Provision) so the genkeys bootSess.Run stays private
// to this package; the CLI reads the parsed lines off ProvisionOutput. It depends
// only on src/xfer (stdlib + x/crypto), so there is no import cycle.
func parseGenKeysReadback(stdout []byte) (boxLine, idLine string, err error) {
	const (
		beginMarker  = "SSHGATE_XFER_PUBKEYS_BEGIN"
		endMarker    = "SSHGATE_XFER_PUBKEYS_END"
		boxTagPrefix = "sshgate-xfer-box-x25519 "
		idTagPrefix  = "sshgate-xfer-id-ed25519 "
	)
	lines := strings.Split(string(stdout), "\n")
	begin := -1
	for i, l := range lines {
		if strings.TrimRight(l, "\r") == beginMarker {
			begin = i
			break
		}
	}
	if begin == -1 {
		return "", "", errors.New("gate did not return transfer pubkeys (is this an older gate?)")
	}
	end := -1
	for i := begin + 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r") == endMarker {
			end = i
			break
		}
	}
	if end == -1 {
		return "", "", errors.New("gate did not return transfer pubkeys (is this an older gate?)")
	}
	for i := begin + 1; i < end; i++ {
		line := strings.TrimRight(lines[i], "\r")
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, boxTagPrefix):
			if boxLine != "" {
				return "", "", errors.New("gate returned more than one box transfer pubkey")
			}
			boxLine = line
		case strings.HasPrefix(line, idTagPrefix):
			if idLine != "" {
				return "", "", errors.New("gate returned more than one id transfer pubkey")
			}
			idLine = line
		default:
			return "", "", errors.New("unexpected line in transfer pubkey block")
		}
	}
	if boxLine == "" || idLine == "" {
		return "", "", errors.New("gate did not return both transfer pubkeys")
	}
	// Validate BEFORE returning — never register an unvalidated line.
	if _, perr := xfer.ParseBoxPublicText(boxLine); perr != nil {
		return "", "", fmt.Errorf("invalid box transfer pubkey: %w", perr)
	}
	if _, perr := xfer.ParseIDPublicText(idLine); perr != nil {
		return "", "", fmt.Errorf("invalid id transfer pubkey: %w", perr)
	}
	return boxLine, idLine, nil
}

// RotateInput is the parsed `sshgate xfer-rotate` request. Alias is required;
// User/Host/Port optionally override the registry (empty = use servers.json).
type RotateInput struct {
	Alias string
	User  string
	Host  string
	Port  int
}

// RotateOutput carries the fingerprint the caller must re-register under (the
// SAME servers.json fingerprint — rotation never changes host identity) and the
// two freshly-generated PUBLIC transfer lines.
type RotateOutput struct {
	Alias          string
	Fingerprint    string
	XferBoxPub     string
	XferIDPub      string
	CleanupPending string
}

// RotateXferKeys rotates an already-provisioned Tier-2 host's box→box transfer
// keys under the shared account-wide remote ownership protocol. It preserves
// the existing gate binary, signer key, and exact jail pin policy/bytes (never
// loading local GateBinaryPath/GatePubPath or running doctor), proves the
// existing canonical gate binary implements the VERSION busy guard before
// re-locking authorization or generating keys, re-locks authorized_keys, runs
// `gate genkeys --rotate`, verifies forced-session liveness, and releases
// ownership only after confirmed completion or completed scoped rollback.
func RotateXferKeys(ctx context.Context, cfg provisionCfg, in RotateInput) (RotateOutput, error) {
	servers, err := registry.New(cfg.ServersPath)
	if err != nil {
		return RotateOutput{}, fmt.Errorf("registry: %w", err)
	}
	e, ok := servers.Get(in.Alias)
	if !ok {
		return RotateOutput{}, fmt.Errorf("alias %q is not registered", in.Alias)
	}
	if e.ReadOnly {
		return RotateOutput{}, fmt.Errorf("server %q is read-only (Tier-1); it has no transfer keys to rotate", in.Alias)
	}
	host := e.Host
	user := e.User
	port := e.Port
	if in.Host != "" {
		host = in.Host
	}
	if in.User != "" {
		user = in.User
	}
	if in.Port != 0 {
		port = in.Port
	}
	if port == 0 {
		port = 22
	}

	// Rotation preserves the existing gate binary and signer key — it reads
	// ONLY SSHGate's dedicated SSH keypair (never GateBinaryPath/GatePubPath).
	sshgatePubBytes, err := readLocalFile(cfg.SSHGatePubPath, "SSHGate dedicated SSH public key",
		"run `sshgate pubkey` first to generate it")
	if err != nil {
		return RotateOutput{}, err
	}
	sshgatePub, _, _, _, err := ssh.ParseAuthorizedKey(sshgatePubBytes)
	if err != nil {
		return RotateOutput{}, fmt.Errorf("parse %s: %w", cfg.SSHGatePubPath, err)
	}

	auth, err := bootstrapAuthMethod(AddServerInput{BootstrapKeyPath: cfg.SSHGateKeyPath})
	if err != nil {
		return RotateOutput{}, fmt.Errorf("load SSHGate key %s: %w", cfg.SSHGateKeyPath, err)
	}
	if cfg.KnownHostsPath == "" {
		return RotateOutput{}, errors.New("known_hosts path is empty; cannot pin host key")
	}
	bootCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: sshpkg.TOFU(cfg.KnownHostsPath),
		Timeout:         bootstrapDialTimeout,
	}
	dialCtx, cancel := context.WithTimeout(ctx, bootstrapDialTimeout)
	defer cancel()
	firstCfg := *bootCfg
	bootSess, hostFingerprint, err := newBootstrapSession(dialCtx, host, port, &firstCfg)
	if err != nil {
		return RotateOutput{}, fmt.Errorf("dial %s@%s:%d with the SSHGate key: %w", user, host, port, err)
	}
	defer bootSess.Close()

	// Fail CLOSED on a host-key change — never rotate against a new identity.
	if hostFingerprint != e.Fingerprint {
		return RotateOutput{}, fmt.Errorf(
			"host key for %q changed (registered %s, dialed %s) — aborting rotation; investigate the host before re-provisioning",
			in.Alias, e.Fingerprint, hostFingerprint)
	}

	// Typed VERSION probe: still-locked, busy, and uncertain outcomes all refuse.
	probe := probeGateVersionTyped(ctx, bootSess)
	switch probe.kind {
	case versionProbeBusy:
		return RotateOutput{}, fmt.Errorf("server %q has provisioning or rotation already in progress or incomplete (%s)", in.Alias, probe.stderr)
	case versionProbeUncertain:
		return RotateOutput{}, fmt.Errorf("initial SSHGATE_VERSION probe uncertain for %q: %w", in.Alias, probe.err)
	case versionProbeLiveGate:
		return RotateOutput{}, fmt.Errorf(
			"server %q is still locked (its gate answered) — to rotate, remove the existing command=\"...\" line for the SSHGate key from %s:~/.ssh/authorized_keys, paste `sshgate pubkey`'s plain line back (this re-opens the brief full-shell window), then re-run `sshgate xfer-rotate %s`",
			in.Alias, host, in.Alias)
	}

	// Acquire account-wide ownership and revalidate existing gate state.
	preLock := observePreLockPlainState(ctx, bootSess)
	if provisionBeforeAcquireHook != nil {
		provisionBeforeAcquireHook(ctx, "rotate")
	}
	own, err := acquireRemoteOwnership(ctx, bootSess, "rotate")
	if err != nil {
		return RotateOutput{}, err
	}
	st, err := revalidateAfterOwnership(ctx, bootSess, own, preLock)
	if err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(err, own, rb, user, host)
	}
	if st.gateDirState != "ok" || st.gateBinState != "ok" || st.gatePubState != "valid_rw" {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(
			fmt.Errorf("existing Tier-2 gate installation on %s@%s is missing or unsafe (dir=%s bin=%s pub=%s); refusing rotation without replacing files",
				user, host, st.gateDirState, st.gateBinState, st.gatePubState),
			own, rb, user, host)
	}

	// Prove existing canonical gate binary implements the busy guard BEFORE
	// re-locking authorized_keys or rotating transfer keys.
	if err := proveRotationGateBusyGuard(ctx, bootSess, own); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(
			fmt.Errorf("%w — re-lock the forced command and run an operator-approved sshgate.update_gate (or upgrade the gate binary manually) before rotating transfer keys", err),
			own, rb, user, host)
	}

	// Re-lock authorized_keys (preserving existing gate binary, gate.pub, and pin).
	rewritten, err := rewriteAuthorizedKeys(st.authBytes, sshgatePub, remoteGateBin)
	if err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(fmt.Errorf("build authorized_keys: %w", err), own, rb, user, host)
	}
	if err := finalizeAuthorizedKeysOwned(ctx, bootSess, own, rewritten); err != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(err, own, rb, user, host)
	}

	// Regenerate transfer keys on the host over the still-plain shell under
	// ownership guard. Never auto-retry on uncertain completion.
	genCmd := ownershipGuardShell(own.token) + `"$HOME/.sshgate-gate/gate" genkeys --rotate`
	outBytes, _, gerr := bootSess.Run(ctx, genCmd)
	if gerr != nil {
		if !isConfirmedRemoteOutcome(ctx, gerr) {
			own.uncertain = true
		}
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(fmt.Errorf("rotate transfer keys: %w", gerr), own, rb, user, host)
	}
	boxPubLine, idPubLine, gerr := parseGenKeysReadback(outBytes)
	if gerr != nil {
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(gerr, own, rb, user, host)
	}

	// Verify the re-locked gate answers SSHGATE_OK on a fresh forced-command dial
	// while ownership remains held.
	_, _, verr := verifyForcedSession(ctx, host, port, bootCfg)
	if verr != nil {
		if ctx.Err() != nil {
			own.uncertain = true
		}
		rb := rollbackOwnedAttempt(ctx, bootSess, own)
		return RotateOutput{}, formatOwnedFailure(verr, own, rb, user, host)
	}

	if ctx.Err() != nil {
		own.uncertain = true
		return RotateOutput{}, formatOwnedFailure(ctx.Err(), own, rollbackReport{}, user, host)
	}

	var cleanupPending string
	if relErr := releaseRemoteOwnership(ctx, bootSess, own, true); relErr != nil {
		cleanupPending = fmt.Sprintf("transfer keys rotated and gate re-locked, but releasing ~/.sshgate-provision.lock failed (%v); remove ~/.sshgate-provision.lock manually on %s@%s once verified", relErr, user, host)
	}

	return RotateOutput{
		Alias:          in.Alias,
		Fingerprint:    e.Fingerprint,
		XferBoxPub:     boxPubLine,
		XferIDPub:      idPubLine,
		CleanupPending: cleanupPending,
	}, nil
}

// XferKeysOnHost is a best-effort, read-only probe of whether both transfer key
// files are present in the remote gate dir. It dials the (gated) host with the
// SSHGate key and runs a plain `ls ~/.sshgate-gate` — which the gate classifies
// as a READ, so it runs with no approval tap and no new verb. It never writes and
// never reveals key CONTENT (only filenames). reachable is false when the host
// cannot be dialed (the caller renders "unknown"); present is true only when both
// xfer-box.key and xfer-id.key appear in the listing.
func XferKeysOnHost(ctx context.Context, cfg provisionCfg, alias string) (present, reachable bool) {
	servers, err := registry.New(cfg.ServersPath)
	if err != nil {
		return false, false
	}
	e, ok := servers.Get(alias)
	if !ok {
		return false, false
	}
	auth, err := bootstrapAuthMethod(AddServerInput{BootstrapKeyPath: cfg.SSHGateKeyPath})
	if err != nil {
		return false, false
	}
	if cfg.KnownHostsPath == "" {
		return false, false
	}
	port := e.Port
	if port == 0 {
		port = 22
	}
	bootCfg := &ssh.ClientConfig{
		User:            e.User,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: sshpkg.TOFU(cfg.KnownHostsPath),
		Timeout:         bootstrapDialTimeout,
	}
	dialCtx, cancel := context.WithTimeout(ctx, bootstrapDialTimeout)
	defer cancel()
	sess, _, err := newBootstrapSession(dialCtx, e.Host, port, bootCfg)
	if err != nil {
		return false, false
	}
	defer sess.Close()
	out, _, err := sess.Run(ctx, "ls "+remoteGateDir)
	if err != nil {
		// Reachable, but the listing failed (e.g. the dir is absent) — treat as
		// "not present" rather than "unknown".
		return false, true
	}
	listing := string(out)
	present = strings.Contains(listing, "xfer-box.key") && strings.Contains(listing, "xfer-id.key")
	return present, true
}

// provisionRollback runs the shared rollback after a Provision failure that
// occurred AFTER authorized_keys was modified, then wraps cause in an
// actionable, security-explicit error. Provision's backup is the human's
// PLAIN pasted line — so a rollback restores the SSHGate key to FULL SHELL.
// The human must be told that explicitly:
//
//   - On a clean restore: tell them the key is back to the plain full-shell
//     line they pasted and how to remediate (remove it or re-run `sshgate add`).
//   - On a FAILED restore: escalate — the host may now hold an un-restricted
//     SSHGate key in an indeterminate state, so they must inspect it manually.
//
// host/user are included so the message names the exact file to fix.
func provisionRollback(ctx context.Context, r *Runner, bootSess bootstrapSession, existing []byte, user, host string, cause error) error {
	restoreErr := r.rollback(ctx, bootSess, existing != nil)
	if restoreErr != nil {
		return fmt.Errorf(
			"provisioning failed (%w); ROLLBACK ALSO FAILED (%v) — manually inspect %s:~/.ssh/authorized_keys; it may contain an un-restricted SSHGate key (FULL SHELL) for %s@%s",
			cause, restoreErr, host, user, host)
	}
	return fmt.Errorf(
		"provisioning failed (%w); the SSHGate key on %s@%s has been rolled back to the PLAIN line you pasted, which grants FULL SHELL — remove that line from %s:~/.ssh/authorized_keys now, or re-run `sshgate add` to complete the lockdown",
		cause, user, host, host)
}

// probeGateAnswers reports whether a live gate answered the unsigned
// SSHGATE_VERSION verb (a plain shell fails it and reports false). It is the
// bool-only wrapper over probeGateVersion for callers that don't need the tier
// (RotateXferKeys).
func probeGateAnswers(ctx context.Context, sess bootstrapSession) bool {
	answered, _ := probeGateVersion(ctx, sess)
	return answered
}

// probeGateVersion sends the unsigned SSHGATE_VERSION verb over the already-
// dialed dedicated-key session and reports whether a live gate answered plus
// its self-reported tier when present. Provision and RotateXferKeys use the
// typed probeGateVersionTyped directly so busy (exit 75) and uncertain failures
// never collapse into plain-shell setup.
func probeGateVersion(ctx context.Context, sess bootstrapSession) (answered bool, tier string) {
	res := probeGateVersionTyped(ctx, sess)
	if res.kind == versionProbeLiveGate {
		return true, res.tier
	}
	return false, ""
}

// parseProbedTier extracts the additive tier= token from a SSHGATE_VERSION reply
// ("SSHGATE_VERSION rev=<v> tier=ro|rw"). It returns "ro" or "rw" for a
// recognised value, or "" when the token is absent (old gate) or unrecognised —
// so a garbled or forward-incompatible value is treated as "no signal" rather
// than mis-reconciled. Whitespace-split, so it tolerates any surrounding/trailing
// tokens; it keys on the tier= token independently of the frozen rev= key.
func parseProbedTier(stdout string) string {
	for _, f := range strings.Fields(stdout) {
		if strings.HasPrefix(f, "tier=") {
			switch strings.TrimPrefix(f, "tier=") {
			case "ro":
				return "ro"
			case "rw":
				return "rw"
			}
		}
	}
	return ""
}

// verifyProvision re-dials the target with the (now gated) SSHGate key and
// runs the empty-command SSHGATE_OK probe. It opens a FRESH connection so the
// gate's forced command is exercised on a new session (the pre-rewrite
// connection is still authenticated by the old plain entry). Returns nil on
// SSHGATE_OK, an error otherwise.
func verifyProvision(ctx context.Context, host string, port int, bootCfg *ssh.ClientConfig) error {
	dialCtx, cancel := context.WithTimeout(ctx, bootstrapDialTimeout)
	defer cancel()
	// Dial on a COPY of the config. dialBootstrap (add_server.go) wraps and
	// REPLACES cfg.HostKeyCallback in place to capture the fingerprint, so the
	// caller's bootCfg has already been mutated by the first dial. Passing a
	// shallow copy keeps the verify dial from depending on — or further
	// mutating — that shared callback state. (HostKeyCallback is the only
	// field dialBootstrap touches; the TOFU store it points at is the durable
	// pin and is unaffected by the copy.)
	cfgCopy := *bootCfg
	sess, _, err := newBootstrapSession(dialCtx, host, port, &cfgCopy)
	if err != nil {
		return fmt.Errorf("verify re-dial: %w", err)
	}
	defer sess.Close()
	probe, _, err := sess.Run(ctx, "")
	if err != nil {
		return fmt.Errorf("verify probe: %w (stdout=%q)", err, string(probe))
	}
	if !strings.Contains(string(probe), "SSHGATE_OK") {
		return fmt.Errorf("verify probe did not return SSHGATE_OK (got %q)", string(probe))
	}
	return nil
}
