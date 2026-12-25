package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// Standalone srcmut proof leaves and green controls for Phase 5 P1/P2
// (scripts/srcmut/sets/p51-provisioning.json). Every leaf runs standalone
// without descendant subtests and prints its exact MUTATION-EFFECT marker only
// after observing its own violation.

// ---------------------------------------------------------------------
// Shared green controls
// ---------------------------------------------------------------------

func TestProvisionFreshStageControl(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:ctrl-fresh")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "ctrl-fresh",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err != nil || !out.VerifiedOK || host.lockExists() {
		t.Fatalf("fresh stage control failed: out=%+v err=%v lock=%v", out, err, host.lockExists())
	}
}

func TestProvisionOwnedRollbackControl(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.ProbeOut = "bad-ok"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:ctrl-rb")
	orig := plainPastedLine(t, pub)
	host.writeAuthKeys(orig)
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "ctrl-rb",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("rollback control unexpectedly succeeded")
	}
	after, _ := host.readAuthKeys()
	if string(after) != string(orig) || host.gateDirExists() || host.lockExists() {
		t.Fatalf("owned rollback control did not restore cleanly: auth=%q gate=%v lock=%v", after, host.gateDirExists(), host.lockExists())
	}
}

func TestProvisionPreserveRepairControl(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:ctrl-rep")
	host.writeAuthKeys(append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...))
	host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "ctrl-rep",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err != nil || !out.PreservationRepair {
		t.Fatalf("preserve repair control failed: out=%+v err=%v", out, err)
	}
}

func TestProvisionRotationControl(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	seedServer(t, cfg, "ctrl-rot", "SHA256:ctrl-rot", false)
	host := newLocalShellHost(t, pub, "SHA256:ctrl-rot")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	if _, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "ctrl-rot"}); err != nil {
		t.Fatalf("rotation control failed: %v", err)
	}
}

func TestProvisionPinnedControl(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:ctrl-pin")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "ctrl-pin",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
		Net:      "deny",
	})
	if err != nil || !out.HostCapability.IsComplete() || !*out.HostCapability.Pinned {
		t.Fatalf("pinned control failed: out=%+v err=%v", out, err)
	}
}

func TestProvisionClassifierConsentControl(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.DoctorMode = "absent"
	spec.JailVerbMode = "classifier"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:ctrl-cls")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:                "ctrl-cls",
		Host:                 "h.example.com",
		User:                 "u",
		ReadOnly:             true,
		AcceptClassifierOnly: true,
	})
	if err != nil || !out.ClassifierOnlyAccepted {
		t.Fatalf("classifier consent control failed: out=%+v err=%v", out, err)
	}
}

func TestProvisionPostPinSnapshotControl(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.DoctorMode = "absent"
	spec.JailVerbMode = "classifier"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:ctrl-snap")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:                "ctrl-snap",
		Host:                 "h.example.com",
		User:                 "u",
		ReadOnly:             true,
		AcceptClassifierOnly: true,
	})
	if err != nil || !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementClassifier {
		t.Fatalf("post-pin snapshot control failed: out=%+v err=%v", out, err)
	}
}

// ---------------------------------------------------------------------
// 1. P-M-PROVISION-OWNERSHIP / acquire-exclusive
// ---------------------------------------------------------------------

func TestProvisionAcquireExclusiveDirect(t *testing.T) {
	_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:acq1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	if err := os.Mkdir(filepath.Join(host.homeDir, ".sshgate-provision.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	sess := &localShellSession{host: host, gated: false}
	if _, err := acquireRemoteOwnership(context.Background(), sess, "fresh"); err == nil {
		t.Fatalf("MUTATION-EFFECT ownership-acquire-not-exclusive-direct\nacquireRemoteOwnership succeeded over existing lock")
	}
}

func TestProvisionAcquireExclusiveEffect(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:acq2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	var mu sync.Mutex
	tokens := map[string]bool{}
	aHeld := make(chan struct{})
	bTried := make(chan struct{})
	var once sync.Once
	provisionAfterAcquireHook = func(_ context.Context, _ string, tok string) {
		mu.Lock()
		tokens[tok] = true
		count := len(tokens)
		mu.Unlock()
		if count == 1 {
			once.Do(func() {
				close(aHeld)
				<-bTried
			})
		}
	}

	doneA := make(chan error, 1)
	go func() {
		_, err := Provision(context.Background(), cfg, ProvisionInput{Alias: "acq-a", Host: "h1.example.com", User: "u", ReadOnly: true})
		doneA <- err
	}()
	<-aHeld
	_, _ = Provision(context.Background(), cfg, ProvisionInput{Alias: "acq-b", Host: "h2.example.com", User: "u", ReadOnly: true})
	close(bTried)
	<-doneA

	mu.Lock()
	gotTokens := len(tokens)
	mu.Unlock()
	if gotTokens > 1 {
		t.Fatalf("MUTATION-EFFECT ownership-acquire-not-exclusive\n%d concurrent attempts both acquired ownership", gotTokens)
	}
}

// ---------------------------------------------------------------------
// 2. P-M-PROVISION-OWNERSHIP / stale-revalidation
// ---------------------------------------------------------------------

func TestProvisionStaleRevalidateDirect(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	_, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:reval1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sess := &localShellSession{host: host, gated: false}

	preLock := observePreLockPlainState(context.Background(), sess)
	// Simulate another completed attempt between preLock and acquire.
	host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
	host.writeAuthKeys(canonicalAuthKeysLine(t, pub))

	own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	st, err := revalidateAfterOwnership(context.Background(), sess, own, preLock)
	if err != nil {
		t.Fatalf("revalidate: %v", err)
	}
	if st.gateDirState != "ok" || !hasRestrictedEntryForKey(st.authBytes, pub, remoteGateBin) {
		t.Fatalf("MUTATION-EFFECT stale-state-not-revalidated-direct\nstale pre-lock state returned: %+v", st)
	}
}

func TestProvisionStaleRevalidateEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:reval2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	provisionBeforeAcquireHook = func(_ context.Context, _ string) {
		// Another attempt completes and releases before this stale plain session acquires.
		host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
		host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
	}

	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "reval-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	// If stale state was acted upon, Provision attempted fresh staging/upload
	// instead of closing stale conn and recovering cleanly.
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "upload" || ev.Kind == "run_stdin" || (ev.Kind == "run" && strings.Contains(ev.Cmd, `mkdir -m 0700 "$G"`)) {
			t.Fatalf("MUTATION-EFFECT stale-state-acted-upon\nstale bootstrap staged over completed installation: %+v (err=%v)", ev, err)
		}
	}
	if err != nil || !out.Idempotent {
		t.Fatalf("expected clean recovery after revalidation: out=%+v err=%v", out, err)
	}
}

// ---------------------------------------------------------------------
// 3. P-M-PROVISION-OWNERSHIP / operation-boundary
// ---------------------------------------------------------------------

func TestProvisionOpOwnershipDirect(t *testing.T) {
	_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:op1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	// Replace owner.json with a foreign owner's token.
	if err := os.WriteFile(filepath.Join(host.homeDir, ".sshgate-provision.lock", "owner.json"), []byte(`{"token":"ffffffffffffffffffffffffffffffff"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stageFreshGateOwned(context.Background(), sess, own, []byte("#!/bin/sh\n"), nil); err == nil {
		t.Fatalf("MUTATION-EFFECT unowned-mutation-accepted-direct\nstageFreshGateOwned succeeded with foreign lock token")
	}
}

func TestProvisionOpOwnershipEffect(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:op2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	provisionBeforeFinalizeHook = func(_ context.Context, _ string, _ string) {
		// Foreign owner replaces owner.json token before finalization.
		_ = os.WriteFile(filepath.Join(host.homeDir, ".sshgate-provision.lock", "owner.json"), []byte(`{"token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`), 0o600)
	}

	_, _ = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "op-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	au, _ := host.readAuthKeys()
	if hasRestrictedEntryForKey(au, pub, remoteGateBin) {
		t.Fatalf("MUTATION-EFFECT unowned-mutation-applied\nauthorized_keys was modified after foreign ownership change")
	}
}

// ---------------------------------------------------------------------
// 4. P-M-PROVISION-OWNERSHIP / conditional-restore
// ---------------------------------------------------------------------

func TestProvisionConditionalRestoreDirect(t *testing.T) {
	_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:cr1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	st, err := revalidateRemoteState(context.Background(), sess, own)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, err := rewriteAuthorizedKeys(st.authBytes, pub, remoteGateBin, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := finalizeAuthorizedKeysOwned(context.Background(), sess, own, rewritten); err != nil {
		t.Fatal(err)
	}
	// Out-of-band edit diverges authorized_keys from writtenAuthSHA.
	host.writeAuthKeys(append(rewritten, []byte("# operator-key\n")...))
	rb := rollbackOwnedAttempt(context.Background(), sess, own)
	if rb.authRestored || !rb.authConflict {
		t.Fatalf("MUTATION-EFFECT unconditional-auth-restore-direct\nrollback restored diverged authorized_keys: %+v", rb)
	}
}

func TestProvisionConditionalRestoreEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.ProbeOut = "fail-ok"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:cr2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	provisionAfterFinalizeHook = func(_ context.Context, _ string, _ string) {
		au, _ := host.readAuthKeys()
		host.writeAuthKeys(append(au, []byte("# unrelated-operator-edit\n")...))
	}

	_, _ = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "cr-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	au, _ := host.readAuthKeys()
	if !strings.Contains(string(au), "# unrelated-operator-edit") {
		t.Fatalf("MUTATION-EFFECT unrelated-auth-overwritten\nconditional rollback overwrote unrelated edit: %q", au)
	}
}

// ---------------------------------------------------------------------
// 5. P-M-PROVISION-OWNERSHIP / premature-release
// ---------------------------------------------------------------------

func TestProvisionPrematureReleaseDirect(t *testing.T) {
	own := &remoteOwnership{acquired: true, uncertain: true}
	if canReleaseRemoteOwnership(context.Background(), own, true) || canReleaseRemoteOwnership(context.Background(), &remoteOwnership{acquired: true}, false) {
		t.Fatalf("MUTATION-EFFECT ownership-released-early-direct\ncanReleaseRemoteOwnership allowed premature/uncertain release")
	}
}

func TestProvisionPrematureReleaseEffect(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:prem")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sawLockAtBeforeInsert := false
	provisionBeforeInsertHook = func(_ context.Context, _ string, _ string) {
		sawLockAtBeforeInsert = host.lockExists()
	}
	host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
		if strings.Contains(cmd, `" genkeys`) {
			return true, nil, nil, &ssh.ExitMissingError{}
		}
		return false, nil, nil, nil
	}
	host.install()

	_, _ = Provision(context.Background(), cfg, ProvisionInput{
		Alias: "prem-eff",
		Host:  "h.example.com",
		User:  "u",
	})
	if !host.lockExists() {
		t.Fatalf("MUTATION-EFFECT marker-removed-before-complete\n~/.sshgate-provision.lock was removed despite uncertain remote genkeys completion")
	}

	// Also prove a normal read-only run keeps the lock held across the
	// mid-transaction barrier (before registry insertion completes).
	host2 := newLocalShellHost(t, pub, "SHA256:prem2")
	host2.writeAuthKeys(plainPastedLine(t, pub))
	sawLockAtBeforeInsert = false
	provisionBeforeInsertHook = func(_ context.Context, _ string, _ string) {
		sawLockAtBeforeInsert = host2.lockExists()
	}
	host2.install()
	if _, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "prem-mid",
		Host:     "h2.example.com",
		User:     "u",
		ReadOnly: true,
	}); err != nil {
		t.Fatalf("mid-transaction control failed: %v", err)
	}
	if !sawLockAtBeforeInsert {
		t.Fatalf("MUTATION-EFFECT marker-removed-before-complete\n~/.sshgate-provision.lock was released before registry insertion")
	}
}

// ---------------------------------------------------------------------
// 6. P-M-PROVISION-OWNERSHIP / committed-rollback
// ---------------------------------------------------------------------

func TestProvisionCommittedNoRollbackDirect(t *testing.T) {
	if shouldRollbackAfterInsert(registry.InsertOutcome{Committed: true}) {
		t.Fatalf("MUTATION-EFFECT committed-insert-rolled-back-direct\nshouldRollbackAfterInsert returned true for Committed outcome")
	}
}

func TestProvisionCommittedNoRollbackEffect(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:comrb")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
		if strings.Contains(cmd, `rm -rf "$L"`) {
			return true, nil, []byte("release failed"), &RemoteExitError{Code: 1, Stderr: "release failed"}
		}
		return false, nil, nil, nil
	}
	host.install()

	_, _ = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "comrb",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	au, _ := host.readAuthKeys()
	if !host.gateDirExists() || hasPlainLineForKey(au, pub) || !hasRestrictedEntryForKey(au, pub, remoteGateBin) {
		t.Fatalf("MUTATION-EFFECT committed-install-undone\ncommitted installation rolled back on lock release failure (gate=%v auth=%q)", host.gateDirExists(), au)
	}
}

// ---------------------------------------------------------------------
// 7. P-M-PROVISION-OWNERSHIP / unowned-cleanup
// ---------------------------------------------------------------------

func TestProvisionUnownedCleanupDirect(t *testing.T) {
	_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:uc1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	if err := stageFreshGateOwned(context.Background(), sess, own, []byte("#!/bin/sh\n"), nil); err != nil {
		t.Fatal(err)
	}
	// Foreign owner takes over owner.json token.
	if err := os.WriteFile(filepath.Join(host.homeDir, ".sshgate-provision.lock", "owner.json"), []byte(`{"token":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rb := rollbackOwnedAttempt(context.Background(), sess, own)
	if rb.gateRemoved || rb.lockReleased || rb.err == nil {
		t.Fatalf("MUTATION-EFFECT unowned-cleanup-accepted-direct\nrollback cleaned foreign state: %+v", rb)
	}
}

func TestProvisionUnownedCleanupEffect(t *testing.T) {
	_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:uc2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	if err := stageFreshGateOwned(context.Background(), sess, own, []byte("#!/bin/sh\n"), nil); err != nil {
		t.Fatal(err)
	}
	// Replace owner.json with a foreign owner's token and place a marker file.
	if err := os.WriteFile(filepath.Join(host.homeDir, ".sshgate-provision.lock", "owner.json"), []byte(`{"token":"cccccccccccccccccccccccccccccccc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = rollbackOwnedAttempt(context.Background(), sess, own)
	if !host.gateDirExists() || !host.lockExists() {
		t.Fatalf("MUTATION-EFFECT foreign-installation-altered\nunowned cleanup deleted foreign gate/lock (gate=%v lock=%v)", host.gateDirExists(), host.lockExists())
	}
}

// ---------------------------------------------------------------------
// 8. P-M-PROVISION-GUARD-ADMIT / fresh-guard-support
// ---------------------------------------------------------------------

func TestProvisionFreshGuardSupportDirect(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	_, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:fg1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	if err := stageFreshGateOwned(context.Background(), sess, own, renderFakeGateScript(spec), nil); err != nil {
		t.Fatal(err)
	}
	if err := proveFreshGateBusyGuard(context.Background(), sess, own); err == nil {
		t.Fatalf("MUTATION-EFFECT fresh-guardless-gate-admitted-direct\nproveFreshGateBusyGuard admitted guardless staged binary")
	}
}

func TestProvisionFreshGuardSupportEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	spec.DoctorMode = "pass" // doctor passes so doctor cannot mask removed guard check
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:fg2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "fg-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	au, _ := host.readAuthKeys()
	if err == nil || hasRestrictedEntryForKey(au, pub, remoteGateBin) {
		t.Fatalf("MUTATION-EFFECT fresh-guardless-gate-finalized\nguardless staged gate was finalized (err=%v)", err)
	}
}

// ---------------------------------------------------------------------
// 9. P-M-PROVISION-GUARD-ADMIT / repair-guard-support
// ---------------------------------------------------------------------

func TestProvisionRepairGuardSupportDirect(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	_, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:rg1")
	host.writeAuthKeys(append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...))
	host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "repair")
	if err != nil {
		t.Fatal(err)
	}
	if err := proveRepairGateBusyGuard(context.Background(), sess, own); err == nil {
		t.Fatalf("MUTATION-EFFECT repair-guardless-gate-admitted-direct\nproveRepairGateBusyGuard admitted guardless existing binary")
	}
}

func TestProvisionRepairGuardSupportEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:rg2")
	orig := append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...)
	host.writeAuthKeys(orig)
	host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "rg-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	au, _ := host.readAuthKeys()
	if err == nil || !hasPlainLineForKey(au, pub) {
		t.Fatalf("MUTATION-EFFECT repair-guardless-gate-rewritten\nauthorized_keys rewritten against guardless repair gate (err=%v)", err)
	}
}

// ---------------------------------------------------------------------
// 10. P-M-PROVISION-GUARD-ADMIT / rotation-guard-support
// ---------------------------------------------------------------------

func TestProvisionRotationGuardSupportDirect(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	_, pub, gatePub := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:rotg1")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	sess := &localShellSession{host: host, gated: false}

	own, err := acquireRemoteOwnership(context.Background(), sess, "rotate")
	if err != nil {
		t.Fatal(err)
	}
	if err := proveRotationGateBusyGuard(context.Background(), sess, own); err == nil {
		t.Fatalf("MUTATION-EFFECT rotation-guardless-gate-admitted-direct\nproveRotationGateBusyGuard admitted guardless binary")
	}
}

func TestProvisionRotationGuardSupportEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	seedServer(t, cfg, "rotg-eff", "SHA256:rotg2", false)
	host := newLocalShellHost(t, pub, "SHA256:rotg2")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "rotg-eff"})
	au, _ := host.readAuthKeys()
	if err == nil || hasRestrictedEntryForKey(au, pub, remoteGateBin) {
		t.Fatalf("MUTATION-EFFECT rotation-guardless-gate-relocked\nrotation relocked against guardless binary (err=%v)", err)
	}
}

// ---------------------------------------------------------------------
// 11. P-M-PROVISION-PIN / bypass
// ---------------------------------------------------------------------

func TestProvisionWithoutPinAdmissionDirect(t *testing.T) {
	rep, err := parseDoctorReport([]byte(`{"v":1,"enforcement":"unavailable","pinned":false,"net":false,"label":"read jail unavailable","unmet":[],"rehearsal":{"passed":false,"skipped":"failed"},"pin":{"state":"absent","requested":true,"result":"refused"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if admit, err := admitFreshDoctor(77, rep, "deny", false); err == nil || admit != freshAdmitNone {
		t.Fatalf("MUTATION-EFFECT finalized-without-pin-admission-direct\nadmit=%v err=%v", admit, err)
	}
}

func TestProvisionWithoutPinAdmissionEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.DoctorMode = "failed"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:pinb")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, _ = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "pinb",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "run" && strings.Contains(ev.Cmd, `mv "$L/authkeys.`) {
			t.Fatalf("MUTATION-EFFECT finalized-without-pin-admission\nforced key finalized without passing doctor admission")
		}
	}
}

// ---------------------------------------------------------------------
// 12. P-M-PROVISION-CLASSIFIER / consent
// ---------------------------------------------------------------------

func TestProvisionWithoutClassifierConsentDirect(t *testing.T) {
	if classifierConsentGranted(false) {
		t.Fatalf("MUTATION-EFFECT classifier-unaccepted-direct\nclassifierConsentGranted(false) returned true")
	}
}

func TestProvisionWithoutClassifierConsentEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.DoctorMode = "absent"
	spec.JailVerbMode = "classifier"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:noconsent")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:                "noconsent",
		Host:                 "h.example.com",
		User:                 "u",
		ReadOnly:             true,
		AcceptClassifierOnly: false,
	})
	if err == nil {
		t.Fatalf("MUTATION-EFFECT classifier-unaccepted\nclassifier-only install succeeded without --accept-classifier-only")
	}
}

// ---------------------------------------------------------------------
// 13. P-M-PROVISION-CLASSIFIER / unavailable
// ---------------------------------------------------------------------

func TestProvisionUnavailableAcceptedDirect(t *testing.T) {
	rep, err := parseDoctorReport([]byte(`{"v":1,"enforcement":"unavailable","pinned":false,"net":false,"label":"read jail unavailable","unmet":[],"features":{"now":{"route":"jail:failed:pivot_root"},"precheck":{"route":"jail:failed:pivot_root"}},"rehearsal":{"passed":false,"skipped":"failed"},"pin":{"state":"absent","requested":true,"result":"refused"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if isGenuineAbsentDoctor(rep) {
		t.Fatalf("MUTATION-EFFECT unavailable-accepted-direct\nisGenuineAbsentDoctor accepted Failed/unavailable report")
	}
}

func TestProvisionUnavailableAcceptedEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	spec.DoctorMode = "failed"
	spec.JailVerbMode = "classifier"
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:unavail-eff")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:                "unavail-eff",
		Host:                 "h.example.com",
		User:                 "u",
		ReadOnly:             true,
		AcceptClassifierOnly: true,
	})
	if err == nil {
		t.Fatalf("MUTATION-EFFECT unavailable-accepted\nFailed/unavailable host admitted under --accept-classifier-only")
	}
}

// ---------------------------------------------------------------------
// 14. P-M-PROVISION-IDEMPOTENT / mutate
// ---------------------------------------------------------------------

func TestProvisionIdempotentWriteDirect(t *testing.T) {
	if !isLiveGateRecovery(versionProbeOutcome{kind: versionProbeLiveGate, rev: "v0.2.0", tier: "ro"}) {
		t.Fatalf("MUTATION-EFFECT idempotent-mutated-direct\nisLiveGateRecovery returned false for live gate")
	}
}

func TestProvisionIdempotentWriteEffect(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:idem-eff")
	host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
	host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	_, _ = Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "idem-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "upload" || ev.Kind == "run_stdin" || strings.Contains(ev.Cmd, "mkdir -m 0700") || strings.Contains(ev.Cmd, "doctor") {
			t.Fatalf("MUTATION-EFFECT idempotent-mutated\nrecovery ran mutating command %+v", ev)
		}
	}
}

// ---------------------------------------------------------------------
// 15. P-M-PROVISION-SNAPSHOT / pre-pin
// ---------------------------------------------------------------------

func TestProvisionPrePinSnapshotDirect(t *testing.T) {
	pre := &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           false,
		Net:              false,
		Label:            "kernel-jailed (pin to claim)",
		LabelClauseUnmet: []string{},
		ProbedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	post := &capability.Snapshot{
		Enforcement:      capability.EnforcementKernel,
		Pinned:           true,
		Net:              false,
		Label:            "kernel-jailed (read-only label not enabled in this build)",
		LabelClauseUnmet: []string{},
		ProbedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	got := selectProvisionSnapshot(pre, post)
	if got == nil || !got.Pinned {
		t.Fatalf("MUTATION-EFFECT snapshot-not-observed-direct\nselected pre-pin snapshot: %+v", got)
	}
}

func TestProvisionPrePinSnapshotEffect(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:snap-eff")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	if _, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "snap-eff",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := reg.Get("snap-eff")
	if !ok || e.HostCapability == nil || !e.HostCapability.Pinned {
		t.Fatalf("MUTATION-EFFECT snapshot-not-observed\npersisted pre-pin doctor snapshot instead of post-pin SSHGATE_JAIL: %+v", e.HostCapability)
	}
}
