package tools

import (
	"context"
	"errors"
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

func resetProvisionHooks(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		provisionBeforeAcquireHook = nil
		provisionAfterAcquireHook = nil
		provisionBeforeFinalizeHook = nil
		provisionAfterFinalizeHook = nil
		provisionBeforeInsertHook = nil
	})
}

// ---------------------------------------------------------------------
// P1 functional tests
// ---------------------------------------------------------------------

func TestProvisionDoctorReportParse(t *testing.T) {
	t.Parallel()
	valid := `{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"kernel-jailed (pin to claim)","unmet":[],"rehearsal":{"passed":true},"pin":{"state":"absent","requested":true,"result":"written"}}`
	rep, err := parseDoctorReport([]byte(valid))
	if err != nil {
		t.Fatalf("parse valid doctor report: %v", err)
	}
	if !rep.Rehearsal.Passed || rep.Pin.Result != "written" || *rep.Enforcement != capability.EnforcementKernel {
		t.Fatalf("parsed mismatch: %+v", rep)
	}

	for name, bad := range map[string]string{
		"empty":         "",
		"malformed":     "{not-json",
		"trailing":      valid + "\n{}",
		"wrong_version": `{"v":2,"enforcement":"kernel","pinned":false,"net":false,"label":"x","unmet":[]}`,
		"missing_field": `{"v":1,"enforcement":"kernel","pinned":false,"net":false,"label":"x"}`,
		"oversized":     strings.Repeat(" ", maxDoctorJSONBytes+10) + valid,
	} {
		if _, err := parseDoctorReport([]byte(bad)); err == nil {
			t.Errorf("%s: accepted invalid doctor JSON", name)
		}
	}
}

func TestProvisionBootstrapExitStatus(t *testing.T) {
	t.Parallel()
	re := &RemoteExitError{Code: 75, Stderr: remoteProvisionBusyMsg}
	code, stderr, confirmed := remoteExitStatus(re)
	if !confirmed || code != 75 || stderr != remoteProvisionBusyMsg {
		t.Fatalf("remoteExitStatus=%d %q %v", code, stderr, confirmed)
	}
	if !isConfirmedRemoteOutcome(context.Background(), re) {
		t.Fatal("confirmed RemoteExitError reported unconfirmed")
	}
	if isConfirmedRemoteOutcome(context.Background(), errors.New("EOF")) {
		t.Fatal("transport EOF reported confirmed")
	}
	if isConfirmedRemoteOutcome(context.Background(), &ssh.ExitMissingError{}) {
		t.Fatal("ExitMissingError reported confirmed")
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if isConfirmedRemoteOutcome(cctx, nil) || isConfirmedRemoteOutcome(cctx, re) {
		t.Fatal("cancelled context reported confirmed")
	}
}

func TestProvisionBootstrapCancellation(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:cancel")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	ctx, cancel := context.WithCancel(context.Background())
	provisionBeforeInsertHook = func(_ context.Context, _ string, _ string) {
		cancel()
	}

	_, err := Provision(ctx, cfg, ProvisionInput{
		Alias:    "cancelled",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision succeeded despite cancellation before insert")
	}
	// Cancellation keeps ~/.sshgate-provision.lock in place without rolling back
	// uncertain state, and never registers the alias.
	if !host.lockExists() {
		t.Error("provisioning lock removed despite cancelled context")
	}
	reg, err := registry.New(cfg.ServersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("cancelled"); ok {
		t.Error("cancelled attempt registered alias")
	}
}

func TestProvisionStageFinalizeOrder(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:order")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "ordered",
		Host:  "h.example.com",
		User:  "u",
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	events := host.snapshotEvents()
	idxAcquire, idxStageGate, idxBusyGuard, idxDoctor, idxFinalize, idxGenkeys, idxRedial, idxRelease := -1, -1, -1, -1, -1, -1, -1, -1
	for i, ev := range events {
		switch {
		case ev.Kind == "run" && strings.Contains(ev.Cmd, "mkdir -m 0700"):
			if idxAcquire == -1 {
				idxAcquire = i
			}
		case ev.Kind == "run_stdin" && strings.Contains(ev.Cmd, `cat > "$L/gate.`):
			idxStageGate = i
		case ev.Kind == "run" && strings.Contains(ev.Cmd, "SSH_ORIGINAL_COMMAND=SSHGATE_VERSION"):
			idxBusyGuard = i
		case ev.Kind == "run" && strings.Contains(ev.Cmd, "doctor --pin --net=deny --json"):
			idxDoctor = i
		case ev.Kind == "run" && strings.Contains(ev.Cmd, `mv "$L/authkeys.`):
			idxFinalize = i
		case ev.Kind == "run" && strings.Contains(ev.Cmd, `" genkeys`):
			idxGenkeys = i
		case ev.Kind == "dial" && ev.Gated:
			idxRedial = i
		case ev.Kind == "run" && strings.Contains(ev.Cmd, `rm -rf "$L"`):
			idxRelease = i
		}
	}
	order := []int{idxAcquire, idxStageGate, idxBusyGuard, idxDoctor, idxFinalize, idxGenkeys, idxRedial, idxRelease}
	for i := 0; i < len(order); i++ {
		if order[i] < 0 {
			t.Fatalf("missing step %d in event sequence: %v", i, order)
		}
		if i > 0 && order[i] <= order[i-1] {
			t.Fatalf("out-of-order execution sequence: %v", order)
		}
	}
}

func TestProvisionExistingGateState(t *testing.T) {
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:existing")
	host.writeAuthKeys(plainPastedLine(t, pub))
	// Pre-create an existing ~/.sshgate-gate without a canonical restricted key
	// in authorized_keys (unvalidated existing installation).
	gdir := filepath.Join(host.homeDir, ".sshgate-gate")
	if err := os.MkdirAll(gdir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(gdir, "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	host.install()

	_, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias:    "badstate",
		Host:     "h.example.com",
		User:     "u",
		ReadOnly: true,
	})
	if err == nil {
		t.Fatal("Provision overwrote unvalidated existing ~/.sshgate-gate")
	}
	// Existing directory and sentinel MUST survive untouched, and our unused lock released.
	got, rerr := os.ReadFile(sentinel)
	if rerr != nil || string(got) != "keep-me" {
		t.Fatalf("existing ~/.sshgate-gate altered: got=%q err=%v", got, rerr)
	}
	if host.lockExists() {
		t.Error("unused lock not released after refusing unvalidated existing gate state")
	}
}

// Schedules 1, 2, 3: concurrent attempts (same-alias & different-alias) race on
// ~/.sshgate-provision.lock; paused A blocks B without B staging or cleaning A's
// state; winner A completes and survives intact.
func TestProvisionRemoteOwnership(t *testing.T) {
	for _, variant := range []string{"same-alias", "different-alias"} {
		t.Run(variant, func(t *testing.T) {
			resetProvisionHooks(t)
			cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
			host := newLocalShellHost(t, pub, "SHA256:own")
			host.writeAuthKeys(plainPastedLine(t, pub))
			host.install()

			aAcquired := make(chan struct{})
			bDone := make(chan struct{})
			var once sync.Once
			provisionAfterAcquireHook = func(_ context.Context, _ string, _ string) {
				once.Do(func() {
					close(aAcquired)
					<-bDone
				})
			}

			errA := make(chan error, 1)
			go func() {
				_, err := Provision(context.Background(), cfg, ProvisionInput{
					Alias: "winner",
					Host:  "host-a.example.com",
					User:  "u",
				})
				errA <- err
			}()

			<-aAcquired
			aliasB := "winner"
			if variant == "different-alias" {
				aliasB = "loser"
			}
			_, errB := Provision(context.Background(), cfg, ProvisionInput{
				Alias: aliasB,
				Host:  "host-b-alt-spelling.example.com",
				User:  "u",
			})
			close(bDone)

			if errB == nil || !strings.Contains(errB.Error(), "lock") && !strings.Contains(errB.Error(), "busy") {
				t.Fatalf("%s: contending B err=%v; want lock/busy refusal", variant, errB)
			}
			if aErr := <-errA; aErr != nil {
				t.Fatalf("%s: winner A failed: %v", variant, aErr)
			}
			if host.lockExists() {
				t.Error("lock still exists after winner A completed")
			}
			au, err := host.readAuthKeys()
			if err != nil || !hasRestrictedEntryForKey(au, pub, remoteGateBin) || hasPlainLineForKey(au, pub) {
				t.Fatalf("winner A authorized_keys corrupted: %q err=%v", au, err)
			}
			if _, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "jail")); err != nil {
				t.Fatalf("winner A pin missing: %v", err)
			}
			reg, err := registry.New(cfg.ServersPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := reg.Get("winner"); !ok {
				t.Error("winner missing from reopened registry")
			}
		})
	}
}

// Schedule 4: B observes plain state pre-lock, pauses before acquisition until
// A completes and releases; B then acquires its unused lock, revalidates, sees
// completed installation, releases unused lock, closes stale plain conn,
// redials gated, and recovers cleanly without staging.
func TestProvisionRemoteStateRevalidation(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host := newLocalShellHost(t, pub, "SHA256:reval")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	bAtPreAcquire := make(chan struct{})
	aFinished := make(chan struct{})
	var mu sync.Mutex
	bStarted := false
	provisionBeforeAcquireHook = func(_ context.Context, _ string) {
		mu.Lock()
		isB := !bStarted
		bStarted = true
		mu.Unlock()
		if isB {
			close(bAtPreAcquire)
			<-aFinished
		}
	}

	bRes := make(chan ProvisionOutput, 1)
	bErr := make(chan error, 1)
	go func() {
		out, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "reval-b",
			Host:  "h.example.com",
			User:  "u",
		})
		bRes <- out
		bErr <- err
	}()

	<-bAtPreAcquire
	// Now A runs to full completion and releases the lock.
	if _, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "reval-a",
		Host:  "h.example.com",
		User:  "u",
	}); err != nil {
		t.Fatalf("winner A failed: %v", err)
	}
	close(aFinished)

	if err := <-bErr; err != nil {
		t.Fatalf("stale B recovery failed after revalidation: %v", err)
	}
	outB := <-bRes
	if !outB.Idempotent {
		t.Error("stale B did not transition to nonmutating recovery after revalidation")
	}
	if host.lockExists() {
		t.Error("lock left behind after stale B revalidation recovery")
	}
}

// Schedule 6: uncertain completion (ExitMissingError, transport loss, token
// mismatch, auth_keys divergence, committed insert + release failure).
func TestProvisionOwnershipUncertainCompletion(t *testing.T) {
	t.Run("ExitMissingError during genkeys withholds rollback and keeps lock", func(t *testing.T) {
		resetProvisionHooks(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:uncert")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
			if strings.Contains(cmd, `" genkeys`) {
				return true, nil, nil, &ssh.ExitMissingError{}
			}
			return false, nil, nil, nil
		}
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "uncert",
			Host:  "h.example.com",
			User:  "u",
		})
		if err == nil || !strings.Contains(err.Error(), "uncertain") {
			t.Fatalf("err=%v; want uncertain error", err)
		}
		if !host.lockExists() {
			t.Error("lock removed on uncertain remote completion")
		}
		if !host.gateDirExists() {
			t.Error("gate dir removed despite uncertain remote completion")
		}
	})

	t.Run("conditional restore conflict preserves operator edit and keeps lock", func(t *testing.T) {
		resetProvisionHooks(t)
		spec := defaultFakeGateSpec(t)
		spec.ProbeOut = "bad-probe"
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:conflict")
		host.writeAuthKeys(plainPastedLine(t, pub))
		provisionAfterFinalizeHook = func(_ context.Context, _ string, _ string) {
			// Out-of-band operator edit after our finalize!
			au, _ := host.readAuthKeys()
			host.writeAuthKeys(append(au, []byte("# operator-out-of-band-edit\n")...))
		}
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "diverge",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		})
		if err == nil || !strings.Contains(err.Error(), "changed since rewrite") {
			t.Fatalf("err=%v; want conditional-restore divergence error", err)
		}
		au, _ := host.readAuthKeys()
		if !strings.Contains(string(au), "# operator-out-of-band-edit") {
			t.Error("conditional rollback overwrote unrelated out-of-band authorized_keys edit")
		}
		if !host.lockExists() {
			t.Error("lock removed despite conditional restore conflict")
		}
	})

	t.Run("committed insert followed by release failure keeps registration and installation", func(t *testing.T) {
		resetProvisionHooks(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:relfail")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
			if strings.Contains(cmd, `rm -rf "$L"`) {
				return true, nil, []byte("permission denied"), &RemoteExitError{Code: 1, Stderr: "permission denied"}
			}
			return false, nil, nil, nil
		}
		host.install()

		out, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "relfail",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		})
		if err != nil {
			t.Fatalf("committed insert + release failure returned error: %v", err)
		}
		if out.CleanupPending == "" {
			t.Error("CleanupPending empty; want explicit cleanup-pending report")
		}
		au, _ := host.readAuthKeys()
		if hasPlainLineForKey(au, pub) || !hasRestrictedEntryForKey(au, pub, remoteGateBin) {
			t.Error("committed install was rolled back to plain key on release failure")
		}
		reg, err := registry.New(cfg.ServersPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := reg.Get("relfail"); !ok {
			t.Error("committed alias missing from registry")
		}
	})
}

func TestProvisionGuardCompatibility(t *testing.T) {
	t.Run("fresh staged guardless gate refused before doctor or finalization", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		spec.BusyGuard = false
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:noguard")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:                "noguard",
			Host:                 "h.example.com",
			User:                 "u",
			AcceptClassifierOnly: true, // guard requirement holds regardless of consent
		})
		if err == nil || !strings.Contains(err.Error(), "busy guard") {
			t.Fatalf("err=%v; want busy-guard refusal", err)
		}
		for _, ev := range host.snapshotEvents() {
			if ev.Kind == "run" && strings.Contains(ev.Cmd, "doctor --pin") {
				t.Error("doctor ran despite guardless binary")
			}
			if ev.Kind == "run" && strings.Contains(ev.Cmd, `mv "$L/authkeys.`) {
				t.Error("authorized_keys finalized despite guardless binary")
			}
		}
		if host.gateDirExists() || host.lockExists() {
			t.Error("fresh guardless refusal did not clean up owned gate dir and lock")
		}
	})

	t.Run("preservation repair guardless existing gate refused without replacement", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		spec.BusyGuard = false
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:repnoguard")
		existing := append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...)
		host.writeAuthKeys(existing)
		host.seedGate(spec, nil, []byte("profile=ro-v1\nnet=deny\n"))
		origBin, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate"))
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "repnoguard",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		})
		if err == nil || !strings.Contains(err.Error(), "busy guard") {
			t.Fatalf("err=%v; want busy-guard refusal", err)
		}
		afterBin, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate"))
		if string(afterBin) != string(origBin) {
			t.Error("preservation repair replaced existing gate binary")
		}
		if !host.gateDirExists() {
			t.Error("preservation repair deleted pre-existing gate dir on refusal")
		}
	})
}

func TestRotateXferKeysPreservesJailPolicy(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	cfg.GateBinaryPath = "/absent/gate"
	cfg.GatePubPath = "/absent/gate.pub"
	seedServer(t, cfg, "prod", "SHA256:rotpin", false)

	customPin := []byte("profile=ro-v1\nnet=allow\naccept_fs=network\ndocker_socket=/run/custom-docker.sock\n")
	host := newLocalShellHost(t, pub, "SHA256:rotpin")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, customPin)
	origGate, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate"))
	origPub, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate.pub"))
	host.install()

	if _, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"}); err != nil {
		t.Fatalf("RotateXferKeys: %v", err)
	}
	gotPin, err := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "jail"))
	if err != nil || string(gotPin) != string(customPin) {
		t.Fatalf("pin mutated by rotation: got=%q want=%q err=%v", gotPin, customPin, err)
	}
	if info, _ := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "jail")); info.Mode().Perm() != 0o600 {
		t.Fatalf("pin mode = %#o; want 0600", info.Mode().Perm())
	}
	gotGate, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate"))
	gotPub, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate.pub"))
	if string(gotGate) != string(origGate) || string(gotPub) != string(origPub) {
		t.Error("rotation modified existing gate binary or gate.pub")
	}
}

func TestRotateXferKeysProvisionOwnership(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	seedServer(t, cfg, "prod", "SHA256:rotown", false)

	host := newLocalShellHost(t, pub, "SHA256:rotown")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	rotAcquired := make(chan struct{})
	provDone := make(chan struct{})
	var once sync.Once
	provisionAfterAcquireHook = func(_ context.Context, op string, _ string) {
		if op == "rotate" {
			once.Do(func() {
				close(rotAcquired)
				<-provDone
			})
		}
	}

	rotErr := make(chan error, 1)
	go func() {
		_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
		rotErr <- err
	}()

	<-rotAcquired
	_, provErr := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "contender",
		Host:  "h.example.com",
		User:  "u",
	})
	close(provDone)

	if provErr == nil || !strings.Contains(provErr.Error(), "lock") && !strings.Contains(provErr.Error(), "busy") {
		t.Fatalf("contending Provision err=%v; want lock/busy refusal", provErr)
	}
	if err := <-rotErr; err != nil {
		t.Fatalf("RotateXferKeys failed: %v", err)
	}
}

func TestRotateXferKeysUnsupportedGateRefused(t *testing.T) {
	spec := defaultFakeGateSpec(t)
	spec.BusyGuard = false
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	seedServer(t, cfg, "prod", "SHA256:rotold", false)

	host := newLocalShellHost(t, pub, "SHA256:rotold")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
	if err == nil {
		t.Fatal("RotateXferKeys admitted guardless gate")
	}
	msg := err.Error()
	if !strings.Contains(msg, "busy guard") || !strings.Contains(msg, "FULL SHELL") || !strings.Contains(msg, "update_gate") {
		t.Fatalf("err=%q; want busy guard + FULL SHELL + update_gate guidance", msg)
	}
	for _, ev := range host.snapshotEvents() {
		if ev.Kind == "run" && strings.Contains(ev.Cmd, "genkeys") {
			t.Error("genkeys ran against guardless gate")
		}
	}
	if host.lockExists() {
		t.Error("unused lock not released after refusing guardless rotation gate")
	}
}

func TestRecoveryDuringRotationBusy(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
	seedServer(t, cfg, "prod", "SHA256:rotbusy", false)

	host := newLocalShellHost(t, pub, "SHA256:rotbusy")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
	host.install()

	afterRelock := make(chan struct{})
	recovChecked := make(chan struct{})
	var once sync.Once
	provisionAfterFinalizeHook = func(_ context.Context, op string, _ string) {
		if op == "rotate" {
			once.Do(func() {
				close(afterRelock)
				<-recovChecked
			})
		}
	}

	rotErr := make(chan error, 1)
	go func() {
		_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
		rotErr <- err
	}()

	<-afterRelock
	// authorized_keys is now restricted, so a newly dialed recovery hits
	// SSHGATE_VERSION on the live gate while ~/.sshgate-provision.lock is held -> exit 75!
	_, recErr := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "other-alias",
		Host:  "h.example.com",
		User:  "u",
	})
	close(recovChecked)

	if recErr == nil || !strings.Contains(recErr.Error(), "provisioning in progress") {
		t.Fatalf("recovery during rotation err=%v; want VERSION exit-75 busy refusal", recErr)
	}
	if err := <-rotErr; err != nil {
		t.Fatalf("RotateXferKeys failed: %v", err)
	}
	// After confirmed release (schedule 8), nonmutating recovery succeeds cleanly!
	out, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "other-alias",
		Host:  "h.example.com",
		User:  "u",
	})
	if err != nil || !out.Idempotent {
		t.Fatalf("post-release recovery out=%+v err=%v", out, err)
	}
}

// ---------------------------------------------------------------------
// P2 functional tests
// ---------------------------------------------------------------------

func TestProvisionDoctorBeforeFinalize(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readOnly bool
		net      string
		wantNet  bool
	}{
		{"tier1_default_deny", true, "", false},
		{"tier1_allow", true, "allow", true},
		{"tier2_deny", false, "deny", false},
		{"tier2_allow", false, "allow", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
			host := newLocalShellHost(t, pub, "SHA256:"+tc.name)
			host.writeAuthKeys(plainPastedLine(t, pub))
			host.install()

			out, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:    "srv",
				Host:     "h.example.com",
				User:     "u",
				ReadOnly: tc.readOnly,
				Net:      tc.net,
			})
			if err != nil {
				t.Fatalf("Provision: %v", err)
			}
			if !out.HostCapability.IsComplete() || *out.HostCapability.Net != tc.wantNet || !*out.HostCapability.Pinned {
				t.Fatalf("HostCapability=%+v want pinned net=%v", out.HostCapability, tc.wantNet)
			}
			pinInfo, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "jail"))
			if err != nil || pinInfo.Mode().Perm() != 0o600 {
				t.Fatalf("pin stat=%v err=%v", pinInfo, err)
			}
		})
	}
}

func TestProvisionDoctorRefusalLeavesNoFinalization(t *testing.T) {
	for _, mode := range []string{"unmet", "failed", "damaged", "legacy-floor", "exit65", "exit70", "exit75", "badjson", "empty"} {
		t.Run(mode, func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.DoctorMode = mode
			cfg, pub, _ := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:ref-"+mode)
			orig := plainPastedLine(t, pub)
			host.writeAuthKeys(orig)
			host.install()

			_, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:                "srv",
				Host:                 "h.example.com",
				User:                 "u",
				AcceptClassifierOnly: true, // none of these qualify for classifier fallback!
			})
			if err == nil {
				t.Fatalf("%s: Provision succeeded; want doctor refusal", mode)
			}
			for _, ev := range host.snapshotEvents() {
				if ev.Kind == "run" && (strings.Contains(ev.Cmd, `mv "$L/authkeys.`) || strings.Contains(ev.Cmd, `" genkeys`)) {
					t.Errorf("%s: ran finalization or genkeys after doctor refusal: %q", mode, ev.Cmd)
				}
			}
			afterAuth, _ := host.readAuthKeys()
			if string(afterAuth) != string(orig) {
				t.Errorf("%s: authorized_keys changed", mode)
			}
			if host.gateDirExists() || host.lockExists() {
				t.Errorf("%s: leftover gate dir or lock", mode)
			}
		})
	}
}

func TestProvisionClassifierAcceptance(t *testing.T) {
	for _, tierRO := range []bool{true, false} {
		tierName := "tier2"
		if tierRO {
			tierName = "tier1"
		}
		t.Run(tierName+"_absent_without_consent_refused", func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.DoctorMode = "absent"
			spec.AppArmorUsernsClamp = true
			cfg, pub, _ := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:abs1")
			host.writeAuthKeys(plainPastedLine(t, pub))
			host.install()

			_, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:    "abs",
				Host:     "h.example.com",
				User:     "u",
				ReadOnly: tierRO,
			})
			if err == nil || !strings.Contains(err.Error(), "--accept-classifier-only") {
				t.Fatalf("err=%v; want --accept-classifier-only hint", err)
			}
		})

		t.Run(tierName+"_absent_with_consent_admitted", func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.DoctorMode = "absent"
			spec.JailVerbMode = "classifier"
			cfg, pub, _ := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:abs2")
			host.writeAuthKeys(plainPastedLine(t, pub))
			host.install()

			out, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:                "abs",
				Host:                 "h.example.com",
				User:                 "u",
				ReadOnly:             tierRO,
				AcceptClassifierOnly: true,
			})
			if err != nil {
				t.Fatalf("Provision with consent: %v", err)
			}
			if !out.ClassifierOnlyAccepted || !out.HostCapability.IsComplete() || out.HostCapability.Enforcement != capability.EnforcementClassifier || *out.HostCapability.Pinned {
				t.Fatalf("unexpected classifier output: %+v", out)
			}
			if !strings.Contains(out.PolicyNote, "NOT established") {
				t.Errorf("PolicyNote = %q; want explicit notice that pin policy was not established", out.PolicyNote)
			}
			if _, err := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate", "jail")); !os.IsNotExist(err) {
				t.Error("pin file should not exist for classifier-only consent")
			}
		})
	}
}

func TestProvisionPostPinCapability(t *testing.T) {
	t.Run("persists post-pin forced-session snapshot not doctor pre-pin", func(t *testing.T) {
		cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:postpin")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.install()

		out, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "pp",
			Host:  "h.example.com",
			User:  "u",
		})
		if err != nil {
			t.Fatalf("Provision: %v", err)
		}
		// Doctor reported pinned=false ("pin to claim"); post-pin SSHGATE_JAIL reports pinned=true.
		if !out.HostCapability.IsComplete() || !*out.HostCapability.Pinned || strings.Contains(out.HostCapability.Label, "pin to claim") {
			t.Fatalf("persisted pre-pin doctor snapshot instead of post-pin SSHGATE_JAIL: %+v", out.HostCapability)
		}
		reg, _ := registry.New(cfg.ServersPath)
		e, _ := reg.Get("pp")
		if e.HostCapability == nil || !e.HostCapability.Pinned {
			t.Fatalf("disk registry missing post-pin snapshot: %+v", e.HostCapability)
		}
	})

	t.Run("disagreement between doctor and final SSHGATE_JAIL refuses and rolls back", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		spec.JailVerbMode = "mismatch-net"
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:mismatch")
		orig := plainPastedLine(t, pub)
		host.writeAuthKeys(orig)
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "mm",
			Host:  "h.example.com",
			User:  "u",
			Net:   "deny",
		})
		if err == nil || !strings.Contains(err.Error(), "post-pin capability mismatch") {
			t.Fatalf("err=%v; want post-pin mismatch refusal", err)
		}
		afterAuth, _ := host.readAuthKeys()
		if string(afterAuth) != string(orig) || host.gateDirExists() || host.lockExists() {
			t.Error("disagreement did not roll back cleanly")
		}
	})
}

func TestProvisionIdempotentJailProbe(t *testing.T) {
	cases := []struct {
		name           string
		jailMode       string
		pinBody        string
		tier           string // "ro", "rw", "" (legacy omit)
		flagRO         bool
		explicitNet    string
		acceptClass    bool
		wantOK         bool
		wantUnknownCap bool
	}{
		{"pinned_deny_no_net_t1", "dynamic", "profile=ro-v1\nnet=deny\n", "ro", true, "", false, true, false},
		{"pinned_deny_match_deny", "dynamic", "profile=ro-v1\nnet=deny\n", "ro", true, "deny", false, true, false},
		{"pinned_deny_mismatch_allow", "dynamic", "profile=ro-v1\nnet=deny\n", "ro", true, "allow", false, false, false},
		{"pinned_allow_match_allow", "dynamic", "profile=ro-v1\nnet=allow\n", "rw", false, "allow", false, true, false},
		{"pinned_allow_mismatch_deny", "dynamic", "profile=ro-v1\nnet=allow\n", "rw", false, "deny", false, false, false},
		{"unpinned_kernel_clean_ok", "kernel-unpinned", "", "ro", true, "", false, true, false},
		{"unpinned_kernel_clean_net_refused", "kernel-unpinned", "", "ro", true, "deny", false, false, false},
		{"unpinned_kernel_unmet_refused", "kernel-unmet", "", "rw", false, "", false, false, false},
		{"classifier_needs_consent", "classifier", "", "rw", false, "", false, false, false},
		{"classifier_with_consent_ok", "classifier", "", "ro", true, "", true, true, false},
		{"classifier_explicit_net_refused", "classifier", "", "ro", true, "allow", true, false, false},
		{"unavailable_deny_t1_refused", "unavailable", "profile=ro-v1\nnet=deny\n", "ro", true, "", false, false, false},
		{"unavailable_deny_t2_o2_ok", "unavailable", "profile=ro-v1\nnet=deny\n", "rw", false, "", false, true, false},
		{"unavailable_allow_t2_o2_ok", "unavailable", "profile=ro-v1\nnet=allow\n", "rw", false, "", false, true, false},
		{"unavailable_allow_t2_net_deny_refused", "unavailable", "profile=ro-v1\nnet=allow\n", "rw", false, "deny", false, false, false},
		{"unavailable_unpinned_t2_o2_ok", "unavailable-unpin", "", "rw", false, "", false, true, false},
		{"unsupported_jail_t1_refused", "unsupported", "", "ro", true, "", false, false, false},
		{"unsupported_jail_t2_o2_unknown", "unsupported", "", "rw", false, "", false, true, true},
		{"malformed_jail_t2_o2_unknown", "malformed", "", "rw", false, "", false, true, true},
		{"incomplete_jail_t2_o2_unknown", "incomplete", "", "rw", false, "", false, true, true},
		{"unsupported_jail_legacy_no_tier_refused", "unsupported", "", "", false, "", false, false, false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.JailVerbMode = tc.jailMode
			if tc.tier == "" {
				spec.OmitTierToken = true
			} else {
				spec.ForceTier = tc.tier
			}
			cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:rec")
			host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
			var gp, pin []byte
			if tc.tier == "rw" || tc.tier == "" {
				gp = gatePub
			}
			if tc.pinBody != "" {
				pin = []byte(tc.pinBody)
			}
			host.seedGate(spec, gp, pin)
			host.install()

			out, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:                "rec",
				Host:                 "h.example.com",
				User:                 "u",
				ReadOnly:             tc.flagRO,
				Net:                  tc.explicitNet,
				AcceptClassifierOnly: tc.acceptClass,
			})
			if tc.wantOK {
				if err != nil {
					t.Fatalf("%s: unexpected err: %v", tc.name, err)
				}
				if tc.wantUnknownCap && out.HostCapability.IsComplete() {
					t.Fatalf("%s: expected unknown capability, got %+v", tc.name, out.HostCapability)
				}
				if !tc.wantUnknownCap && !out.HostCapability.IsComplete() {
					t.Fatalf("%s: expected complete capability, got %+v", tc.name, out.HostCapability)
				}
			} else if err == nil {
				t.Fatalf("%s: expected refusal, got success: %+v", tc.name, out)
			}
		})
	}
}

func TestProvisionRecoveryWithoutInstallMaterials(t *testing.T) {
	cases := []struct {
		name      string
		hostTier  string
		reqRO     bool
		missingGB bool
		missingGP bool
	}{
		{"missing_both_t1_requested_t2", "ro", false, true, true},
		{"missing_both_t2_requested_t1", "rw", true, true, true},
		{"missing_gate_bin_only", "rw", false, true, false},
		{"missing_gate_pub_only", "rw", false, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.ForceTier = tc.hostTier
			cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
			if tc.missingGB {
				cfg.GateBinaryPath = filepath.Join(t.TempDir(), "no-gate-bin")
			}
			if tc.missingGP {
				cfg.GatePubPath = filepath.Join(t.TempDir(), "no-gate-pub")
			}
			host := newLocalShellHost(t, pub, "SHA256:nomat")
			host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
			var gp []byte
			if tc.hostTier == "rw" {
				gp = gatePub
			}
			host.seedGate(spec, gp, []byte("profile=ro-v1\nnet=deny\n"))
			host.install()

			out, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:    "rec",
				Host:     "h.example.com",
				User:     "u",
				ReadOnly: tc.reqRO,
			})
			if err != nil {
				t.Fatalf("%s: recovery failed without install materials: %v", tc.name, err)
			}
			if !out.Idempotent {
				t.Error("expected Idempotent=true")
			}
			for _, ev := range host.snapshotEvents() {
				if ev.Kind == "upload" || ev.Kind == "run_stdin" || strings.Contains(ev.Cmd, "doctor") || strings.Contains(ev.Cmd, "genkeys") {
					t.Errorf("%s: recovery ran mutating op %+v", tc.name, ev)
				}
			}
		})
	}
}

// Schedule 5 & 8: pause A after forced-key finalization before insertion ->
// newly authenticated B hits VERSION exit 75 busy and cannot register (even
// under O2 unavailable/unknown recovery); after A releases, B succeeds.
func TestProvisionRecoveryDuringInstall(t *testing.T) {
	resetProvisionHooks(t)
	spec := defaultFakeGateSpec(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, spec)
	host := newLocalShellHost(t, pub, "SHA256:recinst")
	host.writeAuthKeys(plainPastedLine(t, pub))
	host.install()

	aBeforeInsert := make(chan struct{})
	bTried := make(chan struct{})
	var once sync.Once
	provisionBeforeInsertHook = func(_ context.Context, _ string, _ string) {
		once.Do(func() {
			close(aBeforeInsert)
			<-bTried
		})
	}

	errA := make(chan error, 1)
	go func() {
		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "inst-a",
			Host:  "h.example.com",
			User:  "u",
		})
		errA <- err
	}()

	<-aBeforeInsert
	// Newly authenticated B dials the now-restricted key while A still holds lock.
	_, errB := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "inst-b",
		Host:  "h.example.com",
		User:  "u",
	})
	close(bTried)

	if errB == nil || !strings.Contains(errB.Error(), "provisioning in progress") {
		t.Fatalf("recovery B during provisional install err=%v; want busy refusal", errB)
	}
	if aErr := <-errA; aErr != nil {
		t.Fatalf("install A failed: %v", aErr)
	}
	// Schedule 8: after confirmed release, recovery succeeds.
	outB, err := Provision(context.Background(), cfg, ProvisionInput{
		Alias: "inst-b",
		Host:  "h.example.com",
		User:  "u",
	})
	if err != nil || !outB.Idempotent {
		t.Fatalf("post-release recovery out=%+v err=%v", outB, err)
	}
}

func TestProvisionPreserveRepairPin(t *testing.T) {
	t.Run("preserves exact pin bytes, mode, gate, keys, and unrelated auth lines", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
		cfg.GateBinaryPath = "/absent/gate"
		cfg.GatePubPath = "/absent/gate.pub"

		customPin := []byte("profile=ro-v1\nnet=allow\naccept_fs=network\ndocker_socket=/run/preserve.sock\n")
		host := newLocalShellHost(t, pub, "SHA256:pres")
		existing := append([]byte("# keep-comment\n"), plainPastedLine(t, pub)...)
		existing = append(existing, canonicalAuthKeysLine(t, pub)...)
		host.writeAuthKeys(existing)
		host.seedGate(spec, gatePub, customPin)
		xferSentinel := filepath.Join(host.homeDir, ".sshgate-gate", "xfer-box.key")
		if err := os.WriteFile(xferSentinel, []byte("secret-xfer"), 0o600); err != nil {
			t.Fatal(err)
		}
		origGate, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate"))
		host.install()

		out, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "pres",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true, // disagrees with gate.pub (Tier-2) -> reconciled!
		})
		if err != nil {
			t.Fatalf("preservation repair: %v", err)
		}
		if !out.PreservationRepair || out.ReadOnlyMode || out.TierNote == "" {
			t.Fatalf("unexpected repair output: %+v", out)
		}
		gotPin, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "jail"))
		if string(gotPin) != string(customPin) {
			t.Fatalf("pin changed: got=%q want=%q", gotPin, customPin)
		}
		gotGate, _ := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate"))
		if string(gotGate) != string(origGate) {
			t.Error("gate binary modified")
		}
		gotXfer, _ := os.ReadFile(xferSentinel)
		if string(gotXfer) != "secret-xfer" {
			t.Error("transfer key touched")
		}
		au, _ := host.readAuthKeys()
		if hasPlainLineForKey(au, pub) || !hasRestrictedEntryForKey(au, pub, remoteGateBin) || !strings.Contains(string(au), "# keep-comment") {
			t.Fatalf("authorized_keys mismatch: %q", au)
		}
		if !strings.Contains(string(au), " "+keyComment(machineName())+"\n") {
			t.Errorf("the key line doesn't end with this machine's name: %q", au)
		}
	})

	t.Run("corrupt or world-writable gate.pub refused without mutation", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:badpub")
		existing := append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...)
		host.writeAuthKeys(existing)
		host.seedGate(spec, []byte("not-a-32-byte-ed25519-key"), []byte("profile=ro-v1\nnet=deny\n"))
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "badpub",
			Host:  "h.example.com",
			User:  "u",
		})
		if err == nil || !strings.Contains(err.Error(), "gate.pub") {
			t.Fatalf("err=%v; want gate.pub refusal", err)
		}
		if !host.gateDirExists() {
			t.Error("refusal deleted existing gate dir")
		}
		if host.lockExists() {
			t.Error("unused lock not released")
		}
	})
}

func TestProvisionJailFailureRollback(t *testing.T) {
	t.Run("genkeys failure rolls back auth_keys and owned gate dir", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		spec.GenKeysExit = 70
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:gkfail")
		orig := plainPastedLine(t, pub)
		host.writeAuthKeys(orig)
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "gkfail",
			Host:  "h.example.com",
			User:  "u",
		})
		if err == nil || !strings.Contains(err.Error(), "FULL SHELL") {
			t.Fatalf("err=%v; want FULL SHELL rollback report", err)
		}
		after, _ := host.readAuthKeys()
		if string(after) != string(orig) || host.gateDirExists() || host.lockExists() {
			t.Error("genkeys failure did not roll back cleanly")
		}
	})

	t.Run("preservation repair failure rolls back auth_keys ONLY and keeps existing gate", func(t *testing.T) {
		spec := defaultFakeGateSpec(t)
		spec.ProbeOut = "broken-ok"
		cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
		customPin := []byte("profile=ro-v1\nnet=allow\naccept_fs=network\n")
		host := newLocalShellHost(t, pub, "SHA256:repfail")
		existing := append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...)
		host.writeAuthKeys(existing)
		host.seedGate(spec, gatePub, customPin)
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "repfail",
			Host:  "h.example.com",
			User:  "u",
		})
		if err == nil {
			t.Fatal("expected verify failure")
		}
		after, _ := host.readAuthKeys()
		if string(after) != string(existing) {
			t.Error("authorized_keys not restored on preservation repair failure")
		}
		gotPin, err := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "jail"))
		if err != nil || string(gotPin) != string(customPin) {
			t.Fatalf("preservation repair failure damaged existing gate/pin: got=%q err=%v", gotPin, err)
		}
	})
}

func TestProvisionAliasClaimRace(t *testing.T) {
	resetProvisionHooks(t)
	cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
	host1 := newLocalShellHost(t, pub, "SHA256:host1")
	host1.writeAuthKeys(plainPastedLine(t, pub))
	host2 := newLocalShellHost(t, pub, "SHA256:host2")
	host2.writeAuthKeys(plainPastedLine(t, pub))

	orig := newBootstrapSession
	t.Cleanup(func() { newBootstrapSession = orig })
	newBootstrapSession = func(ctx context.Context, hostName string, port int, _ *ssh.ClientConfig) (bootstrapSession, string, error) {
		h := host1
		if hostName == "host2.example.com" {
			h = host2
		}
		matched, restricted := h.authLineMode()
		if !matched {
			return nil, "", errSSHUnableToAuthenticate()
		}
		return &localShellSession{host: h, gated: restricted}, h.fingerprint, nil
	}

	// Barrier both right before InsertNew so both pass the early alias check
	// and truly race on transactional InsertNew.
	var mu sync.Mutex
	arrived := 0
	bothReady := make(chan struct{})
	provisionBeforeInsertHook = func(_ context.Context, _ string, _ string) {
		mu.Lock()
		arrived++
		if arrived == 2 {
			close(bothReady)
		}
		mu.Unlock()
		<-bothReady
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, hname := range []string{"host1.example.com", "host2.example.com"} {
		wg.Add(1)
		go func(idx int, hn string) {
			defer wg.Done()
			_, errs[idx] = Provision(context.Background(), cfg, ProvisionInput{
				Alias:    "contested",
				Host:     hn,
				User:     "u",
				ReadOnly: true,
			})
		}(i, hname)
	}
	wg.Wait()

	wins := 0
	for _, err := range errs {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("wins=%d errs=%v; want exactly 1 winner", wins, errs)
	}
	// The losing host must have been rolled back cleanly.
	reg, _ := registry.New(cfg.ServersPath)
	e, ok := reg.Get("contested")
	if !ok {
		t.Fatal("winning alias missing from registry")
	}
	loser := host2
	if e.Host == "host2.example.com" {
		loser = host1
	}
	if loser.gateDirExists() || loser.lockExists() {
		t.Error("losing host was not rolled back cleanly after InsertNew conflict")
	}
}

func TestProvisionUnsupportedStagedGate(t *testing.T) {
	for _, tierRO := range []bool{true, false} {
		tierName := "tier2"
		if tierRO {
			tierName = "tier1"
		}
		t.Run(tierName+"_guardless_refused", func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.BusyGuard = false
			cfg, pub, _ := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:unsup1")
			host.writeAuthKeys(plainPastedLine(t, pub))
			host.install()

			_, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:    "unsup1",
				Host:     "h.example.com",
				User:     "u",
				ReadOnly: tierRO,
			})
			if err == nil || !strings.Contains(err.Error(), "busy guard") {
				t.Fatalf("err=%v; want busy guard refusal", err)
			}
		})

		t.Run(tierName+"_guard_ok_unsupported_doctor_refused", func(t *testing.T) {
			spec := defaultFakeGateSpec(t)
			spec.BusyGuard = true
			spec.DoctorMode = "exit65"
			cfg, pub, _ := provisionMaterialsWithGate(t, spec)
			host := newLocalShellHost(t, pub, "SHA256:unsup2")
			host.writeAuthKeys(plainPastedLine(t, pub))
			host.install()

			_, err := Provision(context.Background(), cfg, ProvisionInput{
				Alias:                "unsup2",
				Host:                 "h.example.com",
				User:                 "u",
				ReadOnly:             tierRO,
				AcceptClassifierOnly: true,
			})
			if err == nil || !strings.Contains(err.Error(), "doctor") {
				t.Fatalf("err=%v; want doctor refusal (not masked by guard check)", err)
			}
			if host.gateDirExists() || host.lockExists() {
				t.Error("failed unsupported-doctor setup leaked remote state")
			}
		})
	}
	_ = time.Second
}

// ---------------------------------------------------------------------
// Security & hardening regressions (P1+P2 review findings)
// ---------------------------------------------------------------------

func TestProvisionReviewRegressions(t *testing.T) {
	t.Run("shell_injection_devino_rejected", func(t *testing.T) {
		if _, _, _, ok := parseStat3("1000 700 1:2;touch_/tmp/pwn"); ok {
			t.Fatal("parseStat3 accepted non-numeric dev:ino payload")
		}
		_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:devino")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
			if strings.Contains(cmd, `echo "GATE_DEVINO=`) {
				return true, []byte("GATE_DEVINO=1:2\";id;#\n"), nil, nil
			}
			return false, nil, nil, nil
		}
		sess := &localShellSession{host: host, gated: false}
		own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
		if err != nil {
			t.Fatal(err)
		}
		if err := stageFreshGateOwned(context.Background(), sess, own, []byte("#!/bin/sh\n"), nil); err == nil {
			t.Fatal("stageFreshGateOwned accepted shell-injection dev:ino")
		}
		if !own.uncertain {
			t.Error("expected own.uncertain=true on malformed dev:ino")
		}
	})

	t.Run("auth_conflict_preserves_gate_dir", func(t *testing.T) {
		resetProvisionHooks(t)
		spec := defaultFakeGateSpec(t)
		spec.ProbeOut = "fail-ok"
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:confkeep")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.install()

		provisionAfterFinalizeHook = func(_ context.Context, _ string, _ string) {
			au, _ := host.readAuthKeys()
			host.writeAuthKeys(append(au, []byte("# operator-concurrent-edit\n")...))
		}
		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "confkeep",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		})
		if err == nil || !strings.Contains(err.Error(), "refused to overwrite") {
			t.Fatalf("err=%v; want auth-conflict refusal", err)
		}
		if !host.gateDirExists() {
			t.Fatal("~/.sshgate-gate was deleted after authorized_keys conflict — active gate broken")
		}
		if !host.lockExists() {
			t.Fatal("~/.sshgate-provision.lock was removed after authorized_keys conflict")
		}
	})

	t.Run("stale_plain_rotation_refuses_without_genkeys", func(t *testing.T) {
		resetProvisionHooks(t)
		spec := defaultFakeGateSpec(t)
		cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
		seedServer(t, cfg, "rot-stale", "SHA256:rotstale", false)
		host := newLocalShellHost(t, pub, "SHA256:rotstale")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
		host.install()

		provisionBeforeAcquireHook = func(_ context.Context, _ string) {
			// Another rotation completed and re-locked authorized_keys before we acquired lock.
			host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
		}
		_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "rot-stale"})
		if err == nil || !strings.Contains(err.Error(), "no longer in an open plain-key rotation window") {
			t.Fatalf("err=%v; want stale-rotation refusal", err)
		}
		if host.lockExists() {
			t.Error("unused lock not released after stale-rotation refusal")
		}
		for _, ev := range host.snapshotEvents() {
			if strings.Contains(ev.Cmd, "genkeys") {
				t.Fatalf("stale rotation ran genkeys: %+v", ev)
			}
		}
	})

	t.Run("owned_upload_rejects_foreign_lock_before_writing", func(t *testing.T) {
		_, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:ownedup")
		host.writeAuthKeys(plainPastedLine(t, pub))
		sess := &localShellSession{host: host, gated: false}
		own, err := acquireRemoteOwnership(context.Background(), sess, "fresh")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(host.homeDir, ".sshgate-provision.lock", "owner.json"), []byte(`{"token":"dddddddddddddddddddddddddddddddd"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		stageFile := "gate." + own.token + ".stage"
		err = uploadOwnedFile(context.Background(), sess, own, []byte("payload"), stageFile, "755")
		if err == nil {
			t.Fatal("uploadOwnedFile succeeded under foreign lock token")
		}
		if _, statErr := os.Stat(filepath.Join(host.homeDir, ".sshgate-provision.lock", stageFile)); !os.IsNotExist(statErr) {
			t.Fatalf("uploadOwnedFile created staged file despite foreign token (err=%v)", statErr)
		}
	})

	t.Run("case_a_unsafe_gate_pub_refuses", func(t *testing.T) {
		resetProvisionHooks(t)
		spec := defaultFakeGateSpec(t)
		cfg, pub, gatePub := provisionMaterialsWithGate(t, spec)
		host := newLocalShellHost(t, pub, "SHA256:unsafepub")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.install()

		provisionBeforeAcquireHook = func(_ context.Context, _ string) {
			host.seedGate(spec, gatePub, []byte("profile=ro-v1\nnet=deny\n"))
			// Make gate.pub group/world-writable (unsafe).
			_ = os.Chmod(filepath.Join(host.homeDir, ".sshgate-gate", "gate.pub"), 0o666)
			host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
		}
		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "unsafepub",
			Host:  "h.example.com",
			User:  "u",
		})
		if err == nil || !strings.Contains(err.Error(), "pub=unsafe") {
			t.Fatalf("err=%v; want Case C refusal for unsafe gate.pub", err)
		}
	})

	t.Run("case_d_missing_gate_pub_surfaces_lock_release_error", func(t *testing.T) {
		resetProvisionHooks(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		cfg.GatePubPath = filepath.Join(t.TempDir(), "missing-gate.pub")
		host := newLocalShellHost(t, pub, "SHA256:relerr")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.onRun = func(_ context.Context, _ bool, cmd string) (bool, []byte, []byte, error) {
			if strings.Contains(cmd, `rm -rf "$L"`) {
				return true, nil, []byte("rm failed"), &RemoteExitError{Code: 1, Stderr: "rm failed"}
			}
			return false, nil, nil, nil
		}
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias: "relerr",
			Host:  "h.example.com",
			User:  "u",
		})
		if err == nil || !strings.Contains(err.Error(), "also failed to release unused lock") {
			t.Fatalf("err=%v; want wrapped lock release failure", err)
		}
	})

	t.Run("set_eu_single_read_backup_and_atomic_chmod_before_mv", func(t *testing.T) {
		resetProvisionHooks(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:seteu")
		host.writeAuthKeys(plainPastedLine(t, pub))
		host.install()

		if _, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "seteu",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		}); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		sawRevalidate := false
		sawFinalize := false
		for _, ev := range host.snapshotEvents() {
			if ev.Gated || (ev.Kind != "run" && ev.Kind != "run_stdin") {
				continue
			}
			if ev.Cmd == "SSHGATE_VERSION" {
				continue
			}
			if !strings.HasPrefix(ev.Cmd, "set -eu\n") {
				t.Errorf("plain shell command missing leading set -eu: %q", ev.Cmd)
			}
			if strings.Contains(ev.Cmd, `AUTH_SHA=$(sg_sha256 "$L/authkeys.bak")`) &&
				strings.Contains(ev.Cmd, `AUTH_B64=$(sg_b64 "$L/authkeys.bak")`) {
				sawRevalidate = true
			}
			if strings.Contains(ev.Cmd, `mv "$L/authkeys.`) {
				sawFinalize = true
				chmodIdx := strings.Index(ev.Cmd, `chmod 600 "$L/authkeys.`)
				mvIdx := strings.Index(ev.Cmd, `mv "$L/authkeys.`)
				if chmodIdx < 0 || chmodIdx > mvIdx {
					t.Errorf("finalize command did not chmod 600 before mv: %q", ev.Cmd)
				}
			}
		}
		if !sawRevalidate || !sawFinalize {
			t.Fatalf("did not observe expected revalidate (%v) and finalize (%v) scripts", sawRevalidate, sawFinalize)
		}
	})

	t.Run("case_d_revoked_plain_key_refused_without_resurrection", func(t *testing.T) {
		resetProvisionHooks(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, defaultFakeGateSpec(t))
		host := newLocalShellHost(t, pub, "SHA256:revoked")
		host.writeAuthKeys(plainPastedLine(t, pub))
		// Operator removes the plain key from authorized_keys between SSH auth
		// and ownership lock acquisition; Case D must refuse without staging
		// or appending a forced entry for the revoked key.
		provisionBeforeAcquireHook = func(_ context.Context, _ string) {
			host.writeAuthKeys([]byte(""))
		}
		host.install()

		_, err := Provision(context.Background(), cfg, ProvisionInput{
			Alias:    "revoked",
			Host:     "h.example.com",
			User:     "u",
			ReadOnly: true,
		})
		if err == nil || !strings.Contains(err.Error(), "no longer present as a plain bootstrap entry") {
			t.Fatalf("err=%v; want Case D refusal for revoked plain key", err)
		}
		if akBytes, rerr := host.readAuthKeys(); rerr != nil || strings.TrimSpace(string(akBytes)) != "" {
			t.Fatalf("revoked plain key was resurrected in authorized_keys: %q (err=%v)", string(akBytes), rerr)
		}
		if _, statErr := os.Stat(filepath.Join(host.homeDir, ".sshgate-gate")); !os.IsNotExist(statErr) {
			t.Fatalf("~/.sshgate-gate created despite revoked plain key: %v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(host.homeDir, ".sshgate-provision.lock")); !os.IsNotExist(statErr) {
			t.Fatalf("~/.sshgate-provision.lock leaked after Case D refusal: %v", statErr)
		}
	})
}
