//go:build linux && jail_e2e

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func loadDeclaredAbsentReason(t *testing.T) (stage, errno string) {
	t.Helper()
	cfgID := strings.TrimSpace(os.Getenv("MATRIX_CONFIG"))
	if cfgID == "" {
		cfgID = "ubuntu-24.04-stock-absent"
	}
	lane := "non-root"
	if os.Getuid() == 0 {
		lane = "root"
	}
	stage, errno, err := parseDeclaredAbsentReason(filepath.Join("..", "..", "..", "..", "tests", "testdata", "jail-matrix.json"), cfgID, lane)
	if err != nil {
		t.Fatalf("SETUP: %v", err)
	}
	return stage, errno
}

func runRealGateBin(t *testing.T, bin, origCmd string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	env := append([]string(nil), os.Environ()...)
	if origCmd != "" {
		env = append(env, "SSH_ORIGINAL_COMMAND="+origCmd)
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec %s: %v", bin, err)
		}
	}
	return code, stdout.String(), stderr.String()
}

// TestJailExpectAbsent exercises all 7 required production-binary behaviors on
// a genuinely natural-Absent host (e.g. stock Ubuntu 24.04 with
// kernel.apparmor_restrict_unprivileged_userns=1 and no profile exception):
//   - doctor: reports Absent matching declared stage/errno
//   - unsigned: unpinned ordinary read runs once via classifier-only fallback
//   - pin-deny: doctor --pin refuses (exit 77), creates no pin / leaves existing
//     pin byte-identical, and a supplied net=deny pin refuses reads without exec
//   - pin-allow: supplied net=allow pin refuses reads without exec/network
//   - envelope-confined: SSHGATE_READ1 confined refuses without exec
//   - envelope-net: SSHGATE_READ1 confined,net refuses without exec/network
//   - signed-net: valid Tier-2 signed Net=true read refuses without exec/network
func TestJailExpectAbsent(t *testing.T) {
	wantStage, wantErrno := loadDeclaredAbsentReason(t)

	// Stage the real production (or release-candidate) gate binary under /tmp.
	rootDir, err := os.MkdirTemp("/tmp", "sgabs-")
	if err != nil {
		t.Fatalf("SETUP: mktemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(rootDir) })

	baseBin := filepath.Join(rootDir, "gate-base")
	staged := stageNativeGateBinary(t, baseBin)
	t.Logf("PROVENANCE expect-absent role=%s sha256=%s declared=%s:%s", staged.Role, staged.SHA256, wantStage, wantErrno)

	newGateDir := func(t *testing.T) (string, string) {
		t.Helper()
		d, err := os.MkdirTemp(rootDir, "g-")
		if err != nil {
			t.Fatalf("SETUP: mktemp gate dir: %v", err)
		}
		b := filepath.Join(d, "gate")
		raw, err := os.ReadFile(baseBin)
		if err != nil {
			t.Fatalf("SETUP: read base bin: %v", err)
		}
		if err := os.WriteFile(b, raw, 0o755); err != nil {
			t.Fatalf("SETUP: write gate bin: %v", err)
		}
		return d, b
	}

	// Local HTTP server to verify zero network contact on refused reads.
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprintln(w, "absent-net-hit")
	}))
	t.Cleanup(srv.Close)

	t.Run("doctor", func(t *testing.T) {
		_, bin := newGateDir(t)
		code, stdout, stderr := runRealGateBin(t, bin, "", "doctor", "--json")
		if code != 0 {
			t.Fatalf("doctor --json exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		var rep doctorReport
		if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
			t.Fatalf("doctor --json invalid JSON: %v\n%s", err, stdout)
		}
		if rep.Features.Now.Class != "absent" {
			t.Fatalf("expected natural Absent host (%s:%s), but doctor reported now=%+v", wantStage, wantErrno, rep.Features.Now)
		}
		if rep.Features.Now.Stage != wantStage || !strings.EqualFold(rep.Features.Now.Errno, wantErrno) {
			t.Fatalf("doctor absent reason mismatch: got stage=%q errno=%q, want %q:%q", rep.Features.Now.Stage, rep.Features.Now.Errno, wantStage, wantErrno)
		}
	})

	t.Run("unsigned", func(t *testing.T) {
		dir, bin := newGateDir(t)
		nonce := fmt.Sprintf("absent-fallback-nonce-%d", time.Now().UnixNano())
		canary := filepath.Join(dir, "canary.txt")
		if err := os.WriteFile(canary, []byte(nonce+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runRealGateBin(t, bin, "cat "+canary)
		if code != 0 || stdout != nonce+"\n" || stderr != "" {
			t.Fatalf("unsigned unpinned read failed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		recs := auditRecords(t, dir)
		if len(recs) != 1 || recs[0]["enforcement"] != "classifier" || recs[0]["net"] != true {
			t.Fatalf("unexpected audit for absent classifier-only fallback: %v", recs)
		}
		wantReason := wantStage + ":" + wantErrno
		if got, _ := recs[0]["jail_absent"].(string); !strings.EqualFold(got, wantReason) {
			t.Fatalf("audit jail_absent=%q, want %q", got, wantReason)
		}
	})

	t.Run("pin-deny", func(t *testing.T) {
		dir, bin := newGateDir(t)
		// 1. Fresh dir: doctor --pin --net=deny must refuse (77) and create NO jail pin.
		code, _, stderr := runRealGateBin(t, bin, "", "doctor", "--pin", "--net=deny")
		if code != 77 {
			t.Fatalf("doctor --pin --net=deny exit=%d (want 77) stderr=%q", code, stderr)
		}
		pinPath := filepath.Join(dir, confine.PinFile)
		if _, err := os.Stat(pinPath); !os.IsNotExist(err) {
			t.Fatalf("doctor --pin created pin file on absent host: err=%v", err)
		}

		// 2. Existing pin must remain byte-identical when doctor --pin refuses.
		origPin := confine.Pin{Profile: confine.ProfileROv1, Net: false}.Canonical()
		if err := os.WriteFile(pinPath, origPin, 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, _ = runRealGateBin(t, bin, "", "doctor", "--pin", "--net=allow")
		if code != 77 {
			t.Fatalf("doctor --pin over existing pin exit=%d (want 77)", code)
		}
		afterPin, err := os.ReadFile(pinPath)
		if err != nil || !bytes.Equal(afterPin, origPin) {
			t.Fatalf("doctor --pin modified existing pin on refusal: got %q want %q err=%v", afterPin, origPin, err)
		}

		// 3. Supplied net=deny pin refuses ordinary reads (exit 77) with zero execution.
		code, stdout, stderr := runRealGateBin(t, bin, "cat "+pinPath)
		if code != 77 || stdout != "" || !strings.Contains(stderr, "read jail unavailable") {
			t.Fatalf("pinned net=deny read not refused cleanly: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("pin-allow", func(t *testing.T) {
		dir, bin := newGateDir(t)
		pinPath := filepath.Join(dir, confine.PinFile)
		if err := os.WriteFile(pinPath, confine.Pin{Profile: confine.ProfileROv1, Net: true}.Canonical(), 0o600); err != nil {
			t.Fatal(err)
		}
		before := hits.Load()
		code, stdout, stderr := runRealGateBin(t, bin, "curl -fsS "+srv.URL)
		if code != 77 || stdout != "" || !strings.Contains(stderr, "read jail unavailable") {
			t.Fatalf("pinned net=allow read not refused cleanly: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if hits.Load() != before {
			t.Fatalf("refused pin-allow read still contacted local HTTP server (%d -> %d)", before, hits.Load())
		}
	})

	t.Run("envelope-confined", func(t *testing.T) {
		dir, bin := newGateDir(t)
		canary := filepath.Join(dir, "secret-canary")
		if err := os.WriteFile(canary, []byte("must-not-print\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runRealGateBin(t, bin, "SSHGATE_READ1 confined cat "+canary)
		if code != 77 || strings.Contains(stdout, "must-not-print") || !strings.Contains(stderr, "read jail unavailable") {
			t.Fatalf("envelope-confined not refused cleanly: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("envelope-net", func(t *testing.T) {
		// 1. Unpinned host: refused at net:not-permitted sentinel before jail.
		_, bin := newGateDir(t)
		before := hits.Load()
		code, stdout, stderr := runRealGateBin(t, bin, "SSHGATE_READ1 confined,net curl -fsS "+srv.URL)
		if code != 77 || stdout != "" || !strings.Contains(stderr, sigwire.GateDenyNetNotPermitted) {
			t.Fatalf("unpinned envelope-net not refused with expected sentinel: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if hits.Load() != before {
			t.Fatalf("refused unpinned envelope-net contacted HTTP server (%d -> %d)", before, hits.Load())
		}
		// 2. Supplied net=allow pin on Absent host: passes net expectation check and
		//    must refuse at the jail boundary ("read jail unavailable") with zero hits!
		dir2, bin2 := newGateDir(t)
		if err := os.WriteFile(filepath.Join(dir2, confine.PinFile), confine.Pin{Profile: confine.ProfileROv1, Net: true}.Canonical(), 0o600); err != nil {
			t.Fatal(err)
		}
		before = hits.Load()
		code, stdout, stderr = runRealGateBin(t, bin2, "SSHGATE_READ1 confined,net curl -fsS "+srv.URL)
		if code != 77 || stdout != "" || !strings.Contains(stderr, "read jail unavailable") {
			t.Fatalf("pinned-allow envelope-net on absent host not refused cleanly: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if hits.Load() != before {
			t.Fatalf("refused pinned-allow envelope-net contacted HTTP server (%d -> %d)", before, hits.Load())
		}
	})

	t.Run("signed-net", func(t *testing.T) {
		dir, bin := newGateDir(t)
		pub, priv := genKey(t)
		seedPub(t, dir, pub, 0o644)
		fps, err := hostkey.LoadHostFingerprints()
		if err != nil || len(fps) == 0 {
			t.Fatalf("SETUP: load host fingerprints: %v (count=%d)", err, len(fps))
		}
		now := time.Now().Unix()
		payload := sigwire.SigPayload{
			Cmd:   "curl -fsS " + srv.URL,
			Host:  fps[0],
			TS:    now,
			Exp:   now + 60,
			Nonce: fmt.Sprintf("abs-%d", now),
			Net:   true,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, raw)
		wire, err := sigwire.EncodeSigned(sig, payload)
		if err != nil {
			t.Fatal(err)
		}
		before := hits.Load()
		code, stdout, stderr := runRealGateBin(t, bin, wire)
		if code != 77 || stdout != "" || !strings.Contains(stderr, "read jail unavailable") {
			t.Fatalf("signed-net read not refused on absent host: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if hits.Load() != before {
			t.Fatalf("refused signed-net read contacted HTTP server (%d -> %d)", before, hits.Load())
		}
	})
}

// TestMatrixAppArmorProfileLive proves scoped AppArmor userns profile attachment
// on ubuntu-24.04-apparmor-profile without disabling the global restriction:
//   - kernel.apparmor_restrict_unprivileged_userns == 1 BEFORE and AFTER
//   - profiled gate binary is held open via a controlled FIFO read while outside
//     code reads /proc/<pid>/attr/current confirming the sshgate-gate profile
//   - an unprofiled copy at a separate path fails closed as Absent (clone:EACCES).
func TestMatrixAppArmorProfileLive(t *testing.T) {
	profiledPath := strings.TrimSpace(os.Getenv("SSHGATE_APPARMOR_PROFILED_GATE"))
	wantProfile := strings.TrimSpace(os.Getenv("SSHGATE_APPARMOR_EXPECTED_PROFILE"))
	if profiledPath == "" {
		t.Skip("SSHGATE_APPARMOR_PROFILED_GATE not set (runs on ubuntu-24.04-apparmor-profile cell)")
	}
	if wantProfile == "" {
		wantProfile = "sshgate-gate"
	}

	readClamp := func() string {
		b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
		if err != nil {
			t.Fatalf("SETUP: read apparmor_restrict_unprivileged_userns: %v", err)
		}
		return strings.TrimSpace(string(b))
	}
	if got := readClamp(); got != "1" {
		t.Fatalf("AppArmor userns restriction must stay 1 before test, got %q", got)
	}
	t.Cleanup(func() {
		if got := readClamp(); got != "1" {
			t.Errorf("AppArmor userns restriction changed during test: got %q", got)
		}
	})

	// 1. Hold the profiled gate binary alive via a controlled FIFO read and inspect
	//    its real /proc/<pid>/attr/current from outside!
	tmpDir, err := os.MkdirTemp("/tmp", "sgaa-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmpDir) })
	fifo := filepath.Join(tmpDir, "hold.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("SETUP: mkfifo: %v", err)
	}

	// Open writer end in a goroutine AFTER we read /proc/<pid>/attr/current.
	cmd := exec.Command(profiledPath)
	cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=cat "+fifo)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start profiled gate: %v", err)
	}
	pid := cmd.Process.Pid

	// Wait briefly for exec + profile transition to settle, then read /proc/<pid>/attr/current.
	var attr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/attr/current", pid))
		if err == nil {
			attr = strings.TrimSpace(string(b))
			if strings.Contains(attr, wantProfile) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Release the FIFO so the gate finishes cleanly!
	releaseDone := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			releaseDone <- err
			return
		}
		_, err = f.WriteString("apparmor-fifo-release\n")
		_ = f.Close()
		releaseDone <- err
	}()
	waitErr := cmd.Wait()
	relErr := <-releaseDone
	if waitErr != nil || relErr != nil {
		t.Fatalf("profiled gate FIFO run failed: wait=%v release=%v stdout=%q stderr=%q", waitErr, relErr, stdout.String(), stderr.String())
	}
	if !strings.Contains(attr, wantProfile) {
		t.Fatalf("profiled gate /proc/%d/attr/current = %q, want substring %q", pid, attr, wantProfile)
	}
	if stdout.String() != "apparmor-fifo-release\n" {
		t.Fatalf("profiled gate FIFO stdout = %q, want apparmor-fifo-release", stdout.String())
	}

	// Verify the profiled gate binary ACTUALLY ran inside the kernel jail (never
	// silently fell back to classifier-only!) via both doctor --json and audit.log.
	profDir := filepath.Dir(profiledPath)
	recs := auditRecords(t, profDir)
	if len(recs) == 0 || recs[len(recs)-1]["enforcement"] != "kernel" || recs[len(recs)-1]["profile"] != "ro-v1" {
		t.Fatalf("profiled gate FIFO run did not execute in kernel jail (audit=%v)", recs)
	}
	pCode, pDocOut, pDocErr := runRealGateBin(t, profiledPath, "", "doctor", "--json")
	if pCode != 0 {
		t.Fatalf("profiled gate doctor --json exit=%d stderr=%q", pCode, pDocErr)
	}
	var pRep doctorReport
	if err := json.Unmarshal([]byte(pDocOut), &pRep); err != nil {
		t.Fatalf("profiled gate doctor JSON: %v", err)
	}
	if pRep.Enforcement != "kernel" || !pRep.Rehearsal.Passed {
		t.Fatalf("profiled gate doctor did not prove kernel confinement + passing rehearsal: enforcement=%q passed=%t now=%+v",
			pRep.Enforcement, pRep.Rehearsal.Passed, pRep.Features.Now)
	}

	// 2. Verify an unprofiled copy at a temporary path is refused (Absent: clone:EACCES).
	unprofiledDir := filepath.Join(tmpDir, "unprof")
	if err := os.MkdirAll(unprofiledDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unprofBin := filepath.Join(unprofiledDir, "gate")
	raw, err := os.ReadFile(profiledPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unprofBin, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	code, docOut, docErr := runRealGateBin(t, unprofBin, "", "doctor", "--json")
	if code != 0 {
		t.Fatalf("unprofiled doctor exit=%d stderr=%q", code, docErr)
	}
	var rep doctorReport
	if err := json.Unmarshal([]byte(docOut), &rep); err != nil {
		t.Fatalf("unprofiled doctor JSON: %v", err)
	}
	if rep.Features.Now.Class != "absent" {
		t.Fatalf("unprofiled copy should report Absent under clamp=1, got %+v", rep.Features.Now)
	}
	t.Logf("AppArmor live proof OK: profiled /proc/%d/attr/current=%q; unprofiled=%s:%s; clamp=%s",
		pid, attr, rep.Features.Now.Stage, rep.Features.Now.Errno, readClamp())
}
