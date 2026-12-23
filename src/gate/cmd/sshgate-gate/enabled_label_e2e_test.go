//go:build linux && jail_e2e

package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/gate/confine"
)

// verifyEnabledGateLabelContract runs the shared P7.1 enabled-state capability
// and command-execution contract against an already-staged gate binary (used by
// both TestGateBinaryEnabledLabelContract and TestReleaseGateLabelContract).
func verifyEnabledGateLabelContract(t *testing.T, dir, bin string) {
	t.Helper()
	if !loadIntendedKernelLabelEnabled(t) || !confine.KernelLabelEnabled {
		t.Fatalf("enabled label contract requires intended_enabled=true and confine.KernelLabelEnabled=true (got %t / %t)",
			loadIntendedKernelLabelEnabled(t), confine.KernelLabelEnabled)
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	// Until the v0.4 release cut, dist/gate is an older gate.
	isPreV04 := !readsKeyset(body)
	version, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	if isPreV04 && !strings.HasPrefix(string(version), "v0.2.") && !strings.HasPrefix(string(version), "v0.3.") {
		t.Fatalf("VERSION is %s, but the gate has no %s: run make release-gate", strings.TrimSpace(string(version)), capsMarker)
	}

	runDoctor := func(args ...string) (int, doctorReport) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"doctor", "--json"}, args...)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("doctor %v: %v", args, err)
		}
		var d doctorReport
		if err := json.Unmarshal(stdout.Bytes(), &d); err != nil {
			t.Fatalf("doctor %v decode: exit=%d stdout=%q stderr=%q err=%v", args, code, stdout.String(), stderr.String(), err)
		}
		return code, d
	}

	runVerb := func() (int, jailVerbReport) {
		t.Helper()
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND=SSHGATE_JAIL")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("verb: %v", err)
		}
		line := stdout.String()
		if isPreV04 {
			if strings.Contains(line, "sig_v2") {
				t.Fatalf("a gate without %s offers v2 signatures: %q", capsMarker, line)
			}
			line = strings.Replace(line, `,"reason":`, `,"sig_v2":false,"reason":`, 1)
			line = strings.TrimSuffix(line, "}\n") + `,"account":""}` + "\n"
		}
		verb := decodeVerbLine(t, line)
		if verb.SigV2 == isPreV04 {
			t.Fatalf("sig_v2 is %t from a gate that has %s: %t", verb.SigV2, capsMarker, !isPreV04)
		}
		return code, verb
	}

	runCmd := func(orig string) (int, string, string) {
		t.Helper()
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND="+orig)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("run %q: %v", orig, err)
		}
		return code, stdout.String(), stderr.String()
	}

	// 1. Unpinned capable host: pin-to-claim now, read-only (kernel) after pinning.
	code, doc := runDoctor()
	if code != exitOK || doc.Enforcement != "kernel" || doc.Label != confine.LabelPinToClaim || !doc.Rehearsal.Passed || doc.Pin.LabelAfter != confine.LabelReadOnlyKernel {
		t.Fatalf("unpinned doctor: exit=%d report=%+v", code, doc)
	}
	vcode, verb := runVerb()
	if vcode != exitOK || verb.Enforcement != "kernel" || verb.Pinned || verb.Net || verb.Label != confine.LabelPinToClaim {
		t.Fatalf("unpinned verb: exit=%d report=%+v", vcode, verb)
	}

	// 2. Pin net=deny: both doctor and SSHGATE_JAIL report "read-only (kernel)".
	if code, doc = runDoctor("--pin", "--net=deny"); code != exitOK || doc.Pin.Result != "written" || doc.Pin.LabelAfter != confine.LabelReadOnlyKernel {
		t.Fatalf("pin net=deny: exit=%d report=%+v", code, doc)
	}
	if code, doc = runDoctor(); code != exitOK || doc.Label != confine.LabelReadOnlyKernel || doc.Enforcement != "kernel" {
		t.Fatalf("pinned net=deny doctor: exit=%d report=%+v", code, doc)
	}
	if vcode, verb = runVerb(); vcode != exitOK || verb.Enforcement != "kernel" || !verb.Pinned || verb.Net || len(verb.Unmet) != 0 || verb.Label != confine.LabelReadOnlyKernel {
		t.Fatalf("pinned net=deny verb: exit=%d report=%+v", vcode, verb)
	}

	// 3. Ordinary strict deny-pin read executes in kernel jail with no network.
	witnessFile := filepath.Join(dir, "witness.txt")
	if err := os.WriteFile(witnessFile, []byte("enabled-contract-witness\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rcode, rout, rerr := runCmd("cat " + witnessFile)
	if rcode != exitOK || rout != "enabled-contract-witness\n" {
		t.Fatalf("strict deny-pin read: exit=%d stdout=%q stderr=%q", rcode, rout, rerr)
	}
	recs := auditRecords(t, dir)
	if len(recs) == 0 {
		t.Fatal("strict deny-pin read produced no audit record")
	}
	last := recs[len(recs)-1]
	if last["enforcement"] != "kernel" || last["net"] != false {
		t.Fatalf("strict deny-pin audit unexpected: %+v", last)
	}

	// 4. Pin net=allow: both doctor and verb report network-open label (NOT read-only),
	//    and an unsigned confined,net envelope succeeds with network witness.
	if code, doc = runDoctor("--pin", "--net=allow"); code != exitOK || doc.Pin.Result != "written" || doc.Pin.LabelAfter != confine.LabelNetworkOpen {
		t.Fatalf("pin net=allow: exit=%d report=%+v", code, doc)
	}
	if vcode, verb = runVerb(); vcode != exitOK || !verb.Pinned || !verb.Net || verb.Label != confine.LabelNetworkOpen {
		t.Fatalf("pinned net=allow verb: exit=%d report=%+v", vcode, verb)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			_, _ = conn.Write([]byte("net-open-ok\n"))
			_ = conn.Close()
		}
	}()
	if _, err := exec.LookPath("curl"); err == nil {
		ncode, _, _ := runCmd("SSHGATE_READ1 confined,net curl -sS --max-time 2 http://" + ln.Addr().String())
		// Either HTTP reply or malformed HTTP-0.9 exit 52/1 proves socket connect was allowed (not EPERM exit 7).
		if ncode == 7 || ncode == exitNoPermVal {
			t.Fatalf("net=allow confined,net envelope blocked socket connect: exit=%d", ncode)
		}
	}

	// 5. Damaged pin (0666): doctor & verb report reads denied, and read refuses
	//    with exit 77 and zero witness output.
	if err := os.Chmod(filepath.Join(dir, confine.PinFile), 0o666); err != nil {
		t.Fatal(err)
	}
	if vcode, verb = runVerb(); vcode != exitOK || verb.Label != confine.LabelDenied {
		t.Fatalf("damaged pin verb: exit=%d report=%+v", vcode, verb)
	}
	dcode, dout, derr := runCmd("cat " + witnessFile)
	if dcode != exitNoPermVal || strings.Contains(dout, "enabled-contract-witness") {
		t.Fatalf("damaged pin allowed read: exit=%d stdout=%q stderr=%q", dcode, dout, derr)
	}
}

// TestGateBinaryEnabledLabelContract validates the native gate binary's P7.1
// enabled label contract across unpinned, pinned net=deny, pinned net=allow,
// and damaged-pin states (using candidate bytes when GATE_TEST_MODE=candidate).
func TestGateBinaryEnabledLabelContract(t *testing.T) {
	requireJail(t)
	dir := shortTempDir(t)
	bin := filepath.Join(dir, "gate")
	stageNativeGateBinary(t, bin)
	verifyEnabledGateLabelContract(t, dir, bin)
}

// TestReleaseGateLabelContract verifies the committed dist/gate release binary
// matches its .sha256 sidecar, carries zero mutation build flags, and satisfies
// the shared enabled-state label contract without rebuilding.
func TestReleaseGateLabelContract(t *testing.T) {
	requireJail(t)
	distDir := filepath.Join("..", "..", "..", "..", "dist", "gate")
	srcBin := filepath.Join(distDir, "sshgate-gate-linux-amd64")
	sidecarRaw, err := os.ReadFile(srcBin + ".sha256")
	if err != nil {
		t.Fatalf("read dist/gate sidecar: %v", err)
	}
	fields := strings.Fields(string(sidecarRaw))
	if len(fields) < 1 || len(fields[0]) != 64 {
		t.Fatalf("malformed dist/gate .sha256 sidecar: %q", string(sidecarRaw))
	}
	wantSHA := strings.ToLower(fields[0])
	raw, err := os.ReadFile(srcBin)
	if err != nil {
		t.Fatalf("read dist/gate binary: %v", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		t.Fatalf("dist/gate digest mismatch: got %s, sidecar wants %s", got, wantSHA)
	}
	info, err := buildinfo.ReadFile(srcBin)
	if err != nil {
		t.Fatalf("buildinfo.ReadFile(%s): %v", srcBin, err)
	}
	for _, setting := range info.Settings {
		if (setting.Key == "-tags" && strings.Contains(setting.Value, "jail_mutation")) ||
			(setting.Key == "-ldflags" && strings.Contains(setting.Value, "jailmut")) {
			t.Fatalf("dist/gate carries mutation setting %s=%s", setting.Key, setting.Value)
		}
	}
	dir := shortTempDir(t)
	bin := filepath.Join(dir, "gate")
	if err := os.WriteFile(bin, raw, 0o755); err != nil {
		t.Fatalf("stage dist/gate copy: %v", err)
	}
	verifyEnabledGateLabelContract(t, dir, bin)
}
