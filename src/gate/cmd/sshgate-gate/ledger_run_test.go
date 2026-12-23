package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

const testGateAccount = "deploy"

const (
	ledgerHeaderBytes = 64
	ledgerSlotBytes   = 64
	ledgerFileBytes   = ledgerHeaderBytes + 4096*ledgerSlotBytes
)

// Every test process, the re-exec'd test gates included, starts with a fallback
// root that cannot exist, so a test that did not choose one cannot use /tmp.
func init() {
	fallbackRootFn = func() string { return "/dev/null/no-fallback-ledger-in-tests" }
}

// ledgerHost makes a gate dir with a legacy gate.pub, and returns its key.
func ledgerHost(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	pub, priv := genKey(t)
	seedPub(t, dir, pub, 0o644)
	withGateDir(t, dir)
	// A first key set needs an installed gate that can read it.
	mustWrite(t, filepath.Join(dir, "gate"), "a gate with "+capsMarker, 0o755)
	return dir, priv
}

func homeLedger(dir string) string { return filepath.Join(dir, "nonces.ledger") }

func createLedger(t *testing.T, dir string) {
	t.Helper()
	if err := gate.NewLedger(dir).EnsureHome(); err != nil {
		t.Fatalf("create the home ledger: %v", err)
	}
}

// ledgerRecords counts the used slots of the home ledger in dir.
func ledgerRecords(t *testing.T, dir string) int {
	t.Helper()
	image, err := os.ReadFile(homeLedger(dir))
	if err != nil || len(image) != ledgerFileBytes {
		t.Fatalf("home ledger: %d bytes, %v", len(image), err)
	}
	used := 0
	for slot := range slices.Chunk(image[ledgerHeaderBytes:], ledgerSlotBytes) {
		if !bytes.Equal(slot, make([]byte, ledgerSlotBytes)) {
			used++
		}
	}
	return used
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// lastAuditIsDenied checks that the newest audit row is a denial of the outer
// signed line.
func lastAuditIsDenied(t *testing.T, dir, line string, code int) {
	t.Helper()
	rows := auditRecords(t, dir)
	if len(rows) == 0 {
		t.Fatal("the refusal was not audited")
	}
	row := rows[len(rows)-1]
	// The log redacts the signature and the payload, as for any refused envelope.
	want := redactAuditCommand(line)
	if !strings.HasPrefix(want, "SSHGATE_SIG:") || row["command"] != want || row["approval_status"] != "denied" || row["classification"] != "write" || row["exit_code"] != float64(code) {
		t.Fatalf("audit row = %v; want the outer line denied with exit %d", row, code)
	}
}

func TestEverySignedKindIsSingleUse(t *testing.T) {
	// prepare returns the payload, the gate's stdin, and ran, which reports
	// whether the command or handler took effect since the last call and undoes
	// that effect.
	for _, kind := range []struct {
		name      string
		firstExit int
		prepare   func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(out string) bool)
	}{
		{name: "read", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			target := seedTarget(t, dir)
			return freshPayload("cat " + target), nil, func(out string) bool { return out != "" }
		}},
		{name: "reveal read", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			payload := freshPayload("echo " + awsKey)
			payload.Reveal = true
			return payload, nil, func(out string) bool { return strings.Contains(out, awsKey) }
		}},
		{name: "net read", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			fake := withFakeAttempt(t, gate.ExecResult{}, nil)
			payload := freshPayload("cat /dev/null")
			payload.Net = true
			return payload, nil, func(string) bool {
				ran := fake.confined+fake.fallback != 0
				fake.confined, fake.fallback = 0, 0
				return ran
			}
		}},
		{name: "write", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			written := filepath.Join(dir, "written")
			return freshPayload("echo once >> " + written), nil, func(string) bool { return os.Remove(written) == nil }
		}},
		{name: "SSHGATE_UPDATE", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			installed := filepath.Join(dir, "gate")
			mustWrite(t, installed, "old gate", 0o755)
			update := readSelfELF(t)
			sum := sha256.Sum256(update)
			return freshPayload("SSHGATE_UPDATE " + hex.EncodeToString(sum[:])), update, func(string) bool {
				got, err := os.ReadFile(installed)
				if err != nil {
					t.Fatal(err)
				}
				mustWrite(t, installed, "old gate", 0o755)
				return string(got) != "old gate"
			}
		}},
		// A revoke that succeeds removes the ledger and the key set with the gate
		// dir. One that fails leaves both, and its replay could still succeed.
		{name: "SSHGATE_REVOKE", firstExit: exitGeneric, prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			home := t.TempDir()
			withHomeDir(t, home)
			authorized := filepath.Join(home, ".ssh", "authorized_keys")
			if err := os.MkdirAll(authorized, 0o700); err != nil {
				t.Fatal(err)
			}
			attempted := true
			return freshPayload("SSHGATE_REVOKE"), nil, func(string) bool {
				if attempted {
					attempted = false
					if err := os.Remove(authorized); err != nil {
						t.Fatal(err)
					}
					return true // the first exit code came from the handler
				}
				return !exists(filepath.Join(dir, "gate.pub"))
			}
		}},
		{name: "SSHGATE_XFER_SEND", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			box, id := genXferKeys(t)
			seedXferKeyFiles(t, dir, box, id)
			receiver, _ := genXferKeys(t)
			send, err := xferwire.EncodeSend(receiver.Public(), testXferID, testDestFP, writeSource(t, testXferPT))
			if err != nil {
				t.Fatal(err)
			}
			return freshPayload(send), nil, func(out string) bool { return out != "" }
		}},
		{name: "SSHGATE_XFER_RECV", prepare: func(t *testing.T, dir string) (sigwire.SigPayload, []byte, func(string) bool) {
			box, id := genXferKeys(t)
			seedXferKeyFiles(t, dir, box, id)
			_, sender := genXferKeys(t)
			sealed, err := xfer.Seal([]byte(testXferPT), box.Public(), sender.Private(), testXferID, testDestFP)
			if err != nil {
				t.Fatal(err)
			}
			envelope, err := sealed.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			received := filepath.Join(t.TempDir(), "received")
			receive, err := xferwire.EncodeRecv(sender.Public(), testXferID, testSrcFP, testDestFP, "0600", received)
			if err != nil {
				t.Fatal(err)
			}
			return freshPayload(receive), envelope, func(string) bool { return os.Remove(received) == nil }
		}},
	} {
		t.Run(kind.name, func(t *testing.T) {
			dir, priv := ledgerHost(t)
			payload, stdin, ran := kind.prepare(t, dir)
			line := signedLine(t, priv, payload)

			code, out, stderr := runWithStdin(t, line, stdin)
			if code != kind.firstExit || !ran(out) {
				t.Fatalf("first run: exit %d, want %d and an effect; stdout %q stderr %q", code, kind.firstExit, out, stderr)
			}
			code, out, stderr = runWithStdin(t, line, stdin)
			if ran(out) {
				t.Errorf("MUTATION-EFFECT gate-signed-command-ran-twice\nthe replay ran again")
			}
			if code != exitDataErr || out != "" || stderr != "gate: "+sigwire.GateDenyReplay+"\n" {
				t.Fatalf("MUTATION-EFFECT gate-replay-not-refused\nreplay: exit %d stdout %q stderr %q", code, out, stderr)
			}
			lastAuditIsDenied(t, dir, line, exitDataErr)
			if used := ledgerRecords(t, dir); used != 1 {
				t.Errorf("the ledger holds %d records, want 1", used)
			}
		})
	}
}

// TestRefusedSignedCommandsLeaveNoRecord: a signed line that can never run is
// refused as before, and does not use up a ledger slot.
func TestRefusedSignedCommandsLeaveNoRecord(t *testing.T) {
	for _, refused := range []struct {
		name, command, stderr string
		net                   bool
	}{
		{name: "signed read envelope", command: "SSHGATE_READ1 confined cat /dev/null", stderr: sigwire.GateDenySignedEnvelope},
		{name: "net grant on a write", command: "touch /must-not-exist", net: true, stderr: sigwire.GateDenyNetReadsOnly},
	} {
		t.Run(refused.name, func(t *testing.T) {
			dir, priv := ledgerHost(t)
			createLedger(t, dir)
			payload := freshPayload(refused.command)
			payload.Net = refused.net
			code, out, stderr := runWith(t, signedLine(t, priv, payload))
			if code != exitNoPermVal || out != "" || stderr != "gate: "+refused.stderr+"\n" {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
			}
			if used := ledgerRecords(t, dir); used != 0 {
				t.Fatalf("MUTATION-EFFECT gate-refused-command-recorded\nthe refused command left %d ledger records", used)
			}
		})
	}
}

func TestSuccessfulRunCreatesLedger(t *testing.T) {
	command := func(line string) func(*testing.T) int {
		return func(t *testing.T) int {
			code, _, _ := runWith(t, line)
			return code
		}
	}
	doctor := func(args ...string) func(*testing.T) int {
		return func(t *testing.T) int {
			code, _, _ := runDoctorJSON(t, args...)
			return code
		}
	}
	for _, run := range []struct {
		name string
		run  func(*testing.T) int
	}{
		{"unsigned read", command("echo hello")},
		{"post-install probe", command("")},
		{"SSHGATE_VERSION", command("SSHGATE_VERSION")},
		{"doctor", doctor()},
		{"doctor --pin", doctor("--pin", "--net=deny")},
	} {
		t.Run(run.name, func(t *testing.T) {
			dir, _, _ := pinHost(t)
			withHomeDir(t, t.TempDir())
			if code := run.run(t); code != exitOK {
				t.Fatalf("exit %d", code)
			}
			if used := ledgerRecords(t, dir); used != 0 {
				t.Fatalf("the new ledger holds %d records", used)
			}
		})
	}
}

// TestReadIsIdenticalWithoutLedgerCreation lists the gate dir, so a ledger
// created before the read ran would show in its output.
func TestReadIsIdenticalWithoutLedgerCreation(t *testing.T) {
	list := func(t *testing.T) (string, string) {
		dir, _ := ledgerHost(t)
		code, out, stderr := runWith(t, "ls -A "+dir)
		if code != exitOK || !strings.Contains(out, "gate.pub") {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
		}
		return dir, out + "\x00" + stderr
	}
	dir, with := list(t)
	if !exists(homeLedger(dir)) {
		t.Fatal("the read did not create the ledger")
	}
	previous := createHomeLedger
	t.Cleanup(func() { createHomeLedger = previous })
	createHomeLedger = func(*gate.Ledger) error { return syscall.ENOSPC }
	dir, without := list(t)
	if exists(homeLedger(dir)) {
		t.Fatal("the control run created the ledger")
	}
	if with != without {
		t.Fatalf("MUTATION-EFFECT gate-read-sees-new-ledger\nthe read changed:\nwith creation    %q\nwithout creation %q", with, without)
	}
}

// TestReadOutputPrecedesLedgerCreation: the client has the whole output before
// the gate starts writing the ledger.
func TestReadOutputPrecedesLedgerCreation(t *testing.T) {
	ledgerHost(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	original := os.Stdout
	defer func() { os.Stdout = original }()
	previous := createHomeLedger
	defer func() { createHomeLedger = previous }()

	const want = "all of the output\n"
	var received string
	isCreated := false
	createHomeLedger = func(*gate.Ledger) error {
		if isCreated {
			return nil
		}
		isCreated = true
		if err := reader.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Error(err)
		}
		buffer := make([]byte, len(want))
		n, _ := io.ReadFull(reader, buffer)
		received = string(buffer[:n])
		return nil
	}
	withEnv(t, "SSH_ORIGINAL_COMMAND", "echo all of the output")
	os.Stdout = writer
	code := run()
	if code != exitOK || received != want {
		t.Fatalf("MUTATION-EFFECT gate-ledger-created-before-output\nexit %d; the client had %q when the ledger was created, want %q", code, received, want)
	}
}

func TestLedgerCreationFailureLeavesReadUnchanged(t *testing.T) {
	for _, failure := range []struct {
		name    string
		breakIt func(t *testing.T, dir string)
	}{
		{"full disk", func(t *testing.T, dir string) {
			previous := createHomeLedger
			createHomeLedger = func(*gate.Ledger) error { return syscall.ENOSPC }
			t.Cleanup(func() { createHomeLedger = previous })
		}},
		{"read-only gate dir", func(t *testing.T, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("root writes through the mode bits")
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		}},
	} {
		t.Run(failure.name, func(t *testing.T) {
			dir, _ := ledgerHost(t)
			failure.breakIt(t, dir)
			code, out, stderr := runWith(t, "echo hello")
			if code != exitOK || out != "hello\n" || strings.Contains(stderr, "ledger") {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
			}
			if exists(homeLedger(dir)) {
				t.Fatal("the ledger was created")
			}
		})
	}
}

func TestFailedRunCreatesNoLedger(t *testing.T) {
	t.Run("refused net read", func(t *testing.T) {
		dir, _ := ledgerHost(t)
		if code, _, stderr := runWith(t, "SSHGATE_READ1 confined,net cat /dev/null"); code != exitNoPermVal {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
		if exists(homeLedger(dir)) {
			t.Fatal("a refused read created the ledger")
		}
	})
	t.Run("doctor usage error", func(t *testing.T) {
		dir, _, _ := pinHost(t)
		if code, _, _ := runDoctorJSON(t, "--bogus"); code != exitDataErr {
			t.Fatalf("exit %d", code)
		}
		if exists(homeLedger(dir)) {
			t.Fatal("a usage error created the ledger")
		}
	})
}

func TestRevokeLeavesNoGateDir(t *testing.T) {
	dir, priv := ledgerHost(t)
	withHomeDir(t, t.TempDir())
	// A gate dir that is back as soon as anyone asks for it, as in a re-install
	// that races the revoke, shows any step that follows the removal.
	gateDirFn = func() (string, string, error) {
		return dir, filepath.Join(dir, "gate"), os.MkdirAll(dir, 0o700)
	}
	code, out, stderr := runWith(t, signedLine(t, priv, freshPayload("SSHGATE_REVOKE")))
	if code != exitOK || !strings.HasPrefix(out, "SSHGATE_REVOKED") {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
	}
	if exists(dir) {
		t.Fatal("the gate dir is back after the revoke")
	}
}

// TestLedgerIsNotCreatedInAnotherUsersGateDir: a root-owned ledger, made by
// `sudo gate doctor`, would shut the gate's own user out of its home ledger.
func TestLedgerIsNotCreatedInAnotherUsersGateDir(t *testing.T) {
	dir, _, _ := pinHost(t)
	previous := pinUIDFn
	pinUIDFn = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { pinUIDFn = previous })
	if code, _, stderr := runDoctorJSON(t); code != exitOK {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	if exists(homeLedger(dir)) {
		t.Fatal("the ledger was created")
	}
}

// signedCanary returns a signed write and a check that it never ran.
func signedCanary(t *testing.T, dir string, priv ed25519.PrivateKey) (string, func()) {
	t.Helper()
	canary := filepath.Join(dir, "canary")
	return signedLine(t, priv, freshPayload("touch "+canary)), func() {
		t.Helper()
		if exists(canary) {
			t.Error("the refused command ran")
		}
	}
}

func TestLedgerFloorsRefuseOldSignatures(t *testing.T) {
	t.Run("boot", func(t *testing.T) {
		dir, priv := ledgerHost(t)
		line, didNotRun := signedCanary(t, dir, priv)
		boot := time.Now().Truncate(time.Second)
		ledgerBootTimeFn = func() (time.Time, error) { return boot, nil }
		t.Cleanup(func() { ledgerBootTimeFn = nil })
		code, out, stderr := runWith(t, line)
		want := "gate: " + sigwire.GateDenyFloor + " (boot) at " + boot.UTC().Format(time.RFC3339) +
			"; wait until the host has been up 30 s, then resubmit\n"
		if code != exitDataErr || out != "" || stderr != want {
			t.Fatalf("exit %d stdout %q stderr %q, want 65 and %q", code, out, stderr, want)
		}
		didNotRun()
		lastAuditIsDenied(t, dir, line, exitDataErr)
	})
	t.Run("damaged home ledger", func(t *testing.T) {
		dir, priv := ledgerHost(t)
		line, didNotRun := signedCanary(t, dir, priv)
		mustWrite(t, homeLedger(dir), "truncated", 0o600)
		code, out, stderr := runWith(t, line)
		if code != exitDataErr || out != "" || !strings.HasPrefix(stderr, "gate: "+sigwire.GateDenyFloor+" (ledger) at ") {
			t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
		}
		didNotRun()
		lastAuditIsDenied(t, dir, line, exitDataErr)
		if !exists(filepath.Join(fallbackRootFn(), fmt.Sprintf(".sshgate-ledger-%d", os.Geteuid()))) {
			t.Error("the damage floor was not stored in the test's fallback ledger")
		}
	})
}

func TestLedgerThatCannotAdmitRefusesOnlySignedCommands(t *testing.T) {
	for _, broken := range []struct {
		name, stderr string
		breakIt      func(t *testing.T, dir string)
	}{
		{"unavailable", "gate: nonce ledger unavailable\n", func(t *testing.T, dir string) {
			// A directory cannot be the home ledger, and the default fallback root
			// of these tests does not exist.
			if err := os.Mkdir(homeLedger(dir), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"full", "gate: nonce ledger full\n", fillHomeLedger},
	} {
		t.Run(broken.name, func(t *testing.T) {
			dir, priv := ledgerHost(t)
			line, didNotRun := signedCanary(t, dir, priv)
			broken.breakIt(t, dir)
			withEnv(t, "SSH_ORIGINAL_COMMAND", line)
			withHostFPs(t, testGateHostFP)
			var code int
			var out string
			// Not runWith, which would give the unavailable case a working fallback.
			stderr := captureStderr(t, func() { out = captureStdout(t, func() { code = run() }) })
			if code != exitSoftware || out != "" || stderr != broken.stderr {
				t.Fatalf("exit %d stdout %q stderr %q, want 70 and %q", code, out, stderr, broken.stderr)
			}
			didNotRun()
			lastAuditIsDenied(t, dir, line, exitSoftware)
			if code, out, stderr := runWith(t, "echo hello"); code != exitOK || out != "hello\n" {
				t.Fatalf("unsigned read: exit %d stdout %q stderr %q", code, out, stderr)
			}
		})
	}
}

// fillHomeLedger writes a live record into every slot of the home ledger.
func fillHomeLedger(t *testing.T, dir string) {
	t.Helper()
	createLedger(t, dir)
	var slots []byte
	for i := range uint32(4096) {
		slot := make([]byte, 56)
		binary.BigEndian.PutUint32(slot, i+1)
		binary.BigEndian.PutUint64(slot[32:], uint64(time.Now().Unix()))
		sum := sha256.Sum256(append(binary.BigEndian.AppendUint32([]byte("sshgate-ledger-slot-v1\x00"), i), slot...))
		slots = append(append(slots, slot...), sum[:8]...)
	}
	file, err := os.OpenFile(homeLedger(dir), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteAt(slots, ledgerHeaderBytes); err != nil {
		t.Fatal(err)
	}
}

// TestSignatureExpiringDuringAdmissionDoesNotRun holds the ledger's lock until
// a signature that already verified has expired.
func TestSignatureExpiringDuringAdmissionDoesNotRun(t *testing.T) {
	dir, priv := ledgerHost(t)
	createLedger(t, dir)
	fd, err := syscall.Open(homeLedger(dir), syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(dir, "canary")
	payload := freshPayload("touch " + canary)
	payload.Exp = time.Now().Unix() + 3
	unlock := time.AfterFunc(time.Until(time.Unix(payload.Exp, 0)), func() { _ = syscall.Flock(fd, syscall.LOCK_UN) })
	defer unlock.Stop()

	code, out, stderr := runWith(t, signedLine(t, priv, payload))
	if code != exitDataErr || out != "" || stderr != "gate: "+gate.ErrExpired.Error()+"\n" || exists(canary) {
		t.Fatalf("exit %d stdout %q stderr %q ran %v", code, out, stderr, exists(canary))
	}
	if used := ledgerRecords(t, dir); used != 1 {
		t.Fatalf("the ledger holds %d records: the signature expired before admission, not during it", used)
	}
}

func signedLineV2(t *testing.T, priv ed25519.PrivateKey, payload sigwire.SigPayload) string {
	t.Helper()
	context, ok := sigwire.ContextFor(payload.Cmd)
	if !ok {
		t.Fatalf("no signing context for %q", payload.Cmd)
	}
	payload.V, payload.Ctx = sigwire.EnvelopeV2, string(context)
	payload.Kid = sigwire.KeyID(priv.Public().(ed25519.PublicKey))
	if payload.User == "" {
		payload.User = testGateAccount
	}
	payload.Nonce = fmt.Sprintf("%0*d", sigwire.V2NonceLen, freshNonces.Add(1))
	message, err := sigwire.SigningBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	line, err := sigwire.EncodeSigned(ed25519.Sign(priv, message), payload)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// seedKeyset makes gate.pub a key set of two sign keys and returns them.
func seedKeyset(t *testing.T, dir string) []ed25519.PrivateKey {
	t.Helper()
	set := &keyset.Keyset{Seq: 1}
	var privs []ed25519.PrivateKey
	for range 2 {
		pub, priv := genKey(t)
		key, err := keyset.NewKey(keyset.RoleSign, pub)
		if err != nil {
			t.Fatal(err)
		}
		set.Keys, privs = append(set.Keys, key), append(privs, priv)
	}
	document, err := set.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	seedPub(t, dir, document, 0o644)
	return privs
}

func TestEnvelopeVersionsRunOnceWithEachKeyFormat(t *testing.T) {
	for _, format := range []string{"legacy", "keyset"} {
		for version, sign := range map[string]func(*testing.T, ed25519.PrivateKey, sigwire.SigPayload) string{"v1": signedLine, "v2": signedLineV2} {
			t.Run(format+"/"+version, func(t *testing.T) {
				dir, priv := ledgerHost(t)
				privs := []ed25519.PrivateKey{priv}
				if format == "keyset" {
					privs = seedKeyset(t, dir)
				}
				for i, priv := range privs {
					written := filepath.Join(dir, fmt.Sprintf("written-%d", i))
					line := sign(t, priv, freshPayload("echo once >> "+written))
					if code, _, stderr := runWith(t, line); code != exitOK {
						t.Fatalf("key %d: exit %d stderr %q", i, code, stderr)
					}
					if code, _, stderr := runWith(t, line); code != exitDataErr || stderr != "gate: "+sigwire.GateDenyReplay+"\n" {
						t.Fatalf("key %d replay: exit %d stderr %q", i, code, stderr)
					}
					if got, _ := os.ReadFile(written); string(got) != "once\n" {
						t.Fatalf("key %d: the write left %q", i, got)
					}
				}
			})
		}
	}
}

func TestInvalidKeysetRefusesEveryCommand(t *testing.T) {
	dir := t.TempDir()
	withGateDir(t, dir)
	priv := seedKeyset(t, dir)[0]
	document, err := os.ReadFile(filepath.Join(dir, "gate.pub"))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "gate.pub"), strings.Replace(string(document), `"role":"sign"`, `"role":"admin"`, 1), 0o644)
	write, didNotRun := signedCanary(t, dir, priv)
	for name, line := range map[string]string{"read": "echo hello", "write": write} {
		if code, out, stderr := runWith(t, line); code != exitSoftware || out != "" || !strings.Contains(stderr, "load pubkey") {
			t.Errorf("%s: exit %d stdout %q stderr %q", name, code, out, stderr)
		}
	}
	didNotRun()
}

func TestVersionReportsKeysetAsWritable(t *testing.T) {
	dir := t.TempDir()
	withGateDir(t, dir)
	withHomeDir(t, t.TempDir())
	seedKeyset(t, dir)
	if code, out, _ := runWith(t, "SSHGATE_VERSION"); code != exitOK || !strings.HasSuffix(out, " tier=rw\n") {
		t.Fatalf("exit %d stdout %q, want tier=rw", code, out)
	}
}
