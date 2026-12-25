//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// draftKey and updateDraft are the wire form of an update. They are written out
// here so that a test can also make the drafts the keyset package refuses to.
type draftKey struct {
	Kid  string `json:"kid"`
	Role string `json:"role"`
	Pub  string `json:"pub"`
}

type updateDraft struct {
	V          int        `json:"v"`
	Host       string     `json:"host"`
	User       string     `json:"user"`
	PrevSeq    uint64     `json:"prev_seq"`
	PrevDigest string     `json:"prev_digest"`
	Seq        uint64     `json:"seq"`
	TS         int64      `json:"ts"`
	Exp        int64      `json:"exp"`
	Nonce      string     `json:"nonce"`
	Keys       []draftKey `json:"keys"`
}

func keyOf(priv ed25519.PrivateKey, role string) draftKey {
	pub := priv.Public().(ed25519.PublicKey)
	return draftKey{sigwire.KeyID(pub), role, base64.StdEncoding.EncodeToString(pub)}
}

func newSigner(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv := genKey(t)
	return priv
}

// documentDigest is the key set digest of a gate.pub document, computed from
// its definition.
func documentDigest(document []byte) string {
	sum := sha256.Sum256(append([]byte("sshgate-keyset\x00digest-v1\x00"), document...))
	return hex.EncodeToString(sum[:])
}

func keysetDocument(t *testing.T, seq uint64, keys ...draftKey) []byte {
	t.Helper()
	list, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Appendf(nil, `{"format":"sshgate-keyset-v1","seq":%d,"keys":%s}`, seq, list)
}

// draftAfter returns a valid update to keys from the key set (seq, current).
func draftAfter(t *testing.T, seq uint64, current []draftKey, keys ...draftKey) updateDraft {
	t.Helper()
	now := time.Now().Unix()
	return updateDraft{
		V: 1, Host: testGateHostFP, User: testGateAccount, PrevSeq: seq, PrevDigest: documentDigest(keysetDocument(t, seq, current...)),
		Seq: seq + 1, TS: now - 1, Exp: now + 240, Nonce: fmt.Sprintf("%022d", freshNonces.Add(1)), Keys: keys,
	}
}

func (d updateDraft) line(t *testing.T, signers ...ed25519.PrivateKey) string {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return rawUpdateLine(raw, sigwire.KeysetSigningBytes(raw), signers...)
}

func rawUpdateLine(raw, message []byte, signers ...ed25519.PrivateKey) string {
	line := "SSHGATE_KEYSET " + base64.RawURLEncoding.EncodeToString(raw)
	for _, priv := range signers {
		line += " " + sigwire.KeyID(priv.Public().(ed25519.PublicKey)) + ":" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, message))
	}
	return line
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// runInPlace is runWith without its fallback ledger, for a test that has
// already chosen one.
func runInPlace(t *testing.T, line string) (code int, out, stderr string) {
	t.Helper()
	withHostFPs(t, testGateHostFP)
	withEnv(t, "SSH_ORIGINAL_COMMAND", line)
	stderr = captureStderr(t, func() { out = captureStdout(t, func() { code = run() }) })
	return code, out, stderr
}

// ── A gate in its own process ─────────────────────────────────────────────

const gateProcessEnv = "SSHGATE_TEST_KEYSET_GATE"

type gateProcess struct {
	Dir, Fallback, Line string
	// Refuse makes the kernel refuse a kind of system call: "ledger writes" or
	// "locks".
	Refuse string
	// Stdin is the file on the gate's standard input.
	Stdin string
	// StopBefore is the file before whose replacement the gate stops. It then
	// writes a byte to descriptor 3 and waits for the end of descriptor 4.
	StopBefore string
}

type gateResult struct {
	Code        int
	Out, Stderr string
}

// TestKeysetGateProcess is the child of the tests that need a second gate, or
// one with refused system calls.
func TestKeysetGateProcess(t *testing.T) {
	config := os.Getenv(gateProcessEnv)
	if config == "" {
		return
	}
	var p gateProcess
	if err := json.Unmarshal([]byte(config), &p); err != nil {
		t.Fatal(err)
	}
	withGateDir(t, p.Dir)
	withFallbackRoot(t, p.Fallback)
	refuseSyscalls(t, p.Refuse)
	if p.StopBefore != "" {
		reached, release := os.NewFile(3, "reached"), os.NewFile(4, "release")
		replaceFile = func(path string, body []byte, mode os.FileMode) error {
			if path == p.StopBefore {
				if _, err := reached.Write([]byte{1}); err != nil {
					return err
				}
				_, _ = io.Copy(io.Discard, release)
			}
			return gate.AtomicReplace(path, body, mode)
		}
	}
	var result gateResult
	result.Code, result.Out, result.Stderr = runInPlace(t, p.Line)
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("\nRESULT %s\n", encoded)
}

// startGate starts p. A crash gives code -1 and the process's output.
func startGate(t *testing.T, p gateProcess, extraFiles ...*os.File) (pid int, result <-chan gateResult) {
	t.Helper()
	config, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeysetGateProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), gateProcessEnv+"="+string(config))
	cmd.ExtraFiles = extraFiles
	if p.Stdin != "" {
		stdin, err := os.Open(p.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		cmd.Stdin = stdin
	}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	results := make(chan gateResult, 1)
	go func() {
		_ = cmd.Wait()
		_, encoded, ok := strings.Cut(output.String(), "\nRESULT ")
		var result gateResult
		if !ok || json.NewDecoder(strings.NewReader(encoded)).Decode(&result) != nil {
			result = gateResult{Code: -1, Stderr: output.String()}
		}
		results <- result
	}()
	return cmd.Process.Pid, results
}

// startStoppedGate starts p and returns once it stands before the replacement
// of p.StopBefore. release lets it go on.
func startStoppedGate(t *testing.T, p gateProcess) (release func(), result <-chan gateResult) {
	t.Helper()
	pipe := func() (reader, writer *os.File) {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = reader.Close(), writer.Close() })
		return reader, writer
	}
	reached, childReached := pipe()
	childRelease, releaser := pipe()
	_, results := startGate(t, p, childReached, childRelease)
	_, _ = childReached.Close(), childRelease.Close()
	if err := reached.SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(reached, make([]byte, 1)); err != nil {
		t.Fatalf("the gate never stood before its write (%v): %+v", err, mustFinish(t, results))
	}
	return func() { _ = releaser.Close() }, results
}

// waitsOrFinishes returns once process pid is blocked on a flock, or has
// finished; then it gives the result back through a new channel.
func waitsOrFinishes(t *testing.T, pid int, results <-chan gateResult) (isWaiting bool, result <-chan gateResult) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !waitsForLock(t, pid) {
		select {
		case done := <-results:
			finished := make(chan gateResult, 1)
			finished <- done
			return false, finished
		case <-time.After(5 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the gate neither waits for a lock nor finishes")
		}
	}
	return true, results
}

func mustFinish(t *testing.T, results <-chan gateResult) gateResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(60 * time.Second):
		t.Fatal("the gate process did not finish")
	}
	return gateResult{}
}

// refuseSyscalls gives this whole process a seccomp filter. It stands in for a
// read-only home (EROFS on the ledger's own open flags) and for NFS without a
// lock manager (ENOLCK), which a test without root cannot mount.
func refuseSyscalls(t *testing.T, what string) {
	t.Helper()
	const nr, openFlags = 0, 32 // offsets in struct seccomp_data, little-endian
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	unlessEqual := func(value uint32, skip uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: value, Jf: skip}
	}
	fail := func(errno syscall.Errno) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)}
	}
	var filter []unix.SockFilter
	switch what {
	case "":
		return
	case "locks":
		filter = []unix.SockFilter{load(nr), unlessEqual(unix.SYS_FLOCK, 1), fail(unix.ENOLCK)}
	case "ledger writes":
		const mask = unix.O_ACCMODE | unix.O_NOFOLLOW | unix.O_NONBLOCK
		filter = []unix.SockFilter{
			load(nr), unlessEqual(unix.SYS_OPENAT, 4), load(openFlags),
			{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: mask},
			unlessEqual(unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 1), fail(unix.EROFS),
		}
	default:
		t.Fatalf("unknown refusal %q", what)
	}
	filter = append(filter, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// TSYNC gives the other threads this thread's no_new_privs and filter.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatalf("no_new_privs: %v", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program))); errno != 0 {
		t.Fatalf("seccomp: %v", errno)
	}
}

// ── SSHGATE_KEYSET ────────────────────────────────────────────────────────

// keysetHost makes a gate dir whose gate.pub is the key set (seq, keys).
func keysetHost(t *testing.T, seq uint64, keys ...draftKey) string {
	t.Helper()
	dir := t.TempDir()
	withGateDir(t, dir)
	seedPub(t, dir, keysetDocument(t, seq, keys...), 0o644)
	return dir
}

func TestKeysetRotationMovesAuthorityToTheNewKey(t *testing.T) {
	dir, oldKey := ledgerHost(t)
	newKey := newSigner(t)
	oldEntry, newEntry := keyOf(oldKey, "sign"), keyOf(newKey, "sign")
	pubPath := filepath.Join(dir, "gate.pub")

	apply := func(update updateDraft, signers ...ed25519.PrivateKey) {
		t.Helper()
		document := keysetDocument(t, update.Seq, update.Keys...)
		code, out, stderr := runWith(t, update.line(t, signers...))
		if want := fmt.Sprintf("SSHGATE_KEYSET_OK seq=%d digest=%s\n", update.Seq, documentDigest(document)); code != exitOK || out != want || stderr != "" {
			t.Fatalf("exit %d stdout %q stderr %q, want 0 and %q", code, out, stderr, want)
		}
		if got := mustRead(t, pubPath); !bytes.Equal(got, document) {
			t.Fatalf("gate.pub = %s, want %s", got, document)
		}
		if info, err := os.Stat(pubPath); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("gate.pub mode %v, %v", info.Mode(), err)
		}
		var kids []string
		for _, key := range update.Keys {
			kids = append(kids, key.Kid+":"+key.Role)
		}
		rows := auditRecords(t, dir)
		row := rows[len(rows)-1]
		if row["command"] != fmt.Sprintf("SSHGATE_KEYSET seq=%d kids=%s", update.Seq, strings.Join(kids, ",")) ||
			row["classification"] != "write" || row["approval_status"] != "signed" || row["exit_code"] != float64(exitOK) {
			t.Fatalf("audit row = %v", row)
		}
	}
	accepts := func(name string, key ed25519.PrivateKey, want bool) {
		t.Helper()
		canary := filepath.Join(dir, "canary")
		wantCode := exitOK
		if !want {
			wantCode = exitDataErr
		}
		code, _, stderr := runWith(t, signedLine(t, key, freshPayload("touch "+canary)))
		if ran := os.Remove(canary) == nil; code != wantCode || ran != want {
			t.Fatalf("%s key, v2: exit %d, ran %v, want %v; stderr %q", name, code, ran, want, stderr)
		}
		// The gate checks a v1 signature before it refuses the old form, so
		// its answer tells whether it trusts the key.
		v1Answer := "gate: " + sigwire.GateDenyOldEnvelope + "\n"
		code, _, stderr = runWith(t, signedLineV1(t, key, freshPayload("touch "+canary)))
		if ran := os.Remove(canary) == nil; code != exitDataErr || ran || (stderr == v1Answer) != want {
			t.Fatalf("%s key, v1: exit %d, ran %v; stderr %q", name, code, ran, stderr)
		}
	}

	accepts("old", oldKey, true)
	accepts("new", newKey, false)
	apply(draftAfter(t, 0, []draftKey{oldEntry}, oldEntry, newEntry), oldKey, newKey)
	accepts("old", oldKey, true)
	accepts("new", newKey, true)
	apply(draftAfter(t, 1, []draftKey{oldEntry, newEntry}, newEntry), newKey)
	accepts("old", oldKey, false)
	accepts("new", newKey, true)
}

func TestAppliedKeysetUpdateIsRefusedWithoutTheLedger(t *testing.T) {
	dir, oldKey := ledgerHost(t)
	newKey := newSigner(t)
	line := draftAfter(t, 0, []draftKey{keyOf(oldKey, "sign")}, keyOf(oldKey, "sign"), keyOf(newKey, "sign")).line(t, oldKey, newKey)
	if code, _, stderr := runWith(t, line); code != exitOK {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	applied := mustRead(t, filepath.Join(dir, "gate.pub"))
	code, out, stderr := runWith(t, line)
	if code != exitDataErr || out != "" || !strings.Contains(stderr, keyset.ErrSeqMismatch.Error()) {
		t.Fatalf("resent: exit %d stdout %q stderr %q", code, out, stderr)
	}
	if !bytes.Equal(mustRead(t, filepath.Join(dir, "gate.pub")), applied) {
		t.Fatal("the resent update changed gate.pub")
	}
	if used := ledgerRecords(t, dir); used != 0 {
		t.Fatalf("the ledger holds %d records", used)
	}
}

func TestRefusedKeysetUpdateLeavesTheKeySetUnchanged(t *testing.T) {
	sign, lease, added, stranger := newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	current := []draftKey{keyOf(sign, "sign"), keyOf(lease, "lease")}
	kept := slices.Concat(current, []draftKey{keyOf(added, "sign")})
	valid := func(t *testing.T) updateDraft { return draftAfter(t, 7, current, kept...) }
	// edited is the valid update with one change, signed by every key it needs.
	edited := func(change func(*updateDraft)) func(*testing.T) string {
		return func(t *testing.T) string {
			update := valid(t)
			change(&update)
			return update.line(t, sign, added)
		}
	}
	keys := func(signers []ed25519.PrivateKey, keys ...draftKey) func(*testing.T) string {
		return func(t *testing.T) string { return draftAfter(t, 7, current, keys...).line(t, signers...) }
	}
	by := func(signers ...ed25519.PrivateKey) []ed25519.PrivateKey { return signers }
	reworded := func(change func(raw string) string) func(*testing.T) string {
		return func(t *testing.T) string {
			raw, err := json.Marshal(valid(t))
			if err != nil {
				t.Fatal(err)
			}
			changed := []byte(change(string(raw)))
			return rawUpdateLine(changed, sigwire.KeysetSigningBytes(changed), sign, added)
		}
	}
	relined := func(change func(line string) string) func(*testing.T) string {
		return func(t *testing.T) string { return change(valid(t).line(t, sign, added)) }
	}
	otherMessage := func(message func(raw []byte) []byte) func(*testing.T) string {
		return func(t *testing.T) string {
			raw, err := json.Marshal(valid(t))
			if err != nil {
				t.Fatal(err)
			}
			return rawUpdateLine(raw, message(raw), sign, added)
		}
	}
	unkeyed := keyOf(added, "sign")
	unkeyed.Kid = strings.Repeat("0", 16)

	for _, refused := range []struct {
		name string
		line func(*testing.T) string
		want error
	}{
		{"lower seq", edited(func(u *updateDraft) { u.Seq = 6 }), keyset.ErrSeqMismatch},
		{"equal seq", edited(func(u *updateDraft) { u.Seq = 7 }), keyset.ErrSeqMismatch},
		{"skipped seq", edited(func(u *updateDraft) { u.Seq = 9 }), keyset.ErrSeqMismatch},
		{"other prev_seq", edited(func(u *updateDraft) { u.PrevSeq, u.Seq = 6, 7 }), keyset.ErrSeqMismatch},
		{"other prev_digest", edited(func(u *updateDraft) { u.PrevDigest = strings.Repeat("0", 64) }), keyset.ErrDigestMismatch},
		{"other host", edited(func(u *updateDraft) { u.Host = "SHA256:another" }), keyset.ErrHostMismatch},
		{"other account", edited(func(u *updateDraft) { u.User = "root" }), keyset.ErrAccountMismatch},
		{"no account", edited(func(u *updateDraft) { u.User = "" }), keyset.ErrBadFormat},
		{"expired", edited(func(u *updateDraft) { u.TS -= 300; u.Exp = u.TS + 200 }), keyset.ErrExpired},
		{"not yet valid", edited(func(u *updateDraft) { u.TS += 120; u.Exp = u.TS + 200 }), keyset.ErrNotYetValid},
		{"window over 300 s", edited(func(u *updateDraft) { u.Exp = u.TS + 301 }), keyset.ErrValidityTooLong},
		{"authority only from the added key", keys(by(added), kept...), keyset.ErrMissingAuthority},
		{"authority only from a key that is dropped", keys(by(sign, added), keyOf(added, "sign")), keyset.ErrMissingAuthority},
		{"authority only from a lease key", keys(by(lease, added), kept...), keyset.ErrMissingAuthority},
		{"no possession of the added key", keys(by(sign), kept...), keyset.ErrMissingPossession},
		{"no possession of an added lease key", keys(by(sign), current[0], keyOf(added, "lease")), keyset.ErrMissingPossession},
		{"sign key becomes a lease key", keys(by(sign, added), keyOf(sign, "lease"), keyOf(added, "sign")), keyset.ErrRoleChange},
		{"lease key becomes a sign key", keys(by(sign), current[0], keyOf(lease, "sign")), keyset.ErrRoleChange},
		{"signature by a stranger", keys(by(sign, added, stranger), kept...), keyset.ErrUnknownKid},
		{"no keys", keys(by(sign)), keyset.ErrBadFormat},
		{"no sign key", keys(by(sign), current[1]), keyset.ErrBadFormat},
		{"five keys", keys(by(sign), current[0], keyOf(newSigner(t), "sign"), keyOf(newSigner(t), "sign"), keyOf(newSigner(t), "sign"), keyOf(newSigner(t), "sign")), keyset.ErrBadFormat},
		{"unknown role", keys(by(sign, added), current[0], keyOf(added, "admin")), keyset.ErrBadFormat},
		{"kid of another key", keys(by(sign, added), current[0], unkeyed), keyset.ErrBadFormat},
		{"key listed twice", keys(by(sign), current[0], current[0]), keyset.ErrBadFormat},
		{"signed in the exec context", otherMessage(func(raw []byte) []byte {
			return bytes.Replace(sigwire.KeysetSigningBytes(raw), []byte("keyset-v2"), []byte("exec-v2"), 1)
		}), keyset.ErrBadSig},
		{"signed without a context", otherMessage(func(raw []byte) []byte { return raw }), keyset.ErrBadSig},
		{"unknown field", reworded(func(raw string) string { return strings.Replace(raw, "{", `{"extra":1,`, 1) }), keyset.ErrBadFormat},
		{"trailing data", reworded(func(raw string) string { return raw + "{}" }), keyset.ErrBadFormat},
		{"other version", reworded(func(raw string) string { return strings.Replace(raw, `"v":1`, `"v":2`, 1) }), keyset.ErrBadFormat},
		{"no signature", relined(func(line string) string { return strings.Join(strings.Fields(line)[:2], " ") }), keyset.ErrBadFormat},
		{"one kid twice", relined(func(line string) string { return line + " " + strings.Fields(line)[2] }), keyset.ErrBadFormat},
		{"nine signatures", func(t *testing.T) string {
			signers := by(sign, added)
			for len(signers) < 9 {
				signers = append(signers, newSigner(t))
			}
			return valid(t).line(t, signers...)
		}, keyset.ErrBadFormat},
		{"over 8192 bytes", relined(func(line string) string { return line + strings.Repeat("A", 8193-len(line)) }), keyset.ErrBadFormat},
		{"nothing after the verb", func(*testing.T) string { return "SSHGATE_KEYSET " }, keyset.ErrBadFormat},
	} {
		t.Run(refused.name, func(t *testing.T) {
			dir := keysetHost(t, 7, current...)
			before := mustRead(t, filepath.Join(dir, "gate.pub"))
			code, out, stderr := runWith(t, refused.line(t))
			if code != exitDataErr || out != "" || !strings.Contains(stderr, refused.want.Error()) {
				t.Errorf("exit %d stdout %q stderr %q, want 65 and %q", code, out, stderr, refused.want)
			}
			if !bytes.Equal(mustRead(t, filepath.Join(dir, "gate.pub")), before) {
				t.Error("gate.pub changed")
			}
			rows := auditRecords(t, dir)
			if len(rows) != 1 || rows[0]["approval_status"] != "denied" || rows[0]["exit_code"] != float64(exitDataErr) {
				t.Errorf("audit rows = %v, want one denial", rows)
			}
		})
	}
	// The table proves nothing if the update it varies is itself refused.
	t.Run("control", func(t *testing.T) {
		keysetHost(t, 7, current...)
		if code, _, stderr := runWith(t, valid(t).line(t, sign, added)); code != exitOK {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	})
}

// Two accounts of one host trust the same key and hold the same key set. An
// update approved for one changes nothing in the other's gate dir.
func TestKeysetUpdateForAnotherAccountChangesNothing(t *testing.T) {
	dir, key := ledgerHost(t)
	added := newSigner(t)
	entry := keyOf(key, "sign")
	before := mustRead(t, filepath.Join(dir, "gate.pub"))
	line := draftAfter(t, 0, []draftKey{entry}, entry, keyOf(added, "sign")).line(t, key, added)
	for _, account := range []string{"root", testGateAccount + "@example.com", ""} {
		withEnv(t, "LOGNAME", account)
		code, out, stderr := runWith(t, line)
		if code != exitDataErr || out != "" || stderr != "gate: "+keyset.ErrAccountMismatch.Error()+"\n" {
			t.Fatalf("as %q: exit %d stdout %q stderr %q, want 65", account, code, out, stderr)
		}
		if !bytes.Equal(mustRead(t, filepath.Join(dir, "gate.pub")), before) {
			t.Fatalf("as %q: gate.pub changed", account)
		}
		rows := auditRecords(t, dir)
		if last := rows[len(rows)-1]; last["approval_status"] != "denied" || last["exit_code"] != float64(exitDataErr) {
			t.Fatalf("as %q: audit row = %v, want a denial", account, last)
		}
	}
	withEnv(t, "LOGNAME", testGateAccount)
	if code, _, stderr := runWith(t, line); code != exitOK {
		t.Fatalf("as the approved account: exit %d stderr %q", code, stderr)
	}
}

func TestKeysetUpdateNeverCreatesTheFirstKey(t *testing.T) {
	dir := t.TempDir()
	withGateDir(t, dir)
	key := newSigner(t)
	code, out, stderr := runWith(t, draftAfter(t, 0, []draftKey{keyOf(key, "sign")}, keyOf(key, "sign")).line(t, key))
	if code != exitNoPermVal || out != "" || !strings.Contains(stderr, "no signing key configured") {
		t.Fatalf("MUTATION-EFFECT gate-keyset-update-on-read-only-host\nexit %d stdout %q stderr %q, want 77", code, out, stderr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "audit.log" {
		t.Fatalf("the gate dir holds %v, %v; want only the audit log", entries, err)
	}
}

func TestFailedKeysetWriteKeepsTheOldKeySet(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through the mode bits")
	}
	for _, failure := range []struct {
		name     string
		haveLock bool
	}{{"lock file cannot be created", false}, {"gate.pub cannot be replaced", true}} {
		t.Run(failure.name, func(t *testing.T) {
			dir, key := ledgerHost(t)
			before := mustRead(t, filepath.Join(dir, "gate.pub"))
			mustWrite(t, filepath.Join(dir, "audit.log"), "", 0o600)
			if failure.haveLock {
				mustWrite(t, filepath.Join(dir, "gate.pub.lock"), "", 0o600)
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			entry := keyOf(key, "sign")
			code, out, stderr := runWith(t, draftAfter(t, 0, []draftKey{entry}, entry).line(t, key))
			if code != exitSoftware || out != "" || !strings.Contains(stderr, "permission denied") {
				t.Fatalf("exit %d stdout %q stderr %q, want 70", code, out, stderr)
			}
			if !bytes.Equal(mustRead(t, filepath.Join(dir, "gate.pub")), before) {
				t.Fatal("gate.pub changed")
			}
			if rows := auditRecords(t, dir); len(rows) != 1 || rows[0]["exit_code"] != float64(exitSoftware) {
				t.Fatalf("audit rows = %v", rows)
			}
		})
	}
}

// waitsForLock reports whether process pid is blocked on a flock.
func waitsForLock(t *testing.T, pid int) bool {
	for line := range strings.Lines(string(mustRead(t, "/proc/locks"))) {
		fields := strings.Fields(line)
		if len(fields) > 5 && fields[1] == "->" && fields[2] == "FLOCK" && fields[5] == fmt.Sprint(pid) {
			return true
		}
	}
	return false
}

// TestConcurrentKeysetUpdatesApplyOnce holds the lock until two gates, which
// both saw seq 0, wait for it.
func TestConcurrentKeysetUpdatesApplyOnce(t *testing.T) {
	dir, key := ledgerHost(t)
	pubPath := filepath.Join(dir, "gate.pub")
	before := mustRead(t, pubPath)
	unlock, err := lockFile(pubPath + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	entry := keyOf(key, "sign")
	var updates []updateDraft
	var results []<-chan gateResult
	var pids []int
	for range 2 {
		added := newSigner(t)
		update := draftAfter(t, 0, []draftKey{entry}, entry, keyOf(added, "sign"))
		pid, result := startGate(t, gateProcess{Dir: dir, Fallback: t.TempDir(), Line: update.line(t, key, added)})
		updates, results, pids = append(updates, update), append(results, result), append(pids, pid)
	}
	deadline := time.Now().Add(60 * time.Second)
	for i, pid := range pids {
		for !waitsForLock(t, pid) {
			select {
			case result := <-results[i]:
				t.Fatalf("MUTATION-EFFECT gate-keyset-lock-not-taken\nan update did not wait for gate.pub.lock: %+v", result)
			case <-time.After(5 * time.Millisecond):
			}
			if time.Now().After(deadline) {
				t.Fatal("an update never reached gate.pub.lock")
			}
		}
	}
	if !bytes.Equal(mustRead(t, pubPath), before) {
		t.Fatal("gate.pub changed while the lock was held")
	}
	unlock()

	winner := -1
	for i := range results {
		result := mustFinish(t, results[i])
		switch {
		case result.Code == exitOK && winner < 0:
			winner = i
		case result.Code == exitOK:
			t.Fatal("MUTATION-EFFECT gate-keyset-not-reloaded\nboth updates from seq 0 were applied")
		case result.Code != exitDataErr || result.Out != "" || !strings.Contains(result.Stderr, keyset.ErrSeqMismatch.Error()+": prev_seq 0 != current seq 1"):
			t.Fatalf("the loser: %+v, want 65 on the reloaded seq", result)
		}
	}
	if winner < 0 {
		t.Fatal("no update was applied")
	}
	if got := mustRead(t, pubPath); !bytes.Equal(got, keysetDocument(t, 1, updates[winner].Keys...)) {
		t.Fatalf("gate.pub = %s, want the winner's key set", got)
	}
}

// ── SSHGATE_KEYSET_STATUS ─────────────────────────────────────────────────

// statusLine runs the probe, checks that it is one unaudited line, and returns
// it with the decoded ledger part.
func statusLine(t *testing.T, dir string) (string, gate.LedgerStatus) {
	t.Helper()
	code, out, stderr := runInPlace(t, "SSHGATE_KEYSET_STATUS")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
	}
	return checkedStatus(t, dir, out)
}

func checkedStatus(t *testing.T, dir, out string) (string, gate.LedgerStatus) {
	t.Helper()
	var status struct {
		Format, Digest string
		Seq            uint64
		Keys           []draftKey
		Ledger         gate.LedgerStatus
		Account        string
		Lease          leaseStatus
	}
	decoder := json.NewDecoder(strings.NewReader(out))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&status); err != nil || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("status %q: %v", out, err)
	}
	if exists(filepath.Join(dir, "audit.log")) {
		t.Fatal("the probe was audited")
	}
	return out, status.Ledger
}

func TestKeysetStatusReportsTheKeySet(t *testing.T) {
	first, second := newSigner(t), newSigner(t)
	keys := []draftKey{keyOf(first, "sign"), keyOf(second, "lease")}
	const ledger = `"ledger":{"home":"absent","fallback":"none","live_records":0,"floor":null},"account":"` + testGateAccount + `","lease":{"state":"off","keys":[]}}` + "\n"
	set := keysetDocument(t, 3, keys...)
	for _, state := range []struct {
		name, want string
		gatePub    []byte
	}{
		{"absent", `{"format":"absent","seq":0,"digest":"","keys":[],`, nil},
		{"legacy", fmt.Sprintf(`{"format":"legacy","seq":0,"digest":"%s","keys":[{"kid":"%s","role":"sign"}],`,
			documentDigest(keysetDocument(t, 0, keys[0])), keys[0].Kid), first.Public().(ed25519.PublicKey)},
		{"keyset", fmt.Sprintf(`{"format":"keyset","seq":3,"digest":"%s","keys":[{"kid":"%s","role":"sign"},{"kid":"%s","role":"lease"}],`,
			documentDigest(set), keys[0].Kid, keys[1].Kid), set},
	} {
		t.Run(state.name, func(t *testing.T) {
			dir := t.TempDir()
			withGateDir(t, dir)
			withFallbackRoot(t, t.TempDir())
			if state.gatePub != nil {
				seedPub(t, dir, state.gatePub, 0o644)
			}
			if out, _ := statusLine(t, dir); out != state.want+ledger {
				t.Fatalf("status\n got %s\nwant %s", out, state.want+ledger)
			}
		})
	}
}

func TestKeysetStatusLoadErrorNamesNoPath(t *testing.T) {
	for name, breakIt := range map[string]func(t *testing.T, dir string){
		"corrupt":           func(t *testing.T, dir string) { seedPub(t, dir, []byte("not a key"), 0o644) },
		"insecure mode":     func(t *testing.T, dir string) { seedPub(t, dir, make([]byte, 32), 0o666) },
		"low-order key":     func(t *testing.T, dir string) { seedPub(t, dir, make([]byte, 32), 0o644) },
		"unknown gate path": func(t *testing.T, dir string) { withGateDirErr(t, errors.New("no "+dir)) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			withGateDir(t, dir)
			breakIt(t, dir)
			code, out, stderr := runWith(t, "SSHGATE_KEYSET_STATUS")
			if code != exitSoftware || out != `{"error":"gate.pub cannot be loaded"}`+"\n" || stderr != "" {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
			}
			if exists(filepath.Join(dir, "audit.log")) {
				t.Fatal("the probe was audited")
			}
		})
	}
}

func TestKeysetStatusIsOneExactLine(t *testing.T) {
	ledgerHost(t)
	for _, line := range []string{"SSHGATE_KEYSET_STATUS ", "SSHGATE_KEYSET_STATUS x", "SSHGATE_KEYSET_STATUS;id", " SSHGATE_KEYSET_STATUS"} {
		if code, out, _ := runWith(t, line); code != exitNoPermVal || out != "" {
			t.Errorf("%q: exit %d stdout %q, want 77", line, code, out)
		}
	}
}

// TestKeysetStatusSettlesALostAnswer: a caller that never saw the update's
// answer learns from the probe whether it applied.
func TestKeysetStatusSettlesALostAnswer(t *testing.T) {
	_, oldKey := ledgerHost(t)
	newKey := newSigner(t)
	update := draftAfter(t, 0, []draftKey{keyOf(oldKey, "sign")}, keyOf(oldKey, "sign"), keyOf(newKey, "sign"))
	state := func() string {
		_, out, _ := runWith(t, "SSHGATE_KEYSET_STATUS")
		var status struct {
			Seq    uint64
			Digest string
		}
		if err := json.Unmarshal([]byte(out), &status); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(status.Seq, " ", status.Digest)
	}
	if got, want := state(), fmt.Sprint(update.PrevSeq, " ", update.PrevDigest); got != want {
		t.Fatalf("before: %s, want the update's prev state %s", got, want)
	}
	_, _, _ = runWith(t, update.line(t, oldKey, newKey))
	if got, want := state(), fmt.Sprint(update.Seq, " ", documentDigest(keysetDocument(t, update.Seq, update.Keys...))); got != want {
		t.Fatalf("after: %s, want the update's target %s", got, want)
	}
}

func fallbackLedger(root string) string {
	return filepath.Join(root, fmt.Sprintf(".sshgate-ledger-%d", os.Geteuid()))
}

// writeLedger writes a sound ledger at path with this header floor and one
// record per date.
func writeLedger(t *testing.T, path string, floor int64, dates ...int64) {
	t.Helper()
	dir := t.TempDir()
	createLedger(t, dir)
	image := mustRead(t, homeLedger(dir))
	seal := func(block []byte, domain string) {
		sum := sha256.Sum256(append([]byte(domain), block[:56]...))
		copy(block[56:], sum[:8])
	}
	binary.BigEndian.PutUint64(image[32:], uint64(floor))
	seal(image[:ledgerHeaderBytes], "sshgate-ledger-hdr-v1\x00")
	for i, date := range dates {
		slot := image[ledgerHeaderBytes+i*ledgerSlotBytes:][:ledgerSlotBytes]
		slot[0] = byte(i + 1)
		binary.BigEndian.PutUint64(slot[32:], uint64(date))
		seal(slot, "sshgate-ledger-slot-v1\x00"+string(binary.BigEndian.AppendUint32(nil, uint32(i))))
	}
	mustWrite(t, path, string(image), 0o600)
}

func TestKeysetStatusReportsTheLedger(t *testing.T) {
	now := time.Now().Unix()
	const anyFloor = -1 // the file's own ctime, checked against the file
	sound := func(floor int64, dates ...int64) func(*testing.T, string) {
		return func(t *testing.T, path string) { writeLedger(t, path, floor, dates...) }
	}
	truncated := func(t *testing.T, path string) { mustWrite(t, path, "truncated", 0o600) }
	corrupt := func(t *testing.T, path string) {
		writeLedger(t, path, 0, now)
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if _, err := file.WriteAt([]byte("x"), ledgerHeaderBytes+1); err != nil {
			t.Fatal(err)
		}
	}
	symlink := func(t *testing.T, path string) {
		target := filepath.Join(t.TempDir(), "elsewhere")
		writeLedger(t, target, 0, now)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	for _, state := range []struct {
		name           string
		home, fallback func(t *testing.T, path string)
		refuse         string // system calls refused to the gate process
		boot           int64
		want           gate.LedgerStatus
		floor          int64 // 0: none
	}{
		{name: "nothing yet", want: gate.LedgerStatus{Home: "absent", Fallback: "none"}},
		{name: "home in use", home: sound(0, now, now-300, now-400), want: gate.LedgerStatus{Home: "ok", Fallback: "none", LiveRecords: 2}},
		{name: "both in use", home: sound(0, now), fallback: sound(0, now, now), want: gate.LedgerStatus{Home: "ok", Fallback: "ok", LiveRecords: 3}},
		{name: "header floor", home: sound(now - 100), fallback: sound(now - 200), want: gate.LedgerStatus{Home: "ok", Fallback: "ok"}, floor: now - 100},
		{name: "fallback header floor", home: sound(now - 200), fallback: sound(now - 100), want: gate.LedgerStatus{Home: "ok", Fallback: "ok"}, floor: now - 100},
		{name: "healed floor", home: sound(now - 331), want: gate.LedgerStatus{Home: "ok", Fallback: "none"}},
		{name: "boot floor", home: sound(now - 200), boot: now - 50, want: gate.LedgerStatus{Home: "ok", Fallback: "none"}, floor: now - 50},
		{name: "home damaged", home: truncated, fallback: sound(0, now), want: gate.LedgerStatus{Home: "damaged", Fallback: "ok", LiveRecords: 1}, floor: anyFloor},
		{name: "home corrupt", home: corrupt, want: gate.LedgerStatus{Home: "corrupt", Fallback: "none"}, floor: anyFloor},
		{name: "home not ours", home: symlink, want: gate.LedgerStatus{Home: "not-ours", Fallback: "none"}, floor: anyFloor},
		{name: "home read-only", home: sound(0, now), refuse: "ledger writes", want: gate.LedgerStatus{Home: "read-only", Fallback: "none", LiveRecords: 1}},
		{name: "home unlockable", home: sound(0, now), refuse: "locks", want: gate.LedgerStatus{Home: "unlockable", Fallback: "none", LiveRecords: 1}},
		{name: "fallback damaged", home: sound(0), fallback: truncated, want: gate.LedgerStatus{Home: "ok", Fallback: "damaged"}, floor: anyFloor},
		{name: "fallback a symlink", home: sound(0), fallback: symlink, want: gate.LedgerStatus{Home: "ok", Fallback: "not-ours"}},
		{name: "fallback not private", home: sound(0), fallback: func(t *testing.T, path string) {
			writeLedger(t, path, now, now)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}, want: gate.LedgerStatus{Home: "ok", Fallback: "not-ours"}},
	} {
		t.Run(state.name, func(t *testing.T) {
			dir, _ := ledgerHost(t)
			root := t.TempDir()
			withFallbackRoot(t, root)
			if state.home != nil {
				state.home(t, homeLedger(dir))
			}
			if state.fallback != nil {
				state.fallback(t, fallbackLedger(root))
			}
			boot := state.boot
			ledgerBootTimeFn = func() (time.Time, error) { return time.Unix(boot, 0), nil }
			t.Cleanup(func() { ledgerBootTimeFn = nil })

			var got gate.LedgerStatus
			if state.refuse == "" {
				_, got = statusLine(t, dir)
			} else {
				_, results := startGate(t, gateProcess{Dir: dir, Fallback: root, Line: "SSHGATE_KEYSET_STATUS", Refuse: state.refuse})
				result := mustFinish(t, results)
				if result.Code != exitOK || result.Stderr != "" {
					t.Fatalf("gate process: %+v", result)
				}
				_, got = checkedStatus(t, dir, result.Out)
				if got.Floor != nil && *got.Floor < now-3 {
					got.Floor = nil // this host booted less than 330 s ago
				}
			}
			floor := int64(0)
			if got.Floor != nil {
				floor, got.Floor = *got.Floor, nil
			}
			if got != state.want {
				t.Errorf("ledger = %+v, want %+v", got, state.want)
			}
			if state.floor == anyFloor {
				if floor < now || floor > time.Now().Unix() {
					t.Errorf("floor = %d, want the moment the file was made, %d", floor, now)
				}
			} else if floor != state.floor {
				t.Errorf("floor = %d, want %d", floor, state.floor)
			}
		})
	}
}

// ── Capability and downgrade guard ────────────────────────────────────────

func TestJailVerbAdvertisesV2Signatures(t *testing.T) {
	absent, absentErr := setupFailure("clone", syscall.EACCES)
	jailless := capableFacts
	jailless.AppArmorUsernsClamp = true
	for _, host := range []struct {
		name, enforcement string
		facts             confine.HostFacts
		result            gate.ExecResult
		err               error
	}{
		{"jail", "kernel", capableFacts, kernelRun(confine.Facts{Profile: confine.ProfileROv1, ABI: 3}), nil},
		{"no jail", "classifier", jailless, absent, absentErr},
	} {
		t.Run(host.name, func(t *testing.T) {
			withGateDir(t, t.TempDir())
			withHostFacts(t, host.facts)
			recordAttempts(t, host.result, host.err)
			code, out, _ := runWith(t, "SSHGATE_JAIL")
			if code != exitOK || !strings.Contains(out, `"enforcement":"`+host.enforcement+`"`) || !strings.Contains(out, `"sig_v2":true`) {
				t.Fatalf("MUTATION-EFFECT gate-sig-v2-not-advertised\nexit %d stdout %q, want sig_v2 true", code, out)
			}
		})
	}
}

func signedUpdate(t *testing.T, priv ed25519.PrivateKey, binary []byte) string {
	t.Helper()
	sum := sha256.Sum256(binary)
	return signedLine(t, priv, freshPayload("SSHGATE_UPDATE "+hex.EncodeToString(sum[:])))
}

func TestUpdateRefusesAGateThatCannotReadTheKeySet(t *testing.T) {
	v020 := readVerifiedV020GateBytes(t)
	devPath := filepath.Join(t.TempDir(), "gate")
	stageNativeGateBinary(t, devPath)
	dev := mustRead(t, devPath)
	for _, update := range []struct {
		name     string
		isKeyset bool
		binary   []byte
		want     int
	}{
		{"v0.2.0 on a key set", true, v020, exitDataErr},
		{"v0.2.0 on a legacy key", false, v020, exitOK},
		{"this tree on a key set", true, dev, exitOK},
	} {
		t.Run(update.name, func(t *testing.T) {
			dir, priv := ledgerHost(t)
			if update.isKeyset {
				priv = seedKeyset(t, dir)[0]
			}
			installed := filepath.Join(dir, "gate")
			mustWrite(t, installed, "old gate", 0o755)
			code, out, stderr := runWithStdin(t, signedUpdate(t, priv, update.binary), update.binary)
			if code != update.want {
				t.Fatalf("MUTATION-EFFECT gate-update-wrong-verdict\nexit %d stdout %q stderr %q, want %d", code, out, stderr, update.want)
			}
			want := update.binary
			if update.want != exitOK {
				want = []byte("old gate")
				if out != "" || !strings.Contains(stderr, "versioned key set") || exists(installed+".bak") {
					t.Errorf("stdout %q stderr %q, backup made %v", out, stderr, exists(installed+".bak"))
				}
			}
			if !bytes.Equal(mustRead(t, installed), want) {
				t.Error("the wrong gate is installed")
			}
		})
	}
}

// TestUpdateChecksTheKeySetAfterTheBinaryArrives changes gate.pub while the
// gate is still reading the new binary.
func TestUpdateChecksTheKeySetAfterTheBinaryArrives(t *testing.T) {
	v020 := readVerifiedV020GateBytes(t)
	for _, change := range []struct {
		name  string
		apply func(t *testing.T, dir string)
		want  int
	}{
		{"becomes a key set", func(t *testing.T, dir string) { seedKeyset(t, dir) }, exitDataErr},
		{"becomes unreadable", func(t *testing.T, dir string) { seedPub(t, dir, []byte("corrupt"), 0o644) }, exitSoftware},
	} {
		t.Run(change.name, func(t *testing.T) {
			dir, priv := ledgerHost(t)
			installed := filepath.Join(dir, "gate")
			mustWrite(t, installed, "old gate", 0o755)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			original := os.Stdin
			os.Stdin = reader
			defer func() { os.Stdin = original }()
			go func() {
				defer writer.Close()
				// More than a pipe holds, so the gate is past its own key load.
				half := len(v020) / 2
				if _, err := writer.Write(v020[:half]); err != nil {
					return
				}
				change.apply(t, dir)
				_, _ = io.Copy(writer, bytes.NewReader(v020[half:]))
			}()
			code, _, stderr := runWith(t, signedUpdate(t, priv, v020))
			if code != change.want || string(mustRead(t, installed)) != "old gate" {
				t.Fatalf("exit %d stderr %q, want %d and the old gate", code, stderr, change.want)
			}
		})
	}
}

const installedGateRefusal = "keyset: the installed gate cannot read a key set"

// oldGateHost is a host with a legacy key and a marked gate, with the two
// commands that must not both be applied there.
type oldGateHost struct {
	dir, pubPath, binPath  string
	marked, legacy         []byte // what is installed
	oldGate, firstDocument []byte // what the two commands install
	update, keyset         gateProcess
}

func newOldGateHost(t *testing.T) oldGateHost {
	t.Helper()
	dir, key := ledgerHost(t)
	added := newSigner(t)
	entry := keyOf(key, "sign")
	first := draftAfter(t, 0, []draftKey{entry}, entry, keyOf(added, "sign"))
	host := oldGateHost{
		dir: dir, pubPath: filepath.Join(dir, "gate.pub"), binPath: filepath.Join(dir, "gate"),
		oldGate: readVerifiedV020GateBytes(t), firstDocument: keysetDocument(t, 1, first.Keys...),
	}
	host.marked, host.legacy = mustRead(t, host.binPath), mustRead(t, host.pubPath)
	stdin := filepath.Join(t.TempDir(), "binary")
	mustWrite(t, stdin, string(host.oldGate), 0o600)
	host.update = gateProcess{Dir: dir, Fallback: t.TempDir(), Line: signedUpdate(t, key, host.oldGate), Stdin: stdin}
	host.keyset = gateProcess{Dir: dir, Fallback: t.TempDir(), Line: first.line(t, key, added)}
	return host
}

func (h oldGateHost) requireInstalled(t *testing.T, binary, gatePub []byte) {
	t.Helper()
	gotBinary, gotPub := mustRead(t, h.binPath), mustRead(t, h.pubPath)
	if _, format, err := keyset.Load(h.pubPath); err != nil || format == keyset.FormatKeyset && !readsKeyset(gotBinary) {
		t.Fatalf("MUTATION-EFFECT gate-old-binary-meets-key-set\ngate.pub is %q (%v), and the installed gate cannot read it", format, err)
	}
	if !bytes.Equal(gotBinary, binary) || !bytes.Equal(gotPub, gatePub) {
		t.Fatalf("the installed gate is right: %v, gate.pub is right: %v", bytes.Equal(gotBinary, binary), bytes.Equal(gotPub, gatePub))
	}
}

func requireRefused(t *testing.T, result gateResult, code int, reason string) {
	t.Helper()
	if result.Code != code || result.Out != "" || !strings.Contains(result.Stderr, reason) {
		t.Fatalf("%+v, want exit %d and %q", result, code, reason)
	}
}

// TestOldBinaryAndFirstKeysetNeverMeet stops each side after its check and
// before its write, and runs the other one then.
func TestOldBinaryAndFirstKeysetNeverMeet(t *testing.T) {
	for _, order := range []struct {
		name          string
		isBinaryFirst bool
	}{{"binary first", true}, {"key set first", false}} {
		t.Run(order.name, func(t *testing.T) {
			host := newOldGateHost(t)
			host.update.StopBefore, host.keyset.StopBefore = host.binPath, host.pubPath
			first, second := host.update, host.keyset
			if !order.isBinaryFirst {
				first, second = second, first
			}
			second.StopBefore = ""

			release, firstResults := startStoppedGate(t, first)
			host.requireInstalled(t, host.marked, host.legacy)
			pid, secondResults := startGate(t, second)
			isWaiting, secondResults := waitsOrFinishes(t, pid, secondResults)
			release()
			firstResult, secondResult := mustFinish(t, firstResults), mustFinish(t, secondResults)

			if order.isBinaryFirst {
				host.requireInstalled(t, host.oldGate, host.legacy)
				requireRefused(t, secondResult, exitDataErr, installedGateRefusal)
			} else {
				host.requireInstalled(t, host.marked, host.firstDocument)
				requireRefused(t, secondResult, exitDataErr, "versioned key set")
			}
			if firstResult.Code != exitOK {
				t.Errorf("the first side: %+v", firstResult)
			}
			if !isWaiting {
				t.Errorf("the second side did not wait: %+v", secondResult)
			}
		})
	}
}

// The key set that an old binary is checked against is the one under the lock.
func TestOldBinaryWaitsForKeysetLock(t *testing.T) {
	t.Run("sees a key set applied meanwhile", func(t *testing.T) {
		host := newOldGateHost(t)
		unlock, err := lockFile(host.pubPath + ".lock")
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		pid, results := startGate(t, host.update)
		isWaiting, results := waitsOrFinishes(t, pid, results)
		if !isWaiting {
			t.Fatalf("the update did not wait: %+v", mustFinish(t, results))
		}
		seedPub(t, host.dir, host.firstDocument, 0o644)
		unlock()
		requireRefused(t, mustFinish(t, results), exitDataErr, "versioned key set")
		host.requireInstalled(t, host.marked, host.firstDocument)
		if exists(host.binPath + ".bak") {
			t.Error("the refused update made a backup")
		}
	})
	t.Run("cannot lock", func(t *testing.T) {
		host := newOldGateHost(t)
		if err := os.Mkdir(host.pubPath+".lock", 0o700); err != nil {
			t.Fatal(err)
		}
		_, results := startGate(t, host.update)
		requireRefused(t, mustFinish(t, results), exitSoftware, "update: lock the key set")
		host.requireInstalled(t, host.marked, host.legacy)
		if exists(host.binPath + ".bak") {
			t.Error("the refused update made a backup")
		}
	})
}

func TestMarkedBinaryTakesNoLock(t *testing.T) {
	dir, key := ledgerHost(t)
	unlock, err := lockFile(filepath.Join(dir, "gate.pub.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	tree := treeGateBytes(t)
	stdin := filepath.Join(t.TempDir(), "binary")
	mustWrite(t, stdin, string(tree), 0o600)
	pid, results := startGate(t, gateProcess{Dir: dir, Fallback: t.TempDir(), Line: signedUpdate(t, key, tree), Stdin: stdin})
	isWaiting, results := waitsOrFinishes(t, pid, results)
	if isWaiting {
		t.Fatal("the update waits for the key set lock")
	}
	if result := mustFinish(t, results); result.Code != exitOK || !bytes.Equal(mustRead(t, filepath.Join(dir, "gate")), tree) {
		t.Fatalf("%+v, want the new gate installed", result)
	}
}

func TestFirstKeysetNeedsMarkedGate(t *testing.T) {
	for _, installed := range []struct {
		name    string
		prepare func(t *testing.T, host oldGateHost)
		want    int
		reason  string
	}{
		{"old gate", func(t *testing.T, host oldGateHost) { mustWrite(t, host.binPath, string(host.oldGate), 0o755) }, exitDataErr, installedGateRefusal},
		{"no gate", func(t *testing.T, host oldGateHost) {
			if err := os.Remove(host.binPath); err != nil {
				t.Fatal(err)
			}
		}, exitSoftware, "keyset: read the installed gate"},
	} {
		t.Run(installed.name, func(t *testing.T) {
			host := newOldGateHost(t)
			installed.prepare(t, host)
			code, out, stderr := runWith(t, host.keyset.Line)
			requireRefused(t, gateResult{code, out, stderr}, installed.want, installed.reason)
			if !bytes.Equal(mustRead(t, host.pubPath), host.legacy) {
				t.Error("gate.pub changed")
			}
			if rows := auditRecords(t, host.dir); len(rows) != 1 || rows[0]["approval_status"] != "denied" || rows[0]["exit_code"] != float64(installed.want) {
				t.Errorf("audit rows = %v, want one denial", rows)
			}
		})
	}
	t.Run("old gate installed while it waits", func(t *testing.T) {
		host := newOldGateHost(t)
		unlock, err := lockFile(host.pubPath + ".lock")
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		pid, results := startGate(t, host.keyset)
		isWaiting, results := waitsOrFinishes(t, pid, results)
		if !isWaiting {
			t.Fatalf("the key set update did not wait: %+v", mustFinish(t, results))
		}
		mustWrite(t, host.binPath, string(host.oldGate), 0o755)
		unlock()
		requireRefused(t, mustFinish(t, results), exitDataErr, installedGateRefusal)
		host.requireInstalled(t, host.oldGate, host.legacy)
	})
	t.Run("marked gate", func(t *testing.T) {
		host := newOldGateHost(t)
		if code, _, stderr := runWith(t, host.keyset.Line); code != exitOK {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
		host.requireInstalled(t, host.marked, host.firstDocument)
	})
}

// A gate that holds a key set already is one that reads it, so a rotation there
// does not depend on the binary.
func TestLaterKeysetSkipsTheBinaryCheck(t *testing.T) {
	kept, added := newSigner(t), newSigner(t)
	current := []draftKey{keyOf(kept, "sign")}
	dir := keysetHost(t, 1, current...)
	if exists(filepath.Join(dir, "gate")) {
		t.Fatal("this host must have no gate file")
	}
	code, _, stderr := runWith(t, draftAfter(t, 1, current, current[0], keyOf(added, "sign")).line(t, kept, added))
	if code != exitOK {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}

func TestKeysetCapabilityNeedsTheWholeMarker(t *testing.T) {
	const marker = "SSHGATE_GATE_CAPS{keyset1}"
	for body, want := range map[string]bool{
		"":                                       false,
		"SSHGATE_GATE_CAPS{":                     false,
		"SSHGATE_GATE_CAPS{keyset1":              false,
		"SSHGATE_GATE_CAPS{keyset}":              false,
		"SSHGATE_GATE_CAPS{keyset10}":            false,
		"SSHGATE_GATE_CAPS{keyset1 }":            false,
		"SSHGATE_GATE_CAPS{\x00keyset1}":         false,
		"SSHGATE_GATE_VERSION{keyset1}":          false,
		marker:                                   true,
		"SSHGATE_GATE_CAPS{" + marker:            true,
		"SSHGATE_GATE_CAPS{later1}\x00" + marker: true,
	} {
		if got := readsKeyset([]byte("\x7fELF" + body + "\x00")); got != want {
			t.Errorf("readsKeyset(%q) = %v, want %v", body, got, want)
		}
	}
}
