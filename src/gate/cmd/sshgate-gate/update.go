package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/gatever"
	"github.com/karthikeyan5/sshgate/src/keyset"
)

// versionMarker is the build-injected gate version, set at link time by
//
//	-ldflags "-X main.versionMarker=SSHGATE_GATE_VERSION{<VERSION>}"
//
// (Makefile release-gate / sshgate-gate-linux). A plain `go build` leaves the
// default below, so a dev gate reports version "dev". The verified-release
// recipe turns vcs stamping OFF (-buildvcs=false), so this marker — NOT
// debug/buildinfo — is the sole source of the gate's human-readable version for
// both the SSHGATE_VERSION probe and the SSHGATE_UPDATED success marker
// (spec §11.2). The {…} delimiters make the raw-byte scan (gatever.Scan)
// unambiguous. The token "dev" must stay in lockstep with gatever.devSentinel.
var versionMarker = "SSHGATE_GATE_VERSION{dev}"

// maxGateBinaryBytes bounds the SSHGATE_UPDATE stdin read. A gate binary is
// single-digit MB; 64 MiB is generous headroom while capping a hostile or
// runaway stream so io.ReadAll can never exhaust memory. It is a var (not a
// const) only so a test can shrink it to exercise the over-cap refusal without
// a 64 MiB fixture; production never reassigns it.
var maxGateBinaryBytes int64 = 64 << 20

// minGateBinaryBytes rejects an absurdly small "binary". A hash match already
// pins the exact bytes, but a mistaken tiny staged file should never land over
// the gate; a real stripped gate binary is comfortably above this floor. It is
// a var (not a const), mirroring maxGateBinaryBytes, only so a test can raise it
// above a real ELF to exercise the undersize refusal; production never
// reassigns it.
var minGateBinaryBytes int64 = 256 << 10

// updateHexLen is the hex length of a SHA-256 digest (32 bytes).
const updateHexLen = 64

// updateVerbPrefix is the signed admin verb that carries the committed hash.
const updateVerbPrefix = "SSHGATE_UPDATE "

// archMachine maps the running gate's GOARCH to the ELF machine a replacement
// binary MUST declare. A binary built for a different arch passes the ELF-magic
// check but bricks the gate on its next exec ("exec format error"), so an exact
// match is required for the arch we are replacing.
var archMachine = map[string]elf.Machine{
	"amd64":   elf.EM_X86_64,
	"arm64":   elf.EM_AARCH64,
	"386":     elf.EM_386,
	"arm":     elf.EM_ARM,
	"ppc64le": elf.EM_PPC64,
	"riscv64": elf.EM_RISCV,
	"s390x":   elf.EM_S390,
}

// handleUpdate implements the signed SSHGATE_UPDATE verb: replace THIS gate's
// own binary in place with operator-approved bytes. It is reached only on the
// signed path after VerifyKeyset succeeded (authentic, unexpired, host-bound)
// and only on a Tier-2 gate (gate.pub present) — a Tier-1 gate denies the signed
// line upstream at exit 77, so this code never runs there.
//
// SECURITY. The human's approval commits to the SHA-256 of the exact new binary
// (carried inside the signed Cmd, so tampering the hash breaks the signature).
// This handler reads the new bytes from the gate's OWN os.Stdin (the SSH
// channel), hashes them, and writes NOTHING unless the hash matches — so an
// approved update authorises exactly one binary and can never be swapped for
// other code, on the wire or by a compromised agent. The bytes are consumed
// HERE as data and are NEVER handed to a shell child (the executor's
// /dev/null-stdin hardening is on a different path and stays untouched), so
// this does not reopen the stdin-exec vector.
//
// It ALWAYS returns an exit code and never falls through to classify/exec:
//
//	65 (EX_DATAERR)  — malformed hash, empty/oversized/undersized stdin,
//	                   hash mismatch, non-ELF, wrong-arch ELF, or a gate that
//	                   cannot read this host's key set or check the read leases
//	                   that it demands. Writes nothing.
//	70 (EX_SOFTWARE) — could not locate or replace the binary, or could not lock
//	                   the key set for one that cannot read it. Old gate intact.
//	0                — replaced; prints "SSHGATE_UPDATED sha256=… size=… rev=…".
func handleUpdate(audit *gate.AuditLogger, innerCmd string) int {
	// 1. Anchored parse: innerCmd MUST equal "SSHGATE_UPDATE <64 lowercase hex>"
	//    exactly. Reject any trailing content (belt-and-braces with the
	//    never-exec guarantee above). The caller guaranteed the prefix.
	hexHash := innerCmd[len(updateVerbPrefix):]
	if len(hexHash) != updateHexLen || !isLowerHex(hexHash) {
		logf("update: malformed hash argument (want exactly %d lowercase hex chars)", updateHexLen)
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}
	want, err := hex.DecodeString(hexHash)
	if err != nil {
		logf("update: hash decode: %v", err)
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}

	// 2. Bounded read of the gate's OWN stdin — LimitReader, never bare
	//    io.ReadAll, so a hostile stream cannot exhaust memory. The +1 lets us
	//    detect an over-cap stream.
	body, err := io.ReadAll(io.LimitReader(os.Stdin, maxGateBinaryBytes+1))
	if err != nil {
		logf("update: read stdin: %v", err)
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}
	switch {
	case len(body) == 0:
		logf("update: no binary on stdin")
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	case int64(len(body)) > maxGateBinaryBytes:
		logf("update: binary exceeds %d-byte cap", maxGateBinaryBytes)
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	case int64(len(body)) < minGateBinaryBytes:
		logf("update: binary too small (%d bytes)", len(body))
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}

	// 3. Hash gate: install ONLY the exact approved bytes. The hash is public
	//    (it is in the signed command the peer sent), so a plain compare is
	//    correct — there is no secret to leak by timing.
	got := sha256.Sum256(body)
	if !bytes.Equal(got[:], want) {
		logf("update: binary hash mismatch — refusing (approved %s, got %x)", hexHash, got)
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}

	// 4. Sanity BEFORE any write: a valid ELF for THIS gate's arch (else the
	//    next exec bricks the gate). Best-effort build revision for the marker.
	if err := checkGateELF(body); err != nil {
		logf("update: %v", err)
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}
	rev := binaryRevision(body)

	// 5. Locate THIS gate's own path (os.Executable via gateDirFn — not an env
	//    var, so it cannot be redirected).
	gateDir, binPath, err := gateDirFn()
	if err != nil {
		logf("update: locate gate: %v", err)
		auditNoExec(audit, innerCmd, "write", "signed", exitSoftware)
		return exitSoftware
	}

	//    Downgrade guard: a gate that cannot read a key set would refuse every
	//    command on this host. gate.pub is read again because it may have become
	//    a key set while the binary was arriving. Such a binary holds the key set
	//    lock from here until it is installed, so a first key set is either seen
	//    here or sees this binary (checkInstalledGate). Every other binary takes
	//    no lock, so a filesystem without locks never blocks its update.
	pubPath := filepath.Join(gateDir, "gate.pub")
	if !readsKeyset(body) {
		unlock, err := lockFile(pubPath + keysetLockSuffix)
		if err != nil {
			logf("update: lock the key set: %v", err)
			auditNoExec(audit, innerCmd, "write", "signed", exitSoftware)
			return exitSoftware
		}
		defer unlock()
	}
	_, format, err := keyset.Load(pubPath)
	if err != nil {
		logf("update: load pubkey: %v", err)
		auditNoExec(audit, innerCmd, "write", "signed", exitSoftware)
		return exitSoftware
	}
	if format == keyset.FormatKeyset && !readsKeyset(body) {
		logf("update: gate.pub is a versioned key set, which this binary cannot read — refusing")
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}

	//    A gate that doesn't know leases would let every read run again.
	if leaseKeys, err := loadLeaseKeys(); (err != nil || len(leaseKeys) != 0) && !checksLeases(body) {
		logf("update: reads on this server need a lease (lease.pub), which this binary does not check — refusing")
		auditNoExec(audit, innerCmd, "write", "signed", exitDataErr)
		return exitDataErr
	}

	// 6. Best-effort backup of the current binary to gate.bak. This is an
	//    OUT-OF-BAND recovery aid only — the forced command pins the gate path,
	//    so a bricked gate cannot self-heal via the gated key; restoring
	//    gate.bak needs separate shell/console access. A backup failure does
	//    NOT abort the update.
	if cur, rerr := os.ReadFile(binPath); rerr == nil {
		if berr := gate.AtomicReplace(binPath+".bak", cur, 0o755); berr != nil {
			logf("update: backup to %s.bak failed (proceeding): %v", binPath, berr)
		}
	} else {
		logf("update: could not read current binary for backup (proceeding): %v", rerr)
	}

	// 7. Atomic in-place replace. gate.pub and the dir layout are untouched
	//    (only the gate binary inode changes).
	if err := replaceFile(binPath, body, 0o755); err != nil {
		logf("update: replace failed: %v", err)
		auditNoExec(audit, innerCmd, "write", "signed", exitSoftware)
		return exitSoftware
	}

	// 8. Audit the completed update, then 9. print the success marker (the MCP
	//    reads "SSHGATE_UPDATED" as confirmation and checks the echoed hash).
	auditNoExec(audit, innerCmd, "write", "signed", exitOK)
	fmt.Printf("SSHGATE_UPDATED sha256=%s size=%d rev=%s\n", hexHash, len(body), rev)
	return exitOK
}

// isLowerHex reports whether s is non-empty and every byte is a lowercase hex
// digit. We pin lowercase because the MCP emits hex.EncodeToString (lowercase)
// and the anchored form must be exact.
func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return len(s) > 0
}

// checkGateELF verifies body is a valid ELF whose machine matches the running
// gate's GOARCH. A wrong-arch (or non-)ELF that somehow matched the approved
// hash would still brick the gate on the next exec, so this is a fail-closed
// pre-write guard.
func checkGateELF(body []byte) error {
	f, err := elf.NewFile(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("not a valid ELF binary: %w", err)
	}
	defer f.Close()
	want, ok := archMachine[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("cannot validate ELF arch for GOARCH=%s — refusing", runtime.GOARCH)
	}
	if f.Machine != want {
		return fmt.Errorf("binary arch mismatch: ELF machine %v, gate needs %v (GOARCH=%s) — refusing to brick the gate", f.Machine, want, runtime.GOARCH)
	}
	return nil
}

// binaryRevision extracts the build-injected version marker from body (the
// incoming replacement gate) for the SSHGATE_UPDATED success marker's rev=
// field, or "unknown" if body carries no valid marker. It uses the SAFE SCAN
// (gatever.Scan: runtime-built prefix + all-occurrences acceptance rule, spec
// §11.2 HIGH-1) — a naive first-match would risk locking onto the scanner's own
// prefix in .rodata. Best-effort/display-only: the security property is the
// SHA-256 (R4), never this string.
func binaryRevision(body []byte) string {
	return gatever.Scan(body)
}

// runningGateVersion reports THIS running gate's build version for the unsigned
// SSHGATE_VERSION probe. It reads the compiled-in versionMarker (gatever.Version
// keeps "dev" for a dev build) rather than debug/buildinfo, which is empty under
// the release recipe's -buildvcs=false. The wire line shape
// "SSHGATE_VERSION rev=<value>" is FROZEN (spec §11.2 HIGH-2) — the rev= key
// stays and only its value changed from a git sha to the injected version.
//
// A trailing " tier=ro|rw" token is appended (spec §11.2, strictly ADDITIVE,
// #62): the gate self-reports its enforcement tier from gate.pub presence so a
// re-add can reconcile the registry to host truth. Old gates omit it; every
// frozen consumer keys on rev=/first-token and tolerates trailing tokens, so
// the addition is backward-compatible.
func runningGateVersion() string {
	return "SSHGATE_VERSION rev=" + gatever.Version(versionMarker) + " tier=" + gateTier()
}

// gateTier reports THIS gate's enforcement tier from gate.pub presence, for the
// tier= token appended to the SSHGATE_VERSION reply: "rw" iff a valid signer
// pubkey or key set is loadable (signed-write / Tier-2), else "ro" (read-only / Tier-1).
//
// It is FAIL-SAFE — any resolution/load error (gate dir unresolvable, gate.pub
// absent, corrupt, or insecure-mode) reports the conservative "ro". So tier
// resolution itself never fails a ready gate, a Tier-1 gate still answers
// (tier=ro, exit 0), and a reconcile consumer follows host truth toward
// read-only rather than falsely asserting write capability. (SSHGATE_VERSION
// fails closed with exit 75 only when ~/.sshgate-provision.lock is present or
// ambiguous; see provision_guard.go.) This mirrors why SSHGATE_VERSION is
// answered before the main pubkey load in run(): reporting the tier must not
// depend on a successful signature-verification setup.
func gateTier() string {
	pubPath, err := pubKeyPath()
	if err != nil {
		return "ro"
	}
	keys, _, err := keyset.Load(pubPath)
	if err != nil || keys == nil {
		return "ro"
	}
	return "rw"
}
