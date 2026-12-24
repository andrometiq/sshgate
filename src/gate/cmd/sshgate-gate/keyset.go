package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
)

const keysetLockSuffix = ".lock"

// replaceFile installs a new gate, key set or lease.cut. Only tests replace it, to
// stop a gate between its check and its write.
var replaceFile = gate.AtomicReplace

// handleKeysetUpdate implements the SSHGATE_KEYSET verb: replace gate.pub, this
// gate's trust anchor, with the next key set. The line carries its own
// signatures; keyset.VerifyUpdate is what authorises it. Nothing is written
// unless it passes.
//
//	0  — replaced; prints "SSHGATE_KEYSET_OK seq=… digest=…"
//	65 — the update is malformed, unauthorised or does not follow this key set,
//	     or it is the first one and the installed gate cannot read a key set
//	70 — gate.pub could not be locked, read or replaced, or the installed gate
//	     could not be read; gate.pub is unchanged
//	77 — read-only install: the verb never creates a first key
//
// The update is not in the nonce ledger: it names the state it replaces, so it
// cannot apply twice.
func handleKeysetUpdate(audit *gate.AuditLogger, pubPath, line, account string) int {
	refuse := func(code int, err error) int {
		logf("%v", err)
		auditNoExec(audit, line, "write", "denied", code)
		return code
	}

	// A read-only install is refused here, before the lock file is created.
	if _, code, err := loadReplaceableKeyset(pubPath); err != nil {
		return refuse(code, err)
	}
	unlock, err := lockFile(pubPath + keysetLockSuffix)
	if err != nil {
		return refuse(exitSoftware, fmt.Errorf("keyset: lock: %w", err))
	}
	defer unlock()
	// Another update may have been applied before this one got the lock.
	current, code, err := loadReplaceableKeyset(pubPath)
	if err != nil {
		return refuse(code, err)
	}

	update, err := keyset.ParseUpdateLine(line)
	if err != nil {
		return refuse(exitDataErr, err)
	}
	selfHostFPs, err := hostKeyFPsFn()
	if err != nil {
		return refuse(exitSoftware, fmt.Errorf("derive host-key fingerprints: %w", err))
	}
	next, err := keyset.VerifyUpdate(current, update, time.Now(), selfHostFPs, account)
	if err != nil {
		return refuse(exitDataErr, err)
	}
	if current.Seq == 0 {
		if code, err := checkInstalledGate(); err != nil {
			return refuse(code, err)
		}
	}
	document, err := next.Canonical()
	if err != nil {
		return refuse(exitSoftware, err)
	}
	digest, err := next.Digest()
	if err != nil {
		return refuse(exitSoftware, err)
	}

	kids := make([]string, len(next.Keys))
	for i, key := range next.Keys {
		kids[i] = key.Kid + ":" + string(key.Role)
	}
	record := fmt.Sprintf("%s seq=%d kids=%s", keyset.UpdateVerb, next.Seq, strings.Join(kids, ","))
	if err := replaceFile(pubPath, document, 0o644); err != nil {
		logf("keyset: replace failed: %v", err)
		auditNoExec(audit, record, "write", "signed", exitSoftware)
		return exitSoftware
	}
	auditNoExec(audit, record, "write", "signed", exitOK)
	fmt.Printf("SSHGATE_KEYSET_OK seq=%d digest=%s\n", next.Seq, digest)
	return exitOK
}

// loadReplaceableKeyset loads the key set an update would replace. The code is
// the exit code for its error.
func loadReplaceableKeyset(pubPath string) (*keyset.Keyset, int, error) {
	current, _, err := keyset.Load(pubPath)
	if err != nil {
		return nil, exitSoftware, fmt.Errorf("load pubkey: %w", err)
	}
	if current == nil {
		return nil, exitNoPermVal, errors.New("no signing key configured; a key set update cannot add the first key")
	}
	return current, exitOK, nil
}

// checkInstalledGate refuses a first key set while the installed gate is one
// that cannot read it. An update may have replaced the file this process runs
// from. The caller holds the lock under which handleUpdate installs such a gate.
// The code is the exit code for the error.
func checkInstalledGate() (int, error) {
	_, binPath, err := gateDirFn()
	if err != nil {
		return exitSoftware, fmt.Errorf("keyset: locate gate: %w", err)
	}
	installed, err := os.ReadFile(binPath)
	if err != nil {
		return exitSoftware, fmt.Errorf("keyset: read the installed gate: %w", err)
	}
	if !readsKeyset(installed) {
		return exitDataErr, errors.New("keyset: the installed gate cannot read a key set; update the gate first")
	}
	return exitOK, nil
}

// lockFile creates path if needed and waits for an exclusive lock on it. The
// holder does only a few file operations, so the wait is short.
func lockFile(path string) (unlock func(), err error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}

// keysetStatus is the SSHGATE_KEYSET_STATUS line. Its fields are always present.
type keysetStatus struct {
	Format keyset.Format     `json:"format"`
	Seq    uint64            `json:"seq"`
	Digest string            `json:"digest"`
	Keys   []keysetStatusKey `json:"keys"`
	Ledger gate.LedgerStatus `json:"ledger"`
	// Account is the login name; empty when sshd gave none.
	Account string      `json:"account"`
	Lease   leaseStatus `json:"lease"`
}

type keysetStatusKey struct {
	Kid  string      `json:"kid"`
	Role keyset.Role `json:"role"`
}

// runKeysetStatus answers the unsigned SSHGATE_KEYSET_STATUS probe with one
// JSON line. A gate.pub that cannot be loaded gives an error line and exit 70;
// the cause names paths on this host, so it is left out.
func runKeysetStatus(account string) int {
	status, err := readKeysetStatus()
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": "gate.pub cannot be loaded"})
		return exitSoftware
	}
	status.Account, status.Lease = account, readLeaseStatus()
	if json.NewEncoder(os.Stdout).Encode(status) != nil {
		return exitSoftware
	}
	return exitOK
}

func readKeysetStatus() (keysetStatus, error) {
	pubPath, err := pubKeyPath()
	if err != nil {
		return keysetStatus{}, err
	}
	keys, format, err := keyset.Load(pubPath)
	if err != nil {
		return keysetStatus{}, err
	}
	status := keysetStatus{Format: format, Keys: []keysetStatusKey{}}
	if keys != nil {
		if status.Digest, err = keys.Digest(); err != nil {
			return keysetStatus{}, err
		}
		status.Seq = keys.Seq
		for _, key := range keys.Keys {
			status.Keys = append(status.Keys, keysetStatusKey{key.Kid, key.Role})
		}
	}
	status.Ledger = newLedger(filepath.Dir(pubPath)).Status()
	return status, nil
}
