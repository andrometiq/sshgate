package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// readLease is the lease of one unsigned read: the line and the lease as they
// arrived, then, once check has accepted it, its holder and the moment on the
// monotonic clock at which the read must end.
type readLease struct {
	line, lease string
	by          string
	end         time.Time
}

// loadLeaseKeys returns the keys of lease.pub; none means that this server
// demands no lease. On an error it demands one, and no lease can satisfy it.
func loadLeaseKeys() ([]ed25519.PublicKey, error) {
	gateDir, _, err := gateDirFn()
	if err != nil {
		return nil, err
	}
	return keyset.LoadLease(filepath.Join(gateDir, "lease.pub"))
}

// check decides whether the unsigned read may run. The error is the text for
// the client.
func (r *readLease) check() error {
	// A caller that names no line gets no exception.
	if r.line != "" && !sigwire.NeedsLease(r.line) {
		return nil
	}
	keys, err := loadLeaseKeys()
	if err != nil {
		return errors.New(sigwire.GateDenyLeaseFile)
	}
	if len(keys) == 0 {
		return nil
	}
	hosts, _ := hostKeyFPsFn() // on an error there are none, and no lease fits
	now := time.Now()
	lease, err := sigwire.VerifyLease(r.lease, r.line, keys, hosts, accountFn(), now)
	if err != nil {
		return err
	}
	r.by = lease.By
	if lease.IssuedAt <= latestCut(lease.Cut, now) {
		return errors.New(sigwire.GateDenyLeaseCut)
	}
	r.end = now.Add(time.Unix(lease.Exp, 0).Sub(now))
	return nil
}

// ended reports whether the end of the lease stopped the command, or kept it
// from starting. A command that finished in time is not stopped, however long
// the client takes to read its output.
func (r readLease) ended(res gate.ExecResult) bool {
	return !r.end.IsZero() && !time.Now().Before(r.end) && (res.Cancelled || res.ExitCode < 0)
}

// latestCut returns the time of the latest revoke that this server knows of,
// and keeps cut in lease.cut if it is newer. A file that can't be read, locked
// or written stops no read: every lease still ends after 15 minutes. Nor does a
// time further ahead than a good lease can bring: this server's clock was wrong
// then, and nothing newer would come until that time.
func latestCut(cut int64, now time.Time) int64 {
	gateDir, _, _ := gateDirFn() // lease.pub was just read from it
	path := filepath.Join(gateDir, "lease.cut")
	// Parallel gates must not replace a newer cut with an older one.
	if unlock, err := lockFile(path + ".lock"); err == nil {
		defer unlock()
	}
	var data []byte
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() { // a pipe would never end
		data, _ = os.ReadFile(path)
	}
	if kept, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil && kept >= cut && kept <= now.Add(sigwire.MaxLeaseSkew).Unix() {
		return kept
	}
	_ = replaceFile(path, []byte(strconv.FormatInt(cut, 10)+"\n"), 0o600)
	return cut
}

// leaseStatus is the lease part of the SSHGATE_KEYSET_STATUS line.
type leaseStatus struct {
	State string   `json:"state"` // off, on or damaged
	Keys  []string `json:"keys"`  // key ids
}

func readLeaseStatus() leaseStatus {
	status := leaseStatus{State: "off", Keys: []string{}}
	keys, err := loadLeaseKeys()
	if err != nil {
		status.State = "damaged"
	}
	for _, key := range keys {
		status.State = "on"
		status.Keys = append(status.Keys, sigwire.KeyID(key))
	}
	return status
}
