package signerkit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// ReadLeases hands out read leases (sigwire.Lease): without one, a server that
// has the lease on answers no unsigned read. Its key signs nothing else.
type ReadLeases struct {
	key      ed25519.PrivateKey
	stopPath string // this file is there while the user has stopped reads

	mu      sync.Mutex            // held while a lease is made, so none is made after Stop
	readers map[leaseReader]int64 // when the last lease ends
}

// leaseReader is a machine or login, and the listed server that it reads.
type leaseReader struct{ by, server string }

// ErrReadsStoppedAgain means that the stop to end is not the one in force.
var ErrReadsStoppedAgain = errors.New("reads were stopped again since")

// OpenReadLeases loads the lease key of the signer that keeps its state in dir,
// and makes it on the first start. A key file that is there but can't be used is
// an error: with a new key, every server that has the lease on would refuse.
func OpenReadLeases(dir string) (*ReadLeases, error) {
	path := filepath.Join(dir, "lease.key")
	key, err := LoadKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		slog.Info("signer: making a new read lease key", "path", path)
		if _, key, err = ed25519.GenerateKey(rand.Reader); err == nil {
			err = atomicWriteNoReplace(path, key, 0o600)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read lease key: %w", err)
	}
	return &ReadLeases{key: key, stopPath: filepath.Join(dir, "reads-stopped"), readers: make(map[leaseReader]int64)}, nil
}

// Stopped reports whether reads are stopped, and since when. If nobody can tell,
// they are, and since is zero.
func (r *ReadLeases) Stopped() (since time.Time, stopped bool) {
	info, err := os.Lstat(r.stopPath)
	if err != nil {
		return time.Time{}, !errors.Is(err, fs.ErrNotExist)
	}
	return info.ModTime(), true
}

// Stop ends the handing out of leases until Allow, also over a restart.
func (r *ReadLeases) Stop() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, stopped := r.Stopped(); stopped {
		return nil
	}
	return atomicWrite(r.stopPath, nil, 0o600)
}

// Allow ends the stop that Stopped reported with since. A later one holds:
// ErrReadsStoppedAgain.
func (r *ReadLeases) Allow(since time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch now, stopped := r.Stopped(); {
	case !stopped:
		return nil
	case !now.Equal(since):
		return ErrReadsStoppedAgain
	}
	if err := os.Remove(r.stopPath); err != nil {
		return err
	}
	return syncDir(filepath.Dir(r.stopPath))
}

// Reading names the servers for which somebody holds a lease. Only this process
// remembers them.
func (r *ReadLeases) Reading(now time.Time) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.DeleteFunc(r.readers, func(_ leaseReader, exp int64) bool { return exp <= now.Unix() })
	var names []string
	for reader := range r.readers {
		names = append(names, reader.server)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// issue makes the lease, and says whether its reader had none that is still good.
func (r *ReadLeases) issue(l sigwire.Lease, server string) (lease string, starts bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, stopped := r.Stopped(); stopped {
		return "", false, ap.RefuseReadsStopped()
	}
	if lease, err = sigwire.IssueLease(r.key, l); err != nil {
		return "", false, &ap.CodeError{Code: ap.CodeInvalidRequest, Msg: err.Error()}
	}
	reader := leaseReader{l.By, server}
	starts = r.readers[reader] <= l.IssuedAt
	r.readers[reader] = l.Exp
	return lease, starts, nil
}

// ReadLease answers read_lease_v2 for by, a caller that the signer accepts, with
// its server list. lastRevoke is when a machine was last revoked, in Unix seconds,
// or 0. Read at and lastRevoke before by is checked: if by is revoked in between,
// its lease is no newer than that, and the gates refuse it like the others.
func (s *Service) ReadLease(ctx context.Context, by string, req aw.ReadLeaseRequest, list serverlist.List, at time.Time, lastRevoke int64) (*aw.ReadLease, error) {
	return s.daemon.readLease(ctx, by, req, list, at, lastRevoke)
}

func (d *Daemon) readLease(ctx context.Context, by string, req aw.ReadLeaseRequest, list serverlist.List, at time.Time, lastRevoke int64) (*aw.ReadLease, error) {
	if d.readLeases == nil {
		return nil, &ap.CodeError{Code: ap.CodeInvalidRequest, Msg: "this signer hands out no read leases"}
	}
	// Also with the name checks off: only the list says that a server is ours.
	name := serverlist.NameOf(list, req.Fingerprint, req.Account)
	if name == "" {
		return nil, &ap.Refusal{Name: ap.RefusalNotEnrolled, Text: "this server is not on the signer's list. A person, not the agent, must run: sshgate servers enroll"}
	}
	holder, _ := hex.DecodeString(req.Pub) // IssueLease refuses what is no key
	// In the second of the revoke, the lease is from the next one.
	l := sigwire.Lease{Host: req.Fingerprint, User: req.Account, By: by, Pub: holder, IssuedAt: max(at.Unix(), lastRevoke+1), Cut: lastRevoke}
	l.Exp = l.IssuedAt + int64(sigwire.MaxLeaseLife/time.Second)
	lease, starts, err := d.issueLease(l, name)
	if err != nil {
		return nil, err
	}
	if starts {
		d.auditReadStart(ctx, by, name, at)
	}
	return &aw.ReadLease{Lease: lease, Key: hex.EncodeToString(publicHalf(d.readLeases.key))}, nil
}

// issueLease holds custody meanwhile: a locked signer signs no lease either.
func (d *Daemon) issueLease(l sigwire.Lease, name string) (lease string, starts bool, err error) {
	d.custodyMu.RLock()
	defer d.custodyMu.RUnlock()
	if d.locked {
		return "", false, &ap.CodeError{Code: ap.CodeLifecycleUnavailable, Msg: ErrLocked.Error()}
	}
	return d.readLeases.issue(l, name)
}

// auditReadStart writes the one row for a machine that starts to read a server.
// The lease stands even if the row can't be written.
func (d *Daemon) auditReadStart(ctx context.Context, by, name string, at time.Time) {
	metadata := &ap.AuditMetadata{Kind: aw.KindReadLease, Principal: by, Transition: "read_started{" + name + "}"}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := d.lifecycleSink.Call(ctx, AuditCall{Time: at, Lifecycle: "approval-" + metadata.Transition, Approval: metadata}); err != nil {
		slog.Error("signer: the audit row of a read start can't be written", "by", by, "server", name, "err", err)
	}
}
