package ssh

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/karthikeyan5/sshgate/src/hostkey"
)

// ErrHostKeyChanged is returned by a TOFU callback when the host key
// for a hostname has changed since the first connection.
var ErrHostKeyChanged = errors.New("ssh: host key mismatch (possible MITM)")

// hostKeyChangedError is ErrHostKeyChanged with what a person has to check. The
// text also reaches AI agents through MCP, so the warning and who must act come
// before the step.
type hostKeyChangedError struct{ path, host, shown, known string }

func (e *hostKeyChangedError) Unwrap() error { return ErrHostKeyChanged }
func (e *hostKeyChangedError) Error() string {
	return fmt.Sprintf("%v: %s shows %s, but SSHGate knows it by %s. A person must check this, not an AI agent: "+
		"on the server's own console, run: grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf - "+
		"Only if the new key is in the output, delete the lines for %s from %s, then run sshgate add again",
		ErrHostKeyChanged, e.host, e.shown, e.known, e.host, e.path)
}

// HostKeyChangedDetail is what a PhasedError says for an err that wraps
// ErrHostKeyChanged. It never holds text from elsewhere in err.
func HostKeyChangedDetail(err error) string {
	var changed *hostKeyChangedError
	if errors.As(err, &changed) {
		err = changed
	} else {
		err = ErrHostKeyChanged
	}
	return strings.TrimPrefix(err.Error(), "ssh: ")
}

// IsHostKeyChanged reports whether err refused a server for a changed host key,
// also when it is a PhasedError, which keeps no cause.
func IsHostKeyChanged(err error) bool {
	var phased *PhasedError
	return errors.Is(err, ErrHostKeyChanged) ||
		errors.As(err, &phased) && strings.HasPrefix(phased.Detail, HostKeyChangedDetail(nil))
}

// TOFU returns an ssh.HostKeyCallback that does trust-on-first-use
// against the known_hosts-format file at path:
//
//   - If the file does not exist (or the host is not yet recorded),
//     the callback appends the host's key to the file with mode 0o600
//     and accepts the connection.
//   - If the host is already recorded and the presented key matches,
//     the callback accepts.
//   - If the host is recorded with a different key, the callback
//     refuses with an error wrapping ErrHostKeyChanged that names both
//     fingerprints, the file, and what a person must check.
//
// A host certificate counts as the host key it certifies (HostKey), and no
// other key: only a @cert-authority line that a person has put into the file
// makes a certificate itself count.
//
// The callback serialises access internally so concurrent dials to
// different hosts cannot race on a write.
func TOFU(path string) ssh.HostKeyCallback {
	var mu sync.Mutex
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		mu.Lock()
		defer mu.Unlock()

		// Try the existing file first. knownhosts.New stat's the file
		// internally and returns an error if it's missing — handle that
		// case by treating "no file" as "no known hosts."
		if _, err := os.Stat(path); err == nil {
			cb, err := knownhosts.New(path)
			if err != nil {
				return fmt.Errorf("ssh: load known_hosts %s: %w", path, err)
			}
			err = cb(hostname, remote, key)
			if cert, ok := key.(*ssh.Certificate); ok && err != nil {
				// A person may have put the authority on a @revoked line.
				var revoked *knownhosts.RevokedError
				if !errors.As(cb(hostname, remote, cert.SignatureKey), &revoked) {
					err = cb(hostname, remote, HostKey(key))
				}
			}
			if err != nil {
				var kerr *knownhosts.KeyError
				if errors.As(err, &kerr) {
					if len(kerr.Want) == 0 {
						// Hostname not recorded yet; fall through to append.
					} else if pinnedByCertificate(kerr.Want, key) {
						return nil
					} else {
						return &hostKeyChangedError{path: path, host: knownhosts.Normalize(hostname),
							shown: fingerprint(HostKey(key)), known: fingerprintFromKnown(kerr.Want)}
					}
				} else {
					return fmt.Errorf("ssh: host-key verify: %w", err)
				}
			} else {
				return nil
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("ssh: stat known_hosts: %w", err)
		}

		// First contact (or hostname not recorded): append.
		if err := appendKnownHost(path, hostname, HostKey(key)); err != nil {
			return fmt.Errorf("ssh: pin host key: %w", err)
		}
		return nil
	}
}

// appendKnownHost writes a single known_hosts line for hostname/key.
// The parent directory is created with mode 0o700 if missing; the
// file is created (if needed) with mode 0o600.
func appendKnownHost(path, hostname string, key ssh.PublicKey) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	line := knownhosts.Line([]string{hostname}, key) + "\n"
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	// Ensure mode is 0o600 even if the file pre-existed with looser perms.
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.WriteString(line); err != nil {
		return err
	}
	return f.Sync()
}

// Fingerprint returns the SHA256 fingerprint of key in the standard
// OpenSSH "SHA256:..." form (no padding). Exported because the
// add_server tool reports it back to the operator after pinning.
//
// It delegates to the canonical hostkey.Fingerprint so the MCP-side value
// (pinned into the registry and supplied in the sign request's Host field)
// is byte-identical to the gate-side value the gate self-derives and
// enforces. The parity is locked by a test in this package; do NOT reimplement
// the hash here.
func Fingerprint(key ssh.PublicKey) string {
	return hostkey.Fingerprint(key)
}

// fingerprint is kept as a package-local alias to avoid touching the
// existing call sites.
func fingerprint(key ssh.PublicKey) string { return Fingerprint(key) }

// fingerprintFromKnown returns the SHA256 fingerprint of the first
// known key, falling back to a placeholder if the slice is empty.
func fingerprintFromKnown(want []knownhosts.KnownKey) string {
	if len(want) == 0 {
		return "(none)"
	}
	return fingerprint(HostKey(want[0].Key))
}

// HostKey is the key that a server proved to hold in the handshake: key itself,
// or for a host certificate the key inside it.
func HostKey(key ssh.PublicKey) ssh.PublicKey {
	if cert, ok := key.(*ssh.Certificate); ok {
		return cert.Key
	}
	return key
}

// pinnedByCertificate reports whether want holds a certificate for the very key
// that was presented: before v0.4 SSHGate stored the certificate of a first contact.
func pinnedByCertificate(want []knownhosts.KnownKey, presented ssh.PublicKey) bool {
	return slices.ContainsFunc(want, func(known knownhosts.KnownKey) bool {
		_, ok := known.Key.(*ssh.Certificate)
		return ok && bytes.Equal(HostKey(known.Key).Marshal(), HostKey(presented).Marshal())
	})
}
