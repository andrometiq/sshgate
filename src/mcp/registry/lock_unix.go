//go:build unix

package registry

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockFilePath returns the dedicated never-unlinked sibling lockfile path for
// this registry file (e.g. servers.json.lock beside servers.json). We never
// flock servers.json itself because atomic tmp+rename replaces its inode.
func (s *Servers) lockFilePath() string {
	return s.path + ".lock"
}

// acquireFileLock takes an exclusive cross-process flock on the sibling
// lockfile and returns a release closure. The lockfile is never unlinked so
// concurrent processes always contend on the same inode.
func (s *Servers) acquireFileLock() (func(), error) {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	lockPath := s.lockFilePath()
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open registry lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock registry lock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
