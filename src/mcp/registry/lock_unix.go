//go:build unix

package registry

import (
	"errors"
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
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open registry lock %s: %w", lockPath, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat registry lock %s: %w", lockPath, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("registry lock %s is not a regular file", lockPath)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("registry lock %s has insecure mode %#o (group/world writable)", lockPath, perm)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("flock registry lock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
