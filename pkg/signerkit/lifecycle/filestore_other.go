//go:build !linux

package lifecycle

import (
	"errors"
	"log"
)

// ErrStoreFatal marks ownership acquisition failures; later reload failures are recoverable.
var ErrStoreFatal = errors.New("approval store ownership acquisition failed")

// FileStore is volatile on platforms without the secure Linux journal.
type FileStore struct{ MemStore }

// OpenFileStore uses memory only on non-Linux systems.
func OpenFileStore(path string, uid uint32) (*FileStore, error) {
	return AcquireFileStore(path, uid)
}

// AcquireFileStore uses memory only on non-Linux systems.
func AcquireFileStore(_ string, _ uint32) (*FileStore, error) {
	log.Print("approval store: persistence unavailable on this platform; approvals are memory-only and lost on restart")
	return &FileStore{}, nil
}

func (s *FileStore) Close() error { return nil }

// OrphanTempsRemoved returns 0 on non-Linux platforms where FileStore is volatile.
func (s *FileStore) OrphanTempsRemoved() int { return 0 }

// Reopen discards volatile approvals as a process restart would.
func (s *FileStore) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = nil
	return nil
}
