//go:build !unix

package registry

// acquireFileLock falls back to the in-process writer mutex on non-Unix hosts.
func (s *Servers) acquireFileLock() (func(), error) {
	return func() {}, nil
}
