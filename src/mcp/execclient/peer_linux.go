//go:build linux

package execclient

import (
	"context"
	"fmt"
	"net"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// dialVerified checks that SocketPath's parent directory is a real directory
// owned by this user with mode 0700 and that SocketPath itself is a socket
// owned by this user, dials it, and verifies SO_PEERCRED UID == this user's
// UID before returning the connection. Any check failure closes the socket
// and returns ErrUnavailable without writing any request bytes.
func (c *Client) dialVerified(ctx context.Context) (*net.UnixConn, error) {
	if c.SocketPath == "" {
		return nil, fmt.Errorf("%w: socket path not configured", ErrUnavailable)
	}
	if !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath {
		return nil, fmt.Errorf("%w: socket path must be clean and absolute", ErrUnavailable)
	}
	wantUID := c.currentUID()
	if err := checkSocketPath(c.SocketPath, wantUID); err != nil {
		return nil, err
	}

	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("%w: dial %s: %v", ErrUnavailable, c.SocketPath, err)
	}
	unixConn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: unexpected connection type", ErrUnavailable)
	}

	uidFn := c.peerUID
	if uidFn == nil {
		uidFn = socketPeerUID
	}
	peer, err := uidFn(unixConn)
	if err != nil {
		_ = unixConn.Close()
		return nil, fmt.Errorf("%w: verify peer credentials: %v", ErrUnavailable, err)
	}
	if peer != wantUID {
		_ = unixConn.Close()
		return nil, fmt.Errorf("%w: executor peer uid %d does not match process uid %d", ErrUnavailable, peer, wantUID)
	}
	return unixConn, nil
}

func checkSocketPath(socketPath string, wantUID uint32) error {
	dir := filepath.Dir(socketPath)
	var dirStat unix.Stat_t
	if err := unix.Lstat(dir, &dirStat); err != nil {
		return fmt.Errorf("%w: stat socket directory %s: %v", ErrUnavailable, dir, err)
	}
	if dirStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: socket parent %s is not a directory", ErrUnavailable, dir)
	}
	if dirStat.Uid != wantUID {
		return fmt.Errorf("%w: socket directory %s owned by uid %d, want %d", ErrUnavailable, dir, dirStat.Uid, wantUID)
	}
	if perm := dirStat.Mode & 0o7777; perm != 0o700 {
		return fmt.Errorf("%w: socket directory %s has mode %#o, want 0700", ErrUnavailable, dir, perm)
	}

	var sockStat unix.Stat_t
	if err := unix.Lstat(socketPath, &sockStat); err != nil {
		return fmt.Errorf("%w: stat socket %s: %v", ErrUnavailable, socketPath, err)
	}
	if sockStat.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return fmt.Errorf("%w: %s is not a Unix socket", ErrUnavailable, socketPath)
	}
	if sockStat.Uid != wantUID {
		return fmt.Errorf("%w: socket %s owned by uid %d, want %d", ErrUnavailable, socketPath, sockStat.Uid, wantUID)
	}
	return nil
}

func socketPeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}
