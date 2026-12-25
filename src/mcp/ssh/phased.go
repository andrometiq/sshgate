package ssh

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/karthikeyan5/sshgate/src/keyset"
	"golang.org/x/crypto/ssh"
)

// PhasedError describes execution certainty without retaining a raw SSH error.
type PhasedError struct {
	Class  string
	Phase  string
	Detail string
}

func (e *PhasedError) Error() string {
	return "ssh: " + e.Class + " (" + e.Phase + "): " + e.Detail
}

// RunPhased separates pre-dispatch failures from uncertain execution.
// Signed commands require a guard, called immediately before the exec request.
// Known exits win over cancellation and stream I/O errors.
// Timeout bounds only dial and handshake.
func (c *Client) RunPhased(ctx context.Context, host, user string, port int, cmd string, stdin io.Reader, preStart func() error) ([]byte, []byte, int, error) {
	stdout, stderr := &output{limit: MaxOutputBytes}, &output{limit: MaxOutputBytes}
	exit, err := c.RunPhasedTo(ctx, host, user, port, cmd, stdin, preStart, stdout, stderr)
	return stdout.Bytes(), stderr.Bytes(), exit, err
}

// RunPhasedTo streams output to caller-owned writers, allowing bounded capture.
// Writers must drain excess output and must not block indefinitely.
// Stdin must be a reader that cannot fail, such as one in memory: a read error
// would end the remote's input as if it were complete.
func (c *Client) RunPhasedTo(ctx context.Context, host, user string, port int, cmd string, stdin io.Reader, preStart func() error, stdout, stderr io.Writer) (int, error) {
	if (strings.HasPrefix(cmd, "SSHGATE_SIG:") || strings.HasPrefix(cmd, keyset.UpdateVerbPrefix)) && preStart == nil {
		return 0, &PhasedError{"failed_not_started", "pre_dial", "missing pre-start guard"}
	}
	if c.KeyPath == "" || c.KnownHostsPath == "" || host == "" || user == "" {
		return 0, &PhasedError{"failed_not_started", "pre_dial", "invalid configuration"}
	}
	if port == 0 {
		port = 22
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	signer, err := loadKey(c.KeyPath)
	if err != nil {
		return 0, &PhasedError{"failed_not_started", "pre_dial", "key load failed"}
	}

	var hostKeyChanged, hostKey atomic.Pointer[string]
	tofu := c.trust(&hostKey)
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			err := tofu(hostname, remote, key)
			if errors.Is(err, ErrHostKeyChanged) {
				detail := HostKeyChangedDetail(err)
				hostKeyChanged.Store(&detail)
			}
			return err
		},
		Timeout: timeout,
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return 0, &PhasedError{"failed_not_started", "dial", "dial failed"}
	}
	deadline, _ := dialCtx.Deadline()
	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		if detail := hostKeyChanged.Load(); detail != nil {
			return 0, &PhasedError{"failed_not_started", "handshake", *detail}
		}
		return 0, &PhasedError{"failed_not_started", "handshake", "handshake failed"}
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	_ = conn.SetDeadline(time.Time{})

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-stopWatch:
		}
	}()

	line, lease, err := c.leased(ctx, client, leaseAccount{addr, user, *hostKey.Load()}, cmd)
	if err != nil {
		return 0, err
	}
	sess, err := client.NewSession()
	if err != nil {
		return 0, &PhasedError{"failed_not_started", "new_session", "new session failed"}
	}
	defer sess.Close()

	// Owning the stream copies keeps their I/O errors out of Wait, so a
	// failed write cannot mask an exit status that did arrive.
	stdinPipe, inErr := sess.StdinPipe()
	stdoutPipe, outErr := sess.StdoutPipe()
	stderrPipe, errErr := sess.StderrPipe()
	if inErr != nil || outErr != nil || errErr != nil {
		return 0, &PhasedError{"failed_not_started", "new_session", "new session failed"}
	}

	if preStart != nil {
		if preStart() != nil {
			return 0, &PhasedError{"guard_refused", "pre_start", "pre-start guard refused"}
		}
	}
	if err := sess.Start(line); err != nil {
		// x/crypto exposes exec rejection only as this exact string.
		if err.Error() == "ssh: command "+line+" failed" {
			return 0, &PhasedError{"failed_not_started", "start", "exec request rejected"}
		}
		return 0, &PhasedError{"indeterminate", "start", "start i/o error"}
	}
	// Not joined, like x/crypto's own stdin copy: a blocked reader must not hold Wait.
	go func() {
		if stdin != nil {
			_, _ = io.Copy(stdinPipe, stdin)
		}
		_ = stdinPipe.Close()
	}()
	head := &output{limit: keptTailBytes} // the caller may keep less of stderr
	var output sync.WaitGroup
	output.Go(func() { _, _ = io.Copy(stdout, drainingReader{stdoutPipe}) })
	output.Go(func() { _, _ = io.Copy(io.MultiWriter(head, stderr), drainingReader{stderrPipe}) })
	err = sess.Wait()
	output.Wait()
	var exitError *ssh.ExitError
	if err == nil {
		return 0, nil
	}
	if errors.As(err, &exitError) {
		return exitError.ExitStatus(), lease.refusal(exitError.ExitStatus(), head.Bytes())
	}
	detail := "transport error after start"
	var missing *ssh.ExitMissingError
	if ctx.Err() != nil {
		detail = "context canceled"
	} else if errors.As(err, &missing) {
		detail = "channel closed without exit status"
	}
	return -1, &PhasedError{"indeterminate", "wait", detail}
}

// drainingReader drops an error that comes with data. x/crypto returns a failed
// window-adjust send alongside bytes it had already buffered; the rest of the
// buffer still reads to the EOF that channel close sets.
type drainingReader struct{ io.Reader }

func (r drainingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		err = nil
	}
	return n, err
}
