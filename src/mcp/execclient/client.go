// Package execclient implements the MCP's authenticated client for the local
// sshgate-executor Unix socket (spec C3, K9, E57).
package execclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/karthikeyan5/sshgate/internal/lineframe"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
)

// Per-call deadlines (spec C3 / E63):
//   - Submit must outlast the executor's 65 s notification poll bound with margin.
//   - Await uses wait_seconds + AwaitGrace.
//   - Get/List use DefaultCallTimeout.
//   - Probe uses a short dial+verify bound for status().
const (
	DefaultSubmitTimeout = 75 * time.Second
	DefaultCallTimeout   = 30 * time.Second
	AwaitGrace           = 10 * time.Second
	DefaultProbeTimeout  = 2 * time.Second
)

// Sentinel transport errors returned by Client:
//   - ErrUnavailable marks an absent, unreachable, unsupported-OS, or
//     unauthenticated executor socket (peer UID mismatch or parent directory
//     not owned by this user with mode 0700). Never writes any bytes first.
//   - ErrResponseLost marks a request written in full whose response was not
//     received (EOF, reset, timeout, or cancellation after write). Callers may
//     resend the exact same idempotent SubmitRequest with the same request_id
//     and submit_not_after (R3.7).
var (
	ErrUnavailable  = errors.New("executor unavailable")
	ErrResponseLost = errors.New("executor response lost")
)

// DefaultSocketPath resolves the executor Unix socket path:
// $SSHGATE_EXECUTOR_SOCK if set; otherwise $XDG_RUNTIME_DIR/sshgate/executor.sock
// when $XDG_RUNTIME_DIR is an absolute path; otherwise "".
func DefaultSocketPath() string {
	if p := os.Getenv("SSHGATE_EXECUTOR_SOCK"); p != "" {
		return p
	}
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" && filepath.IsAbs(rt) {
		return filepath.Join(rt, "sshgate", "executor.sock")
	}
	return ""
}

// Client speaks the version-1 newline-delimited executorwire protocol over a
// same-user Unix socket verified before any request byte is written.
type Client struct {
	SocketPath    string
	SubmitTimeout time.Duration
	CallTimeout   time.Duration
	ProbeTimeout  time.Duration

	// Test seams (nil in production).
	peerUID func(*net.UnixConn) (uint32, error)
	myUID   func() uint32
}

// Submit sends one exec_submit request and returns the executor's Response
// (carrying Job and optional NotificationStatus). It never retries; callers
// own the idempotent retry on ErrResponseLost.
func (c *Client) Submit(ctx context.Context, req executorwire.SubmitRequest) (executorwire.Response, error) {
	if req.ProtoVersion == 0 {
		req.ProtoVersion = executorwire.Proto
	}
	if req.Kind == "" {
		req.Kind = executorwire.KindSubmit
	}
	resp, err := c.call(ctx, executorwire.KindSubmit, req, c.submitTimeout())
	if err != nil {
		return executorwire.Response{}, err
	}
	if resp.Job == nil || resp.Job.RequestID != req.Input.RequestID {
		return executorwire.Response{}, fmt.Errorf("executor: %s answered mismatched job", executorwire.KindSubmit)
	}
	return resp, nil
}

// Get fetches one job's committed execution summary without waiting.
func (c *Client) Get(ctx context.Context, requestID string) (executorwire.Job, error) {
	req := executorwire.GetRequest{
		ProtoVersion: executorwire.Proto,
		Kind:         executorwire.KindGet,
		RequestID:    requestID,
	}
	resp, err := c.call(ctx, executorwire.KindGet, req, c.callTimeout())
	if err != nil {
		return executorwire.Job{}, err
	}
	if resp.Job == nil || resp.Job.RequestID != requestID {
		return executorwire.Job{}, fmt.Errorf("executor: %s for %s answered mismatched job", executorwire.KindGet, requestID)
	}
	return *resp.Job, nil
}

// Await waits up to waitSeconds (0..55) for all ids to reach final or absent
// and returns one item per requested ID in input order.
func (c *Client) Await(ctx context.Context, ids []string, waitSeconds int) (executorwire.Response, error) {
	if waitSeconds < 0 || time.Duration(waitSeconds)*time.Second > approvalplan.AwaitMaxWait {
		return executorwire.Response{}, &approvalplan.CodeError{Code: approvalplan.CodeInvalidRequest, Msg: "invalid await wait_seconds"}
	}
	req := executorwire.AwaitRequest{
		ProtoVersion: executorwire.Proto,
		Kind:         executorwire.KindAwait,
		RequestIDs:   ids,
		WaitSeconds:  waitSeconds,
	}
	timeout := time.Duration(waitSeconds)*time.Second + AwaitGrace
	resp, err := c.call(ctx, executorwire.KindAwait, req, timeout)
	if err != nil {
		return executorwire.Response{}, err
	}
	if len(resp.Items) != len(ids) {
		return executorwire.Response{}, fmt.Errorf("executor: %s answered %d items for %d ids", executorwire.KindAwait, len(resp.Items), len(ids))
	}
	for i, item := range resp.Items {
		if item.RequestID != ids[i] {
			return executorwire.Response{}, fmt.Errorf("executor: %s item %d has request_id %q, want %q", executorwire.KindAwait, i, item.RequestID, ids[i])
		}
	}
	return resp, nil
}

// List returns one page of executor jobs and the next cursor ("" at end).
func (c *Client) List(ctx context.Context, limit int, cursor string) ([]executorwire.Item, string, error) {
	req := executorwire.ListRequest{
		ProtoVersion: executorwire.Proto,
		Kind:         executorwire.KindList,
		Limit:        limit,
		Cursor:       cursor,
	}
	resp, err := c.call(ctx, executorwire.KindList, req, c.callTimeout())
	if err != nil {
		return nil, "", err
	}
	if len(resp.Items) > limit {
		return nil, "", fmt.Errorf("executor: %s answered %d items for limit %d", executorwire.KindList, len(resp.Items), limit)
	}
	return resp.Items, resp.NextCursor, nil
}

// Probe verifies the executor socket directory, dials the socket, and verifies
// the server's peer UID without sending any request bytes.
func (c *Client) Probe(ctx context.Context) error {
	probeCtx, cancel := context.WithTimeout(ctx, c.probeTimeout())
	defer cancel()
	conn, err := c.dialVerified(probeCtx)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (c *Client) submitTimeout() time.Duration {
	if c.SubmitTimeout > 0 {
		return c.SubmitTimeout
	}
	return DefaultSubmitTimeout
}

func (c *Client) callTimeout() time.Duration {
	if c.CallTimeout > 0 {
		return c.CallTimeout
	}
	return DefaultCallTimeout
}

func (c *Client) probeTimeout() time.Duration {
	if c.ProbeTimeout > 0 {
		return c.ProbeTimeout
	}
	return DefaultProbeTimeout
}

func (c *Client) currentUID() uint32 {
	if c.myUID != nil {
		return c.myUID()
	}
	return uint32(os.Getuid())
}

func (c *Client) call(ctx context.Context, kind string, req any, timeout time.Duration) (executorwire.Response, error) {
	frame, err := executorwire.MarshalRequest(req)
	if err != nil {
		return executorwire.Response{}, fmt.Errorf("executor: %s request: %w", kind, err)
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := c.dialVerified(callCtx)
	if err != nil {
		return executorwire.Response{}, err
	}
	defer conn.Close()

	if deadline, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()

	written, err := writeFull(conn, frame)
	if err != nil {
		if written == len(frame) {
			return executorwire.Response{}, fmt.Errorf("%w: %s write acknowledgement failed: %v", ErrResponseLost, kind, err)
		}
		return executorwire.Response{}, fmt.Errorf("executor: %s write: %w", kind, err)
	}

	line, err := lineframe.Read(conn, executorwire.MaxResponseBytes)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return executorwire.Response{}, fmt.Errorf("%w: %s canceled after request written: %v", ErrResponseLost, kind, ctxErr)
		}
		if isResponseLost(err) {
			return executorwire.Response{}, fmt.Errorf("%w: %s: %v", ErrResponseLost, kind, err)
		}
		return executorwire.Response{}, fmt.Errorf("executor: %s read response: %w", kind, err)
	}
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return executorwire.Response{}, fmt.Errorf("%w: %s truncated response", ErrResponseLost, kind)
	}

	resp, err := executorwire.DecodeResponse(kind, line)
	if err != nil {
		var wireErr *executorwire.WireError
		if errors.As(err, &wireErr) {
			return executorwire.Response{}, wireErr
		}
		return executorwire.Response{}, fmt.Errorf("executor: %s decode: %w", kind, err)
	}
	return resp, nil
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func isResponseLost(err error) bool {
	if errors.Is(err, lineframe.ErrTooLarge) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return slices.ContainsFunc([]syscall.Errno{syscall.ECONNRESET, syscall.EPIPE, syscall.ECONNABORTED}, func(e syscall.Errno) bool {
		return errors.Is(err, e)
	})
}
