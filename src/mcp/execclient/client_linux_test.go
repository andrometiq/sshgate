//go:build linux

package execclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
)

const (
	testID1 = "a2_ABEiM0RVZneImaq7zN3u_w"
	testID2 = "a2_AQIDBAUGBwgJCgsMDQ4PEA"
)

func shortSocketDir(t *testing.T, mode os.FileMode) (dir, sock string) {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "execcli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir = filepath.Join(base, "sshgate")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Join(dir, "executor.sock")
}

func startFakeExecutor(t *testing.T, sock string, handle func(conn net.Conn)) (bytesRead *atomic.Int64, accepts *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	bytesRead = &atomic.Int64{}
	accepts = &atomic.Int32{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				if handle != nil {
					handle(c)
					return
				}
				var buf [64]byte
				n, _ := c.Read(buf[:])
				bytesRead.Add(int64(n))
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return bytesRead, accepts
}

func sampleSubmit(t *testing.T, id string) executorwire.SubmitRequest {
	t.Helper()
	in := executorwire.Input{
		RequestID:      id,
		SubmitNotAfter: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Tool:           "run",
		Server:         "example",
		Command:        "touch /tmp/example",
		Reason:         "Create the example file",
		MaxOutputBytes: 1024,
	}
	h, err := in.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return executorwire.SubmitRequest{
		ProtoVersion: executorwire.Proto,
		Kind:         executorwire.KindSubmit,
		Input:        in,
		InputHash:    h,
	}
}

// TestImpostorPeerUIDRefusedBeforeSendingBytes verifies that an executor socket
// whose SO_PEERCRED UID does not match the MCP's own UID is refused with
// ErrUnavailable BEFORE a single request byte is written (spec C3).
func TestImpostorPeerUIDRefusedBeforeSendingBytes(t *testing.T) {
	_, sock := shortSocketDir(t, 0o700)
	bytesRead, _ := startFakeExecutor(t, sock, nil)

	c := &Client{
		SocketPath: sock,
		peerUID: func(*net.UnixConn) (uint32, error) {
			return uint32(os.Getuid()) + 1, nil
		},
	}

	if err := c.Probe(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Probe err = %v; want ErrUnavailable", err)
	}
	if _, err := c.Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Submit err = %v; want ErrUnavailable", err)
	}
	if _, err := c.Get(context.Background(), testID1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get err = %v; want ErrUnavailable", err)
	}
	if _, err := c.Await(context.Background(), []string{testID1}, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Await err = %v; want ErrUnavailable", err)
	}
	if _, _, err := c.List(context.Background(), 10, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("List err = %v; want ErrUnavailable", err)
	}
	if got := bytesRead.Load(); got != 0 {
		t.Fatalf("impostor listener received %d bytes; want 0", got)
	}
}

// TestUnsafeSocketDirRefusedBeforeDial verifies that a world-writable,
// group-readable, symlinked, or foreign-owned socket parent directory is
// refused with ErrUnavailable before even dialing the socket (spec C3).
func TestUnsafeSocketDirRefusedBeforeDial(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "mode_0777", mode: 0o777},
		{name: "mode_0755", mode: 0o755},
		{name: "mode_0770", mode: 0o770},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, sock := shortSocketDir(t, tc.mode)
			bytesRead, accepts := startFakeExecutor(t, sock, nil)

			c := &Client{SocketPath: sock}
			if _, err := c.Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Submit err = %v; want ErrUnavailable", err)
			}
			if err := c.Probe(context.Background()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Probe err = %v; want ErrUnavailable", err)
			}
			if accepts.Load() != 0 || bytesRead.Load() != 0 {
				t.Fatalf("unsafe dir dialed/wrote: accepts=%d bytes=%d; want 0/0", accepts.Load(), bytesRead.Load())
			}
		})
	}

	t.Run("symlink_parent_dir", func(t *testing.T) {
		realDir, sock := shortSocketDir(t, 0o700)
		bytesRead, accepts := startFakeExecutor(t, sock, nil)
		linkDir := filepath.Join(filepath.Dir(realDir), "linkdir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		c := &Client{SocketPath: filepath.Join(linkDir, "executor.sock")}
		if _, err := c.Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Submit via symlink dir err = %v; want ErrUnavailable", err)
		}
		if accepts.Load() != 0 || bytesRead.Load() != 0 {
			t.Fatalf("symlink dir dialed/wrote: accepts=%d bytes=%d; want 0/0", accepts.Load(), bytesRead.Load())
		}
	})

	t.Run("foreign_owner_dir", func(t *testing.T) {
		_, sock := shortSocketDir(t, 0o700)
		bytesRead, accepts := startFakeExecutor(t, sock, nil)
		c := &Client{
			SocketPath: sock,
			myUID:      func() uint32 { return uint32(os.Getuid()) + 1 },
		}
		if _, err := c.Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Submit with foreign-owned dir err = %v; want ErrUnavailable", err)
		}
		if accepts.Load() != 0 || bytesRead.Load() != 0 {
			t.Fatalf("foreign dir dialed/wrote: accepts=%d bytes=%d; want 0/0", accepts.Load(), bytesRead.Load())
		}
	})

	t.Run("symlink_socket_and_non_socket_and_unclean_path", func(t *testing.T) {
		dir, sock := shortSocketDir(t, 0o700)
		bytesRead, accepts := startFakeExecutor(t, sock, nil)

		linkSock := filepath.Join(dir, "link.sock")
		if err := os.Symlink(sock, linkSock); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Client{SocketPath: linkSock}).Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("symlink socket err = %v; want ErrUnavailable", err)
		}

		regFile := filepath.Join(dir, "plain.sock")
		if err := os.WriteFile(regFile, []byte("not a socket"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Client{SocketPath: regFile}).Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("regular file err = %v; want ErrUnavailable", err)
		}

		unclean := dir + "/../" + filepath.Base(dir) + "/executor.sock"
		if _, err := (&Client{SocketPath: unclean}).Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unclean socket path err = %v; want ErrUnavailable", err)
		}

		if accepts.Load() != 0 || bytesRead.Load() != 0 {
			t.Fatalf("invalid socket paths dialed/wrote: accepts=%d bytes=%d; want 0/0", accepts.Load(), bytesRead.Load())
		}
	})
}

func TestRoundTripsAndC2iGoldensOverSocket(t *testing.T) {
	_, sock := shortSocketDir(t, 0o700)
	revokeGolden, err := os.ReadFile(filepath.Join("..", "..", "executorwire", "testdata", "get-revoke-final.json"))
	if err != nil {
		t.Fatal(err)
	}
	transferGolden, err := os.ReadFile(filepath.Join("..", "..", "executorwire", "testdata", "get-transfer-final.json"))
	if err != nil {
		t.Fatal(err)
	}
	revokeDecoded, err := executorwire.DecodeResponse(executorwire.KindGet, revokeGolden)
	if err != nil {
		t.Fatal(err)
	}
	transferDecoded, err := executorwire.DecodeResponse(executorwire.KindGet, transferGolden)
	if err != nil {
		t.Fatal(err)
	}

	startFakeExecutor(t, sock, func(conn net.Conn) {
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			return
		}
		req, err := executorwire.DecodeRequest(line)
		if err != nil {
			return
		}
		switch r := req.(type) {
		case executorwire.SubmitRequest:
			j := executorwire.FromSummary(ap.JobSummary{RequestID: r.Input.RequestID, State: ap.JobAcknowledged})
			b, _ := executorwire.MarshalResponse(executorwire.Response{
				ProtoVersion:       executorwire.Proto,
				Kind:               executorwire.KindSubmit,
				OK:                 true,
				Job:                &j,
				NotificationStatus: ap.NotificationSent,
			})
			_, _ = conn.Write(b)
		case executorwire.GetRequest:
			switch r.RequestID {
			case testID1:
				_, _ = conn.Write(revokeGolden)
			case testID2:
				_, _ = conn.Write(transferGolden)
			}
		case executorwire.AwaitRequest:
			b, _ := executorwire.MarshalResponse(executorwire.Response{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindAwait,
				OK:           true,
				Items: []executorwire.Item{
					{RequestID: testID1, Job: revokeDecoded.Job},
					{RequestID: testID2, Job: transferDecoded.Job},
				},
			})
			_, _ = conn.Write(b)
		case executorwire.ListRequest:
			b, _ := executorwire.MarshalResponse(executorwire.Response{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindList,
				OK:           true,
				Items: []executorwire.Item{
					{RequestID: testID1, Job: revokeDecoded.Job},
				},
				NextCursor: "0001",
			})
			_, _ = conn.Write(b)
		}
	})

	c := &Client{SocketPath: sock}
	if err := c.Probe(context.Background()); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	subResp, err := c.Submit(context.Background(), sampleSubmit(t, testID1))
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if subResp.Job == nil || subResp.Job.ExecutionStatus != ap.JobAcknowledged || subResp.NotificationStatus != ap.NotificationSent {
		t.Fatalf("Submit resp = %+v; want acknowledged/sent", subResp)
	}

	revJob, err := c.Get(context.Background(), testID1)
	if err != nil {
		t.Fatalf("Get revoke golden: %v", err)
	}
	if revJob.ExecutionStatus != ap.JobFinal || revJob.Class != ap.ClassSucceeded || len(revJob.Steps) != 1 || revJob.Steps[0] != ap.StepSucceeded {
		t.Fatalf("revoke golden job = %+v", revJob)
	}

	xferJob, err := c.Get(context.Background(), testID2)
	if err != nil {
		t.Fatalf("Get transfer golden: %v", err)
	}
	if xferJob.ExecutionStatus != ap.JobFinal || xferJob.Class != ap.ClassSucceeded || len(xferJob.Steps) != 1 || xferJob.Steps[0] != ap.StepSucceeded {
		t.Fatalf("transfer golden job = %+v", xferJob)
	}

	awaitResp, err := c.Await(context.Background(), []string{testID1, testID2}, 0)
	if err != nil {
		t.Fatalf("Await: %v", err)
	}
	if len(awaitResp.Items) != 2 || awaitResp.Items[0].Job.Class != ap.ClassSucceeded || awaitResp.Items[1].Job.Class != ap.ClassSucceeded {
		t.Fatalf("Await items = %+v", awaitResp.Items)
	}

	items, cursor, err := c.List(context.Background(), 10, "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 1 || items[0].RequestID != testID1 || cursor != "0001" {
		t.Fatalf("List = (%+v, %q); want 1 item and cursor 0001", items, cursor)
	}
}

func TestDroppedReplyReturnsErrResponseLostAndWireErrorsPropagate(t *testing.T) {
	_, sock := shortSocketDir(t, 0o700)
	var mode atomic.Int32
	startFakeExecutor(t, sock, func(conn net.Conn) {
		_, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			return
		}
		switch mode.Load() {
		case 0:
			// Close immediately after reading full request -> EOF -> ErrResponseLost.
			return
		case 1:
			// Partial frame without trailing newline -> ErrResponseLost.
			_, _ = io.WriteString(conn, `{"proto_version":1`)
			return
		case 2:
			// Wire refusal (executor_full).
			b, _ := json.Marshal(executorwire.Response{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindSubmit,
				OK:           false,
				Error:        &executorwire.WireError{Code: "executor_full", Message: "executor capacity reached"},
			})
			_, _ = conn.Write(append(b, '\n'))
		}
	})

	c := &Client{SocketPath: sock}

	mode.Store(0)
	if _, err := c.Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrResponseLost) || !errors.Is(err, executorwire.ErrResponseLost) {
		t.Fatalf("dropped reply err = %v; want ErrResponseLost / executorwire.ErrResponseLost", err)
	}

	mode.Store(1)
	if _, err := c.Submit(context.Background(), sampleSubmit(t, testID1)); !errors.Is(err, ErrResponseLost) {
		t.Fatalf("truncated reply err = %v; want ErrResponseLost", err)
	}

	mode.Store(2)
	_, err := c.Submit(context.Background(), sampleSubmit(t, testID1))
	var wireErr *executorwire.WireError
	if !errors.As(err, &wireErr) || wireErr.Code != "executor_full" {
		t.Fatalf("wire refusal err = %v; want WireError{executor_full}", err)
	}
	if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrResponseLost) {
		t.Fatalf("wire refusal should not match transport sentinels: %v", err)
	}
}
