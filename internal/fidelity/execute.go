package fidelity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ExecutionProvenance records whether a fidelity row ran through the candidate
// gate bytes or a separately identified source-derived executable.
type ExecutionProvenance struct {
	Mode       string `json:"mode"` // "candidate" or "source"
	Executable string `json:"executable"`
	SHA256     string `json:"sha256,omitempty"`
	Route      string `json:"route"` // "ordinary", "daemon", "direct-confinement"
	ABI        string `json:"abi"`   // "native" or "abi1"
	Privilege  string `json:"privilege"`
	IsCandByte bool   `json:"is_candidate_bytes"`
}

// RunBounded runs cmd with an isolated process group and kills the whole group
// if timeout expires so no orphaned child outlives a row.
func RunBounded(ctx context.Context, cmd *exec.Cmd, timeout time.Duration) (ChannelResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return ChannelResult{Exit: -1}, fmt.Errorf("start %s: %w", cmd.Path, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-runCtx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-done
		return ChannelResult{
			Exit:   -1,
			Stdout: stdout.String(),
			Stderr: stderr.String(),
		}, fmt.Errorf("bounded execution timed out after %s: %w", timeout, runCtx.Err())
	}
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return ChannelResult{Exit: -1, Stdout: stdout.String(), Stderr: stderr.String()}, waitErr
		}
	}
	return ChannelResult{
		Exit:   exitCode,
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}, nil
}

// RunBoundedFollow starts a following command (e.g. `tail -f`), waits until
// witness appears in stdout (while producer triggers), then cleanly terminates
// the process group and confirms bounded teardown. Timeout before the witness
// appears is an explicit failure.
func RunBoundedFollow(ctx context.Context, cmd *exec.Cmd, witness string, onStarted func() error, witnessTimeout time.Duration) (ChannelResult, error) {
	return RunBoundedFollowAfterReady(ctx, cmd, "", witness, onStarted, witnessTimeout)
}

// RunBoundedFollowAfterReady starts a following command, optionally waits until
// readySentinel appears in stdout (proving the follower is actively reading and
// flushing output), invokes onReady to append live data, waits for witness in
// stdout, and then cleanly terminates the process group.
func RunBoundedFollowAfterReady(ctx context.Context, cmd *exec.Cmd, readySentinel, witness string, onReady func() error, witnessTimeout time.Duration) (ChannelResult, error) {
	if witnessTimeout <= 0 {
		witnessTimeout = 10 * time.Second
	}
	pr, pw := io.Pipe()
	var (
		mu     sync.Mutex
		stdout bytes.Buffer
		stderr bytes.Buffer
	)
	cmd.Stdout = pw
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return ChannelResult{Exit: -1}, fmt.Errorf("start follow %s: %w", cmd.Path, err)
	}
	waitDone := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		pw.Close()
		waitDone <- err
	}()

	readyCh := make(chan bool, 1)
	found := make(chan bool, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		readySignaled := readySentinel == ""
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				mu.Lock()
				stdout.Write(buf[:n])
				cur := stdout.String()
				mu.Unlock()
				if !readySignaled && strings.Contains(cur, readySentinel) {
					readySignaled = true
					select {
					case readyCh <- true:
					default:
					}
				}
				if strings.Contains(cur, witness) {
					select {
					case found <- true:
					default:
					}
				}
			}
			if err != nil {
				if !readySignaled {
					select {
					case readyCh <- false:
					default:
					}
				}
				select {
				case found <- false:
				default:
				}
				return
			}
		}
	}()

	stopGroup := func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		killTimer := time.NewTimer(2 * time.Second)
		defer killTimer.Stop()
		select {
		case <-waitDone:
		case <-killTimer.C:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-waitDone
		}
		pr.Close()
		<-readDone
	}

	if readySentinel != "" {
		rt := time.NewTimer(witnessTimeout)
		gotReady := false
		select {
		case ok := <-readyCh:
			gotReady = ok
		case <-rt.C:
			gotReady = false
		case <-ctx.Done():
			gotReady = false
		}
		rt.Stop()
		if !gotReady {
			stopGroup()
			mu.Lock()
			outStr := stdout.String()
			mu.Unlock()
			return ChannelResult{Exit: -1, Stdout: outStr, Stderr: stderr.String()}, fmt.Errorf("following read timed out before ready sentinel %q appeared (stdout=%q stderr=%q)", readySentinel, truncate(outStr, 200), truncate(stderr.String(), 200))
		}
	}

	if onReady != nil {
		if err := onReady(); err != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-waitDone
			pr.Close()
			<-readDone
			mu.Lock()
			outStr := stdout.String()
			mu.Unlock()
			return ChannelResult{Exit: -1, Stdout: outStr, Stderr: stderr.String()}, fmt.Errorf("follow producer: %w", err)
		}
	}

	timer := time.NewTimer(witnessTimeout)
	defer timer.Stop()
	gotWitness := false
	select {
	case ok := <-found:
		gotWitness = ok
	case <-timer.C:
		gotWitness = false
	case <-ctx.Done():
		gotWitness = false
	}

	stopGroup()
	mu.Lock()
	outStr := stdout.String()
	mu.Unlock()

	if !gotWitness {
		return ChannelResult{Exit: -1, Stdout: outStr, Stderr: stderr.String()}, fmt.Errorf("following read timed out before witness %q appeared (stdout=%q stderr=%q)", witness, truncate(outStr, 200), truncate(stderr.String(), 200))
	}
	return ChannelResult{
		Exit:   0, // normalized clean bounded cancellation after witness observed
		Stdout: outStr,
		Stderr: stderr.String(),
	}, nil
}
