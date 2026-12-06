//go:build linux

// faultexec is the executor process for TestExecutorFaultCuts, built with
// -tags=sshgate_faults. It mirrors cmd/sshgate-executor and adds the command
// workers that production does not start yet, with a fake SSH that logs each
// Start. Once every job has a settled report or an outcome it stops itself,
// as an owner stop, and exits 0.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/karthikeyan5/sshgate/src/executor"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	root, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	root = filepath.Join(root, "sshgate")
	local, err := executor.OpenLocal(os.Getenv("XDG_RUNTIME_DIR"), root)
	if err != nil {
		return err
	}
	defer local.Close()
	store, err := local.OpenJobStore()
	if err != nil {
		return err
	}
	defer store.Close()
	servers, err := registry.New(filepath.Join(root, "servers.json"))
	if err != nil {
		return err
	}
	signer := &sign.ApprovalClient{SocketPath: os.Getenv("SSHGATE_SIGNER_SOCK")}
	service, err := executor.NewService(executor.Config{Store: store, Servers: servers, Signer: signer})
	if err != nil {
		return err
	}
	if err := service.StartCommandJobs(signer, dispatchLog(os.Getenv("EXECUTOR_FAULT_DISPATCH_LOG"))); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go stopWhenSettled(ctx, store, cancel)
	return service.Serve(ctx, local)
}

// stopWhenSettled reads through the store's own lock and never writes.
func stopWhenSettled(ctx context.Context, store *executor.JobStore, stop context.CancelFunc) {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if settled(store) {
			stop()
			return
		}
	}
}

func settled(store *executor.JobStore) bool {
	files, err := store.List()
	if err != nil || len(files) == 0 {
		return false
	}
	for _, file := range files {
		job, err := store.LoadFacts(file.RequestID)
		if err != nil || job.ReportResult == nil && job.Outcome == nil {
			return false
		}
	}
	return true
}

// Dispatch is one logged Start: the command and its signed timestamp.
type Dispatch struct {
	Command string `json:"command"`
	TS      int64  `json:"ts"`
}

// dispatchLog is the fake SSH. After the pre-Start guard it appends the
// dispatch, synced, before writing any output.
type dispatchLog string

func (path dispatchLog) RunPhasedTo(_ context.Context, _, _ string, _ int, wire string, _ io.Reader, guard func() error, stdout, _ io.Writer) (int, error) {
	if err := guard(); err != nil {
		return -1, &gatessh.PhasedError{Class: "guard_refused"}
	}
	entry := Dispatch{Command: wire}
	if _, payload, err := sigwire.DecodeSigned(wire); err == nil {
		entry = Dispatch{Command: payload.Cmd, TS: payload.TS}
	}
	line, _ := json.Marshal(entry)
	file, err := os.OpenFile(string(path), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err == nil {
		_, err = file.Write(append(line, '\n'))
		if err == nil {
			err = file.Sync()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		// An unlogged Start would make every dispatch count wrong.
		fmt.Fprintln(os.Stderr, "faultexec: dispatch log:", err)
		os.Exit(2)
	}
	io.WriteString(stdout, "ok\n")
	return 0, nil
}
