//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/karthikeyan5/sshgate/src/executor"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

const sshTimeout = 30 * time.Second

func run(ctx context.Context) error {
	root, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	root = filepath.Join(root, "sshgate")
	keyPath := filepath.Join(root, "ssh", "sshgate_ed25519")
	khPath := filepath.Join(root, "known_hosts")
	if err := requireFileIfExists(keyPath, 0o600); err != nil {
		return fmt.Errorf("executor: ssh key: %w", err)
	}
	if err := requireFileIfExists(khPath, 0o600); err != nil {
		return fmt.Errorf("executor: known_hosts: %w", err)
	}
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
	gatePath := os.Getenv("SSHGATE_GATE_BIN")
	if gatePath == "" {
		gatePath = filepath.Join(root, "bin", "sshgate-gate-linux-amd64")
	}
	socket := os.Getenv("SSHGATE_SIGNER_SOCK")
	if socket == "" {
		socket = "/run/sshgatesigner/sock"
	}
	signer := &sign.ApprovalClient{SocketPath: socket}
	sshClient := &gatessh.Client{KeyPath: keyPath, KnownHostsPath: khPath, Timeout: sshTimeout, Lease: signer.ReadLease}
	service, err := executor.NewService(executor.Config{Store: store, Servers: servers, StagedGatePath: gatePath, Signer: signer})
	if err != nil {
		return err
	}
	defer service.Close()
	if err := service.StartCommandJobs(signer, sshClient); err != nil {
		return err
	}
	if m, err := service.Metrics(); err == nil {
		fmt.Fprintf(os.Stderr, "executor queue metrics: %s\n", m.LogSummary())
	}
	metricsCtx, stopMetrics := context.WithCancel(ctx)
	metricsDone := make(chan struct{})
	go func() {
		defer close(metricsDone)
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-metricsCtx.Done():
				return
			case <-ticker.C:
				if m, err := service.Metrics(); err == nil {
					fmt.Fprintf(os.Stderr, "executor queue metrics: %s\n", m.LogSummary())
				}
			}
		}
	}()
	defer func() { stopMetrics(); <-metricsDone }()
	return service.Serve(ctx, local)
}

// requireFileIfExists tolerates a missing file, and otherwise requires a
// regular file with no permission bits looser than maxPerm and no special mode
// bits (matching sshgate-mcp's startup checks on ssh/sshgate_ed25519 and
// known_hosts).
func requireFileIfExists(path string, maxPerm os.FileMode) error {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("file %s is not a regular file", path)
	}
	if info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return fmt.Errorf("file %s has special mode bits (%v)", path, info.Mode())
	}
	if perm := info.Mode().Perm(); perm&^maxPerm != 0 {
		return fmt.Errorf("file %s has insecure mode %#o (must be at most %#o)", path, perm, maxPerm)
	}
	return nil
}
