//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const gateTestToolsDirEnv = "SSHGATE_JAIL_TEST_TOOLS_DIR"

type cachedGateToolEntry struct {
	once sync.Once
	path string
	err  error
}

var (
	gateToolCacheMu   sync.Mutex
	gateToolCacheRoot string
	gateToolCache     = map[string]*cachedGateToolEntry{}
)

func cleanupCachedGateTools() {
	gateToolCacheMu.Lock()
	root := gateToolCacheRoot
	gateToolCacheRoot = ""
	gateToolCache = map[string]*cachedGateToolEntry{}
	gateToolCacheMu.Unlock()
	if root != "" {
		_ = os.RemoveAll(root)
	}
}

func cachedGateTool(name string, build func(dst string) error) (string, error) {
	if prebuilt := os.Getenv(gateTestToolsDirEnv); prebuilt != "" {
		candidate := filepath.Join(prebuilt, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, nil
		}
	}
	gateToolCacheMu.Lock()
	if gateToolCacheRoot == "" {
		dir, err := os.MkdirTemp("", "sshgate-gate-tools-")
		if err != nil {
			gateToolCacheMu.Unlock()
			return "", err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			_ = os.RemoveAll(dir)
			gateToolCacheMu.Unlock()
			return "", err
		}
		gateToolCacheRoot = dir
	}
	entry, ok := gateToolCache[name]
	if !ok {
		entry = &cachedGateToolEntry{}
		gateToolCache[name] = entry
	}
	root := gateToolCacheRoot
	gateToolCacheMu.Unlock()

	entry.once.Do(func() {
		dst := filepath.Join(root, name)
		if err := build(dst); err != nil {
			entry.err = err
			return
		}
		if err := os.Chmod(dst, 0o755); err != nil {
			entry.err = err
			return
		}
		entry.path = dst
	})
	return entry.path, entry.err
}

func copyGateToolFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
}

func installCachedGateTool(t *testing.T, name, dst string, build func(dst string) error) {
	t.Helper()
	src, err := cachedGateTool(name, build)
	if err != nil {
		t.Fatalf("SETUP: build %s: %v", name, err)
	}
	if err := copyGateToolFile(src, dst); err != nil {
		t.Fatalf("SETUP: install %s -> %s: %v", name, dst, err)
	}
}

func formatGateBuildErr(what string, out []byte, err error) error {
	return fmt.Errorf("%s: %w\n%s", what, err, out)
}
