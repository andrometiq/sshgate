//go:build linux

package confine

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const jailTestToolsDirEnv = "SSHGATE_JAIL_TEST_TOOLS_DIR"

type cachedToolEntry struct {
	once sync.Once
	path string
	err  error
}

var (
	jailToolCacheMu   sync.Mutex
	jailToolCacheRoot string
	jailToolCache     = map[string]*cachedToolEntry{}
)

func cleanupCachedJailTools() {
	jailToolCacheMu.Lock()
	root := jailToolCacheRoot
	jailToolCacheRoot = ""
	jailToolCache = map[string]*cachedToolEntry{}
	jailToolCacheMu.Unlock()
	if root != "" {
		_ = os.RemoveAll(root)
	}
}

func cachedJailTool(name string, build func(dst string) error) (string, error) {
	if prebuilt := os.Getenv(jailTestToolsDirEnv); prebuilt != "" {
		candidate := filepath.Join(prebuilt, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, nil
		}
	}
	jailToolCacheMu.Lock()
	if jailToolCacheRoot == "" {
		dir, err := os.MkdirTemp("", "sshgate-confine-tools-")
		if err != nil {
			jailToolCacheMu.Unlock()
			return "", err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			_ = os.RemoveAll(dir)
			jailToolCacheMu.Unlock()
			return "", err
		}
		jailToolCacheRoot = dir
	}
	entry, ok := jailToolCache[name]
	if !ok {
		entry = &cachedToolEntry{}
		jailToolCache[name] = entry
	}
	root := jailToolCacheRoot
	jailToolCacheMu.Unlock()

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

func copyJailToolFile(src, dst string) error {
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

func installCachedJailTool(t *testing.T, name, dst string, build func(dst string) error) {
	t.Helper()
	src, err := cachedJailTool(name, build)
	if err != nil {
		t.Fatalf("SETUP: build %s: %v", name, err)
	}
	if err := copyJailToolFile(src, dst); err != nil {
		t.Fatalf("SETUP: install %s -> %s: %v", name, dst, err)
	}
}

func formatBuildErr(what string, out []byte, err error) error {
	return fmt.Errorf("%s: %w\n%s", what, err, out)
}
