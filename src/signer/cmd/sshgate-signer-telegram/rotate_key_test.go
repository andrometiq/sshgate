package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
)

// runForOutput runs the command and returns its exit code, stdout and stderr.
func runForOutput(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	original := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = original }()
	captured, restore := captureStderr(t)
	code = run(args)
	restore()
	data, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(data), captured.String()
}

func readKeyFiles(t *testing.T, keyPath string) signerkit.KeyFiles {
	t.Helper()
	files, err := signerkit.ReadKeyFiles(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func rotateKeyTree(t *testing.T) (configPath, sockPath, keyPath string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root: the signer refuses root")
	}
	configPath, sockPath = initDevTree(t)
	cfg, err := loadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	return configPath, sockPath, cfg.Paths.Key
}

func TestRotateKeyFlagWhileDaemonRuns(t *testing.T) {
	configPath, sockPath, keyPath := rotateKeyTree(t)
	before := readKeyFiles(t, keyPath)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runContext(ctx, []string{"--config", configPath}) }()
	defer func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("the daemon ended with %d", code)
		}
	}()
	waitForFile(t, sockPath)

	for _, action := range []string{"new", "use-next"} {
		// Not runForOutput: it replaces os.Stderr, which the daemon is using.
		if code := run([]string{"--config", configPath, "--rotate-key=" + action}); code != 0 {
			t.Fatalf("--rotate-key=%s beside the daemon: exit %d", action, code)
		}
	}
	after := readKeyFiles(t, keyPath)
	if after.Active.Equal(before.Active) || !after.Other.Equal(before.Active) || after.OtherSlot != "old" {
		t.Errorf("the switch left %+v", after)
	}
	select {
	case code := <-done:
		done <- code
		t.Fatalf("--rotate-key ended the daemon (exit %d)", code)
	default:
	}
}

func TestRotateKeyFlagPrintsBothKeys(t *testing.T) {
	configPath, _, keyPath := rotateKeyTree(t)
	for _, action := range []string{"new", "use-next", "use-old", "destroy-next", "destroy-old"} {
		code, stdout, stderr := runForOutput(t, "--config", configPath, "--rotate-key", action)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s", action, code, stderr)
		}
		files := readKeyFiles(t, keyPath)
		for _, want := range []string{"Signs after a restart: " + base64.StdEncoding.EncodeToString(files.Active), base64.StdEncoding.EncodeToString(files.Other)} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in:\n%s", action, want, stdout)
			}
		}
		if isSwitch := strings.HasPrefix(action, "use-"); isSwitch != strings.Contains(stdout, "sudo systemctl restart sshgate-signer-telegram\n") {
			t.Errorf("%s: restart command shown = %v in:\n%s", action, !isSwitch, stdout)
		}
	}
	code, stdout, stderr := runForOutput(t, "--config", configPath, "--rotate-key=use-next")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "--rotate-key=new first") {
		t.Errorf("a refused action: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestRotateKeyFlagRefusesHostedBackend(t *testing.T) {
	configPath, _, keyPath := rotateKeyTree(t)
	config, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	hosted := strings.Replace(string(config), `type = "stub"`, `type = "hosted"`, 1)
	if hosted == string(config) {
		t.Fatal("the dev config has no stub backend")
	}
	if err := os.WriteFile(configPath, []byte(hosted), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runForOutput(t, "--config", configPath, "--rotate-key=new")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "sshgate-signer-server on the signer server") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if files := readKeyFiles(t, keyPath); files.Other != nil {
		t.Errorf("the refused flag made a key: %+v", files)
	}
}

func TestRotateKeyFlagExcludesOtherActions(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.toml")
	code, _, stderr := runForOutput(t, "--config", configPath, "--dev", "--init", "--rotate-key=new")
	if _, err := os.Stat(configPath); code != 1 || err == nil || !strings.Contains(stderr, "mutually exclusive") {
		t.Errorf("with --init: exit %d, config error %v, stderr %q", code, err, stderr)
	}
	// Neither may fall through to serving.
	for _, value := range []string{"", "next"} {
		if code, _, stderr := runForOutput(t, "--config", configPath, "--rotate-key="+value); code != 2 || !strings.Contains(stderr, "want new, use-next") {
			t.Errorf("--rotate-key=%q: exit %d, stderr %q", value, code, stderr)
		}
	}
}

func TestRotateKeyFlagPrintsTheStateAfterAFailure(t *testing.T) {
	configPath, _, keyPath := rotateKeyTree(t)
	for _, action := range []string{"new", "use-next"} {
		if code, _, stderr := runForOutput(t, "--config", configPath, "--rotate-key="+action); code != 0 {
			t.Fatalf("%s: exit %d\n%s", action, code, stderr)
		}
	}
	// The switch is done, and the public file can't follow.
	cfg, err := loadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.Paths.PubKey); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.Paths.PubKey, 0o755); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runForOutput(t, "--config", configPath, "--rotate-key=use-next")
	signs := "after a restart " + base64.StdEncoding.EncodeToString(readKeyFiles(t, keyPath).Active) + " signs"
	if code != 1 || stdout != "" || !strings.Contains(stderr, signs) || !strings.Contains(stderr, "run the same command again") {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 1 and %q", code, stdout, stderr, signs)
	}
}
