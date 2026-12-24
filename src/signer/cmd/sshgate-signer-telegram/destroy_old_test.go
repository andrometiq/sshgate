package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The daemon runs, a client reports, and the old key is destroyed beside it.
func TestDestroyOldWhileDaemonRuns(t *testing.T) {
	configPath, sockPath, keyPath := rotateKeyTree(t)
	for _, action := range []string{"new", "use-next"} {
		if code, _, stderr := runForOutput(t, "--config", configPath, "--rotate-key="+action); code != 0 {
			t.Fatalf("%s: exit %d\n%s", action, code, stderr)
		}
	}
	at := time.Now().Add(-time.Hour)
	if err := os.Chtimes(keyPath+".old.pub", at, at); err != nil {
		t.Fatal(err)
	}
	destroy := func(want int, texts ...string) {
		t.Helper()
		code, stdout, stderr := runForOutput(t, "--config", configPath, "--rotate-key=destroy-old")
		if _, err := os.Lstat(keyPath + ".old"); code != want || (err == nil) != (want != 0) {
			t.Fatalf("exit %d, want %d; the old key: %v\n%s%s", code, want, err, stdout, stderr)
		}
		for _, text := range texts {
			if !strings.Contains(stdout, text) {
				t.Errorf("no %q in:\n%s", text, stdout)
			}
		}
	}
	destroy(1, "Nothing was checked: the signer has no server list")

	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	list := fmt.Sprintf(`{"version":1,"on":false,"last":{"plan_hash":"","by":"telegram:1","at":"2026-01-02T03:04:05Z"},"servers":[{"name":"web-1","account":"deploy","read_only":false,`+
		`"host":"web-1.example.net","port":22,"fingerprints":[%q],"enrolled_by":"telegram:1","enrolled_at":"2026-01-02T03:04:05Z"}]}`, fingerprint)
	if err := os.WriteFile(filepath.Join(filepath.Dir(keyPath), "server-list.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	destroy(1, "web-1 (deploy@web-1.example.net:22): never reported\n")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runContext(ctx, []string{"--config", configPath}) }()
	stop := func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("the daemon ended with %d", code)
		}
	}
	waitForFile(t, sockPath)
	client := &sign.ApprovalClient{SocketPath: sockPath}
	stored, err := client.ServerReport(t.Context(), []aw.ServerReport{{Account: "deploy", Fingerprint: fingerprint, KeyIDs: []string{sigwire.KeyID(readKeyFiles(t, keyPath).Active)}}})
	if err != nil || len(stored) != 1 || !stored[0] {
		stop()
		t.Fatalf("stored %v, %v", stored, err)
	}
	// Not runForOutput: it replaces os.Stderr, which the daemon is using.
	code := run([]string{"--config", configPath, "--rotate-key=destroy-old"})
	stop()
	if _, err := os.Lstat(keyPath + ".old"); code != 0 || err == nil {
		t.Fatalf("beside the daemon: exit %d, the old key: %v", code, err)
	}
}

func TestDestroyOldForce(t *testing.T) {
	configPath, _, keyPath := rotateKeyTree(t)
	for _, flags := range [][]string{{"--rotate-key=new"}, {"--init"}, nil} {
		code, _, stderr := runForOutput(t, append([]string{"--config", configPath, "--force"}, flags...)...)
		if code != 1 || !strings.Contains(stderr, "--force goes only with --rotate-key=destroy-old") {
			t.Errorf("%v: exit %d, %s", flags, code, stderr)
		}
	}
	if files := readKeyFiles(t, keyPath); files.Other != nil {
		t.Fatalf("a refused flag made a key: %+v", files)
	}
	for _, action := range []string{"new", "use-next"} {
		if code, _, stderr := runForOutput(t, "--config", configPath, "--rotate-key="+action); code != 0 {
			t.Fatalf("%s: exit %d\n%s", action, code, stderr)
		}
	}
	code, stdout, stderr := runForOutput(t, "--config", configPath, "--rotate-key=destroy-old", "--force")
	if _, err := os.Lstat(keyPath + ".old"); code != 0 || err == nil || !strings.Contains(stdout, "Going on because of --force.") {
		t.Errorf("exit %d, the old key: %v\n%s%s", code, err, stdout, stderr)
	}
}
