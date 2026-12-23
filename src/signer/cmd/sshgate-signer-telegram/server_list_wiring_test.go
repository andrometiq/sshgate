package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// A daemon that forwards to a hosted signer keeps no list: two lists could
// contradict each other.
func TestForwarderKeepsNoList(t *testing.T) {
	var cfg tomlConfig
	cfg.Paths.Key = filepath.Join(t.TempDir(), "signing.key")
	cfg.Backend.Type = "hosted"
	if loadServerList(cfg, nil) != nil {
		t.Fatal("the forwarder has a list")
	}
	cfg.Backend.Type = "telegram"
	if loadServerList(cfg, nil) == nil {
		t.Fatal("the local signer has no list")
	}
}

// The engine that serves Telegram asks the list beside the signing key.
func TestLocalSignerUsesServerList(t *testing.T) {
	dir := t.TempDir()
	cfg := stubApprovalConfig("")
	cfg.Paths.Key = filepath.Join(dir, "signing.key")
	if err := os.WriteFile(filepath.Join(dir, "server-list.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub, audit := stubApprovalService(t)
	stub.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range []*signerkit.ServerList{nil, loadServerList(cfg, nil)} {
		svc, err := signerkit.New(signerkit.Config{Signer: key, Backend: signerkit.StubBackend{}, Audit: audit, ServerList: list})
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := attachLocal(svc, audit, filepath.Join(t.TempDir(), "approvals"))
		if err != nil {
			t.Fatal(err)
		}
		engine, err := runtime.Current()
		if err != nil {
			t.Fatal(err)
		}
		_, err = engine.ServerList()
		var refusal *ap.Refusal
		if list == nil && !errors.Is(err, lifecycle.ErrNoServerList) || list != nil && (!errors.As(err, &refusal) || refusal.Name != ap.RefusalListUnusable) {
			t.Fatalf("list %v: %v", list != nil, err)
		}
		svc.Close()
		runtime.Close()
	}
}
