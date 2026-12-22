package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/keyset"
)

// keysetGatePub is a gate.pub holding a key set of two sign keys.
func keysetGatePub(t *testing.T) []byte {
	t.Helper()
	set := &keyset.Keyset{Seq: 3}
	for range 2 {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := keyset.NewKey(keyset.RoleSign, pub)
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, key)
	}
	document, err := set.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// A host whose gate.pub is a key set is an ordinary Tier-2 host to repair,
// tier detection and transfer-key rotation; a corrupt one is unsafe to all.
func TestKeysetGatePubIsARecognizedTier2Key(t *testing.T) {
	document := keysetGatePub(t)
	corrupt := bytes.Replace(document, []byte(`"seq":3`), []byte(`"seq":0`), 1)
	if bytes.Equal(corrupt, document) {
		t.Fatalf("no seq to corrupt in %s", document)
	}
	pin := []byte("profile=ro-v1\nnet=deny\n")
	unchanged := func(t *testing.T, host *localShellHost, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(host.homeDir, ".sshgate-gate", "gate.pub"))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("gate.pub = %q, %v; want it unchanged", got, err)
		}
		if host.lockExists() {
			t.Fatal("the provision lock was left behind")
		}
	}

	t.Run("repair", func(t *testing.T) {
		resetProvisionHooks(t)
		spec := defaultFakeGateSpec(t)
		cfg, pub, _ := provisionMaterialsWithGate(t, spec)
		cfg.GateBinaryPath, cfg.GatePubPath = "/absent/gate", "/absent/gate.pub"
		for name, gatePub := range map[string][]byte{"key set": document, "corrupt key set": corrupt} {
			t.Run(name, func(t *testing.T) {
				alias := strings.ReplaceAll(name, " ", "-")
				host := newLocalShellHost(t, pub, "SHA256:"+alias)
				host.writeAuthKeys(append(plainPastedLine(t, pub), canonicalAuthKeysLine(t, pub)...))
				host.seedGate(spec, gatePub, pin)
				host.install()
				// read_only disagrees with the host: a readable gate.pub is Tier-2.
				out, err := Provision(context.Background(), cfg, ProvisionInput{Alias: alias, Host: "h.example.com", User: "u", ReadOnly: true})
				unchanged(t, host, gatePub)
				if name == "key set" {
					if err != nil || !out.PreservationRepair || out.ReadOnlyMode || out.TierNote == "" {
						t.Fatalf("MUTATION-EFFECT keyset-gate-pub-unsafe-repair\nProvision = %+v, %v; want a Tier-2 preservation repair", out, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "gate.pub") {
					t.Fatalf("Provision = %+v, %v; want a gate.pub refusal", out, err)
				}
			})
		}
	})

	t.Run("xfer-rotate", func(t *testing.T) {
		resetProvisionHooks(t)
		spec := defaultFakeGateSpec(t)
		for name, gatePub := range map[string][]byte{"key set": document, "corrupt key set": corrupt} {
			t.Run(name, func(t *testing.T) {
				cfg, pub, _ := provisionMaterialsWithGate(t, spec)
				seedServer(t, cfg, "prod", "SHA256:rotkeyset", false)
				host := newLocalShellHost(t, pub, "SHA256:rotkeyset")
				host.writeAuthKeys(plainPastedLine(t, pub))
				host.seedGate(spec, gatePub, pin)
				host.install()
				_, err := RotateXferKeys(context.Background(), cfg, RotateInput{Alias: "prod"})
				unchanged(t, host, gatePub)
				if name == "key set" {
					if err != nil {
						t.Fatalf("MUTATION-EFFECT keyset-gate-pub-unsafe-rotate\nRotateXferKeys: %v", err)
					}
				} else if err == nil {
					t.Fatal("RotateXferKeys accepted a corrupt key set")
				}
			})
		}
	})
}
