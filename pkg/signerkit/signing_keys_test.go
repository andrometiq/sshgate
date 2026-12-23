package signerkit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

var signingKeysPeer = PeerCredentials{UID: 1000}

// signingKeysService is a daemon that was started on d as it is now. Its
// lifecycle engine never comes up, unless configure makes it a forwarder.
func signingKeysService(t *testing.T, d keyDirectory, configure func(*ApprovalRuntimeConfig)) (*Service, string) {
	t.Helper()
	config := runtimeConfig(t, &runtimeStore{reopen: func() error { return errors.New("reload failed") }})
	if configure != nil {
		configure(&config)
	}
	runtime, err := NewApprovalRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runtime.Close() })
	service, auditPath := hostedService(t, runtime, NewMockBackend())
	service.daemon.Signer, service.daemon.signingKeyPath = d.start(), d.key()
	return service, auditPath
}

// forwardTo makes the daemon a forwarder to handler.
func forwardTo(handler http.HandlerFunc) func(*ApprovalRuntimeConfig) {
	return func(c *ApprovalRuntimeConfig) { *c = ApprovalRuntimeConfig{Forwarder: approvalBackend(handler)} }
}

func askSigningKeys(t *testing.T, service *Service, peer *PeerCredentials) []byte {
	t.Helper()
	return hostedFrame(t, service, peer, bytes.TrimSpace(approvalFixture(t, "local/request-signing-keys.json")))
}

func requireSigningKeys(t *testing.T, service *Service, want SigningKeys) {
	t.Helper()
	frame := askSigningKeys(t, service, &signingKeysPeer)
	if got := approvalResponse(t, aw.KindSigningKeys, frame, ""); *got.SigningKeys != want {
		t.Fatalf("MUTATION-EFFECT signing-keys-wrong\nsigning keys %+v, want %+v", *got.SigningKeys, want)
	}
}

func keyText(key ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(key) }

func TestSigningKeysLocalAndForwarded(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew)
	want := SigningKeys{Active: keyText(keys['A']), Other: keyText(keys['B']), OtherSlot: "next", OtherPrivate: true}
	local, auditPath := signingKeysService(t, d, nil)
	requireSigningKeys(t, local, want)
	if rows := approvalAuditRows(t, local, auditPath); len(rows) != 0 {
		t.Errorf("an answer left audit rows: %+v", rows)
	}

	// A signer that signs nothing now still answers.
	if err := local.Lock("incident", Operator{ID: "op"}); err != nil {
		t.Fatal(err)
	}
	requireSigningKeys(t, local, want)
	d.rotate(rotUseNext)
	requireSigningKeys(t, local, SigningKeys{Active: want.Active, Restart: true})

	// The forwarder has a key of its own and must name the server's.
	own, _ := newRotation(t)
	calls := 0
	forwarder, _ := signingKeysService(t, own, forwardTo(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.URL.String() != "https://signer.example/v2/approvals/signing-keys?requester_sub=local-uid%3A1000" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("request %s %s, headers %v", r.Method, r.URL, r.Header)
		}
		status, body, err := aw.MarshalHostedResponse(aw.KindSigningKeys, aw.Response{ApprovalProto: 1, OK: true, SigningKeys: &want})
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	requireSigningKeys(t, forwarder, want)
	if calls != 1 {
		t.Errorf("%d calls of the server", calls)
	}
}

// TestSigningKeysHoldNoPrivateByte asks in every state of the key files,
// damaged ones too, and searches the answers and the audit log.
func TestSigningKeysHoldNoPrivateByte(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		actions []RotateKeyAction
		damage  func(keyDirectory)
	}{
		"one key":         {nil, nil},
		"next":            {[]RotateKeyAction{rotNew}, nil},
		"old":             {[]RotateKeyAction{rotNew, rotUseNext}, nil},
		"destroyed":       {[]RotateKeyAction{rotNew, rotUseNext, rotDestroyOld}, nil},
		"private as .pub": {[]RotateKeyAction{rotNew}, func(d keyDirectory) { d.put("gate.key.next.pub", d.load("gate.key.next"), 0o644) }},
		"private as .pub, no private": {[]RotateKeyAction{rotNew, rotUseNext, rotDestroyOld}, func(d keyDirectory) {
			d.put("gate.key.old.pub", d.load("gate.key"), 0o644)
		}},
		"open mode":     {[]RotateKeyAction{rotNew}, func(d keyDirectory) { d.put("gate.key.next", d.load("gate.key.next"), 0o644) }},
		"active opened": {[]RotateKeyAction{rotNew}, func(d keyDirectory) { d.put("gate.key", d.load("gate.key"), 0o644) }},
		"active cut":    {[]RotateKeyAction{rotNew}, func(d keyDirectory) { d.put("gate.key", d.load("gate.key")[:40], 0o600) }},
		"switched":      {[]RotateKeyAction{rotNew}, func(d keyDirectory) { d.rotate(rotUseNext) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, keys := newRotation(t, tc.actions...)
			service, auditPath := signingKeysService(t, d, nil)
			secrets := []string{d.path}
			for _, file := range []string{"gate.key", "gate.key.next", "gate.key.old"} {
				raw, err := os.ReadFile(d.name(file))
				if errors.Is(err, os.ErrNotExist) {
					continue
				} else if err != nil || len(raw) != ed25519.PrivateKeySize {
					t.Fatalf("%s: %d bytes, %v", file, len(raw), err)
				}
				// Every run of 8 bytes of the seed, which is the private half.
				for i := 0; i+8 <= ed25519.SeedSize; i++ {
					secrets = append(secrets, string(raw[i:i+8]), hex.EncodeToString(raw[i:i+8]))
					if i%3 == 0 {
						secrets = append(secrets, base64.RawStdEncoding.EncodeToString(raw[i:i+6]), base64.RawURLEncoding.EncodeToString(raw[i:i+6]))
					}
				}
			}
			if tc.damage != nil {
				tc.damage(d)
			}
			frames := [][]byte{askSigningKeys(t, service, &signingKeysPeer), askSigningKeys(t, service, nil)}
			answer := approvalResponse(t, aw.KindSigningKeys, frames[0], "").SigningKeys
			for _, named := range []string{answer.Active, answer.Other} {
				if named != "" && !slices.Contains([]string{keyText(keys['A']), keyText(keys['B'])}, named) {
					t.Errorf("the answer names %q, which is no public key of this signer", named)
				}
			}
			service.daemon.signingKeyPath = "" // rotation off
			off := askSigningKeys(t, service, &signingKeysPeer)
			approvalResponse(t, aw.KindSigningKeys, off, ap.CodeInvalidRequest)
			if rows := approvalAuditRows(t, service, auditPath); len(rows) != 2 {
				t.Errorf("audit rows %+v, want the two refusals", rows)
			}
			audit, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range append(frames, off, audit) {
				if i := slices.IndexFunc(secrets, func(s string) bool { return bytes.Contains(text, []byte(s)) }); i >= 0 {
					t.Errorf("secret %d of %d in %s", i, len(secrets), text)
				}
			}
		})
	}
}

func (d keyDirectory) load(name string) []byte {
	d.t.Helper()
	data, err := os.ReadFile(d.name(name))
	if err != nil {
		d.t.Fatal(err)
	}
	return data
}

func TestSigningKeysNeedsAllowedUID(t *testing.T) {
	t.Parallel()
	d, _ := newRotation(t, rotNew)
	calls := 0
	forward := forwardTo(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(http.StatusTeapot) })
	for name, configure := range map[string]func(*ApprovalRuntimeConfig){
		"local":     func(c *ApprovalRuntimeConfig) { c.AllowedUIDs = []uint32{signingKeysPeer.UID} },
		"forwarder": func(c *ApprovalRuntimeConfig) { forward(c); c.AllowedUIDs = []uint32{signingKeysPeer.UID} },
	} {
		service, auditPath := signingKeysService(t, d, configure)
		for _, refused := range []struct {
			peer *PeerCredentials
			code ap.Code
		}{{&PeerCredentials{UID: signingKeysPeer.UID + 1}, ap.CodeNotFound}, {nil, ap.CodeInvalidRequest}} {
			frame := askSigningKeys(t, service, refused.peer)
			approvalResponse(t, aw.KindSigningKeys, frame, refused.code)
			if bytes.Contains(frame, []byte("signing_keys")) {
				t.Errorf("%s: refusal %s", name, frame)
			}
		}
		rows := approvalAuditRows(t, service, auditPath)
		if calls != 0 || len(rows) != 2 || rows[0].Approval == nil || rows[0].Approval.Kind != aw.KindSigningKeys || rows[0].Approval.Principal != "local-uid:1001" || rows[0].Approval.Transition != "refused{not_found}" {
			t.Errorf("%s: %d server calls, audit %+v", name, calls, rows)
		}
		if name == "local" {
			approvalResponse(t, aw.KindSigningKeys, askSigningKeys(t, service, &signingKeysPeer), "")
		}
	}
}

// TestSigningKeysOldHostedServer: the not_found of a server without the route
// must not reach the CLI as not_found, which means "this account may not ask".
func TestSigningKeysOldHostedServer(t *testing.T) {
	t.Parallel()
	d, _ := newRotation(t)
	for body, want := range map[string]ap.Code{
		string(approvalFixture(t, "hosted/response-not-found.json")): ap.CodeSignerIncompatible, // v0.3 and early v0.4
		`{"error":"not found"}`: ap.CodeSignerIncompatible, // no /v2/approvals at all
	} {
		service, _ := signingKeysService(t, d, forwardTo(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, strings.TrimSpace(body))
		}))
		approvalResponse(t, aw.KindSigningKeys, askSigningKeys(t, service, &signingKeysPeer), want)
	}
}

func TestSigningKeysWithoutEngine(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t)
	service, _ := signingKeysService(t, d, nil)
	list := bytes.TrimSpace(approvalFixture(t, "local/request-list-first.json"))
	approvalResponse(t, aw.KindList, hostedFrame(t, service, &signingKeysPeer, list), ap.CodeLifecycleUnavailable)
	requireSigningKeys(t, service, SigningKeys{Active: keyText(keys['A'])})
}
