package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

type forwarderFunc func() error

func (f forwarderFunc) RequestApproval(context.Context, string, any) (signerkit.HostedApprovalResponse, error) {
	return signerkit.HostedApprovalResponse{RetryAfter: "7"}, f()
}

// A refused key must not look like a signer that restarts, and must not fill
// the log either: the MCP asks again and again.
func TestRefusedKeyLogLine(t *testing.T) {
	const line = "signer: the hosted signer refused this machine's key (401): put the new one in "

	t.Run("wired", func(t *testing.T) {
		dir := t.TempDir()
		keyFile := filepath.Join(dir, "hosted-api.key")
		if err := os.WriteFile(keyFile, []byte("retired-token\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := tomlConfig{}
		cfg.Backend.Hosted = hostedConfig{BaseURL: "https://signer.example", APIKeyFile: keyFile, ClientID: "laptop"}
		bk, err := buildHostedBackend(cfg.Backend.Hosted)
		if err != nil {
			t.Fatal(err)
		}
		status := http.StatusServiceUnavailable
		bk.(*signerkit.HostedServerBackend).HTTPClient = &http.Client{Transport: hostedWiringTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"unauthorized"}`))}, nil
		})}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		audit, err := signerkit.OpenAuditLog(filepath.Join(dir, "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer audit.Close()
		svc, err := signerkit.New(signerkit.Config{Signer: key, Backend: bk, Audit: audit})
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()
		if _, err := attachApprovals(svc, bk, cfg, audit, nil, nil); err != nil {
			t.Fatal(err)
		}
		ask := func() string {
			t.Helper()
			logged, restore := captureStderr(t)
			for range 3 {
				conn := &wiringConnection{input: bytes.NewReader([]byte("{\"approval_proto\":1,\"kind\":\"approval_list_v2\",\"limit\":50}\n"))}
				if err := svc.HandleSignRequestWithPeer(context.Background(), conn, &signerkit.PeerCredentials{UID: 17}); err != nil {
					t.Error(err)
				}
				if strings.Contains(conn.output.String(), `"ok":true`) {
					t.Errorf("answer: %s", conn.output.String())
				}
			}
			restore()
			return logged.String()
		}
		if got := ask(); strings.Contains(got, "refused this machine's key") {
			t.Errorf("a signer that is away reads as a refused key:\n%s", got)
		}
		status = http.StatusUnauthorized
		if got := ask(); strings.Count(got, line+keyFile+", restart.\n") != 1 || strings.Contains(got, "retired-token") {
			t.Errorf("log after three refused calls:\n%s", got)
		}
	})

	t.Run("once a minute", func(t *testing.T) {
		clock := elapsedtest.NewFake(time.Unix(1_800_000_000, 0))
		var answer error
		forwarder := &refusedKeyLogger{ApprovalForwarder: forwarderFunc(func() error { return answer }), keyFile: "/etc/hosted.key", clock: clock}
		lines := func(calls int) int {
			t.Helper()
			logged, restore := captureStderr(t)
			var callers sync.WaitGroup
			for range calls {
				callers.Go(func() {
					// The caller gets the answer as it is.
					if response, err := forwarder.RequestApproval(context.Background(), "", nil); err != answer || response.RetryAfter != "7" {
						t.Errorf("answer: %+v, %v", response, err)
					}
				})
			}
			callers.Wait()
			restore()
			return strings.Count(logged.String(), line+"/etc/hosted.key, restart.\n")
		}
		for _, other := range []error{nil, aw.ErrTransport, aw.ErrSignerIncompatible, errors.New("other")} {
			answer = other
			if got := lines(1); got != 0 {
				t.Errorf("%v: %d lines", other, got)
			}
		}
		answer = aw.ErrCredentialRefused
		if got := lines(20); got != 1 {
			t.Logf("the first refusals: %d lines", got)
			t.Fatal("MUTATION-EFFECT refused-key-log")
		}
		clock.StepWall(24 * time.Hour)
		clock.Advance(time.Minute - time.Second)
		if got := lines(1); got != 0 {
			t.Errorf("after 59 seconds: %d lines", got)
		}
		clock.Advance(time.Second)
		if got := lines(20); got != 1 {
			t.Errorf("after a minute: %d lines", got)
		}
	})
}
