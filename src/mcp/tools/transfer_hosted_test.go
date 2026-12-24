package tools_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sk "github.com/karthikeyan5/sshgate/pkg/signerkit"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// uidPeer hands each socket connection to the daemon as this process's uid
// (the hostedproxy harness's injected peer).
type uidPeer struct{ service *sk.Service }

func (p uidPeer) HandleSignRequest(ctx context.Context, conn io.ReadWriter) error {
	return p.service.HandleSignRequestWithPeer(ctx, conn, &sk.PeerCredentials{UID: uint32(os.Getuid())})
}

// hostedProxy is the local daemon with backend=hosted and its A12 proxy,
// built from public constructors as tests/hostedproxy builds it. It counts
// the HTTP requests that reach the hosted server.
func hostedProxy(t *testing.T) (*signpkg.ApprovalClient, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	hosted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	t.Cleanup(hosted.Close)
	backend := &sk.HostedServerBackend{BaseURL: hosted.URL, APIKey: "test-key", ClientID: "client", HTTPClient: hosted.Client()}
	dir, err := os.MkdirTemp("", "a13b")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	audit, err := sk.OpenAuditLog(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := sk.New(sk.Config{Signer: key, Backend: backend, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := sk.NewApprovalRuntime(sk.ApprovalRuntimeConfig{Forwarder: backend})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.AttachApprovals(runtime); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "daemon.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = (&sk.Server{Path: path, Handler: uidPeer{service}}).Listen(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; runtime.Close(); service.Close(); audit.Close() })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon socket did not become ready")
		}
	}
	return &signpkg.ApprovalClient{SocketPath: path}, &requests
}

// TestHostedProxy_RefusesTransferAndGrant (A13b c6 acceptance, E32): with
// backend=hosted the A12 proxy refuses a transfer and a standing grant
// before any HTTP call; each tool returns the typed signer_incompatible
// Denial, and the transfer opens no connection.
func TestHostedProxy_RefusesTransferAndGrant(t *testing.T) {
	t.Parallel()
	client, requests := hostedProxy(t)
	w := newXferWorld(t)
	w.runner.Approvals = client
	out, err := w.runner.Transfer(context.Background(), xferRequest())
	if err == nil || !strings.Contains(err.Error(), "the signer refused this transfer request (invalid_request)") ||
		verdictOf(out.Denial) != tools.VerdictSignerIncompatible || out.RequestID == "" || len(out.ExecutedOrdinals) != 0 {
		t.Fatalf("transfer: err = %v, out %+v", err, out.AdminExecution)
	}
	if n := w.src.conns.Load() + w.dst.conns.Load(); n != 0 {
		t.Errorf("%d connections; want none", n)
	}
	grant, err := w.runner.RequestGrant(context.Background(), tools.RequestGrantInput{Alias: "src", Scope: "all", DurationHours: 1, Reason: "r"})
	if err == nil || !strings.Contains(err.Error(), "the signer refused this standing_grant request (invalid_request)") ||
		verdictOf(grant.Denial) != tools.VerdictSignerIncompatible || grant.GrantID != "" {
		t.Fatalf("request_grant: err = %v, out %+v", err, grant)
	}
	// Each refusal says what this kind of request needs, not that the signer gave
	// no usable answer, which is the class's own text.
	f := newSyncFixture(t)
	f.runner.Approvals = client
	reveal, err := f.runner.Run(context.Background(), tools.RunInput{Alias: "h1", Command: "cat /etc/app.env", Reveal: true, Reason: "r"})
	if err == nil || !strings.Contains(err.Error(), "the signer refused this secret reveal (invalid_request)") {
		t.Errorf("run with reveal: %v", err)
	}
	for name, tc := range map[string]struct {
		denial *tools.Denial
		want   []string
	}{
		"transfer": {out.Denial, []string{"no transfer keys registered", "Nothing was transferred", "sshgate xfer-register <alias>"}},
		"grant":    {grant.Denial, []string{"a hosted signer serves none", "run_batch"}},
		"reveal":   {reveal.Denial, []string{"a hosted signer signs none", "Nothing ran", "read the secret on the server themselves"}},
	} {
		if verdictOf(tc.denial) != tools.VerdictSignerIncompatible || tc.denial.Retryable {
			t.Errorf("%s: denial %+v", name, tc.denial)
			continue
		}
		text := tc.denial.Summary + " " + strings.Join(tc.denial.HowTo, " ")
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q lacks %q", name, text, want)
			}
		}
		if strings.Contains(text, "did not answer in a form") {
			t.Errorf("%s: the denial names another cause: %q", name, text)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests reached the hosted server; want none", n)
	}
}
