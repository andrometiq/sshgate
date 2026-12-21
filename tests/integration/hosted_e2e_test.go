//go:build integration

// Full-process Tier-3 hosted signer end-to-end integration test (v0.3 V3-4).
//
// Exercises the real compiled sshgate-signer-server and sshgate-signer-telegram
// (in backend=hosted mode) binaries — and builds + --version-checks sshgate-mcp
// while exercising tools.Runner directly over sshgate-signer-telegram's real
// Unix socket — plus a real HTTPS reverse proxy (with a localhost + 127.0.0.1
// SAN cert trusted via SSL_CERT_FILE) and the real Docker sshd + gate target
// provisioned with sshgate-signer-server's Ed25519 public key (distinct from
// the local daemon's dummy key). Covers all 8 Tier-3 release-readiness journeys:
//
//  1. Offline init/bootstrap + plane separation (machine bearer vs human cookie)
//  2. TOTP login + passkey enroll/list/login via virtualwebauthn over HTTPS
//  3. Approve write via passkey step-up -> real gate execution over SSH
//  4. R-L3 session TOTP lockout bypassed by passkey step-up
//  5. Deny write -> refused, target file never created
//  6. Admin 403 vote + single cancel + hosted deny-all across 2 concurrent writes
//  7. Hosted fail-closed refusals (standing grant & signed reveal)
//  8. Policy-authority bootstrap over sshgate-signer-telegram Unix socket,
//     rejecting passkey on policy vote (400), approving with TOTP, and verifying
//     the signed manifest with policy.VerifyBaseManifest.
package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/pquerna/otp/totp"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/policy"
	"github.com/karthikeyan5/sshgate/src/policywire"
)

func buildBinary(t *testing.T, outDir, name, pkg string) string {
	t.Helper()
	bin := filepath.Join(outDir, name)
	cmd := exec.Command("go", "build", "-o", bin, pkg)
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build %s (%s): %v\n%s", name, pkg, err, out)
	}
	return bin
}

func makeLocalhostTLSCert(t *testing.T, dir string) (tls.Certificate, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to add generated cert to pool")
	}
	return tlsCert, caPath, pool
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func readBootstrapSecret(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read bootstrap artifact %s: %v", path, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k == "totp_secret" && v != "" {
			return v
		}
	}
	t.Fatalf("bootstrap artifact %s missing totp_secret:\n%s", path, data)
	return ""
}

type tier3Browser struct {
	t      *testing.T
	origin string
	client *http.Client
}

func newTier3Browser(t *testing.T, origin string, pool *x509.CertPool) *tier3Browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &tier3Browser{
		t:      t,
		origin: origin,
		client: &http.Client{
			Jar:     jar,
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			},
		},
	}
}

func (b *tier3Browser) doJSON(method, path string, body any) (int, []byte) {
	b.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			b.t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, b.origin+path, rdr)
	if err != nil {
		b.t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", b.origin)
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return resp.StatusCode, data
}

func (b *tier3Browser) makePasskeyStepUp(rp virtualwebauthn.RelyingParty, auth virtualwebauthn.Authenticator, cred virtualwebauthn.Credential) map[string]any {
	b.t.Helper()
	code, data := b.doJSON("POST", "/auth/webauthn/stepup/begin", map[string]string{})
	if code != http.StatusOK {
		b.t.Fatalf("stepup/begin = %d %s", code, data)
	}
	var beg struct {
		ChallengeID string          `json:"challenge_id"`
		Options     json.RawMessage `json:"options"`
	}
	if err := json.Unmarshal(data, &beg); err != nil {
		b.t.Fatal(err)
	}
	parsed, err := virtualwebauthn.ParseAssertionOptions(string(beg.Options))
	if err != nil {
		b.t.Fatal(err)
	}
	return map[string]any{
		"challenge_id": beg.ChallengeID,
		"response":     json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *parsed)),
	}
}

func (b *tier3Browser) enrollPasskeyWithTOTP(rp virtualwebauthn.RelyingParty, totpCode string) (virtualwebauthn.Authenticator, virtualwebauthn.Credential) {
	b.t.Helper()
	code, data := b.doJSON("POST", "/auth/webauthn/register/begin", map[string]string{"current_totp": totpCode})
	if code != http.StatusOK {
		b.t.Fatalf("register/begin = %d %s", code, data)
	}
	var beg struct {
		ChallengeID string          `json:"challenge_id"`
		Options     json.RawMessage `json:"options"`
	}
	if err := json.Unmarshal(data, &beg); err != nil {
		b.t.Fatal(err)
	}
	att, err := virtualwebauthn.ParseAttestationOptions(string(beg.Options))
	if err != nil {
		b.t.Fatal(err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	fCode, fData := b.doJSON("POST", "/auth/webauthn/register/finish", map[string]any{
		"challenge_id": beg.ChallengeID,
		"response":     json.RawMessage(virtualwebauthn.CreateAttestationResponse(rp, auth, cred, *att)),
	})
	if fCode != http.StatusOK {
		b.t.Fatalf("register/finish = %d %s", fCode, fData)
	}
	auth.AddCredential(cred)
	return auth, cred
}

// waitAwayFromTOTPEdge avoids starting a two-step (T-1, T) TOTP sequence in
// the final 3 seconds of a 30-second window.
func waitAwayFromTOTPEdge() time.Time {
	now := time.Now().UTC()
	if rem := now.Unix() % 30; rem >= 27 {
		time.Sleep(time.Duration(31-rem) * time.Second)
		now = time.Now().UTC()
	}
	return now
}

func startSubprocess(t *testing.T, name string, cmd *exec.Cmd) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("=== %s logs ===\n%s", name, buf.String())
		}
	})
	return &buf
}

func TestHostedTier3EndToEnd(t *testing.T) {
	// 0. Boot Docker sshd target.
	sshPriv, _ := generateSSHKey(t)
	cleanupC := bootContainer(t)
	t.Cleanup(cleanupC)

	workDir := t.TempDir()
	binDir := filepath.Join(workDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverDir := filepath.Join(workDir, "server")
	if err := os.MkdirAll(serverDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientDir := filepath.Join(workDir, "client")
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Build real child binaries WITHOUT -race so the E2E runs fast inside strictint's 300s cap.
	signerServerBin := buildBinary(t, binDir, "sshgate-signer-server", "./src/signer-server/cmd/sshgate-signer-server")
	signerDaemonBin := buildBinary(t, binDir, "sshgate-signer-telegram", "./src/signer/cmd/sshgate-signer-telegram")
	mcpBin := buildBinary(t, binDir, "sshgate-mcp", "./src/mcp/cmd/sshgate-mcp")
	if out, err := exec.Command(mcpBin, "--version").CombinedOutput(); err != nil {
		t.Fatalf("sshgate-mcp --version: %v\n%s", err, out)
	}

	// 1. Offline init signing keypair on sshgate-signer-server & deploy public key to Docker gate.
	serverPrivPath := filepath.Join(serverDir, "signing-key.ed25519")
	serverPubPath := filepath.Join(serverDir, "signing-key.ed25519.pub")
	if out, err := exec.Command(signerServerBin, "--init-signing-key",
		"--signing-key-file", serverPrivPath,
		"--signing-public-key-file", serverPubPath,
	).CombinedOutput(); err != nil {
		t.Fatalf("init-signing-key: %v\n%s", err, out)
	}
	pubRaw, err := os.ReadFile(serverPubPath)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		t.Fatalf("read server pubkey: len=%d err=%v", len(pubRaw), err)
	}
	serverPubKey := ed25519.PublicKey(pubRaw)
	deployGateBinary(t, serverPubPath)

	// Start TLS reverse proxy (localhost + 127.0.0.1 SAN) forwarding to sshgate-signer-server.
	serverAddr := freeLocalAddr(t)
	backendURL, _ := url.Parse("http://" + serverAddr)
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	tlsCert, caPath, certPool := makeLocalhostTLSCert(t, workDir)
	tlsServer := httptest.NewUnstartedServer(proxy)
	tlsServer.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	tlsServer.StartTLS()
	t.Cleanup(tlsServer.Close)
	_, tlsPort, err := net.SplitHostPort(tlsServer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rpOrigin := "https://localhost:" + tlsPort

	// Offline bootstrap accounts: machine operator (laptop-1), human operators (op1, op2), admin (admin1).
	dbPath := filepath.Join(serverDir, "state.db")
	bootstrap := func(flagName, account string) string {
		art := filepath.Join(serverDir, "bootstrap-"+account+".txt")
		if out, err := exec.Command(signerServerBin,
			"--db", dbPath,
			"--rp-id", "localhost",
			"--rp-origin", rpOrigin,
			flagName, account,
			"--bootstrap-output-file", art,
		).CombinedOutput(); err != nil {
			t.Fatalf("bootstrap %s %s: %v\n%s", flagName, account, err, out)
		}
		return readBootstrapSecret(t, art)
	}
	_ = bootstrap("--bootstrap-operator", "laptop-1")
	op1Secret := bootstrap("--bootstrap-operator", "op1")
	op2Secret := bootstrap("--bootstrap-operator", "op2")
	op3Secret := bootstrap("--bootstrap-operator", "op3")
	adminSecret := bootstrap("--bootstrap-admin", "admin1")

	// Prepare API key, policy archive dir, policy audit file.
	apiKey := "e2e-hosted-bearer-token-0123456789abcdef"
	apiKeyPath := filepath.Join(serverDir, "api-key")
	if err := os.WriteFile(apiKeyPath, []byte(apiKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policyArchiveDir := filepath.Join(serverDir, "policy-archive")
	if err := os.MkdirAll(policyArchiveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	policyAuditPath := filepath.Join(serverDir, "policy-audit.jsonl")
	const policyAuthorityID = "pauth_0123456789abcdef0123456789abcdef"
	const policyArchiveID = "parch_0123456789abcdef0123456789abcdef"

	// Start real sshgate-signer-server subprocess.
	srvCmd := exec.Command(signerServerBin,
		"--addr", serverAddr,
		"--db", dbPath,
		"--api-key-file", apiKeyPath,
		"--signing-key-file", serverPrivPath,
		"--machine-client-id", "laptop-1",
		"--required-approvals", "1",
		"--ui",
		"--rp-id", "localhost",
		"--rp-origin", rpOrigin,
		"--require-step-up=true",
		"--secure-cookie=true",
		"--trust-proxy-headers=true",
		"--policy-authority-id", policyAuthorityID,
		"--policy-archive-dir", policyArchiveDir,
		"--policy-archive-id", policyArchiveID,
		"--policy-audit-file", policyAuditPath,
	)
	startSubprocess(t, "sshgate-signer-server", srvCmd)

	// Wait for /healthz through the TLS reverse proxy.
	probeClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: certPool, MinVersion: tls.VersionTLS12}},
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := probeClient.Get(rpOrigin + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshgate-signer-server /healthz not ready: last err=%v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Start real sshgate-signer-telegram subprocess in backend.type = "hosted" mode.
	// Give it an UNRELATED dummy local key so only sshgate-signer-server can mint valid gate signatures!
	_, dummyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dummyKeyPath := filepath.Join(clientDir, "dummy.ed25519")
	if err := os.WriteFile(dummyKeyPath, dummyPriv, 0o600); err != nil {
		t.Fatal(err)
	}
	clientAPIKeyPath := filepath.Join(clientDir, "api-key")
	if err := os.WriteFile(clientAPIKeyPath, []byte(apiKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policyPubHexPath := filepath.Join(clientDir, "policy.pub.hex")
	if err := os.WriteFile(policyPubHexPath, []byte(hex.EncodeToString(serverPubKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonSock := filepath.Join(clientDir, "signer.sock")
	daemonAudit := filepath.Join(clientDir, "audit.jsonl")
	daemonCfgPath := filepath.Join(clientDir, "config.toml")
	daemonCfg := fmt.Sprintf(`[paths]
key = %q
audit_log = %q
socket = %q

[backend]
type = "hosted"

[backend.hosted]
base_url = %q
api_key_file = %q
client_id = "laptop-1"
poll_wait_sec = 5
timeout_sec = 30
policy_pubkey_file = %q
policy_authority_id = %q
`, dummyKeyPath, daemonAudit, daemonSock, rpOrigin, clientAPIKeyPath, policyPubHexPath, policyAuthorityID)
	if err := os.WriteFile(daemonCfgPath, []byte(daemonCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonCmd := exec.Command(signerDaemonBin, "--config", daemonCfgPath)
	daemonCmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caPath)
	startSubprocess(t, "sshgate-signer-telegram", daemonCmd)

	sockDeadline := time.Now().Add(15 * time.Second)
	for {
		if info, err := os.Stat(daemonSock); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(sockDeadline) {
			t.Fatalf("sshgate-signer-telegram socket %s did not appear", daemonSock)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Setup MCP Runner pointing at the real Docker sshd + real hosted-proxy Unix socket.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	khPath := filepath.Join(workDir, "known_hosts")
	sshClient := &sshpkg.Client{KeyPath: sshPriv, KnownHostsPath: khPath, Timeout: 15 * time.Second}
	hostFP := pinContainerHostFP(ctx, t, sshClient, khPath)
	servers, err := registry.New(filepath.Join(workDir, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := servers.Add("t3", registry.Entry{
		Host: "127.0.0.1", Port: sshContainerPort, User: remoteUser, AddedAt: time.Now(), Fingerprint: hostFP,
	}); err != nil {
		t.Fatal(err)
	}
	runner := syncRunner(servers, daemonSock, sshClient)
	apClient := &signpkg.ApprovalClient{SocketPath: daemonSock}

	// --- Journey 1: Plane separation ---
	for _, path := range []string{"/ui/pending", "/auth/webauthn/credentials"} {
		req, _ := http.NewRequest("GET", rpOrigin+path, nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		resp, err := probeClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("machine bearer on %s = %d, want 401", path, resp.StatusCode)
		}
	}

	// --- Journey 2: TOTP login + passkey register/list/login via virtualwebauthn ---
	rp := virtualwebauthn.RelyingParty{ID: "localhost", Name: "SSHGate Signer", Origin: rpOrigin}
	op1 := newTier3Browser(t, rpOrigin, certPool)
	op2 := newTier3Browser(t, rpOrigin, certPool)
	op3 := newTier3Browser(t, rpOrigin, certPool)
	admin := newTier3Browser(t, rpOrigin, certPool)

	totpNow := waitAwayFromTOTPEdge()
	totpAt := func(secret string, delta time.Duration) string {
		c, err := totp.GenerateCode(secret, totpNow.Add(delta))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Login op1, op2, admin with T-1 step so T step is immediately available for
	// passkey enrollment. (op3 signs in fresh right before Journey 8 so its TOTP
	// window cannot drift on slow CI runners.)
	for _, acct := range []struct {
		name   string
		b      *tier3Browser
		secret string
	}{
		{"op1", op1, op1Secret},
		{"op2", op2, op2Secret},
		{"admin1", admin, adminSecret},
	} {
		code, data := acct.b.doJSON("POST", "/auth/login", map[string]string{
			"username":  acct.name,
			"totp_code": totpAt(acct.secret, -30*time.Second),
		})
		if code != http.StatusOK {
			t.Fatalf("%s login = %d %s", acct.name, code, data)
		}
	}
	// Plane separation reverse direction: human cookie refused on /v2/approvals.
	if code, _ := op1.doJSON("GET", "/v2/approvals", nil); code != http.StatusUnauthorized {
		t.Fatalf("human cookie on /v2/approvals = %d, want 401", code)
	}

	// Enroll passkeys for op1, op2, and admin1 using T step TOTP.
	op1Auth, op1Cred := op1.enrollPasskeyWithTOTP(rp, totpAt(op1Secret, 0))
	op2Auth, op2Cred := op2.enrollPasskeyWithTOTP(rp, totpAt(op2Secret, 0))
	adminAuth, adminCred := admin.enrollPasskeyWithTOTP(rp, totpAt(adminSecret, 0))

	// Verify /auth/webauthn/credentials returns 1 passkey without raw blob.
	if code, data := op1.doJSON("GET", "/auth/webauthn/credentials", nil); code != http.StatusOK || !bytes.Contains(data, []byte(`"credentials":[{`)) || bytes.Contains(data, []byte("PublicKey")) {
		t.Fatalf("op1 credentials = %d %s", code, data)
	}

	// Logout op1 and sign back in using PASSKEY LOGIN over HTTPS!
	if code, data := op1.doJSON("POST", "/auth/logout", map[string]string{}); code != http.StatusOK {
		t.Fatalf("op1 logout = %d %s", code, data)
	}
	lCode, lData := op1.doJSON("POST", "/auth/webauthn/login/begin", map[string]string{"username": "op1"})
	if lCode != http.StatusOK {
		t.Fatalf("op1 passkey login/begin = %d %s", lCode, lData)
	}
	var loginBeg struct {
		ChallengeID string          `json:"challenge_id"`
		Options     json.RawMessage `json:"options"`
	}
	if err := json.Unmarshal(lData, &loginBeg); err != nil {
		t.Fatal(err)
	}
	parsedLogin, err := virtualwebauthn.ParseAssertionOptions(string(loginBeg.Options))
	if err != nil {
		t.Fatal(err)
	}
	if lfCode, lfData := op1.doJSON("POST", "/auth/webauthn/login/finish", map[string]any{
		"username":     "op1",
		"challenge_id": loginBeg.ChallengeID,
		"response":     json.RawMessage(virtualwebauthn.CreateAssertionResponse(rp, op1Auth, op1Cred, *parsedLogin)),
	}); lfCode != http.StatusOK {
		t.Fatalf("op1 passkey login/finish = %d %s", lfCode, lfData)
	}

	// Helper to poll /ui/pending until at least N v2 items appear and return their handles.
	awaitPendingHandles := func(b *tier3Browser, want int) []string {
		t.Helper()
		dl := time.Now().Add(15 * time.Second)
		for {
			code, data := b.doJSON("GET", "/ui/pending", nil)
			if code != http.StatusOK {
				t.Fatalf("/ui/pending = %d %s", code, data)
			}
			var p struct {
				V2Pending []struct {
					RecordHandle string `json:"record_handle"`
				} `json:"v2_pending"`
			}
			if err := json.Unmarshal(data, &p); err != nil {
				t.Fatal(err)
			}
			if len(p.V2Pending) >= want {
				out := make([]string, len(p.V2Pending))
				for i, row := range p.V2Pending {
					out[i] = row.RecordHandle
				}
				return out
			}
			if time.Now().After(dl) {
				t.Fatalf("timed out waiting for %d pending v2 rows (got %d)", want, len(p.V2Pending))
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	awaitVoteChallenge := func(b *tier3Browser, handle, action string) string {
		t.Helper()
		dl := time.Now().Add(10 * time.Second)
		for {
			code, data := b.doJSON("GET", "/ui/v2/request/"+handle, nil)
			if code != http.StatusOK {
				t.Fatalf("GET /ui/v2/request/%s = %d %s", handle, code, data)
			}
			var detail struct {
				ViewerHasPasskey bool `json:"viewer_has_passkey"`
				VoteChallenge    struct {
					Challenge      string   `json:"challenge"`
					AllowedActions []string `json:"allowed_actions"`
				} `json:"vote_challenge"`
			}
			if err := json.Unmarshal(data, &detail); err != nil {
				t.Fatal(err)
			}
			for _, a := range detail.VoteChallenge.AllowedActions {
				if a == action {
					if !detail.ViewerHasPasskey {
						t.Fatalf("viewer_has_passkey=false for passkey-enrolled user")
					}
					return detail.VoteChallenge.Challenge
				}
			}
			if time.Now().After(dl) {
				t.Fatalf("timed out waiting for allowed action %q on %s", action, handle)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// --- Journey 3: Approve write via passkey step-up -> real gate execution over SSH ---
	const marker1 = "tier3-passkey-write-ok"
	const remote1 = "/tmp/sshgate_t3_passkey_ok"
	type runRes struct {
		out tools.RunOutput
		err error
	}
	run1Ch := make(chan runRes, 1)
	go func() {
		out, err := runner.Run(ctx, tools.RunInput{
			Alias:   "t3",
			Command: "echo " + marker1 + " > " + remote1,
			Reason:  "tier3 passkey write e2e",
		})
		run1Ch <- runRes{out, err}
	}()
	h1 := awaitPendingHandles(op1, 1)[0]
	c1 := awaitVoteChallenge(op1, h1, "approve")
	if code, data := op1.doJSON("POST", "/ui/v2/request/"+h1+"/approve", map[string]any{
		"challenge":        c1,
		"step_up_webauthn": op1.makePasskeyStepUp(rp, op1Auth, op1Cred),
	}); code != http.StatusOK {
		t.Fatalf("op1 passkey approve = %d %s", code, data)
	}
	res1 := <-run1Ch
	if res1.err != nil || res1.out.ExitCode != 0 || !res1.out.Approved || res1.out.ExecutionStatus != "succeeded" {
		t.Fatalf("journey 3 write failed: out=%+v err=%v", res1.out, res1.err)
	}
	read1, err := runner.Run(ctx, tools.RunInput{Alias: "t3", Command: "cat " + remote1})
	if err != nil || read1.ExitCode != 0 || trimAll(read1.Stdout) != marker1 {
		t.Fatalf("journey 3 read-back: out=%+v err=%v", read1, err)
	}

	// --- Journey 4: R-L3 session TOTP lockout bypassed by passkey step-up ---
	const marker2 = "tier3-rl3-bypass-ok"
	const remote2 = "/tmp/sshgate_t3_rl3_ok"
	run2Ch := make(chan runRes, 1)
	go func() {
		out, err := runner.Run(ctx, tools.RunInput{
			Alias:   "t3",
			Command: "echo " + marker2 + " > " + remote2,
			Reason:  "tier3 rl3 lockout bypass",
		})
		run2Ch <- runRes{out, err}
	}()
	h2 := awaitPendingHandles(op1, 1)[0]
	c2 := awaitVoteChallenge(op1, h2, "approve")
	// Send 10 wrong TOTP codes to empty op1's session bucket (10th -> 429).
	wrongTOTP := "000000"
	if cur, _ := totp.GenerateCode(op1Secret, time.Now().UTC()); cur == wrongTOTP {
		wrongTOTP = "999999"
	}
	for i := 1; i <= 10; i++ {
		code, data := op1.doJSON("POST", "/ui/v2/request/"+h2+"/approve", map[string]any{
			"challenge":    c2,
			"step_up_totp": wrongTOTP,
		})
		want := http.StatusUnauthorized
		if i == 10 {
			want = http.StatusTooManyRequests
		}
		if code != want {
			t.Fatalf("R-L3 wrong TOTP %d = %d %s, want %d", i, code, data, want)
		}
		if i == 10 && !bytes.Contains(data, []byte("too many wrong codes")) {
			t.Fatalf("10th wrong TOTP did not trigger TOTP lockout: %s", data)
		}
	}
	// Session TOTP bucket is now locked (10th call returned 429 "too many wrong codes"),
	// while passkey step-up STILL approves (12th vote-scope call inside the 1m window)!
	if code, data := op1.doJSON("POST", "/ui/v2/request/"+h2+"/approve", map[string]any{
		"challenge":        c2,
		"step_up_webauthn": op1.makePasskeyStepUp(rp, op1Auth, op1Cred),
	}); code != http.StatusOK {
		t.Fatalf("R-L3 passkey approve while TOTP locked = %d %s", code, data)
	}
	res2 := <-run2Ch
	if res2.err != nil || res2.out.ExitCode != 0 || !res2.out.Approved {
		t.Fatalf("journey 4 write failed: out=%+v err=%v", res2.out, res2.err)
	}
	read2, err := runner.Run(ctx, tools.RunInput{Alias: "t3", Command: "cat " + remote2})
	if err != nil || read2.ExitCode != 0 || trimAll(read2.Stdout) != marker2 {
		t.Fatalf("journey 4 read-back: out=%+v err=%v", read2, err)
	}

	// --- Journey 5: Deny write -> refused, file never created ---
	const deniedFile = "/tmp/sshgate_t3_denied"
	run3Ch := make(chan runRes, 1)
	go func() {
		out, err := runner.Run(ctx, tools.RunInput{
			Alias:   "t3",
			Command: "echo nope > " + deniedFile,
			Reason:  "tier3 deny write",
		})
		run3Ch <- runRes{out, err}
	}()
	h3 := awaitPendingHandles(op2, 1)[0]
	c3 := awaitVoteChallenge(op2, h3, "deny")
	if code, data := op2.doJSON("POST", "/ui/v2/request/"+h3+"/deny", map[string]any{
		"challenge":        c3,
		"step_up_webauthn": op2.makePasskeyStepUp(rp, op2Auth, op2Cred),
	}); code != http.StatusOK {
		t.Fatalf("op2 passkey deny = %d %s", code, data)
	}
	res3 := <-run3Ch
	if res3.out.Approved || res3.out.ExecutionStatus == "succeeded" {
		t.Fatalf("denied write unexpectedly executed: out=%+v err=%v", res3.out, res3.err)
	}
	if _, lsErr, lsExit, _ := directUnsignedSSH(t, sshPriv, "127.0.0.1", sshContainerPort, remoteUser, "ls "+deniedFile); lsExit == 0 || !strings.Contains(string(lsErr), "No such file") {
		t.Fatalf("denied file exists: exit=%d stderr=%q", lsExit, lsErr)
	}

	// --- Journey 6: Admin 403 vote + single cancel + hosted deny-all across 2 concurrent writes ---
	addedAt := time.Now().UTC().Truncate(time.Second)
	target := ap.RouteSnapshot{
		ServerAlias:            "t3",
		ResolvedHost:           "127.0.0.1",
		ResolvedPort:           sshContainerPort,
		ResolvedUser:           remoteUser,
		TrustedHostFingerprint: hostFP,
		AddedAt:                addedAt,
	}
	cmdSHA := func(c string) string {
		s := sha256.Sum256([]byte(c))
		return hex.EncodeToString(s[:])
	}
	submitDraft := func(idSuffix, cmd string) ap.Summary {
		t.Helper()
		var claimTok [32]byte
		for i := range claimTok {
			claimTok[i] = 0x33
		}
		draft := ap.ApprovalDraft{
			Version:                ap.DraftVersion,
			RequestID:              "a2_" + idSuffix,
			Kind:                   ap.KindCommandJob,
			Coordinator:            ap.CoordinatorExecutor,
			Rationale:              "tier3 admin cancel test",
			SubmitNotAfter:         time.Now().UTC().Add(5 * time.Minute),
			ExecutorClaimTokenHash: ap.ClaimTokenHash(claimTok),
			CommandJob: &ap.CommandJob{
				StopPolicy:     ap.StopClassDefaultWritesOnly,
				MaxOutputBytes: 64 * 1024,
				Steps: []ap.Step{{
					Ordinal:             1,
					Route:               ap.RouteSignedWrite,
					ExactCommand:        cmd,
					CommandSHA256:       cmdSHA(cmd),
					Target:              target,
					RegistryEntryDigest: target.Digest(),
					SignatureTTLSeconds: 60,
				}},
			},
		}
		sum, err := apClient.Submit(ctx, draft)
		if err != nil {
			t.Fatalf("submit %s: %v", idSuffix, err)
		}
		return sum
	}
	sSingle := submitDraft("1000000000000000000001", "echo cancel1 > /tmp/never1")
	hSingle := awaitPendingHandles(admin, 1)[0]
	// Admin cannot vote -> 403.
	if code, data := admin.doJSON("POST", "/ui/v2/request/"+hSingle+"/approve", map[string]string{"challenge": "x"}); code != http.StatusForbidden {
		t.Fatalf("admin vote = %d %s, want 403", code, data)
	}
	// Admin single cancel with passkey step-up -> 200 (opens cancelGrace).
	if code, data := admin.doJSON("POST", "/ui/v2/request/"+hSingle+"/cancel", map[string]any{
		"plan_hash":        sSingle.PlanHash,
		"step_up_webauthn": admin.makePasskeyStepUp(rp, adminAuth, adminCred),
	}); code != http.StatusOK {
		t.Fatalf("admin single cancel = %d %s", code, data)
	}

	// Submit 2 concurrent writes, snapshot + confirm hosted deny-all (fresh passkey step-up required!).
	sDA1 := submitDraft("1000000000000000000002", "echo da1 > /tmp/never2")
	sDA2 := submitDraft("1000000000000000000003", "echo da2 > /tmp/never3")
	_ = awaitPendingHandles(admin, 2)
	snCode, snData := admin.doJSON("POST", "/ui/v2/deny-all/snapshot", map[string]string{})
	if snCode != http.StatusOK {
		t.Fatalf("deny-all snapshot = %d %s", snCode, snData)
	}
	var snap struct {
		SnapshotID string `json:"snapshot_id"`
		Challenge  string `json:"challenge"`
		Items      []any  `json:"items"`
	}
	if err := json.Unmarshal(snData, &snap); err != nil || len(snap.Items) != 2 {
		t.Fatalf("deny-all snapshot parsed=%+v raw=%s", snap, snData)
	}
	// Confirm without fresh step-up -> 401 even though cancelGrace is live!
	if code, data := admin.doJSON("POST", "/ui/v2/deny-all/confirm", map[string]string{
		"snapshot_id": snap.SnapshotID,
		"challenge":   snap.Challenge,
	}); code != http.StatusUnauthorized {
		t.Fatalf("deny-all confirm without fresh step-up = %d %s, want 401", code, data)
	}
	cfCode, cfData := admin.doJSON("POST", "/ui/v2/deny-all/confirm", map[string]any{
		"snapshot_id":      snap.SnapshotID,
		"challenge":        snap.Challenge,
		"step_up_webauthn": admin.makePasskeyStepUp(rp, adminAuth, adminCred),
	})
	if cfCode != http.StatusOK {
		t.Fatalf("deny-all confirm = %d %s", cfCode, cfData)
	}
	var cfResp struct {
		Canceled     int `json:"canceled"`
		NotAttempted int `json:"not_attempted"`
		Unknown      int `json:"unknown"`
	}
	if err := json.Unmarshal(cfData, &cfResp); err != nil || cfResp.Canceled != 2 || cfResp.NotAttempted != 0 || cfResp.Unknown != 0 {
		t.Fatalf("deny-all confirm resp = %+v (%s)", cfResp, cfData)
	}
	for _, id := range []string{sDA1.RequestID, sDA2.RequestID} {
		got, err := apClient.Get(ctx, id)
		if err != nil || got.ApprovalStatus != ap.ApprovalCanceled {
			t.Fatalf("after deny-all Get(%s) = %+v, err=%v; want canceled", id, got, err)
		}
	}

	// --- Journey 7: Hosted fail-closed refusals (standing grant & signed reveal) ---
	var claimTok [32]byte
	for i := range claimTok {
		claimTok[i] = 0x44
	}
	grantDraft := ap.ApprovalDraft{
		Version:        ap.DraftVersion,
		RequestID:      "a2_2000000000000000000001",
		Kind:           ap.KindStandingGrant,
		Rationale:      "standing grant must fail closed on hosted",
		SubmitNotAfter: time.Now().UTC().Add(5 * time.Minute),
		StandingGrant: &ap.StandingGrant{
			Alias:                  "t3",
			Scope:                  ap.GrantScopeAll,
			DurationSeconds:        300,
			TrustedHostFingerprint: hostFP,
			RegistryEntryDigest:    target.Digest(),
		},
	}
	if _, err := apClient.Submit(ctx, grantDraft); err == nil || !strings.Contains(err.Error(), "invalid_request") {
		t.Fatalf("hosted standing grant submit err = %v; want invalid_request refusal", err)
	}
	const revealCmd = "cat /etc/hostname"
	revealDraft := ap.ApprovalDraft{
		Version:                ap.DraftVersion,
		RequestID:              "a2_2000000000000000000002",
		Kind:                   ap.KindCommandJob,
		Coordinator:            ap.CoordinatorExecutor,
		Rationale:              "signed reveal must fail closed on hosted",
		SubmitNotAfter:         time.Now().UTC().Add(5 * time.Minute),
		ExecutorClaimTokenHash: ap.ClaimTokenHash(claimTok),
		CommandJob: &ap.CommandJob{
			StopPolicy:     ap.StopClassDefaultWritesOnly,
			MaxOutputBytes: 64 * 1024,
			Steps: []ap.Step{{
				Ordinal:             1,
				Route:               ap.RouteSignedReveal,
				ExactCommand:        revealCmd,
				CommandSHA256:       cmdSHA(revealCmd),
				Target:              target,
				RegistryEntryDigest: target.Digest(),
				SignatureTTLSeconds: 60,
			}},
		},
	}
	if _, err := apClient.Submit(ctx, revealDraft); err == nil || !strings.Contains(err.Error(), "invalid_request") {
		t.Fatalf("hosted signed reveal submit err = %v; want invalid_request refusal", err)
	}

	// --- Journey 8: Policy-authority bootstrap over sshgate-signer-telegram Unix socket ---
	// Sign op3 in right before Journey 8 with a fresh TOTP window (T-1 login, T
	// policy approve) so elapsed time across Journeys 1-7 cannot expire op3's code.
	op3Now := waitAwayFromTOTPEdge()
	op3LoginCode, err := totp.GenerateCode(op3Secret, op3Now.Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	op3VoteCode, err := totp.GenerateCode(op3Secret, op3Now)
	if err != nil {
		t.Fatal(err)
	}
	if code, data := op3.doJSON("POST", "/auth/login", map[string]string{
		"username":  "op3",
		"totp_code": op3LoginCode,
	}); code != http.StatusOK {
		t.Fatalf("op3 login = %d %s", code, data)
	}
	expectedKeyID, err := policy.SignerKeyID(serverPubKey)
	if err != nil {
		t.Fatal(err)
	}
	manifest := policy.BaseManifest{
		Schema:     policy.SchemaV1,
		Host:       hostFP,
		Epoch:      1,
		Revision:   1,
		MissAction: policy.MissActionClassifier,
		Growth:     policy.GrowthNone,
	}
	manifestPayload, err := policy.MarshalBaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	polReq, err := policywire.NewRequest("pm_0123456789abcdef0123456789abcdef", hostFP, expectedKeyID, manifestPayload, "", true)
	if err != nil {
		t.Fatal(err)
	}
	polWire, err := policywire.MarshalRequest(polReq)
	if err != nil {
		t.Fatal(err)
	}

	type polResult struct {
		resp policywire.DecodedResponse
		err  error
	}
	polCh := make(chan polResult, 1)
	go func() {
		conn, dialErr := net.DialTimeout("unix", daemonSock, 5*time.Second)
		if dialErr != nil {
			polCh <- polResult{err: dialErr}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
		if _, wErr := conn.Write(append(polWire, '\n')); wErr != nil {
			polCh <- polResult{err: wErr}
			return
		}
		line, rErr := bufio.NewReader(conn).ReadBytes('\n')
		if rErr != nil {
			polCh <- polResult{err: rErr}
			return
		}
		decoded, dErr := policywire.DecodeResponseLine(line)
		if dErr != nil {
			polCh <- polResult{err: fmt.Errorf("decode policy response %q: %w", string(line), dErr)}
			return
		}
		polCh <- polResult{resp: decoded}
	}()

	// Poll /ui/policy/pending until the bootstrap review appears.
	var reviewID string
	polDeadline := time.Now().Add(15 * time.Second)
	for {
		code, data := op3.doJSON("GET", "/ui/policy/pending", nil)
		if code != http.StatusOK {
			t.Fatalf("GET /ui/policy/pending = %d %s", code, data)
		}
		var p struct {
			Pending []struct {
				ReviewID string `json:"review_id"`
			} `json:"pending"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatal(err)
		}
		if len(p.Pending) == 1 {
			reviewID = p.Pending[0].ReviewID
			break
		}
		if time.Now().After(polDeadline) {
			t.Fatalf("timed out waiting for policy review (got %d)", len(p.Pending))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Passkey step-up MUST be refused 400 on policy votes (Migration 6 TOTP-only).
	if code, data := op2.doJSON("POST", "/ui/policy/requests/"+reviewID+"/approve", map[string]any{
		"step_up_webauthn": op2.makePasskeyStepUp(rp, op2Auth, op2Cred),
	}); code != http.StatusBadRequest || !bytes.Contains(data, []byte("policy votes require TOTP step-up")) {
		t.Fatalf("policy passkey vote = %d %s, want 400", code, data)
	}

	// Approve policy bootstrap with op3's fresh T step TOTP.
	if code, data := op3.doJSON("POST", "/ui/policy/requests/"+reviewID+"/approve", map[string]string{
		"step_up_totp": op3VoteCode,
	}); code != http.StatusOK {
		t.Fatalf("policy TOTP approve = %d %s", code, data)
	}

	polRes := <-polCh
	if polRes.err != nil {
		t.Fatalf("policy socket round-trip: %v", polRes.err)
	}
	if polRes.resp.Wire.Status != policywire.StatusApproved || len(polRes.resp.ManifestEnvelope) == 0 {
		t.Fatalf("policy response = %+v, want approved with envelope", polRes.resp.Wire)
	}
	verified, err := policy.VerifyBaseManifest(polRes.resp.ManifestEnvelope, serverPubKey)
	if err != nil {
		t.Fatalf("policy.VerifyBaseManifest: %v", err)
	}
	if verified.Host != hostFP || verified.Epoch != 1 || verified.Revision != 1 {
		t.Fatalf("verified manifest mismatch: %+v", verified)
	}
}
