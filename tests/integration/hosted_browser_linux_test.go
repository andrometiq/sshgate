//go:build integration

// The hosted signer as its operators use it: the built server with the flags of
// its installer, a TLS proxy in front, and its real pages in a real Chromium with
// passkeys. The laptop's side is real too: the CLI, the MCP server, the signer
// daemon in hosted mode, and a server in Docker.
//
// It needs a browser and minutes, so it runs only when browserEnv is set:
//
//	SSHGATE_BROWSER=1 go test -tags=integration -count=1 -v ./tests/integration -run TestHostedBrowser
package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
)

const browserEnv = "SSHGATE_BROWSER"

// webSigner is a hosted signer behind HTTPS, with a browser for its people.
type webSigner struct {
	*hostedSigner
	origin   string
	ca       string            // the file of the proxy's certificate
	settings map[string]string // of the unit file, by placeholder
	browser  *chromium

	certificate tls.Certificate
}

// newWebSigner sets the signer up as deploy.sh does, without root and in folders
// of its own. alice is the owner of the laptop, bob and carol are operators too,
// and warden is the admin.
func newWebSigner(t *testing.T, settings map[string]string) *webSigner {
	t.Helper()
	if os.Getenv(browserEnv) == "" {
		t.Skipf("the walk through the hosted signer's pages in Chromium runs only with %s=1", browserEnv)
	}
	findChromium(t)
	s := &webSigner{hostedSigner: &hostedSigner{signerFiles: newSignerFiles(t), address: freeLocalAddr(t)}}
	backend, err := url.Parse("http://" + s.address)
	if err != nil {
		t.Fatal(err)
	}
	certificate, ca, _ := makeLocalhostTLSCert(t, t.TempDir())
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(backend))
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	proxy.StartTLS()
	t.Cleanup(proxy.Close)
	_, port, err := net.SplitHostPort(proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s.origin, s.ca, s.certificate = "https://localhost:"+port, ca, certificate

	// The daemon has a key of its own, which signs nothing for the servers.
	if err := signerkit.GenerateKeyPair(s.path("daemon.key"), s.path("daemon.pub")); err != nil {
		t.Fatal(err)
	}
	key, err := exec.Command("openssl", "rand", "-base64", "32").Output()
	if err != nil {
		t.Fatal(err)
	}
	s.write("api-key", string(key))
	s.settings = map[string]string{
		"API_KEY_FILE": s.path("api-key"), "SIGNING_KEY_FILE": s.path("signing.key"), "DB_PATH": s.path("state.db"), "LISTEN_ADDR": s.address,
		"RP_ID": "localhost", "RP_ORIGIN": s.origin, "RP_DISPLAY_NAME": "SSHGate Signer", "SESSION_TTL": "1h", "MACHINE_CLIENT_ID": "alice",
		"REQUIRED_APPROVALS": "1", "TRUST_PROXY_HEADERS": "true", "REQUIRE_STEP_UP": "true", "DENY_VETO": "true", "ALLOW_SELF_APPROVE": "false",
	}
	for name, value := range settings {
		s.settings[name] = value
	}
	for _, account := range []string{"alice", "bob", "carol", "warden"} {
		role := "--bootstrap-operator"
		if account == "warden" {
			role = "--bootstrap-admin"
		}
		bootstrap := exec.Command(fleetProgram(t, "", "sshgate-signer-server"), role, account, "--bootstrap-output-file", s.path("bootstrap-"+account+".txt"),
			"--db", s.settings["DB_PATH"], "--rp-id", s.settings["RP_ID"], "--rp-origin", s.origin, "--rp-display-name", s.settings["RP_DISPLAY_NAME"],
			"--session-ttl", s.settings["SESSION_TTL"])
		if out, err := bootstrap.CombinedOutput(); err != nil {
			t.Fatalf("make the account %s: %v\n%s", account, err, out)
		}
	}
	s.startServer()
	s.daemon = s.startDaemon("", fmt.Sprintf("type = \"hosted\"\n[backend.hosted]\nbase_url = %q\napi_key_file = %q\nclient_id = \"alice\"\n",
		s.origin, s.path("api-key")), "SSL_CERT_FILE="+ca)
	hash := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	s.browser = startChromium(t, base64.StdEncoding.EncodeToString(hash[:]))
	return s
}

// startServer starts the server with the command line of its systemd unit.
func (s *webSigner) startServer() {
	s.t.Helper()
	unit := readOrEmpty(s.t, "../../src/signer-server/install/sshgate-signer-server.service")
	_, line, _ := strings.Cut(unit, "ExecStart=__BIN__ ")
	line, _, found := strings.Cut(line, "\nRestart=")
	if !found {
		s.t.Fatal("the unit file has no ExecStart of the server")
	}
	var arguments []string
	for _, argument := range strings.Fields(strings.ReplaceAll(line, "\\\n", " ")) {
		arguments = append(arguments, regexp.MustCompile(`"?__([A-Z_]+)__"?`).ReplaceAllStringFunc(argument, func(name string) string {
			value, known := s.settings[strings.Trim(name, `"_`)]
			if !known {
				s.t.Fatalf("the unit file has a setting that this test does not know: %s", name)
			}
			return value
		}))
	}
	s.server = startService(s.t, "listening on ", exec.Command(fleetProgram(s.t, "", "sshgate-signer-server"), arguments...))
}

// operatorTab is a window with the authenticator app of its person beside it.
type operatorTab struct {
	*tab
	name, secret string
	used         int64 // the time step of the last code
}

func (s *webSigner) person(t *testing.T, name string) *operatorTab {
	t.Helper()
	return &operatorTab{tab: s.browser.newTab(t, s.origin), name: name, secret: readBootstrapSecret(t, s.path("bootstrap-"+name+".txt"))}
}

// code is a one-time code that the signer has not seen yet. It takes codes that
// are 30 seconds early or late, so that a person rarely waits for the next one.
func (p *operatorTab) code() string {
	p.t.Helper()
	const step = 30
	at := max(time.Now().Unix()/step, p.used+1)
	for time.Now().Unix()/step+1 < at {
		time.Sleep(200 * time.Millisecond)
	}
	p.used = at
	code, err := totp.GenerateCode(p.secret, time.Unix(at*step, 0))
	if err != nil {
		p.t.Fatal(err)
	}
	return code
}

func (p *operatorTab) signInWithCode() {
	p.t.Helper()
	p.open("login.html")
	p.types("Operator", p.name)
	p.types("One-time code", p.code())
	p.click("Sign in with code")
	p.sees("Pending requests")
}

func (p *operatorTab) signInWithPasskey() {
	p.t.Helper()
	p.open("login.html")
	p.types("Operator", p.name)
	p.click("Sign in with passkey")
	p.sees("Pending requests")
}

// addPasskey registers the passkey of this window on the account page.
func (p *operatorTab) addPasskey() {
	p.t.Helper()
	p.click("Passkeys")
	p.sees("No passkeys registered yet.")
	p.types("Current 6-digit TOTP code", p.code())
	p.click("Add passkey with code")
	p.sees("Passkey registered.", "added ")
}

// review opens the only open request that has these words, from the page of the
// open ones.
func (p *operatorTab) review(words string) {
	p.t.Helper()
	p.click("Pending")
	eventually(p.t, "a request with "+words, func() bool {
		if strings.Contains(p.text(), words) {
			return true
		}
		p.click("Refresh")
		time.Sleep(300 * time.Millisecond)
		return false
	})
	var handle string
	if err := p.eval(`[...document.querySelectorAll('#list article')].filter((n) => n.innerText.includes(`+quoted(words)+`)).map((n) => n.querySelector('a').innerText)[0]`, &handle); err != nil {
		p.t.Fatal(err)
	}
	p.click(handle)
	p.sees("Review request", "Required approvals")
}

// reload loads the page of a request again.
func (p *operatorTab) reload() {
	p.t.Helper()
	p.do("Page.reload", nil)
	time.Sleep(300 * time.Millisecond) // the old page still answers for a moment
	p.sees("Review request", "Required approvals")
}

// withPasskey presses the button, which asks for a proof, and proves it.
func (p *operatorTab) withPasskey(button, result string) {
	p.t.Helper()
	p.click(button)
	p.sees("Step-up required")
	p.click("Verify with passkey")
	p.sees(result)
}

// quiet requires that the browser had nothing to complain about, and that the
// signer refused only what is named here.
func (p *operatorTab) quiet(refused ...string) {
	p.t.Helper()
	console, got := p.taken()
	if len(console) != 0 {
		p.t.Errorf("%s's console:\n%s", p.name, strings.Join(console, "\n"))
	}
	for _, answer := range got {
		if !slices.ContainsFunc(refused, func(want string) bool { ok, _ := filepath.Match(want, answer); return ok }) {
			p.t.Errorf("%s's page was refused: %s", p.name, answer)
		}
	}
}

func inTarget(t *testing.T, file string, want bool) {
	t.Helper()
	out, err := dockerExec(t, nil, "test -e "+file+" && echo there || echo missing")
	if err != nil {
		t.Fatal(errors.Join(err, errors.New(string(out))))
	}
	if got := strings.Contains(string(out), "there"); got != want {
		t.Errorf("%s is on the server: %t, want %t", file, got, want)
	}
}

// The signer asks for a proof by refusing the first try.
const stepUpAsked = "401 /ui/v2/request/*/*"

// onTheList puts the server in Docker onto the signer's list, as "web". The
// person approves it with do. It gives the login of the laptop.
func (s *webSigner) onTheList(t *testing.T, bob *operatorTab, do func()) *login {
	t.Helper()
	l := newLogin(t, s)
	pasteSSHGatePlainLine(t, filepath.Join(l.root, "ssh", "sshgate_ed25519.pub"))
	add := []string{"add", "web", fmt.Sprintf("%s@127.0.0.1:%d", remoteUser, sshContainerPort)}
	if integrationProvisionAcceptClassifier(t, filepath.Join(l.root, "ssh", "sshgate_ed25519"), fleetProgram(t, "", "gate")) {
		add = append(add, "--accept-classifier-only")
	}
	adding := l.start(add...)
	bob.review("NEW: web")
	do()
	bob.sees("Approved, and the signer's list was changed.")
	adding.wait(0, "Checks are on")
	return l
}

func TestHostedBrowserWalk(t *testing.T) {
	s := newWebSigner(t, nil)
	generateSSHKey(t)
	t.Cleanup(bootContainer(t))
	bob := s.person(t, "bob")

	// --- Signing in ---
	bob.open("")
	bob.sees("Sign in to review pending signing requests.")
	bob.look("01-sign-in")
	bob.types("Operator", "bob")
	bob.types("One-time code", "000000")
	bob.click("Sign in with code")
	bob.sees("Invalid credentials.")
	bob.click("Sign in with passkey")
	bob.sees("No passkey sign-in for this name. You can use a one-time code instead.")
	bob.look("02-no-passkey-yet")
	bob.signInWithCode()
	bob.sees("No pending requests.")
	bob.look("03-pending-empty")
	bob.click("Passkeys")
	bob.sees("No passkeys registered yet.")
	bob.look("04-account-empty")
	bob.addPasskey()
	bob.look("05-account-passkey")
	bob.click("Log out")
	bob.sees("Sign in to review")
	bob.signInWithPasskey()
	bob.quiet("401 /ui/pending", "401 /auth/login", "401 /auth/webauthn/login/begin")
	bob.open("policy-pending.html")
	bob.sees("This signer has no permanent policies")
	bob.look("06-policy")
	bob.quiet("404 /ui/policy/*", "404 /ui/policy/*/*")

	// --- A server gets onto the list ---
	bob.click("Servers")
	bob.sees("No servers yet.")
	bob.look("07-servers-empty")
	l := s.onTheList(t, bob, func() {
		bob.look("08-enroll")
		bob.click("✓ CHECKS ON: enroll web")
		bob.sees("Step-up required")
		bob.look("09-step-up")
		bob.click("Verify with passkey")
	})
	bob.look("10-enrolled")
	bob.click("Servers")
	bob.sees("web", "enrolled by bob")
	bob.look("11-servers")
	a := l.agent("")
	run := func(file string) *toolCall {
		return a.start("run", map[string]any{"alias": "web", "command": "touch /tmp/" + file, "reason": "try the hosted signer"})
	}
	// nothingRan requires that the agent is told so, and that it is true.
	nothingRan := func(call *toolCall, file, told string) {
		t.Helper()
		if answer := call.wait().text; !strings.Contains(answer, told) {
			t.Errorf("the agent is not told %q but: %s", told, answer)
		}
		inTarget(t, "/tmp/"+file, false)
	}

	// --- Approve, on a phone, after a proof that fails ---
	yes := run("approved")
	bob.review("/tmp/approved")
	bob.sees("SERVER: web", "touch /tmp/approved", "try the hosted signer", "AI advice: unavailable.")
	bob.look("12-request")
	bob.phone()
	bob.do("WebAuthn.setUserVerified", map[string]any{"authenticatorId": bob.device, "isUserVerified": false})
	bob.click("✓ Approve on web")
	bob.sees("Step-up required")
	bob.shotOfScreen("12-step-up-phone-screen")
	bob.click("Verify with passkey")
	bob.sees("No passkey was used")
	inTarget(t, "/tmp/approved", false)
	bob.do("WebAuthn.setUserVerified", map[string]any{"authenticatorId": bob.device, "isUserVerified": true})
	bob.click("Verify with passkey")
	bob.sees("Approved — will be signed when the agent picks it up")
	bob.shotOfScreen("13-approved-phone-screen")
	yes.wait().requireRan(t)
	inTarget(t, "/tmp/approved", true)
	bob.reload()
	bob.sees("This request is already approved.", "Execution: final · succeeded (client-reported)", "bob — approve")
	if strings.Contains(bob.text(), "Verify with passkey") {
		t.Error("a decided request still asks for a proof")
	}
	bob.look("14-ran")

	// --- Deny ---
	no := run("denied")
	bob.review("/tmp/denied")
	bob.withPasskey("Deny", "Denied.")
	bob.look("15-denied")
	nothingRan(no, "denied", "was denied; nothing ran")
	bob.quiet(stepUpAsked)

	// --- The owner of the laptop can't approve for it ---
	alice := s.person(t, "alice")
	alice.signInWithCode()
	own := run("own")
	alice.review("/tmp/own")
	alice.sees("This is your own machine. Another operator must approve; you can deny.")
	if alice.buttonWorks("✓ Approve on web") {
		t.Error("the owner of the laptop can press Approve")
	}
	alice.look("16-own-machine")
	alice.click("Deny")
	alice.sees("Step-up required: enter your 6-digit code and submit again.")
	alice.types("Step-up confirmation code", alice.code())
	alice.click("Deny")
	alice.sees("Denied.")
	nothingRan(own, "own", "was denied; nothing ran")
	alice.quiet(stepUpAsked)

	// --- The admin denies everything ---
	warden := s.person(t, "warden")
	warden.signInWithCode()
	warden.addPasskey()
	one, two := run("one"), run("two")
	warden.review("/tmp/one")
	if warden.buttonWorks("✓ Approve on web") {
		t.Error("the admin, who has no vote, can press Approve")
	}
	warden.look("17-admin-request")
	eventually(t, "both requests", func() bool {
		warden.click("Pending")
		time.Sleep(300 * time.Millisecond)
		page := warden.text()
		return strings.Contains(page, "/tmp/one") && strings.Contains(page, "/tmp/two")
	})
	warden.look("18-pending-two")
	warden.click("Deny all pending…")
	warden.sees("Confirming will cancel 2 pending")
	warden.look("19-deny-all")
	warden.withPasskey("Confirm deny all", "Canceled 2.")
	warden.look("20-denied-all")
	nothingRan(one, "one", "was canceled before it was approved; nothing ran")
	nothingRan(two, "two", "was canceled before it was approved; nothing ran")
	warden.quiet("401 /ui/v2/deny-all/confirm")

	// --- An approval is taken back before the agent has picked it up ---
	late := run("late")
	bob.review("/tmp/late")
	a.paused(func() {
		bob.withPasskey("✓ Approve on web", "Approved")
		bob.click("Pending")
		bob.sees("awaiting pickup", "approved by bob")
		bob.look("21-live")
		bob.click("Revoke")
		bob.sees("Step-up required")
		bob.look("22-revoke")
		bob.click("Verify with passkey")
		bob.sees("Revoked. Nothing had been signed — it can no longer run.", "No live approvals.")
		bob.look("23-revoked")
	})
	nothingRan(late, "late", "Nothing ran.")

	// --- Machines, and the record of it all ---
	if out, err := exec.Command(fleetProgram(t, "", "sshgate-signer-server"), "--add-client", "bob-laptop", "--client-owner", "bob", "--db", s.path("state.db")).Output(); err != nil || len(out) < 20 {
		t.Fatalf("add a machine: %v", err)
	}
	bob.click("Clients")
	bob.sees("bob-laptop", "owner bob")
	bob.look("24-clients")
	bob.click("Revoke", "bob-laptop")
	bob.sees("Revoke bob-laptop?")
	bob.look("25-client-revoke")
	bob.click("Revoke with passkey")
	bob.sees("bob-laptop is revoked.", "by bob")
	bob.look("26-client-revoked")
	bob.click("Audit")
	bob.sees("try the hosted signer", "bob — approve", "bob — deny", "alice — deny", "warden", "canceled", "Revoked: ", "Approved, and the signer's list was changed.")
	bob.look("27-audit")
	bob.quiet(stepUpAsked)

	// --- Two approvals; one of the two is signed out in the middle ---
	s.server.stop()
	s.settings["REQUIRED_APPROVALS"] = "2"
	s.startServer()
	carol := s.person(t, "carol")
	carol.signInWithCode()
	carol.addPasskey()
	both := run("both")
	bob.review("/tmp/both")
	bob.sees("Required approvals: 2")
	bob.withPasskey("✓ Approve on web", "Recorded — awaiting more approvals.")
	bob.look("28-one-of-two")
	inTarget(t, "/tmp/both", false)
	carol.review("/tmp/both")
	carol.sees("bob — approve")
	carol.look("29-second")
	carol.do("Network.clearBrowserCookies", nil)
	carol.click("✓ Approve on web")
	carol.sees("Sign in to review")
	carol.signInWithPasskey()
	carol.review("/tmp/both")
	carol.withPasskey("✓ Approve on web", "Approved")
	both.wait().requireRan(t)
	inTarget(t, "/tmp/both", true)
	carol.quiet(stepUpAsked)

	// --- The server leaves the list ---
	bob.click("Servers")
	bob.click("Remove", "testuser")
	bob.sees("Remove web")
	bob.look("30-server-remove")
	bob.click("Remove with passkey")
	bob.sees("web is removed.", "No servers yet.")
	bob.look("31-server-removed")
	nothingRan(run("gone"), "gone", "web is not on the signer's list")
	bob.quiet(stepUpAsked)
}

// wrap changes the options of the next passkey questions of the pages that the
// window opens from now on, as a changed page could.
const wrap = `{
  const ask = CredentialsContainer.prototype.get;
  CredentialsContainer.prototype.get = function (options) { Object.assign(options.publicKey, %s); return ask.call(this, options); };
}`

// Sign-ins that must not work, and what the person reads then.
func TestHostedBrowserRefusals(t *testing.T) {
	s := newWebSigner(t, map[string]string{"SESSION_TTL": "20s"})
	bob := s.person(t, "bob")
	bob.signInWithCode()
	signedIn := time.Now()
	bob.addPasskey()

	// --- The session ends while the page is open ---
	bob.click("Pending")
	bob.sees("No pending requests.")
	time.Sleep(time.Until(signedIn.Add(21 * time.Second)))
	bob.click("Refresh")
	bob.sees("Sign in to review")
	bob.quiet("401 /ui/pending", "401 /ui/live")

	try := func(want string) {
		t.Helper()
		bob.open("login.html")
		bob.types("Operator", "bob")
		bob.click("Sign in with passkey")
		bob.sees(want)
		var status int
		if err := bob.eval("fetch('/ui/pending').then((answer) => answer.status)", &status); err != nil || status != 401 {
			t.Errorf("after the refused sign-in, the open requests answer %d (%v), want 401", status, err)
		}
	}
	control := func() {
		t.Helper()
		bob.signInWithPasskey()
		bob.click("Log out")
		bob.sees("Sign in to review")
		bob.taken()
	}
	changed := func(options string) (undo func()) {
		var script struct{ Identifier string }
		bob.do("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": fmt.Sprintf(wrap, options)}, &script)
		return func() {
			bob.do("Page.removeScriptToEvaluateOnNewDocument", map[string]any{"identifier": script.Identifier})
		}
	}
	control()

	// --- The device doesn't check who holds it ---
	bob.do("WebAuthn.setUserVerified", map[string]any{"authenticatorId": bob.device, "isUserVerified": false})
	try("No passkey was used")
	bob.quiet("401 /ui/pending")
	undo := changed("{userVerification: 'discouraged'}") // the browser lets it through
	try("The signer did not accept this passkey")
	bob.quiet("401 /ui/pending", "401 /auth/webauthn/login/finish")
	undo()
	bob.do("WebAuthn.setUserVerified", map[string]any{"authenticatorId": bob.device, "isUserVerified": true})
	control()

	// --- Nobody touches the device ---
	undo = changed("{timeout: 1000}")
	bob.do("WebAuthn.setAutomaticPresenceSimulation", map[string]any{"authenticatorId": bob.device, "enabled": false})
	try("No passkey was used: the prompt was closed or ran out of time")
	bob.look("40-no-passkey-used")
	bob.do("WebAuthn.setAutomaticPresenceSimulation", map[string]any{"authenticatorId": bob.device, "enabled": true})
	undo()
	control()

	// --- The pages at another address: as they are, and with the Origin changed ---
	time.Sleep(time.Minute) // the signer takes ten sign-in steps a minute
	backend, err := url.Parse("http://" + s.address)
	if err != nil {
		t.Fatal(err)
	}
	home := bob.origin
	for _, lie := range []bool{false, true} {
		other := httptest.NewUnstartedServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(backend)
			if lie && r.Out.Header.Get("Origin") != "" {
				r.Out.Header.Set("Origin", home)
			}
		}})
		other.TLS = &tls.Config{Certificates: []tls.Certificate{s.certificate}, MinVersion: tls.VersionTLS12}
		other.StartTLS()
		t.Cleanup(other.Close)
		_, port, err := net.SplitHostPort(other.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		bob.origin = "https://localhost:" + port
		if lie {
			try("The signer did not accept this passkey")
			bob.quiet("401 /ui/pending", "401 /auth/webauthn/login/finish")
		} else {
			try("forbidden origin")
			bob.quiet("401 /ui/pending", "403 /auth/webauthn/login/begin")
		}
	}
	bob.origin = home
	control()

	// --- A passkey that belongs to another site ---
	bob.do("WebAuthn.clearCredentials", map[string]any{"authenticatorId": bob.device})
	bob.do("WebAuthn.addCredential", map[string]any{"authenticatorId": bob.device, "credential": otherSitesPasskey(t)})
	try("No passkey was used")
}

// otherSitesPasskey is a passkey for example.com.
func otherSitesPasskey(t *testing.T) map[string]any {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"credentialId": base64.StdEncoding.EncodeToString([]byte("another site")), "isResidentCredential": true, "rpId": "example.com",
		"userHandle": base64.StdEncoding.EncodeToString([]byte("bob")), "privateKey": base64.StdEncoding.EncodeToString(private), "signCount": 1}
}

// The page stays open until nobody waits for the request any more. A request
// lives five minutes at least, and so does this test.
func TestHostedBrowserExpiredRequest(t *testing.T) {
	s := newWebSigner(t, nil)
	generateSSHKey(t)
	t.Cleanup(bootContainer(t))
	bob := s.person(t, "bob")
	bob.signInWithCode()
	bob.addPasskey()
	l := s.onTheList(t, bob, func() {
		bob.click("✓ CHECKS ON: enroll web")
		bob.sees("Step-up required")
		bob.click("Verify with passkey")
	})
	call := l.agent("").start("run", map[string]any{"alias": "web", "command": "touch /tmp/slept", "reason": "nobody answers"})
	bob.review("/tmp/slept")
	bob.taken()
	time.Sleep(5 * time.Minute)
	if answer := call.wait().text; !strings.Contains(answer, "expired before anyone approved it; nothing ran") {
		t.Errorf("the agent is told: %s", answer)
	}
	bob.click("✓ Approve on web")
	bob.sees("This request is already expired.")
	if bob.buttonWorks("✓ Approve on web") || bob.buttonWorks("Deny") {
		t.Error("the page still offers a vote on an expired request")
	}
	bob.look("50-expired")
	bob.quiet("409 /ui/v2/request/*/approve")
	bob.click("Pending")
	bob.sees("No pending requests.")
	inTarget(t, "/tmp/slept", false)
}
