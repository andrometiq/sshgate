//go:build linux && jail_e2e

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
	"github.com/karthikeyan5/sshgate/internal/gatecandidate"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
)

type ordinaryFidelityFixture struct {
	TmpDir        string
	HomeDir       string
	HomeFileBase  string
	GitDir        string
	FollowFile    string
	LocateDB      string
	UserName      string
	SelfPID       string
	VictimBin     string
	VictimComm    string
	TCP4Port      string
	SocketAnchors []string
	DNSPort       string
	DNSHits       *atomic.Int64
	TLSCA         string
	HTTPSURL      string
	HTTPNonce     string
	HTTPHits      *atomic.Int64
	JournalUntil  string

	NativeGateBin      string
	NativeGateSHA      string
	NativeIsCandidate  bool
	NativeDenyGateDir  string
	NativeAllowGateDir string
}

func setupOrdinaryFidelityFixture(t *testing.T) *ordinaryFidelityFixture {
	t.Helper()
	requireJail(t)

	// Resolve production gate binary (candidate mode strictly reuses verified bytes;
	// source mode builds once).
	cfg, err := gatecandidate.ConfigFromEnv()
	if err != nil {
		t.Fatalf("SETUP: gatecandidate.ConfigFromEnv: %v", err)
	}
	stageDir := t.TempDir()
	staged, err := gatecandidate.ResolveOrBuild(cfg, filepath.Join(stageDir, "sshgate-gate"), func(outPath string) error {
		build := exec.Command("go", "build", "-trimpath", "-o", outPath, ".")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("build native gate: %v\n%s", err, out)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("SETUP: gatecandidate.ResolveOrBuild: %v", err)
	}
	nativeBin := staged.Path
	nativeSHA := staged.SHA256
	isCand := staged.Role == gatecandidate.RoleReleaseCandidate

	// Stage two gate dirs under short /tmp paths so doctor's rehearsal Unix socket
	// stays well below the 107-byte sun_path limit.
	gateRoot, err := os.MkdirTemp("/tmp", "sgf-")
	if err != nil {
		t.Fatalf("SETUP: mktemp gateRoot: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(gateRoot) })
	denyDir := filepath.Join(gateRoot, "d")
	allowDir := filepath.Join(gateRoot, "a")
	for _, d := range []string{denyDir, allowDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("SETUP: mkdir %s: %v", d, err)
		}
		copyExecFile(t, nativeBin, filepath.Join(d, "gate"))
	}
	// Pin allowDir with real `gate doctor --pin --net=allow` so SSHGATE_READ1 confined,net works natively.
	pinCmd := exec.Command(filepath.Join(allowDir, "gate"), "doctor", "--pin", "--net=allow")
	if out, err := pinCmd.CombinedOutput(); err != nil {
		t.Fatalf("SETUP: gate doctor --pin --net=allow failed: %v\n%s", err, out)
	}

	tmpDir, err := os.MkdirTemp("/tmp", "sshgate-fullfid-")
	if err != nil {
		t.Fatalf("SETUP: mktemp /tmp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(tmpDir) })

	// Seeded text/file/logdir fixtures.
	mustWrite := func(rel, body string) {
		p := filepath.Join(tmpDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("SETUP: mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("SETUP: write %s: %v", p, err)
		}
	}
	mustWrite("hosts", "127.0.0.1 localhost\n10.0.0.1 foo-canary\n10.0.0.2 third-line\n")
	mustWrite("syslog", "Dec 19 01:00:00 host app: syslog-canary ok\n")
	mustWrite("services", "ssh 22/tcp\nhttp 80/tcp\nhttps 443/tcp\n")
	mustWrite("passwd", "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n")
	mustWrite("list", "alpha\nalpha\nbeta\ngamma\n")
	mustWrite("a.txt", "alpha\nbeta-old\n")
	mustWrite("b.txt", "alpha\nbeta-new\n")
	mustWrite("x", "first\nfoo-in-x\nlast\n")
	mustWrite("visible", "smoke-canary\n")
	mustWrite("logdir/access.log", "2026-12-19 error-canary request\n")
	mustWrite("logdir/error.log", "2026-12-19 error-canary worker\n")
	mustWrite("logdir/archive.gz", "gz-placeholder\n")
	mustWrite("follow.log", "initial-follow-line\n")
	if err := os.Symlink(filepath.Join(tmpDir, "hosts"), filepath.Join(tmpDir, "link-target")); err != nil {
		t.Fatalf("SETUP: symlink: %v", err)
	}

	// Home relative file fixture.
	homeDir, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("SETUP: home dir: %v", err)
	}
	homeFile, err := os.CreateTemp(homeDir, ".sshgate-fullfid-")
	if err != nil {
		t.Fatalf("SETUP: home canary: %v", err)
	}
	_, _ = homeFile.WriteString("home-canary\n")
	_ = homeFile.Close()
	t.Cleanup(func() { os.Remove(homeFile.Name()) })

	// Seeded Git repo with 2 commits, untracked file, stash@{0}, and user.name config.
	gitDir := filepath.Join(tmpDir, "repo")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatalf("SETUP: mkdir git: %v", err)
	}
	runGit := func(args ...string) {
		c := exec.Command("git", args...)
		c.Dir = gitDir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("SETUP: git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	runGit("config", "user.name", "SSHGate Fidelity")
	runGit("config", "user.email", "fidelity@example.invalid")
	mustWrite("repo/tracked.txt", "commit-one-line\n")
	runGit("add", "tracked.txt")
	runGit("commit", "-q", "-m", "first-commit")
	mustWrite("repo/tracked.txt", "commit-one-line\ncommit-two-line\n")
	runGit("add", "tracked.txt")
	runGit("commit", "-q", "-m", "second-commit")
	// Create a real stash@{0} entry!
	mustWrite("repo/tracked.txt", "commit-one-line\ncommit-two-line\nstash-line\n")
	runGit("stash", "push", "-q", "-m", "fid-stash")
	mustWrite("repo/untracked.txt", "untracked-canary\n")

	// Prepare a uniquely named sleep executable copy; ps/pgrep rows launch a
	// fresh sleeper per row so in-process abi1 subreaper cleanup from earlier
	// rows can never reap it.
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatalf("SETUP: sleep missing: %v", err)
	}
	sleepBytes, err := os.ReadFile(sleepPath)
	if err != nil {
		t.Fatalf("SETUP: read sleep: %v", err)
	}
	victim, err := os.CreateTemp(tmpDir, "sg")
	if err != nil {
		t.Fatalf("SETUP: temp victim: %v", err)
	}
	_ = victim.Close()
	if err := os.WriteFile(victim.Name(), sleepBytes, 0o755); err != nil {
		t.Fatalf("SETUP: write victim: %v", err)
	}
	_ = os.Chmod(victim.Name(), 0o755)

	// Held IPv4 + IPv6 TCP listeners and an established TCPv4 connection.
	var anchors []string
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("SETUP: tcp4 listen: %v", err)
	}
	t.Cleanup(func() { l4.Close() })
	tcp4Port := strconv.Itoa(l4.Addr().(*net.TCPAddr).Port)
	anchors = append(anchors, l4.Addr().String())
	c4, err := net.DialTimeout("tcp4", l4.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("SETUP: tcp4 dial: %v", err)
	}
	t.Cleanup(func() { c4.Close() })
	_ = l4.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	s4, err := l4.Accept()
	if err != nil {
		t.Fatalf("SETUP: tcp4 accept: %v", err)
	}
	t.Cleanup(func() { s4.Close() })
	anchors = append(anchors, c4.LocalAddr().String())
	if l6, err := net.Listen("tcp6", "[::]:0"); err == nil {
		t.Cleanup(func() { l6.Close() })
		anchors = append(anchors, strconv.Itoa(l6.Addr().(*net.TCPAddr).Port))
	}

	// Disposable local UDP DNS responder answering `A` queries with 127.0.0.42.
	dnsHits := &atomic.Int64{}
	dnsPort := startLocalDNSServer(t, dnsHits)

	// Disposable local HTTPS server with temporary self-signed CA cert for 127.0.0.1.
	httpHits := &atomic.Int64{}
	httpNonce := fmt.Sprintf("fid-http-nonce-%d", os.Getpid())
	caPath, httpsURL := startLocalHTTPSServer(t, tmpDir, httpNonce, httpHits)

	// Optional locate DB fixture (built via updatedb if plocate/mlocate is present).
	locateDB := filepath.Join(tmpDir, "locate.db")
	mustWrite("locatedir/nginx.conf", "worker_processes 1;\n")
	if upd, err := exec.LookPath("updatedb"); err == nil {
		_ = exec.Command(upd, "-l", "0", "-U", filepath.Join(tmpDir, "locatedir"), "-o", locateDB).Run()
	}

	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("SETUP: user.Current: %v", err)
	}

	return &ordinaryFidelityFixture{
		TmpDir:             tmpDir,
		HomeDir:            homeDir,
		HomeFileBase:       filepath.Base(homeFile.Name()),
		GitDir:             gitDir,
		FollowFile:         filepath.Join(tmpDir, "follow.log"),
		LocateDB:           locateDB,
		UserName:           curUser.Username,
		SelfPID:            strconv.Itoa(os.Getpid()),
		VictimBin:          victim.Name(),
		VictimComm:         filepath.Base(victim.Name()),
		TCP4Port:           tcp4Port,
		SocketAnchors:      anchors,
		DNSPort:            dnsPort,
		DNSHits:            dnsHits,
		TLSCA:              caPath,
		HTTPSURL:           httpsURL,
		HTTPNonce:          httpNonce,
		HTTPHits:           httpHits,
		JournalUntil:       strconv.FormatInt(time.Now().Unix(), 10),
		NativeGateBin:      nativeBin,
		NativeGateSHA:      nativeSHA,
		NativeIsCandidate:  isCand,
		NativeDenyGateDir:  denyDir,
		NativeAllowGateDir: allowDir,
	}
}

func copyExecFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("SETUP: read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatalf("SETUP: write %s: %v", dst, err)
	}
}

func startLocalDNSServer(t *testing.T, hits *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("SETUP: listen local UDP DNS: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			hits.Add(1)
			// Build minimal valid DNS response answering the first question with A 127.0.0.42.
			req := buf[:n]
			qEnd := 12
			for qEnd < n && req[qEnd] != 0 {
				qEnd += int(req[qEnd]) + 1
			}
			qEnd += 5 // null label + qtype(2) + qclass(2)
			if qEnd > n {
				continue
			}
			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, req[0], req[1])        // TxID
			resp = append(resp, 0x81, 0x80)            // standard response, no error
			resp = append(resp, 0x00, 0x01)            // QDCOUNT=1
			resp = append(resp, 0x00, 0x01)            // ANCOUNT=1
			resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
			resp = append(resp, req[12:qEnd]...)       // Question section
			// Answer: pointer to offset 12, TYPE=A(1), CLASS=IN(1), TTL=60, RDLENGTH=4, 127.0.0.42
			ans := []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 42}
			resp = append(resp, ans...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
}

func startLocalHTTPSServer(t *testing.T, dir, nonce string, hits *atomic.Int64) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("SETUP: generate ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("SETUP: create self-signed cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("SETUP: marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caPath := filepath.Join(dir, "local-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("SETUP: write CA pem: %v", err)
	}
	cert, err := tls.X509KeyPair(caPEM, keyPEM)
	if err != nil {
		t.Fatalf("SETUP: x509 key pair: %v", err)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("SETUP: tls listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "%s\n", nonce)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	_ = binary.BigEndian
	return caPath, "https://" + ln.Addr().String()
}

// projectControlIdentityForPS projects only unjailed control output for userns
// single-ID mapping (identical to smoke's projectIdentity for ps aux).
func projectControlIdentityForPS(t *testing.T, output string) string {
	t.Helper()
	if os.Getuid() == 0 {
		return output
	}
	own, err := user.Current()
	if err != nil {
		t.Fatalf("SETUP: user.Current: %v", err)
	}
	ovUIDBytes, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil {
		t.Fatalf("SETUP: overflowuid: %v", err)
	}
	uid := strings.TrimSpace(string(ovUIDBytes))
	otherUser := uid
	if u, err := user.LookupId(uid); err == nil {
		otherUser = u.Username
	}
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) >= 11 && f[1] != "PID" {
			u := f[0]
			if u != own.Uid && u != own.Username && !(strings.HasSuffix(u, "+") && strings.HasPrefix(own.Username, strings.TrimSuffix(u, "+"))) {
				f[0] = otherUser
				lines[i] = strings.Join(f, " ")
			}
		}
	}
	return strings.Join(lines, "\n")
}

// projectControlIdentityForID projects unmapped supplementary GIDs in `id`
// control output to overflowgid (exact single-ID userns mapping behavior).
func projectControlIdentityForID(t *testing.T, output string) string {
	t.Helper()
	// On SELinux-enforcing hosts, remounting /sys/fs/selinux read-only inside
	// the jail causes libselinux is_selinux_enabled() to report disabled, so
	// `id` omits the trailing ` context=...` field while uid/gid/groups match.
	if before, _, hasCtx := strings.Cut(strings.TrimSuffix(output, "\n"), " context="); hasCtx {
		output = before + "\n"
	}
	if os.Getuid() == 0 {
		return output
	}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatalf("SETUP: LookupGroupId: %v", err)
	}
	ovGIDBytes, err := os.ReadFile("/proc/sys/kernel/overflowgid")
	if err != nil {
		t.Fatalf("SETUP: overflowgid: %v", err)
	}
	gid := strings.TrimSpace(string(ovGIDBytes))
	otherGroup := gid
	if g, err := user.LookupGroupId(gid); err == nil {
		otherGroup = g.Name
	}
	trimmed := strings.TrimSuffix(output, "\n")
	prefix, groups, ok := strings.Cut(trimmed, " groups=")
	if !ok {
		return output
	}
	var projected []string
	seen := map[string]bool{}
	for _, entry := range strings.Split(groups, ",") {
		number, _, _ := strings.Cut(entry, "(")
		if number != group.Gid {
			entry = gid
			if otherGroup != gid {
				entry += "(" + otherGroup + ")"
			}
		}
		if !seen[entry] {
			projected = append(projected, entry)
			seen[entry] = true
		}
	}
	out := prefix + " groups=" + strings.Join(projected, ",")
	if strings.HasSuffix(output, "\n") {
		out += "\n"
	}
	return out
}

// abi1Mu serializes in-process readSpecHook / gateDirFn overrides used in abi1 runs.
var abi1Mu sync.Mutex

// runGateProduct runs line through the real gate binary (native) or guarded
// in-process gate with ForceABI=1 (abi1), enforcing audit/confinement facts so
// a silent fallback to classifier-only can never pass as confined fidelity.
func (f *ordinaryFidelityFixture) runGateProduct(t *testing.T, abi, cwd, line string, extraEnv map[string]string, allowNet bool) fidelity.ChannelResult {
	t.Helper()
	wireLine := line
	if allowNet {
		wireLine = "SSHGATE_READ1 confined,net " + line
	}
	verifyAudit := func(gateDir string, beforeCount int, res fidelity.ChannelResult) {
		t.Helper()
		recs := auditRecords(t, gateDir)
		if len(recs) != beforeCount+1 {
			t.Fatalf("%s gate run %q appended %d audit records (want 1); stderr=%q", abi, line, len(recs)-beforeCount, res.Stderr)
		}
		rec := recs[len(recs)-1]
		if rec["enforcement"] != "kernel" || rec["profile"] != "ro-v1" {
			t.Fatalf("%s gate run %q did not run in kernel ro-v1 jail (possible fallback!): audit=%v stderr=%q", abi, line, rec, res.Stderr)
		}
		if netVal, _ := rec["net"].(bool); netVal != allowNet {
			t.Fatalf("%s gate run %q audit net=%v, want %v (audit=%v)", abi, line, rec["net"], allowNet, rec)
		}
		if dr, _ := rec["deny_reason"].(string); dr != "" {
			t.Fatalf("%s gate run %q was denied at gate boundary (deny_reason=%q, audit=%v)", abi, line, dr, rec)
		}
	}
	if abi == "native" {
		gateDir := f.NativeDenyGateDir
		if allowNet {
			gateDir = f.NativeAllowGateDir
		}
		before := countAuditLines(gateDir)
		cmd := exec.Command(filepath.Join(gateDir, "gate"))
		cmd.Dir = cwd
		env := append(os.Environ(), "SSH_ORIGINAL_COMMAND="+wireLine)
		for k, v := range extraEnv {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
		res, err := fidelity.RunBounded(t.Context(), cmd, 25*time.Second)
		if err != nil {
			t.Fatalf("native gate product run %q failed: %v", line, err)
		}
		verifyAudit(gateDir, before, res)
		return res
	}

	// Guarded forced-ABI1 product route.
	abi1Mu.Lock()
	defer abi1Mu.Unlock()
	gateDir := t.TempDir()
	withGateDir(t, gateDir)
	if allowNet {
		// Write a valid net=allow pin for the forced-ABI1 guarded route.
		pinBytes := confine.Pin{Profile: confine.ProfileROv1, Net: true}.Canonical()
		if err := os.WriteFile(filepath.Join(gateDir, confine.PinFile), pinBytes, 0o600); err != nil {
			t.Fatalf("SETUP: write abi1 pin: %v", err)
		}
	}
	prevSpec := readSpecHook
	readSpecHook = func(spec *confine.Spec) {
		spec.ForceABI = 1
		spec.Cwd = cwd
	}
	defer func() { readSpecHook = prevSpec }()
	for k, v := range extraEnv {
		t.Setenv(k, v)
	}
	origWD, _ := os.Getwd()
	if cwd != "" {
		_ = os.Chdir(cwd)
		defer func() { _ = os.Chdir(origWD) }()
	}
	code, stdout, stderr := runWith(t, wireLine)
	res := fidelity.ChannelResult{Exit: code, Stdout: stdout, Stderr: stderr}
	verifyAudit(gateDir, 0, res)
	return res
}

func countAuditLines(gateDir string) int {
	b, err := os.ReadFile(filepath.Join(gateDir, "audit.log"))
	if err != nil {
		return 0
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return 0
	}
	return strings.Count(trimmed, "\n") + 1
}
