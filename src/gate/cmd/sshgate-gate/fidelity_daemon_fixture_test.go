//go:build linux && jail_e2e

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
	"github.com/karthikeyan5/sshgate/internal/gatecandidate"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
)

type daemonFidelityFixture struct {
	ImageTag           string
	SteadyContainer    string
	SteadyLogNonce     string
	BigLogContainer    string
	BigLogEndNonce     string
	KubeConfigPath     string
	KubePodNonce       string
	KubeHits           *atomic.Int64
	NativeGateBin      string
	NativeGateSHA      string
	NativeIsCandidate  bool
	NativeDenyGateDir  string
	NativeAllowGateDir string
}

const ctrHelperSource = `package main

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	mode := os.Getenv("MODE")
	if mode == "biglog" {
		endNonce := os.Getenv("END_NONCE")
		// Emit >50 MiB of clean space-separated log lines (1022 bytes/line * 52000 lines = 53,144,000 B > 50 MiB).
		w := bufio.NewWriterSize(os.Stdout, 256*1024)
		line := strings.Repeat("worker status ok item ", 46)
		for i := 0; i < 52000; i++ {
			fmt.Fprintf(w, "%08d %s\n", i, line)
		}
		fmt.Fprintf(w, "%s\n", endNonce)
		_ = w.Flush()
		return
	}
	fmt.Println(os.Getenv("NONCE"))
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	<-ch
}
`

func setupDaemonFidelityFixture(t *testing.T, needBigLog bool) *daemonFidelityFixture {
	t.Helper()
	requireJail(t)
	if _, err := os.Stat("/usr/bin/docker"); err != nil {
		t.Fatalf("SETUP: /usr/bin/docker missing: %v", err)
	}
	if out, err := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "version").CombinedOutput(); err != nil {
		t.Fatalf("SETUP: docker daemon unreachable unjailed: %v\n%s", err, out)
	}

	cfg, err := gatecandidate.ConfigFromEnv()
	if err != nil {
		t.Fatalf("SETUP: gatecandidate.ConfigFromEnv: %v", err)
	}
	stageDir := t.TempDir()
	staged, err := gatecandidate.ResolveOrBuild(cfg, filepath.Join(stageDir, "sshgate-gate"), func(outPath string) error {
		src, err := cachedGateTool("sshgate-gate", func(cacheDst string) error {
			build := exec.Command("go", "build", "-trimpath", "-o", cacheDst, ".")
			build.Env = append(os.Environ(), "CGO_ENABLED=0")
			if out, err := build.CombinedOutput(); err != nil {
				return fmt.Errorf("build native gate: %v\n%s", err, out)
			}
			return nil
		})
		if err != nil {
			return err
		}
		return copyGateToolFile(src, outPath)
	})
	if err != nil {
		t.Fatalf("SETUP: gatecandidate.ResolveOrBuild: %v", err)
	}
	nativeBin := staged.Path
	nativeSHA := staged.SHA256
	isCand := staged.Role == gatecandidate.RoleReleaseCandidate

	gateRoot, err := os.MkdirTemp("/tmp", "sgd-")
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
	if out, err := exec.Command(filepath.Join(allowDir, "gate"), "doctor", "--pin", "--net=allow").CombinedOutput(); err != nil {
		t.Fatalf("SETUP: gate doctor --pin --net=allow: %v\n%s", err, out)
	}

	// Build offline FROM scratch Docker helper image.
	imgCtx := t.TempDir()
	srcDir := filepath.Join(imgCtx, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("SETUP: mkdir ctrhelper src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module ctrhelper\ngo 1.21\n"), 0o644); err != nil {
		t.Fatalf("SETUP: write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(ctrHelperSource), 0o644); err != nil {
		t.Fatalf("SETUP: write main.go: %v", err)
	}
	helperBin := filepath.Join(imgCtx, "ctrhelper")
	buildHelper := exec.Command("go", "build", "-trimpath", "-o", helperBin, ".")
	buildHelper.Dir = srcDir
	buildHelper.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := buildHelper.CombinedOutput(); err != nil {
		t.Fatalf("SETUP: build ctrhelper: %v\n%s", err, out)
	}
	dockerfile := "FROM scratch\nCOPY ctrhelper /ctrhelper\nENTRYPOINT [\"/ctrhelper\"]\n"
	if err := os.WriteFile(filepath.Join(imgCtx, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatalf("SETUP: write Dockerfile: %v", err)
	}

	tag := fmt.Sprintf("sshgate-fid-helper:%d", os.Getpid())
	if out, err := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "build", "-q", "-t", tag, imgCtx).CombinedOutput(); err != nil {
		t.Fatalf("SETUP: docker build helper image: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "rmi", "-f", tag).Run()
	})

	steadyName := fmt.Sprintf("sg-fid-ctr-%d-%d", os.Getpid(), time.Now().UnixNano()%100000)
	steadyNonce := fmt.Sprintf("docker-log-nonce-%d", os.Getpid())
	if out, err := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "run", "-d", "--name", steadyName, "-e", "MODE=steady", "-e", "NONCE="+steadyNonce, tag).CombinedOutput(); err != nil {
		t.Fatalf("SETUP: docker run steady container: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "rm", "-f", steadyName).Run()
	})
	// Wait briefly until steadyNonce appears in docker logs.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "logs", steadyName).CombinedOutput()
		if err == nil && strings.Contains(string(out), steadyNonce) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	bigName := ""
	bigNonce := fmt.Sprintf("biglog-end-nonce-%d", os.Getpid())
	if needBigLog {
		bigName = fmt.Sprintf("sg-fid-biglog-%d-%d", os.Getpid(), time.Now().UnixNano()%100000)
		if out, err := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "run", "-d", "--name", bigName, "-e", "MODE=biglog", "-e", "END_NONCE="+bigNonce, tag).CombinedOutput(); err != nil {
			t.Fatalf("SETUP: docker run 50MiB log container: %v\n%s", err, out)
		}
		t.Cleanup(func() {
			_ = exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "rm", "-f", bigName).Run()
		})
		if out, err := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "wait", bigName).CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
			t.Fatalf("SETUP: 50MiB log container did not exit 0: err=%v out=%q", err, out)
		}
	}

	kubeHits := &atomic.Int64{}
	kubeNonce := fmt.Sprintf("sg-kube-pod-%d", os.Getpid())
	kubeConfig := startLocalKubeAPIServer(t, kubeNonce, kubeHits)

	return &daemonFidelityFixture{
		ImageTag:           tag,
		SteadyContainer:    steadyName,
		SteadyLogNonce:     steadyNonce,
		BigLogContainer:    bigName,
		BigLogEndNonce:     bigNonce,
		KubeConfigPath:     kubeConfig,
		KubePodNonce:       kubeNonce,
		KubeHits:           kubeHits,
		NativeGateBin:      nativeBin,
		NativeGateSHA:      nativeSHA,
		NativeIsCandidate:  isCand,
		NativeDenyGateDir:  denyDir,
		NativeAllowGateDir: allowDir,
	}
}

func startLocalKubeAPIServer(t *testing.T, podNonce string, hits *atomic.Int64) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("SETUP: kube ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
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
		t.Fatalf("SETUP: kube cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("SETUP: kube key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(caPEM, keyPEM)
	if err != nil {
		t.Fatalf("SETUP: kube tls keypair: %v", err)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("SETUP: kube tls listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"` + ln.Addr().String() + `"}]}`))
	})
	mux.HandleFunc("/apis", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"APIGroupList","apiVersion":"v1","groups":[]}`))
	})
	mux.HandleFunc("/api/v1", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","verbs":["get","list","watch"]}]}`))
	})
	mux.HandleFunc("/api/v1/namespaces/default/pods", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":%q,"namespace":"default"},"spec":{"containers":[{"name":"app","image":"scratch"}]},"status":{"phase":"Running"}}]}`, podNonce)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	kcDir, err := os.MkdirTemp("/tmp", "sshgate-kube-")
	if err != nil {
		t.Fatalf("SETUP: mktemp kube: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(kcDir) })
	kcPath := filepath.Join(kcDir, "kubeconfig")
	kcBody := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: local
  cluster:
    server: https://%s
    certificate-authority-data: %s
contexts:
- name: local
  context:
    cluster: local
    user: local
current-context: local
users:
- name: local
  user:
    token: test-only-token
`, ln.Addr().String(), base64.StdEncoding.EncodeToString(caPEM))
	if err := os.WriteFile(kcPath, []byte(kcBody), 0o644); err != nil {
		t.Fatalf("SETUP: write kubeconfig: %v", err)
	}
	return kcPath
}

func (f *daemonFidelityFixture) runDaemonProduct(t *testing.T, abi, line string, expectDaemon bool, allowNet bool, timeout time.Duration) fidelity.ChannelResult {
	t.Helper()
	wireLine := line
	if allowNet {
		wireLine = "SSHGATE_READ1 confined,net " + line
	}
	verifyAudit := func(gateDir string, beforeCount int, res fidelity.ChannelResult) {
		t.Helper()
		recs := auditRecords(t, gateDir)
		if len(recs) != beforeCount+1 {
			t.Fatalf("%s daemon/go-cli run %q appended %d audit records (want 1); stderr=%q", abi, line, len(recs)-beforeCount, res.Stderr)
		}
		rec := recs[len(recs)-1]
		wantEnf := "kernel"
		wantNet := allowNet
		if expectDaemon {
			wantEnf = "daemon-read"
			wantNet = false
		}
		if rec["enforcement"] != wantEnf || rec["profile"] != "ro-v1" {
			t.Fatalf("%s run %q audited enforcement=%v profile=%v, want %s/ro-v1 (audit=%v stderr=%q)",
				abi, line, rec["enforcement"], rec["profile"], wantEnf, rec, res.Stderr)
		}
		if netVal, _ := rec["net"].(bool); netVal != wantNet {
			t.Fatalf("%s run %q audited net=%v, want %v (audit=%v)", abi, line, rec["net"], wantNet, rec)
		}
		if dr, _ := rec["deny_reason"].(string); dr != "" {
			t.Fatalf("%s run %q denied at gate boundary (deny_reason=%q, audit=%v)", abi, line, dr, rec)
		}
	}
	if abi == "native" {
		gateDir := f.NativeDenyGateDir
		if allowNet {
			gateDir = f.NativeAllowGateDir
		}
		before := countAuditLines(gateDir)
		cmd := exec.Command(filepath.Join(gateDir, "gate"))
		cmd.Dir = "/"
		cmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND="+wireLine)
		res, err := fidelity.RunBounded(t.Context(), cmd, timeout)
		if err != nil {
			t.Fatalf("native gate daemon run %q failed: %v", line, err)
		}
		verifyAudit(gateDir, before, res)
		return res
	}
	abi1Mu.Lock()
	defer abi1Mu.Unlock()
	gateDir := t.TempDir()
	withGateDir(t, gateDir)
	if allowNet {
		pinBytes := confine.Pin{Profile: confine.ProfileROv1, Net: true}.Canonical()
		if err := os.WriteFile(filepath.Join(gateDir, confine.PinFile), pinBytes, 0o600); err != nil {
			t.Fatalf("SETUP: write abi1 pin: %v", err)
		}
	}
	prevSpec := readSpecHook
	readSpecHook = func(spec *confine.Spec) { spec.ForceABI = 1 }
	defer func() { readSpecHook = prevSpec }()
	code, stdout, stderr := runWith(t, wireLine)
	res := fidelity.ChannelResult{Exit: code, Stdout: stdout, Stderr: stderr}
	verifyAudit(gateDir, 0, res)
	return res
}
