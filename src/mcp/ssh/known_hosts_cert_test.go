package ssh_test

import (
	"context"
	cryptoed "crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sshlib "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

func newHostSigner(t *testing.T) sshlib.Signer {
	t.Helper()
	_, priv, err := cryptoed.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sshlib.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// certify returns a host certificate for host, signed by ca, as a signer.
func certify(t *testing.T, ca, host sshlib.Signer) sshlib.Signer {
	t.Helper()
	cert := &sshlib.Certificate{
		Key: host.PublicKey(), CertType: sshlib.HostCert, ValidPrincipals: []string{"127.0.0.1"},
		ValidBefore: sshlib.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := sshlib.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// certServer runs one command over a real handshake with a server that shows
// hostKey, against the known_hosts file at path.
type certServer struct {
	srv    *testServer
	client *sshpkg.Client
	path   string
}

func newCertServer(t *testing.T, hostKey sshlib.Signer) *certServer {
	t.Helper()
	keyPath, pub := generateClientKey(t)
	srv := newTestServerWithHostKey(t, pub, hostKey, func(string) ([]byte, []byte, int) { return []byte("ok"), nil, 0 })
	t.Cleanup(srv.stop)
	path := filepath.Join(t.TempDir(), "known_hosts")
	return &certServer{srv, &sshpkg.Client{KeyPath: keyPath, KnownHostsPath: path, Timeout: 5 * time.Second}, path}
}

func (s *certServer) connect() error {
	_, _, _, err := s.client.Run(context.Background(), s.srv.host, "tester", s.srv.port, "true")
	return err
}

func (s *certServer) pin(t *testing.T, key sshlib.PublicKey) {
	t.Helper()
	line := knownhosts.Line([]string{s.srv.listener.Addr().String()}, key) + "\n"
	if err := os.WriteFile(s.path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHostCertificateCountsAsItsKey(t *testing.T) {
	ca, host := newHostSigner(t), newHostSigner(t)
	cert := certify(t, ca, host)

	t.Run("first contact stores the key and later ones match it", func(t *testing.T) {
		s := newCertServer(t, cert)
		for i := range 3 {
			if err := s.connect(); err != nil {
				t.Fatalf("connection %d: %v", i+1, err)
			}
		}
		body, err := os.ReadFile(s.path)
		if err != nil {
			t.Fatal(err)
		}
		want := knownhosts.Line([]string{s.srv.listener.Addr().String()}, host.PublicKey()) + "\n"
		if string(body) != want {
			t.Errorf("known_hosts = %q; want only the plain key, %q", body, want)
		}
	})
	t.Run("another known server in the file does not block first contact", func(t *testing.T) {
		s := newCertServer(t, cert)
		other := knownhosts.Line([]string{"other.example:22"}, newHostSigner(t).PublicKey()) + "\n"
		if err := os.WriteFile(s.path, []byte(other), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.connect(); err != nil {
			t.Fatal(err)
		}
	})
	for name, stored := range map[string]sshlib.PublicKey{
		"the plain key is stored":               host.PublicKey(),
		"an older SSHGate stored a certificate": cert.PublicKey(),
		"a certificate from before its renewal": certify(t, newHostSigner(t), host).PublicKey(),
	} {
		t.Run(name, func(t *testing.T) {
			s := newCertServer(t, cert)
			s.pin(t, stored)
			if err := s.connect(); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("a stored certificate also matches the plain key", func(t *testing.T) {
		s := newCertServer(t, host)
		s.pin(t, cert.PublicKey())
		if err := s.connect(); err != nil {
			t.Fatal(err)
		}
	})
}

// The same authority certifies another key: neither the authority nor the names
// in the certificate may stand in for the key that was stored.
func TestHostCertificateVouchesForNoOtherKey(t *testing.T) {
	ca, host, other := newHostSigner(t), newHostSigner(t), newHostSigner(t)
	for name, stored := range map[string]sshlib.PublicKey{
		"plain key stored":   host.PublicKey(),
		"certificate stored": certify(t, ca, host).PublicKey(),
		"authority stored":   ca.PublicKey(),
	} {
		t.Run(name, func(t *testing.T) {
			s := newCertServer(t, certify(t, ca, other))
			s.pin(t, stored)
			err := s.connect()
			if !errors.Is(err, sshpkg.ErrHostKeyChanged) {
				t.Logf("err = %v; want ErrHostKeyChanged", err)
				t.Fatal("MUTATION-EFFECT host-certificate-vouches")
			}
			if !strings.Contains(err.Error(), sshpkg.Fingerprint(other.PublicKey())) {
				t.Errorf("err names no fingerprint that ssh-keygen would show: %v", err)
			}
		})
	}
}

// A person can put an authority on a @revoked line. Its certificates then don't
// get in by the key inside them.
func TestRevokedAuthorityRefusesItsCertificates(t *testing.T) {
	ca, host := newHostSigner(t), newHostSigner(t)
	s := newCertServer(t, certify(t, ca, host))
	line := "@revoked * " + string(sshlib.MarshalAuthorizedKey(ca.PublicKey()))
	if err := os.WriteFile(s.path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.connect(); err == nil {
		t.Fatal("a certificate of a revoked authority was accepted")
	}
}
