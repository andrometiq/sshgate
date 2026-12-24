package tools

import (
	"context"
	"crypto/rand"
	"net"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// The gate takes signed commands for the fingerprint of a host key, so sshgate
// add must register that one, also when sshd shows a certificate for the key.
func TestBootstrapRegistersKeyBehindHostCertificate(t *testing.T) {
	signer := func(id byte) ssh.Signer {
		s, err := ssh.NewSignerFromKey(ceremonyKey(id))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	host := signer(1)
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer(2)); err != nil {
		t.Fatal(err)
	}
	shown, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(shown)
	go func() {
		for {
			tcp, err := listener.Accept()
			if err != nil {
				return
			}
			if conn, _, _, err := ssh.NewServerConn(tcp, config); err == nil {
				_ = conn.Wait()
			}
		}
	}()

	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	for i := range 2 { // sshgate add connects more than once
		client, fingerprint, err := dialBootstrap(context.Background(), "127.0.0.1", listener.Addr().(*net.TCPAddr).Port,
			&ssh.ClientConfig{User: "u", HostKeyCallback: sshpkg.TOFU(knownHosts)})
		if err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		client.Close()
		if want := ssh.FingerprintSHA256(host.PublicKey()); fingerprint != want {
			t.Logf("connection %d: fingerprint = %s; want the host key's, %s", i+1, fingerprint, want)
			t.Fatal("MUTATION-EFFECT host-certificate-registered")
		}
	}
}
