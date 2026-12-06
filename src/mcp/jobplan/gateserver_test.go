package jobplan

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	sshlib "golang.org/x/crypto/ssh"
)

// sshEndpoint is a host key, a client that trusts it on first use, and a
// loopback listener for an in-process SSH peer.
func sshEndpoint(t *testing.T) (sshlib.Signer, *gatessh.Client, net.Listener) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sshlib.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return signer, &gatessh.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(dir, "known_hosts"), Timeout: 5 * time.Second}, listener
}

type gateReply struct {
	stdout, stderr []byte
	exit           uint32
	noExit         bool // close the channel without an exit status
	hang           bool // answer nothing until the client goes away
}

// gateServer plays a gate over real SSH: each exec drains stdin, records it,
// and answers with script's reply. It counts connections and exec requests.
type gateServer struct {
	client       *gatessh.Client
	port         int
	conns, execs atomic.Int32
	mu           sync.Mutex
	stdins       [][]byte
	onAccept     func() // runs before each SSH handshake
}

func (s *gateServer) setOnAccept(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onAccept = f
}

func (s *gateServer) received() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stdins
}

func newGateServer(t *testing.T, script func(command string, stdin []byte) gateReply) *gateServer {
	t.Helper()
	host, client, listener := sshEndpoint(t)
	s := &gateServer{client: client, port: listener.Addr().(*net.TCPAddr).Port}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			tcp, err := listener.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			s.mu.Lock()
			hook := s.onAccept
			s.mu.Unlock()
			if hook != nil {
				hook()
			}
			s.serve(tcp, host, script)
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	return s
}

func (s *gateServer) serve(tcp net.Conn, host sshlib.Signer, script func(string, []byte) gateReply) {
	defer tcp.Close()
	cfg := &sshlib.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(host)
	conn, channels, requests, err := sshlib.NewServerConn(tcp, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go sshlib.DiscardRequests(requests)
	for incoming := range channels {
		channel, requests, err := incoming.Accept()
		if err != nil {
			return
		}
		for request := range requests {
			var exec struct{ Command string }
			if request.Type != "exec" || sshlib.Unmarshal(request.Payload, &exec) != nil {
				_ = request.Reply(false, nil)
				continue
			}
			s.execs.Add(1)
			_ = request.Reply(true, nil)
			stdin, _ := io.ReadAll(channel)
			s.mu.Lock()
			s.stdins = append(s.stdins, stdin)
			s.mu.Unlock()
			reply := script(exec.Command, stdin)
			if reply.hang {
				_ = conn.Wait()
				return
			}
			_, _ = channel.Write(reply.stdout)
			_, _ = channel.Stderr().Write(reply.stderr)
			if !reply.noExit {
				_, _ = channel.SendRequest("exit-status", false, sshlib.Marshal(struct{ Status uint32 }{reply.exit}))
			}
			_ = channel.Close()
			break
		}
	}
}
