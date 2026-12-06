package mcp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	sshlib "golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/livelog"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// signedNetCapability routes a network read to the signed path: the gate can
// hold network grants under kernel confinement, but no pinned confined-net
// envelope is offered, so the MCP asks the signer.
const signedNetCapability = `{"v":1,"enforcement":"kernel","pinned":false,"net":false,"net_grants":true,"label":"ready","reason":""}`

// execRejectingServer is an in-process x/crypto/ssh server that answers the
// SSHGATE_JAIL probe and rejects every other exec request, recording it.
type execRejectingServer struct {
	ln    net.Listener
	port  int
	mu    sync.Mutex
	execs []string
	wg    sync.WaitGroup
}

func startExecRejectingServer(t *testing.T, client sshlib.PublicKey) *execRejectingServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := sshlib.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &sshlib.ServerConfig{PublicKeyCallback: func(_ sshlib.ConnMetadata, key sshlib.PublicKey) (*sshlib.Permissions, error) {
		if bytes.Equal(key.Marshal(), client.Marshal()) {
			return &sshlib.Permissions{}, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &execRejectingServer{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(conn, cfg)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); s.wg.Wait() })
	return s
}

func (s *execRejectingServer) serve(conn net.Conn, cfg *sshlib.ServerConfig) {
	defer conn.Close()
	sconn, chans, reqs, err := sshlib.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go sshlib.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(sshlib.UnknownChannelType, "session only")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		for req := range requests {
			if req.Type != "exec" {
				req.Reply(false, nil)
				continue
			}
			var exec struct{ Command string }
			if sshlib.Unmarshal(req.Payload, &exec) != nil {
				req.Reply(false, nil)
				continue
			}
			if exec.Command == "SSHGATE_JAIL" {
				req.Reply(true, nil)
				io.WriteString(ch, signedNetCapability+"\n")
				ch.SendRequest("exit-status", false, sshlib.Marshal(struct{ Status uint32 }{0}))
				break
			}
			s.mu.Lock()
			s.execs = append(s.execs, exec.Command)
			s.mu.Unlock()
			req.Reply(false, nil) // the exec request is rejected
		}
		ch.Close()
	}
}

func (s *execRejectingServer) rejected() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.execs...)
}

// envelopeSign is the v1 signer: one real-shaped envelope per call.
type envelopeSign struct {
	fakeSign
	mu       sync.Mutex
	calls    [][]signpkg.CmdReq
	envelope string
}

func (e *envelopeSign) Sign(_ context.Context, _ string, cmds []signpkg.CmdReq) (signpkg.SignResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, append([]signpkg.CmdReq(nil), cmds...))
	return signpkg.SignResult{Signed: []signpkg.Signed{{Sig: e.envelope}}, AuthMode: "human"}, nil
}

// TestRunNetworkSSHErrorsCommandFree (A13b c8, review-1 #1): when the host
// rejects the exec request of a signed network read (run network:true, and
// reveal+network), neither the error, the RunOutput, the MCP tool result
// through server.go, the server log nor the live log carries SSHGATE_SIG:, the
// signature or payload base64, or the command; the single v1 Sign call and the
// network envelope are unchanged.
func TestRunNetworkSSHErrorsCommandFree(t *testing.T) {
	const command = "cat /srv/app/commandfree-probe.txt"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := sshlib.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	clientPub, err := sshlib.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	for _, reveal := range []bool{false, true} {
		name := "network"
		if reveal {
			name = "reveal+network"
		}
		t.Run(name, func(t *testing.T) {
			srv := startExecRejectingServer(t, clientPub)
			sig := make([]byte, ed25519.SignatureSize)
			rand.Read(sig)
			envelope, err := sigwire.EncodeSigned(sig, sigwire.SigPayload{Cmd: command, TS: time.Now().Unix(), Exp: time.Now().Add(time.Minute).Unix(),
				Nonce: "commandfree-nonce", Host: "SHA256:host", Reveal: reveal, Net: true})
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.SplitN(strings.TrimPrefix(envelope, "SSHGATE_SIG:"), ":", 2)
			secrets := map[string]string{"envelope prefix": "SSHGATE_SIG:", "signature base64": parts[0], "payload base64": parts[1], "command": command}

			servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := servers.Add("net", registry.Entry{Host: "127.0.0.1", Port: srv.port, User: "u", Fingerprint: "SHA256:host", AddedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			signer := &envelopeSign{envelope: envelope}
			runner := &tools.Runner{Servers: servers, Sign: signer,
				SSH: &gatessh.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"), Timeout: 5 * time.Second}}
			in := tools.RunInput{Alias: "net", Command: command, Network: true, Reveal: reveal, Reason: "read the probe file over the network"}
			leaks := func(where, text string) {
				t.Helper()
				for label, secret := range secrets {
					if strings.Contains(text, secret) {
						t.Errorf("%s carries the %s: %q", where, label, text)
					}
				}
			}
			checkDispatch := func(calls int) {
				t.Helper()
				signer.mu.Lock()
				defer signer.mu.Unlock()
				if len(signer.calls) != calls || len(signer.calls[calls-1]) != 1 {
					t.Fatalf("Sign calls %d; want %d with one command each", len(signer.calls), calls)
				}
				c := signer.calls[calls-1][0]
				if c.Cmd != command || !c.Net || c.Reveal != reveal || c.Server != "net" || c.Host != "SHA256:host" {
					t.Errorf("sign request %+v", c)
				}
				if got := srv.rejected(); len(got) != calls || got[calls-1] != envelope+" "+command {
					t.Errorf("exec requests %q; want the envelope then the command", got)
				}
			}

			// The tool itself.
			out, err := runner.Run(context.Background(), in)
			if err == nil {
				t.Fatalf("Run = %+v, nil error; want the exec rejection", out)
			}
			var phased *gatessh.PhasedError
			if !strings.Contains(err.Error(), "exec request rejected") || !errors.As(err, &phased) || phased.Class != "failed_not_started" {
				t.Errorf("error %q; want the command-free failed_not_started class", err)
			}
			leaks("the error", err.Error())
			body, _ := json.Marshal(out)
			leaks("the RunOutput", string(body))
			if out.Denial != nil {
				leaks("the Denial diagnostic", out.Denial.Diagnostic)
			}
			checkDispatch(1)

			// The same call through the real Serve, its log and its live log.
			var logs bytes.Buffer
			livePath := filepath.Join(t.TempDir(), "live.jsonl")
			s := &mcp.Server{Runner: runner, Logger: log.New(&logs, "", 0), LiveLog: livelog.New(livePath, 1<<20)}
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			served := make(chan struct{})
			go func() { s.Serve(ctx, c2sR, s2cW); close(served) }()
			cs, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "test-client", Version: "0.0.1"}, nil).
				Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: mcp.ToolName, Arguments: map[string]any{
				"alias": in.Alias, "command": in.Command, "network": true, "reveal": reveal, "reason": in.Reason,
			}})
			cs.Close()
			cancel()
			<-served
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError {
				t.Errorf("tool result is not an error: %+v", res)
			}
			result, _ := json.Marshal(res)
			leaks("the MCP tool result", string(result))
			leaks("the server log", logs.String())
			if live, err := os.ReadFile(livePath); err == nil {
				leaks("the live log", string(live))
			}
			if !strings.Contains(logs.String(), "exec request rejected") {
				t.Errorf("server log %q; want the command-free class", logs.String())
			}
			checkDispatch(2)
		})
	}
}
