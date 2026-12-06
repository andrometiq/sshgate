package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

const capReply = `{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"label":"ready","reason":""}`

type capSSH struct {
	mu    sync.Mutex
	calls int
	out   string
	exit  int
	err   error
}

func (s *capSSH) Run(_ context.Context, host, user string, port int, cmd string) ([]byte, []byte, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cmd == "SSHGATE_VERSION" || cmd == "" {
		return nil, nil, 0, nil
	}
	if cmd != "SSHGATE_JAIL" || host != "host" || user != "user" || port != 2222 {
		return nil, nil, 0, errors.New("unexpected probe")
	}
	s.calls++
	return []byte(s.out), nil, s.exit, s.err
}

var capEntry = registry.Entry{Host: "host", User: "user", Port: 2222}

func TestCapParse(t *testing.T) {
	cases := []struct {
		name, out string
		exit      int
		err       error
		valid     bool
	}{
		{"kernel", capReply, 0, nil, true},
		{"classifier", strings.Replace(capReply, "kernel", "classifier", 1), 0, nil, true},
		{"unavailable", strings.Replace(capReply, "kernel", "unavailable", 1), 0, nil, true},
		{"newline", capReply + "\n", 0, nil, true},
		{"extra-key", strings.Replace(capReply, `"v":1`, `"future":[],"v":1`, 1), 0, nil, true},
		{"old-gate", capReply, 77, nil, false},
		{"ssh-error", capReply, 0, errors.New("transport"), false},
		{"non-json", "not json", 0, nil, false},
		{"two-lines", capReply + "\n" + capReply, 0, nil, false},
		{"two-values", capReply + capReply, 0, nil, false},
		{"blank-line", capReply + "\n\n", 0, nil, false},
		{"v2", strings.Replace(capReply, `"v":1`, `"v":2`, 1), 0, nil, false},
		{"unknown-enforcement", strings.Replace(capReply, "kernel", "other", 1), 0, nil, false},
	}
	for _, key := range []string{"v", "enforcement", "pinned", "net", "net_grants"} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(capReply), &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, key)
		missing, _ := json.Marshal(fields)
		cases = append(cases, struct {
			name, out string
			exit      int
			err       error
			valid     bool
		}{"missing-" + key, string(missing), 0, nil, false})
		for _, bad := range []string{"null", "[]"} {
			fields[key] = json.RawMessage(bad)
			body, _ := json.Marshal(fields)
			cases = append(cases, struct {
				name, out string
				exit      int
				err       error
				valid     bool
			}{bad + "-" + key, string(body), 0, nil, false})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ssh := &capSSH{out: tc.out, exit: tc.exit, err: tc.err}
			r := &Runner{SSH: ssh}
			got := r.fetchCap(context.Background(), "a", capEntry)
			if (got != nil) != tc.valid {
				t.Fatalf("capability=%+v, valid=%v", got, tc.valid)
			}
			if got != nil && (got.V != 1 || !got.Pinned || !got.Net || !got.NetGrants || got.Label != "ready") {
				t.Fatalf("fields lost: %+v", got)
			}
			r.fetchCap(context.Background(), "a", capEntry)
			if ssh.calls != 1 {
				t.Fatalf("cache probe count=%d", ssh.calls)
			}
		})
	}
}

func TestCapCacheConcurrent(t *testing.T) {
	ssh := &capSSH{out: capReply}
	r := &Runner{SSH: ssh}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				cap := r.fetchCap(context.Background(), "a", capEntry)
				if cap == nil || !cap.Net {
					t.Error("capability lost")
					return
				}
				cap.Net = false // callers cannot mutate the shared snapshot
				r.invalidateCap("a")
			}
		}()
	}
	wg.Wait()
	if cap := r.fetchCap(context.Background(), "a", capEntry); cap == nil || !cap.Net {
		t.Fatalf("capability=%+v", cap)
	}
}

type blockedCapSSH struct {
	started, release chan struct{}
	calls            int
}

func (s *blockedCapSSH) Run(_ context.Context, _, _ string, _ int, command string) ([]byte, []byte, int, error) {
	if command != "SSHGATE_JAIL" {
		return nil, nil, 0, nil
	}
	s.calls++
	if s.calls == 1 {
		close(s.started)
		<-s.release
		return []byte(capReply), nil, 0, nil
	}
	return []byte(strings.Replace(capReply, `"net":true`, `"net":false`, 1)), nil, 0, nil
}

func TestCapProbeCrossesInvalidation(t *testing.T) {
	// The update cause is TestUpdateGate_CapProbeCrossesInvalidation (v2 path).
	for _, cause := range []string{"network-refusal"} {
		t.Run(cause, func(t *testing.T) {
			r, _, _ := networkRunner(t, false, nil)
			delete(r.caps, "test")
			ssh := &blockedCapSSH{started: make(chan struct{}), release: make(chan struct{})}
			r.SSH = ssh
			done := make(chan struct{})
			go func() {
				defer close(done)
				r.fetchCap(context.Background(), "test", capEntry)
			}()
			<-ssh.started
			in := networkInput()
			in.Reason = ""
			out, err := r.Run(context.Background(), in)
			if err == nil || networkVerdict(out) != VerdictNetworkNeedsReason {
				t.Fatalf("refusal: %+v %v", out, err)
			}
			close(ssh.release)
			<-done
			cap := r.fetchCap(context.Background(), "test", capEntry)
			if cap == nil || cap.Net || ssh.calls != 2 {
				t.Fatalf("stale probe republished: cap=%+v probes=%d", cap, ssh.calls)
			}
		})
	}
}
