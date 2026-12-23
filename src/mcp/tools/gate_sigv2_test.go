package tools_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

const (
	oldGateReply = `{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"label":"ready","reason":""}`
	newGateReply = `{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"label":"ready","reason":"","sig_v2":true,"account":"$LOGNAME"}`
)

// jailReply is one answer to an SSHGATE_JAIL probe.
type jailReply struct {
	out  string
	exit int
	err  error
}

// jailSSH answers each port's SSHGATE_JAIL probes in order, repeating the
// last, and records every other command. A "$LOGNAME" in an answer is the
// account that asked.
type jailSSH struct {
	mu      sync.Mutex
	replies map[int][]jailReply
	probes  int
	others  []string
}

func (s *jailSSH) Run(_ context.Context, _, user string, port int, cmd string) ([]byte, []byte, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cmd != "SSHGATE_JAIL" {
		s.others = append(s.others, cmd)
		return nil, nil, 0, nil
	}
	s.probes++
	queue := s.replies[port]
	reply := queue[0]
	if len(queue) > 1 {
		s.replies[port] = queue[1:]
	}
	return []byte(strings.ReplaceAll(reply.out, "$LOGNAME", user)), nil, reply.exit, reply.err
}

func (s *jailSSH) set(port int, replies ...jailReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = map[int][]jailReply{port: replies}
}

func (s *jailSSH) probeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.probes
}

// freshSigner gives fx a new fake signer: each fake holds one request.
func freshSigner(t *testing.T, fx *syncFixture) *fakeApprovals {
	t.Helper()
	fx.approvals = newFakeApprovals(t)
	fx.approvals.clock = fx.clock
	fx.runner.Approvals = fx.approvals
	return fx.approvals
}

func assertGateUpdateRequired(t *testing.T, denial *tools.Denial, err error) {
	t.Helper()
	if err == nil || denial == nil || denial.VerdictClass != tools.VerdictGateUpdateRequired || denial.RequiredAction != tools.ActionEscalateToHuman || denial.Retryable {
		t.Fatalf("denial = %+v, err = %v; want gate_update_required, escalate_to_human, not retryable", denial, err)
	}
}

// Every request that would carry a v2 signature is refused before any human
// is asked when the gate answers without sig_v2 (GNK-6).
func TestOldGateRefusedBeforeSubmit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	answers := map[string]jailReply{
		"json without sig_v2":         {out: oldGateReply},
		"json without routing fields": {out: `{"v":1,"enforcement":"classifier"}`},
		"sig_v2 false":                {out: `{"v":1,"sig_v2":false}`},
		"gate older than the verb":    {exit: 77},
	}
	syncCalls := map[string]func(r *tools.Runner) (*tools.Denial, error){
		"run write": func(r *tools.Runner) (*tools.Denial, error) {
			out, err := r.Run(ctx, syncWrite())
			return out.Denial, err
		},
		"run reveal": func(r *tools.Runner) (*tools.Denial, error) {
			out, err := r.Run(ctx, tools.RunInput{Alias: "h1", Command: "cat /etc/app.env", Reveal: true, Reason: "check the setting"})
			return out.Denial, err
		},
		"run_batch": func(r *tools.Runner) (*tools.Denial, error) {
			out, err := r.RunBatch(ctx, batchInput("df -h", "systemctl restart app"))
			return out.Denial, err
		},
	}
	asyncCalls := map[string]func(r *tools.Runner) (*tools.Denial, error){
		"async run": func(r *tools.Runner) (*tools.Denial, error) {
			out, err := r.Run(ctx, tools.RunInput{Alias: "srv", Command: "systemctl restart app", Reason: "restart", Async: true})
			return out.Denial, err
		},
		"async run_batch": func(r *tools.Runner) (*tools.Denial, error) {
			out, err := r.RunBatch(ctx, tools.RunBatchInput{Alias: "srv", Commands: []string{"df -h", "systemctl restart app"}, Reason: "restart", Async: true})
			return out.Denial, err
		},
	}
	for answer, reply := range answers {
		for name, call := range syncCalls {
			t.Run(name+"/"+answer, func(t *testing.T) {
				fx := newSyncFixture(t)
				ssh := &jailSSH{}
				ssh.set(2222, reply)
				fx.runner.SSH = ssh
				denial, err := call(fx.runner)
				if n := fx.approvals.count("submit"); n != 0 || len(fx.approvals.calls) != 0 {
					t.Fatalf("MUTATION-EFFECT old-gate-submitted\n%d Submit calls, signer calls %v; want none", n, fx.approvals.calls)
				}
				assertGateUpdateRequired(t, denial, err)
				if fx.phased.count() != 0 || len(ssh.others) != 0 || ssh.probeCount() != 1 {
					t.Fatalf("%d dispatches, other SSH %q, %d probes; want none, none, 1", fx.phased.count(), ssh.others, ssh.probeCount())
				}
			})
		}
		for name, call := range asyncCalls {
			t.Run(name+"/"+answer, func(t *testing.T) {
				executor := &fakeExecutor{}
				r, _, _ := newAsyncRunner(t, executor, false)
				ssh := &jailSSH{}
				ssh.set(22, reply)
				r.SSH = ssh
				denial, err := call(r)
				if len(executor.submits) != 0 {
					t.Fatalf("MUTATION-EFFECT old-gate-submitted-async\n%d executor Submit calls; want none", len(executor.submits))
				}
				assertGateUpdateRequired(t, denial, err)
			})
		}
		for _, old := range []string{"source", "destination"} {
			t.Run("transfer "+old+"/"+answer, func(t *testing.T) {
				w := newXferWorld(t)
				ssh := &jailSSH{replies: map[int][]jailReply{w.src.port: {{out: newGateReply}}, w.dst.port: {{out: newGateReply}}}}
				if old == "source" {
					ssh.replies[w.src.port] = []jailReply{reply}
				} else {
					ssh.replies[w.dst.port] = []jailReply{reply}
				}
				w.runner.SSH = ssh
				out, err := w.runner.Transfer(ctx, xferRequest())
				if len(w.approvals.calls) != 0 {
					t.Fatalf("MUTATION-EFFECT old-gate-submitted-transfer\nsigner calls %v; want none", w.approvals.calls)
				}
				assertGateUpdateRequired(t, out.Denial, err)
			})
		}
	}
}

// A probe that could not run says nothing about the gate: the request goes to
// the signer as before, and the next write asks again.
func TestGateProbeFailureLetsSubmitProceed(t *testing.T) {
	t.Parallel()
	for name, reply := range map[string]jailReply{
		"ssh error":     {exit: -1, err: errors.New("connection refused")},
		"no gate reply": {out: "Welcome\n"},
		"other exit":    {exit: 1},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newSyncFixture(t)
			ssh := &jailSSH{}
			ssh.set(2222, reply, jailReply{out: newGateReply})
			fx.runner.SSH = ssh
			for i := range 2 {
				signer := freshSigner(t, fx)
				out, err := fx.runner.Run(context.Background(), syncWrite())
				if err != nil || out.Denial != nil || signer.count("submit") != 1 || fx.phased.count() != i+1 {
					t.Fatalf("write %d = %+v, %v; signer calls %v, %d dispatches", i+1, out, err, signer.calls, fx.phased.count())
				}
			}
			if ssh.probeCount() != 2 {
				t.Fatalf("%d probes; want one per write", ssh.probeCount())
			}
		})
	}
}

// Another process, or a human, may replace the gate at any time, with a newer
// or an older one, so no earlier answer decides about a write.
func TestGateIsAskedBeforeEverySubmit(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		before, now string
		submits     int
	}{
		"updated since":    {oldGateReply, newGateReply, 1},
		"still old":        {oldGateReply, oldGateReply, 0},
		"older gate since": {newGateReply, oldGateReply, 0},
		"still new enough": {newGateReply, newGateReply, 1},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newSyncFixture(t)
			ssh := &jailSSH{}
			ssh.set(2222, jailReply{out: tc.before}, jailReply{out: tc.now})
			fx.runner.SSH = ssh
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if tc.before == oldGateReply {
				assertGateUpdateRequired(t, out.Denial, err)
			} else if err != nil || out.Denial != nil {
				t.Fatalf("first write = %+v, %v", out, err)
			}
			dispatched, signer := fx.phased.count(), freshSigner(t, fx)
			out, err = fx.runner.Run(context.Background(), syncWrite())
			if n := fx.phased.count() - dispatched; ssh.probeCount() != 2 || signer.count("submit") != tc.submits || n != tc.submits {
				t.Fatalf("MUTATION-EFFECT cached-gate-answer-trusted\nsecond write: %d probes in all, %d Submit calls, %d dispatches; want 2, %d, %d (err %v)",
					ssh.probeCount(), signer.count("submit"), n, tc.submits, tc.submits, err)
			}
			if tc.submits == 0 {
				assertGateUpdateRequired(t, out.Denial, err)
			} else if err != nil || out.Denial != nil {
				t.Fatalf("second write = %+v, %v", out, err)
			}
		})
	}
}

// update_gate and revoke_server carry v1 signatures, so an old gate never
// blocks them.
func TestAdminRequestsAreNotBlockedByAnOldGate(t *testing.T) {
	t.Parallel()
	t.Run("update_gate", func(t *testing.T) {
		fx, probe, _, _ := updateFixture(t)
		probe.jail = func(int) []byte { return []byte(oldGateReply) }
		out, err := fx.runner.UpdateGate(context.Background(), updateInput())
		if err != nil || out.Denial != nil || fx.approvals.count("submit") != 1 || fx.phased.count() != 1 {
			t.Fatalf("UpdateGate = %+v, %v; signer calls %v", out, err, fx.approvals.calls)
		}
	})
	t.Run("revoke_server", func(t *testing.T) {
		fx, _ := revokeFixture(t)
		ssh := &jailSSH{}
		ssh.set(revokeEntry.Port, jailReply{out: oldGateReply})
		fx.runner.SSH = ssh
		out, err := fx.runner.RevokeServer(context.Background(), revokeInput())
		if err != nil || out.Denial != nil || fx.approvals.count("submit") != 1 || fx.phased.count() != 1 {
			t.Fatalf("RevokeServer = %+v, %v; signer calls %v", out, err, fx.approvals.calls)
		}
	})
}

// update_gate drops the remembered answer. The gate here answers sig_v2 only
// before the update, so a remembered answer would let the write through.
func TestUpdateGateForgetsTheCachedCapability(t *testing.T) {
	t.Parallel()
	fx, probe, _, _ := updateFixture(t)
	reply := newGateReply
	probe.jail = func(int) []byte { return []byte(strings.ReplaceAll(reply, "$LOGNAME", "u")) }
	receipt := fx.phased.stdout
	if out, err := fx.runner.Run(context.Background(), syncWrite()); err != nil {
		t.Fatalf("write before the update = %+v, %v", out, err)
	}
	freshSigner(t, fx)
	fx.phased.stdout = receipt
	reply = oldGateReply
	if out, err := fx.runner.UpdateGate(context.Background(), updateInput()); err != nil {
		t.Fatalf("UpdateGate = %+v, %v", out, err)
	}
	signer := freshSigner(t, fx)
	out, err := fx.runner.Run(context.Background(), syncWrite())
	assertGateUpdateRequired(t, out.Denial, err)
	if len(signer.calls) != 0 {
		t.Fatalf("signer calls %v; want none", signer.calls)
	}
}
