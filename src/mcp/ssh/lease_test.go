package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	sshlib "golang.org/x/crypto/ssh"
)

const statusLine = "SSHGATE_KEYSET_STATUS"

// leaseWorld is a gate behind a real SSH server, and a signer, both with the
// rules of read-lease-spec.md. The client under test is between them.
type leaseWorld struct {
	*testServer
	client *sshpkg.Client
	clock  *elapsedtest.Fake
	key    ed25519.PrivateKey

	mu       sync.Mutex
	state    string // of the gate: "off", "on", or "v0.3"
	cut      int64
	lines    []string // that the gate got
	requests int      // that the signer got
	signer   func(ctx context.Context) error
	silent   chan struct{} // if set, the gate answers the status question when it closes
}

func newLeaseWorld(t *testing.T, state string) *leaseWorld {
	t.Helper()
	w := &leaseWorld{state: state, clock: elapsedtest.NewFake(time.Now())}
	_, w.key, _ = ed25519.GenerateKey(nil)
	keyPath, pub := generateClientKey(t)
	w.testServer = newTestServer(t, pub, w.gate)
	t.Cleanup(w.stop)
	t.Cleanup(sshpkg.SetLeaseClock(w.clock))
	w.client = &sshpkg.Client{KeyPath: keyPath, KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"), Timeout: 5 * time.Second, Lease: w.lease}
	return w
}

func (w *leaseWorld) gate(line string) (stdout, stderr []byte, exit int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = append(w.lines, line)
	if silent := w.silent; silent != nil && line == statusLine {
		w.mu.Unlock()
		<-silent
		w.mu.Lock()
	}
	refuse := func(text string) ([]byte, []byte, int) { return nil, []byte("gate: " + text + "\n"), 77 }
	if w.state == "v0.3" && line != "df -h" {
		return refuse("write commands require a SSHGATE_SIG prefix")
	}
	if line == statusLine {
		return []byte(`{"format":"legacy","account":"tester","lease":{"state":"` + w.state + `","keys":[]}}`), nil, 0
	}
	lease, cmd := sigwire.CutLease(line)
	if w.state == "on" && sigwire.NeedsLease(cmd) {
		l, err := sigwire.VerifyLease(lease, cmd, []ed25519.PublicKey{w.key.Public().(ed25519.PublicKey)}, []string{sshpkg.Fingerprint(w.hostKey.PublicKey())}, "tester", w.clock.Wall())
		if err != nil {
			return refuse(strings.TrimPrefix(err.Error(), "gate: "))
		}
		if l.IssuedAt <= w.cut {
			return refuse(sigwire.GateDenyLeaseCut)
		}
	}
	return []byte("ran " + cmd), nil, 0
}

func (w *leaseWorld) lease(ctx context.Context, account, fingerprint, pub string) (approvalwire.ReadLease, error) {
	w.mu.Lock()
	w.requests++
	signer := w.signer
	w.mu.Unlock()
	if signer != nil {
		if err := signer(ctx); err != nil {
			return approvalwire.ReadLease{}, err
		}
	}
	holder, _ := hex.DecodeString(pub)
	now := w.clock.Wall().Unix()
	lease, err := sigwire.IssueLease(w.key, sigwire.Lease{Host: fingerprint, User: account, By: "laptop", Pub: holder, IssuedAt: now, Exp: now + 900})
	return approvalwire.ReadLease{Lease: lease}, err
}

func (w *leaseWorld) set(change func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	change()
}

// seen returns what the gate and the signer got since the last call. Leases are cut off.
func (w *leaseWorld) seen() (lines []string, requests int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, line := range w.lines {
		if lease, cmd := sigwire.CutLease(line); lease != "" {
			line = "+" + cmd
		}
		lines = append(lines, line)
	}
	requests = w.requests
	w.lines, w.requests = nil, 0
	return lines, requests
}

func (w *leaseWorld) expect(t *testing.T, what string, requests int, lines ...string) {
	t.Helper()
	if got, asked := w.seen(); !slices.Equal(got, lines) || asked != requests {
		t.Fatalf("MUTATION-EFFECT lease-traffic\n%s: the gate got %q and the signer %d requests; want %q and %d", what, got, asked, lines, requests)
	}
}

// both runs cmd over Run and over RunPhased.
var both = map[string]func(w *leaseWorld, cmd string) (string, string, int, error){
	"Run": func(w *leaseWorld, cmd string) (string, string, int, error) {
		out, errOut, exit, err := w.client.Run(context.Background(), w.host, "tester", w.port, cmd)
		return string(out), string(errOut), exit, err
	},
	"RunPhased": func(w *leaseWorld, cmd string) (string, string, int, error) {
		out, errOut, exit, err := w.client.RunPhased(context.Background(), w.host, "tester", w.port, cmd, nil, func() error { return nil })
		return string(out), string(errOut), exit, err
	},
}

func forBoth(t *testing.T, state string, test func(t *testing.T, w *leaseWorld, run func(cmd string) (string, string, int, error))) {
	for name, run := range both {
		t.Run(name, func(t *testing.T) {
			w := newLeaseWorld(t, state)
			test(t, w, func(cmd string) (string, string, int, error) { return run(w, cmd) })
		})
	}
}

type runFunc = func(cmd string) (string, string, int, error)

func mustRun(t *testing.T, run runFunc, cmd string) {
	t.Helper()
	if out, errOut, exit, err := run(cmd); err != nil || exit != 0 || out != "ran "+cmd {
		t.Fatalf("%s: %q, %q, %d, %v", cmd, out, errOut, exit, err)
	}
}

// mustNotSend expects the error of a read that got no lease.
func mustNotSend(t *testing.T, run runFunc, cause string) {
	t.Helper()
	_, _, _, err := run("df -h")
	var phased *sshpkg.PhasedError
	if !errors.As(err, &phased) || phased.Class != "failed_not_started" || !strings.HasPrefix(phased.Detail, sshpkg.NoReadLease) || !strings.Contains(phased.Detail, cause) {
		t.Fatalf("error %v; want %q", err, cause)
	}
}

// mustBeRefused expects the gate's text and an error that says "not started".
func mustBeRefused(t *testing.T, run runFunc, text string) {
	t.Helper()
	const want = "ssh: failed_not_started (lease): no read lease: the gate refused the read; its line in stderr says why. " + sshpkg.ReadLeaseAdvice
	if out, errOut, exit, err := run("df -h"); err == nil || err.Error() != want || exit != 77 || out != "" || errOut != "gate: "+text+"\n" {
		t.Fatalf("%q, %q, %d, %v; want the gate's refusal", out, errOut, exit, err)
	}
}

func TestLeaseGateIsAskedOncePerProcess(t *testing.T) {
	forBoth(t, "on", func(t *testing.T, w *leaseWorld, run runFunc) {
		mustRun(t, run, "df -h")
		w.expect(t, "first read", 1, statusLine, "+df -h")
		if n := w.conns.Load(); n != 1 {
			t.Errorf("%d connections for the question and the read; want 1", n)
		}
		mustRun(t, run, "uptime")
		mustRun(t, run, sigwire.EnvelopeConfinedNet+"dig example.org")
		w.expect(t, "later reads", 0, "+uptime", "+"+sigwire.EnvelopeConfinedNet+"dig example.org")
	})
}

// A server that wants no lease gets none, and its reads never wait for a signer.
func TestLeaseNotWanted(t *testing.T) {
	for _, state := range []string{"off", "v0.3", "damaged"} {
		forBoth(t, state, func(t *testing.T, w *leaseWorld, run runFunc) {
			w.signer = func(context.Context) error { t.Error("the signer was asked"); return errors.New("down") }
			mustRun(t, run, "df -h")
			mustRun(t, run, "df -h")
			w.expect(t, state, 0, statusLine, "df -h", "df -h")
		})
	}
}

// The question to the gate costs no read on a server that allows one session.
func TestLeaseQuestionWithOneSession(t *testing.T) {
	forBoth(t, "off", func(t *testing.T, w *leaseWorld, run runFunc) {
		w.oneSession = true
		mustRun(t, run, "df -h")
		w.expect(t, "one session", 0, statusLine, "df -h")
	})
}

// A gate that leaves the question open still gets the read, on the same connection,
// and the reads that waited meanwhile don't ask it one after the other.
func TestLeaseSilentGate(t *testing.T) {
	t.Cleanup(sshpkg.SetStatusWait(500 * time.Millisecond))
	forBoth(t, "off", func(t *testing.T, w *leaseWorld, run runFunc) {
		w.silent = make(chan struct{})
		defer close(w.silent)
		var reads sync.WaitGroup
		for range 4 {
			reads.Go(func() { mustRun(t, run, "df -h") })
		}
		time.Sleep(250 * time.Millisecond) // all four have come
		w.clock.Advance(time.Second)
		reads.Wait()
		w.expect(t, "a silent gate", 0, statusLine, "df -h", "df -h", "df -h", "df -h")
	})
}

// Lines that need no lease go out as they are, also with the signer down.
func TestLeaseNotNeeded(t *testing.T) {
	forBoth(t, "on", func(t *testing.T, w *leaseWorld, run runFunc) {
		w.signer = func(context.Context) error { return errors.New("down") }
		free := []string{"", "SSHGATE_VERSION", "SSHGATE_JAIL", sigwire.HostKeysCommand, phasedWire}
		for _, cmd := range free {
			mustRun(t, run, cmd)
		}
		w.expect(t, "probes and signed lines", 0, free...)
		w.client.Lease = nil // a client that has no signer
		if _, errOut, exit, err := run("df -h"); err != nil || exit != 77 || !strings.Contains(errOut, sigwire.GateDenyLeaseMissing) {
			t.Errorf("without a signer: %q, %d, %v", errOut, exit, err)
		}
		w.expect(t, "without a signer", 0, "df -h")
	})
}

func TestLeaseParallelReadsShareOneRequest(t *testing.T) {
	w := newLeaseWorld(t, "on")
	w.signer = func(context.Context) error { time.Sleep(50 * time.Millisecond); return nil }
	var reads sync.WaitGroup
	for i := range 20 {
		reads.Go(func() {
			cmd := fmt.Sprintf("cat /proc/%d/status", i)
			if out, errOut, exit, err := both["Run"](w, cmd); err != nil || exit != 0 || out != "ran "+cmd {
				t.Errorf("%s: %q, %q, %d, %v", cmd, out, errOut, exit, err)
			}
		})
	}
	reads.Wait()
	lines, requests := w.seen()
	if questions := len(lines) - 20; questions != 1 || requests != 1 {
		t.Errorf("%d questions to the gate and %d to the signer; want 1 and 1", questions, requests)
	}
}

func TestLeaseRenewal(t *testing.T) {
	forBoth(t, "on", func(t *testing.T, w *leaseWorld, run runFunc) {
		read := func(what string, after time.Duration, requests int) {
			t.Helper()
			w.clock.Advance(after)
			mustRun(t, run, "df -h")
			w.expect(t, what, requests, "+df -h")
		}
		mustRun(t, run, "df -h")
		w.seen()
		read("59 seconds old", 59*time.Second, 0)
		read("a minute old", time.Second, 1)

		var answer error
		w.set(func() { w.signer = func(context.Context) error { return answer } })
		for _, answer = range []error{errors.New("sign: signer unreachable"), &approvalwire.WireError{Code: approvalplan.CodeBusy}} {
			read("no answer", time.Minute, 1)
			read("no answer 59 seconds ago", 59*time.Second, 0)
			read("no answer a minute ago", time.Second, 1)
		}
		read("no answer, 14.5 minutes old", 10*time.Minute+30*time.Second, 1)
		w.clock.Advance(30 * time.Second) // the lease is 15 minutes old
		mustNotSend(t, run, "the signer does not answer")
		w.expect(t, "lease ended", 1)
		answer = nil
		mustRun(t, run, "df -h")
		w.expect(t, "signer back", 1, statusLine, "+df -h")
	})
}

// A signer that hangs holds up a read for 3 seconds, and only once a minute.
func TestLeaseHangingSigner(t *testing.T) {
	w := newLeaseWorld(t, "on")
	run := func(cmd string) (string, string, int, error) { return both["Run"](w, cmd) }
	mustRun(t, run, "df -h")
	w.set(func() { w.signer = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() } })
	w.clock.Advance(time.Minute)
	start := time.Now()
	mustRun(t, run, "df -h")
	mustRun(t, run, "df -h")
	if took := time.Since(start); took < 3*time.Second || took > 5*time.Second {
		t.Errorf("two reads took %v; want 3 seconds", took)
	}
}

// Reads that wait while the signer hangs fail with the one that asked it.
func TestLeaseHangingSignerFailsWaitingReadsOnce(t *testing.T) {
	w := newLeaseWorld(t, "on")
	asked := make(chan struct{})
	first := sync.OnceFunc(func() { close(asked) })
	w.signer = func(ctx context.Context) error {
		first()
		time.Sleep(300 * time.Millisecond) // the others come
		w.clock.Advance(3 * time.Second)
		return context.DeadlineExceeded
	}
	run := func(cmd string) (string, string, int, error) { return both["Run"](w, cmd) }
	var reads sync.WaitGroup
	reads.Go(func() { mustNotSend(t, run, "the signer does not answer") })
	<-asked
	for range 5 {
		reads.Go(func() { mustNotSend(t, run, "the signer does not answer") })
	}
	reads.Wait()
	w.expect(t, "six reads", 1, statusLine)
	w.set(func() { w.signer = nil })
	mustRun(t, run, "df -h")
	w.expect(t, "the next read", 1, statusLine, "+df -h")
}

// A gate from before the lease is put back while the client runs.
func TestLeaseOlderGatePutBack(t *testing.T) {
	forBoth(t, "on", func(t *testing.T, w *leaseWorld, run runFunc) {
		mustRun(t, run, "df -h")
		w.set(func() { w.state = "v0.3" })
		if _, _, exit, _ := run("df -h"); exit != 77 {
			t.Fatalf("exit %d; the test shows nothing", exit)
		}
		mustRun(t, run, "df -h")
	})
}

func TestLeaseRefusalBySignerDropsIt(t *testing.T) {
	forBoth(t, "on", func(t *testing.T, w *leaseWorld, run runFunc) {
		mustRun(t, run, "df -h")
		w.set(func() {
			w.signer = func(context.Context) error { return &approvalwire.WireError{Code: approvalplan.CodeNotFound} }
		})
		w.clock.Advance(time.Minute)
		w.seen()
		mustNotSend(t, run, "no longer accepts this machine")
		w.expect(t, "refused", 1)
		mustNotSend(t, run, "no longer accepts this machine")
		w.expect(t, "refused again", 1, statusLine)
	})
}

func TestLeaseRefusalByGateDropsIt(t *testing.T) {
	forBoth(t, "on", func(t *testing.T, w *leaseWorld, run runFunc) {
		mustRun(t, run, "df -h")
		w.set(func() { w.cut = w.clock.Wall().Unix() })
		w.clock.Advance(2 * time.Second)
		w.seen()
		mustBeRefused(t, run, sigwire.GateDenyLeaseCut)
		w.expect(t, "older than the cut", 0, "+df -h")
		mustRun(t, run, "df -h")
		w.expect(t, "after the refusal", 1, statusLine, "+df -h")
	})
}

// The lease is turned on while the client runs: one read is refused.
func TestLeaseTurnedOnLater(t *testing.T) {
	forBoth(t, "off", func(t *testing.T, w *leaseWorld, run runFunc) {
		mustRun(t, run, "df -h")
		w.set(func() { w.state = "on" })
		mustBeRefused(t, run, sigwire.GateDenyLeaseMissing)
		mustRun(t, run, "df -h")
	})
}

// Two servers with one host key, as copies of a machine have: only the one that
// wants a lease gets it.
func TestLeaseIsKeptPerServer(t *testing.T) {
	w := newLeaseWorld(t, "on")
	var got []string
	twin := newTestServerWithHostKey(t, w.authKey, w.hostKey, func(line string) ([]byte, []byte, int) {
		got = append(got, line)
		return nil, nil, 0
	})
	run := func(cmd string) (string, string, int, error) { return both["Run"](w, cmd) }
	mustRun(t, run, "df -h")
	if _, _, _, err := w.client.Run(context.Background(), twin.host, "tester", twin.port, "df -h"); err != nil {
		t.Fatal(err)
	}
	twin.stop()
	w.expect(t, "first account", 1, statusLine, "+df -h")
	if _, _, _, err := w.client.Run(context.Background(), w.host, "backup", w.port, "df -h"); err == nil {
		t.Error("the gate took a lease for backup as tester's")
	}
	w.expect(t, "another account of the same server", 1, statusLine, "+df -h")
	if !slices.Equal(got, []string{statusLine, "df -h"}) {
		t.Errorf("the other server got %q", got)
	}
}

// A certificate counts as the host key in it, as at the gate and on the list.
func TestLeaseNamesTheHostKeyOfACertificate(t *testing.T) {
	w := newLeaseWorld(t, "on")
	cert := &sshlib.Certificate{Key: w.hostKey.PublicKey(), CertType: sshlib.HostCert, ValidBefore: sshlib.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, newHostSigner(t)); err != nil {
		t.Fatal(err)
	}
	signer, err := sshlib.NewCertSigner(cert, w.hostKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestServerWithHostKey(t, w.authKey, signer, w.gate)
	defer srv.stop()
	if out, errOut, exit, err := w.client.Run(context.Background(), srv.host, "tester", srv.port, "df -h"); err != nil || exit != 0 {
		t.Errorf("%q, %q, %d, %v", out, errOut, exit, err)
	}
}

// sshd refuses the exec request: nothing ran, and the error shows the command
// without its lease.
func TestLeaseRejectedExec(t *testing.T) {
	for name, want := range map[string]string{
		"Run":       "ssh: run: ssh: command df -h failed",
		"RunPhased": "ssh: failed_not_started (start): exec request rejected",
	} {
		w := newLeaseWorld(t, "on")
		w.rejects = func(cmd string) bool { return cmd != statusLine }
		_, _, _, err := both[name](w, "df -h")
		if err == nil || err.Error() != want || strings.Contains(fmt.Sprintf("%#v", errors.Unwrap(err)), "SSHGATE_LEASE") {
			t.Errorf("%s: %v; want %s", name, err, want)
		}
		if w.requests != 1 {
			t.Errorf("%s: %d leases; the test shows nothing", name, w.requests)
		}
	}
}

// A read that waits for its turn ends with its caller.
func TestLeaseWaitEndsWithTheCaller(t *testing.T) {
	w := newLeaseWorld(t, "on")
	asked, release := make(chan struct{}), make(chan struct{})
	w.signer = func(context.Context) error { close(asked); <-release; return nil }
	var first sync.WaitGroup
	first.Go(func() { _, _, _, _ = both["Run"](w, "df -h") })
	<-asked
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, _, err := w.client.Run(ctx, w.host, "tester", w.port, "uptime")
	var phased *sshpkg.PhasedError
	if !errors.As(err, &phased) || phased.Class != "failed_not_started" {
		t.Errorf("error %v; want failed_not_started", err)
	}
	close(release)
	first.Wait()

	// So does one that is asking the signer itself.
	w = newLeaseWorld(t, "on")
	w.signer = func(ctx context.Context) error { cancel(); <-ctx.Done(); return ctx.Err() }
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	if _, _, _, err := w.client.Run(ctx, w.host, "tester", w.port, "uptime"); !errors.As(err, &phased) || phased.Detail != "context canceled" {
		t.Errorf("error %v; want context canceled", err)
	}
}

// A command that ran can print the gate's line too: a signed one, or a read with
// an exit code of its own.
func TestLeaseLineWithoutRefusal(t *testing.T) {
	for name, run := range both {
		for line, wantExit := range map[string]int{phasedWire: 77, "df -h": 1} {
			w := newLeaseWorld(t, "on")
			w.handler = func(sent string) ([]byte, []byte, int) {
				if sent == statusLine {
					return []byte(`{"lease":{"state":"off"}}`), nil, 0
				}
				return []byte("done"), []byte("gate: " + sigwire.GateDenyLeaseKey + "\n"), wantExit
			}
			if out, _, exit, err := run(w, line); err != nil || exit != wantExit || out != "done" {
				t.Errorf("%s %q: %q, %d, %v", name, line, out, exit, err)
			}
		}
	}
}

func TestLeaseErrorTexts(t *testing.T) {
	wire := func(err error) error {
		var coded *approvalplan.CodeError
		errors.As(err, &coded)
		return fmt.Errorf("approval: %w", &approvalwire.WireError{Code: coded.Code, Message: err.Error()})
	}
	for want, err := range map[string]error{
		"the signer does not answer. Writes are off too.":                                                      errors.New("sign: signer unreachable"),
		"this login may not use the signer's socket: the user must add it to the group sshgatesigner.":         fmt.Errorf("x: %w", sign.ErrSignerPermission),
		"the signer no longer accepts this machine.":                                                           wire(&approvalplan.CodeError{Code: approvalplan.CodeNotFound}),
		"the user stopped reads at the signer.":                                                                wire(approvalplan.RefuseReadsStopped()),
		"this server is not on the signer's list: ask the user to run `sshgate servers enroll` with its name.": wire(&approvalplan.Refusal{Name: approvalplan.RefusalNotEnrolled, Text: "x"}),
		"the signer refused to give one; its log says why.":                                                    wire(approvalplan.RefuseListUnusable()),
		"the signer is too old to give one and must be updated.":                                               fmt.Errorf("approval: %w", approvalwire.ErrSignerIncompatible),
	} {
		got := sshpkg.LeaseError(err).Error()
		if want = "ssh: failed_not_started (lease): no read lease: " + want + " " + sshpkg.ReadLeaseAdvice; got != want {
			t.Errorf("%v:\n got %s\nwant %s", err, got, want)
		}
	}
}
