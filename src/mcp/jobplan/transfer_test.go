package jobplan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

const (
	xferSrcPath = "/srv/app/secret.env"
	xferDstPath = "/etc/app/secret.env"
	xferWindow  = approvalplan.MaxTransferTTLSeconds * time.Second
)

type rigOptions struct {
	src, dst         gateReply
	deadSrc, deadDst bool                    // the route points at a closed port
	duringSend       func(*elapsedtest.Fake) // runs inside the source gate's exec
}

// transferRig is a source and a destination gate over real SSH, an executor
// transfer draft between them, and legs signed with a test key.
type transferRig struct {
	src, dst           *gateServer
	srcRoute, dstRoute approvalplan.RouteSnapshot
	draft              approvalplan.ApprovalDraft
	decidedAt          time.Time
	clock              *elapsedtest.Fake
	key                ed25519.PrivateKey
	box                [32]byte
	idPub              ed25519.PublicKey
	envelope           []byte
	read               func(alias string, n int) (approvalplan.RouteSnapshot, string, error) // overrides the registry
}

func xferReceipt(id string, n int) []byte {
	return []byte(fmt.Sprintf("SSHGATE_XFER_RECEIVED xfer=%s bytes=%d\n", id, n))
}

func defaultRig() rigOptions {
	envelope := evidencePattern(10000)
	return rigOptions{src: gateReply{stdout: envelope}, dst: gateReply{stdout: xferReceipt(sampleXferID, 4242), stderr: []byte("boom\n")}}
}

func deadPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func newTransferRig(t *testing.T, o rigOptions) *transferRig {
	t.Helper()
	options, base := draftFixture()
	r := &transferRig{decidedAt: base.AddedAt, clock: elapsedtest.NewFake(base.AddedAt), envelope: o.src.stdout}
	r.src = newGateServer(t, func(string, []byte) gateReply {
		if o.duringSend != nil {
			o.duringSend(r.clock)
		}
		return o.src
	})
	r.dst = newGateServer(t, func(string, []byte) gateReply { return o.dst })
	route := func(alias, fp string, port int, dead bool) approvalplan.RouteSnapshot {
		s := base
		if dead {
			port = deadPort(t)
		}
		s.ServerAlias, s.TrustedHostFingerprint, s.ResolvedHost, s.ResolvedPort = alias, fp, "127.0.0.1", port
		return s
	}
	r.srcRoute = route("source", "SHA256:"+strings.Repeat("S", 43), r.src.port, o.deadSrc)
	r.dstRoute = route("destination", "SHA256:"+strings.Repeat("D", 43), r.dst.port, o.deadDst)
	options.Coordinator = approvalplan.CoordinatorExecutor
	var err error
	if r.draft, err = BuildTransfer(options, r.srcRoute, xferSrcPath, r.dstRoute, xferDstPath, ""); err != nil {
		t.Fatal(err)
	}
	if _, r.key, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	if r.idPub, _, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	_, _ = rand.Read(r.box[:])
	return r
}

func (r *transferRig) route(alias string) approvalplan.RouteSnapshot {
	return map[string]approvalplan.RouteSnapshot{r.srcRoute.ServerAlias: r.srcRoute, r.dstRoute.ServerAlias: r.dstRoute}[alias]
}

func (r *transferRig) sendCmd(t *testing.T, id, destID, srcPath string) string {
	cmd, err := xferwire.EncodeSend(&r.box, id, destID, srcPath)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

func (r *transferRig) recvCmd(t *testing.T, id, srcID, destID, destPath string) string {
	cmd, err := xferwire.EncodeRecv(r.idPub, id, srcID, destID, "0600", destPath)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

// legSpec is the two legs' payloads and signature lengths before signing.
type legSpec struct {
	payloads [2]sigwire.SigPayload
	sigLen   [2]int
}

// spec is the signer's correct pair for the draft: each leg bound to its own
// host, both valid from decidedAt for the transfer TTL.
func (r *transferRig) spec(t *testing.T) legSpec {
	src, dst := r.srcRoute.TrustedHostFingerprint, r.dstRoute.TrustedHostFingerprint
	ts := r.decidedAt.Unix()
	exp := ts + approvalplan.MaxTransferTTLSeconds
	return legSpec{
		payloads: [2]sigwire.SigPayload{
			{Cmd: r.sendCmd(t, sampleXferID, dst, xferSrcPath), TS: ts, Exp: exp, Nonce: "n1", Host: src},
			{Cmd: r.recvCmd(t, sampleXferID, src, dst, xferDstPath), TS: ts, Exp: exp, Nonce: "n2", Host: dst},
		},
		sigLen: [2]int{ed25519.SignatureSize, ed25519.SignatureSize},
	}
}

func (r *transferRig) sign(t *testing.T, s legSpec) []string {
	t.Helper()
	var out []string
	for i, p := range s.payloads {
		blob, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := sigwire.EncodeSigned(ed25519.Sign(r.key, blob)[:s.sigLen[i]], p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, wire)
	}
	return out
}

type xferRun struct {
	exec        StepExecution
	err         error
	journal     *journal
	events      []string // before, send, release, recv, after
	envelopeLen int      // SEND stdout retained by the runner
	runner      *TransferRunner
	legs        TransferLegs
}

func (x xferRun) count(event string) int {
	n := 0
	for _, e := range x.events {
		if e == event {
			n++
		}
	}
	return n
}

// run plays the coordinator: verify the claimed legs, hold the one window,
// run the step. The transport fails the test on a signed leg without a guard.
func (r *transferRig) run(t *testing.T) xferRun {
	t.Helper()
	var x xferRun
	var err error
	if x.legs, err = VerifyTransferLegs(r.draft, r.decidedAt, r.sign(t, r.spec(t))); err != nil {
		t.Fatal(err)
	}
	reads := map[string]int{}
	registry := registryFunc(func(alias string) (approvalplan.RouteSnapshot, string, error) {
		reads[alias]++
		if r.read != nil {
			return r.read(alias, reads[alias])
		}
		return r.route(alias), r.route(alias).Digest(), nil
	})
	transport := phasedFunc(func(c context.Context, h, u string, p int, w string, in io.Reader, g func() error, out, errw io.Writer) (int, error) {
		if strings.HasPrefix(w, "SSHGATE_SIG:") && g == nil {
			t.Errorf("signed leg dispatched without a guard")
		}
		leg := map[string]string{x.legs.SendWire: "send", x.legs.RecvWire: "recv"}[w]
		guard := func() error {
			if err := g(); err != nil {
				return err
			}
			x.events = append(x.events, leg)
			return nil
		}
		exit, err := r.src.client.RunPhasedTo(c, h, u, p, w, in, guard, out, errw)
		if leg == "send" {
			x.envelopeLen = len(out.(*envelope).buf)
		}
		return exit, err
	})
	if x.runner, err = NewTransferRunner(r.draft, transport, registry, r.clock); err != nil {
		t.Fatal(err)
	}
	x.runner.OnRelease = func() { x.events = append(x.events, "release") }
	if err = x.runner.HoldWindows(approvalplan.Now{Wall: r.clock.Wall(), Elapsed: r.clock.Elapsed()}, []time.Time{r.decidedAt.Add(xferWindow)}); err != nil {
		t.Fatal(err)
	}
	x.journal = &journal{
		beforeHook: func(int) error { x.events = append(x.events, "before"); return nil },
		afterHook:  func(int, approvalplan.StepResult) error { x.events = append(x.events, "after"); return nil },
	}
	x.exec, x.err = x.runner.Run(context.Background(), x.legs, x.journal)
	return x
}

// The rows of design table 1.2 after Claim, over two real SSH gates.
func TestTransferRunnerRows(t *testing.T) {
	failed, succeeded, indeterminate := approvalplan.StepFailed, approvalplan.StepSucceeded, approvalplan.StepIndeterminate
	notStarted, expired, stale := approvalplan.StepFailedNotStarted, approvalplan.StepExpiredUnexecuted, approvalplan.StepStaleTarget
	type row struct {
		name       string
		setup      func(*rigOptions)
		arm        func(*transferRig)
		status     approvalplan.StepStatus
		annotation string
		marked     bool // BeforeStep ran: the marker before SEND's Start
		exit       int  // -1: no exit code stored
		message    string
	}
	sendExit := func(code uint32) func(*rigOptions) { return func(o *rigOptions) { o.src.exit = code } }
	recvExit := func(code uint32) func(*rigOptions) { return func(o *rigOptions) { o.dst.exit = code } }
	recvOut := func(out []byte) func(*rigOptions) { return func(o *rigOptions) { o.dst.stdout = out } }
	srcChanged := func(r *transferRig) {
		r.read = func(alias string, n int) (approvalplan.RouteSnapshot, string, error) {
			s := r.route(alias)
			if alias == r.srcRoute.ServerAlias {
				s.ResolvedPort++
			}
			return s, s.Digest(), nil
		}
	}
	dstUnreadable := func(r *transferRig) {
		r.read = func(alias string, n int) (approvalplan.RouteSnapshot, string, error) {
			if alias == r.dstRoute.ServerAlias {
				return approvalplan.RouteSnapshot{}, "", errors.New("registry unreadable")
			}
			return r.route(alias), r.route(alias).Digest(), nil
		}
	}
	dstChangedBetweenLegs := func(unreadable bool) func(*transferRig) {
		return func(r *transferRig) {
			r.read = func(alias string, n int) (approvalplan.RouteSnapshot, string, error) {
				s := r.route(alias)
				if alias == r.dstRoute.ServerAlias && n == 2 {
					if unreadable {
						return approvalplan.RouteSnapshot{}, "", errors.New("registry unreadable")
					}
					s.ResolvedUser = "intruder"
				}
				return s, s.Digest(), nil
			}
		}
	}
	pastWindow := func(c *elapsedtest.Fake) { c.Advance(xferWindow - time.Second) }
	rows := []row{
		{"T2/source-changed", nil, srcChanged, stale, "target changed before dispatch", false, -1, ""},
		{"T2/destination-unreadable", nil, dstUnreadable, stale, "registry unreadable", false, -1, ""},
		{"T3/before-send", nil, func(r *transferRig) { pastWindow(r.clock) }, expired, "signature window closed before dispatch", false, -1, ""},
		{"T3/send-guard", nil, func(r *transferRig) { r.src.setOnAccept(func() { pastWindow(r.clock) }) }, expired, "signature window closed before dispatch", true, -1, ""},
		{"T4", func(o *rigOptions) { o.deadSrc = true }, nil, notStarted, AnnXferSendNotStarted, true, -1, ""},
		{"T5", func(o *rigOptions) { o.src.noExit = true }, nil, notStarted, AnnXferSendLost, true, -1, ""},
		{"T6/65", sendExit(65), nil, notStarted, AnnXferSendRefused65, true, -1, xferSendExitNote(65)},
		{"T6/70", sendExit(70), nil, notStarted, AnnXferSendRefused70, true, -1, xferSendExitNote(70)},
		{"T6/77", sendExit(77), nil, notStarted, AnnXferSendRefused77, true, -1, xferSendExitNote(77)},
		{"T6/2", sendExit(2), nil, notStarted, AnnXferSendUnexpectedExit, true, -1, xferSendExitNote(2)},
		{"T7/empty", func(o *rigOptions) { o.src.stdout = nil }, nil, notStarted, AnnXferNoEnvelope, true, -1, ""},
		{"T7/over-cap", func(o *rigOptions) { o.src.stdout = bytes.Repeat([]byte("e"), MaxTransferEnvelopeBytes+4096) }, nil, notStarted, AnnXferNoEnvelope, true, -1, ""},
		{"T8/changed", nil, dstChangedBetweenLegs(false), stale, AnnXferDestChanged, true, -1, ""},
		{"T8/unreadable", nil, dstChangedBetweenLegs(true), stale, AnnXferDestChanged, true, -1, ""},
		{"T9/before-recv", func(o *rigOptions) { o.duringSend = pastWindow }, nil, expired, AnnXferRecvWindowClosed, true, -1, ""},
		{"T9/recv-handshake", nil, func(r *transferRig) { r.dst.setOnAccept(func() { pastWindow(r.clock) }) }, expired, AnnXferRecvWindowClosed, true, -1, ""},
		{"T10", func(o *rigOptions) { o.deadDst = true }, nil, notStarted, AnnXferRecvNotStarted, true, -1, ""},
		{"T11", func(o *rigOptions) { o.dst.noExit = true }, nil, indeterminate, AnnXferRecvLost, true, -1, ""},
		{"T12/65", recvExit(65), nil, failed, AnnXferRecvRefused65, true, 65, xferRecvExitNote(65) + ` (gate: "boom")`},
		{"T12/70", recvExit(70), nil, failed, AnnXferRecvRefused70, true, 70, ""},
		{"T12/77", recvExit(77), nil, failed, AnnXferRecvRefused77, true, 77, ""},
		{"T12/137", recvExit(137), nil, failed, AnnXferRecvUnexpectedExit, true, 137,
			`the destination gate ended the transfer receive with an unexpected exit (exit 137): the destination file may have been written; check it before any retry. (gate: "boom")`},
		{"T13", recvOut([]byte("received\n")), nil, indeterminate, AnnXferReceiptMissing, true, -1, ""},
		{"T14/grammar", recvOut([]byte("SSHGATE_XFER_RECEIVED xfer=" + sampleXferID + "\n")), nil, indeterminate, AnnXferReceiptMalformed, true, -1, ""},
		{"T14/overflow", recvOut(append(bytes.Repeat([]byte("p"), evidenceHeadBytes), xferReceipt(sampleXferID, 4242)...)), nil, indeterminate, AnnXferReceiptMalformed, true, -1, ""},
		{"T15", recvOut(xferReceipt("OtherTransferId0123456", 4242)), nil, indeterminate, AnnXferReceiptWrongID, true, -1, ""},
		{"T16", nil, nil, succeeded, "", true, 0, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			o := defaultRig()
			if row.setup != nil {
				row.setup(&o)
			}
			r := newTransferRig(t, o)
			if row.arm != nil {
				row.arm(r)
			}
			x := r.run(t)
			result, outcome := x.exec.Result, x.exec.Outcome
			if x.err != nil || result.Status != row.status || result.Annotation != row.annotation || outcome.Status != row.status || outcome.Annotation != row.annotation || outcome.Retryable {
				t.Fatalf("err %v, status %s, annotation %q", x.err, result.Status, result.Annotation)
			}
			lowered := row.name == "T13" || strings.HasPrefix(row.name, "T14") || row.name == "T15"
			if lowered != (outcome.VerdictClass == "execution_indeterminate") {
				t.Fatalf("verdict class %q", outcome.VerdictClass)
			}
			if row.exit < 0 && result.ExitCode != nil || row.exit >= 0 && (result.ExitCode == nil || *result.ExitCode != row.exit) {
				t.Fatalf("exit code %v, want %d", result.ExitCode, row.exit)
			}
			if row.message != "" && outcome.Message != row.message {
				t.Fatalf("message %q", outcome.Message)
			}
			if row.name == "T12/137" && strings.Contains(outcome.Message, "refused") {
				t.Fatal("the unexpected-exit message says refused")
			}
			executed := row.status.Executed()
			if !executed && (result.StdoutBytes != 0 || result.StderrBytes != 0 || r.dst.execs.Load() != 0) {
				t.Fatalf("a not-executed step stored %d/%d bytes after %d destination execs", result.StdoutBytes, result.StderrBytes, r.dst.execs.Load())
			}
			if (row.status == succeeded) != (x.exec.Receipt != nil) {
				t.Fatalf("receipt %+v", x.exec.Receipt)
			}
			// One marker before SEND's Start, one result, one release: at RECV's
			// guard pass once RECV may run, never at SEND's Start.
			if len(x.journal.before) != map[bool]int{true: 1}[row.marked] || len(x.journal.after) != 1 || x.count("release") != 1 {
				t.Fatalf("events %v", x.events)
			}
			if executed && !slices.Equal(x.events, []string{"before", "send", "release", "recv", "after"}) ||
				slices.Index(x.events, "release") < slices.Index(x.events, "send") || slices.Index(x.events, "release") > slices.Index(x.events, "after") {
				t.Fatalf("events %v", x.events)
			}
			assertStepCommits(t, r.draft, result, row.marked, executed)
			assertNoEvidenceLeak(t, result, r.envelope)
			switch row.name {
			case "T7/over-cap":
				if x.envelopeLen != MaxTransferEnvelopeBytes+1 {
					t.Fatalf("runner retained %d envelope bytes", x.envelopeLen)
				}
			case "T9/before-recv", "T9/recv-handshake":
				if got := r.src.received(); len(got) != 1 || len(got[0]) != 0 || len(r.dst.received()) != 0 {
					t.Fatalf("stdin seen: source %d execs, destination %d", len(got), len(r.dst.received()))
				}
				// K16 is checked before RECV's dial, and again at its guard.
				if want := map[string]int32{"T9/before-recv": 0, "T9/recv-handshake": 1}[row.name]; r.dst.conns.Load() != want {
					t.Fatalf("%d destination connections", r.dst.conns.Load())
				}
			case "T16":
				if got := r.dst.received(); len(got) != 1 || !bytes.Equal(got[0], r.envelope) {
					t.Fatal("destination stdin is not the source stdout")
				}
				if *x.exec.Receipt != (Receipt{XferID: sampleXferID, Bytes: 4242}) {
					t.Fatalf("receipt %+v", *x.exec.Receipt)
				}
				// Dispatch once: a second Run makes no connection.
				conns := r.src.conns.Load() + r.dst.conns.Load()
				if _, err := x.runner.Run(context.Background(), x.legs, x.journal); err == nil || r.src.conns.Load()+r.dst.conns.Load() != conns || len(x.journal.after) != 1 {
					t.Fatalf("second run: %v", err)
				}
			}
		})
	}
}

// Run dispatches once: never after Close, and never with legs that did not
// come from VerifyTransferLegs; OnRelease still runs once.
func TestTransferRunnerDispatchOnly(t *testing.T) {
	r := newTransferRig(t, defaultRig())
	for name, legs := range map[string]TransferLegs{"closed": {}, "unverified": {SendWire: "touch /x", RecvWire: "touch /y", XferID: sampleXferID}} {
		runner, err := NewTransferRunner(r.draft, r.src.client, registryFunc(func(alias string) (approvalplan.RouteSnapshot, string, error) {
			return r.route(alias), r.route(alias).Digest(), nil
		}), r.clock)
		if err != nil {
			t.Fatal(err)
		}
		releases := 0
		runner.OnRelease = func() { releases++ }
		if err = runner.HoldWindows(approvalplan.Now{Wall: r.clock.Wall(), Elapsed: r.clock.Elapsed()}, []time.Time{r.decidedAt.Add(xferWindow)}); err != nil {
			t.Fatal(err)
		}
		if name == "closed" {
			runner.Close()
			if legs, err = VerifyTransferLegs(r.draft, r.decidedAt, r.sign(t, r.spec(t))); err != nil {
				t.Fatal(err)
			}
		}
		j := &journal{}
		if _, err = runner.Run(context.Background(), legs, j); err == nil || releases != 1 || len(j.before)+len(j.after) != 0 {
			t.Fatalf("%s: err %v, %d releases, journal %v %v", name, err, releases, j.before, j.after)
		}
	}
	if r.src.conns.Load()+r.dst.conns.Load() != 0 {
		t.Fatal("a refused run connected")
	}
}

// RECV bodies are capped at a transfer draft's per-stream cap on both paths,
// and the capped step still commits.
func TestTransferRunnerRecvCap(t *testing.T) {
	o := defaultRig()
	o.dst.stderr = bytes.Repeat([]byte("e"), approvalplan.MaxStreamOutputBytes+1)
	r := newTransferRig(t, o)
	result := r.run(t).exec.Result
	if result.Status != approvalplan.StepSucceeded || len(result.Stderr) != approvalplan.MaxStreamOutputBytes || !result.Truncated ||
		result.StderrBytes != approvalplan.MaxStreamOutputBytes+1 || result.StderrSHA256 != outputDigest(result.Stderr) {
		t.Fatalf("status %s, stderr %d of %d bytes, truncated %v", result.Status, len(result.Stderr), result.StderrBytes, result.Truncated)
	}
	assertStepCommits(t, r.draft, result, true, true)
}

// T1: legs that disagree with the draft are refused before any runner is
// built, so neither gate sees a connection.
func TestVerifyTransferLegs(t *testing.T) {
	r := newTransferRig(t, defaultRig())
	src, dst := r.srcRoute.TrustedHostFingerprint, r.dstRoute.TrustedHostFingerprint
	type mutation struct {
		spec  func(*legSpec)
		draft func(*approvalplan.ApprovalDraft)
		sigs  func([]string) []string
	}
	spec := func(f func(*legSpec)) mutation { return mutation{spec: f} }
	cases := []struct {
		field string
		m     mutation
	}{
		{"draft", mutation{draft: func(d *approvalplan.ApprovalDraft) { d.Kind = approvalplan.KindCommandJob }}},
		{"signatures", mutation{sigs: func(s []string) []string { return s[:1] }}},
		{"signatures", mutation{sigs: func(s []string) []string { return append(s, s[1]) }}},
		{"send.envelope", mutation{sigs: func(s []string) []string { s[0] = "SSHGATE_SIG:x"; return s }}},
		{"recv.envelope", mutation{sigs: func(s []string) []string { s[1] = "not a signature"; return s }}},
		{"send.cmd", mutation{sigs: func(s []string) []string { return []string{s[1], s[0]} }}},
		{"send.signature", spec(func(s *legSpec) { s.sigLen[0] = 32 })},
		{"recv.signature", spec(func(s *legSpec) { s.sigLen[1] = 63 })},
		{"send.net", spec(func(s *legSpec) { s.payloads[0].Net = true })},
		{"recv.net", spec(func(s *legSpec) { s.payloads[1].Net = true })},
		{"send.reveal", spec(func(s *legSpec) { s.payloads[0].Reveal = true })},
		{"recv.reveal", spec(func(s *legSpec) { s.payloads[1].Reveal = true })},
		{"send.ts", spec(func(s *legSpec) { s.payloads[0].TS++ })},
		{"recv.ts", spec(func(s *legSpec) { s.payloads[1].TS-- })},
		{"send.exp", spec(func(s *legSpec) { s.payloads[0].Exp++ })},
		{"recv.exp", spec(func(s *legSpec) { s.payloads[1].Exp-- })},
		{"send.cmd", spec(func(s *legSpec) { s.payloads[0].Cmd = "SSHGATE_XFER_SEND x" })},
		{"recv.cmd", spec(func(s *legSpec) { s.payloads[1].Cmd = s.payloads[0].Cmd })},
		{"send.src_path", spec(func(s *legSpec) { s.payloads[0].Cmd = r.sendCmd(t, sampleXferID, dst, "/srv/app/other") })},
		{"send.dest_id", spec(func(s *legSpec) { s.payloads[0].Cmd = r.sendCmd(t, sampleXferID, src, xferSrcPath) })},
		{"recv.src_id", spec(func(s *legSpec) { s.payloads[1].Cmd = r.recvCmd(t, sampleXferID, dst, dst, xferDstPath) })},
		{"recv.dest_id", spec(func(s *legSpec) { s.payloads[1].Cmd = r.recvCmd(t, sampleXferID, src, src, xferDstPath) })},
		{"recv.dest_path", spec(func(s *legSpec) { s.payloads[1].Cmd = r.recvCmd(t, sampleXferID, src, dst, "/etc/app/other") })},
		{"recv.mode", mutation{draft: func(d *approvalplan.ApprovalDraft) { d.Transfer.Mode = "0644" }}},
		{"xfer_id", spec(func(s *legSpec) { s.payloads[1].Cmd = r.recvCmd(t, "OtherTransferId0123456", src, dst, xferDstPath) })},
		{"send.host", spec(func(s *legSpec) { s.payloads[0].Host = dst })},
		{"recv.host", spec(func(s *legSpec) { s.payloads[1].Host = src })},
	}
	for _, c := range cases {
		t.Run(c.field, func(t *testing.T) {
			legSpec, d := r.spec(t), r.draft
			transfer := *d.Transfer
			d.Transfer = &transfer
			if c.m.spec != nil {
				c.m.spec(&legSpec)
			}
			if c.m.draft != nil {
				c.m.draft(&d)
			}
			sigs := r.sign(t, legSpec)
			if c.m.sigs != nil {
				sigs = c.m.sigs(sigs)
			}
			legs, err := VerifyTransferLegs(d, r.decidedAt, sigs)
			var mismatch *LegMismatch
			if !errors.As(err, &mismatch) || mismatch.Field != c.field || legs != (TransferLegs{}) {
				t.Fatalf("error %v, legs %+v", err, legs)
			}
			if r.src.conns.Load()+r.dst.conns.Load() != 0 {
				t.Fatal("a refused transfer connected")
			}
		})
	}
	sigs := r.sign(t, r.spec(t))
	if legs, err := VerifyTransferLegs(r.draft, r.decidedAt, sigs); err != nil || legs != (TransferLegs{SendWire: sigs[0], RecvWire: sigs[1], XferID: sampleXferID}) {
		t.Fatalf("the signer's own legs: %+v, %v", legs, err)
	}
}

// OnRelease runs once: at the last signed Start, or at the first abort.
func TestRunnerOnReleaseOnce(t *testing.T) {
	for _, abort := range []bool{false, true} {
		t.Run(fmt.Sprint("abort=", abort), func(t *testing.T) {
			releases := 0
			var at []int // releases seen at each dispatch's guard pass
			transport := phasedFunc(func(_ context.Context, _, _ string, _ int, _ string, _ io.Reader, g func() error, out, _ io.Writer) (int, error) {
				if g != nil && g() != nil {
					t.Fatal("guard refused")
				}
				at = append(at, releases)
				if abort {
					return -1, errors.New("lost")
				}
				return 0, nil
			})
			r, _, dispatches := runnerFixture(t, []string{"touch /a", "touch /b", "cat /c"}, approvalplan.StopAnyNonzero, transport)
			r.SetOnRelease(func() { releases++ })
			if _, err := r.Run(context.Background(), dispatches, nil); err != nil {
				t.Fatal(err)
			}
			r.Close()
			want := []int{0, 1, 1}
			if abort {
				want = []int{0}
			}
			if releases != 1 || !slices.Equal(at, want) {
				t.Fatalf("%d releases; per dispatch %v", releases, at)
			}
		})
	}
}
