package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/livelog"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xfer"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// TestXferE2E_GrepTheLogs is the PHASE ACCEPTANCE GATE (P3 spec §5.3). It wires
// two local "gate hosts" (temp dirs) with NO real SSH/daemon, an in-test signer
// on the v2 approval plane (freezes the transfer, approves it, and signs both
// host-bound legs with the shared signer key at Claim), and a real mcp.Server +
// tools.Runner whose Phased runner invokes the REAL gate run() for each host.
// Driving the real `transfer` MCP tool runs the full chain (A13b c6):
//
//	tool → Submit → Claim (signer legs) → gate A SEND (real seal, real audit) →
//	envelope → gate B RECV (real open, real atomic write, real audit) → marker →
//	Report → tool result
//
// then it greps a UNIQUE sentinel plaintext against EVERY surface and requires
// it ABSENT, and confirms the envelope (ciphertext) is absent from every surface
// it must not transit. The dest file must equal the sentinel (positive control).
//
// It is SERIAL — no t.Parallel — because it swaps process-global state
// (os.Stdin/os.Stdout/os.Stderr, SSH_ORIGINAL_COMMAND, and the
// gateDirFn/hostKeyFPsFn package vars) between the two legs.
func TestXferE2E_GrepTheLogs(t *testing.T) {
	const sentinel = "XFERSECRET-e2e-a1b2c3d4e5f6g7h8"

	signerPub, signerPriv := genKey(t)

	// --- Gate A (sender): id key attests. ---
	dirA := t.TempDir()
	seedPub(t, dirA, signerPub, 0o644)
	boxA, idA := genXferKeys(t)
	seedXferKeyFiles(t, dirA, boxA, idA)
	seedAuditAllFull(t, dirA)

	// --- Gate B (recipient): box key opens. ---
	dirB := t.TempDir()
	seedPub(t, dirB, signerPub, 0o644)
	boxB, idB := genXferKeys(t)
	seedXferKeyFiles(t, dirB, boxB, idB)
	seedAuditAllFull(t, dirB)

	const aFP = "SHA256:hostA-fingerprint-eeeeeeeeeeeeeeeeeeeeeeee"
	const bFP = "SHA256:hostB-fingerprint-ffffffffffffffffffffffff"

	// Source file holding the sentinel; dest path the gate B RECV writes.
	srcPath := filepath.Join(t.TempDir(), "secret.env")
	if err := os.WriteFile(srcPath, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	destPath := filepath.Join(t.TempDir(), "delivered.env")

	// In-test signer: signs both legs with the shared signer key and writes a
	// metadata-only "signer audit" line (representing P2's auditTransfer).
	signerAudit := filepath.Join(t.TempDir(), "signer-audit.log")
	signer := &e2eSigner{
		t: t, priv: signerPriv,
		destBox: boxB, srcID: idA,
		auditPath: signerAudit,
	}

	// Registry: src→hostA, dst→hostB (fingerprints the signer binds each leg to).
	r := newE2ERegistry(t, aFP, bFP)

	gateSSH := &e2eGateSSH{
		t:         t,
		hosts:     map[string]e2eHost{"hostA": {dirA, aFP}, "hostB": {dirB, bFP}},
		stderrBuf: &bytes.Buffer{},
	}

	// Real MCP-side live log on disk + a captured operator logger.
	liveLogPath := filepath.Join(t.TempDir(), "audit-live.log")
	liveLog := livelog.New(liveLogPath, 5<<20)
	var loggerBuf bytes.Buffer
	logger := log.New(&loggerBuf, "", 0)

	// Production wires the server's logger into the Runner too, so the
	// coordinator's operator lines are part of the logger surface below.
	runner := &tools.Runner{Servers: r, Approvals: signer, Phased: gateSSH, Logger: logger}
	srv := &mcp.Server{Runner: runner, Logger: logger, LiveLog: liveLog}

	// Drive the REAL Serve over a pipe pair and call the transfer tool.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, c2sR, s2cW) }()

	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "e2e-client", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, &mcpsdk.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}

	res, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{
		Name: mcp.ToolNameTransfer,
		Arguments: map[string]any{
			"src_alias": "src", "src_path": srcPath,
			"dest_alias": "dst", "dest_path": destPath,
			"reason": "move the e2e secret",
		},
	})
	if err != nil {
		t.Fatalf("CallTool transfer: %v", err)
	}
	if res.IsError {
		t.Fatalf("transfer tool returned IsError; content=%+v", res.Content)
	}

	// Positive control: the transfer really delivered the sentinel.
	got, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read dest: %v", err)
	}
	if string(got) != sentinel {
		t.Fatalf("dest file = %q; want the sentinel %q", got, sentinel)
	}

	// The full tool result (StructuredContent + TextContent) as JSON.
	resJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}

	// The one final report the signer accepted: v2 sends it off the MCP host,
	// so it is a surface too.
	reports := signer.reportsSnapshot()
	if len(reports) != 1 || reports[0].Class != approvalplan.ClassSucceeded {
		t.Errorf("signer reports %+v; want one succeeded report", reports)
	}
	reportsJSON, err := json.Marshal(reports)
	if err != nil {
		t.Fatalf("marshal reports: %v", err)
	}

	// --- The grep-the-logs acceptance gate ---
	surfaces := map[string]string{
		"signer final report":    string(reportsJSON),
		"MCP tool result (JSON)": string(resJSON),
		"MCP live-log file":      readFileOrEmpty(liveLogPath),
		"gate A audit log":       readFileOrEmpty(filepath.Join(dirA, "audit.log")),
		"gate B audit log":       readFileOrEmpty(filepath.Join(dirB, "audit.log")),
		"signer audit file":      readFileOrEmpty(signerAudit),
		"captured gate stderr":   gateSSH.stderrBuf.String(),
		"MCP s.Logger buffer":    loggerBuf.String(),
	}
	for name, body := range surfaces {
		if strings.Contains(body, sentinel) {
			t.Errorf("CONFIDENTIALITY: sentinel plaintext leaked into %s:\n%s", name, body)
		}
	}

	// The envelope (ciphertext) must be ABSENT from every surface EXCEPT the
	// in-memory SEND-stdout→RECV-stdin relay (which the fake gate performed).
	envelope := gateSSH.lastEnvelope
	if len(envelope) == 0 {
		t.Fatal("no envelope was captured — the SEND leg did not run")
	}
	envStr := string(envelope)
	// The envelope is a JSON object, so inside a JSON string (the tool result,
	// the final report) its quotes are escaped and the raw bytes no longer
	// match; its sealed ciphertext is base64 and survives any JSON escaping.
	parsed, err := xfer.Unmarshal(envelope)
	if err != nil {
		t.Fatalf("captured envelope does not parse: %v", err)
	}
	sealed := base64.StdEncoding.EncodeToString(parsed.Sealed)
	for _, name := range []string{
		"MCP tool result (JSON)", "MCP live-log file", "signer audit file",
		"captured gate stderr", "MCP s.Logger buffer", "signer final report",
	} {
		if strings.Contains(surfaces[name], envStr) {
			t.Errorf("CONFIDENTIALITY: envelope (ciphertext) leaked into %s", name)
		}
		if strings.Contains(surfaces[name], sealed) {
			t.Errorf("CONFIDENTIALITY: the envelope's sealed ciphertext leaked into %s", name)
		}
	}

	// Sanity: the marker's xferID rode into the metadata result.
	if xferID := signer.xferID(); xferID == "" || !strings.Contains(string(resJSON), xferID) {
		t.Errorf("tool result did not carry the xferID metadata %q", xferID)
	}

	// Clean shutdown.
	_ = cs.Close()
	_ = c2sW.CloseWithError(io.EOF)
	_ = s2cR.Close()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Errorf("Serve returned: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Serve did not return after client close")
	}
}

// ---------------------------------------------------------------------------
// e2e doubles
// ---------------------------------------------------------------------------

// e2eSigner is the in-test signer on the v2 approval plane. Submit freezes the
// transfer draft with the recipient box pub and sender id pub from its own
// fields (standing in for the signer's transfer registry) and approves it as
// the human would; Claim signs both host-bound legs with the shared signer key
// (whose pub is gate.pub on both hosts) and writes a metadata-only "signer
// audit" line; Report keeps the final report.
type e2eSigner struct {
	t         *testing.T
	priv      ed25519.PrivateKey
	destBox   *xfer.BoxKey
	srcID     *xfer.IDKey
	auditPath string

	mu         sync.Mutex
	plan       *approvalplan.ApprovalPlanV1
	summary    approvalplan.Summary
	lastXferID string
	reports    []approvalwire.Report
}

func e2eWireError(code approvalplan.Code, msg string) error {
	return &approvalwire.WireError{Code: code, Message: msg}
}

func (s *e2eSigner) Submit(_ context.Context, draft approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plan != nil {
		if s.plan.RequestID != draft.RequestID {
			return approvalplan.Summary{}, e2eWireError(approvalplan.CodeConflict, "one request per e2e signer")
		}
		return s.summary, nil
	}
	if draft.Transfer == nil {
		return approvalplan.Summary{}, e2eWireError(approvalplan.CodeInvalidRequest, "the e2e signer serves transfers only")
	}
	x := *draft.Transfer
	xferID := "E2Exferid1234567890AB"
	srcFP, destFP := x.Source.Target.TrustedHostFingerprint, x.Destination.Target.TrustedHostFingerprint
	sendCmd, err := xferwire.EncodeSend(s.destBox.Public(), xferID, destFP, x.Source.Path)
	if err != nil {
		return approvalplan.Summary{}, err
	}
	recvCmd, err := xferwire.EncodeRecv(s.srcID.Public(), xferID, srcFP, destFP, x.Mode, x.Destination.Path)
	if err != nil {
		return approvalplan.Summary{}, err
	}
	digest := strings.Repeat("ab", 32)
	now := time.Now().UTC().Round(0)
	plan, err := approvalplan.FreezeDraft(draft, approvalplan.FreezeInputs{RequesterPrincipal: "uid:1000", Now: now, Validity: time.Hour,
		Transfer: &approvalplan.TransferFreezeInputs{
			Source:      approvalplan.TransferKeySnapshot{HostFingerprint: srcFP, Label: "hostA", PublicKey: s.srcID.PublicText(), EntryDigest: digest},
			Destination: approvalplan.TransferKeySnapshot{HostFingerprint: destFP, Label: "hostB", PublicKey: s.destBox.PublicText(), EntryDigest: digest},
			TransferID:  xferID, SendCommand: sendCmd, RecvCommand: recvCmd}})
	if err != nil {
		return approvalplan.Summary{}, e2eWireError(approvalplan.CodeInvalidRequest, err.Error())
	}
	hash, err := approvalplan.PlanHash(plan)
	if err != nil {
		return approvalplan.Summary{}, err
	}
	s.plan = &plan
	s.summary = approvalplan.Summary{RequestID: plan.RequestID, Kind: plan.Kind, PlanHash: hash, Coordinator: plan.Coordinator,
		CreatedAt: now, RequestExpiresAt: plan.RequestExpiresAt, ApprovalStatus: approvalplan.ApprovalApproved, DecidedAt: &now,
		AuthMode: "human", ExecutionStatus: approvalplan.ExecutionNone, NotificationStatus: approvalplan.NotificationSent,
		Class: approvalplan.ClassLive}
	if plan.Coordinator == approvalplan.CoordinatorInProcessSync {
		deadline := now.Add(approvalplan.SyncClaimWindow)
		s.summary.SyncClaimDeadline = &deadline
	}
	return s.summary, nil
}

func (s *e2eSigner) Get(_ context.Context, id string) (approvalplan.Summary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plan == nil || s.plan.RequestID != id {
		return approvalplan.Summary{}, e2eWireError(approvalplan.CodeNotFound, "no such request")
	}
	return s.summary, nil
}

func (s *e2eSigner) Wait(ctx context.Context, ids []string, _ time.Duration) ([]approvalplan.Summary, error) {
	var out []approvalplan.Summary
	for _, id := range ids {
		sum, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	return out, nil
}

// Claim signs each leg with its OWN host binding: SEND=srcFP, RECV=destFP.
func (s *e2eSigner) Claim(_ context.Context, id, planHash string, _ [32]byte) (approvalwire.ClaimAnswer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plan == nil || s.plan.RequestID != id || s.summary.PlanHash != planHash {
		return approvalwire.ClaimAnswer{}, e2eWireError(approvalplan.CodeInvalidClaim, "token_or_plan")
	}
	x := s.plan.Transfer
	at := s.summary.DecidedAt.Unix()
	exp := at + int64(x.SignatureTTLSeconds)
	var sigs []string
	for _, p := range []sigwire.SigPayload{
		{Cmd: x.SendCommand, TS: at, Exp: exp, Host: x.Source.Target.TrustedHostFingerprint},
		{Cmd: x.RecvCommand, TS: at, Exp: exp, Host: x.Destination.Target.TrustedHostFingerprint},
	} {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return approvalwire.ClaimAnswer{}, err
		}
		p.Nonce = hex.EncodeToString(nonce[:])
		sigs = append(sigs, signedLine(s.t, s.priv, p))
	}
	s.lastXferID = x.TransferID
	// Metadata-only signer audit (never the plaintext).
	appendFile(s.t, s.auditPath, "transfer src="+x.Source.Target.TrustedHostFingerprint+" dest="+x.Destination.Target.TrustedHostFingerprint+
		" xfer="+x.TransferID+" mode="+x.Mode+"\n")
	decided := *s.summary.DecidedAt
	ans := approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &decided, Signatures: sigs}
	if s.plan.MintAtPickup {
		signedAt := time.Unix(at, 0).UTC()
		ans.SignedAt = &signedAt
	}
	return ans, nil
}

func (s *e2eSigner) Report(_ context.Context, id, planHash string, _ [32]byte, rep approvalwire.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plan == nil || s.plan.RequestID != id || s.summary.PlanHash != planHash {
		return e2eWireError(approvalplan.CodeInvalidClaim, "token_or_plan")
	}
	s.reports = append(s.reports, rep)
	return nil
}

func (s *e2eSigner) xferID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastXferID
}

func (s *e2eSigner) reportsSnapshot() []approvalwire.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reports)
}

type e2eHost struct{ dir, fp string }

// e2eGateSSH is the Phased runner. Each call invokes the REAL gate run() for
// the targeted host, capturing its stdout/stderr/exit. SEND has no stdin; its
// stdout is the envelope, which the coordinator relays on RECV's stdin.
type e2eGateSSH struct {
	t            *testing.T
	hosts        map[string]e2eHost
	mu           sync.Mutex
	stderrBuf    *bytes.Buffer
	lastEnvelope []byte
}

func (g *e2eGateSSH) record(stderr string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stderrBuf.WriteString(stderr)
}

func (g *e2eGateSSH) RunPhasedTo(_ context.Context, host, _ string, _ int, cmd string, stdin io.Reader, preStart func() error, stdout, stderr io.Writer) (int, error) {
	h, ok := g.hosts[host]
	if !ok {
		g.t.Errorf("unknown host %q", host)
		return 0, fmt.Errorf("e2e: unknown host %q", host)
	}
	if preStart == nil {
		g.t.Errorf("signed leg on %s without a pre-start guard", host)
		return 0, fmt.Errorf("e2e: missing pre-start guard")
	}
	if err := preStart(); err != nil {
		return 0, fmt.Errorf("e2e: pre-start guard refused: %w", err)
	}
	var body []byte
	if stdin != nil {
		b, err := io.ReadAll(stdin)
		if err != nil {
			return 0, err
		}
		body = b
	}
	if len(body) == 0 {
		body = nil
	}
	out, errOut, code := driveGate(g.t, h.dir, h.fp, cmd, body)
	g.record(errOut)
	if body == nil {
		g.mu.Lock()
		g.lastEnvelope = []byte(out)
		g.mu.Unlock()
	}
	_, _ = io.WriteString(stdout, out)
	_, _ = io.WriteString(stderr, errOut)
	return code, nil
}

// driveGate runs the REAL gate run() for one host, pointing the gateDirFn /
// hostKeyFPsFn seams at (dir, fp), setting SSH_ORIGINAL_COMMAND, feeding stdin
// (RECV), and capturing stdout + stderr. All process-global state is restored on
// return, so consecutive legs do not corrupt one another (the SERIAL contract).
func driveGate(t *testing.T, dir, fp, cmd string, stdin []byte) (stdout, stderr string, exit int) {
	t.Helper()
	prevDir, prevFP := gateDirFn, hostKeyFPsFn
	binPath := filepath.Join(dir, "gate")
	gateDirFn = func() (string, string, error) { return dir, binPath, nil }
	hostKeyFPsFn = func() ([]string, error) { return []string{fp}, nil }
	prevEnv, hadEnv := os.LookupEnv("SSH_ORIGINAL_COMMAND")
	_ = os.Setenv("SSH_ORIGINAL_COMMAND", cmd)

	prevIn, prevOut, prevErr := os.Stdin, os.Stdout, os.Stderr
	var inR *os.File
	if stdin != nil {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("stdin pipe: %v", err)
		}
		inR = r
		os.Stdin = r
		go func() { _, _ = w.Write(stdin); _ = w.Close() }()
	}
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	os.Stdout = outW
	os.Stderr = errW

	var obuf, ebuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(&obuf, outR) }()
	go func() { defer wg.Done(); _, _ = io.Copy(&ebuf, errR) }()

	exit = run()

	_ = outW.Close()
	_ = errW.Close()
	wg.Wait()
	_ = outR.Close()
	_ = errR.Close()

	os.Stdin, os.Stdout, os.Stderr = prevIn, prevOut, prevErr
	if inR != nil {
		_ = inR.Close()
	}
	gateDirFn, hostKeyFPsFn = prevDir, prevFP
	if hadEnv {
		_ = os.Setenv("SSH_ORIGINAL_COMMAND", prevEnv)
	} else {
		_ = os.Unsetenv("SSH_ORIGINAL_COMMAND")
	}
	return obuf.String(), ebuf.String(), exit
}

func newE2ERegistry(t *testing.T, aFP, bFP string) *registry.Servers {
	t.Helper()
	r, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add("src", registry.Entry{Host: "hostA", Port: 22, User: "ops", AddedAt: time.Now(), Fingerprint: aFP}); err != nil {
		t.Fatal(err)
	}
	if err := r.Add("dst", registry.Entry{Host: "hostB", Port: 22, User: "ops", AddedAt: time.Now(), Fingerprint: bFP}); err != nil {
		t.Fatal(err)
	}
	return r
}

func appendFile(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		t.Fatalf("write audit: %v", err)
	}
}

func readFileOrEmpty(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
