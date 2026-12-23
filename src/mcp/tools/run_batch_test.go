package tools_test

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// batchSign is a batch-aware Sign fake. It records every sign call so
// tests can assert the request was made exactly once with the right
// commands.
type batchSign struct {
	mu       sync.Mutex
	calls    int
	gotReqID string
	gotCmds  []signpkg.CmdReq
	signed   []signpkg.Signed
	authMode string
	err      error
}

func (f *batchSign) Sign(_ context.Context, requestID string, cmds []signpkg.CmdReq) (signpkg.SignResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.gotReqID = requestID
	f.gotCmds = append([]signpkg.CmdReq(nil), cmds...)
	return signpkg.SignResult{Signed: f.signed, AuthMode: f.authMode}, f.err
}

// RequestGrant / RevokeGrant satisfy SignClient; batch tests never use
// the grant paths.
func (f *batchSign) RequestGrant(_ context.Context, _, _, _ string, _ []string, _ int64) (string, int64, error) {
	return "", 0, nil
}
func (f *batchSign) RevokeGrant(_ context.Context, _, _ string) error { return nil }
func (f *batchSign) ListGrants(_ context.Context, _, _ string) ([]signpkg.GrantInfo, error) {
	return nil, nil
}

// batchSSH records every Run call so tests can verify ordering, count,
// and per-command output mapping.
type batchSSH struct {
	mu sync.Mutex
	// responses keys on the *exact* command string passed to Run; if a
	// key is missing the default zero values + nil err apply. Tests
	// register write entries by their wire-prefix suffix (the literal
	// command) via the `byContains` map below.
	byContains  []sshResponse
	calls       []string
	probes      int // SSHGATE_JAIL probes, answered as a v0.4 gate and kept out of calls
	defaultExit int
	// during, when set, runs inside an approved step's dispatch after its
	// pre-start guard passed (a long-running step).
	during func(wire string)
}

type sshResponse struct {
	// match is a substring; the first response whose match appears in
	// the cmd is returned. Order matters when overlap is possible.
	match  string
	stdout string
	stderr string
	exit   int
	err    error
}

func (f *batchSSH) Run(_ context.Context, _, user string, _ int, cmd string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cmd == "SSHGATE_JAIL" {
		f.probes++
		return []byte(`{"v":1,"sig_v2":true,"account":"` + user + `"}`), nil, 0, nil
	}
	f.calls = append(f.calls, cmd)
	for _, r := range f.byContains {
		if strings.Contains(cmd, r.match) {
			return []byte(r.stdout), []byte(r.stderr), r.exit, r.err
		}
	}
	return nil, nil, f.defaultExit, nil
}

// RunPhasedTo serves an approved batch's steps with the same responses; a
// refused pre-start guard sends no exec request.
func (f *batchSSH) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, _ io.Reader, guard func() error, stdout, stderr io.Writer) (int, error) {
	if guard != nil && guard() != nil {
		return -1, &gatessh.PhasedError{Class: "guard_refused", Phase: "pre_start", Detail: "pre-start guard refused"}
	}
	if f.during != nil {
		f.during(wire)
	}
	out, errOut, exit, err := f.Run(ctx, host, user, port, wire)
	stdout.Write(out)
	stderr.Write(errOut)
	return exit, err
}

// withApprovals routes the runner's write batches to a fakeApprovals that
// approves at Submit and to its batchSSH as the PhasedRunner.
func withApprovals(t *testing.T, runner *tools.Runner) *fakeApprovals {
	t.Helper()
	a := newFakeApprovals(t)
	runner.Approvals, runner.Phased = a, runner.SSH.(*batchSSH)
	return a
}

// draftCommands is the submitted plan's steps as (command, route) pairs.
func draftCommands(a *fakeApprovals) (cmds []string, routes []approvalplan.Route) {
	for _, d := range a.drafts {
		for _, st := range d.CommandJob.Steps {
			cmds, routes = append(cmds, st.ExactCommand), append(routes, st.Route)
		}
	}
	return cmds, routes
}

// makeSignedFor returns a []signpkg.Signed list parallel to writeCmds —
// each entry is a realistic SSHGATE_SIG wire prefix for that command.
func makeSignedFor(t *testing.T, writeCmds []string) []signpkg.Signed {
	t.Helper()
	out := make([]signpkg.Signed, len(writeCmds))
	for i, c := range writeCmds {
		payload := sigwire.SigPayload{Cmd: c, TS: 1, Exp: 60, Nonce: "n"}
		wire, err := sigwire.EncodeSigned([]byte("0123456789012345678901234567890123456789012345678901234567890123"), payload)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = signpkg.Signed{Cmd: c, Sig: wire}
	}
	return out
}

func newRegistryForBatch(t *testing.T) *registry.Servers {
	t.Helper()
	return newRegistryWith(t, "h1", registry.Entry{
		Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: syncFingerprint,
	})
}

func TestRunBatch_AllReads_NoSignCall(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"df -h", "uptime", "whoami"},
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if sign.calls != 0 {
		t.Errorf("sign called %d times for all-reads batch; want 0", sign.calls)
	}
	if ssh.probes != 0 {
		t.Errorf("%d gate checks; want 0", ssh.probes)
	}
	if len(ssh.calls) != 3 {
		t.Fatalf("ssh.calls=%d; want 3", len(ssh.calls))
	}
	if len(out.Results) != 3 {
		t.Fatalf("Results=%d; want 3", len(out.Results))
	}
	for i, res := range out.Results {
		if res.Kind != "read" {
			t.Errorf("Results[%d].Kind=%q; want read", i, res.Kind)
		}
		if res.Skipped {
			t.Errorf("Results[%d].Skipped=true; want false", i)
		}
	}
	if out.Approved {
		t.Error("Approved=true on all-reads batch; want false")
	}
}

func TestRunBatch_AllWrites_OneSignCall(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	writes := []string{"apt update", "apt install -y nginx", "systemctl restart nginx"}
	sign := &batchSign{}
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}
	a := withApprovals(t, runner)

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: writes,
		Reason:   "install nginx",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if a.count("submit") != 1 || a.count("claim") != 1 || len(a.drafts) != 1 {
		t.Fatalf("submits=%d claims=%d; want one approval for the whole batch", a.count("submit"), a.count("claim"))
	}
	steps := a.drafts[0].CommandJob.Steps
	if len(steps) != 3 {
		t.Fatalf("draft steps=%d; want 3", len(steps))
	}
	for i, want := range writes {
		if steps[i].ExactCommand != want || steps[i].Route != approvalplan.RouteSignedWrite {
			t.Errorf("steps[%d]=%q %s; want %q signed_write", i, steps[i].ExactCommand, steps[i].Route, want)
		}
		// The target is the registered alias, not the host (audit M7).
		if steps[i].Target.ServerAlias != "h1" {
			t.Errorf("steps[%d].Target.ServerAlias=%q; want %q (alias, not host)", i, steps[i].Target.ServerAlias, "h1")
		}
		if steps[i].SignatureTTLSeconds != 60 {
			t.Errorf("steps[%d].SignatureTTLSeconds=%d; want 60", i, steps[i].SignatureTTLSeconds)
		}
	}
	if a.drafts[0].RequestID == "" || out.RequestID != a.drafts[0].RequestID {
		t.Errorf("request ID = %q; want the draft's %q", out.RequestID, a.drafts[0].RequestID)
	}
	if ssh.probes != 1 {
		t.Errorf("%d gate checks; want 1", ssh.probes)
	}
	if len(ssh.calls) != 3 {
		t.Fatalf("ssh.calls=%d; want 3", len(ssh.calls))
	}
	for i, c := range ssh.calls {
		if c != a.signatures[i]+" "+writes[i] {
			t.Errorf("ssh.calls[%d]=%q; want the claimed envelope + %q", i, c, " "+writes[i])
		}
	}
	if !out.Approved {
		t.Error("Approved=false; want true")
	}
	if out.Denied {
		t.Error("Denied=true; want false")
	}
	if out.ExecutionStatus != "succeeded" || len(out.ExecutedOrdinals) != 3 || out.Partial {
		t.Errorf("execution = %s %v partial=%v; want succeeded [1 2 3]", out.ExecutionStatus, out.ExecutedOrdinals, out.Partial)
	}
	if len(out.Results) != 3 {
		t.Fatalf("Results=%d; want 3", len(out.Results))
	}
	for i, res := range out.Results {
		if res.Kind != "write" {
			t.Errorf("Results[%d].Kind=%q; want write", i, res.Kind)
		}
		if res.Command != writes[i] {
			t.Errorf("Results[%d].Command=%q; want %q", i, res.Command, writes[i])
		}
		if res.Status != "succeeded" {
			t.Errorf("Results[%d].Status=%q; want succeeded", i, res.Status)
		}
	}
}

// TestRunBatch_WritesPassRegistryFingerprint pins that every write in a batch
// is bound to the server's registry host-key fingerprint, read in code from
// the trusted entry — the agent (which supplies only alias + commands) can
// never influence the binding. Without this, a bulk approval could be minted
// unbound and replayed elsewhere.
func TestRunBatch_WritesPassRegistryFingerprint(t *testing.T) {
	t.Parallel()
	const wantFP = "SHA256:batchHostKeyFingerprintAAAAAAAAAAAAAAAAAAAAA"
	r := newRegistryWith(t, "h1", registry.Entry{
		Host: "1.2.3.4", Port: 22, User: "u", AddedAt: time.Now(), Fingerprint: wantFP,
	})
	writes := []string{"apt update", "systemctl restart nginx"}
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: ssh}
	a := withApprovals(t, runner)

	if _, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias: "h1", Commands: writes, Reason: "refresh nginx",
	}); err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if len(a.drafts) != 1 || len(a.drafts[0].CommandJob.Steps) != 2 {
		t.Fatalf("drafts=%+v; want one with 2 steps", a.drafts)
	}
	for i, st := range a.drafts[0].CommandJob.Steps {
		if st.Target.TrustedHostFingerprint != wantFP {
			t.Errorf("steps[%d] fingerprint=%q; want %q (registry fingerprint, not agent input)", i, st.Target.TrustedHostFingerprint, wantFP)
		}
	}
}

func TestRunBatch_MixedReadWriteRead_SignsOnlyTheWrite(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	cmds := []string{"df -h", "rm /tmp/x", "uptime"}
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: ssh}
	a := withApprovals(t, runner)

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: cmds,
		Reason:   "clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if a.count("submit") != 1 {
		t.Fatalf("submits=%d; want 1", a.count("submit"))
	}
	// Every command is a step of the one plan; only the write is signed.
	got, routes := draftCommands(a)
	if strings.Join(got, "|") != strings.Join(cmds, "|") || routes[0] != approvalplan.RouteUnsignedRead ||
		routes[1] != approvalplan.RouteSignedWrite || routes[2] != approvalplan.RouteUnsignedRead || len(a.signatures) != 1 {
		t.Errorf("plan = %q %v, %d signatures; want the reads unsigned in place and only the write signed", got, routes, len(a.signatures))
	}
	if ssh.probes != 1 {
		t.Errorf("%d gate checks; want 1", ssh.probes)
	}
	if len(ssh.calls) != 3 {
		t.Fatalf("ssh.calls=%d; want 3", len(ssh.calls))
	}
	if ssh.calls[0] != "df -h" {
		t.Errorf("ssh.calls[0]=%q; want raw read 'df -h'", ssh.calls[0])
	}
	if !strings.HasPrefix(ssh.calls[1], "SSHGATE_SIG:") || !strings.HasSuffix(ssh.calls[1], " rm /tmp/x") {
		t.Errorf("ssh.calls[1]=%q; want signed write", ssh.calls[1])
	}
	if ssh.calls[2] != "uptime" {
		t.Errorf("ssh.calls[2]=%q; want raw read 'uptime'", ssh.calls[2])
	}
	if !out.Approved {
		t.Error("Approved=false; want true (the write was approved)")
	}
	if len(out.Results) != 3 {
		t.Fatalf("Results=%d; want 3", len(out.Results))
	}
	if out.Results[0].Kind != "read" {
		t.Errorf("Results[0].Kind=%q; want read", out.Results[0].Kind)
	}
	if out.Results[1].Kind != "write" {
		t.Errorf("Results[1].Kind=%q; want write", out.Results[1].Kind)
	}
	if out.Results[2].Kind != "read" {
		t.Errorf("Results[2].Kind=%q; want read", out.Results[2].Kind)
	}
}

func TestRunBatch_WriteDenied_NoSSH(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: ssh}
	withApprovals(t, runner).decision = approvalplan.ApprovalDenied

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"rm /tmp/x", "uptime"},
		Reason:   "clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if len(ssh.calls) != 0 {
		t.Errorf("ssh.calls=%v; want 0 on denial", ssh.calls)
	}
	if !out.Denied {
		t.Error("Denied=false; want true")
	}
	if out.Approved {
		t.Error("Approved=true; want false on denial")
	}
	if out.Reason != "denied" {
		t.Errorf("Reason=%q; want denied", out.Reason)
	}
	// #26-core: Denial mirrors the Reason token (stop, not retry).
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictApprovalDenied {
		t.Errorf("out.Denial=%+v; want approval_denied", out.Denial)
	}
	if out.Denial != nil && out.Denial.RequiredAction != tools.ActionStopDoNotRetry {
		t.Errorf("RequiredAction=%q; want stop_do_not_retry", out.Denial.RequiredAction)
	}
	if len(out.Results) != 0 {
		t.Errorf("Results=%d; want 0 on denial", len(out.Results))
	}
}

func TestRunBatch_WriteTimeout(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: ssh}
	withApprovals(t, runner).decision = approvalplan.ApprovalExpired

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"rm /tmp/x"},
		Reason:   "clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if out.Reason != "timeout" {
		t.Errorf("Reason=%q; want timeout", out.Reason)
	}
	// #26-core: timeout is the one retryable batch denial (retry once).
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictApprovalTimeout || !out.Denial.Retryable {
		t.Errorf("out.Denial=%+v; want approval_timeout, retryable=true", out.Denial)
	}
	if !out.Denied {
		t.Error("Denied=false; want true on timeout")
	}
	if len(ssh.calls) != 0 {
		t.Errorf("ssh called on timeout: %v", ssh.calls)
	}
}

func TestRunBatch_WriteUnreachable(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	ssh := &batchSSH{}
	// No SignerSockPath set → the socket is absent on disk, so an
	// unreachable error is the Tier-1 "no signer configured" case and
	// the Reason carries the actionable upgrade path (audit item D).
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: ssh}
	withApprovals(t, runner).fail = func(string, int) error { return signpkg.ErrUnreachable }

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"rm /tmp/x"},
		Reason:   "clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if !strings.Contains(out.Reason, "no signer configured") || !strings.Contains(out.Reason, "/sshgate:setup") {
		t.Errorf("Reason=%q; want the Tier-1 'no signer configured … /sshgate:setup' guidance", out.Reason)
	}
	// #26-core: unreachable + socket absent → no_signer_configured (Tier-1).
	if out.Denial == nil || out.Denial.VerdictClass != tools.VerdictNoSignerConfigured {
		t.Errorf("out.Denial=%+v; want no_signer_configured", out.Denial)
	}
	if !out.Denied {
		t.Error("Denied=false; want true on unreachable")
	}
}

// TestRunBatch_AllReadDefault_ContinuesOnError pins the W5-12 default: an
// ALL-READ batch with no explicit stop_on_error CONTINUES past a non-zero
// exit (reads are independent diagnostics that legitimately fail — an absent
// file, an empty crontab — so one failure must not skip the rest).
func TestRunBatch_AllReadDefault_ContinuesOnError(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	// All reads (no sign call); second command exits non-zero.
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "uptime", exit: 0, stdout: "up"},
			{match: "false-cmd", exit: 1, stderr: "boom"},
			{match: "df -h", exit: 0, stdout: "ok"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	// Use only read commands so failure semantics aren't tangled with
	// approvals; leave stop_on_error nil to exercise the read-batch default.
	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"uptime", "grep -r 'false-cmd' /etc", "df -h"},
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if len(out.Results) != 3 {
		t.Fatalf("Results=%d; want 3", len(out.Results))
	}
	if out.Results[1].ExitCode != 1 {
		t.Errorf("Results[1].ExitCode=%d; want 1 (the failing command)", out.Results[1].ExitCode)
	}
	// The KEY assertion: the third read still runs — no skip on an all-read
	// batch with the default.
	for i, res := range out.Results {
		if res.Skipped {
			t.Errorf("Results[%d].Skipped=true; want false (all-read default is continue-on-error)", i)
		}
	}
	if len(ssh.calls) != 3 {
		t.Errorf("ssh.calls=%d; want 3 (all reads run on the all-read default)", len(ssh.calls))
	}
}

// TestRunBatch_AllReadExplicitStopOnError_Aborts pins that an EXPLICIT
// stop_on_error=true still aborts an all-read batch (the caller's explicit
// value always wins over the read-batch default).
func TestRunBatch_AllReadExplicitStopOnError_Aborts(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "uptime", exit: 0, stdout: "up"},
			{match: "false-cmd", exit: 1, stderr: "boom"},
			{match: "df -h", exit: 0, stdout: "ok"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	stop := true
	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:       "h1",
		Commands:    []string{"uptime", "grep -r 'false-cmd' /etc", "df -h"},
		StopOnError: &stop,
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if !out.Results[2].Skipped {
		t.Error("Results[2].Skipped=false; want true (explicit stop_on_error=true aborts)")
	}
	if len(ssh.calls) != 2 {
		t.Errorf("ssh.calls=%d; want 2 (third skipped on explicit stop)", len(ssh.calls))
	}
}

// TestRunBatch_WriteBatchDefault_AbortsOnError pins that a batch containing
// ANY write keeps the stop-on-error default (write ordering matters): with
// stop_on_error nil, a non-zero write aborts the remainder.
func TestRunBatch_WriteBatchDefault_AbortsOnError(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	// The write exits non-zero; the trailing read must be skipped.
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "rm /tmp/a", exit: 1, stderr: "boom"},
			{match: "df -h", exit: 0, stdout: "ok"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}
	withApprovals(t, runner)

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"rm /tmp/a", "df -h"}, // write + read → default stop
		Reason:   "clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if out.Results[0].Kind != "write" {
		t.Fatalf("Results[0].Kind=%q; want write", out.Results[0].Kind)
	}
	if !out.Results[1].Skipped || out.Results[1].Status != "skipped" || out.Results[0].Status != "failed" || !out.Partial {
		t.Errorf("Results=%+v partial=%v; want [failed, skipped] (write batch defaults to stop-on-error)", out.Results, out.Partial)
	}
	if len(ssh.calls) != 1 {
		t.Errorf("ssh.calls=%d; want 1 (read skipped after the failing write)", len(ssh.calls))
	}
}

// TestRunBatch_WriteBatchExplicitStopFalse_RunsAll pins that an explicit
// stop_on_error=false runs a write batch to completion despite a non-zero
// exit (explicit override wins over the write-batch default).
func TestRunBatch_WriteBatchExplicitStopFalse_RunsAll(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "rm /tmp/a", exit: 1, stderr: "boom"},
			{match: "df -h", exit: 0, stdout: "ok"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}
	withApprovals(t, runner)

	stop := false
	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:       "h1",
		Commands:    []string{"rm /tmp/a", "df -h"},
		StopOnError: &stop,
		Reason:      "clean up",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	for i, res := range out.Results {
		if res.Skipped {
			t.Errorf("Results[%d].Skipped=true; want false (explicit stop_on_error=false runs all)", i)
		}
	}
	if len(ssh.calls) != 2 {
		t.Errorf("ssh.calls=%d; want 2 (both run despite the failing write)", len(ssh.calls))
	}
}

// TestRunBatch_MixedReadFailsDefault_WriteStillRuns pins the C2 fix: in a
// write-containing batch under the class-default stop_on_error (nil), a
// leading READ that exits non-zero (e.g. `test -f` on an absent path — a
// legitimate diagnostic failure) must NOT abort the sequence, so the
// already-approved WRITE that follows still runs. Only a WRITE's non-zero
// exit aborts under the default.
func TestRunBatch_MixedReadFailsDefault_WriteStillRuns(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	// The leading read exits 1 (absent file); the write exits 0.
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "test -f", exit: 1, stderr: "No such file or directory"},
			{match: "systemctl restart", exit: 0, stdout: "restarted"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}
	withApprovals(t, runner)

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"test -f /etc/nginx/nginx.conf", "systemctl restart nginx"},
		Reason:   "restart nginx",
		// stop_on_error nil → class-default (write batch = stop-on-error),
		// but a READ's non-zero exit must not trigger it.
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if len(out.Results) != 2 {
		t.Fatalf("Results=%d; want 2", len(out.Results))
	}
	if out.Results[0].Kind != "read" || out.Results[0].ExitCode != 1 {
		t.Errorf("Results[0]=%+v; want a read that exited 1", out.Results[0])
	}
	if out.Results[1].Kind != "write" {
		t.Fatalf("Results[1].Kind=%q; want write", out.Results[1].Kind)
	}
	// The KEY assertion: the approved write is NOT skipped by the read's
	// benign non-zero exit.
	if out.Results[1].Skipped {
		t.Error("Results[1].Skipped=true; want false (a read's non-zero exit must not skip the approved write under the default)")
	}
	if out.Results[1].Stdout != "restarted" {
		t.Errorf("Results[1].Stdout=%q; want restarted (the write ran)", out.Results[1].Stdout)
	}
	if len(ssh.calls) != 2 {
		t.Errorf("ssh.calls=%d; want 2 (both the failing read and the write run)", len(ssh.calls))
	}
	if !out.Approved {
		t.Error("Approved=false; want true (the write was approved and ran)")
	}
}

// TestRunBatch_MixedReadFailsExplicitStop_Aborts pins the other half of the
// C2 fix: when the caller EXPLICITLY sets stop_on_error=true, a leading
// READ's non-zero exit still aborts the batch (explicit wins), so the write
// is skipped.
func TestRunBatch_MixedReadFailsExplicitStop_Aborts(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "test -f", exit: 1, stderr: "No such file or directory"},
			{match: "systemctl restart", exit: 0, stdout: "restarted"},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}
	withApprovals(t, runner)

	stop := true
	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:       "h1",
		Commands:    []string{"test -f /etc/nginx/nginx.conf", "systemctl restart nginx"},
		StopOnError: &stop,
		Reason:      "restart nginx",
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if out.Results[0].ExitCode != 1 {
		t.Errorf("Results[0].ExitCode=%d; want 1", out.Results[0].ExitCode)
	}
	// Explicit stop_on_error=true aborts on ANY non-zero exit, including a
	// read's — so the write is skipped.
	if !out.Results[1].Skipped {
		t.Error("Results[1].Skipped=false; want true (explicit stop_on_error=true aborts on the read's non-zero exit)")
	}
	if len(ssh.calls) != 1 {
		t.Errorf("ssh.calls=%d; want 1 (write skipped after the failing read under explicit stop)", len(ssh.calls))
	}
}

func TestRunBatch_StopOnErrorFalse_RunsAll(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{
		byContains: []sshResponse{
			{match: "uptime", exit: 0},
			{match: "false-cmd", exit: 1},
			{match: "df", exit: 0},
		},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	stop := false
	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:       "h1",
		Commands:    []string{"uptime", "grep -r 'false-cmd' /etc", "df -h"},
		StopOnError: &stop,
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if len(out.Results) != 3 {
		t.Fatalf("Results=%d; want 3", len(out.Results))
	}
	for i, res := range out.Results {
		if res.Skipped {
			t.Errorf("Results[%d].Skipped=true; want false (StopOnError=false runs all)", i)
		}
	}
	if len(ssh.calls) != 3 {
		t.Errorf("ssh.calls=%d; want 3", len(ssh.calls))
	}
}

func TestRunBatch_EmptyCommands_NoCalls(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: nil,
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if sign.calls != 0 {
		t.Errorf("sign.calls=%d; want 0 on empty input", sign.calls)
	}
	if len(ssh.calls) != 0 {
		t.Errorf("ssh.calls=%d; want 0 on empty input", len(ssh.calls))
	}
	if len(out.Results) != 0 {
		t.Errorf("Results=%d; want 0", len(out.Results))
	}
	if out.Approved {
		t.Error("Approved=true; want false on empty input")
	}
}

func TestRunBatch_SingleCommandActsLikeRun(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	sign := &batchSign{}
	ssh := &batchSSH{
		byContains: []sshResponse{{match: "df -h", exit: 0, stdout: "ok"}},
	}
	runner := &tools.Runner{Servers: r, Sign: sign, SSH: ssh}

	out, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "h1",
		Commands: []string{"df -h"},
	})
	if err != nil {
		t.Fatalf("RunBatch: %v", err)
	}
	if sign.calls != 0 {
		t.Errorf("sign.calls=%d; want 0 for single read", sign.calls)
	}
	if len(out.Results) != 1 || out.Results[0].Kind != "read" {
		t.Errorf("Results=%+v; want one read result", out.Results)
	}
	if out.Results[0].Stdout != "ok" {
		t.Errorf("Results[0].Stdout=%q; want ok", out.Results[0].Stdout)
	}
}

func TestRunBatch_UnknownAlias(t *testing.T) {
	t.Parallel()
	r := newRegistryForBatch(t)
	runner := &tools.Runner{Servers: r, Sign: &batchSign{}, SSH: &batchSSH{}}

	_, err := runner.RunBatch(context.Background(), tools.RunBatchInput{
		Alias:    "nope",
		Commands: []string{"df -h"},
	})
	if err == nil {
		t.Fatal("expected error for unknown alias")
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Errorf("error should mention the alias: %v", err)
	}
}
