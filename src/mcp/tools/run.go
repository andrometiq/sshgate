package tools

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// RunInput is the JSON input to the sshgate.run tool. Schema:
//
//	{
//	  "type":"object",
//	  "required":["alias","command"],
//	  "properties":{
//	    "alias":{"type":"string"},
//	    "command":{"type":"string"},
//	    "reveal":{"type":"boolean"},
//	    "reason":{"type":"string"}
//	  }
//	}
type RunInput struct {
	Network bool   `json:"network,omitempty" jsonschema:"request network for this one read; requires reason; refused for writes and daemon-read verbs"`
	Alias   string `json:"alias" jsonschema:"registered server alias (run sshgate.list_servers to see options)"`
	Command string `json:"command" jsonschema:"shell command to run on the remote host"`
	// Reveal requests a SECRET-REVEAL for THIS single command: its output is
	// run un-redacted so raw secret values reach you. It always requires a
	// separate, explicit human approval and forces the signed path even for a
	// read. It is single-command only (run_batch never reveals) and REQUIRES a
	// non-empty reason. Use it sparingly — the raw secret then reaches the AI
	// provider and the approval chat. Default false.
	Reveal bool `json:"reveal,omitempty" jsonschema:"request SECRET-REVEAL: run this one command's output WITHOUT redaction (raw secrets reach the agent). Requires reason. Single command only. Default false."`
	// Reason is the agent-stated intent for the whole request (spec E12): one
	// request-level field, required for any approval (a write, a reveal, a
	// network read) and shown to the approver as unverified. It is not the
	// output's Reason (the classifier's or denial's reason).
	Reason string `json:"reason,omitempty" jsonschema:"Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."`
	// MaxOutputBytes optionally overrides the per-command output byte cap for
	// THIS call. Each of stdout and stderr is independently truncated to this
	// many bytes (a truncation marker naming the dropped/total byte counts is
	// appended and is NOT counted against the budget). Absent (nil) uses the
	// server default (256 KiB); 0 disables the cap (unlimited output). Raise
	// it only when you genuinely need the full output of a large read.
	MaxOutputBytes *int `json:"max_output_bytes,omitempty" jsonschema:"optional per-command output byte cap; each of stdout/stderr is truncated independently with a marker. Absent uses the server default (262144); 0 = unlimited (refused for async)."`
	// Async submits a write to the local sshgate-executor service and returns
	// promptly with request_id (collect results via await_approvals). Plain
	// reads ignore async and run immediately (spec K9, C3).
	Async bool `json:"async,omitempty" jsonschema:"submit this write asynchronously to sshgate-executor and return immediately with request_id (collect results via await_approvals). Plain reads ignore async and run immediately."`
}

// RunOutput is the structured result. The MCP server layer also
// surfaces it as a TextContent block so older clients can see it.
type RunOutput struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code" jsonschema:"remote exit status; meaningful only when execution_status is a terminal known result (not while async is pending)"`
	// Kind is "read" or "write" — Claude can see whether the command
	// was routed through the approval flow.
	Kind string `json:"kind"`
	// Approved is true when a sign request was made and approved (i.e.
	// for writes). Reads are always direct, never solicited approval.
	Approved bool `json:"approved"`
	// Revealed is true when this command ran as a SECRET-REVEAL (its output
	// bypassed the gate's redactor). It is an indicator only — the raw output
	// already reached the agent — so downstream audit surfaces (the live log)
	// can record THAT a reveal happened while blanking the raw secret. Never
	// set on the read or ordinary-write paths.
	Revealed bool `json:"revealed,omitempty"`
	// AuthMode (F4) records HOW a write was authorised, threaded up from the
	// signer's socket response: "human" = a real-time Telegram tap;
	// "grant:<id>" = a standing-grant auto-sign; "" for reads (and an old
	// signer that omits it). It is metadata for the MCP live-log's
	// human-vs-grant distinction, not a secret. Never set on the read path.
	AuthMode string `json:"auth_mode,omitempty"`
	// Reason (#26, W2-4) names WHY a command was classified as a write — the
	// friendlier-denial aid from classify.Explain (e.g. "segment 2 `rm x`:
	// `rm` is not a recognized read utility"). Set on the write route only;
	// empty on reads and on the reveal route (a reveal is intentional, not a
	// misclassification). It is advisory MCP-side surfacing — the gate's
	// security decision stays on classify.Classify.
	Reason string `json:"reason,omitempty"`
	// Denial (#26-core) is the structured, agent-parseable verdict CLASS +
	// remedy when a command did not run and the agent must act (rephrase,
	// escalate, stop, retry once, or provide a reason). Nil on success and on
	// non-verdict infra errors. Additive and migration-neutral — see denial.go.
	// It is SET on every recognised refusal return; the MCP handler preserves
	// it even on the Go-error path (server.go runHandler) so it is not lost.
	Denial *Denial `json:"denial,omitempty"`
	// Enforcement is the per-command read-jail enforcement for materialized
	// read commands (always literal "unknown" until deferred P5.3; omitted on
	// writes). Never copied from HostCapability.
	Enforcement string `json:"enforcement,omitempty" jsonschema:"per-command read-jail enforcement; always 'unknown' on materialized read results (omitted on writes)"`
	// HostCapability is the stored host-level read-jail capability observation
	// from the registry, qualified separately from per-command Enforcement.
	// Present on materialized read results; omitted on writes.
	HostCapability *capability.View `json:"host_capability,omitempty" jsonschema:"stored host read-jail capability observation, qualified separately from per-command enforcement; present on materialized read results"`
	// Error carries transport or execution error context when a command failed
	// before producing a normal remote exit status (ExitCode is -1).
	Error string `json:"error,omitempty" jsonschema:"transport or execution error context when the command failed before a normal remote exit status"`

	// The v2 approval request a write or reveal went through (spec A13b, E20):
	// its ID, decision, and the job's E29 class, executed steps and partial flag.
	RequestID          string `json:"request_id,omitempty" jsonschema:"the approval request this write or reveal went through"`
	ApprovalStatus     string `json:"approval_status,omitempty" jsonschema:"the approval decision: pending, approved, denied, canceled, expired or error"`
	ExecutionStatus    string `json:"execution_status,omitempty" jsonschema:"what ran: succeeded, failed, indeterminate (may have run), expired_unexecuted, stale_target, failed_not_started, or async job state"`
	NotificationStatus string `json:"notification_status,omitempty" jsonschema:"async submit notification status: not_started, sending, sent, uncertain, error or not_applicable"`
	Async              bool   `json:"async,omitempty" jsonschema:"true when submitted asynchronously to sshgate-executor"`
	ExecutedOrdinals   []int  `json:"executed_ordinals,omitempty" jsonschema:"the steps that ran or may have run"`
	Partial            bool   `json:"partial,omitempty" jsonschema:"true when some steps ran and a later one did not"`

	// AICheck and Note tell of the AI check of a standing grant with
	// instructions (denial.go). They never hold the AI's own words.
	AICheck string `json:"ai_check,omitempty" jsonschema:"set when the AI check of a standing grant did not clear this request: checking, veto, unsure, unusable, unavailable or ended"`
	Note    string `json:"note,omitempty" jsonschema:"what happened after the AI check"`
}

// SignClient is the subset of sign.Client that Runner needs. It
// exists so tests can inject a fake without standing up the
// signer socket.
type SignClient interface {
	// Sign returns a SignResult (the signed wire strings + the F4 auth-mode
	// marker reporting human-vs-grant) on approval, or a sentinel error.
	Sign(ctx context.Context, requestID string, cmds []signpkg.CmdReq) (signpkg.SignResult, error)
	// RequestGrant asks the signer to mint a standing grant (one human
	// approval → auto-sign matching writes for the window). Returns the
	// grant id + Unix expiry on approval.
	RequestGrant(ctx context.Context, requestID, alias, scope string, commands []string, durationSec int64) (grantID string, expiryUnix int64, err error)
	// RevokeGrant drops the standing grant for alias (de-escalation; no
	// approval needed).
	RevokeGrant(ctx context.Context, requestID, alias string) error
	// ListGrants reports the signer's in-memory LIVE standing grants
	// (optionally filtered to alias). Read-only: no approval, no backend.
	// Used to reconcile true grant state after a request_grant timeout.
	ListGrants(ctx context.Context, requestID, alias string) ([]signpkg.GrantInfo, error)
}

// SSHRunner is the subset of ssh.Client that Runner needs. It
// exists so tests can inject a fake without standing up an SSH
// server.
type SSHRunner interface {
	Run(ctx context.Context, host, user string, port int, cmd string) ([]byte, []byte, int, error)
}

// StdinRunner is the subset of ssh.Client that update_gate needs to stream
// the new gate binary on the SSH session's stdin. Kept separate from SSHRunner
// so the many SSHRunner fakes need no update.
type StdinRunner interface {
	RunWithStdin(ctx context.Context, host, user string, port int, cmd string, stdin io.Reader) ([]byte, []byte, int, error)
}

// TransferClient is the subset of sign.Client the transfer tool needs. It is
// kept SEPARATE from SignClient (rather than adding Transfer there) so the many
// SignClient fakes in the test tree need no update — the same StdinRunner
// precedent that avoided touching every SSHRunner fake.
type TransferClient interface {
	// Transfer requests a box→box SECRET TRANSFER approval (one human tap →
	// two signed, host-bound legs). The MCP passes fingerprints from its
	// trusted registry; the signer sources the pubkeys + mints the xferID.
	Transfer(ctx context.Context, requestID string, req signpkg.TransferReq) (signpkg.TransferResult, error)
}

// ApprovalClient is the v2 approval plane the write tools' synchronous
// coordinators use (spec A13b): the subset of *sign.ApprovalClient they call.
// Its errors are that client's typed set (approvalwire.ErrBusy,
// ErrStorageUncertain, ErrSignerIncompatible, ErrResponseLost, a
// *approvalwire.WireError, sign's dial errors). It never retries; the
// coordinator owns the retry rule.
type ApprovalClient interface {
	Submit(ctx context.Context, draft approvalplan.ApprovalDraft) (approvalplan.Summary, error)
	Get(ctx context.Context, requestID string) (approvalplan.Summary, error)
	Wait(ctx context.Context, ids []string, wait time.Duration) ([]approvalplan.Summary, error)
	Claim(ctx context.Context, requestID, planHash string, claimToken [32]byte) (approvalwire.ClaimAnswer, error)
	Report(ctx context.Context, requestID, planHash string, claimToken [32]byte, rep approvalwire.Report) error
}

// Runner is the sshgate.run tool implementation. All fields must be
// non-nil before calling Run; the MCP entry point sets them at
// startup.
type Runner struct {
	capMu         sync.Mutex
	caps          map[string]*hostCap
	capGeneration map[string]uint64

	Servers *registry.Servers
	Sign    SignClient
	SSH     SSHRunner

	// Approvals is the v2 approval plane (Submit, Get, Wait, Claim, Report)
	// that the write tools move to from Sign (spec A13b). Sign stays for
	// revoke_grant, list_grants and run(network:true). Production wires a
	// *sign.ApprovalClient on the same socket as Sign.
	Approvals ApprovalClient

	// Phased runs every signed dispatch with its pre-start guard (E28).
	// Production wires the same *ssh.Client as SSH.
	Phased jobplan.PhasedRunner

	// Clock is the synchronous coordinator's two-clock source (SA-1 rule
	// 3.4); nil is elapsed.Real(). SyncWaitBudget is its wait budget (E26);
	// zero is DefaultSyncWaitBudget. SyncSleep replaces its backoff wait in
	// tests; nil waits on a timer.
	Clock          elapsed.Clock
	SyncWaitBudget time.Duration
	SyncSleep      func(context.Context, time.Duration) error

	// Logger takes the coordinators' operator-side lines: request ID, class
	// and cause, never a command's output or a report body. Production wires
	// the server's logger; nil logs nothing.
	Logger *log.Logger

	// SSHStdin and Xfer were v1's update_gate and transfer paths. No tool
	// uses them since A13b c5 and c6 (both run through Approvals and Phased);
	// production still wires them until the v1 clients go.
	SSHStdin StdinRunner
	Xfer     TransferClient

	// StagedGatePath is the absolute path to the operator's locally-staged
	// gate binary (what `make install-local` writes to
	// ~/.config/sshgate/bin/sshgate-gate-linux-amd64, or $SSHGATE_GATE_BIN).
	// update_gate reads it ONCE, hashes that buffer, and streams that same
	// buffer — the agent never supplies bytes or a hash (R5). Set by main; an
	// empty value disables update_gate with an actionable error.
	StagedGatePath string

	// KeyPath is the absolute path to the SSH private key used by the
	// SSH client. It is stored here so the run/run_batch paths can
	// produce an actionable "run /sshgate:setup" error when the key
	// file is absent, rather than surfacing an opaque open-failure.
	// Must match the path configured on the SSH field's underlying
	// client. Zero value disables the pre-flight check (tests that do
	// not care about this error shape may leave it empty).
	KeyPath string

	// WriteTTLSec is the signature validity window for writes,
	// passed to the daemon as ttl_seconds. Zero means
	// DefaultWriteTTLSec.
	WriteTTLSec int64

	// AddServerCfg holds local-path overrides (gate binary, signing
	// pubkey, SSHGate dedicated pubkey) for the shared provisioning
	// machinery. Tests inject this; production leaves it zero.
	AddServerCfg AddServerConfig

	// SignerSockPath is the absolute path to the signer Unix
	// socket. Status() dials this path to report signer reachability;
	// other tools route through Sign (which carries its own SocketPath).
	// Production wires the same path into both.
	SignerSockPath string

	// Executor is the local sshgate-executor client for async run/run_batch,
	// await_approvals, list_pending_approvals and status probing (spec C3).
	// Nil when async execution is not wired; sync paths stay unaffected.
	Executor ExecutorClient
	// ExecutorSockPath is the configured sshgate-executor socket path shown
	// in Status(). Empty disables executor reporting when Executor is nil.
	ExecutorSockPath string

	// DefaultMaxOutputBytes is the default per-command output byte cap
	// applied to the STRUCTURED run/run_batch stdout and stderr (each
	// stream capped independently) when a call does not override it
	// (RunInput/RunBatchInput.MaxOutputBytes == nil). The truncation marker
	// is appended OUTSIDE this budget. Zero means uncapped — the value tests
	// leave when they do not set it, so their exact-output assertions are
	// unaffected; production wires DefaultOutputCapBytes. This cap lives in
	// the tools layer ONLY: it never reaches ssh.Client, so the update_gate
	// readback and the box→box transfer envelope are never touched.
	DefaultMaxOutputBytes int
}

func (r *Runner) logf(format string, args ...any) {
	if r.Logger != nil {
		r.Logger.Printf(format, args...)
	}
}

// DefaultWriteTTLSec is the default sig-validity window for writes —
// long enough to cover dial+exec, well under sigwire.MaxSigValidity. Kept
// tight (60s) to shrink the window in which an approved signature could be
// replayed between the human's approval and gate execution; the gate still
// independently caps every window at sigwire.MaxSigValidity. The v2 draft
// fixes the same 60 s per signed_write step, single or bulk.
const DefaultWriteTTLSec = 60

// DefaultSyncWaitBudget is how long a synchronous write waits for its
// approval from Submit's return (E26): sigwire.ApprovalWindow.
const DefaultSyncWaitBudget = sigwire.ApprovalWindow

// Run resolves the alias from the registry, classifies the command,
// and dispatches:
//   - read  → SSH directly with the literal command;
//   - write → Sign (one-cmd request), then SSH with the signed
//     wire prefix.
//
// Errors from Sign and SSH are wrapped (errors.Is preserves the
// sentinel). Unknown aliases produce a friendly error mentioning the
// alias by name.
func (r *Runner) Run(ctx context.Context, in RunInput) (RunOutput, error) {
	if r.Servers == nil {
		return RunOutput{}, errors.New("tools: Servers is nil")
	}
	if r.Sign == nil && !in.Network && !in.Async {
		return RunOutput{}, errors.New("tools: Sign is nil")
	}
	if r.SSH == nil {
		return RunOutput{}, errors.New("tools: SSH is nil")
	}
	if strings.TrimSpace(in.Command) == "" {
		return RunOutput{}, errors.New("tools: command is empty")
	}
	if strings.HasPrefix(in.Command, sigwire.EnvelopePrefix) {
		return RunOutput{}, errors.New("tools: command prefix SSHGATE_READ is reserved")
	}
	if in.Alias == "" {
		return RunOutput{}, errors.New("tools: alias is empty")
	}

	entry, ok := r.Servers.Get(in.Alias)
	if !ok {
		return RunOutput{}, fmt.Errorf("tools: unknown server alias %q (check sshgate.list_servers)", in.Alias)
	}

	// Resolve the output cap once for this call (explicit override, else the
	// Runner default). Applied to the STRUCTURED stdout/stderr below.
	cap := r.effectiveOutputCap(in.MaxOutputBytes)

	if in.Network {
		if in.Async {
			return RunOutput{}, errors.New("tools: async is not supported with network:true; use synchronous run")
		}
		return r.runNetwork(ctx, in, entry, cap)
	}

	// SECRET-REVEAL is signed-only: a reveal must carry a human approval that
	// the signer turns into a reveal=true signature, so it ALWAYS routes
	// through the sign path — even when the command classifies as a read (a
	// reveal of `cat secret.env` would otherwise run direct/unsigned and the
	// gate would never honour the flag). The reason is mandatory: reject here,
	// before any Telegram tap, so the agent always supplies a justification the
	// human can weigh.
	if in.Reveal {
		if in.Async {
			return RunOutput{}, errors.New("tools: async is not supported with reveal:true (revealed secrets must not be stored in the durable executor journal); omit async to run synchronously")
		}
		if strings.TrimSpace(in.Reason) == "" {
			out := RunOutput{Denial: newDenial(VerdictRevealNeedsReason)}
			annotateRevealRead(&out, in.Command, entry)
			return out,
				errors.New("tools: reveal requires a non-empty reason (a SECRET-REVEAL exposes raw secret values to the agent; the human approver needs to know why)")
		}
		// The reveal route is intentional, not a misclassification — no reason.
		out, err := r.runWrite(ctx, in.Alias, entry, in.Command, true, in.Reason, "", cap)
		annotateRevealRead(&out, in.Command, entry)
		return out, err
	}

	// Explain returns the SAME Kind as Classify plus the first write reason
	// (#26). The gate's own decision path still runs classify.Classify; this is
	// an MCP-side surfacing only.
	kind, reason := classify.Explain(in.Command)
	rs := reason.String()
	switch kind {
	case classify.KindUnknown:
		// The classifier reports KindUnknown only for empty/whitespace
		// input — already handled above.
		return RunOutput{}, fmt.Errorf("tools: could not classify command %q", in.Command)
	case classify.KindRead:
		return r.runRead(ctx, entry, in.Command, cap)
	case classify.KindWrite:
		if in.Async {
			return r.runAsync(ctx, in.Alias, entry, in.Command, in.Reason, rs, in.MaxOutputBytes)
		}
		return r.runWrite(ctx, in.Alias, entry, in.Command, false, in.Reason, rs, cap)
	default:
		return RunOutput{}, fmt.Errorf("tools: unexpected classification %v", kind)
	}
}

func (r *Runner) runRead(ctx context.Context, e registry.Entry, cmd string, cap int) (RunOutput, error) {
	out := RunOutput{Kind: "read"}
	annotateSingleRead(&out, cmd, e)
	if err := r.checkKeyReady(); err != nil {
		out.ExitCode = -1
		out.Error = err.Error()
		return out, err
	}
	stdout, stderr, exit, err := r.SSH.Run(ctx, e.Host, e.User, e.Port, cmd)
	outStr, _ := capOutput(string(stdout), cap)
	errStr, _ := capOutput(string(stderr), cap)
	out.Stdout = outStr
	out.Stderr = errStr
	if err != nil {
		out.ExitCode = -1
		out.Error = err.Error()
		out.Denial = unsignedLeaseDenial(err, stderr)
		return out, fmt.Errorf("ssh exec: %w", err)
	}
	out.ExitCode = exit
	out.Denial = readJailDenialWithDiagnostic(exit, stderr)
	return out, nil
}

// gateReadJailMarker is the line prefix the gate writes to stderr when it
// refuses a read because the host's kernel read jail could not be confirmed or
// set up (src/gate/cmd/sshgate-gate). It shares exit 77 with a missing
// signature, so the stderr line is what tells the two apart.
const gateReadJailMarker = "gate: read jail unavailable"

// readJailDenied reports whether a gate exit is the read-jail refusal rather
// than a signature deny. A command that runs prints the gate's line only if it
// forges it, and then gets read-jail advice instead of re-tier advice: both
// stop and escalate to a human, so nothing is unlocked either way.
func readJailDenied(exit int, stderr []byte) bool {
	return exit == 77 && bytes.Contains(stderr, []byte(gateReadJailMarker))
}

// checkKeyReady returns an actionable error when Runner.KeyPath is set
// but the key file does not exist yet. This surfaces a "run
// /sshgate:setup" prompt to the model rather than an opaque
// open-failure from deep inside the SSH client.
func (r *Runner) checkKeyReady() error {
	if r.KeyPath == "" {
		return nil // pre-flight check disabled (tests or legacy callers)
	}
	if _, err := os.Stat(r.KeyPath); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("tools: SSHGate has no SSH key yet — run /sshgate:setup to create it")
	}
	return nil
}

// errReasonRequired is the local reason_required refusal (E11, E12): it
// comes before any signer call.
var errReasonRequired = errors.New("tools: a write needs a reason: the agent's intent for this request, 1-500 bytes on one line, shown to the human approver")

// runWrite runs a write or a reveal through the v2 synchronous coordinator
// (spec A13b). classifyReason is the friendlier-denial string from
// classify.Explain (#26), threaded onto every RunOutput; empty on the reveal
// route (a reveal is intentional, not a misclassification). Every local
// refusal comes before any signer call.
func (r *Runner) runWrite(ctx context.Context, alias string, e registry.Entry, cmd string, reveal bool, reason, classifyReason string, cap int) (RunOutput, error) {
	out := RunOutput{Kind: "write", Reason: classifyReason}
	// Read-only servers have no signer pubkey on the host, so the gate
	// rejects every write (exit 77). Soliciting an approval first would
	// waste a real Telegram tap on a guaranteed no-op — short-circuit
	// with an actionable upgrade path instead.
	if e.ReadOnly {
		out.Denial = newDenial(VerdictReadOnlyServer)
		return out, readOnlyWriteErr(alias, classifyReason)
	}
	// A write before /sshgate:setup cannot succeed (no key, no signer):
	// surface the same actionable "run /sshgate:setup" guidance the read
	// path uses rather than a deeper, opaque failure.
	if err := r.checkKeyReady(); err != nil {
		out.Denial = newDenial(VerdictNoSignerConfigured)
		return out, err
	}
	if strings.TrimSpace(reason) == "" {
		out.Denial = newDenial(VerdictReasonRequired)
		return out, errReasonRequired
	}
	if denial, err := r.requireSigV2(ctx, alias, e); err != nil {
		out.Denial = denial
		return out, err
	}
	// The target, including the host-key fingerprint the signatures bind to,
	// comes from the trusted registry in code, never from the agent.
	job, denial, err := r.newSyncJob(reason, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildRun(o, registry.Snapshot(alias, e), cmd, reveal)
	})
	if err != nil {
		out.Denial = denial
		return out, err
	}
	res := job.execute(ctx)
	out.RequestID = job.draft.RequestID
	out.ApprovalStatus = string(res.summary.ApprovalStatus)
	out.Approved = res.summary.ApprovalStatus == approvalplan.ApprovalApproved
	out.AuthMode = res.summary.AuthMode
	out.AICheck, out.Note = aiCheckState(res.summary), aiCheckApproved(res.summary)
	if res.run == nil {
		out.ExecutionStatus = string(res.class)
		out.Denial = res.denial
		return out, res.err
	}
	step := res.run.Steps[0]
	out.ExecutionStatus = string(res.run.Summary.Class)
	out.ExecutedOrdinals = res.run.Summary.ExecutedOrdinals
	out.Partial = res.run.Summary.Partial
	out.Revealed = reveal
	out.Stdout, _ = capOutput(string(step.Result.Stdout), cap)
	out.Stderr, _ = capOutput(string(step.Result.Stderr), cap)
	out.ExitCode = -1
	if step.Result.ExitCode != nil {
		out.ExitCode = *step.Result.ExitCode
	}
	id := job.draft.RequestID
	switch step.Result.Status {
	case approvalplan.StepSucceeded:
		return out, nil
	case approvalplan.StepFailed:
		// A signed step's stderr is never evidence that it did not run (E10).
		switch step.Outcome.VerdictClass {
		case VerdictReadJailUnavailable:
			d := newDenial(VerdictReadJailUnavailable)
			d.Diagnostic = gateLines(string(step.Result.Stderr))
			out.Denial = d
			return out, fmt.Errorf("tools: the gate reported its read jail unavailable (exit 77) for approved request %s; the command may have run (executed_ordinals %v), so do not retry it; a human runs `~/.sshgate-gate/gate doctor` on the host", id, out.ExecutedOrdinals)
		case VerdictBadSignature, VerdictMissingSignature:
			out.Denial = denialForGateExit(out.ExitCode)
			return out, fmt.Errorf("tools: %s", gateDenyNote(out.ExitCode))
		}
		if out.Denial = v2RefusalDenial(step.Outcome); out.Denial != nil {
			return out, fmt.Errorf("tools: approval request %s: %s", id, step.Outcome.Message)
		}
		return out, nil
	}
	if step.Outcome.VerdictClass == VerdictSignatureAlreadyUsed {
		out.ExitCode = reusedSignatureExit
	}
	out.Denial, err = stepEnding(id, step)
	return out, err
}

// reusedSignatureExit is the gate's exit for a signature it had already seen.
// The step's result, being indeterminate, stores no exit code (Q3-O14).
const reusedSignatureExit = 65

// stepEnding is the Denial and error of a step that neither succeeded nor
// failed: it may have run (indeterminate), or it did not run.
func stepEnding(id string, step jobplan.StepExecution) (*Denial, error) {
	if step.Outcome.VerdictClass == VerdictSignatureAlreadyUsed {
		return reusedSignatureDenial(step.Outcome.Message), fmt.Errorf("tools: approval request %s: %s", id, step.Outcome.Message)
	}
	if denial := v2RefusalDenial(step.Outcome); denial != nil { // a transfer's send leg
		return denial, fmt.Errorf("tools: approval request %s: %s", id, step.Outcome.Message)
	}
	result := step.Result
	switch result.Status {
	case approvalplan.StepIndeterminate:
		return newDenial(VerdictExecutionIndeterminate), fmt.Errorf("tools: approval request %s: %s: the command may have run; do not re-run it, ask a human to check the host", id, result.Annotation)
	case approvalplan.StepExpiredUnexecuted:
		return newDenial(VerdictExpiredUnexecuted), fmt.Errorf("tools: approval request %s: %s; nothing ran (executed_ordinals []). Do not resubmit automatically: ask the user, then submit a fresh request, which needs a new approval", id, result.Annotation)
	case approvalplan.StepStaleTarget:
		return newDenial(VerdictStaleTarget), fmt.Errorf("tools: approval request %s: %s; nothing ran. A human checks the server's registry entry (sshgate.list_servers) before a fresh request", id, result.Annotation)
	}
	return nil, fmt.Errorf("tools: approval request %s: %s; nothing ran", id, result.Annotation)
}

// readOnlyWriteErr is the actionable error for a write aimed at a
// server registered read-only (tier-1, no signer pubkey on the host). When
// reason is non-empty (#26), it names WHY the command classified as a write and
// nudges the agent to rephrase a genuine read — so a misclassified read on a
// Tier-1 host gets the friendlier guidance rather than only the re-provision
// path. Callers with no classification context pass "".
func readOnlyWriteErr(alias, reason string) error {
	base := fmt.Sprintf(
		"tools: server %q is registered read-only — writes are denied at the gate (no signer pubkey was pushed). %s",
		alias, retierManualPath(alias))
	if reason == "" {
		return fmt.Errorf("%s", base)
	}
	return fmt.Errorf(
		"%s — this command was classified as a write because: %s. If you intended a READ, rephrase (drop the redirect/compound/uncommon tool). For a genuine write, re-provision the server as signed-write (above).",
		base, reason)
}

// remediateSignErr enriches a sign-layer error with actionable
// remediation while preserving the underlying sentinel so the MCP layer
// (and tests) can still errors.Is() it. The signer socket path is
// stat'd to distinguish a never-configured Tier-1 install from a
// present-but-dead daemon.
func (r *Runner) remediateSignErr(err error) error {
	var refusal *approvalplan.Refusal
	switch {
	case errors.Is(err, signpkg.ErrVerdictUnknown):
		// FAIL-SAFE: the signer reached a decision but its response never
		// arrived (the connection dropped/timed out after the request was
		// sent). A human may have DENIED this write — auto-retrying could
		// re-attempt something a human explicitly refused. Tell the agent to
		// STOP and verify out-of-band before resubmitting. Sentinel preserved.
		return fmt.Errorf(
			"tools: the signer reached a decision but the response did not arrive — a human may have DENIED this write. Do NOT auto-retry. Check sshgate.status and the Telegram approval thread to confirm the verdict before resubmitting: %w",
			err)
	case errors.Is(err, signpkg.ErrSignerPermission):
		return fmt.Errorf(
			"tools: signer socket %s is present but not accessible (permission denied) — your shell/session is not yet in the sshgatesigner group. Log out and back in, then relaunch Claude Code, before writes will work: %w",
			r.SignerSockPath, err)
	case errors.Is(err, signpkg.ErrUnreachable):
		if r.signerSocketPresent() {
			return fmt.Errorf(
				"tools: signer socket %s is present but not accepting connections — check `systemctl status sshgate-signer-telegram` and `journalctl -u sshgate-signer-telegram -n 50`: %w",
				r.SignerSockPath, err)
		}
		return fmt.Errorf(
			"tools: no signer configured (Tier-1 read-only). Writes need a Telegram signer — a human runs /sshgate:setup to install one, then re-tiers each read-only server. %s: %w",
			retierManualPath("<alias>"), err)
	case errors.As(err, &refusal):
		return &refusedError{text: "tools: " + refusal.Text, cause: err}
	default:
		// Denials, timeouts, daemon errors: wrap once, preserve sentinel.
		return fmt.Errorf("tools: sign: %w", err)
	}
}

// denialForSignErr maps a sign-layer sentinel to its structured Denial
// (#26-core), parallel to remediateSignErr's prose mapping. It reuses
// signerSocketPresent to split ErrUnreachable into "daemon down" (socket
// present) vs "no signer / Tier-1" (socket absent), matching the prose. A
// non-sentinel (generic daemon) error yields nil — no structured verdict, prose
// only. Retryable/action live in newDenial: only approval_timeout is retryable
// among these (approval_denied / verdict_unknown are stop_do_not_retry).
func (r *Runner) denialForSignErr(err error) *Denial {
	var refusal *approvalplan.Refusal
	switch {
	case errors.As(err, &refusal):
		return refusalDenial(refusal.Error())
	case errors.Is(err, signpkg.ErrVerdictUnknown):
		return newDenial(VerdictUnknown)
	case errors.Is(err, signpkg.ErrSignerPermission):
		return newDenial(VerdictSignerPermission)
	case errors.Is(err, signpkg.ErrUnreachable):
		if r.signerSocketPresent() {
			return newDenial(VerdictSignerUnreachable)
		}
		return newDenial(VerdictNoSignerConfigured)
	case errors.Is(err, signpkg.ErrDenied):
		return newDenial(VerdictApprovalDenied)
	case errors.Is(err, signpkg.ErrTimeout):
		return newDenial(VerdictApprovalTimeout)
	default:
		return nil
	}
}

// denialForGateExit maps a well-known gate deny exit code to its structured
// Denial (#26-core), parallel to gateDenyNote's prose. 77 = missing signature /
// read-only host (escalate_to_human, NOT retryable — the MCP already signed a
// Tier-2 write, so 77 means tier mismatch / stripped sig, and re-soliciting a
// fresh tap would loop); 65 = bad/expired signature (retry once). Any other exit
// is not a gate deny and yields nil. Callers first rule out a refused reuse
// (jobplan.SignatureReuseNote), which is exit 65 too and never retryable, and a
// command that exited 65 itself (jobplan.SignatureRefused).
func denialForGateExit(exit int) *Denial {
	switch exit {
	case 77:
		return newDenial(VerdictMissingSignature)
	case 65:
		return newDenial(VerdictBadSignature)
	default:
		return nil
	}
}

// signerSocketPresent reports whether the signer socket file exists on
// disk. An empty SignerSockPath (tests / legacy callers) reports false
// so the Tier-1 message is used.
func (r *Runner) signerSocketPresent() bool {
	if r.SignerSockPath == "" {
		return false
	}
	_, err := os.Stat(r.SignerSockPath)
	return err == nil
}

// gateDenyNote returns a remediation string for the well-known gate
// deny exit codes, or "" for any other exit. The gate returns these on
// a WRITE with err=nil and a raw non-zero exit:
//   - 77: missing signature / read-only (no signer pubkey on host).
//   - 65: bad / expired signature (clock skew or stale approval).
//
// The string carries no package prefix so callers can embed it in an
// error ("tools: <note>") or in a result's Stderr verbatim.
func gateDenyNote(exit int) string {
	switch exit {
	case 77:
		return "gate denied this write (exit 77): the server has no signer pubkey (read-only / Tier-1) OR the signature was missing. Check sshgate.status. " + retierManualPath("<alias>")
	case 65:
		return "gate rejected the signature (exit 65): expired or invalid — usually clock skew or a stale approval; retry once. " + jobplan.RepeatedRefusalAdvice
	default:
		return ""
	}
}

// appendNote joins a remediation note onto an existing stderr block,
// inserting a newline separator only when stderr is non-empty so the
// note is always on its own line.
func appendNote(stderr, note string) string {
	if stderr == "" {
		return note
	}
	if strings.HasSuffix(stderr, "\n") {
		return stderr + note
	}
	return stderr + "\n" + note
}

// newRequestID returns a short random identifier prefixed with "r_"
// (matching the audit-log naming convention in the spec). 12 bytes
// of entropy is ~96 bits — plenty for correlating a sign request
// over the socket within a session.
func newRequestID() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "r_" + base64.RawURLEncoding.EncodeToString(buf[:]), nil
}
