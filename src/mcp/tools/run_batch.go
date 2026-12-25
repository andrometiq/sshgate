package tools

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// RunBatchInput is the JSON input to the sshgate.run_batch tool.
//
// StopOnError controls whether the sequence aborts at the first non-zero
// exit. A pointer lets the caller distinguish "explicitly set" from "not
// provided". When nil, the default depends on the BATCH CLASS: a batch
// containing ANY write defaults to true (stop-on-error — write ordering
// usually matters, so aborting on the first failure is safest), while an
// ALL-READ batch defaults to false (continue-on-error — reads are
// independent diagnostics that legitimately exit non-zero, e.g. an absent
// file or an empty crontab, and one failure should not skip the rest).
// Under the write-batch class-default, that same "reads legitimately fail"
// logic applies: only a WRITE's non-zero exit aborts; a READ's non-zero exit
// in a mixed batch does NOT skip the remaining approved writes. An explicit
// caller value always wins, in both directions (and aborts on ANY non-zero
// exit when set true).
type RunBatchInput struct {
	Network     bool     `json:"network,omitempty" jsonschema:"network is single-read only; true is refused; use run with a reason"`
	Alias       string   `json:"alias" jsonschema:"registered server alias"`
	Commands    []string `json:"commands" jsonschema:"shell commands to run on the remote host, in order"`
	StopOnError *bool    `json:"stop_on_error,omitempty" jsonschema:"abort the sequence at the first non-zero exit. When omitted the default is chosen by batch class: true for a batch containing any write (ordering matters), false (continue) for an all-read batch. Set explicitly to override."`
	// MaxOutputBytes optionally overrides the per-command output byte cap for
	// THIS batch. Each command's stdout and stderr is independently truncated
	// to this many bytes (a truncation marker naming the dropped/total byte
	// counts is appended and is NOT counted against the budget). Absent (nil)
	// uses the server default (256 KiB); 0 disables the cap (unlimited).
	MaxOutputBytes *int `json:"max_output_bytes,omitempty" jsonschema:"optional per-command output byte cap; each command's stdout/stderr is truncated independently with a marker. Absent uses the server default (262144); 0 = unlimited (refused for async)."`
	// Reason is the request-level intent a batch with any write needs (E12).
	Reason string `json:"reason,omitempty" jsonschema:"Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."`
	// Async submits a write-containing batch to sshgate-executor and returns
	// promptly with request_id. All-read batches ignore async (spec K9, C3).
	Async bool `json:"async,omitempty" jsonschema:"submit this write batch asynchronously to sshgate-executor and return immediately with request_id (collect results via await_approvals). All-read batches ignore async and run immediately."`
}

// CommandResult is the per-command outcome inside a RunBatchOutput.
type CommandResult struct {
	Command  string `json:"command"`
	Kind     string `json:"kind"` // "read" | "write"
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code" jsonschema:"remote exit status; meaningful only when status is a terminal known result"`
	// Skipped is true when stop_on_error=true and a previous command
	// exited non-zero (so this one never ran).
	Skipped bool `json:"skipped"`
	// Revealed mirrors RunOutput.Revealed: true iff this command ran as a
	// SECRET-REVEAL. run_batch NEVER reveals by design (bulk reveal is
	// forbidden), so this is always false today — the field exists so the
	// live-log hook treats batch and single-command results uniformly and
	// stays correct if a batch reveal path is ever (wrongly) added.
	Revealed bool `json:"revealed,omitempty"`
	// Reason (#26, W2-4) names WHY this command classified as a write — the
	// friendlier-denial aid from classify.Explain. Set on write results only;
	// empty on reads. Advisory MCP-side surfacing (the gate re-classifies with
	// classify.Classify).
	Reason string `json:"reason,omitempty"`
	// Status is the step's E29 status in an approved batch (E20); empty on
	// the all-read path.
	Status string `json:"status,omitempty" jsonschema:"the step's status in an approved batch: succeeded, failed, indeterminate (may have run), expired_unexecuted, stale_target, failed_not_started, skipped or not_run"`
	// Enforcement is the per-command read-jail enforcement for materialized
	// read rows (always literal "unknown" until deferred P5.3; omitted on writes).
	Enforcement string `json:"enforcement,omitempty" jsonschema:"per-command read-jail enforcement; always 'unknown' on materialized read rows (omitted on writes)"`
	// HostCapability is the stored host-level read-jail capability observation
	// from the registry, qualified separately from per-command Enforcement.
	HostCapability *capability.View `json:"host_capability,omitempty" jsonschema:"stored host read-jail capability observation, qualified separately from per-command enforcement; present on materialized read rows"`
	// Error carries transport or execution error context on an attempted row
	// when SSH failed before producing a normal exit status (ExitCode is -1).
	Error string `json:"error,omitempty" jsonschema:"transport or execution error context on an attempted row when execution failed before a normal exit status"`
	// SignatureRefused tells the text summary that this exit 65 is the gate's
	// refusal and not the command's own exit status.
	SignatureRefused bool `json:"-"`
}

// RunBatchOutput is the structured result returned to the MCP client.
type RunBatchOutput struct {
	Server  string          `json:"server"`
	Results []CommandResult `json:"results"`
	// Approved is true iff the batch contained a write and its approval
	// request was approved.
	Approved bool `json:"approved"`
	// Denied is true when the approved plan was never dispatched (denied,
	// timed out, still pending, signatures expired, signer unreachable or
	// incompatible). In that case Results is empty and Reason carries a
	// short machine-readable string or the request's own sentence (E26).
	Denied bool   `json:"denied,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Denial (#26-core) is the structured verdict CLASS + remedy mirroring
	// Reason. It is set both on a whole-batch refusal (Denied=true: readOnly,
	// no-signer, sign denial/timeout/unreachable/permission/verdict_unknown) AND
	// on a per-command gate deny where the batch otherwise ran (Denied stays
	// FALSE and Results is populated — Denial != Denied). Nil when nothing was
	// refused. Additive and migration-neutral — see denial.go. On the Go-error
	// refusal paths (readOnly, missing key) the MCP handler preserves it.
	Denial *Denial `json:"denial,omitempty"`
	// AuthMode (F4) reports HOW the batch's writes were authorised — "human"
	// (one real-time tap) or "grant:<id>" (a standing-grant auto-sign); empty
	// for a read-only batch or an old signer. The ONE sign request covers all
	// writes, so a single batch-level value applies to every write result;
	// reads carry no auth mode.
	AuthMode string `json:"auth_mode,omitempty"`

	// The v2 approval request a batch with any write went through (spec
	// A13b, E20), as on RunOutput.
	RequestID          string `json:"request_id,omitempty" jsonschema:"the approval request this batch went through"`
	ApprovalStatus     string `json:"approval_status,omitempty" jsonschema:"the approval decision: pending, approved, denied, canceled, expired or error"`
	ExecutionStatus    string `json:"execution_status,omitempty" jsonschema:"what ran: succeeded, failed, indeterminate (may have run), expired_unexecuted, stale_target, failed_not_started, or async job state"`
	NotificationStatus string `json:"notification_status,omitempty" jsonschema:"async submit notification status: not_started, sending, sent, uncertain, error or not_applicable"`
	Async              bool   `json:"async,omitempty" jsonschema:"true when submitted asynchronously to sshgate-executor"`
	ExecutedOrdinals   []int  `json:"executed_ordinals,omitempty" jsonschema:"the 1-based steps that ran or may have run"`
	Partial            bool   `json:"partial,omitempty" jsonschema:"true when some steps ran and a later one did not"`

	// AICheck and Note are as on RunOutput.
	AICheck string `json:"ai_check,omitempty" jsonschema:"set when the AI check of a standing grant did not clear this request: checking, veto, unsure, unusable, unavailable or ended"`
	Note    string `json:"note,omitempty" jsonschema:"what happened after the AI check"`
}

// RunBatch executes a sequence of commands against the alias's host.
//
// Semantics:
//   - Classify each command locally.
//   - All reads → execute directly, no approval (today's path).
//   - Any write → the whole batch, reads included, is ONE v2 approval plan
//     run by the synchronous coordinator (spec A13b): one reason, one tap,
//     steps in order under the draft's stop policy (E30). Read-only servers,
//     a missing key and a missing reason are refused before any signer call.
//   - StopOnError=true aborts at the first non-zero exit and marks the
//     remainder Skipped=true. When the caller omits it, the default is
//     chosen by batch class: true for a batch containing any write
//     (ordering matters), false for an all-read batch (reads are
//     independent diagnostics). An explicit value always wins.
//   - Under the class-default stop (a write-containing batch, stop_on_error
//     not caller-set), only a WRITE's non-zero exit aborts the sequence: a
//     READ inside a mixed batch legitimately exits non-zero (an absent file,
//     an empty grep, `test -f` on a missing path) and must NOT skip the
//     remaining, already-approved writes. An EXPLICIT stop_on_error=true
//     aborts on ANY command's non-zero exit (explicit wins).
//   - StopOnError=false runs every command regardless of prior exits.
//   - Nothing dispatched (denied, timed out, pending, unreachable, ...): the
//     output has Denied=true, an empty Results and a Reason.
//   - Empty Commands → empty Results, no calls.
func (r *Runner) RunBatch(ctx context.Context, in RunBatchInput) (RunBatchOutput, error) {
	if in.Network {
		return RunBatchOutput{}, errors.New("tools: network is single-read only; use run with a reason")
	}
	if r.Servers == nil {
		return RunBatchOutput{}, errors.New("tools: Servers is nil")
	}
	if r.Sign == nil && !in.Async {
		return RunBatchOutput{}, errors.New("tools: Sign is nil")
	}
	if r.SSH == nil {
		return RunBatchOutput{}, errors.New("tools: SSH is nil")
	}
	if in.Alias == "" {
		return RunBatchOutput{}, errors.New("tools: alias is empty")
	}

	entry, ok := r.Servers.Get(in.Alias)
	if !ok {
		return RunBatchOutput{}, fmt.Errorf("tools: unknown server alias %q (check sshgate.list_servers)", in.Alias)
	}

	out := RunBatchOutput{Server: in.Alias}
	if len(in.Commands) == 0 {
		return out, nil
	}

	// Classify all commands up front so we can decide whether to
	// solicit approval. Explain also yields the #26 friendlier-denial reason
	// per command (same Kind as Classify; the gate re-classifies with Classify).
	kinds := make([]classify.Kind, len(in.Commands))
	reasons := make([]classify.Reason, len(in.Commands))
	firstWrite := -1
	for i, c := range in.Commands {
		if strings.TrimSpace(c) == "" {
			return RunBatchOutput{}, fmt.Errorf("tools: commands[%d] is empty", i)
		}
		if strings.HasPrefix(c, sigwire.EnvelopePrefix) {
			return RunBatchOutput{}, fmt.Errorf("tools: commands[%d] uses reserved command prefix SSHGATE_READ", i)
		}
		kinds[i], reasons[i] = classify.Explain(c)
		if kinds[i] == classify.KindWrite && firstWrite < 0 {
			firstWrite = i
		}
	}

	if firstWrite >= 0 {
		// Read-only servers have no signer pubkey on the host, so every
		// write gate-rejects (exit 77). Refuse BEFORE soliciting an
		// approval so we never waste a Telegram tap on a guaranteed
		// no-op; surface the upgrade path instead.
		if entry.ReadOnly {
			// Name why the FIRST write classified as a write (#26) so a
			// misclassified read in the batch gets the rephrase nudge too.
			return RunBatchOutput{Server: in.Alias, Denial: newDenial(VerdictReadOnlyServer)},
				readOnlyWriteErr(in.Alias, reasons[firstWrite].String())
		}
		// A write before /sshgate:setup cannot succeed (no key, no
		// signer): surface the same actionable "run /sshgate:setup"
		// guidance the read path uses.
		if err := r.checkKeyReady(); err != nil {
			return RunBatchOutput{Server: in.Alias, Denial: newDenial(VerdictNoSignerConfigured)}, err
		}
		if strings.TrimSpace(in.Reason) == "" {
			return RunBatchOutput{Server: in.Alias, Denial: newDenial(VerdictReasonRequired)}, errReasonRequired
		}
		if in.Async {
			return r.runBatchAsync(ctx, in, entry)
		}
		if denial, err := r.requireSigV2(ctx, in.Alias, entry); err != nil {
			return RunBatchOutput{Server: in.Alias, Denial: denial}, err
		}
		return r.runBatchSync(ctx, in, entry, kinds, reasons)
	}

	// An all-read batch continues on error by default (reads are
	// independent diagnostics that legitimately exit non-zero — an absent
	// file, an empty crontab — so one failure should not skip the rest). An
	// explicit caller value always wins.
	stopOnError := in.StopOnError != nil && *in.StopOnError

	// Resolve the output cap once for the whole batch (explicit override,
	// else the Runner default). Applied per-command to the structured
	// stdout/stderr below.
	cap := r.effectiveOutputCap(in.MaxOutputBytes)

	// Pre-initialize every admitted row BEFORE execution so a mid-batch
	// transport failure leaves trailing rows fully identified, marked Skipped,
	// and carrying literal enforcement:"unknown" + stored host_capability.
	out.Results = make([]CommandResult, len(in.Commands))
	for i, cmd := range in.Commands {
		out.Results[i].Command = cmd
		out.Results[i].Kind = kindLabel(kinds[i])
		out.Results[i].Skipped = true
		annotateBatchRead(&out.Results[i], cmd, entry)
	}
	aborted := false
	for i, cmd := range in.Commands {
		if aborted {
			continue
		}
		out.Results[i].Skipped = false
		stdout, stderr, exit, err := r.SSH.Run(ctx, entry.Host, entry.User, entry.Port, cmd)
		outStr, _ := capOutput(string(stdout), cap)
		errStr, _ := capOutput(string(stderr), cap)
		out.Results[i].Stdout = outStr
		out.Results[i].Stderr = errStr
		if err != nil {
			// SSH transport-layer error: mark this row attempted with ExitCode=-1
			// and Error context while keeping earlier results, earliest Denial,
			// and trailing skipped rows intact.
			out.Results[i].ExitCode = -1
			out.Results[i].Error = err.Error()
			out.Denial = cmp.Or(out.Denial, unsignedLeaseDenial(err, stderr))
			return out, fmt.Errorf("ssh exec [%d]: %w", i, err)
		}
		out.Results[i].ExitCode = exit
		out.Denial = selectBatchReadJailDenial(out.Denial, exit, stderr)
		if exit != 0 && stopOnError {
			aborted = true
		}
	}
	return out, nil
}

// runBatchSync runs a batch with any write as one approved plan (spec
// A13b): every command is a step, reads as unsigned_read, and jobplan's
// runner applies the stop policy, the registry re-read and the K16 guard.
func (r *Runner) runBatchSync(ctx context.Context, in RunBatchInput, entry registry.Entry, kinds []classify.Kind, reasons []classify.Reason) (RunBatchOutput, error) {
	out := RunBatchOutput{Server: in.Alias}
	// The target, including the host-key fingerprint the signatures bind to,
	// comes from the trusted registry in code, never from the agent.
	job, denial, err := r.newSyncJob(in.Reason, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildBatch(o, registry.Snapshot(in.Alias, entry), in.Commands, in.StopOnError)
	})
	if err != nil {
		out.Denial = denial
		return out, err
	}
	res := job.execute(ctx)
	id := job.draft.RequestID
	out.RequestID = id
	out.ApprovalStatus = string(res.summary.ApprovalStatus)
	out.Approved = res.summary.ApprovalStatus == approvalplan.ApprovalApproved
	out.AuthMode = res.summary.AuthMode
	out.AICheck, out.Note = aiCheckState(res.summary), aiCheckApproved(res.summary)
	if res.run == nil {
		out.ExecutionStatus = string(res.class)
		out.Denied, out.Denial, out.Reason = true, res.denial, r.batchRefusalReason(res)
		return out, nil
	}
	sum := res.run.Summary
	out.ExecutionStatus = string(sum.Class)
	out.ExecutedOrdinals = sum.ExecutedOrdinals
	out.Partial = sum.Partial
	cap := r.effectiveOutputCap(in.MaxOutputBytes)
	out.Results = make([]CommandResult, len(in.Commands))
	var runErr error
	for i, cmd := range in.Commands {
		cr := &out.Results[i]
		cr.Command, cr.Kind = cmd, kindLabel(kinds[i])
		if kinds[i] == classify.KindWrite {
			cr.Reason = reasons[i].String()
		} else {
			annotateBatchRead(cr, cmd, entry)
		}
		if i < len(sum.Steps) {
			cr.Status = string(sum.Steps[i])
		}
		step := res.run.Steps[i]
		if step.Result.Status == "" {
			cr.Skipped = true // skipped by the stop policy, or not_run after an abort
			continue
		}
		cr.Stdout, _ = capOutput(string(step.Result.Stdout), cap)
		cr.Stderr, _ = capOutput(string(step.Result.Stderr), cap)
		cr.ExitCode = -1
		if step.Result.ExitCode != nil {
			cr.ExitCode = *step.Result.ExitCode
		} else if step.Result.Annotation != "" {
			cr.Error = step.Result.Annotation
		}
		if step.Outcome.VerdictClass == VerdictSignatureAlreadyUsed {
			cr.ExitCode, cr.Error = reusedSignatureExit, ""
		}
		d, note, err := batchStepEnd(step, cr.ExitCode, i+1, id, sum.ExecutedOrdinals)
		if d == nil && kinds[i] == classify.KindRead && step.Result.ExitCode != nil {
			d = readJailDenialWithDiagnostic(cr.ExitCode, step.Result.Stderr)
		}
		cr.SignatureRefused = step.Outcome.VerdictClass == VerdictBadSignature
		if note != "" {
			cr.Stderr = appendNote(cr.Stderr, note)
		}
		// E29 job-abort errors (indeterminate, expired_unexecuted, stale_target,
		// or signed read-jail refusal) retain their precedence over earlier
		// per-step refusals; otherwise the earliest recognized per-step refusal
		// in command order wins.
		if err != nil {
			runErr = err
		}
		if d != nil && (err != nil || out.Denial == nil) {
			out.Denial = d
		}
	}
	return out, runErr
}

// batchStepEnd maps one dispatched step's StepOutcome to its Denial, the
// note appended to its stderr, and the error of a batch it ended abnormally
// (E10, E26). Retry advice is given only when no other step of the batch ran,
// whatever the stop policy (ORCH ruling on F2, extending D19 and E10).
func batchStepEnd(step jobplan.StepExecution, exit, k int, id string, executed []int) (*Denial, string, error) {
	outcome := step.Outcome
	others := slices.ContainsFunc(executed, func(o int) bool { return o != k })
	if denial := v2RefusalDenial(outcome); denial != nil {
		return denial, outcome.Message, nil
	}
	if denial := readLeaseDenial(outcome, step.Result.Stderr); denial != nil {
		return denial, outcome.Message, nil
	}
	switch {
	case outcome.VerdictClass == VerdictSignatureAlreadyUsed:
		return reusedSignatureDenial(outcome.Message), outcome.Message, fmt.Errorf("tools: approval request %s: step %d: %s (executed_ordinals %v)", id, k, outcome.Message, executed)
	case outcome.VerdictClass == VerdictReadJailUnavailable && step.Result.Status == approvalplan.StepFailedNotStarted:
		// An unsigned read the gate refused before it ran (E10).
		d := newDenial(VerdictReadJailUnavailable)
		d.Diagnostic = gateLines(string(step.Result.Stderr))
		return d, outcome.Message, nil
	case outcome.VerdictClass == VerdictReadJailUnavailable:
		// A signed step's stderr is never evidence that it did not run (E10).
		d := newDenial(VerdictReadJailUnavailable)
		d.Diagnostic = gateLines(string(step.Result.Stderr))
		return d, outcome.Message, fmt.Errorf("tools: the gate reported its read jail unavailable (exit 77) on step %d of approved request %s; the command may have run (executed_ordinals %v), so do not retry it; a human runs `~/.sshgate-gate/gate doctor` on the host", k, id, executed)
	case outcome.VerdictClass == VerdictMissingSignature:
		return newDenial(VerdictMissingSignature), gateDenyNote(exit), nil
	case outcome.VerdictClass == VerdictBadSignature && !others:
		return newDenial(VerdictBadSignature), gateDenyNote(exit), nil
	case outcome.VerdictClass == VerdictBadSignature:
		return nil, otherStepsRanNote(exit), nil
	}
	switch step.Result.Status {
	case approvalplan.StepIndeterminate:
		return newDenial(VerdictExecutionIndeterminate), "", fmt.Errorf("tools: approval request %s: step %d: %s: the command may have run (executed_ordinals %v); do not re-run the batch, ask a human to check the host", id, k, step.Result.Annotation, executed)
	case approvalplan.StepExpiredUnexecuted:
		return newDenial(VerdictExpiredUnexecuted), "", fmt.Errorf("tools: approval request %s: step %d: %s; it and every later step did not run (executed_ordinals %v). Do not resubmit automatically: ask the user, then submit a fresh request, which needs a new approval", id, k, step.Result.Annotation, executed)
	case approvalplan.StepStaleTarget:
		return newDenial(VerdictStaleTarget), "", fmt.Errorf("tools: approval request %s: step %d: %s; it and every later step did not run (executed_ordinals %v). A human checks the server's registry entry (sshgate.list_servers) before a fresh request", id, k, step.Result.Annotation, executed)
	case approvalplan.StepFailedNotStarted:
		return nil, "", fmt.Errorf("tools: approval request %s: step %d: %s; it and every later step did not run (executed_ordinals %v)", id, k, step.Result.Annotation, executed)
	}
	return nil, "", nil
}

// batchRefusalReason is the Reason of a batch that never dispatched: the v1
// tokens and remediations where a sentinel applies, otherwise the call's own
// error text (E26; F10: the cause is never hidden behind "error").
func (r *Runner) batchRefusalReason(res syncResult) string {
	if res.err == nil {
		return "error"
	}
	reason := r.classifySignErrReason(res.err)
	text := strings.TrimPrefix(res.err.Error(), "tools: ")
	switch {
	case errors.Is(res.err, signpkg.ErrVerdictUnknown):
		return "verdict_unknown: " + text
	case reason == "error":
		return text
	}
	return reason
}

// otherStepsRanNote is a signature refusal's note once other steps of the
// batch ran: no retry advice, since a resubmit would run them again.
func otherStepsRanNote(exit int) string {
	advice := ""
	if exit == 65 {
		advice = " " + jobplan.RepeatedRefusalAdvice
	}
	return fmt.Sprintf("gate refused (signature) (exit %d); other steps of this batch ran: check sshgate.status and the host's signature configuration.%s Do not resubmit the batch: that would run those steps again.", exit, advice)
}

// classifySignErr maps a sign-layer error to one of {"denied",
// "timeout", "permission", "unreachable", "verdict_unknown", "error"} for
// the structured output.
func classifySignErr(err error) string {
	switch {
	case errors.Is(err, signpkg.ErrDenied):
		return "denied"
	case errors.Is(err, signpkg.ErrTimeout):
		return "timeout"
	case errors.Is(err, signpkg.ErrSignerPermission):
		return "permission"
	case errors.Is(err, signpkg.ErrUnreachable):
		return "unreachable"
	case errors.Is(err, signpkg.ErrVerdictUnknown):
		// FAIL-SAFE token: the signer decided but the response was lost.
		// Distinct from the generic "error" bucket so the agent does NOT
		// treat it as a retryable transport blip (a human may have denied).
		return "verdict_unknown"
	default:
		return "error"
	}
}

// classifySignErrReason produces the Reason string carried in a denied
// RunBatchOutput. For denial/timeout it keeps the short machine-readable
// token; for the actionable cases (permission, Tier-1-vs-dead-daemon)
// it returns the full remediation sentence the run path uses so the
// model gets the same guidance regardless of which tool was called.
func (r *Runner) classifySignErrReason(err error) string {
	switch {
	case errors.Is(err, signpkg.ErrVerdictUnknown):
		// FAIL-SAFE: keep the machine-readable token AND spell out the
		// do-not-retry guidance so the agent treats a lost verdict as a
		// possible human DENY, not a retryable error.
		return "verdict_unknown: the signer reached a decision but the response did not arrive — a human may have DENIED this. Do NOT auto-retry. Check sshgate.status and the Telegram approval thread before resubmitting."
	case errors.Is(err, signpkg.ErrSignerPermission):
		return fmt.Sprintf(
			"signer socket %s is present but not accessible (permission denied) — your shell/session is not yet in the sshgatesigner group. Log out and back in, then relaunch Claude Code, before writes will work.",
			r.SignerSockPath)
	case errors.Is(err, signpkg.ErrUnreachable):
		if r.signerSocketPresent() {
			return fmt.Sprintf(
				"signer socket %s is present but not accepting connections — check `systemctl status sshgate-signer-telegram` and `journalctl -u sshgate-signer-telegram -n 50`.",
				r.SignerSockPath)
		}
		return "no signer configured (Tier-1 read-only). Writes need a Telegram signer — a human runs /sshgate:setup to install one, then re-tiers each read-only server. " + retierManualPath("<alias>")
	default:
		return classifySignErr(err)
	}
}

// kindLabel returns the JSON-side string for a classifier Kind. For
// the batch path KindUnknown should never reach here (we rejected
// blanks upstream), but if it ever did we'd label it "unknown" rather
// than panic.
func kindLabel(k classify.Kind) string {
	switch k {
	case classify.KindRead:
		return "read"
	case classify.KindWrite:
		return "write"
	default:
		return "unknown"
	}
}
