package tools

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// asyncSubmitWindow is the submit_not_after offset fixed into every async
// exec_submit input by the MCP (spec C3, r5.2: now + 3600 s).
const asyncSubmitWindow = 3600 * time.Second

// ExecutorClient is the subset of *execclient.Client that Runner uses for
// async submission, awaiting, listing, and status probing. Kept as an
// interface so unit tests inject fakes without a Unix socket.
type ExecutorClient interface {
	Submit(ctx context.Context, req executorwire.SubmitRequest) (executorwire.Response, error)
	Get(ctx context.Context, requestID string) (executorwire.Job, error)
	Await(ctx context.Context, ids []string, waitSeconds int) (executorwire.Response, error)
	List(ctx context.Context, limit int, cursor string) ([]executorwire.Item, string, error)
	Probe(ctx context.Context) error
}

// ApprovalLister is the optional List capability on *sign.ApprovalClient used
// by list_pending_approvals. Keeping it separate from ApprovalClient avoids
// breaking existing sync ApprovalClient test fakes.
type ApprovalLister interface {
	List(ctx context.Context, limit int, cursor string) ([]approvalplan.Summary, string, error)
}

func (r *Runner) resolveAsyncOutputCap(explicit *int) (int64, error) {
	if explicit != nil {
		v := int64(*explicit)
		if v == 0 {
			return 0, errors.New("tools: async jobs cannot disable max_output_bytes (0 is refused; range is 1..1048576)")
		}
		if v < 1 || v > approvalplan.MaxStreamOutputBytes {
			return 0, fmt.Errorf("tools: async max_output_bytes=%d out of range (1..%d)", v, approvalplan.MaxStreamOutputBytes)
		}
		return v, nil
	}
	v := int64(r.DefaultMaxOutputBytes)
	if v <= 0 {
		v = DefaultOutputCapBytes
	}
	if v > approvalplan.MaxStreamOutputBytes {
		v = approvalplan.MaxStreamOutputBytes
	}
	return v, nil
}

// submitAsync mints one request_id and fixed submit_not_after, hashes the
// input once, and calls Executor.Submit. On ErrResponseLost it retries ONCE
// with the exact same SubmitRequest bytes (same request_id, submit_not_after
// and input_hash, R3.7) when ctx is still active. Once the request was written
// in full (ErrResponseLost), a failed retry NEVER downgrades uncertainty to
// "not submitted" / VerdictExecutorUnavailable: it preserves ErrResponseLost
// and RequestID so callers check list_pending_approvals instead of risking
// double execution.
func (r *Runner) submitAsync(ctx context.Context, in executorwire.Input) (executorwire.Response, *Denial, error) {
	if _, err := approvalplan.ValidateRationale(in.Reason); err != nil {
		return executorwire.Response{}, newDenial(VerdictReasonRequired), fmt.Errorf("tools: invalid reason: %w", err)
	}
	id, err := approvalplan.NewRequestID(rand.Reader)
	if err != nil {
		return executorwire.Response{}, nil, fmt.Errorf("tools: request id: %w", err)
	}
	in.RequestID = id
	in.SubmitNotAfter = r.syncClock().Wall().UTC().Add(asyncSubmitWindow).Truncate(time.Second)

	hash, err := in.Hash()
	if err != nil {
		return executorwire.Response{}, draftDenial(err), fmt.Errorf("tools: async request invalid: %w", err)
	}
	if r.Executor == nil {
		d := newDenial(VerdictExecutorUnavailable)
		return executorwire.Response{}, d, errors.New("tools: " + d.Summary)
	}

	req := executorwire.SubmitRequest{
		ProtoVersion: executorwire.Proto,
		Kind:         executorwire.KindSubmit,
		Input:        in,
		InputHash:    hash,
	}

	resp, err := r.Executor.Submit(ctx, req)
	firstLost := errors.Is(err, execclient.ErrResponseLost)
	if firstLost && ctx.Err() == nil {
		// R3.7: retry once with the exact same request_id, submit_not_after
		// and input_hash so the executor returns the already-admitted job.
		retryResp, retryErr := r.Executor.Submit(ctx, req)
		if retryErr == nil {
			return retryResp, nil, nil
		}
		// Only a definitive refusal proving the job was never admitted may
		// replace firstLost. Any transport failure, ErrUnavailable, or
		// executor_unavailable (stopping latch) leaves admission uncertain,
		// so preserve ErrResponseLost + RequestID.
		if isDefinitiveUnadmittedRetryRefusal(retryErr) {
			err = retryErr
			firstLost = false
		}
	}
	if err != nil {
		var partial executorwire.Response
		if firstLost || errors.Is(err, execclient.ErrResponseLost) {
			partial.Job = &executorwire.Job{RequestID: id}
			return partial, nil, formatAsyncSubmitErr(id, err)
		}
		return partial, mapAsyncSubmitErr(err), formatAsyncSubmitErr(id, err)
	}
	return resp, nil, nil
}

func isDefinitiveUnadmittedRetryRefusal(err error) bool {
	var wireErr *executorwire.WireError
	if !errors.As(err, &wireErr) || wireErr == nil {
		return false
	}
	switch wireErr.Code {
	case "submit_window_closed", "invalid_request", "request_too_large", "request_unrenderable":
		return true
	default:
		return false
	}
}

func mapAsyncSubmitErr(err error) *Denial {
	if errors.Is(err, execclient.ErrUnavailable) {
		return newDenial(VerdictExecutorUnavailable)
	}
	var wireErr *executorwire.WireError
	if errors.As(err, &wireErr) && wireErr != nil {
		switch wireErr.Code {
		case "executor_full":
			return newExecutorFullDenial()
		case "executor_unavailable":
			return newDenial(VerdictExecutorUnavailable)
		case "request_too_large":
			return newDenial(VerdictRequestTooLarge)
		case "request_unrenderable":
			return newDenial(VerdictRequestUnrenderable)
		case "signer_incompatible":
			return newDenial(VerdictSignerIncompatible)
		}
	}
	return nil
}

func formatAsyncSubmitErr(id string, err error) error {
	if errors.Is(err, execclient.ErrResponseLost) {
		return fmt.Errorf("tools: executor reply lost for async request %s (the job may already be submitted — do NOT resubmit blindly; check list_pending_approvals or await_approvals for %s): %w", id, id, err)
	}
	if errors.Is(err, execclient.ErrUnavailable) {
		return fmt.Errorf("tools: sshgate-executor unavailable (run synchronously without async, or check sshgate.status): %w", err)
	}
	var wireErr *executorwire.WireError
	if errors.As(err, &wireErr) && wireErr != nil {
		switch wireErr.Code {
		case "executor_full":
			return fmt.Errorf("tools: executor capacity reached (collect finished results with await_approvals to free space): %w", wireErr)
		case "executor_unavailable":
			return fmt.Errorf("tools: sshgate-executor unavailable (run synchronously without async, or check sshgate.status): %w", wireErr)
		case "submit_window_closed":
			return fmt.Errorf("tools: async submit window closed for %s: %w", id, wireErr)
		default:
			return fmt.Errorf("tools: executor refused %s (%s): %w", id, wireErr.Code, wireErr)
		}
	}
	return fmt.Errorf("tools: async submit %s: %w", id, err)
}

func validateAsyncCommand(cmd string) error {
	if err := approvalplan.ValidateStepBytes(approvalplan.RouteSignedWrite, cmd); err != nil {
		return err
	}
	return approvalplan.ValidateGrantEntry(cmd)
}

func (r *Runner) runAsync(ctx context.Context, alias string, e registry.Entry, cmd, reason, classifyReason string, explicitCap *int) (RunOutput, error) {
	out := RunOutput{Kind: "write", Reason: classifyReason, Async: true}
	if e.ReadOnly {
		out.Denial = newDenial(VerdictReadOnlyServer)
		return out, readOnlyWriteErr(alias, classifyReason)
	}
	if err := r.checkKeyReady(); err != nil {
		out.Denial = newDenial(VerdictNoSignerConfigured)
		return out, err
	}
	if strings.TrimSpace(reason) == "" {
		out.Denial = newDenial(VerdictReasonRequired)
		return out, errReasonRequired
	}
	if err := validateAsyncCommand(cmd); err != nil {
		out.Denial = draftDenial(err)
		return out, fmt.Errorf("tools: %w", err)
	}
	capBytes, err := r.resolveAsyncOutputCap(explicitCap)
	if err != nil {
		return out, err
	}
	if denial, err := r.requireSigV2(ctx, alias, e); err != nil {
		out.Denial = denial
		return out, err
	}

	resp, denial, err := r.submitAsync(ctx, executorwire.Input{
		Tool:           "run",
		Server:         alias,
		Command:        cmd,
		Reason:         reason,
		MaxOutputBytes: capBytes,
	})
	if err != nil {
		if resp.Job != nil {
			out.RequestID = resp.Job.RequestID
		}
		out.Denial = denial
		return out, err
	}
	out.RequestID = resp.Job.RequestID
	out.ExecutionStatus = string(resp.Job.ExecutionStatus)
	out.NotificationStatus = string(resp.NotificationStatus)
	out.ExecutedOrdinals = resp.Job.ExecutedOrdinals
	out.Partial = resp.Job.Partial
	r.logf("run async alias=%s request_id=%s execution_status=%s notification_status=%s", alias, out.RequestID, out.ExecutionStatus, out.NotificationStatus)
	return out, nil
}

func (r *Runner) runBatchAsync(ctx context.Context, in RunBatchInput, entry registry.Entry) (RunBatchOutput, error) {
	out := RunBatchOutput{Server: in.Alias, Results: []CommandResult{}, Async: true}
	for i, cmd := range in.Commands {
		if err := validateAsyncCommand(cmd); err != nil {
			out.Denial = draftDenial(err)
			return out, fmt.Errorf("tools: commands[%d]: %w", i, err)
		}
	}
	capBytes, err := r.resolveAsyncOutputCap(in.MaxOutputBytes)
	if err != nil {
		return out, err
	}
	if denial, err := r.requireSigV2(ctx, in.Alias, entry); err != nil {
		out.Denial = denial
		return out, err
	}
	resp, denial, err := r.submitAsync(ctx, executorwire.Input{
		Tool:           "run_batch",
		Server:         in.Alias,
		Commands:       in.Commands,
		StopOnError:    in.StopOnError,
		Reason:         in.Reason,
		MaxOutputBytes: capBytes,
	})
	if err != nil {
		if resp.Job != nil {
			out.RequestID = resp.Job.RequestID
		}
		out.Denial = denial
		return out, err
	}
	out.RequestID = resp.Job.RequestID
	out.ExecutionStatus = string(resp.Job.ExecutionStatus)
	out.NotificationStatus = string(resp.NotificationStatus)
	out.ExecutedOrdinals = resp.Job.ExecutedOrdinals
	out.Partial = resp.Job.Partial
	r.logf("run_batch async alias=%s request_id=%s n=%d execution_status=%s notification_status=%s", in.Alias, out.RequestID, len(in.Commands), out.ExecutionStatus, out.NotificationStatus)
	return out, nil
}
