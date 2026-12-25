package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

const (
	signerBusyUnknown        = "unknown (signer busy — retry)"
	signerUnavailableUnknown = "unknown (signer unavailable)"
)

// AwaitApprovalsInput is the JSON input to sshgate.await_approvals (spec K9, §7.2).
type AwaitApprovalsInput struct {
	RequestIDs     []string `json:"request_ids" jsonschema:"1 to 100 approval request IDs to inspect or wait on"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" jsonschema:"optional wait bound in whole seconds (0..55, default 0)"`
}

// AwaitStepResult is one step's rendered result inside AwaitApprovalItem.
// Annotation is preserved verbatim; Remediation is set only when
// jobplan.ReadJailRemediation matches the annotation (ruling 36).
type AwaitStepResult struct {
	Status           string `json:"status"`
	ExitCode         *int   `json:"exit_code,omitempty"`
	Stdout           string `json:"stdout,omitempty"`
	Stderr           string `json:"stderr,omitempty"`
	StdoutBytes      int64  `json:"stdout_bytes"`
	StderrBytes      int64  `json:"stderr_bytes"`
	StdoutSHA256     string `json:"stdout_sha256"`
	StderrSHA256     string `json:"stderr_sha256"`
	Truncated        bool   `json:"truncated,omitempty"`
	BodiesUnstorable bool   `json:"bodies_unstorable,omitempty"`
	Annotation       string `json:"annotation,omitempty"`
	Remediation      string `json:"remediation,omitempty"`
}

// AwaitApprovalItem is one per-ID entry returned in input order.
type AwaitApprovalItem struct {
	RequestID        string            `json:"request_id"`
	ApprovalStatus   string            `json:"approval_status,omitempty"`
	ExecutionStatus  string            `json:"execution_status,omitempty"`
	Executing        int               `json:"executing,omitempty"`
	Steps            []string          `json:"steps,omitempty"`
	Class            string            `json:"class,omitempty"`
	ExecutedOrdinals []int             `json:"executed_ordinals,omitempty"`
	Partial          bool              `json:"partial,omitempty"`
	Outcome          *ap.JobOutcome    `json:"outcome,omitempty"`
	Results          []AwaitStepResult `json:"results,omitempty"`
	ResultStatus     string            `json:"result_status,omitempty"`
	Hint             string            `json:"hint,omitempty"`
	Denial           *Denial           `json:"denial,omitempty"`
	Kind             string            `json:"kind,omitempty"`
	AuthMode         string            `json:"auth_mode,omitempty"`
	GrantID          string            `json:"grant_id,omitempty"`
	GrantExpiresAt   *time.Time        `json:"grant_expires_at,omitempty"`
	CreatedAt        *time.Time        `json:"created_at,omitempty"`
	ExpiresAt        *time.Time        `json:"expires_at,omitempty"`
	Error            string            `json:"error,omitempty"`
	// AICheck is as on RunOutput. Note is set only while a person decides and the
	// job can still use the approval.
	AICheck string `json:"ai_check,omitempty" jsonschema:"set when the AI check of a standing grant did not clear this request: checking, veto, unsure, unusable, unavailable or ended"`
	Note    string `json:"note,omitempty" jsonschema:"what to do while a person decides after the AI check"`
}

// AwaitApprovalsOutput is the structured result of sshgate.await_approvals.
type AwaitApprovalsOutput struct {
	Items               []AwaitApprovalItem `json:"items"`
	WaitElapsed         bool                `json:"wait_elapsed,omitempty"`
	Note                string              `json:"note,omitempty"`
	ExecutorUnavailable bool                `json:"executor_unavailable,omitempty"`
}

// AwaitApprovals collects status and stored results for 1..100 request IDs.
// It never signs, claims, or executes any job (spec K9, §7.2, C3).
func (r *Runner) AwaitApprovals(ctx context.Context, in AwaitApprovalsInput) (AwaitApprovalsOutput, error) {
	if len(in.RequestIDs) < 1 || len(in.RequestIDs) > ap.AwaitMaxIDs {
		return AwaitApprovalsOutput{}, fmt.Errorf("tools: await_approvals requires 1..%d request_ids (got %d)", ap.AwaitMaxIDs, len(in.RequestIDs))
	}
	if in.TimeoutSeconds < 0 || time.Duration(in.TimeoutSeconds)*time.Second > ap.AwaitMaxWait {
		return AwaitApprovalsOutput{}, fmt.Errorf("tools: timeout_seconds=%d out of range (0..%d)", in.TimeoutSeconds, int(ap.AwaitMaxWait/time.Second))
	}
	seen := make(map[string]bool, len(in.RequestIDs))
	for _, id := range in.RequestIDs {
		if !ap.ValidRequestID(id) {
			return AwaitApprovalsOutput{}, fmt.Errorf("tools: invalid request_id %q", id)
		}
		if seen[id] {
			return AwaitApprovalsOutput{}, fmt.Errorf("tools: duplicate request_id %q", id)
		}
		seen[id] = true
	}

	clk := r.syncClock()
	deadline := clk.Elapsed() + time.Duration(in.TimeoutSeconds)*time.Second

	var execByID map[string]executorwire.Item
	execUnavailable := r.Executor == nil
	if r.Executor != nil {
		resp, err := r.Executor.Await(ctx, in.RequestIDs, in.TimeoutSeconds)
		if err != nil {
			if errors.Is(err, execclient.ErrUnavailable) {
				execUnavailable = true
			} else {
				return AwaitApprovalsOutput{}, fmt.Errorf("tools: executor await: %w", err)
			}
		} else {
			execByID = make(map[string]executorwire.Item, len(resp.Items))
			for _, it := range resp.Items {
				execByID[it.RequestID] = it
			}
		}
	}

	items := make([]AwaitApprovalItem, len(in.RequestIDs))
	waitElapsed := false

	for i, id := range in.RequestIDs {
		exItem, hasExec := execByID[id]
		if hasExec && exItem.Job != nil {
			item := renderExecutorJob(*exItem.Job)
			// For an acknowledged job, join approval_status from the signer's Get
			// (spec r5.4 E29, C3). An unreachable or nil signer leaves it
			// "unknown (signer unavailable)".
			if exItem.Job.ExecutionStatus == ap.JobAcknowledged {
				if r.Approvals == nil {
					item.ApprovalStatus = signerUnavailableUnknown
				} else {
					sum, busyMsg, err := r.signerGetWithBackoff(ctx, id, deadline)
					switch {
					case busyMsg != "":
						item.ApprovalStatus = busyMsg
					case err == nil:
						item.ApprovalStatus = string(sum.ApprovalStatus)
						item.Kind = string(sum.Kind)
						item.AuthMode = sum.AuthMode
						created := sum.CreatedAt
						expires := sum.RequestExpiresAt
						item.CreatedAt = &created
						item.ExpiresAt = &expires
						item.AICheck, item.Note = aiCheckState(sum), r.aiCheckNote(sum)
					default:
						item.ApprovalStatus = signerUnavailableUnknown
					}
				}
			}
			if o := exItem.Job.Outcome; o != nil && o.Kind == ap.OutcomeExpired && r.Approvals != nil {
				r.expiredAfterCheck(ctx, &item, deadline)
			}
			if exItem.Job.ExecutionStatus != ap.JobFinal && in.TimeoutSeconds > 0 {
				waitElapsed = true
			}
			items[i] = item
			continue
		}

		// Non-not_found executor error (e.g. report_auth_lost) is surfaced as-is.
		if hasExec && exItem.Error != nil && exItem.Error.Code != "not_found" {
			items[i] = AwaitApprovalItem{
				RequestID: id,
				Error:     exItem.Error.Code,
			}
			continue
		}

		// Executor does not hold this ID (abandoned sync request, sync admin/transfer,
		// grant, or executor unavailable): fall back to signer Get.
		if r.Approvals == nil {
			msg := "not_found"
			if execUnavailable {
				msg = "executor_unavailable"
			}
			items[i] = AwaitApprovalItem{RequestID: id, Error: msg}
			continue
		}

		sum, busyMsg, err := r.signerGetWithBackoff(ctx, id, deadline)
		if busyMsg != "" {
			items[i] = AwaitApprovalItem{
				RequestID:      id,
				ApprovalStatus: busyMsg,
			}
			if in.TimeoutSeconds > 0 {
				waitElapsed = true
			}
			continue
		}
		if err != nil {
			if isApprovalNotFound(err) {
				// Never report an unqualified "not_found" while the executor is
				// unreachable: an async job may still exist locally on
				// sshgate-executor (for example before signer Submit completes
				// or after signer retention), and claiming absence risks a
				// duplicate resubmit under a live standing grant.
				msg := "not_found"
				if execUnavailable {
					msg = "executor_unavailable"
				}
				items[i] = AwaitApprovalItem{RequestID: id, Error: msg}
				continue
			}
			items[i] = AwaitApprovalItem{RequestID: id, Error: err.Error()}
			continue
		}

		item := renderSignerSummaryItem(sum)
		if execUnavailable && sum.Coordinator == ap.CoordinatorExecutor && isExecutorStateUnknownOnFallback(sum) {
			item.ExecutionStatus = executorUnavailableStatus
			item.Note = r.aiCheckNote(sum)
		}
		items[i] = item
	}

	out := AwaitApprovalsOutput{
		Items:               items,
		WaitElapsed:         waitElapsed,
		ExecutorUnavailable: execUnavailable,
	}
	if execUnavailable {
		out.Note = "sshgate-executor is unavailable; cannot confirm absence, live execution state, or stored output for executor-backed jobs"
	}
	return out, nil
}

func renderExecutorJob(job executorwire.Job) AwaitApprovalItem {
	item := AwaitApprovalItem{
		RequestID:        job.RequestID,
		ExecutionStatus:  string(job.ExecutionStatus),
		Executing:        job.Executing,
		Class:            string(job.Class),
		ExecutedOrdinals: append([]int(nil), job.ExecutedOrdinals...),
		Partial:          job.Partial,
		Outcome:          job.Outcome,
		ResultStatus:     job.ResultStatus,
		Hint:             job.Hint,
	}
	if len(job.Steps) > 0 {
		item.Steps = make([]string, len(job.Steps))
		for i, s := range job.Steps {
			item.Steps[i] = string(s)
		}
	}
	var readJailDenial, leaseDenial, reusedDenial, v2Denial *Denial
	if len(job.Results) > 0 {
		item.Results = make([]AwaitStepResult, len(job.Results))
		for i, sr := range job.Results {
			ar := AwaitStepResult{
				Status:           string(sr.Status),
				Stdout:           string(sr.Stdout),
				Stderr:           string(sr.Stderr),
				StdoutBytes:      sr.StdoutBytes,
				StderrBytes:      sr.StderrBytes,
				StdoutSHA256:     sr.StdoutSHA256,
				StderrSHA256:     sr.StderrSHA256,
				Truncated:        sr.Truncated,
				BodiesUnstorable: sr.BodiesUnstorable,
				Annotation:       sr.Annotation,
			}
			if sr.ExitCode != nil {
				code := *sr.ExitCode
				ar.ExitCode = &code
			}
			// Ruling 36: apply ReadJailRemediation ONLY for exact read-jail
			// annotations; all other annotations (including AnnRevokeRegistryKept)
			// stay verbatim with no ReadJailRemediation applied.
			if rem, ok := jobplan.ReadJailRemediation(sr.Annotation); ok {
				ar.Remediation = rem
				if readJailDenial == nil {
					readJailDenial = newDenial(VerdictReadJailUnavailable)
				}
			}
			if strings.HasPrefix(sr.Annotation, gatessh.NoReadLease) {
				ar.Remediation = gatessh.ReadLeaseAdvice
				leaseDenial = newDenial(VerdictReadLeaseUnavailable)
			}
			if class, note := jobplan.V2RefusalAnnotation(sr.Annotation); class != "" {
				ar.Remediation = note
				if v2Denial == nil {
					v2Denial = newDenial(class)
				}
			}
			if jobplan.IsSignatureReused(sr.Annotation) {
				reusedDenial = reusedSignatureDenial(jobplan.SignatureReuseNote(reusedSignatureExit, ar.Stderr))
			}
			item.Results[i] = ar
		}
	}
	// E29 precedence: job-level abort classes (indeterminate, expired_unexecuted,
	// stale_target) win over step-level failed/read-jail denials while keeping
	// per-step Remediation intact.
	if job.ExecutionStatus == ap.JobFinal {
		switch job.Class {
		case ap.ClassIndeterminate:
			item.Denial = reusedDenial
			if item.Denial == nil {
				item.Denial = newDenial(VerdictExecutionIndeterminate)
			}
		case ap.ClassExpiredUnexecuted:
			item.Denial = newDenial(VerdictExpiredUnexecuted)
		case ap.ClassStaleTarget:
			item.Denial = newDenial(VerdictStaleTarget)
		}
	}
	if item.Denial == nil && readJailDenial != nil {
		item.Denial = readJailDenial
	}
	if item.Denial == nil {
		item.Denial = leaseDenial
	}
	if item.Denial == nil && v2Denial != nil {
		item.Denial = v2Denial
	}
	if item.Denial == nil && job.Outcome != nil {
		switch job.Outcome.Kind {
		case ap.OutcomeDenied:
			item.Denial = newDenial(VerdictApprovalDenied)
		case ap.OutcomeCanceled:
			item.Denial = newDenial(VerdictApprovalCanceled)
		case ap.OutcomeExpired:
			item.Denial = newDenial(VerdictApprovalTimeout)
		case ap.OutcomeJobError:
			if job.Outcome.Code == ap.CodeSignerIncompatible {
				item.Denial = newDenial(VerdictSignerIncompatible)
			}
		}
	}
	if o := job.Outcome; o != nil && o.Kind == ap.OutcomeJobError && o.Code == ap.CodeInvalidRequest && item.Hint == "" {
		// The executor keeps only the code, not the signer's sentence.
		item.Hint = refusedJobHint
	}
	return item
}

// refusedJobHint names the likeliest reason why a signer refuses a request
// that this client built, and the command that shows whether it is the one.
const refusedJobHint = "The signer refused this request and nothing ran. A server in it may be missing from the signer's list. Ask the user to run: sshgate servers check"

func renderSignerSummaryItem(sum ap.Summary) AwaitApprovalItem {
	created := sum.CreatedAt
	expires := sum.RequestExpiresAt
	item := AwaitApprovalItem{
		RequestID:        sum.RequestID,
		ApprovalStatus:   string(sum.ApprovalStatus),
		ExecutionStatus:  string(sum.ExecutionStatus),
		Class:            string(sum.ExecutionClass),
		ExecutedOrdinals: append([]int(nil), sum.ExecutedOrdinals...),
		Partial:          sum.Partial,
		Kind:             string(sum.Kind),
		AuthMode:         sum.AuthMode,
		GrantID:          sum.GrantID,
		GrantExpiresAt:   sum.GrantExpiresAt,
		CreatedAt:        &created,
		ExpiresAt:        &expires,
		AICheck:          aiCheckState(sum),
	}
	return item
}

// aiCheckNote is the note of an executor's job whose request an AI check sent to
// a person, while they can still decide. A synchronous call gets none: once it
// has returned, nothing runs its request, and it told the agent what to do.
func (r *Runner) aiCheckNote(sum ap.Summary) string {
	if sum.ApprovalStatus != ap.ApprovalPending || !uncleared(sum) || !r.syncClock().Wall().Before(sum.RequestExpiresAt) {
		return ""
	}
	return fmt.Sprintf(aiCheckWaiting, sum.GrantCheck)
}

// expiredAfterCheck takes the advice to resubmit off an expired job if an AI
// check had stopped it, or if the signer can't say whether one had: the agent
// was told not to resend it. The executor's own job doesn't know of the check.
func (r *Runner) expiredAfterCheck(ctx context.Context, item *AwaitApprovalItem, deadline time.Duration) {
	sum, busy, err := r.signerGetWithBackoff(ctx, item.RequestID, deadline)
	switch {
	case busy != "" || err != nil && !isApprovalNotFound(err):
		item.Denial = askFirstDenial(newDenial(VerdictApprovalTimeout).Summary + " " + askUserFirst)
	case err == nil && uncleared(sum):
		item.AICheck = aiCheckState(sum)
		item.Denial = askFirstDenial("The AI check did not clear this request, and nobody decided in time. " + askUserFirst)
	}
}

func isExecutorStateUnknownOnFallback(sum ap.Summary) bool {
	if sum.ApprovalStatus == ap.ApprovalPending {
		return true
	}
	if sum.ApprovalStatus == ap.ApprovalApproved &&
		(sum.ExecutionStatus == ap.ExecutionNone || sum.ExecutionStatus == ap.ExecutionExecuting) {
		return true
	}
	return false
}

func (r *Runner) signerGetWithBackoff(ctx context.Context, id string, deadline time.Duration) (ap.Summary, string, error) {
	clk := r.syncClock()
	backoff := syncBackoffMin
	retries := 0
	for {
		sum, err := r.Approvals.Get(ctx, id)
		if err == nil {
			return sum, "", nil
		}
		if !errors.Is(err, approvalwire.ErrBusy) && !errors.Is(err, approvalwire.ErrStorageUncertain) {
			return ap.Summary{}, "", err
		}
		now := clk.Elapsed()
		// Even when timeout_seconds == 0 or Executor.Await consumed the wait
		// budget, allow one 250 ms retry on ErrBusy/ErrStorageUncertain (E29).
		wait := backoff
		if now >= deadline {
			if retries >= 1 {
				return ap.Summary{}, signerBusyUnknown, nil
			}
			wait = syncBackoffMin
		} else if rem := deadline - now; wait > rem {
			wait = rem
		}
		if sleepErr := r.asyncSleep(ctx, wait); sleepErr != nil {
			return ap.Summary{}, signerBusyUnknown, nil
		}
		retries++
		backoff *= 2
		if backoff > syncBackoffMax {
			backoff = syncBackoffMax
		}
	}
}

func (r *Runner) asyncSleep(ctx context.Context, d time.Duration) error {
	if r.SyncSleep != nil {
		return r.SyncSleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isApprovalNotFound(err error) bool {
	var we *approvalwire.WireError
	return errors.As(err, &we) && we != nil && we.Code == ap.CodeNotFound
}
