package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
)

// AdminExecution is what an admin tool's v2 request did (spec A13b, E29a). It
// is set on the error path too, so a step that ran is never hidden.
type AdminExecution struct {
	RequestID        string  `json:"request_id,omitempty" jsonschema:"the approval request this admin step went through"`
	ApprovalStatus   string  `json:"approval_status,omitempty" jsonschema:"the approval decision: pending, approved, denied, canceled, expired or error"`
	ExecutionStatus  string  `json:"execution_status" jsonschema:"what ran: succeeded, failed, indeterminate (may have run), expired_unexecuted, stale_target or failed_not_started; empty when nothing was dispatched for a decision"`
	ExecutedOrdinals []int   `json:"executed_ordinals" jsonschema:"the steps that ran or may have run: [1] or []"`
	Partial          bool    `json:"partial,omitempty" jsonschema:"true when some steps ran and a later one did not"`
	Annotation       string  `json:"annotation,omitempty" jsonschema:"what the gate's answer showed about the step"`
	Denial           *Denial `json:"denial,omitempty"`

	authMode string // the approved Summary's auth_mode (A1a-auth); transfer reports it
}

// noneExecuted is the output before any request: executed_ordinals is [].
func noneExecuted() AdminExecution { return AdminExecution{ExecutedOrdinals: []int{}} }

// reasonDenial is the local reason_required refusal (E11, E12), before any
// signer call or probe.
func reasonDenial(reason string) (*Denial, error) {
	if strings.TrimSpace(reason) == "" {
		return newDenial(VerdictReasonRequired), errReasonRequired
	}
	return nil, nil
}

// adminJob runs a one-step admin request (revoke, update) through the
// synchronous coordinator; body, when set, is streamed to the step. step is
// set once the step has a result. err is nil only for succeeded; a failed
// step's text is the jobplan Outcome.Message (design §1.6).
func (r *Runner) adminJob(ctx context.Context, reason string, body []byte, build func(jobplan.DraftOptions) (approvalplan.ApprovalDraft, error)) (AdminExecution, *jobplan.StepExecution, error) {
	ex := noneExecuted()
	job, denial, err := r.newSyncJob(reason, build)
	if err != nil {
		ex.Denial = denial
		return ex, nil, err
	}
	job.stdin = body
	res := job.execute(ctx)
	id := job.draft.RequestID
	ex.RequestID, ex.ApprovalStatus, ex.authMode = id, string(res.summary.ApprovalStatus), res.summary.AuthMode
	if res.run == nil {
		ex.ExecutionStatus, ex.Denial = string(res.class), res.denial
		return ex, nil, res.err
	}
	step := &res.run.Steps[0]
	ex.ExecutionStatus, ex.Partial, ex.Annotation = string(res.run.Summary.Class), res.run.Summary.Partial, step.Result.Annotation
	ex.ExecutedOrdinals = append(ex.ExecutedOrdinals, res.run.Summary.ExecutedOrdinals...)
	switch step.Result.Status {
	case approvalplan.StepSucceeded:
		return ex, step, nil
	case approvalplan.StepFailed:
		ex.Denial = v2RefusalDenial(step.Outcome)
		if step.Outcome.Message != "" {
			return ex, step, errors.New(step.Outcome.Message)
		}
		return ex, step, fmt.Errorf("tools: approval request %s: %s", id, step.Result.Annotation)
	}
	ex.Denial, err = stepEnding(id, *step)
	return ex, step, err
}
