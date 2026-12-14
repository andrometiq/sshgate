package tools

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/execclient"
)

const (
	executorUnavailableStatus = "unknown (executor unavailable)"
	listPageLimit             = 100
	listDisplayCap            = 200
	// Pagination safety ceilings aligned above the store bounds (10k executor
	// files, 200k hosted rows) so a stuck cursor can never loop forever while
	// historical settled rows never hide live pending approvals.
	listMaxExecutorPages = 200
	listMaxSignerPages   = 2500
)

// ListPendingApprovalsInput is the JSON input to sshgate.list_pending_approvals
// (spec K9, §7.3). It takes no parameters.
type ListPendingApprovalsInput struct{}

// PendingApprovalItem is one owned, non-terminal approval record joined with
// any matching executor job state (spec §7.3, C3). Never carries signatures
// or raw secret-bearing output.
type PendingApprovalItem struct {
	RequestID          string     `json:"request_id"`
	RecordHandle       string     `json:"record_handle,omitempty"`
	Kind               string     `json:"kind,omitempty"`
	PlanHash           string     `json:"plan_hash,omitempty"`
	Coordinator        string     `json:"coordinator,omitempty"`
	CreatedAt          *time.Time `json:"created_at,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	ApprovalStatus     string     `json:"approval_status"`
	AssistState        string     `json:"assist_state,omitempty"`
	ExecutionStatus    string     `json:"execution_status"`
	Executing          int        `json:"executing,omitempty"`
	Steps              []string   `json:"steps,omitempty"`
	Class              string     `json:"class,omitempty"`
	NotificationStatus string     `json:"notification_status,omitempty"`
}

// ListPendingApprovalsOutput is the structured result of
// sshgate.list_pending_approvals.
type ListPendingApprovalsOutput struct {
	Items               []PendingApprovalItem `json:"items"`
	Note                string                `json:"note,omitempty"`
	ExecutorUnavailable bool                  `json:"executor_unavailable,omitempty"`
	SignerBusy          bool                  `json:"signer_busy,omitempty"`
}

// ListPendingApprovals returns owned, non-terminal approval requests joined
// with sshgate-executor job states, oldest-first (spec K9, §7.3, C3):
//   - Paginates through all raw pages before filtering so settled history can
//     never hide live pending approvals (hosted oldest-first or random-ID pages).
//   - If the executor is unavailable, signer records are still returned with
//     execution_status = "unknown (executor unavailable)".
//   - If the signer List answers ErrBusy or ErrStorageUncertain, it is resent
//     once after 250 ms; if still busy, executor jobs are returned with
//     approval_status = "unknown (signer busy — retry)" and a top-level note,
//     never a tool error (spec r5.6 C3).
func (r *Runner) ListPendingApprovals(ctx context.Context, _ ListPendingApprovalsInput) (ListPendingApprovalsOutput, error) {
	// 1. Collect all executor jobs so both live joins and final-job filtering
	// see complete state regardless of historical file count.
	execJobs := make(map[string]executorwire.Job)
	execLiveOrder := make([]string, 0)
	execUnavailable := r.Executor == nil
	if r.Executor != nil {
		cursor := ""
		for range listMaxExecutorPages {
			items, next, err := r.Executor.List(ctx, listPageLimit, cursor)
			if err != nil {
				if errors.Is(err, execclient.ErrUnavailable) {
					execUnavailable = true
					execJobs = nil
					execLiveOrder = nil
					break
				}
				return ListPendingApprovalsOutput{}, fmt.Errorf("tools: executor list: %w", err)
			}
			for _, it := range items {
				if it.Job == nil {
					continue
				}
				if _, seen := execJobs[it.RequestID]; !seen {
					execJobs[it.RequestID] = *it.Job
					if it.Job.ExecutionStatus != ap.JobFinal {
						execLiveOrder = append(execLiveOrder, it.RequestID)
					}
				}
			}
			if next == "" || next == cursor || len(items) == 0 {
				break
			}
			cursor = next
		}
	}

	// 2. Paginate signer records, filtering non-terminal items on the fly so
	// settled history does not consume memory or hide live pending items.
	var pending []ap.Summary
	signerBusy := false
	if lister, ok := r.Approvals.(ApprovalLister); ok && lister != nil {
		cursor := ""
		for range listMaxSignerPages {
			page, next, err := r.signerListPage(ctx, lister, listPageLimit, cursor)
			if err != nil {
				if errors.Is(err, approvalwire.ErrBusy) || errors.Is(err, approvalwire.ErrStorageUncertain) {
					signerBusy = true
					pending = nil
					break
				}
				return ListPendingApprovalsOutput{}, fmt.Errorf("tools: signer list: %w", err)
			}
			for _, s := range page {
				if isListedNonTerminal(s, execJobs) {
					pending = append(pending, s)
				}
			}
			if next == "" || next == cursor || len(page) == 0 {
				break
			}
			cursor = next
		}
	}

	out := ListPendingApprovalsOutput{
		ExecutorUnavailable: execUnavailable,
		SignerBusy:          signerBusy,
	}

	if signerBusy {
		out.Note = "signer list could not be read (signer busy — retry); showing executor jobs only"
		for _, id := range execLiveOrder {
			if len(out.Items) >= listDisplayCap {
				break
			}
			out.Items = append(out.Items, pendingItemFromExecutorOnly(execJobs[id], signerBusyUnknown))
		}
		if out.Items == nil {
			out.Items = []PendingApprovalItem{}
		}
		return out, nil
	}

	sort.SliceStable(pending, func(i, j int) bool {
		if !pending[i].CreatedAt.Equal(pending[j].CreatedAt) {
			return pending[i].CreatedAt.Before(pending[j].CreatedAt)
		}
		return pending[i].RequestID < pending[j].RequestID
	})

	seen := make(map[string]bool, len(pending))
	items := make([]PendingApprovalItem, 0, min(len(pending), listDisplayCap))
	for _, s := range pending {
		if seen[s.RequestID] {
			continue
		}
		seen[s.RequestID] = true
		if len(items) >= listDisplayCap {
			break
		}
		created := s.CreatedAt
		expires := s.RequestExpiresAt
		item := PendingApprovalItem{
			RequestID:          s.RequestID,
			RecordHandle:       s.RecordHandle,
			Kind:               string(s.Kind),
			PlanHash:           s.PlanHash,
			Coordinator:        string(s.Coordinator),
			CreatedAt:          &created,
			ExpiresAt:          &expires,
			ApprovalStatus:     string(s.ApprovalStatus),
			AssistState:        string(s.AssistState),
			NotificationStatus: string(s.NotificationStatus),
		}
		if job, ok := execJobs[s.RequestID]; ok {
			item.ExecutionStatus = string(job.ExecutionStatus)
			item.Executing = job.Executing
			item.Class = string(job.Class)
			if len(job.Steps) > 0 {
				item.Steps = make([]string, len(job.Steps))
				for idx, st := range job.Steps {
					item.Steps[idx] = string(st)
				}
			}
		} else if execUnavailable {
			item.ExecutionStatus = executorUnavailableStatus
		} else {
			item.ExecutionStatus = string(s.ExecutionStatus)
			item.Class = string(s.ExecutionClass)
		}
		items = append(items, item)
	}

	// Append any non-final executor jobs not yet visible in the signer list
	// (for example a freshly submitted job whose Submit is still in flight, or
	// an executing job after signer retention or pagination).
	for _, id := range execLiveOrder {
		if seen[id] {
			continue
		}
		if len(items) >= listDisplayCap {
			break
		}
		job := execJobs[id]
		items = append(items, pendingItemFromExecutorOnly(job, executorOnlyApprovalStatus(job, r.Approvals != nil)))
	}

	out.Items = items
	if execUnavailable && len(items) > 0 {
		out.Note = "sshgate-executor is unavailable; execution state is unknown for executor-backed jobs"
	}
	return out, nil
}

func (r *Runner) signerListPage(ctx context.Context, lister ApprovalLister, limit int, cursor string) ([]ap.Summary, string, error) {
	items, next, err := lister.List(ctx, limit, cursor)
	if err == nil {
		return items, next, nil
	}
	if !errors.Is(err, approvalwire.ErrBusy) && !errors.Is(err, approvalwire.ErrStorageUncertain) {
		return nil, "", err
	}
	if sleepErr := r.asyncSleep(ctx, syncBackoffMin); sleepErr != nil {
		return nil, "", err
	}
	return lister.List(ctx, limit, cursor)
}

func isListedNonTerminal(s ap.Summary, execJobs map[string]executorwire.Job) bool {
	if job, ok := execJobs[s.RequestID]; ok {
		return job.ExecutionStatus != ap.JobFinal
	}
	if s.ApprovalStatus == ap.ApprovalPending {
		return true
	}
	// Approved standing grants are terminal approvals (listed via list_grants),
	// even though their retention Class is ClassLive while unexpired.
	if s.Kind == ap.KindStandingGrant {
		return false
	}
	if s.ApprovalStatus == ap.ApprovalApproved &&
		(s.ExecutionStatus == ap.ExecutionNone || s.ExecutionStatus == ap.ExecutionExecuting) {
		return true
	}
	if s.Class == ap.ClassAwaitingReport {
		return true
	}
	return false
}

func executorOnlyApprovalStatus(job executorwire.Job, hasSigner bool) string {
	switch job.ExecutionStatus {
	case ap.JobApproved, ap.JobExecuting:
		return string(ap.ApprovalApproved)
	default:
		if !hasSigner {
			return signerUnavailableUnknown
		}
		return string(ap.ApprovalPending)
	}
}

func pendingItemFromExecutorOnly(job executorwire.Job, approvalStatus string) PendingApprovalItem {
	item := PendingApprovalItem{
		RequestID:       job.RequestID,
		ApprovalStatus:  approvalStatus,
		ExecutionStatus: string(job.ExecutionStatus),
		Executing:       job.Executing,
		Class:           string(job.Class),
	}
	if len(job.Steps) > 0 {
		item.Steps = make([]string, len(job.Steps))
		for i, st := range job.Steps {
			item.Steps[i] = string(st)
		}
	}
	return item
}
