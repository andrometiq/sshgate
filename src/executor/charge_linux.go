//go:build linux

package executor

import (
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// R2FinalCharge reserves every still-empty post-final slot at its encoded bound.
// bodyLengths are the lengths of the bodies the record serves (JobFile's, or
// inlineBodyLengths of a full record); the charge is the encoded size the
// record would have with them inline, computed without them.
func R2FinalCharge(job ap.R2, bodyLengths []int) (int64, error) {
	if ap.JobView(job, "").State != ap.JobFinal {
		return 0, ErrReportAuthLost
	}
	if job.ReportResult == nil {
		job.ReportResult = &ap.ReportResult{State: ap.ReportRefused, Code: ap.CodeSubmitWindowClosed}
	}
	if job.FirstDeliveredAt == nil {
		at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
		job.FirstDeliveredAt = &at
	}
	if job.BodiesRemoved == nil {
		job.BodiesRemoved = &ap.BodiesRemoved{Cause: strings.Repeat("x", ap.MaxReasonTokenBytes)}
	}
	// These are sizing placeholders, not a record to commit.
	return ap.R2EncodedSize(job, bodyLengths)
}

// inlineBodyLengths is the lengths of a full record's inline bodies.
func inlineBodyLengths(job ap.R2) []int {
	var lengths []int
	for _, step := range job.Steps {
		if r := step.Result; r != nil {
			lengths = append(lengths, len(r.Stdout), len(r.Stderr))
		}
	}
	return lengths
}
