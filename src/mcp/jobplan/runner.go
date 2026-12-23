package jobplan

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/keyset"
)

// PhasedRunner drains output into the supplied writers and checks preStart
// after session setup, immediately before sending the exec request.
type PhasedRunner interface {
	RunPhasedTo(context.Context, string, string, int, string, io.Reader, func() error, io.Writer, io.Writer) (int, error)
}

type CurrentRegistry interface {
	ReadCurrent(string) (approvalplan.RouteSnapshot, string, error)
}

// StepJournal must finish each durable commit before returning. A failed hook
// stops the caller; it must resolve storage uncertainty before doing more work.
type StepJournal interface {
	BeforeStep(int) error
	AfterStep(int, approvalplan.StepResult) error
}

// Dispatch is ephemeral: signed wire bytes and stdin never enter a journal.
// WireCommand is ignored for unsigned steps, which use the frozen command.
// StreamedLen is the length of the body on Stdin (an admin update's binary);
// the gate's receipt must confirm it.
type Dispatch struct {
	WireCommand string
	Stdin       io.Reader
	StreamedLen int64
}

type StepExecution struct {
	Result  approvalplan.StepResult
	Outcome Outcome
	Receipt *Receipt // a succeeded admin or transfer step's confirmed receipt; memory-only, never journaled or reported
}

type RunResult struct {
	Summary approvalplan.JobSummary
	Steps   []StepExecution
}

// Runner is single-flight and scoped to one command job in one process.
// Call HoldWindows on each successful Claim, with both clocks sampled before
// sending that Claim. Repeat answers never renew an acquired window.
type Runner struct {
	draft      approvalplan.ApprovalDraft
	ssh        PhasedRunner
	registry   CurrentRegistry
	clock      elapsed.Clock
	held       map[int]approvalplan.Held
	released   bool
	aborted    bool
	attempted  map[int]bool
	lastSigned int
	budget     *captureBudget
	onRelease  func()
}

// NewRunner takes the raw body bytes already retained by a recovered job (zero
// for a new run), so a restart cannot reset the job output budget.
func NewRunner(draft approvalplan.ApprovalDraft, ssh PhasedRunner, registry CurrentRegistry, clock elapsed.Clock, retainedOutputBytes int64) (*Runner, error) {
	if err := draft.Validate(); err != nil {
		return nil, err
	}
	if draft.CommandJob == nil || ssh == nil || registry == nil || clock == nil || retainedOutputBytes < 0 || retainedOutputBytes > approvalplan.MaxJobOutputBytes {
		return nil, errors.New("jobplan: invalid runner configuration")
	}
	job := *draft.CommandJob
	job.Steps = slices.Clone(job.Steps)
	for i := range job.Steps {
		if d := job.Steps[i].TrustedDisplay; d != nil {
			copy := *d
			job.Steps[i].TrustedDisplay = &copy
		}
	}
	draft.CommandJob = &job
	r := &Runner{draft: draft, ssh: ssh, registry: registry, clock: clock, held: make(map[int]approvalplan.Held), attempted: make(map[int]bool)}
	for _, s := range job.Steps {
		if s.Route.Signed() {
			r.lastSigned = s.Ordinal
		}
	}
	if draft.Coordinator == approvalplan.CoordinatorExecutor {
		r.budget = &captureBudget{remaining: approvalplan.MaxJobOutputBytes - retainedOutputBytes}
	}
	return r, nil
}

func (r *Runner) HoldWindows(sentAt approvalplan.Now, windows []time.Time) error {
	return r.HoldWindowsWithCap(sentAt, windows, 0)
}

// HoldWindowsWithCap holds each signed step's window with nominal effTTL =
// EffectiveTTL(step.SignatureTTLSeconds, capSeconds) (v0.4 SLC-5, SLC-7).
// A non-zero cap is valid only on pickup drafts and must be in
// approvalplan.ValidityCapPresetsExec. Repeat calls never renew an acquired
// window.
func (r *Runner) HoldWindowsWithCap(sentAt approvalplan.Now, windows []time.Time, capSeconds int) error {
	if r.released {
		return errors.New("jobplan: signature set released")
	}
	if capSeconds < 0 || (capSeconds > 0 && (!r.draft.MintAtPickup || !slices.Contains(approvalplan.ValidityCapPresetsExec, capSeconds))) {
		return errors.New("jobplan: invalid validity cap")
	}
	if len(windows) != len(r.draft.CommandJob.Steps) {
		return errors.New("jobplan: invalid signature windows")
	}
	for i, s := range r.draft.CommandJob.Steps {
		if s.Route.Signed() == windows[i].IsZero() {
			return errors.New("jobplan: invalid signature windows")
		}
	}
	for i, s := range r.draft.CommandJob.Steps {
		if _, exists := r.held[i+1]; s.Route.Signed() && !exists {
			effTTL := approvalplan.EffectiveTTL(s.SignatureTTLSeconds, capSeconds)
			r.held[i+1] = approvalplan.Acquire(sentAt, windows[i], time.Duration(effTTL)*time.Second)
		}
	}
	return nil
}

// SetOnRelease sets f to run once, when the runner first drops its held
// authority (Close): the actor clears its signatures there.
func (r *Runner) SetOnRelease(f func()) { r.onRelease = f }

// Close drops all held authority. It is also called at the last signed Start,
// a K16 refusal, an abort and the end of Run. A closed set cannot be
// reacquired.
func (r *Runner) Close() {
	first := !r.released
	clear(r.held)
	r.released = true
	if first && r.onRelease != nil {
		r.onRelease()
	}
}

func (r *Runner) guard(ordinal int) error {
	h, ok := r.held[ordinal]
	now := approvalplan.Now{Wall: r.clock.Wall(), Elapsed: r.clock.Elapsed()}
	if !ok || !h.PassesK16(now) {
		r.Close()
		return errors.New("jobplan: signature window closed")
	}
	return nil
}

// RunStep performs one dispatch; executor actors may call it after their Claim.
// Callers close the runner when their run ends. Journal failures are returned
// as fixed errors, with no invented durable result or automatic retry.
func (r *Runner) RunStep(ctx context.Context, ordinal int, dispatch Dispatch, earlierExecuted bool, journal StepJournal) (StepExecution, error) {
	if ordinal < 1 || ordinal > len(r.draft.CommandJob.Steps) || r.attempted[ordinal] || r.aborted {
		return StepExecution{}, errors.New("jobplan: invalid step dispatch")
	}
	r.attempted[ordinal] = true
	step := r.draft.CommandJob.Steps[ordinal-1]
	finish := func(out StepExecution) (StepExecution, error) {
		if out.Result.Status.Abort() {
			r.aborted = true
			r.Close()
		}
		if journal != nil && journal.AfterStep(ordinal, out.Result) != nil {
			r.Close()
			r.aborted = true
			return out, errors.New("jobplan: after-step journal failed")
		}
		return out, nil
	}
	refuse := func(status approvalplan.StepStatus, annotation string) (StepExecution, error) {
		return finish(StepExecution{Result: approvalplan.NoOutputResult(status, annotation), Outcome: Outcome{Status: status, Annotation: annotation, VerdictClass: string(status)}})
	}
	current, detail := currentRoute(r.registry, step.Target.ServerAlias, step.RegistryEntryDigest)
	if detail != "" {
		r.Close()
		return refuse(approvalplan.StepStaleTarget, detail)
	}
	if step.Route.Signed() && r.guard(ordinal) != nil {
		return refuse(approvalplan.StepExpiredUnexecuted, "signature window closed before dispatch")
	}
	kind := stepKind(step)
	wire := step.ExactCommand
	var guard func() error
	if step.Route.Signed() {
		prefix := "SSHGATE_SIG:"
		if kind == AdminKeyset {
			prefix = keyset.UpdateVerbPrefix
		}
		if !strings.HasPrefix(dispatch.WireCommand, prefix) {
			r.Close()
			return refuse(approvalplan.StepFailedNotStarted, "missing signed command")
		}
		wire = dispatch.WireCommand
		guard = func() error {
			if err := r.guard(ordinal); err != nil {
				return err
			}
			if ordinal == r.lastSigned {
				r.Close()
			}
			return nil
		}
	}
	if journal != nil && journal.BeforeStep(ordinal) != nil {
		r.Close()
		r.aborted = true
		return StepExecution{}, errors.New("jobplan: before-step journal failed")
	}
	admin := kind == AdminRevoke || kind == AdminUpdate || kind == AdminKeyset
	limit, budget := int64(0), r.budget
	switch {
	case budget != nil:
		limit = min(r.draft.CommandJob.MaxOutputBytes, approvalplan.MaxStreamOutputBytes)
	case admin:
		// The sync coordinator caps admin bodies as a RECV leg's are capped,
		// at the draft's per-stream cap.
		limit, budget = approvalplan.MaxStreamOutputBytes, &captureBudget{remaining: approvalplan.PermittedOutputBytes(r.draft)}
		if m := r.draft.CommandJob.MaxOutputBytes; m > 0 {
			limit = min(m, limit)
		}
	}
	stdout, stderr := newCapture(limit, budget), newCapture(limit, budget)
	if admin {
		stdout.keepEvidence()
	}
	exit, runErr := r.ssh.RunPhasedTo(ctx, current.ResolvedHost, current.ResolvedUser, current.ResolvedPort, wire, dispatch.Stdin, guard, stdout, stderr)
	exit = knownExit(exit)
	outBytes, outTruncated := stdout.finish()
	errBytes, errTruncated := stderr.finish()
	outcomeStdout, outcomeStderr := outBytes, errBytes
	if !admin || exit == 65 && stderr.reused {
		outcomeStderr = stderr.outcomeBytes(errBytes)
	}
	if admin {
		outcomeStdout = stdout.evidence().Head // Outcome.Message quotes at most the head
	}
	phased := PhasedResult{Stdout: outcomeStdout, Stderr: outcomeStderr, ExitCode: exit, Err: runErr}
	outcome := StepOutcome(kind, earlierExecuted, phased)
	var receipt *Receipt
	if admin {
		// The approved hash is bound in the frozen command (BuildUpdate).
		approved := strings.TrimPrefix(step.ExactCommand, "SSHGATE_UPDATE ")
		outcome, receipt = adminOutcome(kind, r.draft.Coordinator == approvalplan.CoordinatorExecutor, phased, *stdout.evidence(), approved, dispatch.StreamedLen, outcome)
	}
	result := approvalplan.StepResult{Status: outcome.Status, Annotation: outcome.Annotation,
		Stdout: outBytes, Stderr: errBytes, StdoutBytes: stdout.count, StderrBytes: stderr.count,
		StdoutSHA256: outputDigest(outBytes), StderrSHA256: outputDigest(errBytes), Truncated: outTruncated || errTruncated}
	// Q3-O14: an indeterminate row stores no exit code, and the executor's store
	// refuses one that does. With a known exit those are the rows AdminOutcome
	// lowered and a refused signature reuse.
	if runErr == nil && exit >= 0 && outcome.Status != approvalplan.StepIndeterminate {
		result.ExitCode = &exit
	}
	return finish(StepExecution{Result: result, Outcome: outcome, Receipt: receipt})
}

// knownExit is exit when it is a process exit status (0..255). Any other
// value, such as a hostile gate's exit-status past int32, is no known exit.
func knownExit(exit int) int {
	if exit < 0 || exit > 255 {
		return -1
	}
	return exit
}

// Run executes an already-claimed batch. Stateful coordinators use RunStep
// when they need to Claim again between steps. JobView owns every stop rule.
func (r *Runner) Run(ctx context.Context, dispatches []Dispatch, journal StepJournal) (RunResult, error) {
	defer r.Close()
	if len(dispatches) != len(r.draft.CommandJob.Steps) {
		return RunResult{}, errors.New("jobplan: invalid dispatch count")
	}
	job := approvalplan.R2{RequestID: r.draft.RequestID, Draft: r.draft, Steps: make([]approvalplan.JobStep, len(dispatches))}
	out := RunResult{Steps: make([]StepExecution, len(dispatches))}
	for i, dispatch := range dispatches {
		view := approvalplan.JobView(job, "")
		if view.State == approvalplan.JobFinal {
			break
		}
		execution, err := r.RunStep(ctx, i+1, dispatch, len(view.ExecutedOrdinals) != 0, journal)
		out.Steps[i] = execution
		if err != nil {
			out.Summary = approvalplan.JobView(job, "")
			return out, err
		}
		job.Steps[i] = approvalplan.JobStep{Ordinal: i + 1, Result: &out.Steps[i].Result}
	}
	out.Summary = approvalplan.JobView(job, "")
	return out, nil
}

// currentRoute reads alias's route and checks it against the approved
// registry entry digest. detail is the stale_target annotation, or empty.
func currentRoute(registry CurrentRegistry, alias, approved string) (route approvalplan.RouteSnapshot, detail string) {
	route, digest, err := registry.ReadCurrent(alias)
	switch {
	case err != nil && err.Error() == "registry unreadable":
		return route, "registry unreadable"
	case err != nil || approvalplan.ValidateRouteSnapshot(route) != nil || digest != approved || route.Digest() != approved:
		return route, "target changed before dispatch"
	}
	return route, ""
}

func stepKind(step approvalplan.Step) StepKind {
	if step.Route == approvalplan.RouteSignedAdmin {
		if step.ExactCommand == "SSHGATE_REVOKE" {
			return AdminRevoke
		}
		if strings.HasPrefix(step.ExactCommand, keyset.UpdateVerbPrefix) {
			return AdminKeyset
		}
		return AdminUpdate
	}
	return StepKind(step.Route)
}
