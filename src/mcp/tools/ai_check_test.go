package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// What an agent reads about the AI check of a standing grant with instructions.
const (
	checkWaiting   = "The AI check of your standing grant did not clear this request (veto). Nothing ran. A person has been asked and decides now. Don't resend, reword or split it."
	checkUndecided = "The AI check did not clear this, and nobody decided in time. Nothing ran, and this call won't run it. Ask the user before you ask again."
	askFirst       = "Ask the user before you ask again."
)

var unclearedStates = map[ap.GrantCheckState]string{
	ap.GrantCheckVeto:        "The AI check had stopped this; a person approved it.",
	ap.GrantCheckUnsure:      "The AI check had stopped this; a person approved it.",
	ap.GrantCheckUnusable:    "The AI check had stopped this; a person approved it.",
	ap.GrantCheckUnavailable: "The AI check had not cleared this; a person approved it.",
	ap.GrantCheckEnded:       "The AI check had not cleared this; a person approved it.",
}

// checked wires a signer whose check of the request ends in state before the
// first Wait answers; then decision ends the request, "" leaves it open.
func checked(t *testing.T, state ap.GrantCheckState, decision ap.ApprovalStatus) *syncFixture {
	t.Helper()
	fx := newSyncFixture(t)
	a := fx.approvals
	a.decision = ap.ApprovalPending
	a.fail = func(kind string, n int) error {
		if kind == "wait" && n == 1 {
			a.summary.GrantCheck = state
			if decision != "" {
				a.decideLocked(decision)
			}
		}
		return nil
	}
	return fx
}

// ended is what an agent gets from a call: the whole structured result, and the
// text of its error or, for a batch, its reason.
type ended struct {
	all, text, check, note string
	denial                 *tools.Denial
	err                    error
}

func runBoth(t *testing.T, make func() *syncFixture, check func(t *testing.T, fx *syncFixture, got ended)) {
	t.Helper()
	encode := func(v any, err error) string {
		raw, jsonErr := json.Marshal(v)
		if jsonErr != nil {
			t.Fatal(jsonErr)
		}
		if err != nil {
			return string(raw) + err.Error()
		}
		return string(raw)
	}
	t.Run("run", func(t *testing.T) {
		fx := make()
		out, err := fx.runner.Run(context.Background(), syncWrite())
		got := ended{all: encode(out, err), check: out.AICheck, note: out.Note, denial: out.Denial, err: err}
		if err != nil {
			got.text = err.Error()
		}
		check(t, fx, got)
	})
	t.Run("run_batch", func(t *testing.T) {
		fx := make()
		out, err := fx.runner.RunBatch(context.Background(), tools.RunBatchInput{Alias: "h1", Commands: []string{syncWrite().Command}, Reason: "restart"})
		check(t, fx, ended{all: encode(out, err), text: out.Reason, check: out.AICheck, note: out.Note, denial: out.Denial, err: err})
	})
}

func TestAICheckApprovedByAPerson(t *testing.T) {
	t.Parallel()
	for state, note := range unclearedStates {
		t.Run(string(state), func(t *testing.T) {
			runBoth(t, func() *syncFixture { return checked(t, state, ap.ApprovalApproved) }, func(t *testing.T, fx *syncFixture, got ended) {
				if got.err != nil || got.denial != nil || fx.phased.count() != 1 || !strings.Contains(got.all, `"stdout":"done\n"`) {
					t.Fatalf("not the normal result: %+v", got)
				}
				if got.note != note || got.check != string(state) {
					t.Fatalf("MUTATION-EFFECT approved-after-stop-not-told\nai_check %q, note %q; want %q", got.check, got.note, note)
				}
			})
		})
	}
}

// The approved command may have run, and no word of the check says otherwise.
func TestAICheckNeverSaysNothingRanAfterADispatch(t *testing.T) {
	t.Parallel()
	runBoth(t, func() *syncFixture {
		fx := checked(t, ap.GrantCheckVeto, ap.ApprovalApproved)
		fx.phased.exit, fx.phased.err = -1, errors.New("connection lost")
		return fx
	}, func(t *testing.T, fx *syncFixture, got ended) {
		if strings.Contains(strings.ToLower(got.all), "nothing ran") {
			t.Fatalf("MUTATION-EFFECT nothing-ran-after-a-dispatch\n%s", got.all)
		}
		if got.err == nil || fx.phased.count() != 1 || got.note != unclearedStates[ap.GrantCheckVeto] ||
			got.denial == nil || got.denial.VerdictClass != tools.VerdictExecutionIndeterminate {
			t.Fatalf("%+v", got)
		}
	})
}

// Nobody decided: the agent is told to ask the user first, and nothing in the
// result tells it to send the request again.
func TestAICheckUndecided(t *testing.T) {
	t.Parallel()
	for state := range unclearedStates {
		for name, want := range map[string]struct {
			setup   func(fx *syncFixture)
			decided ap.ApprovalStatus
			verdict string
			text    string
			notText string
		}{
			"expired": {decided: ap.ApprovalExpired, verdict: tools.VerdictApprovalTimeout, text: checkUndecided},
			"gave up": {setup: func(fx *syncFixture) { fx.approvals.validity = 24 * time.Hour }, verdict: tools.VerdictApprovalPending, text: checkUndecided},
			"lapsed":  {setup: func(fx *syncFixture) {}, verdict: tools.VerdictApprovalPending, text: checkUndecided},
			"signer down": {setup: func(fx *syncFixture) { afterFirstWait(fx, func() error { return signpkg.ErrUnreachable }) },
				verdict: tools.VerdictApprovalPending, text: "The AI check did not clear this. Nothing ran, and this call won't run it. " + askFirst, notText: "nobody decided"},
			"signer busy": {setup: func(fx *syncFixture) { afterFirstWait(fx, func() error { return approvalwire.ErrBusy }) },
				verdict: tools.VerdictApprovalPending, text: "The AI check did not clear this. Nothing ran, and this call won't run it. " + askFirst, notText: "nobody decided"},
			"call canceled": {setup: func(fx *syncFixture) {
				fx.approvals.instantWait = true
				fx.runner.SyncSleep = func(context.Context, time.Duration) error { return context.Canceled }
			}, verdict: tools.VerdictApprovalPending, text: "The AI check did not clear this. Nothing ran, and this call won't run it. " + askFirst, notText: "nobody decided"},
		} {
			t.Run(string(state)+"/"+name, func(t *testing.T) {
				runBoth(t, func() *syncFixture {
					fx := checked(t, state, want.decided)
					if want.setup != nil {
						want.setup(fx)
					}
					return fx
				}, func(t *testing.T, fx *syncFixture, got ended) {
					if got.denial == nil || got.denial.VerdictClass != want.verdict || got.check != string(state) || got.note != "" || fx.phased.count()+fx.approvals.count("claim") != 0 {
						t.Fatalf("%+v, denial %+v", got, got.denial)
					}
					if !strings.Contains(got.text+got.denial.Summary, want.text) || want.notText != "" && strings.Contains(got.all, want.notText) {
						t.Fatalf("MUTATION-EFFECT undecided-text\n%s", got.all)
					}
					if d := got.denial; d.Retryable || d.RequiredAction != tools.ActionStopDoNotRetry || len(d.HowTo) != 1 || d.HowTo[0] != askFirst || strings.Contains(strings.ToLower(got.all), "resubmit") {
						t.Fatalf("MUTATION-EFFECT resubmit-after-a-stop\n%+v\n%s", d, got.all)
					}
				})
			})
		}
	}
}

// afterFirstWait makes every Wait and Get after the first Wait fail.
func afterFirstWait(fx *syncFixture, fail func() error) {
	first := fx.approvals.fail
	fx.approvals.fail = func(kind string, n int) error {
		if kind == "get" || kind == "wait" && n > 1 {
			return fail()
		}
		return first(kind, n)
	}
}

// A denial has today's text, and so has every end without a stop.
func TestAICheckLeavesOtherEndsAlone(t *testing.T) {
	t.Parallel()
	type key struct {
		state    ap.GrantCheckState
		decision ap.ApprovalStatus
	}
	result := func(k key) (string, *tools.Denial, tools.RunOutput) {
		out, err := checked(t, k.state, k.decision).runner.Run(context.Background(), syncWrite())
		text := ""
		if err != nil {
			text = strings.ReplaceAll(err.Error(), out.RequestID, "ID")
		}
		return text, out.Denial, out
	}
	for _, k := range []key{{ap.GrantCheckVeto, ap.ApprovalDenied}, {ap.GrantCheckVeto, ap.ApprovalCanceled}, {ap.GrantCheckClear, ap.ApprovalApproved}, {ap.GrantCheckClear, ap.ApprovalExpired}} {
		text, denial, out := result(k)
		wantText, wantDenial, _ := result(key{"", k.decision})
		gotJSON, _ := json.Marshal(denial)
		wantJSON, _ := json.Marshal(wantDenial)
		if text != wantText || string(gotJSON) != string(wantJSON) || out.Note != "" || (out.AICheck != "") != (k.state == ap.GrantCheckVeto) {
			t.Errorf("%v: %q, %s, ai_check %q, note %q; want %q, %s", k, text, gotJSON, out.AICheck, out.Note, wantText, wantJSON)
		}
	}
}

// Only the seven known states can reach the agent, whatever the signer sends.
func TestAICheckShowsNoWordOfTheAI(t *testing.T) {
	t.Parallel()
	const words = "veto: downloads a program"
	runBoth(t, func() *syncFixture { return checked(t, words, ap.ApprovalApproved) }, func(t *testing.T, _ *syncFixture, got ended) {
		if strings.Contains(got.all, "downloads") {
			t.Fatalf("MUTATION-EFFECT words-of-the-ai-shown\n%s", got.all)
		}
	})
	t.Run("await_approvals", func(t *testing.T) {
		t.Parallel()
		item := awaitOne(t, ackJob(), ap.Summary{ApprovalStatus: ap.ApprovalPending, GrantCheck: words}, nil)
		if raw, _ := json.Marshal(item); strings.Contains(string(raw), "downloads") {
			t.Fatalf("await_approvals: %s", raw)
		}
	})
}

func ackJob() *executorwire.Job {
	job := executorwire.FromSummary(ap.JobSummary{RequestID: awaitID1, State: ap.JobAcknowledged})
	return &job
}

func expiredJob() *executorwire.Job {
	return &executorwire.Job{RequestID: awaitID1, ExecutionStatus: ap.JobFinal, Outcome: &ap.JobOutcome{Kind: ap.OutcomeExpired}}
}

// awaitOne asks await_approvals for one request. A nil job is one that the
// executor doesn't have.
func awaitOne(t *testing.T, job *executorwire.Job, sum ap.Summary, getErr error) tools.AwaitApprovalItem {
	t.Helper()
	ex := &fakeExecutor{awaitFn: func([]string, int) (executorwire.Response, error) {
		item := executorwire.Item{RequestID: awaitID1, Job: job}
		if job == nil {
			item.Error = &executorwire.WireError{Code: "not_found", Message: "not_found"}
		}
		return executorwire.Response{ProtoVersion: executorwire.Proto, Kind: executorwire.KindAwait, OK: true, Items: []executorwire.Item{item}}, nil
	}}
	return awaitWith(t, ex, sum, getErr)
}

func awaitWith(t *testing.T, ex tools.ExecutorClient, sum ap.Summary, getErr error) tools.AwaitApprovalItem {
	t.Helper()
	r, clock, _ := newAsyncRunner(t, ex, false)
	r.SyncSleep = func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }
	sum.RequestID = awaitID1
	if sum.RequestExpiresAt.IsZero() {
		sum.RequestExpiresAt = clock.Wall().Add(time.Hour)
	}
	app := newFakeAsyncApprovals()
	app.getFn = func(int, string) (ap.Summary, error) { return sum, getErr }
	r.Approvals = app
	out, err := r.AwaitApprovals(context.Background(), tools.AwaitApprovalsInput{RequestIDs: []string{awaitID1}})
	if err != nil {
		t.Fatal(err)
	}
	return out.Items[0]
}

func TestAwaitApprovalsAICheck(t *testing.T) {
	t.Parallel()
	pending := ap.Summary{ApprovalStatus: ap.ApprovalPending, GrantCheck: ap.GrantCheckVeto, Coordinator: ap.CoordinatorExecutor}
	with := func(change func(*ap.Summary)) ap.Summary { s := pending; change(&s); return s }
	for name, tc := range map[string]struct {
		job         *executorwire.Job
		sum         ap.Summary
		check, note string
	}{
		"a person decides": {ackJob(), pending, "veto", checkWaiting},
		"no answer":        {ackJob(), with(func(s *ap.Summary) { s.GrantCheck = ap.GrantCheckUnavailable }), "unavailable", strings.Replace(checkWaiting, "veto", "unavailable", 1)},
		"still checking":   {ackJob(), with(func(s *ap.Summary) { s.GrantCheck = ap.GrantCheckOpen }), "checking", ""},
		"approved":         {ackJob(), with(func(s *ap.Summary) { s.ApprovalStatus = ap.ApprovalApproved }), "veto", ""},
		"denied":           {ackJob(), with(func(s *ap.Summary) { s.ApprovalStatus = ap.ApprovalDenied }), "veto", ""},
		"clear":            {ackJob(), with(func(s *ap.Summary) { s.ApprovalStatus, s.GrantCheck = ap.ApprovalApproved, ap.GrantCheckClear }), "", ""},
		"no check":         {ackJob(), with(func(s *ap.Summary) { s.GrantCheck = "" }), "", ""},
		"too late":         {ackJob(), with(func(s *ap.Summary) { s.RequestExpiresAt = time.Unix(1, 0) }), "veto", ""},
		// Its call has returned, so a later approval runs nothing.
		"synchronous call": {nil, with(func(s *ap.Summary) { s.Coordinator = ap.CoordinatorInProcessSync }), "veto", ""},
		"lost job":         {nil, pending, "veto", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := awaitOne(t, tc.job, tc.sum, nil)
			if got.AICheck != tc.check || got.Note != tc.note {
				t.Fatalf("MUTATION-EFFECT await-note\nai_check %q, note %q; want %q, %q", got.AICheck, got.Note, tc.check, tc.note)
			}
		})
	}
	t.Run("executor unavailable", func(t *testing.T) {
		if got := awaitWith(t, nil, pending, nil); got.AICheck != "veto" || got.Note != checkWaiting {
			t.Fatalf("%+v", got)
		}
	})
}

// The executor's job says only that it expired. After a stop, or when the signer
// can't say whether there was one, nothing tells the agent to resubmit.
func TestAwaitApprovalsExpiredAfterAICheck(t *testing.T) {
	t.Parallel()
	today := "The approval request timed out before a human responded."
	for name, tc := range map[string]struct {
		sum     ap.Summary
		err     error
		summary string
		retry   bool
	}{
		"stopped":     {ap.Summary{ApprovalStatus: ap.ApprovalExpired, GrantCheck: ap.GrantCheckUnsure}, nil, "The AI check did not clear this request, and nobody decided in time. " + askFirst, false},
		"signer down": {ap.Summary{}, signpkg.ErrUnreachable, today + " " + askFirst, false},
		"signer busy": {ap.Summary{}, approvalwire.ErrBusy, today + " " + askFirst, false},
		"no check":    {ap.Summary{ApprovalStatus: ap.ApprovalExpired}, nil, today, true},
		"gone":        {ap.Summary{}, &approvalwire.WireError{Code: ap.CodeNotFound, Message: approvalwire.MessageNotFound}, today, true},
	} {
		t.Run(name, func(t *testing.T) {
			got := awaitOne(t, expiredJob(), tc.sum, tc.err)
			if d := got.Denial; d == nil || d.Summary != tc.summary || d.Retryable != tc.retry || (d.HowTo[0] == askFirst) == tc.retry || got.Note != "" {
				t.Fatalf("MUTATION-EFFECT await-resubmit-after-a-stop\n%+v", d)
			}
		})
	}
}

func TestRequestGrantInstructions(t *testing.T) {
	t.Parallel()
	const text = "Only restart nginx and read its logs."
	f := newGrantFixture(t)
	in := grantInput()
	in.Instructions = " " + text + "\n"
	out, err := f.runner.RequestGrant(context.Background(), in)
	if err != nil || out.GrantID == "" {
		t.Fatalf("%+v, %v", out, err)
	}
	if g := f.approvals.drafts[0].StandingGrant; g.Instructions != text || out.Instructions != text {
		t.Fatalf("MUTATION-EFFECT instructions-not-sent\ndraft %q, result %q", g.Instructions, out.Instructions)
	}

	// Nothing that the agent wrote is dropped without a word: the grant would
	// come to life without the check.
	for name, bad := range map[string]string{"blank": " \n", "two lines": "a\nb", "too long": strings.Repeat("a", 1001), "invisible": "Only nginx\u200b."} {
		f, in := newGrantFixture(t), grantInput()
		in.Instructions = bad
		if out, err := f.runner.RequestGrant(context.Background(), in); err == nil || !strings.Contains(err.Error(), "instructions") || len(f.approvals.calls) != 0 || out.Denial != nil {
			t.Fatalf("MUTATION-EFFECT bad-instructions-sent\n%s: %+v, %v, calls %v", name, out, err, f.approvals.calls)
		}
	}
}

func TestRequestGrantInstructionsRefused(t *testing.T) {
	t.Parallel()
	secret := ap.Refusal{Name: ap.RefusalRequestSecret, Text: "this looks like it contains a secret. Put it into a file on the server and use that."}
	for name, tc := range map[string]struct {
		message, verdict, text, summary string
	}{
		"no provider":  {ap.RefuseNoAICheck().Error(), "ai_check_unavailable", "this signer has no AI provider, so it can't check standing instructions. Ask the user.", "No grant is live"},
		"secret":       {secret.Error(), "request_secret", secret.Text, "Nothing was signed."},
		"older signer": {"invalid request", tools.VerdictSignerIncompatible, "refused this standing_grant request (invalid_request)", "a signer older than this MCP knows no instructions. No grant is live"},
	} {
		t.Run(name, func(t *testing.T) {
			f, in := newGrantFixture(t), grantInput()
			in.Instructions = "Only restart nginx."
			f.approvals.fail = func(string, int) error {
				return &approvalwire.WireError{Code: ap.CodeInvalidRequest, Message: tc.message}
			}
			out, err := f.runner.RequestGrant(context.Background(), in)
			if err == nil || !strings.Contains(err.Error(), tc.text) || out.GrantID != "" || f.approvals.count("submit") != 1 {
				t.Fatalf("%+v, %v", out, err)
			}
			if d := out.Denial; d == nil || d.VerdictClass != tc.verdict || d.RequiredAction != tools.ActionEscalateToHuman || d.Retryable || !strings.Contains(d.Summary, tc.summary) {
				t.Fatalf("MUTATION-EFFECT refusal-without-its-class\n%+v", d)
			}
		})
	}
}
