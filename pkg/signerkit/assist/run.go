package assist

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Assessor must honor cancellation: Run and Pool.Close join every provider call.
// Run stamps InputDigest and validates the result, so an Assessor need not.
type Assessor interface {
	Assess(context.Context, Input) (approvalplan.AssistResult, error)
}

type Timers struct {
	After func(time.Duration) <-chan time.Time
	Now   func() time.Time
}

func (t Timers) defaults() Timers {
	if t.After == nil {
		t.After = time.After
	}
	if t.Now == nil {
		t.Now = time.Now
	}
	return t
}

type Snapshot struct {
	State  approvalplan.AssistState
	Result *approvalplan.AssistResult
	Reason string
}

func unavailable(reason string) Snapshot {
	return Snapshot{State: approvalplan.AssistUnavailable, Reason: reason}
}

// Run uses the freeze-time absolute deadline, cancels and joins on every path,
// and drops late results even when completion and the timer race.
func Run(ctx context.Context, a Assessor, in Input, deadline time.Time, t Timers) Snapshot {
	t = t.defaults()
	if !t.Now().Before(deadline) {
		return unavailable(ReasonDeadline)
	}
	if ctx.Err() != nil {
		return unavailable(ReasonCanceled)
	}
	if a == nil {
		return unavailable(ReasonFailed)
	}
	in = in.clone()
	providerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	completed := make(chan Snapshot, 1)
	go func() {
		snapshot := unavailable(ReasonFailed)
		defer func() {
			if recover() != nil {
				snapshot = unavailable(ReasonFailed)
			}
			completed <- snapshot
		}()
		result, err := a.Assess(providerCtx, in)
		switch {
		case err == nil:
			snapshot = accept(result, in)
		case errors.Is(err, errUnusable):
			snapshot = unavailable(ReasonUnusable)
		}
	}()
	select {
	case snapshot := <-completed:
		if !t.Now().Before(deadline) {
			return unavailable(ReasonDeadline)
		}
		if ctx.Err() != nil {
			return unavailable(ReasonCanceled)
		}
		return snapshot
	case <-t.After(deadline.Sub(t.Now())):
		cancel()
		<-completed
		return unavailable(ReasonDeadline)
	case <-ctx.Done():
		cancel()
		<-completed
		return unavailable(ReasonCanceled)
	}
}

// accept binds result to in and applies the content contract: a check needs a
// verdict on the instructions, and only a card has effects, one per command (K5);
// not_assessed is only the forced legacy alignment (E36). A text that is too long or
// a quote that is wrong never discards the verdict.
func accept(result approvalplan.AssistResult, in Input) Snapshot {
	switch {
	case result.Alignment == approvalplan.AlignmentNotAssessed,
		in.check() && !result.Instructions.Valid(),
		!in.check() && len(result.Effects) != len(in.Commands):
		return unavailable(ReasonUnusable)
	case in.check():
		result.Effects = nil
	default:
		result.Instructions = ""
	}
	result.Mismatches = slices.Clone(result.Mismatches[:min(len(result.Mismatches), approvalplan.MaxAssistMismatches)])
	for i, m := range result.Mismatches {
		result.Mismatches[i] = in.place(m)
	}
	if len(result.Mismatches) > 0 && result.Alignment == approvalplan.AlignmentAligned && result.Instructions != approvalplan.InstructionsBroken {
		result.Alignment = approvalplan.AlignmentPartial
	}
	if in.legacy { // without a reason there is nothing to match
		result.Alignment, result.Mismatches = approvalplan.AlignmentNotAssessed, nil
	}
	result.Hidden, result.InputDigest = in.hidden, in.Digest()
	shorten(&result)
	if approvalplan.ValidateAssist(result) != nil {
		return unavailable(ReasonUnusable)
	}
	return Snapshot{State: approvalplan.AssistReady, Result: &result}
}

// place settles where m is. The quote decides, if there is one: the named command
// if it holds the quote, else the only one that does, else none.
func (in Input) place(m approvalplan.Mismatch) approvalplan.Mismatch {
	places := in.Commands
	if in.Grant != nil {
		places = in.Grant.AllowedCommands
	}
	if in.Kind == approvalplan.KindTransfer {
		m.Quote = "" // the signer wrote these commands; the card names the sides
	}
	m.Quote = strings.TrimSpace(m.Quote)
	if end := strings.IndexFunc(m.Quote, approvalplan.Invisible); end >= 0 {
		m.Quote = m.Quote[:end]
	}
	m.Quote = strings.TrimSpace(cut(m.Quote, approvalplan.MaxAssistQuoteBytes, ""))
	if m.Command < 0 || m.Command > len(places) {
		m.Command = 0
	}
	if m.Quote != "" && (m.Command == 0 || !strings.Contains(places[m.Command-1], m.Quote)) {
		m.Command = 0
		for i, text := range places {
			if !strings.Contains(text, m.Quote) {
				continue
			}
			if m.Command != 0 {
				m.Command = 0
				break
			}
			m.Command = i + 1
		}
	}
	if m.Command == 0 {
		m.Quote = ""
	}
	return m
}

const (
	cutMark = " [cut]"
	noText  = "(no text)"
)

// cut shortens text to limit bytes on a rune boundary, with mark inside the limit.
func cut(text string, limit int, mark string) string {
	if len(text) <= limit {
		return text
	}
	end := limit - len(mark)
	for !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + mark
}

// shorten brings the model's texts into the limits of ValidateAssist. If the whole
// is still too big, the effects go first, then the info concerns, never a mismatch.
func shorten(r *approvalplan.AssistResult) {
	r.Concerns = slices.Clone(r.Concerns)
	if len(r.Concerns) > approvalplan.MaxAssistConcerns {
		// The mildest go. An unknown severity stays, so that the answer is unusable.
		slices.SortStableFunc(r.Concerns, func(a, b approvalplan.Concern) int { return cmp.Compare(mildness(a), mildness(b)) })
		r.Concerns = r.Concerns[:approvalplan.MaxAssistConcerns]
	}
	r.Effects = slices.Clone(r.Effects)
	cutTexts(r, approvalplan.MaxAssistSummaryBytes)
	for _, less := range []func(){
		func() { r.Effects = nil },
		func() {
			r.Concerns = slices.DeleteFunc(r.Concerns, func(c approvalplan.Concern) bool { return c.Severity == approvalplan.SeverityInfo })
		},
		func() { cutTexts(r, 60) }, // only texts full of <, > and & come here: each is six bytes in JSON
	} {
		if raw, err := json.Marshal(r); err != nil || len(raw) <= approvalplan.MaxAssistBytes {
			return
		}
		less()
	}
}

func mildness(c approvalplan.Concern) int {
	switch c.Severity {
	case approvalplan.SeverityInfo:
		return 2
	case approvalplan.SeverityCaution:
		return 1
	}
	return 0
}

// cutTexts bounds each text by its own limit and by most, and makes it one line.
func cutTexts(r *approvalplan.AssistResult, most int) {
	fit := func(text *string, limit int) {
		line := strings.TrimSpace(strings.Map(func(c rune) rune {
			if approvalplan.Invisible(c) {
				return ' '
			}
			return c
		}, *text))
		*text = cut(cmp.Or(line, noText), min(limit, most), cutMark)
	}
	fit(&r.Summary, approvalplan.MaxAssistSummaryBytes)
	for i := range r.Effects {
		fit(&r.Effects[i], approvalplan.MaxAssistEffectBytes)
	}
	for i := range r.Concerns {
		fit(&r.Concerns[i].Text, approvalplan.MaxAssistConcernBytes)
	}
	for i := range r.Mismatches {
		fit(&r.Mismatches[i].Why, approvalplan.MaxAssistWhyBytes)
		r.Mismatches[i].Quote = cut(r.Mismatches[i].Quote, most, "")
	}
}
