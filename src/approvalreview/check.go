package approvalreview

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Check is the AI check that sent a request to a person although a standing grant
// covers it. The last two are the grant's, and empty if the signer has it no more.
type Check struct {
	State          approvalplan.GrantCheckState
	Number         int
	Instructions   string
	GrantExpiresAt time.Time
}

const (
	// quotedInstructionsBytes cuts a grant's instructions on a stopped request.
	quotedInstructionsBytes = 300
	// adviceBytes is kept free on every card for the verdict and the last line about
	// it, and checkBytes besides on one that a grant may cover.
	adviceBytes = 161
	checkBytes  = 781

	labelInstructions   = "Standing instructions, proposed by the agent. You approve them with this grant"
	lineNoInstructions  = "No standing instructions: no AI checks the requests under this grant, also if it replaces one with that check."
	lineReplacesChecked = "It replaces a grant whose requests an AI checks."
	lineNoPlace         = "The AI names no exact place."
	unlessApproved      = " Nothing is signed unless you approve."
	eachChange          = " Each change asks you again."
	wrongStop           = "Wrong stop? Approve this one, and tell the agent to ask for a new grant with better instructions."
)

// addAdvice adds the signer's own lines about the AI: a stop comes first, and what
// is no plain match also stands last, right above the buttons.
func addAdvice(v *View, s ReviewSnapshot, a Assist) {
	if s.Enroll != nil {
		return // No AI looks at an enrollment.
	}
	last := adviceClosing(s.Legacy, a)
	if a.Check != nil {
		var first []string
		first, last = checkLines(*a.Check, a.Result != nil && a.Result.Hidden)
		v.Headlines = append(first, v.Headlines...)
	}
	if a.ReplacesChecked && slices.Contains(v.Headlines, lineNoInstructions) {
		v.Headlines = append(v.Headlines, lineReplacesChecked)
	}
	if last != "" {
		v.Closing = append(v.Closing, last)
	}
}

// adviceRoom is the most that addAdvice and the verdict add to a card of s.
func adviceRoom(s ReviewSnapshot) int {
	switch {
	case s.Enroll != nil:
		return 0
	case s.Legacy:
		return len("\nAlignment: " + AlignmentLegacyMsg)
	case s.Grant != nil:
		return adviceBytes + len("\n"+lineReplacesChecked)
	case s.Steps != nil && len(calledNames(s)) == 1: // A grant is for one server.
		return adviceBytes + checkBytes
	}
	return adviceBytes
}

func adviceClosing(legacy bool, a Assist) string {
	switch {
	case a.State == approvalplan.AssistUnavailable:
		return LabelAIAdvice + ": unavailable."
	case legacy || a.Result == nil:
		return ""
	}
	switch a.Result.Alignment {
	case approvalplan.AlignmentMismatch:
		return LabelAIAdvice + ": reason and commands DON'T MATCH."
	case approvalplan.AlignmentPartial:
		return LabelAIAdvice + ": reason and commands match only in part."
	case approvalplan.AlignmentUncertain:
		return LabelAIAdvice + ": not clear."
	}
	if seriousConcern(*a.Result) {
		return LabelAIAdvice + ": serious concern."
	}
	return ""
}

// checkLines says why a request that a grant covers needs a person after all, and
// last says it in a few words.
func checkLines(c Check, hidden bool) (first []string, last string) {
	ended := approvalplan.GrantCheck{State: c.State, Number: c.Number}.EndsGrant()
	gone := ended || c.GrantExpiresAt.IsZero()
	covered, unseen := "Your grant covers this, but ", c.State == approvalplan.GrantCheckUnsure && hidden
	if gone {
		covered = "Your grant covered this, but "
	}
	switch c.State {
	case approvalplan.GrantCheckVeto:
		first = []string{"STOPPED BY THE AI CHECK. " + covered + "the check says no." + unlessApproved}
	case approvalplan.GrantCheckUnsure:
		first = []string{covered + "its AI check isn't sure." + unlessApproved}
		if unseen {
			first = append(first, "A part of the reason or a command was hidden from the AI, maybe one that you see here.")
		}
	case approvalplan.GrantCheckUnusable:
		first = []string{covered + "its AI check gave no usable answer." + unlessApproved,
			"The AI answered, but not in a usable form. The request's own text can cause this."}
	case approvalplan.GrantCheckUnavailable:
		first = []string{covered + "its AI check couldn't be made." + unlessApproved}
	case approvalplan.GrantCheckEnded:
		first = []string{"Your grant ended while the AI check ran." + unlessApproved}
	default:
		return nil, "" // An open or a clear check asks nobody.
	}
	last = "AI check: " + string(c.State) + "."
	stop := fmt.Sprintf("Stop %d of %d", c.Number, approvalplan.MaxGrantStops)
	switch {
	case ended && c.State.Stop():
		first = append(first, stop+": this grant has ended."+eachChange)
	case ended:
		first = append(first, fmt.Sprintf("This grant has ended: %d AI checks could not be made.", c.Number)+eachChange)
	case c.State.Stop() && gone:
		first = append(first, stop+". This grant has ended."+eachChange)
	case gone && c.State != approvalplan.GrantCheckEnded:
		first = append(first, "This grant has ended."+eachChange)
	case c.State.Stop():
		first = append(first, stop+" for this grant.")
	}
	if c.Instructions != "" {
		text := NeutralizeText(c.Instructions)
		if cut := chunkDisplay(text, quotedInstructionsBytes)[0]; cut != text {
			text = cut + " [cut]"
		}
		first = append(first, "The grant's standing instructions:", QuotePrefix+text)
	}
	if !gone && c.State != approvalplan.GrantCheckEnded {
		first = append(first, "The grant ends: "+stamp(c.GrantExpiresAt))
	}
	if c.State.Stop() {
		last += " " + stop + "."
		switch {
		case unseen:
			first = append(first, "Wrong stop? Approve this one, and tell the agent to write such a request without that part. Better instructions don't help here.")
		case gone:
			first = append(first, wrongStop)
		default:
			first = append(first, wrongStop+" It replaces this one.")
		}
	}
	return first, last
}

// verdict is what the AI's answer says about the request, in the signer's words.
func verdict(kind approvalplan.Kind, r approvalplan.AssistResult) []string {
	see := seePlaces(kind, r.Mismatches)
	out := []string{"Alignment: not assessed"}
	switch r.Alignment {
	case approvalplan.AlignmentAligned:
		out[0] = "The AI found no mismatch between reason and commands."
		if kind == approvalplan.KindStandingGrant {
			out[0] = "The AI found no mismatch between the reason and what this grant allows."
		}
	case approvalplan.AlignmentMismatch:
		out[0] = "Reason and commands DON'T MATCH" + see
	case approvalplan.AlignmentPartial:
		out[0] = "Reason and commands match only in part" + see
	case approvalplan.AlignmentUncertain:
		out[0] = "The AI can't tell whether reason and commands match."
	}
	switch r.Instructions {
	case approvalplan.InstructionsBroken:
		out = append(out, "The commands BREAK the standing instructions"+see)
	case approvalplan.InstructionsUncertain:
		out = append(out, "The AI can't tell whether the commands follow the standing instructions.")
	}
	if r.Hidden {
		out = append(out, "It did not see the hidden parts.")
	}
	if seriousConcern(r) && r.Alignment == approvalplan.AlignmentAligned { // Else the card would look harmless.
		out = append([]string{"Serious concern: see below."}, out...)
	}
	return out
}

// seriousConcern is one that stops a request in a check.
func seriousConcern(r approvalplan.AssistResult) bool {
	return r.Alignment != approvalplan.AlignmentNotAssessed && slices.ContainsFunc(r.Concerns, func(c approvalplan.Concern) bool {
		return c.Severity == approvalplan.SeverityHigh
	})
}

// seePlaces ends a line of the verdict: ": see commands 2, 3 and 5."
func seePlaces(kind approvalplan.Kind, mismatches []approvalplan.Mismatch) string {
	var numbers []int
	for _, m := range mismatches {
		if placeName(kind, m.Command) != "" {
			numbers = append(numbers, m.Command)
		}
	}
	slices.Sort(numbers)
	text := ""
	for i, n := range slices.Compact(numbers) {
		name := placeName(kind, n)
		switch {
		case i == 0:
			text = name
		case i == 1:
			text = strings.Replace(text, "command ", "commands ", 1) + " and " + strings.TrimPrefix(name, "command ")
		default:
			text = strings.Replace(text, " and ", ", ", 1) + " and " + strings.TrimPrefix(name, "command ")
		}
	}
	if text == "" {
		return "."
	}
	return ": see " + text + "."
}

// where is one text for each place that the AI names, in its order.
func where(kind approvalplan.Kind, r approvalplan.AssistResult) []string {
	var out []string
	for _, m := range r.Mismatches {
		at := lineNoPlace
		if name := placeName(kind, m.Command); name != "" {
			at = QuotePrefix + strings.ToUpper(name[:1]) + name[1:]
			if m.Quote != "" && kind != approvalplan.KindTransfer {
				at += ": " + NeutralizeText(m.Quote)
			}
		}
		out = append(out, at+"\n"+QuotePrefix+NeutralizeText(m.Why))
	}
	if len(out) == 0 && (r.Alignment == approvalplan.AlignmentMismatch || r.Alignment == approvalplan.AlignmentPartial ||
		r.Instructions == approvalplan.InstructionsBroken) {
		out = []string{lineNoPlace}
	}
	return out
}

// placeName is the card's name for command n, "" for the request as a whole.
func placeName(kind approvalplan.Kind, n int) string {
	switch {
	case n == 0 || kind == approvalplan.KindTransfer && n > 2:
		return ""
	case kind == approvalplan.KindTransfer:
		return [...]string{"sending side", "receiving side"}[n-1]
	}
	return fmt.Sprintf("command %d", n)
}

// instructionItems shows a grant's standing instructions whole.
func instructionItems(d Display) []Item {
	return []Item{{TextLabel: labelInstructions, Text: renderDisplay(d), Ref: "standing instructions"}, {
		Heading: "An AI checks each request under this grant against them before it is signed. It can only stop a request. Then you get a card for it.",
		Notes: []string{
			"It can be fooled. Approve only if you would accept every command of this scope without it.",
			fmt.Sprintf("The check ends the grant after %d stops. Reason, commands and instructions go to your AI provider, with known secrets hidden.", approvalplan.MaxGrantStops),
		},
	}}
}
