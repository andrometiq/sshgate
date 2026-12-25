package approvalreview

import (
	"errors"
	"fmt"
	"slices"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// refuseHidden refuses an agent's request if its card would hide any byte. The
// rules hide whole values, so APP_TOKEN="$(...)" would run something that the
// person didn't see, and for these requests the card is the only control. A grant
// with standing instructions may hide nothing in them or in its commands: the AI
// would not see it either. The text of ErrHiddenCode names ways to hide a value,
// so it gives way to this one; any other err stays.
func refuseHidden(snap ReviewSnapshot, err error) error {
	shown := []Display{snap.Reason}
	text := "this looks like it contains a secret. Put it into a file on the server and use that."
	if g := snap.Grant; g != nil && g.Instructions != nil {
		shown = append([]Display{*g.Instructions}, g.Commands...)
		text = "the AI that checks this grant could not see a part of its instructions or of a listed command, because that looks like a secret. " +
			"Put a secret into a file on the server and use that. If it is none, write the command another way. Keep the instructions."
	}
	for _, step := range snap.Steps {
		shown = append(shown, step.Command)
	}
	if !errors.Is(err, redact.ErrHiddenCode) && (err != nil || !slices.ContainsFunc(shown, hides)) {
		return err
	}
	return &approvalplan.Refusal{
		Name: approvalplan.RefusalRequestSecret,
		Text: text,
	}
}

func hides(d Display) bool { return d.HiddenBytes > 0 }

// AskPickup says how an agent's request gets signed, "" for any other request.
func AskPickup(h approvalplan.R1Header) string {
	if h.Coordinator != approvalplan.CoordinatorAgent {
		return ""
	}
	validityCap := 0
	if h.Decision != nil {
		validityCap = h.Decision.ValidityCapSeconds
	}
	return fmt.Sprintf("Asked by an agent that sends the command itself.\n"+
		"It is signed only when the agent picks it up, within %d min of your approval, and then runs once, within %d s.",
		h.PickupSeconds/60, approvalplan.EffectiveTTL(h.StepTTLs[0], validityCap))
}

// AskOutcome says what became of an agent's request. It is "" for any other
// request, and where the words for those fit.
func AskOutcome(rec approvalplan.R1, now approvalplan.Now) string {
	h := rec.Header
	if h.Coordinator != approvalplan.CoordinatorAgent {
		return ""
	}
	switch approvalplan.AskStateOf(rec, now).State {
	case approvalplan.AskApproved:
		return fmt.Sprintf("Approved. It will be signed when the agent picks it up (within %d min).", h.PickupSeconds/60)
	case approvalplan.AskPickedUp:
		return "Signed and picked up at " + h.Mint.At.UTC().Format("15:04:05") +
			" UTC. SSHGate doesn't hear whether it ran; the server's audit log does."
	case approvalplan.AskLapsed:
		return "Approved, but the agent didn't pick it up in time. Nothing was signed."
	case approvalplan.AskCanceled:
		if h.Decision.TerminalReason == approvalplan.CanceledByAgent {
			return "Canceled by the agent that asked."
		}
	}
	return ""
}
