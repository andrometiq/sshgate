package approvalreview

import "github.com/karthikeyan5/sshgate/src/approvalplan"

// refuseHidden refuses an agent's request if its card would hide any byte. The
// rules hide whole values, so APP_TOKEN="$(...)" would run something that the
// person didn't see, and for these requests the card is the only control.
func refuseHidden(snap ReviewSnapshot) error {
	hidden := snap.Reason.HiddenBytes
	for _, step := range snap.Steps {
		hidden += step.Command.HiddenBytes
	}
	if hidden == 0 {
		return nil
	}
	return &approvalplan.Refusal{
		Name: approvalplan.RefusalRequestSecret,
		Text: "this looks like it contains a secret. Put it into a file on the server and use that.",
	}
}
