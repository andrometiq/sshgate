package signerkit

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Report is what --rotate-key prints: both full public keys, which of them
// signs after a restart, and what the operator has to know next. restart is the
// command that restarts this signer.
func (r KeyFilesResult) Report(action RotateKeyAction, restart string) string {
	var text strings.Builder
	line := func(format string, values ...any) { fmt.Fprintf(&text, format+"\n", values...) }
	isSwitch := action == RotateKeyUseNext || action == RotateKeyUseOld
	if r.AlreadyDone && isSwitch {
		line("Already switched.")
	} else if r.AlreadyDone {
		line("Nothing to destroy.")
	}
	line("Signs after a restart: %s", base64.StdEncoding.EncodeToString(r.Active))
	switch {
	case r.Other == nil:
		line("Other key:             none")
	case r.OtherPrivate:
		line("Other key:             %s (in slot %s)", base64.StdEncoding.EncodeToString(r.Other), r.OtherSlot)
	default:
		line("Other key:             %s (in slot %s, public half only: it can't sign)", base64.StdEncoding.EncodeToString(r.Other), r.OtherSlot)
	}
	if action == RotateKeyNew {
		line("Compare these with the approval card.")
	}
	if isSwitch {
		line("The running signer keeps its key until you restart it: %s", restart)
		line("The restart ends live standing grants.")
	}
	switch action {
	case RotateKeyUseNext:
		line("Back up the signer's key directory now. prune makes servers accept only the new key, and a backup from before the rotation does not hold it.")
	case RotateKeyUseOld:
		line(`Servers that accept only the other key refuse writes after the restart: run "sshgate keyset init" then.`)
	}
	return text.String()
}
