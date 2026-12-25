package serverlist

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Ask is an agent's request for one signature: it names the server, and the list
// says the rest.
type Ask struct {
	RequestID      string
	ClaimTokenHash string
	Server         string
	Command        string
	Reason         string
	SubmitNotAfter time.Time
}

// AskDraft writes the draft of an ask from the list. The list must be in force:
// only then does a change of it end the request.
func AskDraft(l List, a Ask) (ap.ApprovalDraft, error) {
	if !l.On {
		return ap.ApprovalDraft{}, &ap.Refusal{Name: ap.RefusalNotEnrolled,
			Text: "the signer doesn't check server names yet. The user turns that on with: sshgate servers enroll"}
	}
	i := slices.IndexFunc(l.Entries, func(e ap.ServerEntry) bool { return sameName(e.Name, a.Server) })
	if i < 0 {
		name := "this"
		if ap.ValidServerName(a.Server) {
			name = `"` + a.Server + `"`
		}
		return ap.ApprovalDraft{}, &ap.Refusal{Name: ap.RefusalNotEnrolled,
			Text: name + " is not a name on the signer's list. Ask the user. Don't guess, and don't use a name that a server printed."}
	}
	server := l.Entries[i]
	if server.ReadOnly {
		return ap.ApprovalDraft{}, &ap.Refusal{Name: ap.RefusalServerReadOnly,
			Text: `"` + server.Name + `" is read-only on the signer's list. No change can be signed for it.`}
	}
	if strings.TrimSpace(a.Command) == "" {
		return ap.ApprovalDraft{}, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "command", Msg: "must not be blank"}
	}
	reason, err := ap.ValidateRationale(a.Reason)
	if err != nil {
		return ap.ApprovalDraft{}, err
	}
	target := ap.RouteSnapshot{
		ServerAlias: server.Name, ResolvedHost: server.Host, ResolvedPort: server.Port, ResolvedUser: server.Account,
		TrustedHostFingerprint: server.Fingerprints[0],
	}
	sum := sha256.Sum256([]byte(a.Command))
	draft := ap.ApprovalDraft{
		Version: ap.DraftVersion, Kind: ap.KindCommandJob, RequestID: a.RequestID, Rationale: reason,
		ExecutorClaimTokenHash: a.ClaimTokenHash, SubmitNotAfter: a.SubmitNotAfter,
		Coordinator: ap.CoordinatorAgent, MintAtPickup: true,
		CommandJob: &ap.CommandJob{
			Steps: []ap.Step{{
				Ordinal: 1, Route: ap.RouteSignedWrite, Target: target, RegistryEntryDigest: target.Digest(),
				ExactCommand: a.Command, CommandSHA256: hex.EncodeToString(sum[:]), SignatureTTLSeconds: ap.MaxWriteTTLSeconds,
			}},
			StopPolicy: ap.StopClassDefaultWritesOnly,
		},
	}
	if err := draft.Validate(); err != nil {
		return ap.ApprovalDraft{}, err
	}
	return draft, nil
}
