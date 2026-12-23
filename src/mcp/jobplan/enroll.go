package jobplan

import ap "github.com/karthikeyan5/sshgate/src/approvalplan"

// enrollValiditySeconds gives a person the time to open the console of every
// server on the card and compare its host keys.
const enrollValiditySeconds = 3600

// BuildEnrollServers builds the approval that puts servers on the signer's
// list. Nothing runs after it, so it has no claim token and no coordinator, and
// its reason is fixed: a reason of the caller's would be untrusted text on the
// card that decides which servers are trusted.
func BuildEnrollServers(options DraftOptions, servers []ap.EnrollServer, turnOn bool) (ap.ApprovalDraft, error) {
	validity := enrollValiditySeconds
	options.Reason, options.RequestedValiditySeconds = ap.EnrollRationaleText, &validity
	options.ClaimTokenHash, options.Coordinator = "", ""
	draft := newDraft(options, ap.KindEnrollServers)
	draft.EnrollServers = &ap.EnrollServers{Servers: servers, TurnOn: turnOn}
	return validateDraft(draft)
}
