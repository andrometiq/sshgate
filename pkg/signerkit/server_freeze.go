package signerkit

import (
	"errors"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// FreezeServers adds to in what the signer's server list says about a valid
// draft: the card of an enrollment, or the check of any other request. Both
// signers' freezers use it, so that they refuse and show the same. keys is nil
// for a signer that keeps no transfer keys.
func FreezeServers(d ap.ApprovalDraft, v lifecycle.ServerView, keys serverlist.Keys, in *ap.FreezeInputs) error {
	if d.EnrollServers != nil {
		card, _, err := serverlist.Enroll(v.List, *d.EnrollServers, keys, v.Recent, v.Open)
		if err != nil {
			return err
		}
		in.EnrollServers = &card
		return nil
	}
	check, err := serverlist.Lookup(v.List, serverlist.Targets(d.CommandJob, d.StandingGrant, d.Transfer, d.MintAtPickup))
	if err != nil {
		return err
	}
	in.ServerCheck = check
	return nil
}

// AnswerServerLookup is the answer to server_lookup_v2, one state per server
// asked for. It names no other server and no number of servers.
func AnswerServerLookup(l serverlist.List, keys serverlist.Keys, servers []aw.ServerQuery) aw.ServerLookup {
	answer := aw.ServerLookup{Checks: l.On, TransferKeys: keys != nil, Servers: make([]aw.ServerState, len(servers))}
	for i, q := range servers {
		s := &answer.Servers[i]
		s.Listed, s.ListedAs, s.NameTaken, s.Differs, s.Details = serverlist.Answer(l, keys, ap.ServerEntry(q))
	}
	return answer
}

// CheckHostedDraft refuses what the hosted signer doesn't take: it signs only
// command jobs without a reveal, and it enrolls servers.
func CheckHostedDraft(d ap.ApprovalDraft) error {
	if d.Kind == ap.KindEnrollServers {
		return nil
	}
	if d.Kind != ap.KindCommandJob {
		return &ap.CodeError{Code: ap.CodeInvalidRequest}
	}
	for _, step := range d.CommandJob.Steps {
		if step.Route == ap.RouteSignedReveal {
			return &ap.CodeError{Code: ap.CodeInvalidRequest}
		}
	}
	return nil
}

// RefusalMessage is the text that leaves the signer with code. Only an
// *ap.Refusal has one of its own: any other error can hold internal details or
// text of the requester.
func RefusalMessage(code ap.Code, err error) string {
	var refusal *ap.Refusal
	if errors.As(err, &refusal) {
		return refusal.Error()
	}
	return string(code)
}

// keys looks up transfer keys for the server list. It is nil without a
// registry.
func (r *XferRegistry) keys() serverlist.Keys {
	if r == nil {
		return nil
	}
	return func(fingerprint string) (serverlist.XferKeys, bool) {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return r.keysLocked(fingerprint)
	}
}

func (r *XferRegistry) keysLocked(fingerprint string) (serverlist.XferKeys, bool) {
	e, ok := r.servers[fingerprint]
	return serverlist.XferKeys{Label: e.label, BoxPub: e.boxPub, IDPub: e.idPub}, ok
}
