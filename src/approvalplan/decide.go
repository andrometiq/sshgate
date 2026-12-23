package approvalplan

// Policy is what Decide needs: the quorum N, the two flags, and the two names
// whose approvals the self-approval flag governs: the requester and the
// operator who owns the requesting machine (empty: none). Build it with
// EffectivePolicy, never from a caller's values.
type Policy struct {
	RequiredApprovals int
	DenyVeto          bool
	AllowSelfApprove  bool
	Requester         string
	Owner             string
}

// VoteFlags are the only policy values a Vote's caller supplies: the
// server's configured deny-veto and self-approval flags (SA-4 Vote), and the
// requesting machine's owner, which the hosted signer reads at the vote
// because no record holds it.
type VoteFlags struct {
	DenyVeto         bool
	AllowSelfApprove bool
	Owner            string
}

// LocalVoteFlags is the local signer's fixed policy: veto on, self-approval
// off (E6), and no owner, as every caller is on this machine. With N = 1 every
// eligible vote decides.
var LocalVoteFlags = VoteFlags{DenyVeto: true}

// EffectivePolicy builds the vote policy inside the Vote's own commit (SA-4,
// r5.4): N is the record's frozen required_approvals and the requester is the
// record key's authenticated principal (the hosted client_id or the local
// local-uid). sub_principal never enters it.
func EffectivePolicy(rec R1, flags VoteFlags) Policy {
	return Policy{
		RequiredApprovals: rec.Header.RequiredApprovals,
		DenyVeto:          flags.DenyVeto,
		AllowSelfApprove:  flags.AllowSelfApprove,
		Requester:         rec.Header.Principal,
		Owner:             flags.Owner,
	}
}

// Decide folds the votes into a status: one vote per operator, first
// occurrence wins; under veto any deny denies (a veto wins a tie); otherwise N
// distinct eligible approvers approve. An approval by the requester or the
// owner is eligible only when self-approval is allowed. Their deny always
// counts: they know the machine best, and stopping it is safe. N ≤ 0 is
// treated as 1.
func Decide(p Policy, votes []Vote) ApprovalStatus {
	approvers, deny := tally(p, votes)
	if p.DenyVeto && deny {
		return ApprovalDenied
	}
	if len(approvers) >= max(p.RequiredApprovals, 1) {
		return ApprovalApproved
	}
	return ApprovalPending
}

// ApprovingOperators lists the distinct operators whose eligible vote is an
// approve, in first-vote order. Approval attribution uses the first quorum.
func ApprovingOperators(p Policy, votes []Vote) []string {
	approvers, _ := tally(p, votes)
	return approvers
}

// ownVote reports whether operator's approval would approve their own request.
func (p Policy) ownVote(operator string) bool {
	return operator != "" && (operator == p.Requester || operator == p.Owner)
}

func tally(p Policy, votes []Vote) (approvers []string, deny bool) {
	seen := make(map[string]bool, len(votes))
	for _, v := range votes {
		if seen[v.Operator] {
			continue
		}
		seen[v.Operator] = true
		switch v.Decision {
		case VoteApprove:
			if p.AllowSelfApprove || !p.ownVote(v.Operator) {
				approvers = append(approvers, v.Operator)
			}
		case VoteDeny:
			deny = true
		}
	}
	return approvers, deny
}

// VoteRoom is SA-3's room rule for a vote not yet in the set: a vote that
// decides or counts is always accepted; any other vote only while, after it,
// |votes| + need + own ≤ VoteCap(rec), where need is the approvals still
// missing under the effective policy and own the number of approvals that can
// stop counting when self-approval is turned off: the requester's, and the
// owner's when that is another name. So the set always has room for every vote
// that can still change the outcome, whatever the flags become.
func VoteRoom(rec R1, flags VoteFlags, v Vote) bool {
	p := EffectivePolicy(rec, flags)
	votes := rec.Header.Votes
	after := append(votes[:len(votes):len(votes)], v)
	before := len(ApprovingOperators(p, votes))
	if Decide(p, after) != ApprovalPending || len(ApprovingOperators(p, after)) > before {
		return true
	}
	need, own := max(p.RequiredApprovals, 1)-before, 1
	if p.Owner != "" && p.Owner != p.Requester {
		own = 2
	}
	return len(after)+need+own <= VoteCap(rec)
}
