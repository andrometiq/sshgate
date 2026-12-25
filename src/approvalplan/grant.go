package approvalplan

import (
	"slices"
	"strings"
	"time"
)

// GrantLive is the record half of SA-6.4's liveness: an approved grant
// decided in the current epoch, not revoked, newest for its (principal,
// alias) by the caller's newest-grant mark, and before its wall end. The
// caller also requires projection membership, whose held pair (AcquireGrant)
// ends it at the first finding on either clock and never re-adds it.
func GrantLive(rec R1, now Now, epoch string, newestForAlias bool) bool {
	h := rec.Header
	d := h.Decision
	return h.Kind == KindStandingGrant && d != nil && d.Status == ApprovalApproved && d.Epoch == epoch &&
		h.RevokedAt == nil && newestForAlias && now.norm().Wall.Before(GrantExpiresAt(h))
}

// AcquireGrant is the grant's held deadline, acquired when the commit that
// approved it in this epoch is confirmed (SA-1 rule 3.4, v0.4 SLC-5).
func AcquireGrant(rec R1, now Now) Held {
	return Acquire(now.norm(), GrantExpiresAt(rec.Header), time.Duration(effectiveGrantDurationSeconds(rec.Header))*time.Second)
}

// GrantCovers reports whether grant covers every signed step of rec, a
// command_job of the grant's own principal (E9, E24). The byte refusal is
// outermost: an SSHGATE_ command, a reveal or an admin step is never covered.
// Every signed step must have the grant's registry entry, so an edit of its
// account, address or port ends the coverage. A grant that names an account
// covers only that account, and only a pickup record: any other yields a v1
// signature, which is valid for every account of the server.
// Coverage needs the grant's payload; a shed grant covers nothing. An agent's
// request is never covered: each signature that an agent gets has its own tap.
func GrantCovers(grant, rec R1) bool {
	g, h := grant.Header, rec.Header
	if g.Kind != KindStandingGrant || grant.Payload == nil || grant.Payload.Plan.StandingGrant == nil ||
		h.Kind != KindCommandJob || rec.Payload == nil || rec.Payload.Plan.CommandJob == nil ||
		rec.Payload.Plan.Coordinator == CoordinatorAgent ||
		g.Principal != h.Principal || g.SubPrincipal != h.SubPrincipal {
		return false
	}
	scope := grant.Payload.Plan.StandingGrant
	for _, s := range rec.Payload.Plan.CommandJob.Steps {
		if strings.HasPrefix(s.ExactCommand, AdminVerbPrefix) || s.Route == RouteSignedReveal || s.Route == RouteSignedAdmin {
			return false
		}
		if !s.Route.Signed() {
			continue
		}
		if s.Target.ServerAlias != g.GrantAlias || s.Target.TrustedHostFingerprint != g.GrantHostFP {
			return false
		}
		if s.RegistryEntryDigest != scope.RegistryEntryDigest {
			return false
		}
		if scope.ResolvedUser != "" && (s.Target.ResolvedUser != scope.ResolvedUser || !rec.Payload.Plan.MintAtPickup) {
			return false
		}
		if scope.Scope != GrantScopeAll && !slices.Contains(scope.Commands, s.ExactCommand) {
			return false
		}
	}
	return true
}
