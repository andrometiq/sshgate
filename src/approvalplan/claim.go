package approvalplan

import (
	"crypto/subtle"
	"slices"
	"strings"
	"time"
)

// MintSpec tells the minter what timestamp and per-leg TTLs to sign with
// (v0.4 SLC-1, SLC-5). For a pickup record, At is the first Claim's truncated
// wall reading and TTLs has one effective TTL per signed leg. For a legacy
// record, At is decided_at and TTLs are the plan's signed-leg TTLs.
type MintSpec struct {
	At   time.Time
	TTLs []int
}

// Claim is the only command that returns signature material (E25). Token is
// the coordinator's raw claim token; the record holds only its hash.
type Claim struct {
	Token    [32]byte
	PlanHash string
}

// Report is the one final execution report (E25, E38).
type Report struct {
	Token    [32]byte
	PlanHash string
	Body     FinalReport
}

func tokenMatches(h R1Header, token [32]byte, planHash string) bool {
	return holdsToken(h, token) && planHash == h.PlanHash
}

func holdsToken(h R1Header, token [32]byte) bool {
	return h.Kind.ExecutionApplicable() && h.ClaimTokenHash != "" &&
		subtle.ConstantTimeCompare([]byte(ClaimTokenHash(token)), []byte(h.ClaimTokenHash)) == 1
}

// decisionAudited reports whether the outbox has been flushed through the
// decision: the decision event is no longer waiting in it.
func decisionAudited(h R1Header) bool {
	return h.Decision != nil && !slices.ContainsFunc(h.Outbox, func(e OutboxEvent) bool { return e.Kind == EventDecision })
}

// claim authenticates first; an accepted final report survives expiry and erasure.
func (c *change) claim(cl Claim, in Inputs) Answer {
	h := &c.rec.Header
	if !tokenMatches(*h, cl.Token, cl.PlanHash) {
		ans := c.noise(EventInvalidClaim, "", "", "token_or_plan")
		ans.Code = CodeInvalidClaim
		return ans
	}
	m := h.Mint
	switch {
	case h.FinalReport != nil:
		return Answer{Claim: ClaimExecutionReported, Class: h.FinalReport.Class}
	case m != nil && m.State == MintError && m.Reason == MintReasonWindowClosed,
		m != nil && m.State == MintSignatures && !bytesHeld(c.rec):
		return Answer{Claim: ClaimExpired}
	case h.Decision == nil || !decisionAudited(*h):
		return Answer{Claim: ClaimNotReady}
	case h.Decision.Status != ApprovalApproved:
		return Answer{Claim: ClaimStatus(h.Decision.Status)}
	case m != nil && m.State == MintError:
		return Answer{Claim: ClaimMaterializationError, Reason: m.Reason}
	case m != nil:
		return c.repeatClaim()
	}
	return c.firstClaim(in)
}

func (c *change) repeatClaim() Answer {
	h := &c.rec.Header
	stamp := h.Decision.DecidedAt
	if h.PickupSeconds > 0 && h.Mint != nil && h.Mint.At != nil {
		stamp = *h.Mint.At
	}
	if stamp.After(c.now.Wall.Add(ReleaseSkew)) {
		c.erase()
		return Answer{Claim: ClaimExpired}
	}
	h.ClaimCount++
	c.changed = true
	return c.signaturesAnswer()
}

func (c *change) mintSpec() *MintSpec {
	h := c.rec.Header
	p := c.rec.Payload.Plan
	capSec := h.Decision.ValidityCapSeconds
	at := h.Decision.DecidedAt
	if h.PickupSeconds > 0 {
		at = c.now.Wall.Truncate(time.Second)
	}
	var ttls []int
	switch {
	case p.CommandJob != nil:
		for _, s := range p.CommandJob.Steps {
			if s.Route.Signed() {
				ttls = append(ttls, EffectiveTTL(s.SignatureTTLSeconds, capSec))
			}
		}
	case p.Transfer != nil:
		t := EffectiveTTL(p.Transfer.SignatureTTLSeconds, capSec)
		ttls = []int{t, t}
	}
	return &MintSpec{At: at, TTLs: ttls}
}

func (c *change) firstClaim(in Inputs) Answer {
	h := &c.rec.Header
	p := c.rec.Payload
	if p == nil {
		return Answer{Claim: ClaimExpired}
	}
	if err := p.Plan.Validate(); err != nil {
		return Answer{Code: CodeRecordCorrupt, Reason: "stored plan fails E71 or its schema; nothing is minted"}
	}
	if h.Decision.DecidedAt.After(c.now.Wall.Add(ReleaseSkew)) {
		return c.mintError(MintReasonClockSkew)
	}
	if grantDecided(*h) {
		g := in.Grant
		if g == nil {
			return Answer{MintRequired: true, MintSpec: c.mintSpec()}
		}
		id := strings.TrimPrefix(h.Decision.DecidedBy, GrantDecidedPrefix)
		if !c.grantStands(g, id) {
			return c.mintError(MintReasonGrantNotLive)
		}
		// The second lock: no signature under instructions without a clear check.
		if g.Record.Payload.Plan.StandingGrant.Instructions != "" && (h.GrantCheck == nil || *h.GrantCheck != clearedBy(id)) {
			return c.mintError(MintReasonGrantNotLive)
		}
	}
	if t := p.Plan.Transfer; t != nil {
		if in.XferDigests == nil {
			return Answer{MintRequired: true, MintSpec: c.mintSpec()}
		}
		if in.XferDigests.Source != t.Source.KeyEntryDigest || in.XferDigests.Destination != t.Destination.KeyEntryDigest {
			return c.mintError(MintReasonStaleTransferKey)
		}
	}
	switch {
	case in.MintFailed:
		return c.mintError(MintReasonSigningFailed)
	case in.Minted == nil:
		return Answer{MintRequired: true, MintSpec: c.mintSpec()}
	case len(in.Minted) != len(signedLegs(p.Plan)):
		return Answer{Code: CodeInvalidRequest, Reason: "minted: one signature per signed leg is required"}
	}
	want := c.mintSpec()
	var mintedAt *time.Time
	if h.PickupSeconds > 0 {
		if in.MintSpec == nil {
			return Answer{Code: CodeInvalidRequest, Reason: "mint_spec: required for a pickup record"}
		}
		if in.MintSpec.At.IsZero() {
			return Answer{Code: CodeInvalidRequest, Reason: "mint_spec: at is required"}
		}
		if !slices.Equal(in.MintSpec.TTLs, want.TTLs) {
			return Answer{Code: CodeInvalidRequest, Reason: "mint_spec: TTLs do not match the record's effective TTLs"}
		}
		specAt := in.MintSpec.At.UTC().Truncate(time.Second)
		claimEnd, ok := ClaimEnd(c.rec)
		minAt := c.now.Wall.Truncate(time.Second).Add(-MaxPreMintLag)
		maxAt := c.now.Wall.Add(ReleaseSkew)
		if !ok || specAt.Before(minAt) || specAt.After(maxAt) || !specAt.Before(claimEnd) {
			return Answer{MintRequired: true, MintStale: true, MintSpec: want}
		}
		at := specAt
		mintedAt = &at
	} else if in.MintSpec != nil {
		if !in.MintSpec.At.IsZero() && in.MintSpec.At.Unix() != h.Decision.DecidedAt.Unix() {
			return Answer{Code: CodeInvalidRequest, Reason: "mint_spec: at must equal decided_at for a legacy record"}
		}
		if len(in.MintSpec.TTLs) > 0 && !slices.Equal(in.MintSpec.TTLs, want.TTLs) {
			return Answer{Code: CodeInvalidRequest, Reason: "mint_spec: TTLs do not match the plan TTLs"}
		}
	}
	p.Signatures = slices.Clone(in.Minted)
	h.Mint = &MintSlot{State: MintSignatures, Digest: SignatureSetDigest(p.Signatures), At: mintedAt}
	h.ClaimCount = 1
	c.emit(OutboxEvent{Kind: EventMint, Detail: MintSignatures})
	return c.signaturesAnswer()
}

func (c *change) mintError(reason string) Answer {
	c.rec.Header.Mint = &MintSlot{State: MintError, Reason: reason}
	c.emit(OutboxEvent{Kind: EventMint, Detail: reason})
	return Answer{Claim: ClaimMaterializationError, Reason: reason}
}

func (c *change) signaturesAnswer() Answer {
	h := c.rec.Header
	ans := Answer{
		Claim:       ClaimSignatures,
		Signatures:  slices.Clone(c.rec.Payload.Signatures),
		DecidedAt:   h.Decision.DecidedAt,
		ValidityCap: h.Decision.ValidityCapSeconds,
		Windows:     StepWindows(c.rec),
	}
	if h.PickupSeconds > 0 && h.Mint != nil && h.Mint.At != nil {
		ans.SignedAt = *h.Mint.At
	}
	return ans
}

// SignatureSetDigest is the mint slot's digest of a minted set:
// SHA-256("sshgate-v2-signature-set-v1\0" ‖ canonical(set)).
func SignatureSetDigest(set []string) string {
	return hashHex("sshgate-v2-signature-set-v1\x00", mustCanonical(set))
}

// ReportDigest is a final report's body digest: SHA-256(
// "sshgate-approval-report-v1\0" ‖ canonical(report without body_digest)).
// An exact duplicate report has the same digest.
func ReportDigest(r FinalReport) string {
	r.BodyDigest = ""
	b, err := Canonical(r)
	if err != nil {
		return ""
	}
	return hashHex("sshgate-approval-report-v1\x00", b)
}

// report is the report-acceptance rule (SA-4 Report): accepted whenever the
// header exists, shed or past the horizon, when the token and plan_hash
// match, the coordinator reports at all, the decision is approved, the final
// slot is empty, the steps are one per ordinal in E29's shape, the class,
// executed_ordinals and partial equal the values derived from them, and an
// executed mask has a claim behind it. An exact duplicate is acked; anything
// else is invalid_report.
func (c *change) report(r Report) Answer {
	h := &c.rec.Header
	reject := func(reason string) Answer {
		ans := c.noise(EventInvalidReport, "", "", reason)
		ans.Code = CodeInvalidReport
		return ans
	}
	if !tokenMatches(*h, r.Token, r.PlanHash) {
		return reject("token_or_plan")
	}
	if !h.Coordinator.reports() {
		return reject("coordinator")
	}
	if h.Decision == nil || h.Decision.Status != ApprovalApproved {
		return reject("not_approved")
	}
	body := r.Body
	body.BodyDigest = ReportDigest(body)
	if h.FinalReport != nil {
		if h.FinalReport.BodyDigest == body.BodyDigest {
			return Answer{}
		}
		return reject("already_reported")
	}
	if body.validate(h.StepCount) != nil {
		return reject("malformed")
	}
	if len(body.ExecutedOrdinals) > 0 && h.ClaimCount == 0 {
		return reject("executed_without_claim")
	}
	h.FinalReport = &body
	c.emit(OutboxEvent{Kind: EventFinalReport, Detail: string(body.Class)})
	if bytesHeld(c.rec) {
		c.erase()
	}
	return Answer{}
}
