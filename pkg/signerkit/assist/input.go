// Package assist produces advisory assessments of provider-safe approval copies.
// It never signs or changes a plan. Callers must skip assessment if redaction fails.
package assist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// Unavailable reasons. The engines commit these exact strings; ReasonDeadline
// is Clock's (E68) and ReasonRedaction is E15's.
const (
	ReasonBusy      = "assist busy"
	ReasonDeadline  = approvalplan.AssistDeadlineReason
	ReasonRedaction = "redaction unavailable"
	ReasonFailed    = "assist failed"
	ReasonCanceled  = "assist canceled"
	// ReasonUnusable: an answer came, but not in a usable form. The request's own
	// text can cause that, so a check counts it as a stop.
	ReasonUnusable = approvalplan.AssistUnusableReason
	// ReasonEnrollment: a person compares host keys with a console, and an
	// assessment next to them would only distract. Nothing goes to a provider.
	ReasonEnrollment = "not used for enrollment"
	// ReasonGrant: a grant without instructions approved the request at once, and
	// nobody would read an assessment.
	ReasonGrant = "not used under a grant"
)

type redactionError string

func (e redactionError) Error() string { return ReasonRedaction }

// The errors of RedactForProvider and RedactForCheck read as E15's ReasonRedaction.
var (
	ErrNoPolicy     error = redactionError("no policy")
	ErrRedactFailed error = redactionError("failed")
)

// Input contains only provider-safe text. Build it with RedactForProvider or
// RedactForCheck: they are the K7 boundary, and the only way to mark a legacy
// request or a hidden part.
type Input struct {
	PlanHash string            `json:"plan_hash"`
	Kind     approvalplan.Kind `json:"kind"`
	Reason   string            `json:"reason"`
	// Commands run if the request is approved: command_job steps or the
	// signer-built transfer legs. Effects are one per entry (K5).
	Commands []string `json:"commands"`
	// Grant is set for standing_grant only. Its commands do not run now.
	Grant *Grant `json:"grant,omitempty"`
	// Instructions are a grant's standing instructions: the ones that this
	// standing_grant asks for, or on a command_job those of the grant that covers
	// it. The latter makes the input a check.
	Instructions string `json:"standing_instructions,omitempty"`
	// legacy marks a synthesized v1 request, whose alignment Run forces to
	// not_assessed (E36). It is not provider input.
	legacy bool
	// hidden marks a part that the provider does not see as it is.
	hidden bool
}

// check reports whether the answer decides if a grant may approve the request.
func (in Input) check() bool {
	return in.Kind == approvalplan.KindCommandJob && in.Instructions != ""
}

// Grant is what a standing grant would allow later without another approval.
type Grant struct {
	Scope           approvalplan.GrantScope `json:"scope"`
	DurationSeconds int                     `json:"duration_seconds"`
	AllowedCommands []string                `json:"allowed_commands,omitempty"`
}

const inputDigestDomain = "sshgate-assist-input-v1\x00"

// message is the provider's user message. It has no HTML escaping, so the model
// reads "&&" and ">" as they stand in the command.
func (in Input) message() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(in)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// Digest is SHA-256("sshgate-assist-input-v1\0" ‖ message), where message is
// exactly the provider's user message. It is the result's InputDigest (K5).
func (in Input) Digest() string {
	body, err := in.message()
	if err != nil {
		panic("assist: input encoding: " + err.Error())
	}
	h := sha256.New()
	h.Write([]byte(inputDigestDomain))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func (in Input) clone() Input {
	in.Commands = slices.Clone(in.Commands)
	if in.Grant != nil {
		grant := *in.Grant
		grant.AllowedCommands = slices.Clone(grant.AllowedCommands)
		in.Grant = &grant
	}
	return in
}

// RedactForProvider builds the input for the advice on a card. It fails closed,
// including on a broken rule or redactor panic.
func RedactForProvider(plan approvalplan.ApprovalPlanV1, salt [32]byte, rules []redact.Rule) (Input, error) {
	instructions := ""
	if plan.StandingGrant != nil {
		instructions = plan.StandingGrant.Instructions
	}
	return redactInput(plan, instructions, salt, rules)
}

// RedactForCheck builds the input for the check of a request that a grant covers.
// The instructions come from that grant's stored record, never from the request.
// It fails closed like RedactForProvider.
func RedactForCheck(plan approvalplan.ApprovalPlanV1, instructions string, salt [32]byte, rules []redact.Rule) (Input, error) {
	if plan.Kind != approvalplan.KindCommandJob || plan.CommandJob == nil || instructions == "" {
		return Input{}, ErrRedactFailed
	}
	in, err := redactInput(plan, instructions, salt, rules)
	if err != nil {
		return Input{}, err
	}
	in.hidden = in.hidden || hasInvisible(plan.Rationale)
	for _, step := range plan.CommandJob.Steps {
		in.hidden = in.hidden || hasInvisible(step.ExactCommand)
	}
	return in, nil
}

// invisible reports a character that a person does not see, but a model may read:
// controls, format characters, the tag block, and the other characters without a
// glyph. U+FE0F only gives an emoji its color.
func invisible(r rune) bool {
	return r != 0xFE0F && unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

func hasInvisible(text string) bool {
	return !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool {
		return r != '\t' && r != '\n' && invisible(r)
	})
}

func redactInput(plan approvalplan.ApprovalPlanV1, instructions string, salt [32]byte, rules []redact.Rule) (in Input, err error) {
	defer func() {
		if recover() != nil {
			in, err = Input{}, ErrRedactFailed
		}
	}()
	if len(rules) == 0 {
		return Input{}, ErrNoPolicy
	}
	if redact.Validate(rules) != nil {
		return Input{}, ErrRedactFailed
	}
	in, err = planInput(plan)
	if err != nil {
		return Input{}, err
	}
	in.PlanHash, err = approvalplan.PlanHash(plan)
	if err != nil {
		return Input{}, ErrRedactFailed
	}
	clean := func(text string, check spanCheck) (out string) {
		if err == nil {
			var hidden bool
			out, hidden, err = providerText(text, salt, rules, check)
			in.hidden = in.hidden || hidden
		}
		return out
	}
	in.Reason, in.Instructions = clean(plan.Rationale, nil), clean(instructions, nil)
	// As on the card: a command that could hide code gets no advice.
	check := redact.ProviderSpans
	if plan.Kind == approvalplan.KindTransfer {
		check = nil // the signer wrote these lines itself, and no shell reads them
	}
	for i, command := range in.Commands {
		check := check
		if _, keyset := approvalplan.ParseKeysetChange(command); keyset {
			check = nil // the card shows it whole, and the filter takes its public keys for secrets
		}
		in.Commands[i] = clean(command, check)
	}
	if in.Grant != nil {
		for i, command := range in.Grant.AllowedCommands {
			in.Grant.AllowedCommands[i] = clean(command, redact.ProviderSpans)
		}
	}
	if err != nil {
		return Input{}, err
	}
	return in, nil
}

// planInput copies the plan's provider-visible fields, still unredacted.
func planInput(plan approvalplan.ApprovalPlanV1) (Input, error) {
	in := Input{Kind: plan.Kind, Commands: []string{}}
	switch plan.RationaleOrigin {
	case approvalplan.OriginSynthesizedLegacyV1:
		if plan.Rationale != approvalplan.LegacyRationaleText {
			return Input{}, ErrRedactFailed
		}
		in.legacy = true
	case approvalplan.OriginAgent, approvalplan.OriginTrustedHumanCLI:
	default:
		return Input{}, ErrRedactFailed
	}
	switch {
	case plan.Kind == approvalplan.KindCommandJob && plan.CommandJob != nil:
		for _, step := range plan.CommandJob.Steps {
			in.Commands = append(in.Commands, step.ExactCommand)
		}
	case plan.Kind == approvalplan.KindStandingGrant && plan.StandingGrant != nil:
		grant := plan.StandingGrant
		in.Grant = &Grant{Scope: grant.Scope, DurationSeconds: grant.DurationSeconds, AllowedCommands: slices.Clone(grant.Commands)}
	case plan.Kind == approvalplan.KindTransfer && plan.Transfer != nil:
		in.Commands = append(in.Commands, plan.Transfer.SendCommand, plan.Transfer.RecvCommand)
	case plan.Kind == approvalplan.KindRegisterTransferKey && plan.RegisterTransferKey != nil:
	default:
		return Input{}, ErrRedactFailed
	}
	return in, nil
}

// spanCheck is redact.ProviderSpans, or nil for text that no shell reads.
type spanCheck func(string, []redact.Span) ([]redact.Span, error)

// literalText neutralizes forged redaction markers and hidden-span glyphs in
// unmatched text, so only HiddenMarker output carries them (E65's \u{XXXX}).
var literalText = strings.NewReplacer(
	redact.MarkerPrefix, redact.NeutralizedMarkerPrefix,
	approvalplan.GlyphHiddenOpen, `\u{27E6}`,
	approvalplan.GlyphHiddenClose, `\u{27E7}`,
)

// providerText also reports whether it hid a part of text.
func providerText(text string, salt [32]byte, rules []redact.Rule, check spanCheck) (string, bool, error) {
	result, ok := redact.RedactSpans(text, salt, rules)
	if !ok {
		return "", false, ErrRedactFailed
	}
	spans := result.Spans
	if check != nil {
		var err error
		if spans, err = check(text, spans); err != nil {
			return "", false, ErrRedactFailed
		}
	}
	var out strings.Builder
	start := 0
	for _, span := range spans {
		out.WriteString(literalText.Replace(text[start:span.Start]))
		out.WriteString(approvalplan.HiddenMarker(span.End-span.Start, span.RuleIDs))
		start = span.End
	}
	out.WriteString(literalText.Replace(text[start:]))
	return out.String(), len(spans) > 0, nil
}
