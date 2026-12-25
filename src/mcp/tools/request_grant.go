package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// RequestGrantInput is the JSON input to sshgate.request_grant. It asks
// the signer to mint a STANDING GRANT on alias: ONE human Telegram
// approval of a distinct "STANDING GRANT" message lets the signer
// auto-sign matching writes for the window WITHOUT further taps. The
// agent can only REQUEST — it can never create a grant itself; only the
// human approving the scary message does.
type RequestGrantInput struct {
	Alias string `json:"alias" jsonschema:"registered server alias the grant applies to (run sshgate.list_servers)"`
	// Scope is "all" or "commands". "all" auto-signs ANY write on the alias
	// for the window — use it ONLY for a throwaway / dedicated target, never
	// a server that also holds anything you care about. "commands"
	// auto-signs ONLY the exact command strings in Commands (no patterns,
	// no argument tolerance) — prefer this for any server that matters.
	Scope string `json:"scope" jsonschema:"grant scope: \"all\" (auto-sign EVERY write on the alias — throwaway/dedicated targets only) or \"commands\" (auto-sign ONLY the exact strings in commands)"`
	// Commands is the exact command set for scope="commands"; required and
	// non-empty for that scope, and must be empty for scope="all".
	Commands []string `json:"commands,omitempty" jsonschema:"for scope=commands: the EXACT command strings that may auto-sign (exact-string match, no patterns). Required for scope=commands; omit for scope=all."`
	// DurationHours is the grant window in hours, 1..24 (24h hard ceiling).
	DurationHours int `json:"duration_hours" jsonschema:"grant lifetime in hours, 1 to 24 (24h hard ceiling). The grant dies on signer restart regardless."`
	// Instructions bind the grant: before a write under it is signed, an AI at the
	// signer checks it against them. It can only stop a write, which then goes to a
	// person. Blank text is refused, so that a grant never loses them silently.
	Instructions string `json:"instructions,omitempty" jsonschema:"Standing instructions: what the writes under this grant may and may not do. One line, at most 1000 bytes, no secrets. Give them with every grant, in the user's own words if there are any. The user approves them with the grant. Before each write under it is signed, an AI checks it against them; it can only stop a write, which then goes to the user as a normal approval request."`
	// Reason is the request-level intent the approval needs (E12).
	Reason string `json:"reason,omitempty" jsonschema:"Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."`
}

// RequestGrantOutput is the structured result. On approval GrantID +
// ExpiryUnix are set. A refusal, denial or timeout is a tool error that
// still carries the request it made and its Denial.
type RequestGrantOutput struct {
	Alias          string   `json:"alias"`
	Scope          string   `json:"scope"`
	Commands       []string `json:"commands,omitempty"`
	Instructions   string   `json:"instructions,omitempty"`
	GrantID        string   `json:"grant_id"`
	ExpiryUnix     int64    `json:"expiry_unix"`
	RequestID      string   `json:"request_id,omitempty" jsonschema:"the approval request this grant went through"`
	ApprovalStatus string   `json:"approval_status,omitempty" jsonschema:"the approval decision: pending, approved, denied, canceled, expired or error"`
	Denial         *Denial  `json:"denial,omitempty"`
}

// RequestGrant validates the request locally, then submits a v2
// standing_grant (spec A13b c6, E24) bound to the alias's trusted host
// fingerprint and registry entry, and waits for a human's decision inside
// the synchronous budget. The agent cannot self-grant: the grant exists only
// once a human approves it, and the signer holds it. A grant has no claim:
// it is live from its approval. Validation (reason, scope, command set,
// 1..24h duration) runs BEFORE any signer call.
func (r *Runner) RequestGrant(ctx context.Context, in RequestGrantInput) (RequestGrantOutput, error) {
	if r.Servers == nil {
		return RequestGrantOutput{}, errors.New("tools: Servers is nil")
	}
	if in.Alias == "" {
		return RequestGrantOutput{}, errors.New("tools: alias is empty")
	}
	entry, ok := r.Servers.Get(in.Alias)
	if !ok {
		return RequestGrantOutput{}, fmt.Errorf("tools: unknown server alias %q (check sshgate.list_servers)", in.Alias)
	}
	instructions := strings.TrimSpace(in.Instructions)
	out := RequestGrantOutput{Alias: in.Alias, Scope: in.Scope, Commands: in.Commands, Instructions: instructions}

	switch in.Scope {
	case "all":
		if len(in.Commands) != 0 {
			return out, errors.New("tools: scope \"all\" must not carry a commands list (it auto-signs every write); use scope \"commands\" to restrict")
		}
	case "commands":
		if len(in.Commands) == 0 {
			return out, errors.New("tools: scope \"commands\" requires a non-empty commands list (the exact strings allowed to auto-sign)")
		}
		for i, c := range in.Commands {
			if c == "" {
				return out, fmt.Errorf("tools: commands[%d] is empty", i)
			}
		}
	default:
		return out, fmt.Errorf("tools: invalid scope %q (must be \"all\" or \"commands\")", in.Scope)
	}
	if in.DurationHours < 1 || in.DurationHours > 24 {
		return out, fmt.Errorf("tools: duration_hours %d out of range (must be 1..24; the signer caps grants at 24h)", in.DurationHours)
	}
	if instructions == "" && in.Instructions != "" {
		return out, errors.New("tools: instructions are blank; write what the writes under this grant may and may not do")
	}
	if entry.ReadOnly {
		out.Denial = newDenial(VerdictReadOnlyServer)
		return out, readOnlyWriteErr(in.Alias, "")
	}
	if denial, err := reasonDenial(in.Reason); err != nil {
		out.Denial = denial
		return out, err
	}

	// The grant itself is not sent to the gate, but every write under it is.
	if denial, err := r.requireSigV2(ctx, in.Alias, entry); err != nil {
		out.Denial = denial
		return out, err
	}

	// A grant has no executor, so it carries no claim token or coordinator.
	job, denial, err := r.newSyncJob(in.Reason, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		o.ClaimTokenHash, o.Coordinator, o.Instructions = "", "", instructions
		return jobplan.BuildGrant(o, registry.Snapshot(in.Alias, entry), approvalplan.GrantScope(in.Scope), in.Commands, in.DurationHours*3600)
	})
	if err != nil {
		out.Denial = denial
		return out, err
	}
	res := job.execute(ctx)
	out.RequestID, out.ApprovalStatus, out.Denial = job.draft.RequestID, string(res.summary.ApprovalStatus), res.denial
	if res.err != nil {
		return out, res.err
	}
	s := res.summary
	if s.GrantID == "" || s.GrantExpiresAt == nil {
		out.Denial = newDenial(VerdictSignerIncompatible)
		return out, fmt.Errorf("tools: approval request %s was approved, but the signer named no grant id or expiry; check sshgate.list_grants before requesting again", out.RequestID)
	}
	out.GrantID, out.ExpiryUnix = s.GrantID, s.GrantExpiresAt.Unix()
	return out, nil
}
