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

// RevokeServerInput is the JSON input to sshgate.revoke_server. The
// tool tears down the remote gate install behind alias and removes
// the alias from the local registry. Spec §"Revocation → From our end
// (remote)".
type RevokeServerInput struct {
	Alias string `json:"alias" jsonschema:"alias of the server to revoke (must already be registered)"`
	// Reason is the request-level intent the approval needs (E12).
	Reason string `json:"reason,omitempty" jsonschema:"Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."`
}

// RevokeServerOutput is the structured result. RemoteCleaned and
// RegistryRemoved are reported independently so partial-failure cases
// (e.g. the revoke succeeded but the registry write failed) are visible to
// the caller; a fully-successful revoke has both true.
type RevokeServerOutput struct {
	Alias           string `json:"alias"`
	RemoteCleaned   bool   `json:"remote_cleaned"`
	RegistryRemoved bool   `json:"registry_removed"`
	Message         string `json:"message"`
	AdminExecution
}

// stillListedNote closes a revoke's message: the signer's list is a person's
// to change, so no tool offers it.
const stillListedNote = "The server may still be on the signer's list; the user can remove it there: /servers in Telegram, or the servers page."

// RevokeServer runs SSHGATE_REVOKE as a one-step signed_admin job through
// the v2 synchronous coordinator (spec A13b c5): Submit, Wait, Claim, the
// jobplan runner (registry re-read, pre-start guard), one report. The step
// is succeeded only with the gate's receipt (E29a, rows A1-A5); only then is
// the alias removed from the registry.
func (r *Runner) RevokeServer(ctx context.Context, in RevokeServerInput) (RevokeServerOutput, error) {
	if r.Servers == nil {
		return RevokeServerOutput{}, errors.New("tools: Servers is nil")
	}
	if in.Alias == "" {
		return RevokeServerOutput{}, errors.New("tools: alias is empty")
	}

	entry, ok := r.Servers.Get(in.Alias)
	if !ok {
		return RevokeServerOutput{}, fmt.Errorf("tools: unknown server alias %q", in.Alias)
	}
	out := RevokeServerOutput{Alias: in.Alias, AdminExecution: noneExecuted()}

	// Tier-1 (read-only) short-circuit: a read-only gate has NO signer pubkey, so
	// it cannot verify the signed SSHGATE_REVOKE — the gate denies it (exit 77)
	// and the alias is never removed, yet an approval would first burn a real
	// human Telegram tap on a guaranteed no-op. Refuse before any signer call and
	// point at the manual de-provision that actually works.
	if entry.ReadOnly {
		out.Denial = newDenial(VerdictReadOnlyServer)
		return out, tier1RevokeErr(in.Alias)
	}
	if denial, err := reasonDenial(in.Reason); err != nil {
		out.Denial = denial
		return out, err
	}
	// The target and the host-key fingerprint the signature binds to come
	// from the trusted registry, never from the agent.
	ex, step, err := r.adminJob(ctx, in.Reason, nil, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildRevoke(o, registry.Snapshot(in.Alias, entry))
	})
	out.AdminExecution = ex
	if err != nil {
		return out, err
	}
	out.RemoteCleaned = true
	out.Message = strings.TrimSpace(strings.TrimSpace(string(step.Result.Stdout)) + "\n" + stillListedNote)

	// Get reloads servers.json, so an alias another process added while the
	// request ran survives the Remove (P3-11, narrowed; design §6.3).
	r.Servers.Get(in.Alias)
	if err := r.Servers.Remove(in.Alias); err != nil {
		return out, fmt.Errorf("tools: server %q was revoked, but removing its alias from the registry failed: %v. Remove the alias by hand: drop the %q entry from the local registry (`sshgate revoke %s` prints the steps)", in.Alias, err, in.Alias, in.Alias)
	}
	out.RegistryRemoved = true
	return out, nil
}
