package jobplan

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/keyset"
)

// BuildKeysetChange builds one approval that changes the signing keys of each
// target, one step per target. It is for the human's `sshgate keyset` command:
// no MCP tool may call it. A gate prints one line, so a step's output is capped
// at the evidence head.
func BuildKeysetChange(options DraftOptions, targets []approvalplan.RouteSnapshot, changes []approvalplan.KeysetChange) (approvalplan.ApprovalDraft, error) {
	if len(targets) == 0 || len(targets) != len(changes) {
		return approvalplan.ApprovalDraft{}, &approvalplan.CodeError{Code: approvalplan.CodeInvalidRequest, Field: "steps", Msg: "one key set change per target is required"}
	}
	if len(targets) > approvalplan.MaxSteps {
		return approvalplan.ApprovalDraft{}, tooManySteps()
	}
	options.MaxOutputBytes = evidenceHeadBytes
	stopOnError := false
	var draft approvalplan.ApprovalDraft
	for i, target := range targets {
		one, err := buildCommands(options, target, []string{changes[i].String()}, []approvalplan.Route{approvalplan.RouteSignedAdmin}, &stopOnError, nil)
		if err != nil {
			return approvalplan.ApprovalDraft{}, fmt.Errorf("%s: %w", target.ServerAlias, err)
		}
		if i == 0 {
			draft = one
			continue
		}
		step := one.CommandJob.Steps[0]
		step.Ordinal = i + 1
		draft.CommandJob.Steps = append(draft.CommandJob.Steps, step)
	}
	return validateDraft(draft)
}

// AcceptKeysetLine reports whether line is the signed update for exactly this
// approved step, signed at signedAt and valid until expires (unix seconds). It
// holds the line to the gate's own rules on the step's host, account and keys,
// so a line that this step's gate would refuse is never sent.
func AcceptKeysetLine(step approvalplan.Step, line string, signedAt, expires int64) bool {
	change, isKeyset := approvalplan.ParseKeysetChange(step.ExactCommand)
	update, err := keyset.ParseUpdateLine(line)
	if !isKeyset || err != nil || update.Payload.TS != signedAt || update.Payload.Exp != expires {
		return false
	}
	next, err := keyset.VerifyUpdate(signKeys(change.Seq, change.From), update, time.Unix(signedAt, 0), []string{step.Target.TrustedHostFingerprint}, step.Target.ResolvedUser)
	if err != nil {
		return false
	}
	digest, err := next.Digest()
	return err == nil && digest == keysetReceipt(step.ExactCommand).Digest
}

// keysetReceipt is the only receipt that confirms the approved command. For a
// command that is no valid change it has no digest, which matches no receipt.
func keysetReceipt(command string) Receipt {
	change, _ := approvalplan.ParseKeysetChange(command)
	digest, _ := signKeys(change.Seq+1, change.To).Digest()
	return Receipt{Seq: int64(change.Seq + 1), Digest: digest}
}

// signKeys is the key set with these keys. Its Digest refuses a malformed key.
func signKeys(seq uint64, publicKeys []ed25519.PublicKey) *keyset.Keyset {
	set := &keyset.Keyset{Seq: seq}
	for _, publicKey := range publicKeys {
		key, _ := keyset.NewKey(keyset.RoleSign, publicKey)
		set.Keys = append(set.Keys, key)
	}
	return set
}
