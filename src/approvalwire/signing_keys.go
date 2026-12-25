package approvalwire

import (
	"encoding/base64"
	"errors"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// SigningKeysRequest is signing_keys_v2: which keys does the signer have? Only
// the CLI's key rotation asks; no MCP tool does.
type SigningKeysRequest struct {
	ApprovalProto int    `json:"approval_proto"`
	Kind          string `json:"kind"`
}

func (r SigningKeysRequest) check() error {
	return checkHeader(r.ApprovalProto, r.Kind, KindSigningKeys)
}

// SigningKeys is the answer, and what the CLI needs to plan a rotation. All of
// it is public.
type SigningKeys struct {
	Active       string `json:"active"`                  // standard base64, 32 bytes
	Other        string `json:"other,omitempty"`         // the second key; a destroyed one stays named
	OtherSlot    string `json:"other_slot,omitempty"`    // "next" or "old"
	OtherPrivate bool   `json:"other_private,omitempty"` // Other can sign, so a set may include it

	// At most one of these is set, and Other is then left out.
	Restart  bool `json:"restart,omitempty"`  // another good key is on disk: a restart loads it
	Unusable bool `json:"unusable,omitempty"` // the key file is missing or bad: the signer would not start again
}

func validateSigningKeys(k SigningKeys) error {
	hasOther := k.Other != ""
	switch {
	case !validPublicKey(k.Active) || hasOther && !validPublicKey(k.Other):
		return errors.New("signing_keys needs canonical base64 of 32-byte keys")
	case k.Other == k.Active:
		return errors.New("signing_keys names one key twice")
	case hasOther != (k.OtherSlot == "next" || k.OtherSlot == "old") || !hasOther && (k.OtherSlot != "" || k.OtherPrivate):
		return errors.New("signing_keys other_slot and other_private belong to other")
	case k.Restart && k.Unusable || hasOther && (k.Restart || k.Unusable):
		return errors.New("signing_keys restart, unusable and other exclude each other")
	}
	return nil
}

func validPublicKey(s string) bool {
	key, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(key) == 32 && base64.StdEncoding.EncodeToString(key) == s
}

// lacksKind reports an approvals server that is older than kind: its route table
// answers not_found. A server that has the route never does. The first six kinds
// are as old as the plane, and their not_found is about a request ID. So is that
// of approval_cancel_v2: a server that is older has no ask to cancel.
func lacksKind(kind string, resp Response) bool {
	switch kind {
	case KindSigningKeys, KindServerLookup, KindServerReport, KindReadLease, KindAsk:
		return !resp.OK && resp.Error.Code == approvalplan.CodeNotFound
	}
	return false
}
