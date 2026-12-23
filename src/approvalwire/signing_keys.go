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
	Restart      bool   `json:"restart,omitempty"`       // the key on disk is not Active; Other is then left out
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
	case hasOther && k.Restart:
		return errors.New("signing_keys names no other key while a restart is pending")
	}
	return nil
}

func validPublicKey(s string) bool {
	key, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(key) == 32 && base64.StdEncoding.EncodeToString(key) == s
}

// lacksSigningKeys reports an approvals server that is older than
// signing_keys_v2: its route table answers not_found. A server that has the
// route never does.
func lacksSigningKeys(kind string, resp Response) bool {
	return kind == KindSigningKeys && !resp.OK && resp.Error.Code == approvalplan.CodeNotFound
}
