package signerkit

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// KeysetSig is one signature of a key set update, as keyset.EncodeUpdateLine
// takes it.
type KeysetSig = keyset.UpdateSig

// SignKeysetUpdate signs one key set update payload, exactly as given: first with
// the current signing identity (the authority), then with each added key (its
// proof of possession). Bytes that are not a well-formed payload are refused
// before any key is used, and a locked signer signs nothing, the added keys
// included. On an error no signature is returned.
//
// It does not know the host's current key set. The gate decides whether the
// signatures are enough (keyset.VerifyUpdate).
func (d *Daemon) SignKeysetUpdate(payload []byte, added ...crypto.Signer) ([]KeysetSig, error) {
	if _, err := keyset.ParseUpdatePayload(payload); err != nil {
		return nil, fmt.Errorf("sign keyset update: %w", err)
	}
	message := sigwire.KeysetSigningBytes(payload)

	d.custodyMu.RLock()
	defer d.custodyMu.RUnlock()
	authority, err := d.resolveSignerLocked()
	if err != nil {
		return nil, fmt.Errorf("sign keyset update: %w", err)
	}
	signatures := make([]KeysetSig, 0, 1+len(added))
	for _, signer := range append([]crypto.Signer{authority}, added...) {
		if signer == nil {
			return nil, errors.New("sign keyset update: added signer is nil")
		}
		publicKey, err := exactEd25519PublicKey(signer)
		if err != nil {
			return nil, fmt.Errorf("sign keyset update: %w", err)
		}
		signature, err := signWithResolved(signer, message)
		if err != nil {
			return nil, fmt.Errorf("sign keyset update: %w", err)
		}
		signatures = append(signatures, KeysetSig{Kid: sigwire.KeyID(publicKey), Sig: signature})
	}
	return signatures, nil
}
