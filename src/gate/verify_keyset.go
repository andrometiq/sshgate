package gate

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// VerifyKeyset parses line as a v1 or v2 SSHGATE_SIG envelope, verifies its
// Ed25519 signature against ks, and enforces the signing-context, key-role,
// time-window, per-server host-key binding and account rules:
//
//   - v2 envelopes look up payload.Kid in ks (unknown kid => ErrUnknownKid),
//     require the matched key's role to permit payload.Ctx and require
//     payload.Ctx to match sigwire.ContextFor(payload.Cmd) (refusing keyset,
//     lease, manifest, and any mismatch with ErrContext), and verify
//     sigwire.SigningBytes(payload) against that key only.
//   - v1 envelopes try each RoleSign key in ks (at most keyset.MaxKeys) over
//     the raw JSON bytes returned by sigwire.SigningBytes(payload). RoleLease
//     keys are never tried.
//   - Both versions then enforce the same time bounds (ErrBadFormat for
//     non-positive or non-increasing timestamps, ErrNotYetValid, ErrExpired,
//     ErrValidityTooLong) and per-server host-key binding
//     (ErrHostMismatch), in the exact same order as Verify.
//   - v2 envelopes are LAST held to account, the gate's own login name: several
//     accounts of one host can trust the same key (ErrAccountMismatch). An empty
//     account refuses them all. v1 names no account, so it may carry
//     only what has no v2 form: admin verbs and network grants (ErrOldEnvelope).
//
// On any failure, the zero Verified is returned so no command or capability
// leaks through.
func VerifyKeyset(line string, ks *keyset.Keyset, now time.Time, selfHostFPs []string, account string) (Verified, error) {
	sig, payload, err := sigwire.DecodeSigned(line)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	// DecodeSigned already enforces non-empty cmd at the wire layer;
	// keep this defensive check in parity with Verify.
	if payload.Cmd == "" {
		return Verified{}, ErrEmptyCmd
	}
	if ks != nil && len(ks.Keys) > keyset.MaxKeys {
		return Verified{}, fmt.Errorf("%w: keyset has %d keys, max %d", ErrBadFormat, len(ks.Keys), keyset.MaxKeys)
	}

	signedBytes, err := sigwire.SigningBytes(payload)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: signing bytes: %v", ErrBadFormat, err)
	}

	switch payload.V {
	case sigwire.EnvelopeV1:
		if err := verifyV1Keyset(ks, signedBytes, sig); err != nil {
			return Verified{}, err
		}
	case sigwire.EnvelopeV2:
		if err := verifyV2Keyset(ks, payload, signedBytes, sig); err != nil {
			return Verified{}, err
		}
	default:
		return Verified{}, fmt.Errorf("%w: unsupported envelope version %d", ErrBadFormat, payload.V)
	}

	// Time bounds (authoritative gate validity cap; same overflow-safe
	// int64-seconds checks and order as Verify).
	nowUnix := now.Unix()
	if payload.TS <= 0 || payload.Exp <= 0 || payload.Exp <= payload.TS {
		return Verified{}, ErrBadFormat
	}
	if nowUnix < payload.TS-int64(sigwire.MaxClockSkew/time.Second) {
		return Verified{}, ErrNotYetValid
	}
	if nowUnix >= payload.Exp {
		return Verified{}, ErrExpired
	}
	if payload.Exp-payload.TS > int64(sigwire.MaxSigValidity/time.Second) {
		return Verified{}, ErrValidityTooLong
	}

	// Per-server host-key binding (after authenticity + time).
	if payload.Host == "" || !containsFP(selfHostFPs, payload.Host) {
		return Verified{}, ErrHostMismatch
	}
	// SigningBytes refuses a v2 payload without an account.
	if payload.V == sigwire.EnvelopeV2 && payload.User != account {
		return Verified{}, ErrAccountMismatch
	}
	if payload.V == sigwire.EnvelopeV1 && !v1Allowed(payload) {
		return Verified{}, ErrOldEnvelope
	}
	return Verified{Cmd: payload.Cmd, Reveal: payload.Reveal, Net: payload.Net}, nil
}

// v1Allowed reports whether a v1 envelope may carry payload: the admin verbs
// and network grants, which have no v2 form yet. The caller refuses a grant on
// anything but a read. Everything else is refused, also a command that
// ContextFor gives no context: "SSHGATE_X=1 reboot" is a shell command.
func v1Allowed(payload sigwire.SigPayload) bool {
	ctx, _ := sigwire.ContextFor(payload.Cmd)
	return ctx == sigwire.ContextAdmin || payload.Net
}

func verifyV1Keyset(ks *keyset.Keyset, signedBytes, sig []byte) error {
	if ks == nil {
		return ErrBadSig
	}
	for _, k := range ks.SignKeys() {
		if len(k.Pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(k.Pub, signedBytes, sig) {
			return nil
		}
	}
	return ErrBadSig
}

func verifyV2Keyset(ks *keyset.Keyset, payload sigwire.SigPayload, signedBytes, sig []byte) error {
	k, ok := ks.Lookup(payload.Kid)
	if !ok {
		return ErrUnknownKid
	}
	if len(k.Pub) != ed25519.PublicKeySize || sigwire.KeyID(k.Pub) != payload.Kid {
		return fmt.Errorf("%w: keyset entry for %q has invalid public key", ErrBadFormat, payload.Kid)
	}

	ctx := sigwire.Context(payload.Ctx)
	if !roleAllowsEnvelopeContext(k.Role, ctx) {
		return ErrContext
	}
	expectedCtx, ok := sigwire.ContextFor(payload.Cmd)
	if !ok || ctx != expectedCtx {
		return ErrContext
	}

	if !ed25519.Verify(k.Pub, signedBytes, sig) {
		return ErrBadSig
	}
	return nil
}

// roleAllowsEnvelopeContext reports whether a key with role is permitted to
// verify a v2 SSHGATE_SIG envelope carrying ctx. Only RoleSign may verify
// SSHGATE_SIG envelopes, and only for the exec, admin, and xfer contexts.
// Reserved contexts (lease, manifest) and the SSHGATE_KEYSET-only context
// (keyset) are always refused inside SSHGATE_SIG.
func roleAllowsEnvelopeContext(role keyset.Role, ctx sigwire.Context) bool {
	if role != keyset.RoleSign {
		return false
	}
	switch ctx {
	case sigwire.ContextExec, sigwire.ContextAdmin, sigwire.ContextXfer:
		return true
	default:
		return false
	}
}
