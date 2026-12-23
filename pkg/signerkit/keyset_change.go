package signerkit

import (
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// SigningKeys is what the CLI needs to plan a rotation. All of it is public.
type SigningKeys = approvalwire.SigningKeys

// SigningKeys reads the key files anew. A locked signer still answers.
func (s *Service) SigningKeys() (SigningKeys, error) { return s.daemon.signingKeys() }

func (d *Daemon) signingKeys() (SigningKeys, error) {
	files, disk, err := d.signingKeyFiles()
	if err != nil {
		return SigningKeys{}, err
	}
	return SigningKeys{
		Active: base64.StdEncoding.EncodeToString(files.Active), Other: base64.StdEncoding.EncodeToString(files.Other),
		OtherSlot: files.OtherSlot, OtherPrivate: files.OtherPrivate,
		Restart: disk == diskOther, Unusable: disk == diskUnusable,
	}, nil
}

// SigningKeysLine is the line that a signer logs at startup.
func (s *Service) SigningKeysLine() string {
	files, disk, err := s.daemon.signingKeyFiles()
	if err != nil {
		return "signing keys: " + err.Error()
	}
	line := "signing key " + sigwire.KeyID(files.Active) + " active"
	if files.Other != nil {
		line += "; " + sigwire.KeyID(files.Other) + " in slot " + files.OtherSlot
		if !files.OtherPrivate {
			line += " (public half only)"
		}
	}
	switch disk {
	case diskOther:
		line += "; another key is on disk and signs after a restart"
	case diskUnusable:
		line += "; the key file is missing or unusable: repair it before a restart"
	}
	return line
}

func refuseKeyset(format string, args ...any) error {
	return &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "exact_command", Msg: fmt.Sprintf(format, args...)}
}

// diskKey says what the key file holds, compared with the running signer.
type diskKey int

const (
	diskSame     diskKey = iota // the key that signs now
	diskOther                   // another key, which a restart loads
	diskUnusable                // none: LoadKey, which the start uses, refuses it
)

// signingKeyFiles reads the key files anew; Active is the key of the running
// signer. If the disk holds another key or none, the second key is left out: it
// can be the running key itself.
func (d *Daemon) signingKeyFiles() (files KeyFiles, disk diskKey, err error) {
	if d.signingKeyPath == "" {
		return KeyFiles{}, diskSame, refuseKeyset("key rotation is off on this signer")
	}
	active, err := d.activePublicKey()
	if err != nil {
		return KeyFiles{}, diskSame, &ap.CodeError{Code: ap.CodeLifecycleUnavailable, Msg: err.Error()}
	}
	files, err = ReadKeyFiles(d.signingKeyPath)
	switch {
	case err != nil: // it names the path, so it goes no further
		return KeyFiles{Active: active}, diskUnusable, nil
	case !files.Active.Equal(active):
		return KeyFiles{Active: active}, diskOther, nil
	}
	return files, diskSame, nil
}

// checkKeysetChange allows only changes between the signer's own two keys that
// keep the running one. It returns the files it judged by.
func (d *Daemon) checkKeysetChange(change ap.KeysetChange) (KeyFiles, error) {
	files, disk, err := d.signingKeyFiles()
	if err != nil {
		return KeyFiles{}, err
	}
	switch disk {
	case diskOther:
		return KeyFiles{}, refuseKeyset("the key on disk is not the one this signer signs with; restart the signer")
	case diskUnusable:
		return KeyFiles{}, refuseKeyset("the signer can't read its key file; don't restart it, it would not start; repair the file or put it back from the backup first")
	}
	for _, key := range slices.Concat(change.From, change.To) {
		if !key.Equal(files.Active) && !key.Equal(files.Other) {
			return KeyFiles{}, refuseKeyset("key %s is not one of this signer's keys", sigwire.KeyID(key))
		}
	}
	changed, added := change.Changed()
	isOther := changed.Equal(files.Other)
	switch {
	case !holdsKey(change.To, files.Active):
		return KeyFiles{}, refuseKeyset("the new key set must hold key %s, which this signer signs with", sigwire.KeyID(files.Active))
	case holdsKey(change.To, files.Other) && !files.OtherPrivate:
		return KeyFiles{}, refuseKeyset("this signer has no usable private half of key %s", sigwire.KeyID(files.Other))
	case isOther && added && files.OtherSlot == slotOld:
		return KeyFiles{}, refuseKeyset("key %s is retired and is never added", sigwire.KeyID(changed))
	case isOther && !added && files.OtherSlot == slotNext:
		return KeyFiles{}, refuseKeyset("key %s is the next key and is never removed", sigwire.KeyID(changed))
	}
	return files, nil
}

func holdsKey(keys []ed25519.PublicKey, key ed25519.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(key) })
}

// keysetUpdate builds the payload of change for one host, with a fresh nonce,
// and the key set that the host has now. A key that a gate would refuse, such
// as a low-order one, is an error.
func keysetUpdate(change ap.KeysetChange, host, user string, at, ttl int64) (current *keyset.Keyset, payload []byte, err error) {
	entries := func(keys []ed25519.PublicKey) []keyset.Key {
		out := make([]keyset.Key, len(keys))
		for i, key := range keys {
			out[i] = keyset.Key{Kid: sigwire.KeyID(key), Role: keyset.RoleSign, Pub: key}
		}
		return out
	}
	// At seq 0 this is keyset.FromLegacyPubKey: the grammar allows one key there.
	current = &keyset.Keyset{Seq: change.Seq, Keys: entries(change.From)}
	digest, err := current.Digest()
	if err != nil {
		return nil, nil, err
	}
	nonce, err := newNonce()
	if err != nil {
		return nil, nil, fmt.Errorf("nonce: %w", err)
	}
	payload, err = keyset.BuildUpdatePayload(keyset.UpdatePayload{
		Host: host, User: user, PrevSeq: change.Seq, PrevDigest: digest, Seq: change.Seq + 1,
		TS: at, Exp: at + ttl, Nonce: nonce, Keys: entries(change.To),
	})
	return current, payload, err
}

// CheckKeysetJob refuses a job with a key set step that this signer would not
// sign now, so that no human is asked about it. Other jobs pass. The pickup
// checks again, because the files may have changed.
func (s *Service) CheckKeysetJob(job *ap.CommandJob) error {
	if job == nil {
		return nil
	}
	for i, step := range job.Steps {
		change, ok := ap.ParseKeysetChange(step.ExactCommand)
		if !ok {
			continue
		}
		_, err := s.daemon.checkKeysetChange(change)
		if err == nil {
			_, _, err = keysetUpdate(change, step.Target.TrustedHostFingerprint, step.Target.ResolvedUser, s.daemon.now().Unix(), int64(step.SignatureTTLSeconds))
		}
		if err != nil {
			message := err.Error()
			var refusal *ap.CodeError
			if errors.As(err, &refusal) {
				message = refusal.Msg
			}
			return &ap.CodeError{Code: ap.CodeInvalidRequest, Field: fmt.Sprintf("steps[%d].exact_command", i), Msg: message}
		}
	}
	return nil
}

// signKeysetChanges signs a batch that holds a key set verb: only at pickup,
// and only if every command is a key set change. The caller must not hold
// custodyMu: SignKeysetUpdate takes it, and a second read lock can deadlock
// behind a waiting Lock or RotateTo.
func (d *Daemon) signKeysetChanges(cmds []signRequestCmd, at int64, pickup bool) ([]signResponseSig, error) {
	notChange := func(c signRequestCmd) bool { _, ok := ap.ParseKeysetChange(c.Cmd); return !ok }
	if !pickup || slices.ContainsFunc(cmds, notChange) {
		return nil, errKeysetVerb
	}
	out := make([]signResponseSig, len(cmds))
	for i, c := range cmds {
		line, err := d.signKeysetChange(c.Cmd, c.Host, c.User, at, c.TTLSec)
		if err != nil {
			return nil, err
		}
		out[i] = signResponseSig{Cmd: c.Cmd, Sig: line}
	}
	return out, nil
}

// signKeysetChange returns the complete SSHGATE_KEYSET line for one host. The
// second key signs only if the new set holds it: as the authority, or as the
// added key. Its private half is loaded for this one signature.
func (d *Daemon) signKeysetChange(cmd, host, user string, at, ttl int64) (string, error) {
	change, ok := ap.ParseKeysetChange(cmd)
	if !ok {
		return "", errKeysetVerb
	}
	files, err := d.checkKeysetChange(change)
	if err != nil {
		return "", err
	}
	current, payload, err := keysetUpdate(change, host, user, at, ttl)
	if err != nil {
		return "", err
	}
	var second []crypto.Signer
	if holdsKey(change.To, files.Other) {
		key, err := LoadKey(siblingPath(d.signingKeyPath, files.OtherSlot))
		if err != nil {
			return "", err
		}
		if !publicHalf(key).Equal(files.Other) {
			return "", refuseKeyset("the signer's key files changed")
		}
		second = append(second, key)
	}
	signatures, err := d.SignKeysetUpdate(payload, second...)
	if err != nil {
		return "", err
	}
	line, err := keyset.EncodeUpdateLine(payload, signatures)
	if err != nil {
		return "", err
	}
	// Judge the line as the gate will. This also refuses signatures of a key
	// that RotateTo installed after the check.
	update, err := keyset.ParseUpdateLine(line)
	if err != nil {
		return "", err
	}
	if _, err := keyset.VerifyUpdate(current, update, time.Unix(at, 0), []string{host}, user); err != nil {
		return "", fmt.Errorf("signed key set update: %w", err)
	}
	return line, nil
}
