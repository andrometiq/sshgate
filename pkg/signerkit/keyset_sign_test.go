package signerkit

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"
	"time"

	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const (
	keysetUpdateHost = "SHA256:x"
	keysetUpdateUser = "deploy"
)

// keysetUpdatePayload is the update that replaces current with next.
func keysetUpdatePayload(t *testing.T, current *keyset.Keyset, next ...keyset.Key) []byte {
	t.Helper()
	digest, err := current.Digest()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := keyset.BuildUpdatePayload(keyset.UpdatePayload{
		Host: keysetUpdateHost, User: keysetUpdateUser, PrevSeq: current.Seq, PrevDigest: digest, Seq: current.Seq + 1,
		TS: st.T0.Unix(), Exp: st.T0.Unix() + 60, Nonce: "AAECAwQFBgcICQoLDA0ODw", Keys: next,
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// applyKeysetUpdate carries signatures over the wire form and verifies them as
// the gate does.
func applyKeysetUpdate(t *testing.T, current *keyset.Keyset, payload []byte, signatures []KeysetSig) (*keyset.Keyset, error) {
	t.Helper()
	line, err := keyset.EncodeUpdateLine(payload, signatures)
	if err != nil {
		t.Fatal(err)
	}
	update, err := keyset.ParseUpdateLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return keyset.VerifyUpdate(current, update, st.T0, []string{keysetUpdateHost}, keysetUpdateUser)
}

func TestSignKeysetUpdateDrivesARotation(t *testing.T) {
	t.Parallel()
	oldKey, oldPub := goldenSignerKey()
	newKey, newPub := altSignerKey()
	oldEntry, err := keyset.NewKey(keyset.RoleSign, oldPub)
	if err != nil {
		t.Fatal(err)
	}
	newEntry, err := keyset.NewKey(keyset.RoleSign, newPub)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(Config{Signer: oldKey, Audit: NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	legacy := signKeyset(t, oldPub)

	add := keysetUpdatePayload(t, legacy, oldEntry, newEntry)
	authorityOnly, err := service.daemon.SignKeysetUpdate(add)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applyKeysetUpdate(t, legacy, add, authorityOnly); !errors.Is(err, keyset.ErrMissingPossession) {
		t.Fatalf("update without the new key's signature = %v, want ErrMissingPossession", err)
	}
	signatures, err := service.daemon.SignKeysetUpdate(add, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(signatures) != 2 || signatures[0].Kid != oldEntry.Kid || signatures[1].Kid != newEntry.Kid {
		t.Fatalf("signatures = %+v, want the authority then the added key", signatures)
	}
	both, err := applyKeysetUpdate(t, legacy, add, signatures)
	if err != nil {
		t.Fatal(err)
	}

	// The prune needs the kept key as authority, so the signer rotates first.
	if err := service.RotateTo(newKey); err != nil {
		t.Fatal(err)
	}
	prune := keysetUpdatePayload(t, both, newEntry)
	signatures, err = service.daemon.SignKeysetUpdate(prune)
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := applyKeysetUpdate(t, both, prune, signatures)
	if err != nil {
		t.Fatal(err)
	}
	if pruned.Seq != 2 || len(pruned.Keys) != 1 || pruned.Keys[0].Kid != newEntry.Kid {
		t.Fatalf("pruned key set = %+v, want only the new key at seq 2", pruned)
	}
}

func TestSignKeysetUpdateRefusesUnsigned(t *testing.T) {
	t.Parallel()
	key, pub := goldenSignerKey()
	addedKey, addedPub := altSignerKey()
	var entries []keyset.Key
	for _, public := range []ed25519.PublicKey{pub, addedPub} {
		entry, err := keyset.NewKey(keyset.RoleSign, public)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	valid := keysetUpdatePayload(t, signKeyset(t, pub), entries...)
	document, err := signKeyset(t, pub).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	command, err := sigwire.SigningBytes(sigwire.SigPayload{Cmd: "id", TS: st.T0.Unix(), Exp: st.T0.Unix() + 60, Nonce: "n", Host: keysetUpdateHost})
	if err != nil {
		t.Fatal(err)
	}
	attempt := func(daemon *Daemon, payload []byte) (signatures []KeysetSig, calls int, err error) {
		authority, added := &countingApprovalSigner{Signer: key}, &countingApprovalSigner{Signer: addedKey}
		daemon.Signer = authority
		signatures, err = daemon.SignKeysetUpdate(payload, added)
		return signatures, authority.calls + added.calls, err
	}

	for name, payload := range map[string][]byte{
		"empty":            nil,
		"not-json":         []byte("keyset"),
		"trailing-data":    append(append([]byte{}, valid...), "{}"...),
		"unknown-field":    append([]byte(`{"extra":1,`), valid[1:]...),
		"keyset-document":  document,
		"command-envelope": command,
	} {
		t.Run(name, func(t *testing.T) {
			signatures, calls, err := attempt(&Daemon{}, payload)
			if err == nil || signatures != nil || calls != 0 {
				t.Logf("%d signatures from %d calls, err %v", len(signatures), calls, err)
				t.Fatal("MUTATION-EFFECT keyset-sign-skips-parse")
			}
			if !errors.Is(err, keyset.ErrBadFormat) {
				t.Fatalf("err = %v, want ErrBadFormat", err)
			}
		})
	}
	t.Run("locked", func(t *testing.T) {
		auditLog, err := OpenAuditLog(t.TempDir() + "/audit.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		defer auditLog.Close()
		daemon := &Daemon{Audit: auditLog, NowFunc: func() time.Time { return st.T0 }}
		if err := daemon.Lock("incident", Operator{ID: "op"}); err != nil {
			t.Fatal(err)
		}
		if signatures, calls, err := attempt(daemon, valid); !errors.Is(err, ErrLocked) || signatures != nil || calls != 0 {
			t.Fatalf("locked: %v signatures from %d calls, err %v; want ErrLocked", signatures, calls, err)
		}
	})
	t.Run("no-signer", func(t *testing.T) {
		if signatures, err := (&Daemon{}).SignKeysetUpdate(valid, addedKey); !errors.Is(err, ErrNoSigner) || signatures != nil {
			t.Fatalf("no signer: %v, %v; want ErrNoSigner", signatures, err)
		}
	})
	t.Run("unusable-added-key", func(t *testing.T) {
		for _, added := range []crypto.Signer{nil, &rsaPublicSigner{countingApprovalSigner{Signer: addedKey}}} {
			if signatures, err := (&Daemon{Signer: key}).SignKeysetUpdate(valid, added); err == nil || signatures != nil {
				t.Fatalf("added %T: %v, %v; want an error and no signatures", added, signatures, err)
			}
		}
	})
}
