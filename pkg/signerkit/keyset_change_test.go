package signerkit

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// rotationKeys names the keys of a key directory: A was made by init, B by
// --rotate-key=new, and F is on no signer.
type rotationKeys map[byte]ed25519.PublicKey

// newRotation runs actions, of which the first is "new" if there is one.
func newRotation(t *testing.T, actions ...RotateKeyAction) (keyDirectory, rotationKeys) {
	t.Helper()
	d := newKeyDirectory(t)
	_, foreign := goldenSignerKey()
	keys := rotationKeys{'A': d.read().Active, 'F': foreign}
	for _, action := range actions {
		d.rotate(action)
		if action == RotateKeyNew {
			keys['B'] = d.read().Other
		}
	}
	if keys['B'] == nil {
		_, keys['B'] = altSignerKey()
	}
	return d, keys
}

func (k rotationKeys) list(names string) []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, len(names))
	for i := range names {
		keys[i] = k[names[i]]
	}
	return keys
}

// change is the command for "A>AB": from key A to keys A and B.
func (k rotationKeys) change(seq uint64, change string) string {
	from, to, _ := strings.Cut(change, ">")
	return ap.KeysetChange{Seq: seq, From: k.list(from), To: k.list(to)}.String()
}

// set is a host's key set, made without the code under test.
func (k rotationKeys) set(t *testing.T, seq uint64, names string) *keyset.Keyset {
	t.Helper()
	set := &keyset.Keyset{Seq: seq}
	for _, public := range k.list(names) {
		key, err := keyset.NewKey(keyset.RoleSign, public)
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, key)
	}
	return set
}

func (d keyDirectory) start() *countingApprovalSigner {
	d.t.Helper()
	key, err := LoadKey(d.key())
	if err != nil {
		d.t.Fatal(err)
	}
	return &countingApprovalSigner{Signer: key}
}

// keysetService is a signer that was started on the directory as it is now.
func keysetService(t *testing.T, d keyDirectory) (*Service, *countingApprovalSigner) {
	t.Helper()
	signer := d.start()
	service, err := New(Config{Signer: signer, Backend: NewMockBackend(), Audit: mustMemAudit(t), SigningKeyPath: d.key(), NowFunc: func() time.Time { return st.T0 }})
	if err != nil {
		t.Fatal(err)
	}
	return service, signer
}

// keysetDraft has one step per command, each for its own host.
func keysetDraft(commands ...string) ap.ApprovalDraft {
	specs := make([]st.StepSpec, len(commands))
	for i, command := range commands {
		specs[i] = st.StepSpec{Route: ap.RouteSignedAdmin, Command: command, TTL: 300, Alias: "web-" + string(rune('1'+i))}
	}
	draft := approvalDispatchDraft(st.ID(1), ap.CoordinatorInProcessSync, st.T0, specs...)
	draft.MintAtPickup, draft.CommandJob.StopPolicy = true, ap.StopNever
	for i := range draft.CommandJob.Steps {
		step := &draft.CommandJob.Steps[i]
		fingerprint := make([]byte, 32)
		fingerprint[0] = byte(i + 1)
		step.Target.TrustedHostFingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(fingerprint)
		step.RegistryEntryDigest = step.Target.Digest()
	}
	return draft
}

// keysetAttempts asks for one change in every way there is: the check at
// Submit and the signature of the local and of the hosted pickup.
func keysetAttempts(service *Service, command string) (lines []string, failures []error) {
	const user, ttl = keysetUpdateUser, 300
	_, submit := service.ApprovalFreezer(time.Hour).Freeze(context.Background(), keysetDraft(command), st.PrincipalA, "", st.T0, lifecycle.ServerView{})
	local, localErr := service.daemon.signAtV([]signRequestCmd{{Cmd: command, Host: keysetUpdateHost, User: user, TTLSec: ttl}}, st.T0.Unix(), true)
	hosted, hostedErr := service.SignApprovedV([]HostedSignCommand{{Cmd: command, HostKeyFP: keysetUpdateHost, User: user, TTLSeconds: ttl}}, st.T0, true)
	for _, signature := range local {
		lines = append(lines, signature.Sig)
	}
	for _, signature := range hosted {
		lines = append(lines, signature.Sig)
	}
	for _, err := range []error{submit, localErr, hostedErr} {
		if err != nil {
			failures = append(failures, err)
		}
	}
	return lines, failures
}

func requireKeysetRefused(t *testing.T, service *Service, signer *countingApprovalSigner, command, want string) {
	t.Helper()
	before := signer.calls
	lines, failures := keysetAttempts(service, command)
	if len(lines) != 0 || len(failures) != 3 || signer.calls != before {
		t.Fatalf("MUTATION-EFFECT keyset-change-not-refused\n%s: %d lines, %d signatures, refusals %v; want three refusals", command, len(lines), signer.calls-before, failures)
	}
	for _, err := range failures {
		var refusal *ap.CodeError
		if !errors.As(err, &refusal) || refusal.Code != ap.CodeInvalidRequest || !strings.Contains(refusal.Msg, want) {
			t.Fatalf("MUTATION-EFFECT keyset-change-refused-for-another-reason\n%s: %v, want invalid_request with %q", command, err, want)
		}
	}
}

func requireKeysetSigned(t *testing.T, service *Service, keys rotationKeys, seq uint64, change string) {
	t.Helper()
	from, to, _ := strings.Cut(change, ">")
	lines, failures := keysetAttempts(service, keys.change(seq, change))
	if len(lines) != 2 || len(failures) != 0 {
		t.Fatalf("%s at seq %d: %d lines, %v", change, seq, len(lines), failures)
	}
	for _, line := range lines {
		update, err := keyset.ParseUpdateLine(line)
		if err != nil {
			t.Fatal(err)
		}
		next, err := keyset.VerifyUpdate(keys.set(t, seq, from), update, st.T0, []string{keysetUpdateHost}, keysetUpdateUser)
		if err != nil {
			t.Fatalf("%s: the gate refuses the line: %v", change, err)
		}
		var got []ed25519.PublicKey
		for _, key := range next.Keys {
			got = append(got, key.Pub)
		}
		// Exactly the keys of the new set sign, so a key that leaves does not.
		signed := func(key ed25519.PublicKey) bool {
			return slices.ContainsFunc(update.Sigs, func(sig keyset.UpdateSig) bool { return sig.Kid == sigwire.KeyID(key) })
		}
		if len(update.Sigs) != len(to) || slices.ContainsFunc(keys.list(to), func(k ed25519.PublicKey) bool { return !signed(k) }) {
			t.Fatalf("%s: signatures %+v", change, update.Sigs)
		}
		if next.Seq != seq+1 || !slices.EqualFunc(got, keys.list(to), func(a, b ed25519.PublicKey) bool { return a.Equal(b) }) {
			t.Fatalf("%s: the host ends with %+v", change, next)
		}
	}
}

// keysetChanges is every change of one key over A, B and F.
func keysetChanges() []string {
	var sets, changes []string
	names := []string{"A", "B", "F"}
	for _, a := range names {
		sets = append(sets, a)
		for _, b := range names {
			if b != a {
				sets = append(sets, a+b)
				for _, c := range names {
					if c != a && c != b {
						sets = append(sets, a+b+c)
					}
				}
			}
		}
	}
	for _, from := range sets {
		for _, name := range names {
			if to := strings.Replace(from, name, "", 1); to == from {
				changes = append(changes, from+">"+from+name)
			} else if to != "" {
				changes = append(changes, from+">"+to)
			}
		}
	}
	return changes
}

const (
	rotNew, rotUseNext, rotUseOld   = RotateKeyNew, RotateKeyUseNext, RotateKeyUseOld
	rotDestroyOld, rotDestroyNext   = RotateKeyDestroyOld, RotateKeyDestroyNext
	keysetNotOurs, keysetNeedActive = "not one of this signer's keys", "which this signer signs with"
)

func TestKeysetSignsOnlyLegalChanges(t *testing.T) {
	t.Parallel()
	all := keysetChanges()
	if len(all) != 42 {
		t.Fatalf("%d changes", len(all))
	}
	for name, state := range map[string]struct {
		actions []RotateKeyAction
		legal   []string
	}{
		"S0":                    {nil, nil},
		"S1":                    {[]RotateKeyAction{rotNew}, []string{"A>AB", "B>BA"}},
		"S1 after use-old":      {[]RotateKeyAction{rotNew, rotUseNext, rotUseOld}, []string{"A>AB", "B>BA"}},
		"S2":                    {[]RotateKeyAction{rotNew, rotUseNext}, []string{"A>AB", "AB>B", "BA>B"}},
		"S3":                    {[]RotateKeyAction{rotNew, rotUseNext, rotDestroyOld}, []string{"AB>B", "BA>B"}},
		"S3 after destroy-next": {[]RotateKeyAction{rotNew, rotDestroyNext}, []string{"AB>A", "BA>A"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, keys := newRotation(t, state.actions...)
			service, signer := keysetService(t, d)
			for _, change := range all {
				for _, seq := range []uint64{0, 7} {
					if seq == 0 && strings.Index(change, ">") != 1 {
						continue // a legacy file holds one key
					}
					if slices.Contains(state.legal, change) {
						requireKeysetSigned(t, service, keys, seq, change)
					} else {
						requireKeysetRefused(t, service, signer, keys.change(seq, change), "")
					}
				}
			}
		})
	}
}

func TestRetiredKeyNeverAdded(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew, rotUseNext)
	if files := d.read(); !files.OtherPrivate || files.OtherSlot != slotOld {
		t.Fatalf("the retired key can't sign here: %+v", files)
	}
	service, signer := keysetService(t, d)
	requireKeysetRefused(t, service, signer, keys.change(3, "B>BA"), "is retired")

	d, keys = newRotation(t, rotNew)
	service, signer = keysetService(t, d)
	requireKeysetRefused(t, service, signer, keys.change(3, "AB>A"), "is the next key")
	requireKeysetRefused(t, service, signer, keys.change(3, "AB>B"), keysetNeedActive)
	requireKeysetRefused(t, service, signer, keys.change(3, "A>AF"), keysetNotOurs)
}

func TestDamagedSiblingRemovableNotAddable(t *testing.T) {
	t.Parallel()
	const noPrivate = "no usable private half"
	d, keys := newRotation(t, rotNew, rotUseNext)
	d.put("gate.key.old", []byte("damaged"), 0o600)
	service, signer := keysetService(t, d)
	requireKeysetRefused(t, service, signer, keys.change(0, "A>AB"), noPrivate)
	requireKeysetSigned(t, service, keys, 1, "AB>B")

	// In slot next, only destroy-next makes the damaged key removable.
	d, keys = newRotation(t, rotNew)
	d.put("gate.key.next", []byte("damaged"), 0o600)
	service, signer = keysetService(t, d)
	requireKeysetRefused(t, service, signer, keys.change(0, "A>AB"), noPrivate)
	requireKeysetRefused(t, service, signer, keys.change(1, "AB>A"), "is the next key")
	d.rotate(rotDestroyNext)
	requireKeysetSigned(t, service, keys, 1, "AB>A")
}

func TestDestroyedKeyStillRemovable(t *testing.T) {
	t.Parallel()
	for change, actions := range map[string][]RotateKeyAction{
		"AB>B": {rotNew, rotUseNext, rotDestroyOld},
		"AB>A": {rotNew, rotDestroyNext},
	} {
		d, keys := newRotation(t, actions...)
		if files := d.read(); files.OtherPrivate || files.OtherSlot != slotOld {
			t.Fatalf("%v left %+v", actions, files)
		}
		service, _ := keysetService(t, d)
		requireKeysetSigned(t, service, keys, 1, change)
	}
}

// requireRotationStopped: the signer reports want, refuses every change with
// refusal, names no path, and still signs ordinary commands.
func requireRotationStopped(t *testing.T, d keyDirectory, keys rotationKeys, service *Service, signer *countingApprovalSigner, want SigningKeys, refusal, line string) {
	t.Helper()
	want.Active = keyText(keys['A'])
	if reported, err := service.SigningKeys(); err != nil || reported != want {
		t.Errorf("SigningKeys = %+v, %v; want %+v", reported, err, want)
	}
	if got := service.SigningKeysLine(); got != "signing key "+sigwire.KeyID(keys['A'])+" active; "+line {
		t.Errorf("line %q", got)
	}
	for _, change := range keysetChanges() {
		command := keys.change(5, change)
		requireKeysetRefused(t, service, signer, command, refusal)
		_, failures := keysetAttempts(service, command)
		if text := errors.Join(failures...).Error(); strings.Contains(text, d.path) {
			t.Fatalf("a refusal names the path: %s", text)
		}
	}
	if signed, err := service.daemon.signAtV([]signRequestCmd{{Cmd: "touch /tmp/a", Host: keysetUpdateHost, User: "deploy", TTLSec: 60}}, st.T0.Unix(), true); err != nil || len(signed) != 1 {
		t.Errorf("ordinary command: %v", err)
	}
}

func TestKeysetRefusedWhileRestartPending(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew)
	service, signer := keysetService(t, d)
	requireKeysetSigned(t, service, keys, 0, "A>AB")
	d.rotate(rotUseNext)
	requireRotationStopped(t, d, keys, service, signer, SigningKeys{Restart: true}, "; restart the signer", "another key is on disk and signs after a restart")
	service, _ = keysetService(t, d) // the restart: LoadKey takes the key
	requireKeysetSigned(t, service, keys, 1, "AB>B")
}

// TestKeysetRefusedWithUnusableKeyFile: the running signer holds the last good
// copy of its key, so nothing may tell the operator to restart it.
func TestKeysetRefusedWithUnusableKeyFile(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]func(keyDirectory) error{
		"damaged":   func(d keyDirectory) error { d.put("gate.key", []byte("damaged"), 0o600); return nil },
		"gone":      func(d keyDirectory) error { return os.Remove(d.key()) },
		"open mode": func(d keyDirectory) error { return os.Chmod(d.key(), 0o644) },
		// As with another owner: this user can't open the file.
		"no access": func(d keyDirectory) error { return os.Chmod(d.key(), 0) },
		"symbolic link": func(d keyDirectory) error {
			return errors.Join(os.Rename(d.key(), d.name("moved")), os.Symlink("moved", d.key()))
		},
		"damaged after a switch": func(d keyDirectory) error {
			d.rotate(rotUseNext)
			d.put("gate.key", d.load("gate.key")[:40], 0o600)
			return nil
		},
		"seed damaged": func(d keyDirectory) error {
			key := d.load("gate.key")
			key[0] ^= 1
			d.put("gate.key", key, 0o600)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if name == "no access" && os.Geteuid() == 0 {
				t.Skip("root opens every file")
			}
			d, keys := newRotation(t, rotNew)
			service, signer := keysetService(t, d)
			if err := damage(d); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadKey(d.key()); err == nil {
				t.Fatal("the start's loader takes the file")
			}
			requireRotationStopped(t, d, keys, service, signer, SigningKeys{Unusable: true}, "can't read its key file; don't restart it", "the key file is missing or unusable: repair it before a restart")
		})
	}
}

// TestKeysetRefusedWithoutKeyFiles covers an embedder with its own Signer.
func TestKeysetRefusedWithoutKeyFiles(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew)
	signer := d.start()
	service, err := New(Config{Signer: signer, Audit: mustMemAudit(t)})
	if err != nil {
		t.Fatal(err)
	}
	requireKeysetRefused(t, service, signer, keys.change(0, "A>AB"), "rotation is off")
	if reported, err := service.SigningKeys(); err == nil {
		t.Errorf("SigningKeys = %+v", reported)
	}
}

func TestLockedSignerSignsNoKeyset(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew)
	service, signer := keysetService(t, d)
	if err := service.Lock("incident", Operator{ID: "op"}); err != nil {
		t.Fatal(err)
	}
	lines, failures := keysetAttempts(service, keys.change(0, "A>AB"))
	if len(lines) != 0 || signer.calls != 0 || len(failures) != 2 || !errors.Is(failures[0], ErrLocked) || !errors.Is(failures[1], ErrLocked) {
		t.Fatalf("locked: %d lines, %d signatures, %v", len(lines), signer.calls, failures)
	}
	if reported, err := service.SigningKeys(); err != nil || reported.Active != base64.StdEncoding.EncodeToString(keys['A']) || !reported.OtherPrivate {
		t.Errorf("SigningKeys of a locked signer = %+v, %v", reported, err)
	}
	if err := service.Unlock(Operator{ID: "op"}); err != nil {
		t.Fatal(err)
	}
	requireKeysetSigned(t, service, keys, 0, "A>AB")
}

// TestKeysetSigningKeysReport pins the JSON and the startup line.
func TestKeysetSigningKeysReport(t *testing.T) {
	t.Parallel()
	text := func(key ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(key) }
	for name, tc := range map[string]struct {
		actions    []RotateKeyAction
		json, line string
	}{
		"S0": {nil, `{"active":"<A>"}`, "signing key <a> active"},
		"S1": {[]RotateKeyAction{rotNew}, `{"active":"<A>","other":"<B>","other_slot":"next","other_private":true}`, "signing key <a> active; <b> in slot next"},
		"S3": {[]RotateKeyAction{rotNew, rotUseNext, rotDestroyOld}, `{"active":"<B>","other":"<A>","other_slot":"old"}`, "signing key <b> active; <a> in slot old (public half only)"},
	} {
		d, keys := newRotation(t, tc.actions...)
		service, _ := keysetService(t, d)
		reported, err := service.SigningKeys()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(reported)
		if err != nil {
			t.Fatal(err)
		}
		fill := strings.NewReplacer("<A>", text(keys['A']), "<B>", text(keys['B']), "<a>", sigwire.KeyID(keys['A']), "<b>", sigwire.KeyID(keys['B']))
		if got, want := string(raw), fill.Replace(tc.json); got != want {
			t.Errorf("%s: JSON %s, want %s", name, got, want)
		}
		if got, want := service.SigningKeysLine(), fill.Replace(tc.line); got != want {
			t.Errorf("%s: line %q, want %q", name, got, want)
		}
	}
}

// restartOn gives the harness the signer that a start on d would have.
func (h *slcHarness) restartOn(d keyDirectory) {
	h.signer = d.start()
	h.service.daemon.Signer, h.service.daemon.signingKeyPath = h.signer, d.key()
}

// TestKeysetLineVerifiesAtTheGate takes a rotation of two hosts through
// submit, a human approval and the claim, with the signer restart between.
func TestKeysetLineVerifiesAtTheGate(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew)
	seqs := []uint64{0, 4}
	for _, change := range []string{"A>AB", "AB>B"} {
		from, to, _ := strings.Cut(change, ">")
		h := newSLCHarness(t, st.T0, nil, nil)
		h.restartOn(d)
		// The first host has a legacy file, so its first change is at seq 0.
		draft := keysetDraft(keys.change(seqs[0], change), keys.change(seqs[1], change))
		summary := h.seedApprovedRecord(t, draft, "aaaaaaaaaaaa", 0)
		h.clock.Advance(40 * time.Second)
		raw, resp := h.claimSocket(t, draft.RequestID, summary.PlanHash)
		if resp.Claim == nil || resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 2 {
			t.Fatalf("%s: claim = %s", change, raw)
		}
		nonces := map[string]bool{}
		for i, line := range resp.Claim.Signatures {
			target, other := draft.CommandJob.Steps[i].Target, draft.CommandJob.Steps[1-i].Target
			update, err := keyset.ParseUpdateLine(line)
			if err != nil {
				t.Fatalf("%s: %v in %q", change, err, line)
			}
			current, pickup := keys.set(t, seqs[i], from), h.clock.Wall()
			next, err := keyset.VerifyUpdate(current, update, pickup, []string{target.TrustedHostFingerprint}, target.ResolvedUser)
			if err != nil {
				t.Fatalf("%s on host %d: %v", change, i, err)
			}
			if want := keys.set(t, seqs[i]+1, to); next.Seq != want.Seq || !slices.EqualFunc(next.Keys, want.Keys, func(a, b keyset.Key) bool { return a.Kid == b.Kid }) {
				t.Fatalf("%s on host %d: key set %+v", change, i, next)
			}
			if update.Payload.TS != pickup.Unix() || update.Payload.Exp != pickup.Unix()+300 {
				t.Errorf("%s: window %d..%d, want 300 s from the pickup at %d", change, update.Payload.TS, update.Payload.Exp, pickup.Unix())
			}
			nonces[update.Payload.Nonce] = true
			if _, err := keyset.VerifyUpdate(current, update, pickup, []string{other.TrustedHostFingerprint}, target.ResolvedUser); !errors.Is(err, keyset.ErrHostMismatch) {
				t.Errorf("%s: the line of host %d on another host: %v", change, i, err)
			}
			seqs[i]++
		}
		if len(nonces) != 2 {
			t.Errorf("%s: both lines have one nonce", change)
		}
		if change == "A>AB" {
			d.rotate(rotUseNext)
		}
	}
}

func TestKeysetCheckedAgainAtPickup(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		before  []RotateKeyAction
		change  string
		after   RotateKeyAction
		restart bool
	}{
		// The key to keep is no longer the one that signs. Its private half is
		// here and the line would verify, so only the second check stops it.
		"switched back":   {[]RotateKeyAction{rotNew, rotUseNext}, "AB>B", rotUseOld, true},
		"not restarted":   {[]RotateKeyAction{rotNew}, "A>AB", rotUseNext, false},
		"added key gone":  {[]RotateKeyAction{rotNew}, "A>AB", rotDestroyNext, false},
		"old key is gone": {[]RotateKeyAction{rotNew, rotUseNext}, "A>AB", rotDestroyOld, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, keys := newRotation(t, tc.before...)
			h := newSLCHarness(t, st.T0, nil, nil)
			h.restartOn(d)
			draft := keysetDraft(keys.change(2, tc.change))
			summary := h.seedApprovedRecord(t, draft, "aaaaaaaaaaaa", 0)
			d.rotate(tc.after)
			if tc.restart {
				h.restartOn(d)
			}
			raw, resp := h.claimSocket(t, draft.RequestID, summary.PlanHash)
			if resp.Claim == nil || resp.Claim.Status != ap.ClaimMaterializationError || resp.Claim.Reason != ap.MintReasonSigningFailed || len(resp.Claim.Signatures) != 0 || h.signer.calls != 0 {
				t.Fatalf("MUTATION-EFFECT keyset-change-signed-after-the-files-changed\nclaim = %s after %d signatures", raw, h.signer.calls)
			}
		})
	}
}

// TestKeysetRefusedBeforeAHuman submits jobs that this signer would not sign.
// No record exists afterwards, so no card is ever sent.
func TestKeysetRefusedBeforeAHuman(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew, rotUseNext, rotDestroyOld)
	// Anyone can sign for a low-order key. The parser accepts it as a key.
	lowOrder := make(ed25519.PublicKey, ed25519.PublicKeySize)
	d.put("gate.key.old.pub", lowOrder, 0o644)
	if files := d.read(); !files.Other.Equal(lowOrder) {
		t.Fatalf("key files = %+v", files)
	}
	keys['L'] = lowOrder
	h := newSLCHarness(t, st.T0, nil, nil)
	h.restartOn(d)
	for command, want := range map[string]string{
		keys.change(1, "LB>B"): "low-order",
		keys.change(1, "AB>B"): keysetNotOurs,
	} {
		draft := keysetDraft(command)
		_, err := h.engine.Submit(context.Background(), h.principal, draft)
		var refusal *ap.CodeError
		if !errors.As(err, &refusal) || refusal.Code != ap.CodeInvalidRequest || refusal.Field != "steps[0].exact_command" || !strings.Contains(refusal.Msg, want) {
			t.Errorf("submit = %v, want invalid_request with %q", err, want)
		}
		if record, err := h.store.Load(ap.RecordKey(h.principal, draft.RequestID)); err == nil {
			t.Errorf("a refused job left a record: %+v", record.Header)
		}
	}
}

// TestKeysetOtherKeyComparedWhenLoaded replaces the second key between the
// check and the signature, at the nonce.
func TestKeysetOtherKeyComparedWhenLoaded(t *testing.T) {
	d, keys := newRotation(t, rotNew)
	service, signer := keysetService(t, d)
	foreign, _ := goldenSignerKey()
	original := randRead
	t.Cleanup(func() { randRead = original })
	randRead = func(b []byte) (int, error) {
		d.put("gate.key.next", foreign, 0o600)
		return original(b)
	}
	line, err := service.daemon.signKeysetChange(keys.change(0, "A>AB"), keysetUpdateHost, keysetUpdateUser, st.T0.Unix(), 60)
	if line != "" || signer.calls != 0 || err == nil || !strings.Contains(err.Error(), "key files changed") {
		t.Fatalf("line %q, %d signatures, %v", line, signer.calls, err)
	}
}

// waitingWriterSigner makes a writer wait for custodyMu while its public key
// is read for the first time, which is under a read lock.
type waitingWriterSigner struct {
	crypto.Signer
	daemon *Daemon
	waited bool
}

func (s *waitingWriterSigner) Public() crypto.PublicKey {
	if !s.waited {
		s.waited = true
		go func() {
			s.daemon.custodyMu.Lock()
			s.daemon.custodyMu.Unlock() //nolint:staticcheck // only the wait matters
		}()
		for s.daemon.custodyMu.TryRLock() {
			s.daemon.custodyMu.RUnlock()
			time.Sleep(time.Millisecond)
		}
	}
	return s.Signer.Public()
}

// TestKeysetPickupWithWaitingWriter fails if a caller holds custodyMu across
// the signing of a key set change: the second read lock then never comes.
func TestKeysetPickupWithWaitingWriter(t *testing.T) {
	t.Parallel()
	d, keys := newRotation(t, rotNew)
	command := keys.change(0, "A>AB")
	for name, sign := range map[string]func(*Service) error{
		"local": func(s *Service) error {
			_, err := s.daemon.signAtV([]signRequestCmd{{Cmd: command, Host: keysetUpdateHost, User: "deploy", TTLSec: 60}}, st.T0.Unix(), true)
			return err
		},
		"hosted": func(s *Service) error {
			_, err := s.SignApprovedV([]HostedSignCommand{{Cmd: command, HostKeyFP: keysetUpdateHost, User: "deploy", TTLSeconds: 60}}, st.T0, true)
			return err
		},
	} {
		service, signer := keysetService(t, d)
		waiting := &waitingWriterSigner{Signer: signer, daemon: service.daemon}
		service.daemon.Signer = waiting
		done := make(chan error, 1)
		go func() { done <- sign(service) }()
		select {
		case err := <-done:
			if err != nil || !waiting.waited {
				t.Errorf("%s: %v (a writer waited: %v)", name, err, waiting.waited)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: deadlock behind a waiting writer", name)
		}
	}
}

// TestKeysetSignatureOfAnotherKeyRefused: RotateTo installs another key after
// the check. The check of the finished line refuses it.
func TestKeysetSignatureOfAnotherKeyRefused(t *testing.T) {
	d, keys := newRotation(t, rotNew)
	service, signer := keysetService(t, d)
	foreign, _ := goldenSignerKey()
	original := randRead
	t.Cleanup(func() { randRead = original })
	randRead = func(b []byte) (int, error) {
		if err := service.RotateTo(foreign); err != nil {
			t.Error(err)
		}
		return original(b)
	}
	line, err := service.daemon.signKeysetChange(keys.change(0, "A>AB"), keysetUpdateHost, keysetUpdateUser, st.T0.Unix(), 60)
	if line != "" || signer.calls != 0 || !errors.Is(err, keyset.ErrUnknownKid) {
		t.Fatalf("line %q, %d signatures of the checked key, %v", line, signer.calls, err)
	}
}
