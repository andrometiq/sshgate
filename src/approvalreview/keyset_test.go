package approvalreview

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/redact"
)

func randomKey(rng *rand.ChaCha8) ed25519.PublicKey {
	key := make([]byte, ed25519.PublicKeySize)
	rng.Read(key)
	return key
}

func keyText(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }

// keysetPlan is a key set job with one step per target.
func keysetPlan(t testing.TB, reason string, targets []approvalplan.RouteSnapshot, changes ...approvalplan.KeysetChange) approvalplan.ApprovalPlanV1 {
	t.Helper()
	p := loadPlan(t, "write")
	p.Rationale, p.Coordinator, p.MintAtPickup = reason, approvalplan.CoordinatorInProcessSync, true
	job := approvalplan.CommandJob{StopPolicy: approvalplan.StopNever}
	for i, target := range targets {
		cmd := changes[i%len(changes)].String()
		job.Steps = append(job.Steps, approvalplan.Step{
			Ordinal: i + 1, Route: approvalplan.RouteSignedAdmin, Target: target, RegistryEntryDigest: target.Digest(),
			ExactCommand: cmd, CommandSHA256: sha256Hex(cmd), SignatureTTLSeconds: approvalplan.MaxKeysetTTLSeconds,
		})
	}
	p.CommandJob = &job
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return p
}

// keysetTargets is n servers named after the write plan's.
func keysetTargets(t testing.TB, n int) []approvalplan.RouteSnapshot {
	t.Helper()
	out := make([]approvalplan.RouteSnapshot, n)
	for i := range out {
		out[i] = loadPlan(t, "write").CommandJob.Steps[0].Target
		out[i].ServerAlias = fmt.Sprintf("web-%d", i+1)
	}
	return out
}

func TestKeysetCardShowsFullKeys(t *testing.T) {
	t.Parallel()
	rng := rand.NewChaCha8([32]byte{1})
	targets := keysetTargets(t, 1)
	for range 100 {
		a, b := randomKey(rng), randomKey(rng)
		for _, c := range []struct {
			change  approvalplan.KeysetChange
			changed string
			to      string
		}{
			{approvalplan.KeysetChange{From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, b}}, "ADD key: " + keyText(b), keyText(a) + " and " + keyText(b)},
			{approvalplan.KeysetChange{Seq: 1, From: []ed25519.PublicKey{a, b}, To: []ed25519.PublicKey{b}}, "REMOVE key: " + keyText(a), keyText(b)},
		} {
			snap := mustSnapshot(t, keysetPlan(t, "Rotate the signing key", targets, c.change))
			if d := snap.Steps[0].Command; d.HiddenBytes != 0 || renderDisplay(d) != c.change.String() || d.SHA256 != sha256Hex(c.change.String()) || d.Bytes != len(c.change.String()) {
				t.Fatalf("command display %+v", d)
			}
			r := render(t, snap, readyAssist())
			for name, text := range map[string]string{"part 1": r.parts[0], "preparing card": r.preparing, "decision card": r.ready, "hosted view": strings.Join(r.view.Headlines, "\n")} {
				for _, want := range []string{c.changed + "\n", "\nAfter this they accept signatures by: " + c.to} {
					if !strings.Contains(text, want) {
						t.Fatalf("%s lacks %q:\n%s", name, want, text)
					}
				}
			}
			if !strings.Contains(strings.Join(r.parts, "\n"), LabelExactCommand+":\n"+QuotePrefix+c.change.String()) || r.view.Items[0].Text != c.change.String() {
				t.Fatalf("the exact command is not shown whole:\n%s", strings.Join(r.parts, "\n"))
			}
			for _, text := range r.texts() {
				if strings.Contains(text, approvalplan.GlyphHiddenOpen) {
					t.Fatalf("a hidden span reached a surface:\n%s", text)
				}
			}
		}
	}
}

func TestOnlyParsedKeysetIsUnredacted(t *testing.T) {
	t.Parallel()
	rng := rand.NewChaCha8([32]byte{2})
	salt := testSalt()
	hides := func(s string) bool {
		result, ok := safeRedactSpans(s, salt, testRules)
		if !ok {
			t.Fatal("no spans")
		}
		return result.HiddenBytes > 0
	}
	target := keysetTargets(t, 1)[0]
	tried := 0
	for range 40 {
		a, b := randomKey(rng), randomKey(rng)
		change := approvalplan.KeysetChange{From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, b}}
		cmd := change.String()
		if !hides(cmd) {
			continue
		}
		tried++
		// The plan refuses all of these but the last; the display must not
		// depend on it.
		for name, near := range map[string]string{
			"trailing space":  cmd + " ",
			"command after":   cmd + "; id",
			"leading zero":    strings.Replace(cmd, "seq=0", "seq=00", 1),
			"two keys at 0":   approvalplan.KeysetChange{From: []ed25519.PublicKey{a, b}, To: []ed25519.PublicKey{a}}.String(),
			"no change":       approvalplan.KeysetChange{Seq: 1, From: []ed25519.PublicKey{a, b}, To: []ed25519.PublicKey{a, b}}.String(),
			"extra field":     cmd + " password=" + keyText(a),
			"ordinary write":  "echo " + strings.TrimPrefix(cmd, "SSHGATE_KEYSET "),
			"quoted in write": "echo '" + cmd + "'",
		} {
			if !hides(near) {
				continue
			}
			b := &builder{salt: salt, rules: testRules}
			got := b.steps([]approvalplan.Step{{Ordinal: 1, Route: approvalplan.RouteSignedAdmin, Target: target, ExactCommand: near, SignatureTTLSeconds: 300}})[0]
			if errors.Is(b.err, redact.ErrHiddenCode) {
				continue // no display at all
			}
			if b.err != nil {
				t.Fatal(b.err)
			}
			// The display shows a key that looks like words.
			if want, err := redact.RedactCommand(near, salt, testRules); err != nil || got.KeysetChange || got.Command.HiddenBytes != want.HiddenBytes {
				t.Fatalf("MUTATION-EFFECT keyset-text-displayed-unredacted\n%s: %+v", name, got)
			}
		}
		// A v1 request never signs the verb, so it gets no exception.
		req := legacyBase()
		req.Commands = []LegacyCommand{{Server: "web-1", HostFingerprint: fpWeb, Command: cmd, TTLSeconds: 60}}
		if snap, err := BuildLegacySnapshot(req, saltPointer(), testRules); !errors.Is(err, redact.ErrHiddenCode) {
			t.Fatalf("a legacy request is displayed: %+v %v", snap, err)
		}
	}
	if tried < 10 {
		t.Fatalf("the detectors hid something in only %d of 40 commands", tried)
	}
}

func TestLargestKeysetJobFitsTheCard(t *testing.T) {
	t.Parallel()
	rng := rand.NewChaCha8([32]byte{3})
	keys := []ed25519.PublicKey{randomKey(rng), randomKey(rng), randomKey(rng), randomKey(rng)}
	targets := make([]approvalplan.RouteSnapshot, approvalplan.MaxSteps)
	for i := range targets {
		sum := sha256.Sum256([]byte{byte(i)})
		targets[i] = keysetTargets(t, 1)[0]
		targets[i].ServerAlias = strings.Repeat("a", approvalplan.MaxAliasBytes-2) + fmt.Sprintf("%02d", i)
		targets[i].ResolvedHost = strings.Repeat("h", approvalplan.MaxHostBytes)
		targets[i].ResolvedUser = strings.Repeat("u", approvalplan.MaxUserBytes)
		targets[i].ResolvedPort = 65535
		targets[i].TrustedHostFingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	const maxSeq = 1<<53 - 1
	// Every name on the list is as long as it can be, and none is the client's.
	check := &approvalplan.ServerCheck{Digest: strings.Repeat("a", 64)}
	for i := range targets {
		check.Targets = append(check.Targets, approvalplan.CheckedServer{Step: i + 1,
			Names: []string{longName(i)}, CalledAs: strings.Repeat("c", approvalplan.MaxServerNameBytes-2) + fmt.Sprintf("%02d", i)})
	}
	for name, change := range map[string]approvalplan.KeysetChange{
		"two keys, add":     {Seq: maxSeq, From: keys[:1], To: keys[:2]},
		"four keys, add":    {Seq: maxSeq, From: keys[:3], To: keys},
		"four keys, remove": {Seq: maxSeq, From: keys, To: keys[:3]},
	} {
		plan := keysetPlan(t, strings.Repeat("r", approvalplan.MaxRationaleBytes), targets, change)
		largestKeysetCard(t, name+", names not checked", plan, targets)
		largestKeysetCard(t, name+", names checked", withCheck(t, plan, check), targets)
		// Not even the longest name of a hosted client may stop a rotation.
		plan.RequesterPrincipal = strings.Repeat("p", approvalplan.MaxPrincipalBytes)
		largestKeysetCard(t, name+", names not checked, hosted", withCheck(t, plan, nil), targets)
		largestKeysetCard(t, name+", names checked, hosted", withCheck(t, plan, check), targets)
	}
}

func largestKeysetCard(t *testing.T, name string, plan approvalplan.ApprovalPlanV1, targets []approvalplan.RouteSnapshot) {
	t.Helper()
	r := render(t, mustSnapshot(t, plan), readyAssist())
	checkTelegramShape(t, r)
	if n := len(r.snapshotRaw); n > approvalplan.ReviewSnapshotMax {
		t.Errorf("%s: the snapshot is %d bytes", name, n)
	}
	all := strings.Join(r.parts, "\n")
	for i, target := range targets {
		if !strings.Contains(all, routeText(Route{Alias: target.ServerAlias, User: target.ResolvedUser, Host: target.ResolvedHost, Port: 65535, Fingerprint: target.TrustedHostFingerprint})) {
			t.Errorf("%s: no part shows the route of step %d whole", name, i+1)
		}
		if plan.ServerCheck != nil && !strings.Contains(all, "\nServer on your list: "+longName(i)+"\n⚠️ The requesting machine calls it \"") {
			t.Errorf("%s: no part shows the server of step %d", name, i+1)
		}
	}
	if first := r.view.Headlines[0]; plan.ServerCheck != nil && strings.Count(first, "nnn, s")+1 != len(targets) {
		t.Errorf("%s: the first line doesn't name every server: %s", name, first)
	}
	if n := len(r.preparing) + surroundingBytes; n > PartBytes {
		t.Errorf("%s: the decision card with a surface's own lines is %d bytes", name, n)
	}
	t.Logf("%s: %d parts, card %d bytes, snapshot %d bytes, first line %d bytes", name, len(r.parts), len(r.preparing), len(r.snapshotRaw), len(r.view.Headlines[0]))
}

func TestKeysetCard_Golden(t *testing.T) {
	t.Parallel()
	rng := rand.NewChaCha8([32]byte{4})
	a, b := randomKey(rng), randomKey(rng)
	targets := keysetTargets(t, 2)
	targets[1].ResolvedUser = "user@example.test"
	for name, c := range map[string]struct {
		reason  string
		changes []approvalplan.KeysetChange
	}{
		"keyset-add": {"sshgate keyset init: add a signing key", []approvalplan.KeysetChange{
			{From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, b}}, {Seq: 4, From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, b}}}},
		"keyset-remove": {"sshgate keyset prune: remove a signing key", []approvalplan.KeysetChange{
			{Seq: 1, From: []ed25519.PublicKey{a, b}, To: []ed25519.PublicKey{b}}, {Seq: 5, From: []ed25519.PublicKey{b, a}, To: []ed25519.PublicKey{b}}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := render(t, mustSnapshot(t, keysetPlan(t, c.reason, targets, c.changes...)), readyAssist())
			checkGolden(t, name, r.golden())
			checkTelegramShape(t, r)
		})
	}
}

// TestKeysetSnapshotMustParse feeds stored snapshots whose flag, command or
// siblings don't match the headline that the flag produces.
func TestKeysetSnapshotMustParse(t *testing.T) {
	t.Parallel()
	rng := rand.NewChaCha8([32]byte{5})
	a, b, c := randomKey(rng), randomKey(rng), randomKey(rng)
	add := approvalplan.KeysetChange{From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, b}}
	good := mustSnapshot(t, keysetPlan(t, "Rotate the signing key", keysetTargets(t, 2), add))
	decode := func(edit func(*ReviewSnapshot)) error {
		s := good
		s.Steps = slices.Clone(good.Steps)
		edit(&s)
		raw, err := approvalplan.Canonical(s)
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeSnapshot(json.RawMessage(raw))
		return err
	}
	show := func(s string) Display {
		return Display{Segments: []Segment{{Text: s}}, Bytes: len(s), SHA256: sha256Hex(s)}
	}
	if err := decode(func(*ReviewSnapshot) {}); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*ReviewSnapshot){
		"another command": func(s *ReviewSnapshot) { s.Steps[1].Command = show("systemctl restart nginx") },
		"near miss":       func(s *ReviewSnapshot) { s.Steps[0].Command = show(add.String() + " ") },
		"hidden bytes": func(s *ReviewSnapshot) {
			s.Steps[0].Command = Display{Segments: []Segment{{Text: "SSHGATE_KEYSET seq=0 from="}, {Hidden: 44, RuleIDs: []string{"entropy"}}}, Bytes: 70, HiddenBytes: 44, SHA256: sha256Hex("x")}
		},
		"another to": func(s *ReviewSnapshot) {
			s.Steps[1].Command = show(approvalplan.KeysetChange{From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, c}}.String())
		},
		"another direction": func(s *ReviewSnapshot) {
			s.Steps[1].Command = show(approvalplan.KeysetChange{Seq: 1, From: []ed25519.PublicKey{a, b, c}, To: []ed25519.PublicKey{a, b}}.String())
		},
		"another removed key": func(s *ReviewSnapshot) {
			s.Steps[0].Command = show(approvalplan.KeysetChange{Seq: 1, From: []ed25519.PublicKey{a, b}, To: []ed25519.PublicKey{a}}.String())
			s.Steps[1].Command = show(approvalplan.KeysetChange{Seq: 1, From: []ed25519.PublicKey{a, c}, To: []ed25519.PublicKey{a}}.String())
		},
		"flag on one step only": func(s *ReviewSnapshot) { s.Steps[1].KeysetChange = false },
		"flag missing in front": func(s *ReviewSnapshot) { s.Steps[0].KeysetChange = false },
		"write route":           func(s *ReviewSnapshot) { s.Steps[0].Route = approvalplan.RouteSignedWrite },
		"legacy":                func(s *ReviewSnapshot) { s.Legacy, s.PlanHash = true, "" },
	} {
		if err := decode(edit); err == nil {
			t.Errorf("%s: the snapshot decodes", name)
		}
	}
}

func TestV1CardNamesTheAccountGap(t *testing.T) {
	t.Parallel()
	const line = "Not bound to one account: the signature is valid for every account of this server that trusts this signer."
	for _, c := range goldenCases(t) {
		want := c.name == "legacy-sign" || c.name == "legacy-update-malformed" || c.name == "legacy-transfer" ||
			c.name == "update" || c.name == "revoke"
		r := render(t, c.snap, readyAssist())
		for name, text := range map[string]string{"part 1": r.parts[0], "decision card": r.ready, "hosted view": strings.Join(r.view.Headlines, "\n")} {
			if got := strings.Count(text, line); (got == 1) != want || got > 1 {
				t.Errorf("%s, %s: the account line stands %d times, want it: %v", c.name, name, got, want)
			}
		}
	}
}
