package approvalplan

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// testKey is the n-th fixture public key: 32 arbitrary bytes, as the command
// form asks for no more.
func testKey(n int) ed25519.PublicKey {
	sum := sha256.Sum256([]byte("key " + strconv.Itoa(n)))
	return sum[:]
}

func b64(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }

func keysetCommand(seq string, from, to []int) string {
	join := func(ns []int) string {
		out := make([]string, len(ns))
		for i, n := range ns {
			out[i] = b64(testKey(n))
		}
		return strings.Join(out, ",")
	}
	return "SSHGATE_KEYSET seq=" + seq + " from=" + join(from) + " to=" + join(to)
}

func TestKeysetChangeRoundTrip(t *testing.T) {
	t.Parallel()
	const maxSeq = "9007199254740991"
	good := []struct {
		name, seq string
		from, to  []int
		changed   int
		added     bool
	}{
		{"add to a legacy file", "0", []int{1}, []int{1, 2}, 2, true},
		{"add", "7", []int{1}, []int{1, 2}, 2, true},
		{"add the fourth", maxSeq, []int{3, 1, 2}, []int{3, 1, 2, 4}, 4, true},
		{"remove the first", "1", []int{1, 2}, []int{2}, 1, false},
		{"remove the last", "1", []int{1, 2}, []int{1}, 2, false},
		{"remove from the middle", "12", []int{1, 2, 3, 4}, []int{1, 3, 4}, 2, false},
	}
	for _, c := range good {
		cmd := keysetCommand(c.seq, c.from, c.to)
		got, ok := ParseKeysetChange(cmd)
		if !ok || got.String() != cmd {
			t.Errorf("%s: ParseKeysetChange(%q) = %+v, %v", c.name, cmd, got, ok)
			continue
		}
		if strconv.FormatUint(got.Seq, 10) != c.seq || len(got.From) != len(c.from) || len(got.To) != len(c.to) {
			t.Errorf("%s: parsed %+v", c.name, got)
		}
		if key, added := got.Changed(); !bytes.Equal(key, testKey(c.changed)) || added != c.added {
			t.Errorf("%s: Changed() = %x, %v", c.name, key, added)
		}
		if err := ValidateStepBytes(RouteSignedAdmin, cmd); err != nil {
			t.Errorf("%s: ValidateStepBytes = %v", c.name, err)
		}
		if ttl := MaxStepTTL(RouteSignedAdmin, cmd); ttl != 300 {
			t.Errorf("%s: MaxStepTTL = %d", c.name, ttl)
		}
	}

	add := keysetCommand("0", []int{1}, []int{1, 2})
	one := b64(testKey(1))
	// The last character before the padding holds four bits, so its low two are
	// spare: another spelling of the same key.
	alias := one[:42] + string(one[42]+1) + "="
	if key, err := base64.StdEncoding.DecodeString(alias); err != nil || !bytes.Equal(key, testKey(1)) {
		t.Fatalf("alias spelling: %x, %v", key, err)
	}
	bad := map[string]string{
		"empty":                 "",
		"verb only":             "SSHGATE_KEYSET",
		"status probe":          "SSHGATE_KEYSET_STATUS",
		"trailing space":        add + " ",
		"trailing newline":      add + "\n",
		"trailing command":      add + "; id",
		"leading space":         " " + add,
		"double space":          strings.Replace(add, " from=", "  from=", 1),
		"tab":                   strings.Replace(add, " from=", "\tfrom=", 1),
		"extra field":           add + " note=x",
		"swapped fields":        "SSHGATE_KEYSET seq=0 to=" + one + "," + b64(testKey(2)) + " from=" + one,
		"leading zero":          keysetCommand("01", []int{1}, []int{1, 2}),
		"plus sign":             keysetCommand("+1", []int{1}, []int{1, 2}),
		"negative":              keysetCommand("-1", []int{1}, []int{1, 2}),
		"no seq":                keysetCommand("", []int{1}, []int{1, 2}),
		"seq over the bound":    keysetCommand("9007199254740992", []int{1}, []int{1, 2}),
		"legacy with two keys":  keysetCommand("0", []int{1, 2}, []int{1}),
		"same set":              keysetCommand("1", []int{1, 2}, []int{1, 2}),
		"reordered":             keysetCommand("1", []int{1, 2}, []int{2, 1}),
		"replaced":              keysetCommand("1", []int{1}, []int{2}),
		"added in front":        keysetCommand("1", []int{1}, []int{2, 1}),
		"two added":             keysetCommand("1", []int{1}, []int{1, 2, 3}),
		"two removed":           keysetCommand("1", []int{1, 2, 3}, []int{1}),
		"removed and reordered": keysetCommand("1", []int{1, 2, 3}, []int{3, 1}),
		"removed and replaced":  keysetCommand("1", []int{1, 2, 3}, []int{1, 4}),
		"emptied":               keysetCommand("1", []int{1}, nil),
		"from nothing":          keysetCommand("1", nil, []int{1}),
		"five keys":             keysetCommand("1", []int{1, 2, 3, 4}, []int{1, 2, 3, 4, 5}),
		"duplicate added":       keysetCommand("1", []int{1, 2}, []int{1, 2, 1}),
		"duplicate in from":     keysetCommand("1", []int{1, 1}, []int{1}),
		"unpadded key":          strings.Replace(add, one, strings.TrimSuffix(one, "="), 1),
		"other spelling":        strings.ReplaceAll(add, one, alias),
		"newline in a key":      strings.Replace(add, one, one[:10]+"\n"+one[10:], 1),
		"short key":             strings.ReplaceAll(add, one, base64.StdEncoding.EncodeToString(testKey(1)[:31])),
		"empty key":             add + ",",
	}
	for name, cmd := range bad {
		if got, ok := ParseKeysetChange(cmd); ok {
			t.Errorf("%s: ParseKeysetChange(%q) accepted %+v", name, cmd, got)
		}
		if err := ValidateStepBytes(RouteSignedAdmin, cmd); err == nil {
			t.Errorf("%s: signed_admin accepted %q", name, cmd)
		}
	}
	for _, r := range []Route{RouteUnsignedRead, RouteSignedWrite, RouteSignedReveal} {
		if err := ValidateStepBytes(r, add); codeOf(err) != CodeReservedVerb {
			t.Errorf("%s: ValidateStepBytes = %v, want reserved_verb", r, err)
		}
	}
}

var keysetGrammar = regexp.MustCompile(`^SSHGATE_KEYSET seq=(0|[1-9][0-9]{0,15}) from=[A-Za-z0-9+/]{43}=(,[A-Za-z0-9+/]{43}=){0,3} to=[A-Za-z0-9+/]{43}=(,[A-Za-z0-9+/]{43}=){0,3}$`)

func FuzzParseKeysetChange(f *testing.F) {
	for _, s := range []string{
		"", "SSHGATE_KEYSET", "SSHGATE_KEYSET seq= from= to=",
		keysetCommand("0", []int{1}, []int{1, 2}), keysetCommand("9007199254740991", []int{1, 2, 3}, []int{1, 2, 3, 4}),
		keysetCommand("3", []int{1, 2}, []int{2}), keysetCommand("3", []int{1, 2}, []int{2, 1}),
		keysetCommand("3", []int{1, 1}, []int{1}), keysetCommand("03", []int{1}, []int{1, 2}) + " ",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		change, ok := ParseKeysetChange(cmd)
		if !ok {
			return
		}
		if change.String() != cmd || !keysetGrammar.MatchString(cmd) {
			t.Fatalf("accepted %q, which reads back as %q", cmd, change.String())
		}
		texts := func(keys []ed25519.PublicKey) []string {
			var out []string
			for _, k := range keys {
				out = append(out, b64(k))
			}
			return out
		}
		from, to := texts(change.From), texts(change.To)
		key, added := change.Changed()
		smaller, larger := to, from
		if added {
			smaller, larger = from, to
		}
		at := slices.Index(larger, b64(key))
		if at < 0 || slices.Contains(smaller, b64(key)) || !slices.Equal(slices.Delete(slices.Clone(larger), at, at+1), smaller) || (added && at != len(larger)-1) {
			t.Fatalf("%q: Changed() = %s, %v", cmd, b64(key), added)
		}
	})
}

// keysetDraft is a valid key set job, one step per command on its own host.
func keysetDraft(cmds ...string) ApprovalDraft {
	steps := make([]Step, len(cmds))
	for i, cmd := range cmds {
		steps[i] = step(i+1, RouteSignedAdmin, cmd, 300, route(fmt.Sprintf("web-%d", i+1), fpA))
	}
	d := jobDraft(idOne, "sshgate keyset init: add a signing key", CoordinatorInProcessSync, steps...)
	d.CommandJob.StopPolicy, d.MintAtPickup = StopNever, true
	return d
}

func TestKeysetJobRules(t *testing.T) {
	t.Parallel()
	add := keysetCommand("0", []int{1}, []int{1, 2})
	laterAdd := keysetCommand("5", []int{1}, []int{1, 2})
	remove := keysetCommand("3", []int{1, 2, 3}, []int{1, 2})
	check := func(name string, d ApprovalDraft, want bool) {
		t.Helper()
		if err := d.Validate(); (err == nil) != want {
			t.Errorf("MUTATION-EFFECT keyset-job-draft %s\nvalidation = %v, want accepted=%v", name, err, want)
		}
		if err := freeze(d, "local-uid:1000", "").Validate(); (err == nil) != want {
			t.Errorf("MUTATION-EFFECT keyset-job-plan %s\nvalidation = %v, want accepted=%v", name, err, want)
		}
	}
	check("one step", keysetDraft(add), true)
	check("two hosts", keysetDraft(add, laterAdd), true)
	check("32 hosts", keysetDraft(slices.Repeat([]string{add}, 32)...), true)
	check("removals", keysetDraft(remove, remove), true)

	check("33 steps", keysetDraft(slices.Repeat([]string{add}, 33)...), false)
	check("mixed directions", keysetDraft(add, remove), false)
	check("mixed directions, removal first", keysetDraft(remove, add), false)
	check("different removed key", keysetDraft(remove, keysetCommand("3", []int{1, 2, 4}, []int{1, 2})), false)
	check("different to", keysetDraft(add, keysetCommand("0", []int{1}, []int{1, 3})), false)
	check("same added key, another to", keysetDraft(add, keysetCommand("0", []int{3}, []int{3, 2})), false)
	check("other key order in to", keysetDraft(add, keysetCommand("0", []int{2}, []int{2, 1})), false)
	for name, other := range map[string]Step{
		"a write":  step(2, RouteSignedWrite, "systemctl restart nginx", 60, route("web-2", fpA)),
		"a read":   step(2, RouteUnsignedRead, "df -h", 0, route("web-2", fpA)),
		"a reveal": step(2, RouteSignedReveal, "cat /etc/app/token", 60, route("web-2", fpA)),
		"a revoke": step(2, RouteSignedAdmin, "SSHGATE_REVOKE", 60, route("web-2", fpA)),
		"an update": step(2, RouteSignedAdmin, "SSHGATE_UPDATE "+strings.Repeat("ab", 32), 300,
			route("web-2", fpA)),
	} {
		d := keysetDraft(add)
		d.CommandJob.Steps = append(d.CommandJob.Steps, other)
		check("mixed with "+name, d, false)
		d = keysetDraft(add, add)
		other.Ordinal = 1
		d.CommandJob.Steps[0] = other
		check("mixed with "+name+" in front", d, false)
	}
	for _, n := range []int{1, 2} {
		with := func(edit func(*ApprovalDraft)) ApprovalDraft {
			d := keysetDraft(slices.Repeat([]string{add}, n)...)
			edit(&d)
			return d
		}
		check(fmt.Sprintf("%d steps, executor coordinator", n), with(func(d *ApprovalDraft) {
			d.Coordinator, d.CommandJob.MaxOutputBytes = CoordinatorExecutor, 4096
		}), false)
		for _, policy := range []StopPolicy{StopClassDefaultWritesOnly, StopAnyNonzero} {
			check(fmt.Sprintf("%d steps, stop policy %s", n, policy), with(func(d *ApprovalDraft) { d.CommandJob.StopPolicy = policy }), false)
		}
		check(fmt.Sprintf("%d steps, no pickup", n), with(func(d *ApprovalDraft) { d.MintAtPickup = false }), false)
		check(fmt.Sprintf("%d steps, 301 s", n), with(func(d *ApprovalDraft) { d.CommandJob.Steps[0].SignatureTTLSeconds = 301 }), false)
		check(fmt.Sprintf("%d steps, write route", n), with(func(d *ApprovalDraft) {
			d.CommandJob.Steps[0].Route, d.CommandJob.Steps[0].SignatureTTLSeconds = RouteSignedWrite, 60
		}), false)
	}
}

func TestGrantNeverCoversKeyset(t *testing.T) {
	t.Parallel()
	byName := map[string]ApprovalPlanV1{}
	for _, f := range fixtures() {
		byName[f.name] = f.plan
	}
	cmd := keysetCommand("0", []int{1}, []int{1, 2})
	record := func(d ApprovalDraft) R1 { return frozenR1(t, freeze(d, "local-uid:1000", ""), 1, "x", reviewOK) }
	write := record(jobDraft(idTwo, "x", CoordinatorInProcessSync, step(1, RouteSignedWrite, "systemctl restart worker", 60, route("web-1", fpA))))
	grantAll := byName["grant-all"]
	all := *grantAll.StandingGrant
	all.Alias, all.TrustedHostFingerprint = "web-1", fpA
	grantAll.StandingGrant = &all
	// No validator admits this one; the coverage check must not rely on that.
	grantListed := byName["grant-commands"]
	listed := *grantListed.StandingGrant
	listed.Commands = append(slices.Clone(listed.Commands), cmd)
	grantListed.StandingGrant = &listed
	for _, g := range []*StandingGrant{&all, &listed} {
		g.RegistryEntryDigest = route("web-1", fpA).Digest()
	}
	if err := grantListed.Validate(); codeOf(err) != CodeReservedVerb {
		t.Errorf("a grant that lists the verb: %v, want reserved_verb", err)
	}
	if err := ValidateGrantEntry(cmd); codeOf(err) != CodeReservedVerb {
		t.Errorf("ValidateGrantEntry = %v, want reserved_verb", err)
	}
	for name, plan := range map[string]ApprovalPlanV1{"scope all": grantAll, "scope commands": grantListed} {
		grant := frozenR1(t, plan, 1, "x", reviewOK)
		if !GrantCovers(grant, write) {
			t.Errorf("%s: the grant does not even cover an ordinary write", name)
		}
		for _, n := range []int{1, 2} {
			rec := record(keysetDraft(slices.Repeat([]string{cmd}, n)...))
			for i := range rec.Payload.Plan.CommandJob.Steps {
				rec.Payload.Plan.CommandJob.Steps[i].Target = route("web-1", fpA)
			}
			for _, r := range []Route{RouteSignedAdmin, RouteSignedWrite, RouteUnsignedRead} {
				rec.Payload.Plan.CommandJob.Steps[n-1].Route = r
				if GrantCovers(grant, rec) {
					t.Errorf("%s: covers a key set step on %s", name, r)
				}
			}
		}
	}
}

const testKid = "93151626bd44c0d8"

func keysetLine(payload string, sigs int) string {
	line := "SSHGATE_KEYSET " + base64.RawURLEncoding.EncodeToString([]byte(payload))
	for range sigs {
		line += " " + testKid + ":" + strings.Repeat("Ab-_", 21) + "Qg"
	}
	return line
}

func TestKeysetSignatureFormOnlyOnKeysetStep(t *testing.T) {
	t.Parallel()
	envelope := "SSHGATE_SIG:" + strings.Repeat("Ab-_", 21) + "Qg:eyJjbWQiOiJ4In0"
	accepts := func(d ApprovalDraft, signature string) bool {
		t.Helper()
		rec := frozenR1(t, freeze(d, "local-uid:1000", ""), 1, "x", reviewOK)
		rec.Header.Mint = &MintSlot{State: MintSignatures}
		if err := rec.Payload.validate(rec.Header); err != nil {
			t.Fatal(err)
		}
		rec.Payload.Signatures = []string{signature}
		return rec.Payload.validate(rec.Header) == nil
	}
	keyset := keysetDraft(keysetCommand("0", []int{1}, []int{1, 2}))
	write := jobDraft(idOne, "x", CoordinatorInProcessSync, step(1, RouteSignedWrite, "systemctl restart nginx", 60, route("web-1", fpA)))
	revoke := jobDraft(idOne, "x", CoordinatorInProcessSync, step(1, RouteSignedAdmin, "SSHGATE_REVOKE", 60, route("web-1", fpA)))
	one, two := keysetLine(`{"v":1}`, 1), keysetLine(`{"v":1}`, 2)
	for _, line := range []string{one, two} {
		if !accepts(keyset, line) {
			t.Errorf("a key set step refuses %q", line)
		}
		if accepts(write, line) || accepts(revoke, line) {
			t.Errorf("another step accepts %q", line)
		}
	}
	if accepts(keyset, envelope) {
		t.Error("a key set step accepts a command envelope")
	}
	if !accepts(write, envelope) || !accepts(revoke, envelope) {
		t.Error("another step refuses its envelope")
	}
	for name, line := range map[string]string{
		"no signature":     keysetLine(`{"v":1}`, 0),
		"three signatures": keysetLine(`{"v":1}`, 3),
		"double space":     strings.Replace(one, " "+testKid, "  "+testKid, 1),
		"leading space":    " " + one,
		"trailing space":   one + " ",
		"newline":          one + "\n",
		"empty payload":    keysetLine("", 1),
		"padded payload":   strings.Replace(one, " "+testKid, "= "+testKid, 1),
		"upper-case kid":   strings.Replace(one, testKid, strings.ToUpper(testKid), 1),
		"short kid":        strings.Replace(one, testKid, testKid[1:], 1),
		"short signature":  one[:len(one)-1],
		"no kid":           strings.Replace(one, testKid+":", "", 1),
		"status verb":      strings.Replace(one, "SSHGATE_KEYSET ", "SSHGATE_KEYSET_STATUS ", 1),
		"command appended": one + " " + keysetCommand("0", []int{1}, []int{1, 2}),
	} {
		if accepts(keyset, line) || ValidKeysetLine(line) {
			t.Errorf("%s: accepted %q", name, line)
		}
	}
}

// TestLongestKeysetLineFitsTheRecord builds the payload by hand, with every
// field at its longest and the account that src/keyset adds to it.
func TestLongestKeysetLineFitsTheRecord(t *testing.T) {
	t.Parallel()
	const maxSeq = "9007199254740991"
	user := `,"user":"` + strings.Repeat("u", MaxUserBytes) + `"`
	if len(user) != 74 {
		t.Fatalf("the user field is %d bytes", len(user))
	}
	for keys := 2; keys <= maxKeysetKeys; keys++ {
		to := make([]int, keys)
		var members []string
		for i := range to {
			to[i] = i + 1
			members = append(members, `{"kid":"`+testKid+`","role":"sign","pub":"`+b64(testKey(i+1))+`"}`)
		}
		payload := `{"v":1,"host":"` + fpA + `"` + user + `,"prev_seq":` + maxSeq + `,"prev_digest":"` + digestA +
			`","seq":9007199254740992,"ts":9999999999,"exp":9999999999,"nonce":"AAECAwQFBgcICQoLDA0ODw","keys":[` + strings.Join(members, ",") + `]}`
		line := keysetLine(payload, 2)
		cmd := keysetCommand(maxSeq, to[:keys-1], to)
		if max := maxSignatureLen(cmd, fpA); len(line) > max {
			t.Errorf("%d keys: the line is %d bytes; the record admits %d", keys, len(line), max)
		} else {
			t.Logf("%d keys: line %d bytes, bound %d", keys, len(line), max)
		}
		rec := frozenR1(t, freeze(keysetDraft(cmd), "local-uid:1000", ""), 1, "x", reviewOK)
		rec.Header.Mint, rec.Payload.Signatures = &MintSlot{State: MintSignatures}, []string{line}
		if err := rec.Payload.validate(rec.Header); err != nil {
			t.Errorf("%d keys: %v", keys, err)
		}
	}
}

// TestKeysetChangeRandomSets checks the add and remove rule on random sets
// against a direct reading of it.
func TestKeysetChangeRandomSets(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	accepted := 0
	for range 20000 {
		pick := func() []int { return rng.Perm(4)[:1+rng.IntN(4)] }
		from, to := pick(), pick()
		want := len(to) == len(from)+1 && slices.Equal(to[:len(from)], from)
		for i := range from {
			want = want || (len(to) > 0 && slices.Equal(slices.Delete(slices.Clone(from), i, i+1), to))
		}
		if _, ok := ParseKeysetChange(keysetCommand("9", from, to)); ok != want {
			t.Fatalf("from %v to %v: accepted=%v, want %v", from, to, ok, want)
		}
		if want {
			accepted++
		}
	}
	if accepted < 100 {
		t.Fatalf("only %d legal changes were tried", accepted)
	}
}
