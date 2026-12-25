package assist

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/redact"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
)

func testRules() []redact.Rule {
	return []redact.Rule{redact.CompileRule("test-secret", "", `planted-secret-[A-Za-z0-9]+`, nil, 0, 0, 0)}
}

func testPlan() approvalplan.ApprovalPlanV1 {
	return approvalplan.ApprovalPlanV1{Kind: approvalplan.KindCommandJob, RationaleOrigin: approvalplan.OriginAgent, Rationale: "use planted-secret-ABC123", CommandJob: &approvalplan.CommandJob{Steps: []approvalplan.Step{{ExactCommand: "rm --password=planted-secret-ABC123 /tmp/test"}, {ExactCommand: "printf 'second\\ncommand'"}}}}
}

func TestRedactForProvider(t *testing.T) {
	plan := testPlan()
	before, _ := json.Marshal(plan)
	var salt [32]byte
	copy(salt[:], "private-redaction-salt")
	in, err := RedactForProvider(plan, salt, testRules())
	if err != nil {
		t.Fatal(err)
	}
	marker := approvalplan.HiddenMarker(len("planted-secret-ABC123"), []string{"test-secret"})
	if in.Kind != approvalplan.KindCommandJob || in.Reason != "use "+marker || in.Commands[0] != "rm --password="+marker+" /tmp/test" || in.Grant != nil || in.legacy {
		t.Fatalf("bad provider input: %+v", in)
	}
	raw, _ := in.message()
	for _, forbidden := range []string{"planted-secret-ABC123", redact.MarkerPrefix, "private-redaction-salt", redact.MarkerKey(salt, []byte("planted-secret-ABC123"))} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("provider input contains forbidden text %q", forbidden)
		}
	}
	after, _ := json.Marshal(plan)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("mutated signed plan")
	}
	hash, _ := approvalplan.PlanHash(plan)
	if in.PlanHash != hash {
		t.Fatal("plan hash changed")
	}
}

// The provider's user message and InputDigest are a persisted, audited
// format (K5, K8): a change here is a named format change.
func TestInputEncodingAndDigestGolden(t *testing.T) {
	for _, tc := range []struct {
		in           Input
		json, digest string
	}{
		{
			Input{PlanHash: strings.Repeat("a", 64), Kind: approvalplan.KindCommandJob, Reason: "clean up", Commands: []string{"rm /tmp/x", "echo ⟦hidden 4 bytes⟧"}},
			`{"plan_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"command_job","reason":"clean up","commands":["rm /tmp/x","echo ⟦hidden 4 bytes⟧"]}`,
			"dbae526e6ef3747c7322ddb9e4d1c9c089ac4747ffcae8665b13f005682a44ad",
		},
		{
			Input{PlanHash: strings.Repeat("b", 64), Kind: approvalplan.KindStandingGrant, Reason: "deploys", Commands: []string{}, Grant: &Grant{Scope: approvalplan.GrantScopeCommands, DurationSeconds: 3600, AllowedCommands: []string{"systemctl restart app"}}},
			`{"plan_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","kind":"standing_grant","reason":"deploys","commands":[],"grant":{"scope":"commands","duration_seconds":3600,"allowed_commands":["systemctl restart app"]}}`,
			"790234b1337481faa535dddc9ebd30ffd10b66712a368b2afd786e025048be89",
		},
		{
			Input{PlanHash: strings.Repeat("c", 64), Kind: approvalplan.KindCommandJob, Reason: "a & b", Commands: []string{"a <b && c >d"}, Instructions: "only <b>"},
			`{"plan_hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","kind":"command_job","reason":"a & b","commands":["a <b && c >d"],"standing_instructions":"only <b>"}`,
			"",
		},
	} {
		raw, _ := tc.in.message()
		if string(raw) != tc.json {
			t.Fatalf("MUTATION-EFFECT message-escaped\n got %s\nwant %s", raw, tc.json)
		}
		sum := sha256.Sum256(append([]byte("sshgate-assist-input-v1\x00"), raw...))
		if tc.in.Digest() != hex.EncodeToString(sum[:]) {
			t.Fatal("digest is not the domain-tagged hash of the provider message")
		}
		if tc.digest != "" && tc.in.Digest() != tc.digest {
			t.Fatalf("digest golden changed: %s", tc.in.Digest())
		}
		changed := tc.in.clone()
		changed.Reason += "!"
		if changed.Digest() == tc.in.Digest() {
			t.Fatal("digest ignores the reason")
		}
	}
}

func TestRedactionFailsClosed(t *testing.T) {
	for _, rules := range [][]redact.Rule{nil, {}, {{ID: "broken"}}, testRules()} {
		plan := testPlan()
		want := ErrRedactFailed
		if len(rules) == 0 {
			want = ErrNoPolicy
		}
		if reflect.DeepEqual(rules, testRules()) {
			plan.Rationale = strings.Repeat("x", redact.MaxSpanInput+1)
		}
		in, err := RedactForProvider(plan, [32]byte{}, rules)
		if !errors.Is(err, want) || !reflect.DeepEqual(in, Input{}) {
			t.Fatalf("failure returned partial input: %+v %v", in, err)
		}
		if err.Error() != ReasonRedaction {
			t.Fatalf("redaction error reads %q, not E15's reason", err)
		}
	}
}

func TestProviderTextNeutralizesForgedMarkers(t *testing.T) {
	forged := redact.MarkerPrefix + "12345678]"
	marker := approvalplan.HiddenMarker(len("planted-secret-ABC123"), []string{"test-secret"})
	for name, tc := range map[string]struct{ text, want string }{
		"tail":           {"literal " + forged, "literal " + redact.NeutralizedMarkerPrefix + "12345678]"},
		"before a span":  {"curl '" + forged + "' -H 'x-token: planted-secret-ABC123'", "curl '" + redact.NeutralizedMarkerPrefix + "12345678]' -H 'x-token: " + marker + "'"},
		"glyphs":         {"echo " + approvalplan.HiddenMarker(40, []string{"aws-access-key"}), `echo \u{27E6}hidden 40 bytes · aws-access-key\u{27E7}`},
		"glyph and span": {"curl '⟦' -H 'x-token: planted-secret-ABC123' '⟧'", `curl '\u{27E6}' -H 'x-token: ` + marker + `' '\u{27E7}'`},
	} {
		t.Run(name, func(t *testing.T) {
			plan := testPlan()
			plan.Rationale = tc.text
			plan.CommandJob.Steps[1].ExactCommand = tc.text
			in, err := RedactForProvider(plan, [32]byte{}, testRules())
			if err != nil || in.Reason != tc.want || in.Commands[1] != tc.want {
				t.Fatalf("got %+v %v, want %q", in, err, tc.want)
			}
		})
	}
}

func TestPlanKindsReachProvider(t *testing.T) {
	grant := func(scope approvalplan.GrantScope, commands ...string) *approvalplan.StandingGrant {
		return &approvalplan.StandingGrant{Scope: scope, Commands: commands, DurationSeconds: 86400}
	}
	cases := []struct {
		plan     approvalplan.ApprovalPlanV1
		commands []string
		grant    *Grant
	}{
		{approvalplan.ApprovalPlanV1{Kind: approvalplan.KindStandingGrant, StandingGrant: grant(approvalplan.GrantScopeCommands, "one --password=planted-secret-X1", "two")}, []string{},
			&Grant{Scope: approvalplan.GrantScopeCommands, DurationSeconds: 86400, AllowedCommands: []string{"one --password=" + approvalplan.HiddenMarker(len("planted-secret-X1"), []string{"test-secret"}), "two"}}},
		{approvalplan.ApprovalPlanV1{Kind: approvalplan.KindStandingGrant, StandingGrant: grant(approvalplan.GrantScopeAll)}, []string{},
			&Grant{Scope: approvalplan.GrantScopeAll, DurationSeconds: 86400}},
		{approvalplan.ApprovalPlanV1{Kind: approvalplan.KindTransfer, Transfer: &approvalplan.Transfer{SendCommand: "send planted-secret-X1", RecvCommand: "receive"}}, []string{"send " + approvalplan.HiddenMarker(len("planted-secret-X1"), []string{"test-secret"}), "receive"}, nil},
		{approvalplan.ApprovalPlanV1{Kind: approvalplan.KindRegisterTransferKey, RationaleOrigin: approvalplan.OriginTrustedHumanCLI, RegisterTransferKey: &approvalplan.RegisterTransferKey{}}, []string{}, nil},
	}
	for _, tc := range cases {
		if tc.plan.RationaleOrigin == "" {
			tc.plan.RationaleOrigin = approvalplan.OriginAgent
		}
		in, err := RedactForProvider(tc.plan, [32]byte{}, testRules())
		if err != nil || in.Kind != tc.plan.Kind || !reflect.DeepEqual(in.Commands, tc.commands) || !reflect.DeepEqual(in.Grant, tc.grant) {
			t.Fatalf("%s: %+v %v", tc.plan.Kind, in, err)
		}
	}
	allGrant := approvalplan.ApprovalPlanV1{Kind: approvalplan.KindStandingGrant, RationaleOrigin: approvalplan.OriginAgent, StandingGrant: grant(approvalplan.GrantScopeAll)}
	in, _ := RedactForProvider(allGrant, [32]byte{}, testRules())
	if raw, _ := in.message(); !strings.Contains(string(raw), `"grant":{"scope":"all","duration_seconds":86400}`) {
		t.Fatalf("scope all grant not visible to provider: %s", raw)
	}
	for _, plan := range []approvalplan.ApprovalPlanV1{
		{RationaleOrigin: approvalplan.OriginAgent},
		{Kind: approvalplan.KindStandingGrant, RationaleOrigin: approvalplan.OriginAgent},
		{Kind: approvalplan.KindCommandJob, CommandJob: &approvalplan.CommandJob{}},
	} {
		if _, err := RedactForProvider(plan, [32]byte{}, testRules()); err == nil {
			t.Fatalf("accepted %+v", plan)
		}
	}
}

func TestLegacyMarkedOnlyByOrigin(t *testing.T) {
	plan := testPlan()
	plan.Rationale = approvalplan.LegacyRationaleText
	in, err := RedactForProvider(plan, [32]byte{}, testRules())
	if err != nil || in.legacy {
		t.Fatalf("a v2 reason equal to the legacy text marked legacy: %+v %v", in, err)
	}
	plan.RationaleOrigin = approvalplan.OriginSynthesizedLegacyV1
	if in, err = RedactForProvider(plan, [32]byte{}, testRules()); err != nil || !in.legacy || in.Reason != approvalplan.LegacyRationaleText {
		t.Fatalf("legacy request: %+v %v", in, err)
	}
	plan.Rationale = "agent text"
	if _, err = RedactForProvider(plan, [32]byte{}, testRules()); !errors.Is(err, ErrRedactFailed) {
		t.Fatalf("legacy origin with an agent reason: %v", err)
	}
}

const pemKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACDx3k1abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLM\n-----END OPENSSH PRIVATE KEY-----\n"

// combinedSecrets are E15's and E16's probes under the production rule set.
var combinedSecrets = []string{"s3cretPassw0rdXYZ", "hunter2secretvalue", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ", "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"}

func combinedPlan() approvalplan.ApprovalPlanV1 {
	return approvalplan.ApprovalPlanV1{
		Kind: approvalplan.KindCommandJob, RationaleOrigin: approvalplan.OriginAgent,
		Rationale: "deploy with PASSWORD=hunter2secretvalue and token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\n" + pemKey,
		CommandJob: &approvalplan.CommandJob{Steps: []approvalplan.Step{
			{ExactCommand: "PASSWORD=hunter2secretvalue ./run.sh"},
			{ExactCommand: "curl https://admin:s3cretPassw0rdXYZ@db.example.com/health"},
			{ExactCommand: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY aws s3 ls"},
			{ExactCommand: "cat > k <<EOF\nAPP_KEY=hunter2secretvalue\nX=1\nEOF"},
			{ExactCommand: "curl '" + redact.MarkerPrefix + "ab]' --password=hunter2secretvalue"},
		}},
	}
}

func TestCombinedRulesHideSecrets(t *testing.T) {
	in, err := RedactForProvider(combinedPlan(), [32]byte{9}, redactrules.Combined())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := in.message()
	for _, secret := range append(combinedSecrets, redact.MarkerPrefix) {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("provider input carries %q: %s", secret, raw)
		}
	}
	if !strings.HasSuffix(in.Commands[3], "⟧\nX=1\nEOF") || !strings.Contains(in.Commands[4], redact.NeutralizedMarkerPrefix) || !strings.HasPrefix(in.Commands[1], "curl https://admin:⟦hidden") {
		t.Fatalf("lost visible text: %q", in.Commands)
	}
}

// A model that reads "hidden 9 bytes" can't warn of the code in it.
func TestHiddenCodeGetsNoAdvice(t *testing.T) {
	plan := combinedPlan()
	plan.CommandJob.Steps[1].ExactCommand = "APP_TOKEN=\"$(reboot)\" true"
	if in, err := RedactForProvider(plan, [32]byte{9}, redactrules.Combined()); !errors.Is(err, ErrRedactFailed) || !reflect.DeepEqual(in, Input{}) {
		t.Fatalf("MUTATION-EFFECT hidden-code-advice\n%+v %v", in, err)
	}
	plan.CommandJob.Steps[1].ExactCommand = "APP_TOKEN=\"hunter2secretvalue\" true"
	in, err := RedactForProvider(plan, [32]byte{9}, redactrules.Combined())
	if err != nil || !strings.HasPrefix(in.Commands[1], "APP_TOKEN=\"⟦hidden 18 bytes") || !strings.HasSuffix(in.Commands[1], "⟧\" true") {
		t.Fatalf("%q %v", in.Commands, err)
	}
}

// A card shows a value that only looks like words. A few random keys look so too.
func TestProviderSeesNoWordlikeValue(t *testing.T) {
	plan := combinedPlan()
	for command, want := range map[string]string{
		"tool --key=backups-blue":                           "tool --key=⟦hidden 12 bytes",
		"curl -H \"X-Api-Key: $API_KEY\" https://a.example": "curl -H \"X-Api-Key: $API_KEY\" https://a.example",
		"php artisan key:generate":                          "php artisan key:generate",
		"DB_PASSWORD=/run/secrets/db-password ./app":        "DB_PASSWORD=/run/secrets/db-password ./app",
	} {
		plan.CommandJob.Steps[1].ExactCommand = command
		in, err := RedactForProvider(plan, [32]byte{9}, redactrules.Combined())
		if err != nil || !strings.HasPrefix(in.Commands[1], want) {
			t.Fatalf("MUTATION-EFFECT provider-sees-more\n%q %v", in.Commands, err)
		}
	}
	for _, command := range []string{"KEY=\"x $(reboot)\" true", "KEY='x `reboot`' sh -c \"$KEY\"", "tool --key='a;reboot'"} {
		plan.CommandJob.Steps[1].ExactCommand = command
		if in, err := RedactForProvider(plan, [32]byte{9}, redactrules.Combined()); err == nil && strings.Contains(in.Commands[1], "⟦") {
			t.Fatalf("MUTATION-EFFECT provider-misses-code\n%q", in.Commands[1])
		}
	}
}

// The card shows a change of the signing keys whole, so it gets advice too, though
// the filter takes most public keys for secrets.
func TestKeysetChangeGetsAdvice(t *testing.T) {
	for i := range 20 {
		key := func(name string) string {
			sum := sha256.Sum256([]byte(name + strconv.Itoa(i)))
			return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(sum[:]).Public().(ed25519.PublicKey))
		}
		plan := combinedPlan()
		plan.CommandJob.Steps[1].ExactCommand = "SSHGATE_KEYSET seq=3 from=" + key("a") + " to=" + key("a") + "," + key("b")
		if _, err := RedactForProvider(plan, [32]byte{9}, redactrules.Combined()); err != nil {
			t.Fatalf("MUTATION-EFFECT keyset-no-advice\n%v", err)
		}
	}
}

// The instructions reach the provider as redacted text: a grant's own on its card,
// and in a check those that the caller read from the grant's record.
func TestInstructionsReachProvider(t *testing.T) {
	forged := "only nginx, " + approvalplan.HiddenMarker(4, nil) + " & its logs"
	const shown = `only nginx, \u{27E6}hidden 4 bytes\u{27E7} & its logs`
	grant := approvalplan.ApprovalPlanV1{Kind: approvalplan.KindStandingGrant, RationaleOrigin: approvalplan.OriginAgent, Rationale: "deploys",
		StandingGrant: &approvalplan.StandingGrant{Scope: approvalplan.GrantScopeAll, DurationSeconds: 60, Instructions: forged}}
	in, err := RedactForProvider(grant, [32]byte{}, testRules())
	if err != nil || in.Instructions != shown || in.check() || in.hidden {
		t.Fatalf("MUTATION-EFFECT forged-marker-hides\n%+v %v", in, err)
	}
	plan := checkPlan("uptime")
	if in, err = RedactForCheck(plan, forged, [32]byte{}, testRules()); err != nil || in.Instructions != shown || !in.check() || in.hidden {
		t.Fatalf("MUTATION-EFFECT forged-marker-hides\n%+v %v", in, err)
	}
	if in, err = RedactForCheck(plan, "use planted-secret-ABC123", [32]byte{}, testRules()); err != nil || strings.Contains(in.Instructions, "planted") || !in.hidden {
		t.Fatalf("%+v %v", in, err)
	}
	if in, err = RedactForProvider(plan, [32]byte{}, testRules()); err != nil || in.Instructions != "" || in.check() {
		t.Fatalf("a request without a check has instructions: %+v %v", in, err)
	}
	for name, bad := range map[string]func() (Input, error){
		"no instructions": func() (Input, error) { return RedactForCheck(plan, "", [32]byte{}, testRules()) },
		"grant":           func() (Input, error) { return RedactForCheck(grant, "only nginx", [32]byte{}, testRules()) },
		"no rules":        func() (Input, error) { return RedactForCheck(plan, "only nginx", [32]byte{}, nil) },
	} {
		if in, err := bad(); err == nil || err.Error() != ReasonRedaction || !reflect.DeepEqual(in, Input{}) {
			t.Fatalf("%s: %+v %v", name, in, err)
		}
	}
}

// What the AI or a person can't see in a check is never cleared.
func TestHiddenPartsOfACheck(t *testing.T) {
	for name, tc := range map[string]struct {
		text   string
		hidden bool
	}{
		"plain":              {"echo 'a\tb\nc' && ls", false},
		"tamil":              {"echo 'சேவையை மீண்டும் தொடங்கு'", false},
		"japanese and emoji": {"echo '再起動 ✔\uFE0F'", false},
		"secret":             {"tool --password=planted-secret-ABC123", true},
		"zero width space":   {"echo a\u200Bb", true},
		"bidi":               {"echo a\u202Eb", true},
		"soft hyphen":        {"echo a\u00ADb", true},
		"tag block":          {"echo a\U000E0041\U000E0020", true},
		"unassigned tag":     {"echo a\U000E0002", true},
		"variation selector": {"echo a\U000E0101", true},
		"blank letter":       {"echo a\u3164", true},
		"line separator":     {"echo a\u2028b", true},
		"escape":             {"echo a\x1b[8m", true},
		"carriage return":    {"echo a\rb", true},
		"no UTF-8":           {"echo a\xff", true},
	} {
		t.Run(name, func(t *testing.T) {
			inCommand := checkPlan("uptime", tc.text)
			inReason := checkPlan("uptime")
			inReason.Rationale = tc.text
			for _, plan := range []approvalplan.ApprovalPlanV1{inCommand, inReason} {
				in, err := RedactForCheck(plan, "only look", [32]byte{}, testRules())
				if err != nil {
					t.Fatal(err)
				}
				s := Run(context.Background(), assessorFunc(goodAssessor), in, far(), Timers{})
				if s.Result == nil || s.Result.Hidden != tc.hidden || (approvalplan.JudgeCheck(*s.Result) == approvalplan.GrantCheckClear) == tc.hidden {
					t.Fatalf("MUTATION-EFFECT hidden-part-cleared\n%+v", s.Result)
				}
			}
		})
	}
	// On a card a person sees both, so only a redacted part counts.
	for text, hidden := range map[string]bool{"echo a\u200Bb": false, "tool --password=planted-secret-ABC123": true} {
		if in, err := RedactForProvider(checkPlan(text), [32]byte{}, testRules()); err != nil || in.hidden != hidden {
			t.Fatalf("%q: %+v %v", text, in, err)
		}
	}
}
