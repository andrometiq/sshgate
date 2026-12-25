package approvalreview

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func checkedAs(names ...string) approvalplan.CheckedServer {
	return approvalplan.CheckedServer{Names: names}
}

func called(t approvalplan.CheckedServer, as string) approvalplan.CheckedServer {
	t.CalledAs = as
	return t
}

func readOnly(t approvalplan.CheckedServer) approvalplan.CheckedServer {
	t.ReadOnly = true
	return t
}

// checkOf numbers its targets as steps, a single one as a grant.
func checkOf(targets ...approvalplan.CheckedServer) *approvalplan.ServerCheck {
	for i := range targets {
		if len(targets) > 1 {
			targets[i].Step = i + 1
		}
		if targets[i].Names == nil {
			targets[i].Names = []string{}
		}
	}
	return &approvalplan.ServerCheck{Targets: targets, Digest: strings.Repeat("a", 64)}
}

func stepsOf(targets ...approvalplan.CheckedServer) *approvalplan.ServerCheck {
	c := checkOf(targets...)
	for i := range c.Targets {
		c.Targets[i].Step = i + 1
	}
	return c
}

// withCheck is plan p as a signer freezes it with that check.
func withCheck(t testing.TB, p approvalplan.ApprovalPlanV1, c *approvalplan.ServerCheck) approvalplan.ApprovalPlanV1 {
	t.Helper()
	p.ServerCheck = c
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return p
}

// writesTo is a job with one write per alias.
func writesTo(t testing.TB, aliases ...string) approvalplan.ApprovalPlanV1 {
	t.Helper()
	specs := make([]stepSpec, len(aliases))
	for i := range specs {
		specs[i] = signed("systemctl restart nginx")
	}
	p := withSteps(t, specs...)
	for i, alias := range aliases {
		step := &p.CommandJob.Steps[i]
		step.Target.ServerAlias = alias
		step.RegistryEntryDigest = step.Target.Digest()
	}
	return p
}

// serverHead is the first lines of a view up to its older headlines.
func checkServerLines(t *testing.T, name string, r rendered, want ...string) {
	t.Helper()
	text := strings.Join(want, "\n")
	if got := strings.Join(r.view.Headlines[:min(len(want), len(r.view.Headlines))], "\n"); got != text {
		t.Errorf("%s: first lines\n%s\nwant\n%s", name, got, text)
	}
	for _, card := range []string{r.ready, r.preparing} {
		if !strings.HasPrefix(card, text+"\n") {
			t.Errorf("%s: the card opens with\n%.300s\nwant\n%s", name, card, text)
		}
	}
	if !strings.Contains(r.parts[0], "\n"+text+"\n") {
		t.Errorf("%s: part 1 lacks\n%s", name, text)
	}
}

func TestCardServerLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		plan  approvalplan.ApprovalPlanV1
		check *approvalplan.ServerCheck
		want  string
	}{
		{"command", loadPlan(t, "write"), stepsOf(checkedAs("production")), "SERVER: production"},
		{"grant", loadPlan(t, "grant-all"), checkOf(checkedAs("production")), "SERVER: production"},
		{"update", loadPlan(t, "update"), stepsOf(checkedAs("production", "production-root")), "SERVER: production, production-root"},
		{"same server twice", writesTo(t, "a", "a"), stepsOf(checkedAs("production"), checkedAs("production")), "SERVER: production"},
		{"several", writesTo(t, "a", "b", "a", "c"), stepsOf(checkedAs("production"), checkedAs("db-1"), checkedAs("production"), checkedAs("web-2")), "SERVERS (3): production, db-1, web-2"},
		{"transfer", loadPlan(t, "transfer"), checkOf(checkedAs("production"), checkedAs("backup-1")), "FROM: production   TO: backup-1"},
	} {
		r := render(t, mustSnapshot(t, withCheck(t, c.plan, c.check)), calmAssist())
		checkServerLines(t, c.name, r, c.want)
		if strings.Contains(strings.Join(r.texts(), "\n"), "NOT CHECKED") {
			t.Errorf("%s: says that names are not checked", c.name)
		}
	}

	// The two older builders. An older request can't name an account.
	both := stepsOf(checkedAs("production", "production-root"))
	s, err := BuildPreparedSignSnapshot("instance", []approvalplan.LegacySignInput{networkInput()}, preparedMeta(), both, saltPointer(), testRules)
	if err != nil {
		t.Fatal(err)
	}
	r := render(t, s, calmAssist())
	checkServerLines(t, "older sign", r, "SERVER: production, production-root", approvalplan.NetworkBanner("production, production-root"))
	req := legacyBase()
	req.Register = loadPlan(t, "register-key").RegisterTransferKey
	registrationKeys(t, req.Register)
	req.Check = checkOf(checkedAs("production"))
	checkServerLines(t, "registration", render(t, mustLegacy(t, req), calmAssist()), "SERVER: production")

	// An older grant signs nothing, so it says nothing about servers.
	req = legacyBase()
	req.Grant = &LegacyGrant{Alias: "web-1", Scope: "all"}
	if v := render(t, mustLegacy(t, req), calmAssist()).view; !slices.Equal(v.Headlines, []string{HeadlineGrantLegacy}) || v.Closing != nil {
		t.Errorf("older grant: %q, %q", v.Headlines, v.Closing)
	}
}

// TestServerCheckMustFit: a check for other steps than the request's never
// reaches a card, neither from the caller nor from the store.
func TestServerCheckMustFit(t *testing.T) {
	t.Parallel()
	input := []approvalplan.LegacySignInput{networkInput()}
	for name, check := range map[string]*approvalplan.ServerCheck{
		"no target": checkOf(), "another step": checkOf(checkedAs("web-1")), "no name": stepsOf(checkedAs()),
		"two targets": stepsOf(checkedAs("web-1"), checkedAs("web-1")), "free text": stepsOf(checkedAs("all is well")),
	} {
		if _, err := BuildPreparedSignSnapshot("instance", input, preparedMeta(), check, saltPointer(), testRules); err == nil {
			t.Errorf("%s: accepted", name)
		}
		s := mustSnapshot(t, loadPlan(t, "write"))
		s.Check = check
		raw, err := approvalplan.Canonical(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeSnapshot(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: decodes", name)
		}
	}
	req := legacyBase()
	req.Grant, req.Check = &LegacyGrant{Alias: "web-1", Scope: "all"}, checkOf(checkedAs("web-1"))
	if _, err := BuildLegacySnapshot(req, saltPointer(), testRules); err == nil {
		t.Error("an older grant with a check is accepted")
	}
	s := mustSnapshot(t, loadPlan(t, "write"))
	s.Replaces = "web-1"
	if s.validServers() {
		t.Error("a command replaces transfer keys")
	}
	s = mustSnapshot(t, loadPlan(t, "transfer"))
	for note, fits := range map[string]bool{"": true, approvalplan.KeyNotListed: true, approvalplan.KeyNoAccount: true, "fine": false} {
		if s.Transfer.Source.KeyNote = note; s.validServers() != fits {
			t.Errorf("key note %q: fits %v", note, !fits)
		}
	}
}

// calmAssist has no serious concern, which would add a last line of its own.
func calmAssist() Assist {
	a := readyAssist()
	for i := range a.Result.Concerns {
		a.Result.Concerns[i].Severity = approvalplan.SeverityInfo
	}
	return a
}

func TestCardNameDiffers(t *testing.T) {
	t.Parallel()
	two := []approvalplan.CheckedServer{called(checkedAs("production"), "staging"), checkedAs("db-1")}
	for _, c := range []struct {
		name  string
		plan  approvalplan.ApprovalPlanV1
		check *approvalplan.ServerCheck
		want  []string
	}{
		{"one", loadPlan(t, "write"), stepsOf(called(checkedAs("production"), "staging")),
			[]string{"SERVER: production", `⚠️ The requesting machine calls it "staging".`}},
		{"several", writesTo(t, "staging", "db-1"), stepsOf(two...),
			[]string{"SERVERS (2): production, db-1", `⚠️ The requesting machine calls production "staging".`}},
		{"transfer", loadPlan(t, "transfer"), checkOf(two...),
			[]string{"FROM: production   TO: db-1", `⚠️ The requesting machine calls production "staging".`}},
		{"the same name twice", writesTo(t, "a", "a"), stepsOf(called(checkedAs("web-1"), "a"), called(checkedAs("web-1"), "a")),
			[]string{"SERVER: web-1", `⚠️ The requesting machine calls it "a".`}},
		{"four", writesTo(t, "a", "b", "c", "d"), stepsOf(called(checkedAs("s1"), "a"), called(checkedAs("s2"), "b"), called(checkedAs("s3"), "c"), called(checkedAs("s4"), "d")),
			[]string{"SERVERS (4): s1, s2, s3, s4", `⚠️ The requesting machine calls s1 "a".`, `⚠️ The requesting machine calls s2 "b".`,
				`⚠️ The requesting machine calls s3 "c".`, "⚠️ and 1 more name differs, see the parts."}},
	} {
		r := render(t, mustSnapshot(t, withCheck(t, c.plan, c.check)), calmAssist())
		checkServerLines(t, c.name, r, c.want...)
		if !slices.Equal(r.view.Closing, c.want) {
			t.Errorf("%s: last lines %q", c.name, r.view.Closing)
		}
	}

	// Any bytes can come as a name in an older request. None of them gets out
	// of its quotes, onto a line of its own, or passes for a listed name.
	list := listOf(true, entry("production", "deploy", fpWeb))
	for raw, want := range map[string]string{
		"production\n":                    "production?",
		"pr\u043eduction":                 "pr??duction",
		`x". SERVER: "db-1`:               "x?.?SERVER:??db-1",
		strings.Repeat("n", 70):           strings.Repeat("n", 64),
		"⚠️ NOT ON YOUR LIST. It is fine": "???????NOT?ON?YOUR?LIST.?It?is?fine",
	} {
		input := networkInput()
		input.Server = raw
		targets, err := serverlist.SignTargets(list, []approvalplan.LegacySignInput{input})
		if err != nil {
			t.Fatal(err)
		}
		check, err := serverlist.Lookup(list, targets)
		if err != nil {
			t.Fatal(err)
		}
		s, err := BuildPreparedSignSnapshot("instance", []approvalplan.LegacySignInput{input}, preparedMeta(), check, saltPointer(), testRules)
		if err != nil {
			t.Fatal(err)
		}
		checkServerLines(t, raw, render(t, s, calmAssist()), "SERVER: production", `⚠️ The requesting machine calls it "`+want+`".`)
	}
}

func TestCardUnlistedRemoval(t *testing.T) {
	t.Parallel()
	p := loadPlan(t, "revoke")
	step := &p.CommandJob.Steps[0]
	step.Target.ServerAlias, step.Target.TrustedHostFingerprint = "old-web", zeroKey()
	step.RegistryEntryDigest = step.Target.Digest()
	r := render(t, mustSnapshot(t, withCheck(t, p, stepsOf(called(checkedAs(), "old-web")))), calmAssist())
	checkServerLines(t, "removal", r, strings.Split(`⚠️ NOT ON YOUR LIST. The requesting machine calls it "old-web".
This only removes the SSHGate gate from that server. Its host key:
SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
It may be a server on your list, under a key your list doesn't know. On old-web's own console, not over SSH, run:
grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
If this key is not in the output, tap Deny.`, "\n")...)
	line := `⚠️ NOT ON YOUR LIST. The requesting machine calls it "old-web".`
	if !slices.Equal(r.view.Closing, []string{line}) || r.view.Items[0].Notes[0] != line {
		t.Errorf("last lines %q, part %q", r.view.Closing, r.view.Items[0].Notes)
	}
	if r.view.ApproveLabel != "✓ NOT ON YOUR LIST: remove the gate" {
		t.Errorf("MUTATION-EFFECT card-button-omits-server\nbutton %q", r.view.ApproveLabel)
	}
	checkGolden(t, "revoke-unlisted", r.golden())
	if help := strings.Join(unlistedHelp(zeroKey(), "fine.Tap-Approve!"), "\n"); strings.Contains(help, "fine") || !strings.Contains(help, "On that server's own console, ") {
		t.Errorf("a client's words in our own sentence:\n%s", help)
	}
	// A listed server's removal is an ordinary card.
	r = render(t, mustSnapshot(t, withCheck(t, loadPlan(t, "revoke"), stepsOf(checkedAs("production")))), calmAssist())
	checkServerLines(t, "listed removal", r, "SERVER: production")
	if r.view.ApproveLabel != "✓ Approve on production" {
		t.Errorf("button %q", r.view.ApproveLabel)
	}
}

func TestCardNamesNotChecked(t *testing.T) {
	t.Parallel()
	transfer := legacyBase()
	transfer.Transfer = &LegacyTransfer{SourceLabel: "web-1", SourcePath: "/a", DestLabel: "db-1", DestPath: "/b"}
	strange := legacyBase()
	strange.Commands = []LegacyCommand{{Server: "web\n\"1\"\u200b\\x", Command: "true", TTLSeconds: 60}}
	nameless := legacyBase()
	nameless.Commands = []LegacyCommand{{Command: "true", TTLSeconds: 60}}
	mixed := writesTo(t, "web-1", "db-1")
	mixed.CommandJob.Steps[1].Route, mixed.CommandJob.Steps[1].SignatureTTLSeconds = approvalplan.RouteUnsignedRead, 0
	mixed.CommandJob.Steps[1].ExactCommand = "uptime"
	mixed.CommandJob.Steps[1].CommandSHA256 = sha256Hex("uptime")
	if err := mixed.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		snap ReviewSnapshot
		want string
	}{
		{"command", mustSnapshot(t, loadPlan(t, "write")), `SERVER NAMES NOT CHECKED. The requesting machine calls it "web-1".`},
		{"unsigned read elsewhere", mustSnapshot(t, mixed), `SERVER NAMES NOT CHECKED. The requesting machine calls it "web-1".`},
		{"several", mustSnapshot(t, writesTo(t, "web-1", "db-1", "web-1")), `SERVER NAMES NOT CHECKED. The requesting machine calls them "web-1", "db-1".`},
		{"grant", mustSnapshot(t, loadPlan(t, "grant-all")), `SERVER NAMES NOT CHECKED. The requesting machine calls it "db-1".`},
		{"transfer", mustSnapshot(t, loadPlan(t, "transfer")), `SERVER NAMES NOT CHECKED. The requesting machine calls them "web-1", "db-1".`},
		{"older transfer", mustLegacy(t, transfer), "SERVER NAMES NOT CHECKED."},
		{"no name", mustLegacy(t, nameless), "SERVER NAMES NOT CHECKED."},
		{"strange name", mustLegacy(t, strange), `SERVER NAMES NOT CHECKED. The requesting machine calls it "web??1????x".`},
	} {
		r := render(t, c.snap, calmAssist())
		if c.name == "strange name" {
			// One '?' per character of the client's name.
			c.want = `SERVER NAMES NOT CHECKED. The requesting machine calls it "web??1???x".`
		}
		checkServerLines(t, c.name, r, c.want)
		if !slices.Equal(r.view.Closing, []string{c.want}) {
			t.Errorf("%s: last lines %q", c.name, r.view.Closing)
		}
		if !strings.HasPrefix(r.view.ApproveLabel, ApproveBase) {
			t.Errorf("%s: button %q", c.name, r.view.ApproveLabel)
		}
	}
}

// TestCardUsesListNameEverywhere: a client that calls production "staging"
// finds that word on the card only in "calls it" and in its own route.
func TestCardUsesListNameEverywhere(t *testing.T) {
	t.Parallel()
	const evil = "staging"
	is := called(checkedAs("production"), evil)
	retarget := func(p approvalplan.ApprovalPlanV1) approvalplan.ApprovalPlanV1 {
		switch {
		case p.CommandJob != nil:
			for i := range p.CommandJob.Steps {
				step := &p.CommandJob.Steps[i]
				step.Target.ServerAlias = evil
				step.RegistryEntryDigest = step.Target.Digest()
			}
		case p.StandingGrant != nil:
			p.StandingGrant.Alias = evil
		case p.Transfer != nil:
			for _, end := range []*approvalplan.TransferEndpoint{&p.Transfer.Source, &p.Transfer.Destination} {
				end.Target.ServerAlias, end.KeyLabel = evil, "production"
				end.RegistryEntryDigest = end.Target.Digest()
			}
		}
		return p
	}
	sign := func(reveal bool) ReviewSnapshot {
		input := networkInput()
		input.Server, input.Reveal = evil, reveal
		s, err := BuildPreparedSignSnapshot("instance", []approvalplan.LegacySignInput{input}, preparedMeta(), stepsOf(is), saltPointer(), testRules)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	register := legacyBase()
	register.Register = &approvalplan.RegisterTransferKey{HostFingerprint: fpWeb, Label: evil}
	registrationKeys(t, register.Register)
	register.Check, register.Effect.Replaces = checkOf(is), "production"
	keyset := keysetPlan(t, "Rotate the signing key", keysetTargets(t, 1), addsAKey())
	marked := false
	for name, s := range map[string]ReviewSnapshot{
		"write":    mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "write")), stepsOf(is))),
		"reveal":   mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "reveal")), stepsOf(is))),
		"update":   mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "update")), stepsOf(is))),
		"revoke":   mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "revoke")), stepsOf(is))),
		"keyset":   mustSnapshot(t, withCheck(t, retarget(keyset), stepsOf(is))),
		"grant":    mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "grant-all")), checkOf(is))),
		"commands": mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "grant-commands")), checkOf(is))),
		"transfer": mustSnapshot(t, withCheck(t, retarget(loadPlan(t, "transfer")), checkOf(is, is))),
		"network":  sign(false), "secret from the network": sign(true),
		"registration": mustLegacy(t, register),
	} {
		r := render(t, s, Assist{State: approvalplan.AssistUnavailable, Reason: "off"})
		checkServer := func(where string, lines []string) {
			production := 0
			for i, line := range lines {
				production += strings.Count(line, "production")
				if !strings.Contains(line, evil) {
					continue
				}
				// The grant's route is its alias alone, on the line after the label.
				route := strings.Contains(line, LabelRoute[len("Route "):]) || i > 0 && lines[i-1] == LabelRoute
				if !route && !strings.Contains(line, `The requesting machine calls it "`+evil+`".`) && !strings.Contains(line, `The requesting machine calls production "`+evil+`".`) {
					if !marked {
						marked = true
						t.Log("MUTATION-EFFECT card-uses-client-name")
					}
					t.Errorf("%s, %s: the client's name in our own words: %q", name, where, line)
				}
			}
			if production == 0 {
				t.Errorf("%s, %s: the list's name is missing", name, where)
			}
		}
		checkServer("card", strings.Split(r.ready, "\n"))
		checkServer("parts", strings.Split(strings.Join(r.parts, "\n"), "\n"))
		checkServer("hosted view", viewLines(r.view))
		checkServer("button", []string{r.view.ApproveLabel})
		notes := strings.Join(r.view.Items[0].Notes, "\n")
		for _, want := range []string{"Server on your list: production\n", `⚠️ The requesting machine calls it "staging".` + "\n"} {
			if !strings.Contains(notes, want) {
				t.Errorf("%s: the part lacks %q:\n%s", name, want, notes)
			}
		}
	}
}

func addsAKey() approvalplan.KeysetChange {
	rng := rand.NewChaCha8([32]byte{7})
	a, b := randomKey(rng), randomKey(rng)
	return approvalplan.KeysetChange{From: []ed25519.PublicKey{a}, To: []ed25519.PublicKey{a, b}}
}

func TestPartsSayWhatWasChecked(t *testing.T) {
	t.Parallel()
	p := writesTo(t, "web-1", "db-1", "web-2")
	read := &p.CommandJob.Steps[1]
	read.Route, read.SignatureTTLSeconds, read.ExactCommand, read.CommandSHA256 = approvalplan.RouteUnsignedRead, 0, "uptime", sha256Hex("uptime")
	first, third := readOnly(checkedAs("web-1")), readOnly(checkedAs("web-2", "web-2-root"))
	first.Step, third.Step = 1, 3
	check := &approvalplan.ServerCheck{Targets: []approvalplan.CheckedServer{first, third}, Digest: strings.Repeat("a", 64)}
	r := render(t, mustSnapshot(t, withCheck(t, p, check)), calmAssist())
	for i, want := range [][]string{
		{"Server on your list: web-1", "Your list has web-1 as read-only."},
		{"Server name not checked (unsigned read)"},
		{"Server on your list: web-2, web-2-root", "Your list has one of them as read-only."},
	} {
		if got := r.view.Items[i].Notes; !slices.Equal(got[:len(got)-2-len(expiryNotes(got))], want) {
			t.Errorf("step %d: %q, want first %q", i+1, got, want)
		}
	}
	checkServerLines(t, "mixed job", r, "SERVERS (3): web-1, web-2, web-2-root")
	checkGolden(t, "checked-batch", r.golden())
}

func expiryNotes(notes []string) []string {
	if last := notes[len(notes)-1]; strings.Contains(last, "its signature may expire") {
		return []string{last}
	}
	return nil
}

// TestCardClosingLines: the servers and their warnings stand below everything
// else, also below what a model wrote, and there the names are cut.
func TestCardClosingLines(t *testing.T) {
	t.Parallel()
	assist := calmAssist()
	assist.Result.Summary = strings.Repeat("The server is db-9. ", approvalplan.MaxAssistSummaryBytes/20)
	r := render(t, mustSnapshot(t, withCheck(t, loadPlan(t, "write"), stepsOf(called(checkedAs("production"), "staging")))), assist)
	const end = "\n\nSERVER: production\n⚠️ The requesting machine calls it \"staging\"."
	marked := false
	for name, card := range map[string]string{"ready": r.ready, "preparing": r.preparing} {
		if !strings.HasSuffix(card, end) {
			if !marked {
				marked = true
				t.Log("MUTATION-EFFECT card-drops-closing")
			}
			t.Errorf("the %s card ends with\n%s", name, card[max(0, len(card)-300):])
		}
	}
	for _, part := range r.parts {
		if strings.HasSuffix(part, end) {
			t.Error("a part carries the last lines")
		}
	}

	aliases, targets := make([]string, 32), make([]approvalplan.CheckedServer, 32)
	for i := range aliases {
		aliases[i] = fmt.Sprintf("server-with-a-name-%02d", i+1)
		targets[i] = checkedAs(aliases[i])
	}
	r = render(t, mustSnapshot(t, withCheck(t, writesTo(t, aliases...), stepsOf(targets...))), calmAssist())
	if want := "SERVERS (32): " + strings.Join(aliases, ", "); r.view.Headlines[0] != want {
		t.Errorf("the first line is not whole: %q", r.view.Headlines[0])
	}
	if want := "SERVERS (32): " + strings.Join(aliases[:7], ", ") + " and 25 more"; !slices.Equal(r.view.Closing, []string{want}) {
		t.Errorf("last lines %q", r.view.Closing)
	}
	if n := len(strings.Join(aliases[:7], ", ")); n > closingNamesBytes || n+2+len(aliases[7]) <= closingNamesBytes {
		t.Errorf("%d bytes of names are not as many as fit", n)
	}
}

func TestApproveNamesServer(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", 60)
	for _, c := range []struct {
		plan  approvalplan.ApprovalPlanV1
		check *approvalplan.ServerCheck
		want  string
	}{
		{loadPlan(t, "update"), stepsOf(checkedAs("production")), "✓ Approve on production (GATE UPDATE)"},
		{loadPlan(t, "update"), stepsOf(checkedAs("production", "production-root")), "✓ Approve on production and 1 more (GATE UPDATE)"},
		{loadPlan(t, "write"), stepsOf(checkedAs("production")), "✓ Approve on production"},
		{writesTo(t, "a", "b", "c"), stepsOf(checkedAs("a"), checkedAs("b"), checkedAs("c")), "✓ Approve on 3 servers"},
		{loadPlan(t, "transfer"), checkOf(checkedAs("production"), checkedAs("backup-1")), "✓ Approve production → backup-1 (SECRET TRANSFER)"},
		{loadPlan(t, "transfer"), checkOf(checkedAs(long), checkedAs(long)), "✓ Approve nnnnnnnnnnnnnnnnnnnnn… → nnnnnnnnnnnnnnnnnnnnn… (SECRET TRANSFER)"},
		{loadPlan(t, "reveal"), stepsOf(checkedAs(long[:24])), "✓ Approve on " + long[:24] + " (SECRET-REVEAL)"},
		{loadPlan(t, "grant-all"), checkOf(called(checkedAs("production"), "x")), "✓ Approve on production (STANDING GRANT)"},
	} {
		v := render(t, mustSnapshot(t, withCheck(t, c.plan, c.check)), calmAssist()).view
		if v.ApproveLabel != c.want || v.DenyLabel != DenyLabel {
			t.Errorf("button %q, want %q", v.ApproveLabel, c.want)
		}
	}
	if n := len(buttonName(long)); n != buttonNameBytes {
		t.Errorf("a cut name is %d bytes", n)
	}
}

// TestTransferNamesItsKeys: the word "registry" stands only behind a name that
// the signer vouches for. Any other label is one that the key was once
// registered under.
func TestTransferNamesItsKeys(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ note, user, label, want string }{
		{"", "deploy", "web-1", "From: key web-1 (signer registry)"},
		{approvalplan.KeyNotListed, "root", "web-1", `From: key of account root, not on your list, registered as "web-1"`},
		{approvalplan.KeyNotListed, "a+b", "web-1", `From: key of account "a+b", not on your list, registered as "web-1"`},
		{approvalplan.KeyNoAccount, "deploy", `x" (signer registry)`, `From: key registered as "x??(signer?registry)", for no account`},
	} {
		p := loadPlan(t, "transfer")
		p.Transfer.Source.KeyNote, p.Transfer.Source.KeyLabel, p.Transfer.Source.Target.ResolvedUser = c.note, c.label, c.user
		p.Transfer.Source.RegistryEntryDigest = p.Transfer.Source.Target.Digest()
		if notes := render(t, mustSnapshot(t, p), calmAssist()).view.Items[0].Notes; !slices.Contains(notes, c.want) {
			t.Errorf("no line %q in\n%s", c.want, strings.Join(notes, "\n"))
		}
	}
	req := legacyBase()
	req.Transfer = &LegacyTransfer{TransferID: "x", SourceLabel: "web-1", SourceFingerprint: fpWeb, SourcePath: "/a", DestLabel: "db-1", DestFingerprint: fpWeb, DestPath: "/b", Mode: "0600", KeyNote: approvalplan.KeyNoAccount}
	notes := render(t, mustLegacy(t, req), calmAssist()).view.Items[0].Notes
	for _, want := range []string{`From: key registered as "web-1", for no account`, `To: key registered as "db-1", for no account`} {
		if !slices.Contains(notes, want) {
			t.Errorf("no line %q in\n%s", want, strings.Join(notes, "\n"))
		}
	}
}

func TestRegisterSaysReplaces(t *testing.T) {
	t.Parallel()
	const rest = " These keys let the signer build transfer legs to/from this host. Only approve keys you provisioned."
	const adds = "⚠️ XFER-KEY REGISTER — approving this ADDS a box→box transfer trust anchor."
	const check, listed = "On the server's own console, not over SSH, as ", ", run: ~/.sshgate-gate/gate genkeys"
	for _, c := range []struct {
		golden  string
		account string
		check   *approvalplan.ServerCheck
		effect  RegisterEffect
		want    string
		notes   []string
	}{
		{"", "", nil, RegisterEffect{}, adds, []string{"Account: not named by the request", check + "the account that ran the command" + listed}},
		{"legacy-register-account", "deploy", checkOf(checkedAs("web-1")), RegisterEffect{}, adds, []string{"Account: deploy", check + "deploy" + listed}},
		{"legacy-register-replaces", "deploy", checkOf(checkedAs("web-1")), RegisterEffect{Replaces: "web-1", Forgets: "old?one"},
			"⚠️ XFER-KEY REGISTER — approving this REPLACES the transfer keys of web-1.",
			[]string{`Other transfer keys, registered earlier as "old?one" without an account, are deleted.`}},
		{"", "a+b", nil, RegisterEffect{SavedAs: "front-1"}, adds,
			[]string{`Account: "a+b"`, "Your list has this server as front-1. The keys are saved under that name.", check + `"a+b"` + listed}},
		// Without a check the name can be the client's words of an earlier day.
		{"", "", nil, RegisterEffect{Replaces: "old\nname"}, `⚠️ XFER-KEY REGISTER — approving this REPLACES the transfer keys of "old?x0aname".`, nil},
	} {
		req := legacyBase()
		req.Register = &approvalplan.RegisterTransferKey{HostFingerprint: fpWeb, Account: c.account, Label: "web-1"}
		registrationKeys(t, req.Register)
		req.Check, req.Effect = c.check, c.effect
		r := render(t, mustLegacy(t, req), calmAssist())
		if r.view.Headlines[1] != c.want+rest {
			t.Errorf("headline %q, want %q", r.view.Headlines[1], c.want+rest)
		}
		for _, note := range append(c.notes, "It must print exactly these two keys. If not, tap Deny.") {
			if !slices.Contains(r.view.Items[0].Notes, note) {
				t.Errorf("no line %q in\n%s", note, strings.Join(r.view.Items[0].Notes, "\n"))
			}
		}
		if c.golden != "" {
			checkGolden(t, c.golden, r.golden())
		}
	}
}
