package approvalplan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func enrollDraft() ApprovalDraft {
	return ApprovalDraft{
		Version: DraftVersion, Kind: KindEnrollServers, RequestID: idOne, Rationale: EnrollRationaleText,
		SubmitNotAfter: t0.Add(SubmitWindowMax),
		EnrollServers:  &EnrollServers{Servers: []EnrollServer{{ServerEntry: testServerEntry()}}, TurnOn: true},
	}
}

// enrollCard is what a signer makes of enrollDraft: a rename that takes over
// earlier transfer keys, on the card that turns the rule on.
func enrollCard() EnrollServers {
	was := testServerEntry()
	was.Name, was.ReadOnly = "db-1", true
	return EnrollServers{
		Servers: []EnrollServer{{ServerEntry: testServerEntry(), Effect: &EnrollEffect{
			Changes: []string{ChangeRenamed, ChangeNowWrites}, Was: &was, SharesKeyWith: []string{"web-2"}, LooksLike: []string{"web1"},
			XferKeys: XferUses, XferLabel: "DB-1", UsesBoxPub: boxText, UsesIDPub: idText,
			XferForgets: slices.Clone(testServerEntry().Fingerprints), XferForgetsLabel: "old",
		}}},
		TurnOn: true, Checks: ChecksTurnsOn, StopsWorking: []string{"db-2"}, EndsGrants: 1, EndsRequests: 2, EndsNames: []string{"db-2"}, Misnamed: []string{"db-3"},
	}
}

func enrollInputs() FreezeInputs {
	card := enrollCard()
	return FreezeInputs{RequesterPrincipal: "local-uid:1000", Now: t0, Validity: time.Hour, EnrollServers: &card}
}

func TestEnrollDraftGolden(t *testing.T) {
	t.Parallel()
	d := enrollDraft()
	const want = `{"version":1,"kind":"enroll_servers","request_id":"` + `ID` + `","reason":"Server enrollment requested via sshgate CLI",` +
		`"submit_not_after":"2026-10-15T10:30:00Z","enroll_servers":{"servers":[{"name":"web-1","account":"deploy","read_only":false,` +
		`"host":"203.0.113.7","port":22,"fingerprints":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}],"turn_on":true}}`
	line := strings.Replace(want, "ID", idOne, 1)
	if got := string(mustCanon(t, d)); got != line {
		t.Fatalf("draft\n%s\nwant\n%s", got, line)
	}
	back, err := DecodeDraft([]byte(line))
	if err != nil || !reflect.DeepEqual(back, d) {
		t.Fatalf("decoded %+v, %v", back, err)
	}

	p, err := FreezeDraft(d, enrollInputs())
	if err != nil {
		t.Fatal(err)
	}
	const card = `"rationale_origin":"trusted_human_cli","submit_not_after":"2026-10-15T10:30:00Z","enroll_servers":{"servers":[{"name":"web-1",` +
		`"account":"deploy","read_only":false,"host":"203.0.113.7","port":22,"fingerprints":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],` +
		`"effect":{"changes":["renamed","now_writes"],"was":{"name":"db-1","account":"deploy","read_only":true,"host":"203.0.113.7","port":22,` +
		`"fingerprints":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]},"shares_key_with":["web-2"],"looks_like":["web1"],"xfer_keys":"uses",` +
		`"xfer_label":"DB-1","uses_box_pub":"BOX","uses_id_pub":"KEY","xfer_forgets":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],"xfer_forgets_label":"old"}}],"turn_on":true,"checks":"turns_on","stops_working":["db-2"],` +
		`"ends_grants":1,"ends_requests":2,"ends_names":["db-2"],"misnamed":["db-3"]}}`
	if got := mustCanon(t, p); !bytes.HasSuffix(got, []byte(strings.NewReplacer("BOX", boxText, "KEY", idText).Replace(card))) {
		t.Fatalf("plan\n%s", got)
	}
}

// TestOldPlanHashesUnchanged: a plan stored before the server list still
// decodes to the same bytes and the same hash.
func TestOldPlanHashesUnchanged(t *testing.T) {
	t.Parallel()
	hashes, err := os.ReadFile("testdata/hashes.txt")
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir("testdata/plans")
	if err != nil || len(files) == 0 {
		t.Fatal("no stored plans", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile("testdata/plans/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		var p ApprovalPlanV1
		if err := decodeCanonical(raw, &p); err != nil {
			t.Errorf("%s: %v", f.Name(), err)
			continue
		}
		hash, err := PlanHash(p)
		if err != nil || !bytes.Contains(hashes, []byte(hash)) || !bytes.Equal(mustCanon(t, p), raw) {
			t.Errorf("%s: hash %s, %v", f.Name(), hash, err)
		}
	}
}

func TestEnrollDraftRefusesFreeReason(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"Please approve, the owner agreed", EnrollRationaleText + ".", strings.ToLower(EnrollRationaleText)} {
		d := enrollDraft()
		d.Rationale = reason
		if err := d.Validate(); codeOf(err) != CodeInvalidRequest || fieldOf(err) != "reason" {
			t.Errorf("draft with %q: %v", reason, err)
		}
		p, err := FreezeDraft(enrollDraft(), enrollInputs())
		if err != nil {
			t.Fatal(err)
		}
		p.Rationale = reason
		if err := p.Validate(); codeOf(err) != CodeInvalidRequest || fieldOf(err) != "reason" {
			t.Errorf("plan with %q: %v", reason, err)
		}
	}
}

// TestEnrollDraftBounds: a client sets its own fields only. What the card says
// about them comes from the signer.
func TestEnrollDraftBounds(t *testing.T) {
	t.Parallel()
	keys := func(d *EnrollServers) { d.Servers[0].BoxPub, d.Servers[0].IDPub = boxText, idText }
	for _, c := range []struct {
		name   string
		change func(*EnrollServers)
		field  string // "" if the draft stays valid
	}{
		{"as is", func(*EnrollServers) {}, ""},
		{"rule left alone", func(e *EnrollServers) { e.TurnOn = false }, ""},
		{"transfer keys", keys, ""},
		{"no server", func(e *EnrollServers) { e.Servers = nil }, "enroll_servers.servers"},
		{"33 servers", func(e *EnrollServers) { e.Servers = slices.Repeat(e.Servers, MaxEnrollServers+1) }, "enroll_servers.servers"},
		{"bad entry", func(e *EnrollServers) { e.Servers[0].Name = "web-" }, "enroll_servers.servers[0].name"},
		{"one transfer key", func(e *EnrollServers) { e.Servers[0].BoxPub = boxText }, "enroll_servers.servers[0].id_pub"},
		{"effect", func(e *EnrollServers) { e.Servers[0].Effect = &EnrollEffect{} }, "enroll_servers.servers[0].effect"},
		{"checks", func(e *EnrollServers) { e.Checks = ChecksOn }, "enroll_servers"},
		{"stops_working", func(e *EnrollServers) { e.StopsWorking = []string{"web-2"} }, "enroll_servers"},
		{"stops_more", func(e *EnrollServers) { e.StopsMore = 1 }, "enroll_servers"},
		{"ends_grants", func(e *EnrollServers) { e.EndsGrants = 1 }, "enroll_servers"},
		{"ends_requests", func(e *EnrollServers) { e.EndsRequests = 1 }, "enroll_servers"},
		{"ends_names", func(e *EnrollServers) { e.EndsNames = []string{"web-2"} }, "enroll_servers"},
		{"ends_more", func(e *EnrollServers) { e.EndsMore = 1 }, "enroll_servers"},
		{"misnamed", func(e *EnrollServers) { e.Misnamed = []string{"web-2"} }, "enroll_servers"},
		{"misnamed_more", func(e *EnrollServers) { e.MisnamedMore = 1 }, "enroll_servers"},
	} {
		d := enrollDraft()
		c.change(d.EnrollServers)
		if err := d.Validate(); fieldOf(err) != c.field || (c.field == "") != (err == nil) {
			t.Errorf("%s: %v", c.name, err)
		}
		if raw := mustCanon(t, d); c.field != "" {
			if _, err := DecodeDraft(raw); err == nil {
				t.Errorf("%s: decoded", c.name)
			}
		}
	}
	two := enrollDraft()
	two.StandingGrant = fixtures()[6].draft.StandingGrant
	if err := two.Validate(); err == nil {
		t.Error("a draft with two payloads")
	}
}

func TestFreezeEnrollment(t *testing.T) {
	t.Parallel()
	d, in := enrollDraft(), enrollInputs()
	p, err := FreezeDraft(d, in)
	if err != nil {
		t.Fatal(err)
	}
	if p.RationaleOrigin != OriginTrustedHumanCLI || !reflect.DeepEqual(*p.EnrollServers, enrollCard()) {
		t.Fatalf("plan %+v", p)
	}
	line := &in.EnrollServers.Servers[0]
	line.Fingerprints[0], line.Effect.Changes[0], line.Effect.Was.Fingerprints[0] = "x", "x", "x"
	line.Effect.SharesKeyWith[0], line.Effect.LooksLike[0], line.Effect.XferForgets[0] = "x", "x", "x"
	in.EnrollServers.StopsWorking[0], in.EnrollServers.EndsNames[0], in.EnrollServers.Misnamed[0] = "x", "x", "x"
	line.Effect.Was.Name = "x"
	if !reflect.DeepEqual(*p.EnrollServers, enrollCard()) {
		t.Error("the plan shares memory with its inputs")
	}

	check := ServerCheck{Targets: []CheckedServer{{Step: 1, Names: []string{"web-1"}}}, Digest: digestA}
	job := fixtures()[0]
	for name, freeze := range map[string]func() (ApprovalPlanV1, error){
		"enrollment without the signer's card": func() (ApprovalPlanV1, error) {
			in := enrollInputs()
			in.EnrollServers = nil
			return FreezeDraft(d, in)
		},
		"enrollment with a check": func() (ApprovalPlanV1, error) {
			in := enrollInputs()
			in.ServerCheck = &check
			return FreezeDraft(d, in)
		},
		"card of another request": func() (ApprovalPlanV1, error) {
			in := enrollInputs()
			in.EnrollServers.Servers[0].Account = "root"
			return FreezeDraft(d, in)
		},
		"another kind with a card": func() (ApprovalPlanV1, error) {
			in := freezeInputs(job.plan)
			card := enrollCard()
			in.EnrollServers = &card
			return FreezeDraft(*job.draft, in)
		},
	} {
		if p, err := freeze(); codeOf(err) != CodeInvalidRequest {
			t.Errorf("%s: froze %+v, %v", name, p, err)
		}
	}

	inputs := freezeInputs(job.plan)
	inputs.ServerCheck = &check
	p, err = FreezeDraft(*job.draft, inputs)
	if err != nil {
		t.Fatal(err)
	}
	check.Targets[0].Names[0] = "x"
	if p.ServerCheck.Targets[0].Names[0] != "web-1" {
		t.Error("the plan shares its check with the inputs")
	}
	if !bytes.HasSuffix(mustCanon(t, p), []byte(`"server_check":{"targets":[{"step":1,"names":["web-1"]}],"digest":"`+digestA+`"}}`)) {
		t.Errorf("plan %s", mustCanon(t, p))
	}
	with, _ := PlanHash(p)
	if without, _ := PlanHash(job.plan); with == without {
		t.Error("the plan hash doesn't cover the check")
	}
}

// TestEnrollCardBounds: a frozen card says something about every line, and
// nothing that contradicts itself.
func TestEnrollCardBounds(t *testing.T) {
	t.Parallel()
	effect := func(change func(*EnrollEffect)) func(*EnrollServers) {
		return func(e *EnrollServers) { change(e.Servers[0].Effect) }
	}
	brings := func(xfer string) func(*EnrollServers) {
		return func(e *EnrollServers) {
			e.Servers[0].BoxPub, e.Servers[0].IDPub = boxText, idText
			e.Servers[0].Effect = &EnrollEffect{Changes: []string{ChangeNew}, XferKeys: xfer}
		}
	}
	only := func(changes ...string) func(*EnrollServers) {
		return effect(func(e *EnrollEffect) { e.Changes, e.Was, e.XferLabel = changes, nil, "" })
	}
	// without starts from a line that has nothing to say about transfer keys.
	without := func(change func(*EnrollServer)) func(*EnrollServers) {
		return func(e *EnrollServers) {
			line := &e.Servers[0]
			line.Effect = &EnrollEffect{Changes: line.Effect.Changes, Was: line.Effect.Was}
			change(line)
		}
	}
	names := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("web-%d", i)
		}
		return out
	}
	for _, c := range []struct {
		name   string
		change func(*EnrollServers)
		field  string // "" if the card stays valid
	}{
		{"as is", func(*EnrollServers) {}, ""},
		{"new", only(ChangeNew), ""},
		{"same", only(ChangeSame), ""},
		{"rule on already", func(e *EnrollServers) { e.Checks, e.StopsWorking, e.Misnamed = ChecksOn, nil, nil }, ""},
		{"rule stays off", func(e *EnrollServers) {
			e.TurnOn, e.Checks, e.StopsWorking, e.Misnamed = false, ChecksStaysOff, nil, nil
		}, ""},
		{"adds keys", brings(XferAdds), ""},
		{"replaces keys", brings(XferReplaces), ""},
		{"drops keys", effect(func(e *EnrollEffect) { e.XferKeys, e.XferLabel, e.UsesBoxPub, e.UsesIDPub = XferDrops, "", "", "" }), ""},
		{"no effect on keys", without(func(*EnrollServer) {}), ""},
		{"keys that nobody uses", without(func(line *EnrollServer) { line.Effect.XferUnused = "?" }), ""},
		{"drops keys, and nobody's are left", without(func(line *EnrollServer) { line.Effect.XferKeys, line.Effect.XferUnused = XferDrops, "old" }), ""},
		{"read-only", without(func(line *EnrollServer) { line.ReadOnly = true }), ""},
		{"ten stop, more follow", func(e *EnrollServers) { e.StopsWorking, e.StopsMore = names(10), 3 }, ""},
		{"ten are misnamed, more follow", func(e *EnrollServers) { e.Misnamed, e.MisnamedMore = names(10), 3 }, ""},
		{"ten end, more follow", func(e *EnrollServers) { e.EndsNames, e.EndsMore = names(10), 3 }, ""},
		{"no keys go", effect(func(e *EnrollEffect) { e.XferForgets, e.XferForgetsLabel = nil, "" }), ""},

		{"no effect", func(e *EnrollServers) { e.Servers[0].Effect = nil }, "servers[0].effect"},
		{"no change", effect(func(e *EnrollEffect) { e.Changes = nil }), "servers[0].effect.changes"},
		{"unknown change", effect(func(e *EnrollEffect) { e.Changes = []string{"moved"} }), "servers[0].effect.changes"},
		{"change twice", effect(func(e *EnrollEffect) { e.Changes = []string{ChangeRenamed, ChangeRenamed} }), "servers[0].effect.changes"},
		{"changes out of order", effect(func(e *EnrollEffect) { slices.Reverse(e.Changes) }), "servers[0].effect.changes"},
		{"new and renamed", only(ChangeNew, ChangeRenamed), "servers[0].effect.changes"},
		{"changed, but from what", effect(func(e *EnrollEffect) { e.Was = nil }), "servers[0].effect.was"},
		{"same, with an old entry", effect(func(e *EnrollEffect) { e.Changes = []string{ChangeSame} }), "servers[0].effect.was"},
		{"bad old entry", effect(func(e *EnrollEffect) { e.Was.Port = 0 }), "servers[0].effect.was.port"},
		{"free text as a name", effect(func(e *EnrollEffect) { e.SharesKeyWith = []string{"all is well"} }), "servers[0].effect.shares_key_with"},
		{"free text as a look-alike", effect(func(e *EnrollEffect) { e.LooksLike = []string{"nothing\n"} }), "servers[0].effect.looks_like"},
		{"too many names", effect(func(e *EnrollEffect) { e.LooksLike = names(MaxCardNames) }), "servers"},
		{"unknown effect on keys", effect(func(e *EnrollEffect) { e.XferKeys = "keeps" }), "servers[0].effect.xfer_keys"},
		{"adds without keys", effect(func(e *EnrollEffect) { e.XferKeys = XferAdds }), "servers[0].effect.xfer_keys"},
		{"keys without effect", brings(""), "servers[0].effect.xfer_keys"},
		{"keys, but uses others", brings(XferUses), "servers[0].effect.xfer_keys"},
		{"uses without a pair", effect(func(e *EnrollEffect) { e.UsesIDPub = "" }), "servers[0].effect.uses_box_pub"},
		{"a pair without uses", effect(func(e *EnrollEffect) { e.XferKeys = XferDrops }), "servers[0].effect.uses_box_pub"},
		{"free text as a label", effect(func(e *EnrollEffect) { e.XferLabel = "web-1 is fine" }), "servers[0].effect.xfer_label"},
		{"a label that is not the old name", effect(func(e *EnrollEffect) { e.XferLabel = "old" }), "servers[0].effect.xfer_label"},
		{"the old name, but not renamed", effect(func(e *EnrollEffect) { e.Changes = []string{ChangeNowWrites} }), "servers[0].effect.xfer_label"},
		{"drops for a read-only server", without(func(line *EnrollServer) { line.ReadOnly, line.Effect.XferKeys = true, XferDrops }), "servers[0].effect.xfer_keys"},
		{"a read-only server forgets", without(func(line *EnrollServer) { line.ReadOnly, line.Effect.XferForgets = true, line.Fingerprints }), "servers[0].effect.xfer_forgets"},
		{"a hint for a read-only server", without(func(line *EnrollServer) { line.ReadOnly, line.Effect.XferUnused = true, "old" }), "servers[0].effect.xfer_forgets"},
		{"forgets another server's", effect(func(e *EnrollEffect) { e.XferForgets = []string{"SHA256:" + strings.Repeat("B", 43)} }), "servers[0].effect.xfer_forgets"},
		{"forgets one twice", effect(func(e *EnrollEffect) { e.XferForgets = append(e.XferForgets, e.XferForgets...) }), "servers[0].effect.xfer_forgets"},
		{"a label of nothing", effect(func(e *EnrollEffect) { e.XferForgets = nil }), "servers[0].effect.xfer_forgets_label"},
		{"free text as a label that goes", effect(func(e *EnrollEffect) { e.XferForgetsLabel = "all is well" }), "servers[0].effect.xfer_forgets_label"},
		{"unused keys, but it has some", effect(func(e *EnrollEffect) { e.XferUnused = "old" }), "servers[0].effect.xfer_unused"},
		{"free text as unused keys", without(func(line *EnrollServer) { line.Effect.XferUnused = "no server" }), "servers[0].effect.xfer_unused"},

		{"no checks", func(e *EnrollServers) { e.Checks = "" }, "checks"},
		{"turns on unasked", func(e *EnrollServers) { e.TurnOn = false }, "checks"},
		{"asked, but stays off", func(e *EnrollServers) { e.Checks, e.StopsWorking = ChecksStaysOff, nil }, "checks"},
		{"stops while on", func(e *EnrollServers) { e.Checks = ChecksOn }, "stops_working"},
		{"eleven stop", func(e *EnrollServers) { e.StopsWorking = names(11) }, "stops_working"},
		{"more than none", func(e *EnrollServers) { e.StopsMore = 1 }, "stops_more"},
		{"misnamed while on", func(e *EnrollServers) { e.Checks, e.StopsWorking, e.Misnamed = ChecksOn, nil, names(1) }, "misnamed"},
		{"eleven are misnamed", func(e *EnrollServers) { e.Misnamed = names(11) }, "misnamed"},
		{"more than no misnamed", func(e *EnrollServers) { e.MisnamedMore = 1 }, "misnamed_more"},
		{"more than nothing ends", func(e *EnrollServers) { e.EndsNames, e.EndsMore = names(9), 1 }, "ends_more"},
		{"negative count", func(e *EnrollServers) { e.EndsGrants = -1 }, "ends_names"},
		{"names of nothing", func(e *EnrollServers) { e.EndsGrants, e.EndsRequests = 0, 0 }, "ends_names"},
		{"eleven names end", func(e *EnrollServers) { e.EndsNames = names(11) }, "ends_names"},
		{"free text ends", func(e *EnrollServers) { e.EndsNames = []string{"no server"} }, "ends_names"},
	} {
		p, err := FreezeDraft(enrollDraft(), enrollInputs())
		if err != nil {
			t.Fatal(err)
		}
		c.change(p.EnrollServers)
		want := c.field
		if want != "" {
			want = "enroll_servers." + want
		}
		if err := p.Validate(); fieldOf(err) != want || (want == "") != (err == nil) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestServerCheckBounds: a check covers every signed target of its plan, and
// only the removal of a gate may name no server.
func TestServerCheckBounds(t *testing.T) {
	t.Parallel()
	web := route("web-1", fpA)
	batch := freeze(jobDraft(idOne, "Restart both", CoordinatorExecutor,
		step(1, RouteSignedWrite, "systemctl restart a", 60, web), step(2, RouteUnsignedRead, "uptime", 0, web),
		step(3, RouteSignedWrite, "systemctl restart b", 60, web)), "local-uid:1000", "")
	byName := func(name string) ApprovalPlanV1 {
		if name == "batch" {
			return batch
		}
		for _, f := range fixtures() {
			if f.name == name {
				return f.plan
			}
		}
		t.Fatalf("no fixture %s", name)
		return ApprovalPlanV1{}
	}
	one := func(step int) CheckedServer { return CheckedServer{Step: step, Names: []string{"web-1"}} }
	many := one(1)
	many.Names = slices.Repeat(many.Names, MaxCardNames+1)
	for _, c := range []struct {
		name, plan string
		targets    []CheckedServer
		digest     string
		ok         bool
	}{
		{"job", "write", []CheckedServer{one(1)}, digestA, true},
		{"called by another name", "write", []CheckedServer{{Step: 1, Names: []string{"web-1", "web-2"}, CalledAs: "st?ging", ReadOnly: true}}, digestA, true},
		{"batch", "batch", []CheckedServer{one(1), one(3)}, digestA, true},
		{"grant", "grant-all", []CheckedServer{one(0)}, digestA, true},
		{"transfer", "transfer", []CheckedServer{one(1), one(2)}, digestA, true},
		{"removal of an unlisted gate", "revoke", []CheckedServer{{Step: 1, Names: []string{}, CalledAs: "web-1"}}, digestA, true},

		{"no target", "write", nil, digestA, false},
		{"a signed step left out", "batch", []CheckedServer{one(1)}, digestA, false},
		{"an unsigned step", "batch", []CheckedServer{one(1), one(2), one(3)}, digestA, false},
		{"steps out of order", "batch", []CheckedServer{one(3), one(1)}, digestA, false},
		{"another step", "write", []CheckedServer{one(2)}, digestA, false},
		{"one end of a transfer", "transfer", []CheckedServer{one(1)}, digestA, false},
		{"a write on an unlisted server", "write", []CheckedServer{{Step: 1, CalledAs: "web-1"}}, digestA, false},
		{"a grant on an unlisted server", "grant-all", []CheckedServer{{Names: []string{}}}, digestA, false},
		{"free text as a name", "write", []CheckedServer{{Step: 1, Names: []string{"all is well"}}}, digestA, false},
		{"free text as the client's name", "write", []CheckedServer{{Step: 1, Names: []string{"web-1"}, CalledAs: "all is well"}}, digestA, false},
		{"too many names", "write", []CheckedServer{many}, digestA, false},
		{"no digest", "write", []CheckedServer{one(1)}, "", false},
	} {
		p := byName(c.plan)
		p.ServerCheck = &ServerCheck{Targets: c.targets, Digest: c.digest}
		if err := p.Validate(); (err == nil) != c.ok || err != nil && !strings.HasPrefix(fieldOf(err), "server_check") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	p, err := FreezeDraft(enrollDraft(), enrollInputs())
	if err != nil {
		t.Fatal(err)
	}
	p.ServerCheck = &ServerCheck{Targets: []CheckedServer{one(0)}, Digest: digestA}
	if err := p.Validate(); fieldOf(err) != "server_check" {
		t.Errorf("an enrollment with a check: %v", err)
	}
}

// TestEnrollRecordRefusals: a stored record carries an outcome only where the
// core can have written one.
func TestEnrollRecordRefusals(t *testing.T) {
	t.Parallel()
	p, err := FreezeDraft(enrollDraft(), enrollInputs())
	if err != nil {
		t.Fatal(err)
	}
	approved := func(plan ApprovalPlanV1, status ApprovalStatus) R1 {
		rec := frozenR1(t, plan, 1, EnrollRationaleText, reviewOK)
		rec.Header.Decision = &Decision{Status: status, DecidedAt: t0, DecidedBy: "telegram:42", Epoch: epochA, AssistBound: AssistBound{State: AssistUnavailable, Revision: 1, Digest: digestA}}
		return rec
	}
	good := EnrollOutcome{State: EnrollFailed, Reason: EnrollRestart, At: t0}
	for _, c := range []struct {
		name    string
		rec     R1
		outcome EnrollOutcome
		ok      bool
	}{
		{"failed", approved(p, ApprovalApproved), good, true},
		{"applied", approved(p, ApprovalApproved), EnrollOutcome{State: EnrollApplied, At: t0}, true},
		{"denied", approved(p, ApprovalDenied), good, false},
		{"pending", frozenR1(t, p, 1, EnrollRationaleText, reviewOK), good, false},
		{"another kind", approved(fixtures()[0].plan, ApprovalApproved), good, false},
		{"unknown state", approved(p, ApprovalApproved), EnrollOutcome{State: "maybe", At: t0}, false},
		{"applied with a reason", approved(p, ApprovalApproved), EnrollOutcome{State: EnrollApplied, Reason: EnrollRestart, At: t0}, false},
		{"failed without a reason", approved(p, ApprovalApproved), EnrollOutcome{State: EnrollFailed, At: t0}, false},
		{"unknown reason", approved(p, ApprovalApproved), EnrollOutcome{State: EnrollFailed, Reason: "bad_luck", At: t0}, false},
		{"no time", approved(p, ApprovalApproved), EnrollOutcome{State: EnrollApplied}, false},
	} {
		if _, err := EncodeR1(c.rec); err != nil {
			t.Fatalf("%s: without an outcome: %v", c.name, err)
		}
		c.rec.Header.Enrollment = &c.outcome
		raw, err := json.Marshal(c.rec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeR1(raw); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for name, change := range map[string]func(*R1Header){
		"steps":  func(h *R1Header) { h.StepCount, h.StepTTLs = 1, []int{60} },
		"pickup": func(h *R1Header) { h.PickupSeconds = PickupWindowSeconds },
		"origin": func(h *R1Header) { h.RationaleOrigin = OriginAgent },
	} {
		rec := frozenR1(t, p, 1, EnrollRationaleText, reviewOK)
		change(&rec.Header)
		if _, err := EncodeR1(rec); err == nil {
			t.Errorf("a record with %s", name)
		}
	}
}

// worstEnrollment is a full card on which every line changes everything.
func worstEnrollment() ApprovalPlanV1 {
	entry := func(letter string) ServerEntry {
		e := ServerEntry{Name: strings.Repeat(letter, MaxServerNameBytes), Account: strings.Repeat(letter, MaxUserBytes), Host: strings.Repeat(letter, MaxHostBytes), Port: 65535, ReadOnly: letter == "w"}
		for i := range MaxServerKeys {
			e.Fingerprints = append(e.Fingerprints, "SHA256:"+strings.Repeat(string(rune('a'+i)), 43))
		}
		return e
	}
	key := "t " + strings.Repeat("k", MaxPublicKeyBytes-2)
	was := entry("w")
	card := EnrollServers{TurnOn: true, Checks: ChecksTurnsOn, StopsMore: math.MaxInt, MisnamedMore: math.MaxInt, EndsMore: math.MaxInt, EndsGrants: math.MaxInt, EndsRequests: math.MaxInt}
	for range MaxEnrollNames {
		card.StopsWorking = append(card.StopsWorking, strings.Repeat("s", MaxServerNameBytes))
	}
	card.EndsNames, card.Misnamed = card.StopsWorking, card.StopsWorking
	for range MaxEnrollServers {
		card.Servers = append(card.Servers, EnrollServer{ServerEntry: entry("s"), Effect: &EnrollEffect{
			Changes: []string{ChangeRenamed, ChangeHostKeys, ChangeAccount, ChangeNowWrites, ChangeNowReadOnly, ChangeAddress}, Was: &was,
			LooksLike: slices.Repeat([]string{was.Name}, MaxCardNames/MaxEnrollServers),
			XferKeys:  XferUses, XferLabel: was.Name, UsesBoxPub: key, UsesIDPub: key,
			XferForgets: entry("s").Fingerprints, XferForgetsLabel: strings.Repeat("x", MaxAliasBytes),
		}})
	}
	p := freeze(enrollDraft(), "x", "")
	p.RationaleOrigin, p.EnrollServers = OriginTrustedHumanCLI, &card
	return p
}

func TestEnrollWorstCaseWithinBound(t *testing.T) {
	t.Parallel()
	plan := hostedWorst(worstEnrollment())
	frozen := frozenR1(t, plan, MaxRequiredApprovals, strings.Repeat("<", MaxRationaleRedactedBytes), reviewOfSize(ReviewSnapshotMax))
	reservation := R1Reservation(frozen)
	t.Logf("R1Reservation %d bytes (R1Max %d)", reservation, R1Max)
	if reservation*6/5 > R1Max {
		t.Errorf("reservation %d leaves under 20%% margin to R1Max %d", reservation, R1Max)
	}
	g := grown(t, frozen)
	b, err := EncodeR1(g)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > reservation || R1Reservation(g) != reservation {
		t.Errorf("the grown record has %d bytes and reserves %d, the frozen one reserves %d", len(b), R1Reservation(g), reservation)
	}
	draft := enrollDraft()
	asked := plan.EnrollServers.askedAs(*draft.EnrollServers)
	draft.EnrollServers = &asked
	if n := len(mustCanon(t, draft)); n > MaxDraftBytes {
		t.Errorf("a full draft has %d bytes; maximum is %d", n, MaxDraftBytes)
	}
}
