package approvalplan

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func testServerEntry() ServerEntry {
	return ServerEntry{
		Name: "web-1", Account: "deploy", Host: "203.0.113.7", Port: 22,
		Fingerprints: []string{"SHA256:" + strings.Repeat("A", 43)},
	}
}

func TestServerNameGrammar(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"a", "7", "web-1", "Web.1", "deploy@web:22", "a_b", strings.Repeat("n", 64)} {
		if !ValidServerName(good) {
			t.Errorf("%q must be a server name", good)
		}
	}
	for _, bad := range []string{
		"", ".web", "-web", "web-", "staging.", "web:", "a b", "a,b", "a;b", "a$b", "a\nb", "wéb", "web\x00",
		strings.Repeat("n", 65),
	} {
		if ValidServerName(bad) {
			t.Errorf("%q must not be a server name", bad)
		}
	}
}

func TestServerEntryBounds(t *testing.T) {
	t.Parallel()
	fp := func(c string) string { return "SHA256:" + strings.Repeat(c, 43) }
	keys := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fp(string(rune('a' + i)))
		}
		return out
	}
	for _, c := range []struct {
		name   string
		change func(*ServerEntry)
		field  string // "" if the entry stays valid
	}{
		{"as is", func(*ServerEntry) {}, ""},
		{"name", func(e *ServerEntry) { e.Name = "web-" }, "name"},
		{"longest account", func(e *ServerEntry) { e.Account = strings.Repeat("u", 64) }, ""},
		{"account too long", func(e *ServerEntry) { e.Account = strings.Repeat("u", 65) }, "account"},
		{"no account", func(e *ServerEntry) { e.Account = "" }, "account"},
		{"account with a space", func(e *ServerEntry) { e.Account = "a b" }, "account"},
		{"longest host", func(e *ServerEntry) { e.Host = strings.Repeat("h", 253) }, ""},
		{"host too long", func(e *ServerEntry) { e.Host = strings.Repeat("h", 254) }, "host"},
		{"no host", func(e *ServerEntry) { e.Host = "" }, "host"},
		{"port 0", func(e *ServerEntry) { e.Port = 0 }, "port"},
		{"last port", func(e *ServerEntry) { e.Port = 65535 }, ""},
		{"port too high", func(e *ServerEntry) { e.Port = 65536 }, "port"},
		{"no host key", func(e *ServerEntry) { e.Fingerprints = nil }, "fingerprints"},
		{"eight host keys", func(e *ServerEntry) { e.Fingerprints = keys(8) }, ""},
		{"nine host keys", func(e *ServerEntry) { e.Fingerprints = keys(9) }, "fingerprints"},
		{"not sorted", func(e *ServerEntry) { e.Fingerprints = []string{fp("b"), fp("a")} }, "fingerprints"},
		{"repeated", func(e *ServerEntry) { e.Fingerprints = []string{fp("a"), fp("a")} }, "fingerprints"},
		{"one character short", func(e *ServerEntry) { e.Fingerprints = []string{fp("a")[:49]} }, "fingerprints"},
		{"padded", func(e *ServerEntry) { e.Fingerprints = []string{fp("a") + "="} }, "fingerprints"},
		{"URL alphabet", func(e *ServerEntry) { e.Fingerprints = []string{fp("_")} }, "fingerprints"},
		{"plus and slash", func(e *ServerEntry) { e.Fingerprints = []string{fp("+"), fp("/")} }, ""},
		{"other hash", func(e *ServerEntry) { e.Fingerprints = []string{"MD5:" + strings.Repeat("a", 43)} }, "fingerprints"},
	} {
		e := testServerEntry()
		c.change(&e)
		err := e.Validate()
		if c.field == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		var ce *CodeError
		if !errors.As(err, &ce) || ce.Code != CodeInvalidRequest || ce.Field != c.field {
			t.Errorf("%s: Validate() = %v, want a refusal of %s", c.name, err, c.field)
		}
	}
}

func TestEnrollServerValidatesTransferKeys(t *testing.T) {
	t.Parallel()
	const box, id = "sshgate-xfer-box-x25519 AAAA=", "sshgate-xfer-id-ed25519 AAAA="
	for _, c := range []struct {
		name     string
		box, id  string
		readOnly bool
		ok       bool
	}{
		{"none", "", "", false, true},
		{"none, read-only", "", "", true, true},
		{"both", box, id, false, true},
		{"both, read-only", box, id, true, false},
		{"box only", box, "", false, false},
		{"id only", "", id, false, false},
		{"box is no key", "box", id, false, false},
		{"id is two lines", box, id + "\nx y", false, false},
	} {
		s := EnrollServer{ServerEntry: testServerEntry(), BoxPub: c.box, IDPub: c.id}
		s.ReadOnly = c.readOnly
		if err := s.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: Validate() = %v", c.name, err)
		}
	}
	if (EnrollServer{BoxPub: box, IDPub: id}).Validate() == nil {
		t.Error("a line without an entry must be refused")
	}
}

// The field names and their order are the wire and the stored form.
func TestEnrollPayloadEncoding(t *testing.T) {
	t.Parallel()
	entry := testServerEntry()
	fp := entry.Fingerprints[0]
	bare := `"name":"web-1","account":"deploy","read_only":false,"host":"203.0.113.7","port":22,"fingerprints":["` + fp + `"]`
	for _, c := range []struct {
		name string
		v    any
		want string
	}{
		{"sent by the client", EnrollServers{Servers: []EnrollServer{{ServerEntry: entry}}, TurnOn: true},
			`{"servers":[{` + bare + `}],"turn_on":true}`},
		{"filled in by the signer", EnrollServers{
			Servers: []EnrollServer{{ServerEntry: entry, BoxPub: "b", IDPub: "i", Effect: &EnrollEffect{
				Changes: []string{ChangeRenamed}, Was: &entry, SharesKeyWith: []string{"s"}, LooksLike: []string{"l"},
				XferKeys: XferUses, XferLabel: "x", UsesBoxPub: "ub", UsesIDPub: "ui"}}},
			Checks: ChecksTurnsOn, StopsWorking: []string{"old"}, StopsMore: 1, EndsGrants: 2, EndsRequests: 3, EndsNames: []string{"e"}},
			`{"servers":[{` + bare + `,"box_pub":"b","id_pub":"i","effect":{"changes":["renamed"],"was":{` + bare + `},` +
				`"shares_key_with":["s"],"looks_like":["l"],"xfer_keys":"uses","xfer_label":"x","uses_box_pub":"ub","uses_id_pub":"ui"}}],` +
				`"checks":"turns_on","stops_working":["old"],"stops_more":1,"ends_grants":2,"ends_requests":3,"ends_names":["e"]}`},
		{"check", ServerCheck{Targets: []CheckedServer{{Step: 1, Names: []string{"a"}}, {Names: []string{}, CalledAs: "c", ReadOnly: true}}, Digest: "d"},
			`{"targets":[{"step":1,"names":["a"]},{"step":0,"names":[],"called_as":"c","read_only":true}],"digest":"d"}`},
	} {
		got, err := Canonical(c.v)
		if err != nil || string(got) != c.want {
			t.Errorf("%s:\n got %s (%v)\nwant %s", c.name, got, err, c.want)
		}
	}
}

func TestCalledAs(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"":                             "",
		"web-1":                        "web-1",
		"a,b;$c":                       "a,b;$c",
		"a b\n\"\\<>&\x7f":             "a?b???????",
		"é":                            "??",
		strings.Repeat("n", 70):        strings.Repeat("n", 64),
		strings.Repeat("n", 63) + "é!": strings.Repeat("n", 63) + "?",
	} {
		if got := CalledAs(raw); got != want {
			t.Errorf("CalledAs(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestRefusalFixedTexts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		refusal *Refusal
		want    string
	}{
		{RefuseListChanged(), "server_list_changed: the signer's list changed after this request was made. Nothing was signed. Ask again."},
		{RefuseListUnusable(), "server_list_unusable: the signer can't read its server list, so it signs nothing. A person must repair it there."},
		{RefuseClientTooOld(), "client_too_old: this client is too old for the signer's server list. Nothing was signed. A person must update it."},
		{RefuseNoAICheck(), "ai_check_unavailable: this signer has no AI provider, so it can't check standing instructions. Ask the user."},
		{RefuseReadsStopped(), "reads_stopped: the user stopped reads at the signer. Only they can allow them again."},
	} {
		if got := c.refusal.Error(); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
		var ce *CodeError
		if !errors.As(error(c.refusal), &ce) || ce.Code != CodeInvalidRequest {
			t.Errorf("%s must unwrap to invalid_request", c.refusal.Name)
		}
	}
}

func TestParseRefusal(t *testing.T) {
	t.Parallel()
	for _, name := range refusalNames {
		if got, ok := ParseRefusal((&Refusal{name, "why"}).Error()); !ok || got != name {
			t.Errorf("ParseRefusal(%s) = %q, %v", name, got, ok)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(refusalNames)))) != 11 {
		t.Error("want eleven different refusals")
	}
	marked := false
	for _, bad := range []string{
		"", "server_not_enrolled", "server_not_enrolled:", "server_not_enrolled: ", "server_not_enrolled:x",
		" server_not_enrolled: x", "error: server_not_enrolled: x", "the server said \"server_not_enrolled: x\"",
		"Server_not_enrolled: x", "server_unknown: x", "invalid_request: x",
	} {
		if name, ok := ParseRefusal(bad); ok || name != "" {
			if !marked {
				marked = true
				t.Log("MUTATION-EFFECT parse-refusal-accepts-prefix")
			}
			t.Errorf("ParseRefusal(%q) = %q, %v; want nothing", bad, name, ok)
		}
	}
}
