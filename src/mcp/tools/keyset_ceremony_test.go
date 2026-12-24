package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func fleetPub(name rune) ed25519.PublicKey {
	return ceremonyKey(byte(name-'A') + 1).Public().(ed25519.PublicKey)
}

func fleetKeyText(name rune) string { return base64.StdEncoding.EncodeToString(fleetPub(name)) }

// The signer's four states. A is the first key, B the one that replaces it.
var fleetStates = map[string]SigningKeys{
	"S0": {Active: fleetKeyText('A')},
	"S1": {Active: fleetKeyText('A'), Other: fleetKeyText('B'), OtherSlot: "next", OtherPrivate: true},
	"S2": {Active: fleetKeyText('B'), Other: fleetKeyText('A'), OtherSlot: "old", OtherPrivate: true},
	"S3": {Active: fleetKeyText('B'), Other: fleetKeyText('A'), OtherSlot: "old"},
}

// keysetFleet is a signer that approves everything and one gate per server.
// A server is named by what it holds: "AB" accepts A and B in that order;
// "old", "broken" and "down" have no usable key set; "renamed" calls its
// account by another name.
type keysetFleet struct {
	t         *testing.T
	ceremony  KeysetCeremony
	approvals *slcFakeApprovals
	gates     *ceremonyHosts
	out       bytes.Buffer
	probe     map[int]func() (stdout string, exit int, err error) // replaces the status answer
	drafts    []approvalplan.ApprovalDraft
	probes    atomic.Int32
	list      serverlist.List // of the signer
	lookups   []int           // the servers of each question about it

	reports   [][]approvalwire.ServerReport // each request
	reportErr func(n int) error             // of the n-th request, from 1
}

func (f *keysetFleet) statusLine(port int, user string) string {
	set := f.gates.sets[port]
	digest, err := set.Digest()
	if err != nil {
		f.t.Error(err)
	}
	keys := []map[string]string{}
	for _, k := range set.Keys {
		keys = append(keys, map[string]string{"kid": k.Kid, "role": string(k.Role)})
	}
	format := keyset.FormatKeyset
	if set.Seq == 0 {
		format = keyset.FormatLegacy
	}
	line, err := json.Marshal(map[string]any{"format": format, "seq": set.Seq, "digest": digest, "keys": keys, "ledger": map[string]string{}, "account": user})
	if err != nil {
		f.t.Error(err)
	}
	return string(line) + "\n"
}

func (f *keysetFleet) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, out, errOut io.Writer) (int, error) {
	if guard != nil {
		return f.gates.RunPhasedTo(ctx, host, user, port, wire, stdin, guard, out, errOut)
	}
	f.probes.Add(1)
	if wire != "SSHGATE_KEYSET_STATUS" {
		f.t.Errorf("unsigned command %q", wire)
	}
	if answer := f.probe[port]; answer != nil {
		stdout, exit, err := answer()
		_, _ = io.WriteString(out, stdout)
		return exit, err
	}
	_, _ = io.WriteString(out, f.statusLine(port, user))
	return 0, nil
}

// newKeysetFleet registers the servers as h1, h2, ... on the ports 3001, ...
func newKeysetFleet(t *testing.T, keys SigningKeys, servers ...string) *keysetFleet {
	t.Helper()
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	clock := elapsedtest.NewFake(t0)
	dir := t.TempDir()
	reg, err := registry.New(filepath.Join(dir, "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &keysetFleet{t: t, approvals: &slcFakeApprovals{}, probe: map[int]func() (string, int, error){},
		gates: &ceremonyHosts{t: t, clock: clock, sets: map[int]*keyset.Keyset{}, hosts: map[int]approvalplan.RouteSnapshot{}, answer: map[int]func(io.Writer) (int, error){}, started: time.Now()}}
	for i, holds := range servers {
		port := 3001 + i
		entry := registry.Entry{Host: "127.0.0.1", Port: port, User: "ops", Fingerprint: madeFingerprint(fmt.Sprint(port)), AddedAt: t0}
		switch holds {
		case "old":
			f.probe[port] = func() (string, int, error) { return "", 77, nil }
		case "broken":
			f.probe[port] = func() (string, int, error) { return `{"error":"gate.pub cannot be loaded"}` + "\n", 70, nil }
		case "down":
			f.probe[port] = func() (string, int, error) { return "", 0, errors.New("ssh: dial tcp: connection refused") }
		case "renamed":
			f.gates.sets[port] = ceremonySet(t, 0, []ed25519.PublicKey{fleetPub('A')})
			f.probe[port] = func() (string, int, error) { return f.statusLine(port, "ops@example.com"), 0, nil }
		case "read-only":
			entry.ReadOnly = true
			f.probe[port] = func() (string, int, error) { t.Error("a read-only server was asked"); return "", 0, nil }
		default:
			var pubs []ed25519.PublicKey
			for _, name := range holds {
				pubs = append(pubs, fleetPub(name))
			}
			f.gates.sets[port] = ceremonySet(t, uint64(2*(len(pubs)-1)), pubs)
		}
		alias := fmt.Sprintf("h%d", i+1)
		if err := reg.Add(alias, entry); err != nil {
			t.Fatal(err)
		}
		f.gates.hosts[port] = registry.Snapshot(alias, entry)
	}
	f.approvals.submit = func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
		f.drafts = append(f.drafts, d)
		now := clock.Wall()
		return approvalplan.Summary{RequestID: d.RequestID, Kind: d.Kind, PlanHash: strings.Repeat("a", 64), Coordinator: d.Coordinator, CreatedAt: now,
			RequestExpiresAt: now.Add(5 * time.Minute), ApprovalStatus: approvalplan.ApprovalApproved, DecidedAt: &now, AuthMode: "human"}, nil
	}
	f.approvals.claim = func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
		now := clock.Wall()
		var lines []string
		for _, step := range f.drafts[len(f.drafts)-1].CommandJob.Steps {
			lines = append(lines, ceremonyLine(t, step, now, nil))
		}
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &now, SignedAt: &now, Signatures: lines}, nil
	}
	f.ceremony = KeysetCeremony{
		Runner: &Runner{Servers: reg, Phased: f, Approvals: f.approvals, Clock: clock,
			SyncSleep: func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }},
		SigningKeys: func(context.Context) (SigningKeys, error) { return keys, nil },
		Lookup:      f.lookup,
		Report:      f.report,
		GatePubPath: filepath.Join(dir, "pubkey-distrib", "gate.pub"),
		Out:         &f.out,
	}
	return f
}

// lookup answers for the fleet's list by the signer's own rules.
func (f *keysetFleet) lookup(_ context.Context, servers []approvalwire.ServerQuery) (approvalwire.ServerLookup, error) {
	f.lookups = append(f.lookups, len(servers))
	answer := approvalwire.ServerLookup{Checks: f.list.On}
	for _, q := range servers {
		var state approvalwire.ServerState
		state.Listed, state.ListedAs, state.NameTaken, state.Differs, state.Details = serverlist.Answer(f.list, nil, approvalplan.ServerEntry(q))
		answer.Servers = append(answer.Servers, state)
	}
	return answer, nil
}

// report stores what a signer with the fleet's list would.
func (f *keysetFleet) report(_ context.Context, reports []approvalwire.ServerReport) ([]bool, error) {
	f.reports = append(f.reports, reports)
	if f.reportErr != nil {
		if err := f.reportErr(len(f.reports)); err != nil {
			return nil, err
		}
	}
	stored := make([]bool, len(reports))
	for i, r := range reports {
		stored[i] = slices.ContainsFunc(f.list.Entries, func(e approvalplan.ServerEntry) bool {
			return e.Account == r.Account && slices.Contains(e.Fingerprints, r.Fingerprint)
		})
	}
	return stored, nil
}

func (f *keysetFleet) rename(alias, to string) {
	f.t.Helper()
	servers := f.ceremony.Runner.Servers
	entry, _ := servers.Get(alias)
	if err := errors.Join(servers.Remove(alias), servers.Add(to, entry)); err != nil {
		f.t.Fatal(err)
	}
	f.gates.hosts[entry.Port] = registry.Snapshot(to, entry)
}

// enlist turns checks on and puts the servers on the list.
func (f *keysetFleet) enlist(aliases ...string) {
	f.list = serverlist.List{On: true}
	for _, alias := range aliases {
		entry, ok := f.ceremony.Runner.Servers.Get(alias)
		if !ok {
			f.t.Fatalf("no server %s", alias)
		}
		f.list.Entries = append(f.list.Entries, newEnrollHost(alias, entry).line.ServerEntry)
	}
}

// run gives the exit code and what was printed since the last run.
func (f *keysetFleet) run(verb string, force bool) (int, string) {
	f.out.Reset()
	code := KeysetCommand(context.Background(), f.ceremony, verb, force)
	return code, f.out.String()
}

// holds names the keys that each server accepts now.
func (f *keysetFleet) holds() string {
	var all []string
	for port := 3001; port < 3001+len(f.gates.hosts); port++ {
		names := "-"
		if set := f.gates.sets[port]; set != nil {
			names = ""
			for _, k := range set.Keys {
				for _, name := range "ABC" {
					if fleetPub(name).Equal(k.Pub) {
						names += string(name)
					}
				}
			}
		}
		all = append(all, names)
	}
	return strings.Join(all, " ")
}

func wantTexts(t *testing.T, got string, wants []string) {
	t.Helper()
	rest := got
	for _, want := range wants {
		if no, ok := strings.CutPrefix(want, "!"); ok {
			if strings.Contains(got, no) {
				t.Errorf("printed %q in:\n%s", no, got)
			}
			continue
		}
		_, after, found := strings.Cut(rest, want)
		if !found {
			t.Errorf("MUTATION-EFFECT keyset-report-lacks %q\nor not in this order, in:\n%s", want, got)
			continue
		}
		rest = after
	}
}

func TestKeysetClassify(t *testing.T) {
	t.Parallel()
	a, b := sigwire.KeyID(fleetPub('A')), sigwire.KeyID(fleetPub('B'))
	digest := func(seq uint64, names string) string {
		var pubs []ed25519.PublicKey
		for _, name := range names {
			pubs = append(pubs, fleetPub(name))
		}
		d, err := ceremonySet(t, seq, pubs).Digest()
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	lease := ceremonySet(t, 2, []ed25519.PublicKey{fleetPub('A'), fleetPub('B')})
	lease.Keys[1].Role = keyset.RoleLease
	leaseDigest, err := lease.Digest()
	if err != nil {
		t.Fatal(err)
	}
	status := func(seq uint64, digest, account string, roles ...string) string {
		var keys []string
		for _, kr := range roles {
			kid, role, _ := strings.Cut(kr, ":")
			keys = append(keys, fmt.Sprintf(`{"kid":%q,"role":%q}`, kid, role))
		}
		return fmt.Sprintf(`{"format":"keyset","seq":%d,"digest":%q,"keys":[%s]%s}`, seq, digest, strings.Join(keys, ","), account)
	}
	const ops, renamed = `,"account":"ops"`, `,"account":"ops@example.com"`
	stranger := sigwire.KeyID(fleetPub('C'))
	s1, s3 := fleetStates["S1"], fleetStates["S3"]
	for name, tc := range map[string]struct {
		keys   SigningKeys
		stdout string
		exit   int
		err    error
		want   keysetClass
		text   string
	}{
		"no answer":                    {s1, "", 0, errors.New("ssh: \x1b[31mrefused"), keysetUnreachable, `unreachable: "ssh:  [31mrefused"`},
		"no answer beats its exit":     {s1, "", 77, errors.New("cut"), keysetUnreachable, `"cut"`},
		"killed gate":                  {s1, "", -1, nil, keysetUnreachable, "no usable answer (exit -1)"},
		"another exit":                 {s1, "", 75, nil, keysetUnreachable, "(exit 75)"},
		"not JSON":                     {s1, "Welcome\n", 0, nil, keysetUnreachable, "(exit 0)"},
		"no keys":                      {s1, `{"format":"keyset","seq":1}`, 0, nil, keysetUnreachable, "(exit 0)"},
		"numbers used up":              {s1, status(1<<53, digest(1<<53, "A"), ops, a+":sign"), 0, nil, keysetUnreachable, "(exit 0)"},
		"old gate":                     {s1, "", 77, nil, keysetOldGate, "sshgate.update_gate"},
		"exit 70":                      {s1, `{"error":"gate.pub cannot be loaded"}`, 70, nil, keysetBroken, "repair it by hand"},
		"absent":                       {s1, `{"format":"absent","seq":0,"digest":"","keys":[],"account":"ops"}`, 0, nil, keysetBroken, "repair it by hand"},
		"unknown key":                  {s1, status(2, digest(2, "AC"), ops, a+":sign", stranger+":sign"), 0, nil, keysetForeign, "treat this server as compromised"},
		"lease key":                    {s1, status(2, leaseDigest, ops, a+":sign", b+":lease"), 0, nil, keysetForeign, "compromised"},
		"right kids, wrong digest":     {s1, status(2, digest(2, "AC"), ops, a+":sign", b+":sign"), 0, nil, keysetForeign, "compromised"},
		"right kids, another order":    {s1, status(2, digest(2, "BA"), ops, a+":sign", b+":sign"), 0, nil, keysetForeign, "compromised"},
		"foreign beats account":        {s1, status(1, digest(1, "C"), renamed, stranger+":sign"), 0, nil, keysetForeign, "compromised"},
		"no account":                   {s1, status(1, digest(1, "A"), "", a+":sign"), 0, nil, keysetAccount, "sshgate.update_gate"},
		"empty account":                {s1, status(1, digest(1, "A"), `,"account":""`, a+":sign"), 0, nil, keysetAccount, "LOGNAME is empty"},
		"account that can't be shown":  {s1, status(1, digest(1, "A"), `,"account":"x\u001b[2J"`, a+":sign"), 0, nil, keysetAccount, "a name that SSHGate can't register"},
		"account beats both":           {s1, status(2, digest(2, "AB"), renamed, a+":sign", b+":sign"), 0, nil, keysetAccount, `To fix this, remove h1 from servers.json and run "sshgate add h1 ops@example.com@127.0.0.1:3001"`},
		"both":                         {s1, status(2, digest(2, "AB"), ops, a+":sign", b+":sign"), 0, nil, keysetBoth, "accepts both keys"},
		"both, the other order":        {s1, status(2, digest(2, "BA"), ops, b+":sign", a+":sign"), 0, nil, keysetBoth, "accepts both keys"},
		"active":                       {s1, status(1, digest(1, "A"), ops, a+":sign"), 0, nil, keysetActive, "accepts only the active key"},
		"other":                        {s1, status(1, digest(1, "B"), ops, b+":sign"), 0, nil, keysetOther, "does not accept the active key"},
		"other, destroyed":             {s3, status(1, digest(1, "A"), ops, a+":sign"), 0, nil, keysetOther, "accepts only a key that no longer exists: re-key it by hand"},
		"the only key of a new signer": {fleetStates["S0"], status(1, digest(1, "B"), ops, b+":sign"), 0, nil, keysetForeign, "compromised"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := &keysetRun{answer: tc.keys}
			if err := c.readSignerAnswer(); err != nil {
				t.Fatal(err)
			}
			h := &keysetHost{name: "h1", alias: "h1", entry: registry.Entry{Host: "127.0.0.1", Port: 3001, User: "ops"}}
			c.classifyKeyset(h, []byte(tc.stdout), tc.exit, tc.err)
			if h.class != tc.want || !strings.Contains(h.text, tc.text) || strings.ContainsRune(h.text, '\x1b') {
				t.Fatalf("MUTATION-EFFECT keyset-class-wrong\nclass %q, %q; want %q, %q", h.class, h.text, tc.want, tc.text)
			}
		})
	}
}

const (
	newKeyLocal = "sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram --config <config> --rotate-key="
	newKeyHost  = "sudo /usr/local/bin/sshgate-signer-server --signing-key-file <key file> --rotate-key="
)

// Each command in each state: exit code, what it prints in order, which keys
// the servers hold after it, and how many approvals it asked for.
func TestKeysetCommandsPerState(t *testing.T) {
	t.Parallel()
	lostNext, wantRestart := fleetStates["S1"], fleetStates["S1"]
	lostNext.OtherPrivate, wantRestart.Restart = false, true
	unusable := SigningKeys{Active: fleetKeyText('A'), Unusable: true}
	for _, tc := range []struct {
		name, state, verb string
		servers           string
		exit, asked       int
		holds             string
		texts             []string
	}{
		{"init", "S0", "init", "A down", 1, 0, "A -", []string{"Checking 2 server(s)...", "no new key yet", "!" + keysetElsewhere, newKeyLocal + "new", newKeyHost + "new", "Then run: sshgate keyset init", "!may still accept"}},
		{"init, all", "S1", "init", "A BA A read-only", 0, 1, "AB BA AB -", []string{"Servers: 3. accepts both keys: 1, accepts only the active key: 2", "Read-only servers, skipped: 1",
			"add key " + fleetKeyText('B') + " on 2 server(s): h1, h3", "Checked again, accepts both keys: h1, h3 (2 of 2)", "Next: sshgate keyset switch", "!Not done"}},
		{"init, both directions", "S1", "init", "A B", 0, 2, "AB BA", []string{"add key " + fleetKeyText('B') + " on 1 server(s): h1", "add key " + fleetKeyText('A') + " on 1 server(s): h2", "Next: sshgate keyset switch"}},
		{"init again", "S1", "init", "AB", 0, 0, "AB", []string{"Next: sshgate keyset switch", "!Asking"}},
		{"init, some left", "S1", "init", "A old broken down renamed AC", 1, 1, "AB - - - A AC", []string{"add key " + fleetKeyText('B') + " on 1 server(s): h1", "Not done: 5 of 6",
			"h2: gate is older than v0.4", "h3: its gate.pub", "h4: unreachable", "h5: The server calls this account", "h6: holds a key this signer does not know", "does not block the rotation", "Then run: sshgate keyset init"}},
		{"init, new key lost", "lost", "init", "A AB", 1, 0, "A AB", []string{"damaged or gone", "!" + keysetElsewhere, newKeyLocal + "destroy-next", "Then run: sshgate keyset prune", "!Next:"}},
		{"init, new key lost, all ready", "lost", "init", "AB AB", 1, 0, "AB AB", []string{"damaged or gone", newKeyLocal + "destroy-next", "Then run: sshgate keyset prune", "!Next:", "!Not done"}},
		{"init, late server", "S2", "init", "A B AB", 0, 1, "AB B AB", []string{"add key " + fleetKeyText('B') + " on 1 server(s): h1", "Next: sshgate keyset switch"}},
		{"init, retired key out there", "S3", "init", "B AB down old", 1, 0, "B AB - -", []string{`Run "sshgate keyset prune" first`, "h2, h3, h4", "sshgate keyset prune\" " + keysetElsewhere + " first", newKeyLocal + "new"}},
		{"init, retired key gone", "S3", "init", "B B", 1, 0, "B B", []string{"sshgate keyset prune\" " + keysetElsewhere + " first", newKeyLocal + "new", "!may still accept"}},

		{"switch", "S0", "switch", "A", 0, 0, "A", []string{"The signer signs with " + fleetKeyText('A'), "!Next", "!Then run"}},
		{"switch, ready", "S1", "switch", "AB", 1, 0, "AB", []string{"sshgate keyset switch\" " + keysetElsewhere + " first", newKeyLocal + "use-next", "sudo systemctl restart sshgate-signer-telegram", newKeyHost + "use-next", "sudo systemctl restart sshgate-signer-server",
			"The restart ends live standing grants.", "Then run: sshgate keyset switch", "!not ready"}},
		{"switch, not ready", "S1", "switch", "A old renamed down B AC broken", 1, 0, "A - A - B AC -", []string{"h1: accepts only the active key", `refuses writes after the switch until "sshgate keyset init" reaches it`,
			"h2:", "UPDATE THIS GATE FIRST", "h3:", "register it again first", "h4:", "if it lacks the new key", "h5:", "takes them again after the switch", "h6:", "if it does not accept the new key", "h7:", "until it is repaired", newKeyLocal + "use-next"}},
		{"switch, new key lost", "lost", "switch", "A", 1, 0, "A", []string{newKeyLocal + "destroy-next", "!use-next"}},
		{"switch, done", "S2", "switch", "AB B", 0, 0, "AB B", []string{"The signer signs with " + fleetKeyText('B'), keysetBackupText, "Next: sshgate keyset prune"}},
		{"switch, late server", "S2", "switch", "AB A", 1, 0, "AB A", []string{"not known to accept it", "h2: does not accept the active key", keysetBackupText, "Next: sshgate keyset init"}},
		{"switch", "S3", "switch", "B AB", 0, 0, "B AB", []string{"The signer signs with " + fleetKeyText('B'), "Next: sshgate keyset prune", "!Back up"}},
		{"switch, destroyed too early", "S3", "switch", "A", 1, 0, "A", []string{"h1: accepts only a key that no longer exists"}},

		{"prune", "S0", "prune", "A", 1, 0, "A", []string{"nothing to prune", newKeyLocal + "new"}},
		{"prune", "S1", "prune", "AB A", 1, 0, "AB A", []string{"The new key does not sign yet.", "To go on: sshgate keyset switch", "sshgate keyset init\" " + keysetElsewhere + " first", newKeyLocal + "destroy-next", newKeyHost + "destroy-next", "Then run: sshgate keyset prune"}},
		{"prune, new key lost", "lost", "prune", "AB", 1, 0, "AB", []string{"does not sign yet", newKeyLocal + "destroy-next", "!To go on"}},
		{"prune, all", "S2", "prune", "AB BA B", 0, 1, "B B B", []string{"remove key " + fleetKeyText('A') + " on 2 server(s): h1, h2", "Checked again, accepts only the active key: h1, h2 (2 of 2)", "checked: 3 servers in ", "servers.json: h1, h2, h3. ",
			"sshgate keyset prune\" " + keysetElsewhere + " first", newKeyLocal + "destroy-old\n", "--signing-key-file <key file> --db <database> --rotate-key=destroy-old\n", "delete older ones", "!Not done", "!--force"}},
		{"prune, some left", "S2", "prune", "AB down", 1, 1, "B -", []string{"Not done: 1 of 2", "h2: unreachable", "sshgate.ping says why", "--force-prune", "Then run: sshgate keyset prune", "!destroy-old"}},
		{"prune, late server", "S2", "prune", "B A", 1, 0, "B A", []string{"h2: does not accept the active key", "Then run: sshgate keyset init", "!destroy-old", "!Back up"}},
		{"prune, no server", "S2", "prune", "read-only", 1, 0, "-", []string{"No server that takes writes is registered in ", "nothing shows that the old key can go", "!destroy-old"}},
		{"prune, late", "S3", "prune", "AB B", 0, 1, "B B", []string{"remove key " + fleetKeyText('A') + " on 1 server(s): h1", "checked: 2 servers", "None of them accepts the retired key. If its private key file is still on the signer's machine, --rotate-key=destroy-old there removes it.", "sshgate keyset prune\" " + keysetElsewhere + " too", "!" + newKeyLocal + "destroy-old", "!Back up"}},
		{"prune, destroyed too early", "S3", "prune", "A", 1, 0, "A", []string{"Not done: 1 of 1", "re-key it by hand", "replace ~/.sshgate-gate/gate.pub with "}},

		{"init", "unusable", "init", "A", 1, 0, "A", []string{"The signer can't read its key file. Don't restart it: it would not start.", "from the backup, then run this command again.", "!h1", "!Restart it"}},
		{"prune", "unusable", "prune", "A", 1, 0, "A", []string{"Don't restart it", "!h1"}},
		{"restart", "restart", "init", "A", 1, 0, "A", []string{"The signer has a new key on disk but still signs with the old one. Restart it, then run this command again.", "!h1"}},
	} {
		t.Run(tc.state+" "+tc.name, func(t *testing.T) {
			t.Parallel()
			keys, ok := fleetStates[tc.state]
			if !ok {
				keys = map[string]SigningKeys{"lost": lostNext, "restart": wantRestart, "unusable": unusable}[tc.state]
			}
			f := newKeysetFleet(t, keys, strings.Fields(tc.servers)...)
			exit, out := f.run(tc.verb, false)
			if exit != tc.exit || len(f.drafts) != tc.asked || f.holds() != tc.holds {
				t.Errorf("exit %d, %d approvals, servers hold %q; want %d, %d, %q; printed:\n%s", exit, len(f.drafts), f.holds(), tc.exit, tc.asked, tc.holds, out)
			}
			wantTexts(t, out, tc.texts)
			for _, d := range f.drafts {
				want := "sshgate keyset init: add a signing key"
				if tc.verb == "prune" {
					want = "sshgate keyset prune: remove a signing key"
				}
				if d.Rationale != want {
					t.Errorf("the approver reads %q; want %q", d.Rationale, want)
				}
			}
		})
	}
}

// A server that accepts only the new key, and never takes the change, doesn't
// hide for ever how to give that key up.
func TestGiveUpWithoutAStuckServer(t *testing.T) {
	t.Parallel()
	f := newKeysetFleet(t, fleetStates["S1"], "A", "B")
	_, out := f.run("prune", false)
	wantTexts(t, out, []string{`Run "sshgate keyset init" first: h2 accept only the new key`, "--force-prune", "!destroy-next"})
	exit, out := f.run("prune", true)
	if exit != 1 || len(f.drafts) != 0 {
		t.Errorf("exit %d, %d approvals; want 1, 0", exit, len(f.drafts))
	}
	wantTexts(t, out, []string{"will need re-keying by hand once the new key is gone: ", "  h2\n", keysetElsewhere + " first", newKeyLocal + "destroy-next"})
}

// Two machines use one signer, each with its own servers.json. One that does
// only what is printed gives up the new key and loses no server of the other.
func TestGiveUpWithTwoMachines(t *testing.T) {
	t.Parallel()
	keys := fleetStates["S1"] // the switch was taken back after h2 was pruned
	f := newKeysetFleet(t, keys, "AB", "B")
	servers := f.ceremony.Runner.Servers
	machine := func(alias string) *Runner {
		reg, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
		if err != nil {
			t.Fatal(err)
		}
		entry, ok := servers.Get(alias)
		if !ok {
			t.Fatalf("no server %s", alias)
		}
		if err := reg.Add(alias, entry); err != nil {
			t.Fatal(err)
		}
		all := f.ceremony.Runner
		return &Runner{Servers: reg, Phased: all.Phased, Approvals: all.Approvals, Clock: all.Clock, SyncSleep: all.SyncSleep}
	}
	one, two := machine("h1"), machine("h2")
	f.ceremony.SigningKeys = func(context.Context) (SigningKeys, error) { return keys, nil }
	run := func(on *Runner, verb string, exit int, holds string, texts ...string) {
		t.Helper()
		f.ceremony.Runner = on
		got, out := f.run(verb, false)
		if got != exit || f.holds() != holds {
			t.Errorf("%s: exit %d, servers hold %q; want %d, %q; printed:\n%s", verb, got, f.holds(), exit, holds, out)
		}
		wantTexts(t, out, texts)
	}
	run(one, "prune", 1, "AB B", `run "sshgate keyset init" `+keysetElsewhere+" first", newKeyLocal+"destroy-next")
	run(two, "init", 0, "AB BA")
	keys = SigningKeys{Active: fleetKeyText('A'), Other: fleetKeyText('B'), OtherSlot: "old"} // after destroy-next
	run(one, "prune", 0, "A BA", "None of them accepts the retired key", `"sshgate keyset prune" `+keysetElsewhere+" too")
	run(one, "init", 1, "A BA", `Run "sshgate keyset prune" `+keysetElsewhere+" first", newKeyLocal+"new")
	run(two, "prune", 0, "A A")
}

// A signer that can't say its keys stops every command before any server.
func TestKeysetNeedsTheSignersKeys(t *testing.T) {
	t.Parallel()
	bad := func(edit func(*SigningKeys)) func() (SigningKeys, error) {
		keys := fleetStates["S1"]
		edit(&keys)
		return func() (SigningKeys, error) { return keys, nil }
	}
	refuse := func(code approvalplan.Code) func() (SigningKeys, error) {
		return func() (SigningKeys, error) { return SigningKeys{}, &approvalwire.WireError{Code: code} }
	}
	const nonsense = "makes no sense"
	for name, tc := range map[string]struct {
		answer func() (SigningKeys, error)
		want   string
	}{
		"old local signer":  {func() (SigningKeys, error) { return SigningKeys{}, approvalwire.ErrSignerIncompatible }, "The signer is older than v0.4"},
		"old hosted signer": {refuse(approvalplan.CodeSignerIncompatible), "The signer server is older than v0.4"},
		"login not allowed": {refuse(approvalplan.CodeNotFound), "This login isn't allowed to use the signer."},
		"rotation off":      {refuse(approvalplan.CodeInvalidRequest), "Key rotation is off"},
		"no approval store": {refuse(approvalplan.CodeLifecycleUnavailable), "without its approval store or without an Ed25519 signing key, or it can't reach the signer server"},
		"busy":              {refuse(approvalplan.CodeBusy), "did not say which keys it has"},
		"unreachable":       {func() (SigningKeys, error) { return SigningKeys{}, signpkg.ErrUnreachable }, "signer unreachable"},
		"no key":            {bad(func(k *SigningKeys) { k.Active = "" }), nonsense},
		"no base64":         {bad(func(k *SigningKeys) { k.Active = "\x1b[2J" }), nonsense},
		"short key":         {bad(func(k *SigningKeys) { k.Other = "AAAA" }), nonsense},
		"low-order key":     {bad(func(k *SigningKeys) { k.Other = base64.StdEncoding.EncodeToString(make([]byte, 32)) }), nonsense},
		"one key twice":     {bad(func(k *SigningKeys) { k.Other = k.Active }), nonsense},
		"unknown slot":      {bad(func(k *SigningKeys) { k.OtherSlot = "K" }), nonsense},
		"slot without key":  {bad(func(k *SigningKeys) { k.Other = "" }), nonsense},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newKeysetFleet(t, SigningKeys{}, "A")
			f.ceremony.SigningKeys = func(context.Context) (SigningKeys, error) { return tc.answer() }
			exit, out := f.run("init", false)
			_, stagedErr := os.Stat(f.ceremony.GatePubPath)
			if exit != 1 || f.probes.Load() != 0 || len(f.drafts) != 0 || !os.IsNotExist(stagedErr) || strings.ContainsRune(out, '\x1b') {
				t.Fatalf("exit %d, %d probes, %d approvals, staged key: %v; printed %q", exit, f.probes.Load(), len(f.drafts), stagedErr, out)
			}
			wantTexts(t, out, []string{tc.want, "run this command again."})
		})
	}
}

func TestStagedKeyFollowsTheSigner(t *testing.T) {
	t.Parallel()
	document, err := ceremonySet(t, 1, []ed25519.PublicKey{fleetPub('B')}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for name, staged := range map[string][]byte{"missing": nil, "retired": fleetPub('A'), "damaged": []byte("x"), "key set document": document, "current": fleetPub('B')} {
		for _, verb := range []string{"init", "switch", "prune"} {
			t.Run(name+" "+verb, func(t *testing.T) {
				t.Parallel()
				f := newKeysetFleet(t, fleetStates["S2"], "B")
				path := f.ceremony.GatePubPath
				if staged != nil {
					if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, staged, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				before, _ := os.Stat(path)
				_, out := f.run(verb, false)
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, fleetPub('B')) {
					t.Fatalf("staged key %x, %v; want the active one", got, err)
				}
				after, err := os.Stat(path)
				if err != nil || after.Mode().Perm() != 0o644 {
					t.Fatalf("mode %v, %v", after.Mode(), err)
				}
				if name == "current" && !os.SameFile(before, after) {
					t.Error("rewrote a current key")
				}
				if (name != "current") != strings.Contains(out, path+" now holds the active key") {
					t.Errorf("printed:\n%s", out)
				}
				if rest, _ := os.ReadDir(filepath.Dir(path)); len(rest) != 1 {
					t.Errorf("left behind: %v", rest)
				}
			})
		}
	}
}

func TestAddRefusesRetiredStagedKey(t *testing.T) {
	const refusal = `The staged signing key is not the one the signer uses. Run "sshgate keyset switch", then add the server again.`
	active := fleetStates["S2"]
	pin := []byte("profile=ro-v1\nnet=deny\n")
	for _, tc := range []struct {
		name     string
		staged   ed25519.PublicKey
		answer   func(context.Context) (SigningKeys, error)
		readOnly bool
		live     bool // the server has a gate already
		refused  bool
	}{
		{name: "retired", staged: fleetPub('A'), refused: true},
		{name: "current", staged: fleetPub('B')},
		{name: "signer silent", staged: fleetPub('A'), answer: func(context.Context) (SigningKeys, error) { return SigningKeys{}, signpkg.ErrUnreachable }},
		{name: "signer hangs", staged: fleetPub('A'), answer: func(ctx context.Context) (SigningKeys, error) {
			if _, bounded := ctx.Deadline(); !bounded {
				return active, nil
			}
			return SigningKeys{}, context.DeadlineExceeded
		}},
		{name: "read-only", staged: fleetPub('A'), readOnly: true},
		{name: "live gate", staged: fleetPub('A'), live: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetProvisionHooks(t)
			spec := defaultFakeGateSpec(t)
			cfg, pub, _ := provisionMaterialsWithGate(t, spec)
			if err := os.WriteFile(cfg.GatePubPath, tc.staged, 0o644); err != nil {
				t.Fatal(err)
			}
			if cfg.SigningKeys = tc.answer; tc.answer == nil {
				cfg.SigningKeys = func(context.Context) (SigningKeys, error) { return active, nil }
			}
			host := newLocalShellHost(t, pub, "SHA256:staged")
			host.writeAuthKeys(plainPastedLine(t, pub))
			if tc.live {
				host.writeAuthKeys(canonicalAuthKeysLine(t, pub))
				host.seedGate(spec, fleetPub('A'), pin)
			}
			host.install()
			_, err := Provision(context.Background(), cfg, ProvisionInput{Alias: "web", Host: "h.example.com", User: "u", ReadOnly: tc.readOnly})
			if !tc.refused {
				if err != nil {
					t.Fatalf("Provision: %v", err)
				}
				return
			}
			if err == nil || err.Error() != refusal {
				t.Fatalf("MUTATION-EFFECT retired-staged-key-installed\nProvision: %v; want %q", err, refusal)
			}
			if host.lockExists() || host.gateDirExists() {
				t.Error("the refused add left its lock or a gate on the server")
			}
		})
	}
}

func TestPruneWarnsAboutBackupFirst(t *testing.T) {
	t.Parallel()
	f := newKeysetFleet(t, fleetStates["S2"], "AB")
	submit, printed := f.approvals.submit, ""
	f.approvals.submit = func(ctx context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
		printed = f.out.String()
		return submit(ctx, d)
	}
	if exit, out := f.run("prune", false); exit != 0 || strings.Count(out, keysetBackupText) != 1 {
		t.Fatalf("exit %d, printed:\n%s", exit, out)
	}
	if !strings.Contains(printed, keysetBackupText) {
		t.Fatalf("MUTATION-EFFECT keyset-asked-before-the-backup-text\nprinted until then:\n%s", printed)
	}
}

func TestGiveUpTextNeedsActiveEverywhere(t *testing.T) {
	t.Parallel()
	const giveUp = newKeyLocal + "destroy-next"
	f := newKeysetFleet(t, fleetStates["S1"], "AB", "B", "A", "B")
	_, out := f.run("prune", false)
	wantTexts(t, out, []string{"To go on: sshgate keyset switch", `Run "sshgate keyset init" first: h2, h4 accept only the new key`, "!destroy-next"})

	f = newKeysetFleet(t, fleetStates["S1"], "AB", "down", "A", "renamed")
	_, out = f.run("prune", false)
	wantTexts(t, out, []string{"Not confirmed: h2, h4.", giveUp})

	// init can't help a server whose only key is lost.
	lost := fleetStates["S1"]
	lost.OtherPrivate = false
	f = newKeysetFleet(t, lost, "B")
	_, out = f.run("prune", false)
	wantTexts(t, out, []string{"accepts only a key that no longer exists: re-key it by hand", giveUp, "!keyset init"})
}

// What a gate said about its change counts for nothing against what it holds.
func TestReportComesFromTheProbe(t *testing.T) {
	t.Parallel()
	receipt := func(f *keysetFleet) string {
		digest, err := ceremonySet(t, 1, []ed25519.PublicKey{fleetPub('A'), fleetPub('B')}).Digest()
		if err != nil {
			t.Fatal(err)
		}
		return "SSHGATE_KEYSET_OK seq=1 digest=" + digest + "\n"
	}
	f := newKeysetFleet(t, fleetStates["S1"], "A", "A", "A", "A")
	f.gates.answer[3001] = func(out io.Writer) (int, error) { // says yes, did nothing
		_, _ = io.WriteString(out, receipt(f))
		return 0, nil
	}
	f.gates.answer[3002] = func(io.Writer) (int, error) { return 65, nil } // says no, another operator did it
	f.gates.answer[3003] = func(io.Writer) (int, error) {                  // did it, its answer is lost
		f.gates.sets[3002] = ceremonySet(t, 1, []ed25519.PublicKey{fleetPub('A'), fleetPub('B')})
		f.gates.sets[3003] = ceremonySet(t, 1, []ed25519.PublicKey{fleetPub('A'), fleetPub('B')})
		return -1, &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "connection lost"}
	}
	exit, out := f.run("init", false)
	if exit != 1 {
		t.Errorf("exit %d", exit)
	}
	wantTexts(t, out, []string{"Checked again, accepts both keys: h2, h3 (2 of 4)", "h3 ended this batch", "accepts both keys: h4 (1 of 1)", "Not done: 1 of 4",
		"h1: accepts only the active key\n    its gate confirmed the change, but this check does not show it", "Then run: sshgate keyset init", "!h2: accepts only the active key\n    ", "!compromised"})

	// The same command goes on from there.
	delete(f.gates.answer, 3001)
	if exit, out = f.run("init", false); exit != 0 || f.holds() != "AB AB AB AB" {
		t.Errorf("second run: exit %d, servers hold %q:\n%s", exit, f.holds(), out)
	}

	// A refusal gives its reason, with the server's own words quoted.
	f = newKeysetFleet(t, fleetStates["S1"], "A")
	f.gates.sets[3001].Seq = 0
	f.gates.answer[3001] = func(io.Writer) (int, error) { return 70, nil }
	if exit, out = f.run("init", false); exit != 1 {
		t.Errorf("exit %d", exit)
	}
	wantTexts(t, out, []string{"h1: accepts only the active key\n    ", jobplan.AnnKeysetReplaceFailed})

	// A server that is gone after the approval is not reported as changed.
	f = newKeysetFleet(t, fleetStates["S1"], "A")
	var asked atomic.Int32
	f.probe[3001] = func() (string, int, error) {
		if asked.Add(1) > 1 {
			return "", 0, errors.New("ssh: connection reset")
		}
		return f.statusLine(3001, "ops"), 0, nil
	}
	if exit, out = f.run("init", false); exit != 1 || f.holds() != "AB" {
		t.Errorf("exit %d, holds %q", exit, f.holds())
	}
	wantTexts(t, out, []string{"accepts both keys: none (0 of 1)", `h1: unreachable: "ssh: connection reset"`})
}

// A server that passes the check and drops the change keeps no other server
// from it: the same run asks again for those after it, and ends.
func TestDroppedChangeStopsNoOtherServer(t *testing.T) {
	t.Parallel()
	drops := map[string]func(io.Writer) (int, error){
		"wrong receipt": func(out io.Writer) (int, error) { _, _ = io.WriteString(out, "Welcome\n"); return 0, nil },
		"cut": func(io.Writer) (int, error) {
			return -1, &gatessh.PhasedError{Class: "indeterminate", Phase: "wait", Detail: "transport error after start"}
		},
		"refused": func(io.Writer) (int, error) {
			return 0, &gatessh.PhasedError{Class: "failed_not_started", Phase: "new_session", Detail: "new session failed"}
		},
	}
	fleet := func(t *testing.T, state, holds string, bad ...int) *keysetFleet {
		f := newKeysetFleet(t, fleetStates[state], holds, holds, holds, holds)
		for i, name := range []string{"wrong receipt", "cut", "refused", "cut"} {
			if slices.Contains(bad, i+1) {
				f.gates.answer[3001+i] = drops[name]
			}
		}
		return f
	}
	asked := func(f *keysetFleet) (sizes []int) {
		for _, d := range f.drafts {
			sizes = append(sizes, len(d.CommandJob.Steps))
		}
		return sizes
	}
	for name, drop := range drops {
		for _, tc := range []struct{ verb, state, holds, after, goOn string }{
			{"init", "S1", "A", "A AB AB AB", `never takes the change, does not block the rotation: "sshgate keyset switch"`},
			{"init", "S2", "A", "A AB AB AB", `never takes the change does not block the rotation: "sshgate keyset prune --force-prune"`},
			{"prune", "S2", "AB", "AB B B B", `never takes the change, "sshgate keyset prune --force-prune"`},
		} {
			f := fleet(t, tc.state, tc.holds)
			f.gates.answer[3001] = drop
			exit, out := f.run(tc.verb, false)
			if exit != 1 || !slices.Equal(asked(f), []int{4, 3}) || f.holds() != tc.after {
				t.Errorf("%s, %s in %s: exit %d, approvals of %v servers, servers hold %q:\n%s", name, tc.verb, tc.state, exit, asked(f), f.holds(), out)
			}
			wantTexts(t, out, []string{"h1 ended this batch", "on 3 server(s): h2, h3, h4", "Not done: 1 of 4", "  h1: ", "    ", tc.goOn})
		}
	}

	// Every approval settles a server, so the run ends.
	f := fleet(t, "S1", "A", 1, 2, 3, 4)
	if exit, out := f.run("init", false); exit != 1 || !slices.Equal(asked(f), []int{4, 3, 2, 1}) || f.holds() != "A A A A" {
		t.Errorf("all drop it: exit %d, approvals of %v servers, servers hold %q:\n%s", exit, asked(f), f.holds(), out)
	}

	// One that the new check doesn't find ready is not asked for again.
	f = fleet(t, "S1", "A", 1)
	f.gates.answer[3001] = func(out io.Writer) (int, error) {
		f.probe[3003] = func() (string, int, error) { return "", 0, errors.New("ssh: connection refused") }
		return drops["cut"](out)
	}
	exit, out := f.run("init", false)
	if exit != 1 || !slices.Equal(asked(f), []int{4, 2}) || f.holds() != "A AB A AB" {
		t.Errorf("one is gone: exit %d, approvals of %v servers, servers hold %q:\n%s", exit, asked(f), f.holds(), out)
	}

	// A declined approval still ends the command.
	f = fleet(t, "S1", "A", 1)
	submit := f.approvals.submit
	f.approvals.submit = func(ctx context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
		s, err := submit(ctx, d)
		if len(f.drafts) == 2 {
			s.ApprovalStatus = approvalplan.ApprovalDenied
		}
		return s, err
	}
	exit, out = f.run("init", false)
	if exit != 1 || !slices.Equal(asked(f), []int{4, 3}) || f.holds() != "A A A A" {
		t.Errorf("declined: exit %d, approvals of %v servers, servers hold %q:\n%s", exit, asked(f), f.holds(), out)
	}
	wantTexts(t, out, []string{"it was declined.", "Not done: 4 of 4", "h2: accepts only the active key\n    not sent: the batch ended at an earlier server"})
}

// A server that answers the check without end fills no memory and doesn't hold
// the command: the real client stops reading.
func TestEndlessCheckAnswerIsCutOff(t *testing.T) {
	for padding, want := range map[int]string{0: "h1: accepts both keys", 8192: "more than 8192 bytes"} {
		f := newKeysetFleet(t, fleetStates["S1"], "AB")
		f.probe[3001] = func() (string, int, error) { return f.statusLine(3001, "ops") + strings.Repeat(" ", padding), 0, nil }
		_, out := f.run("switch", false)
		wantTexts(t, out, []string{want})
	}
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			f := newKeysetFleet(t, fleetStates["S1"])
			port, sent := endlessServer(t, stream == "stderr")
			if err := f.ceremony.Runner.Servers.Add("h1", registry.Entry{Host: "127.0.0.1", Port: port, User: "ops", Fingerprint: "SHA256:" + strings.Repeat("C", 43)}); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			block, err := ssh.MarshalPrivateKey(ceremonyKey(9), "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "key"), pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
			f.ceremony.Runner.Phased = &gatessh.Client{KeyPath: filepath.Join(dir, "key"), KnownHostsPath: filepath.Join(dir, "known_hosts")}
			start := time.Now()
			exit, out := f.run("switch", false)
			if took := time.Since(start); exit != 1 || took > keysetProbeTimeout/2 {
				t.Errorf("exit %d after %v", exit, took)
			}
			wantTexts(t, out, []string{"h1: unreachable: ", "more than 8192 bytes"})
			// The client's receive window is 2 MiB. More has to be read first.
			if n := <-sent; n < 8192 || n > 8<<20 {
				t.Errorf("the server could send %d bytes", n)
			}
		})
	}
}

// endlessServer is an SSH server that answers any command with bytes until the
// connection ends, and then says how many it sent.
func endlessServer(t *testing.T, onStderr bool) (port int, sent <-chan int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	hostKey, err := ssh.NewSignerFromKey(ceremonyKey(8))
	if err != nil {
		t.Fatal(err)
	}
	total := make(chan int, 1)
	go func() {
		n := 0
		defer func() { total <- n }()
		tcp, err := listener.Accept()
		if err != nil {
			return
		}
		defer tcp.Close()
		config := &ssh.ServerConfig{NoClientAuth: true}
		config.AddHostKey(hostKey)
		_, channels, requests, err := ssh.NewServerConn(tcp, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		channel, requests, err := (<-channels).Accept()
		if err != nil {
			return
		}
		_ = (<-requests).Reply(true, nil)
		go ssh.DiscardRequests(requests)
		out := io.Writer(channel)
		if onStderr {
			out = channel.Stderr()
		}
		for chunk := bytes.Repeat([]byte("x"), 32<<10); ; {
			wrote, err := out.Write(chunk)
			if n += wrote; err != nil {
				return
			}
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, total
}

// A declined, expired or lost request changes nothing, and no further one follows.
func TestKeysetApprovalEndings(t *testing.T) {
	t.Parallel()
	ending := func(status approvalplan.ApprovalStatus) func(*keysetFleet) {
		return func(f *keysetFleet) {
			submit := f.approvals.submit
			f.approvals.submit = func(ctx context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
				s, err := submit(ctx, d)
				s.ApprovalStatus = status
				return s, err
			}
		}
	}
	for name, tc := range map[string]struct {
		set  func(*keysetFleet)
		want string
	}{
		"declined":  {ending(approvalplan.ApprovalDenied), "it was declined."},
		"expired":   {ending(approvalplan.ApprovalExpired), "it expired before anyone approved it."},
		"undecided": {ending(approvalplan.ApprovalPending), "Approving it now changes nothing."},
		"signer gone": {func(f *keysetFleet) {
			f.approvals.submit = func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
				f.drafts = append(f.drafts, d)
				return approvalplan.Summary{}, signpkg.ErrUnreachable
			}
		}, "the signer can't be reached. Check that it runs."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newKeysetFleet(t, fleetStates["S1"], "A", "B")
			tc.set(f)
			exit, out := f.run("init", false)
			if exit != 1 || len(f.drafts) != 1 || len(f.gates.wires) != 0 || f.holds() != "A B" {
				t.Fatalf("exit %d, %d requests, %d lines sent, servers hold %q:\n%s", exit, len(f.drafts), len(f.gates.wires), f.holds(), out)
			}
			wantTexts(t, out, []string{"Checked again", "The approval did not go through: ", tc.want, "Not done: 2 of 2", "Then run: sshgate keyset init"})
		})
	}
}

// --force-prune changes no more than prune does; it only prints how to finish.
func TestForcePruneOnlyPrints(t *testing.T) {
	t.Parallel()
	servers := []string{"AB", "A", "down", "B", "old"}
	plain, forced := newKeysetFleet(t, fleetStates["S2"], servers...), newKeysetFleet(t, fleetStates["S2"], servers...)
	plainExit, _ := plain.run("prune", false)
	exit, out := forced.run("prune", true)
	if exit != 1 || plainExit != 1 || len(forced.drafts) != 1 || len(plain.drafts) != 1 || forced.holds() != plain.holds() || forced.holds() != "B A - B -" {
		t.Fatalf("exit %d and %d, %d and %d approvals, servers hold %q and %q", exit, plainExit, len(forced.drafts), len(plain.drafts), forced.holds(), plain.holds())
	}
	if !slices.Equal(forced.gates.ports, plain.gates.ports) || forced.probes.Load() != plain.probes.Load() {
		t.Errorf("sent to %v and %v, %d and %d probes", forced.gates.ports, plain.gates.ports, forced.probes.Load(), plain.probes.Load())
	}
	wantTexts(t, out, []string{"need re-keying by hand once the old key is gone", forced.ceremony.GatePubPath + "\n  h2\n",
		"Not confirmed. Those that accept both keys", "\n  h3, h5\n", "checked: 2 servers in ", ": h1, h4. ", newKeyLocal + "destroy-old", "delete older ones"})

	for _, state := range []string{"S0", "S1", "S3"} {
		plain, forced := newKeysetFleet(t, fleetStates[state], "AB", "down"), newKeysetFleet(t, fleetStates[state], "AB", "down")
		plainExit, plainOut := plain.run("prune", false)
		exit, out := forced.run("prune", true)
		if exit != plainExit || strings.ReplaceAll(out, forced.ceremony.GatePubPath, "") != strings.ReplaceAll(plainOut, plain.ceremony.GatePubPath, "") {
			t.Errorf("%s: --force-prune differs (exit %d and %d):\n%s\n%s", state, exit, plainExit, out, plainOut)
		}
	}
}

func TestKeysetSplitsAt32(t *testing.T) {
	t.Parallel()
	f := newKeysetFleet(t, fleetStates["S1"], strings.Fields(strings.Repeat("A ", 33)+"B")...)
	if err := f.ceremony.Runner.Servers.Add("Bad alias\x1b[2J", registry.Entry{Host: "127.0.0.1", Port: 3035, User: "ops", Fingerprint: "SHA256:x"}); err != nil {
		t.Fatal(err)
	}
	f.gates.sets[3035] = ceremonySet(t, 0, []ed25519.PublicKey{fleetPub('A')})
	exit, out := f.run("init", false)
	var sizes []int
	for _, d := range f.drafts {
		sizes = append(sizes, len(d.CommandJob.Steps))
	}
	if exit != 1 || !slices.Equal(sizes, []int{32, 1, 1}) || strings.ContainsRune(out, '\x1b') {
		t.Fatalf("exit %d, approvals of %v servers:\n%q", exit, sizes, out)
	}
	// One server that can't be asked for does not stop the others.
	wantTexts(t, out, []string{"Not done: 1 of 35", `"Bad alias\x1b[2J"`, "not asked for: "})
}

// A batch with one server that isn't on the signer's list would be refused as a
// whole, so such servers stay out and the others get their change.
func TestKeysetLeavesUnlistedOut(t *testing.T) {
	t.Parallel()
	for verb, c := range map[string]struct{ state, holds, before, after string }{
		"init":  {"S1", "A", "A", "AB"},
		"prune": {"S2", "AB", "AB", "B"},
	} {
		f := newKeysetFleet(t, fleetStates[c.state], slices.Repeat([]string{c.holds}, 35)...)
		var listed []string
		for i := range 35 {
			if i != 1 && i != 3 {
				listed = append(listed, fmt.Sprintf("h%d", i+1))
			}
		}
		f.enlist(listed...)
		exit, out := f.run(verb, false)
		if exit != 1 || len(f.drafts) != 2 || len(f.drafts[0].CommandJob.Steps) != 32 || len(f.drafts[1].CommandJob.Steps) != 1 || !slices.Equal(f.lookups, []int{32, 3}) {
			t.Fatalf("%s: exit %d, %d approvals, questions %v:\n%s", verb, exit, len(f.drafts), f.lookups, out)
		}
		for i, holds := range strings.Fields(f.holds()) {
			want := c.after
			if i == 1 || i == 3 {
				want = c.before
			}
			if holds != want {
				t.Errorf("%s: h%d holds %s; want %s", verb, i+1, holds, want)
			}
		}
		wantTexts(t, out, []string{"Not done: 2 of 35\n", "  h2: ", "    not asked for: it is not on the signer's list\n", "  h4: ",
			"Enroll these first: sshgate servers enroll h2 h4\n", "Then run: sshgate keyset " + verb + "\n"})
	}
}

func TestKeysetUnlistedButDone(t *testing.T) {
	t.Parallel()
	f := newKeysetFleet(t, fleetStates["S1"], "AB", "A")
	f.enlist("h2")
	exit, out := f.run("init", false)
	if exit != 0 || len(f.drafts) != 1 || !slices.Equal(f.lookups, []int{1}) {
		t.Errorf("exit %d, %d approvals, questions %v:\n%s", exit, len(f.drafts), f.lookups, out)
	}
	wantTexts(t, out, []string{"!Enroll these first", "!not asked for"})
}

func TestKeysetTakenName(t *testing.T) {
	t.Parallel()
	f := newKeysetFleet(t, fleetStates["S1"], "A", "A", "A", "A")
	f.enlist("h1", "h2", "h3")
	other := madeFingerprint("other")
	f.list.Entries[1].Fingerprints = []string{other} // another server is h2 there
	f.list.Entries[2].Name = "front"                 // h3 has this name, and another server is h3
	taken := f.list.Entries[1]
	taken.Name, taken.Fingerprints = "h3", []string{madeFingerprint("third")}
	f.list.Entries = append(f.list.Entries, taken)
	h4, _ := f.ceremony.Runner.Servers.Get("h4")
	if err := errors.Join(f.ceremony.Runner.Servers.Remove("h4"), f.ceremony.Runner.Servers.Add("h4-", h4)); err != nil {
		t.Fatal(err)
	}
	exit, out := f.run("init", false)
	if exit != 1 || len(f.drafts) != 1 || f.holds() != "AB A A A" {
		t.Errorf("exit %d, %d approvals, servers hold %q", exit, len(f.drafts), f.holds())
	}
	wantTexts(t, out, []string{
		"not asked for: the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll h2. If not, give this one another name in servers.json, then run: sshgate servers enroll <the new name>\n",
		"not asked for: it is on the list as front, and the list has another server as h3. Rename one of them\n",
		"not asked for: its name can't be on the list: only letters", "!Enroll these first"})

	// Known on the list by another name alone, a server gets its change.
	f = newKeysetFleet(t, fleetStates["S1"], "A")
	f.enlist("h1")
	f.list.Entries[0].Name = "front"
	if exit, out := f.run("init", false); exit != 0 || f.holds() != "AB" {
		t.Errorf("exit %d, servers hold %q:\n%s", exit, f.holds(), out)
	}
}

// The command to enroll them must work as it is printed.
func TestKeysetNamesLongServersWhole(t *testing.T) {
	t.Parallel()
	const long = "production-database-primary-eu-west-1-node-01"
	f := newKeysetFleet(t, fleetStates["S1"], "A", "A", "A")
	f.rename("h1", long)
	f.rename("h2", "Web_1.example")
	f.enlist("h3")
	exit, out := f.run("init", false)
	if exit != 1 || f.holds() != "A A AB" {
		t.Errorf("exit %d, servers hold %q", exit, f.holds())
	}
	wantTexts(t, out, []string{"  Web_1.example: ", "  " + long + ": ", "Enroll these first: sshgate servers enroll Web_1.example " + long + "\n"})
}

// A server that the signer can't be asked about still learns from another one
// whether checks are on, and holds nobody back.
func TestKeysetUnaskableServersAlone(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		f := newKeysetFleet(t, fleetStates["S1"], "A", "B")
		f.rename("h1", "h1-")
		f.enlist("h2")
		f.list.On = on
		exit, out := f.run("init", false)
		wantExit, holds, text := 1, "A BA", "    not asked for: its name can't be on the list: "
		if !on {
			wantExit, holds, text = 0, "AB BA", "!not asked for"
		}
		if exit != wantExit || f.holds() != holds {
			t.Errorf("checks %v: exit %d, servers hold %q:\n%s", on, exit, f.holds(), out)
		}
		wantTexts(t, out, []string{text, "!The approval did not go through"})
	}
}

func TestKeysetOlderSignerNoList(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{"checks off": nil, "older": approvalwire.ErrSignerIncompatible,
		"older hosted": &approvalwire.WireError{Code: approvalplan.CodeSignerIncompatible}} {
		f := newKeysetFleet(t, fleetStates["S1"], "A", "A")
		if err != nil {
			f.ceremony.Lookup = func(context.Context, []approvalwire.ServerQuery) (approvalwire.ServerLookup, error) {
				return approvalwire.ServerLookup{}, err
			}
		}
		if exit, out := f.run("init", false); exit != 0 || len(f.drafts) != 1 || f.holds() != "AB AB" {
			t.Errorf("%s: exit %d, %d approvals, servers hold %q:\n%s", name, exit, len(f.drafts), f.holds(), out)
		}
	}
}

func TestKeysetLookupFails(t *testing.T) {
	t.Parallel()
	for text, err := range map[string]error{
		"the signer can't be reached": signpkg.ErrUnreachable,
		"the signer can't read its server list, so it signs nothing. A person must repair it there.": refusalError(approvalplan.RefuseListUnusable()),
		"approval: no answer": errors.New("approval: no answer"),
	} {
		f := newKeysetFleet(t, fleetStates["S1"], "A", "B")
		f.ceremony.Lookup = func(context.Context, []approvalwire.ServerQuery) (approvalwire.ServerLookup, error) {
			return approvalwire.ServerLookup{}, err
		}
		exit, out := f.run("init", false)
		if exit != 1 || len(f.drafts) != 0 || f.holds() != "A B" {
			t.Errorf("exit %d, %d approvals, servers hold %q", exit, len(f.drafts), f.holds())
		}
		wantTexts(t, out, []string{"No approval was asked for: " + text + "\n", "Not done: 2 of 2\n", "!Enroll these first"})
	}
}

func refusalError(r *approvalplan.Refusal) error {
	return &approvalwire.WireError{Code: approvalplan.CodeInvalidRequest, Message: r.Error()}
}
