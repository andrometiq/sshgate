package tools

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func keyIDs(names string) (ids []string) {
	for _, name := range names {
		ids = append(ids, sigwire.KeyID(fleetPub(name)))
	}
	return ids
}

// reported gives what the fleet reported, one text per server: its port and the
// keys, in the order of the last request.
func (f *keysetFleet) reported() string {
	var all []string
	for _, batch := range f.reports {
		for _, r := range batch {
			port, names := "", ""
			for alias, entry := range f.ceremony.Runner.Servers.List() {
				if entry.Fingerprint == r.Fingerprint && entry.User == r.Account {
					port = alias
				}
			}
			for _, id := range r.KeyIDs {
				for _, name := range "ABC" {
					if id == sigwire.KeyID(fleetPub(name)) {
						names += string(name)
					}
				}
			}
			all = append(all, port+":"+names)
		}
	}
	return strings.Join(all, " ")
}

// A report has the account, the stored host key and the key ids, and goes out
// only for an answer that proves its keys. No other command reaches a server.
func TestKeyReportFields(t *testing.T) {
	t.Parallel()
	// C is a key that this signer doesn't know.
	f := newKeysetFleet(t, fleetStates["S2"], "AB", "B", "A", "BC", "old", "broken", "down", "renamed", "read-only", "B", "B")
	f.enlist("h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9")
	f.probe[3011] = func() (string, int, error) { // right ids, but another digest
		line := f.statusLine(3011, "ops")
		return strings.Replace(line, `"digest":"`, `"digest":"0`, 1), 0, nil
	}
	exit, out := f.run("switch", false)
	if want := "h1:AB h10:B h2:B h3:A"; f.reported() != want {
		t.Fatalf("reported %q, want %q", f.reported(), want)
	}
	entry, _ := f.ceremony.Runner.Servers.Get("h1")
	if want := (aw.ServerReport{Account: "ops", Fingerprint: entry.Fingerprint, KeyIDs: keyIDs("AB")}); !reflect.DeepEqual(f.reports[0][0], want) {
		t.Errorf("sent %+v, want %+v", f.reports[0][0], want)
	}
	// h10 isn't on the list, and the read-only server doesn't count.
	if exit != 1 || !strings.HasSuffix(out, "Key ids reported to the signer: 3 of 10 servers.\n") {
		t.Errorf("exit %d:\n%s", exit, out)
	}

	// Servers that no list can hold must not refuse the others' request.
	f = newKeysetFleet(t, fleetStates["S2"], "B", "B")
	f.enlist("h2")
	servers := f.ceremony.Runner.Servers
	first, _ := servers.Get("h1")
	first.Fingerprint = "SHA256:short"
	if err := errors.Join(servers.Remove("h1"), servers.Add("h1", first)); err != nil {
		t.Fatal(err)
	}
	if _, out := f.run("switch", false); f.reported() != "h2:B" || !strings.Contains(out, "signer: 1 of 2 servers.\n") {
		t.Errorf("reported %q:\n%s", f.reported(), out)
	}
}

// What counts is the last answer of each server, after the last approval.
func TestKeyReportAfterLastCheck(t *testing.T) {
	t.Parallel()
	f := newKeysetFleet(t, fleetStates["S2"], "AB", "B", "AB")
	f.enlist("h1", "h2", "h3")
	var asked atomic.Int32
	f.probe[3003] = func() (string, int, error) {
		if asked.Add(1) > 1 {
			return "", 0, errors.New("ssh: connection reset")
		}
		return f.statusLine(3003, "ops"), 0, nil
	}
	exit, out := f.run("prune", false)
	if exit != 1 || len(f.reports) != 1 || f.reported() != "h1:B h2:B" || len(f.drafts) == 0 {
		t.Fatalf("exit %d, reported %q in %d requests:\n%s", exit, f.reported(), len(f.reports), out)
	}

	// One request holds 32 servers.
	many := newKeysetFleet(t, fleetStates["S2"], slices.Repeat([]string{"B"}, 33)...)
	many.enlist("h1", "h33")
	if exit, out := many.run("prune", false); exit != 0 || len(many.reports) != 2 || len(many.reports[0]) != 32 || len(many.reports[1]) != 1 || !strings.Contains(out, "signer: 2 of 33 servers.\n") {
		t.Fatalf("exit %d, %d requests:\n%s", exit, len(many.reports), out)
	}

	// A command that ends before it asks the servers reports nothing.
	early := newKeysetFleet(t, SigningKeys{Active: fleetKeyText('A'), Restart: true}, "A")
	if exit, out := early.run("prune", false); exit != 1 || early.reports != nil || strings.Contains(out, "Key ids") {
		t.Fatalf("exit %d, reports %v:\n%s", exit, early.reports, out)
	}
}

func TestKeyReportNeverChangesExit(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err  error
		text string
	}{
		"stored":             {nil, "Key ids reported to the signer: 1 of 1 servers.\n"},
		"older signer":       {aw.ErrSignerIncompatible, ""},
		"older hosted":       {&aw.WireError{Code: ap.CodeSignerIncompatible}, ""},
		"unreachable":        {signpkg.ErrUnreachable, "The signer took no key ids: the signer can't be reached.\n"},
		"list can't be read": {refusalError(ap.RefuseListUnusable()), "The signer took no key ids: the signer can't read its server list, so it signs nothing. A person must repair it there.\n"},
		"not saved":          {&aw.WireError{Code: ap.CodeLifecycleUnavailable}, "The signer took no key ids: it can't save them now. Its log says why.\n"},
		"login not allowed":  {&aw.WireError{Code: ap.CodeNotFound}, "The signer took no key ids: this login isn't allowed to use the signer.\n"},
	} {
		for _, run := range []struct {
			state, holds, verb string
			exit               int
		}{{"S2", "B", "prune", 0}, {"S2", "A", "switch", 1}, {"S1", "AB", "init", 0}, {"S0", "A", "prune", 1}} {
			plain, f := newKeysetFleet(t, fleetStates[run.state], run.holds), newKeysetFleet(t, fleetStates[run.state], run.holds)
			plain.ceremony.Report = nil
			f.enlist("h1")
			f.reportErr = func(int) error { return c.err }
			_, want := plain.run(run.verb, false)
			exit, out := f.run(run.verb, false)
			before, ok := strings.CutSuffix(out, c.text)
			samePath := strings.NewReplacer(f.ceremony.GatePubPath, "", f.ceremony.Runner.Servers.Path(), "")
			plainPath := strings.NewReplacer(plain.ceremony.GatePubPath, "", plain.ceremony.Runner.Servers.Path(), "")
			if exit != run.exit || !ok || samePath.Replace(before) != plainPath.Replace(want) {
				t.Errorf("%s, %s in %s: exit %d, want %d and at the end %q:\n%s", name, run.verb, run.state, exit, run.exit, c.text, out)
			}
		}
	}

	// The second request fails: the first one counts all the same.
	f := newKeysetFleet(t, fleetStates["S2"], slices.Repeat([]string{"B"}, 33)...)
	f.enlist("h1")
	f.reportErr = func(n int) error {
		if n == 2 {
			return signpkg.ErrUnreachable
		}
		return nil
	}
	if exit, out := f.run("prune", false); exit != 0 || !strings.HasSuffix(out, "The signer took no key ids: the signer can't be reached.\nKey ids reported to the signer: 1 of 33 servers.\n") {
		t.Errorf("exit %d:\n%s", exit, out)
	}
}

// destroy-old has a check of its own, which stops at a server that is not done.
func TestForcePrunePrintsForce(t *testing.T) {
	t.Parallel()
	const local, host = newKeyLocal + "destroy-old", "--db <database> --rotate-key=destroy-old"
	f := newKeysetFleet(t, fleetStates["S2"], "B", "down")
	_, out := f.run("prune", true)
	wantTexts(t, out, []string{keysetElsewhere + " first", local + " --force\n", host + " --force\n"})
	f = newKeysetFleet(t, fleetStates["S2"], "B", "AB")
	_, out = f.run("prune", true)
	wantTexts(t, out, []string{keysetElsewhere + " first", local + "\n", host + "\n", "!--force\n"})
}

// check asks the servers on the list that take writes for their keys too.
func TestServersCheckReportsKeys(t *testing.T) {
	t.Parallel()
	fleet := func(t *testing.T, hosts ...fleetHost) *enrollFleet {
		f := newEnrollFleet(t, hosts...)
		gates := newKeysetFleet(t, fleetStates["S2"], "AB", "B", "old")
		f.ceremony.SigningKeys = gates.ceremony.SigningKeys
		f.ceremony.Report = f.signer.client().ServerReport
		f.ceremony.Runner.Phased = phasedFunc(func(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, out, errOut io.Writer) (int, error) {
			alias, _, _ := strings.Cut(host, ".")
			if wire != "SSHGATE_KEYSET_STATUS" {
				return f.RunPhasedTo(ctx, host, user, port, wire, stdin, guard, out, errOut)
			}
			if stdin != nil || guard != nil {
				t.Errorf("%s was asked with a signature or input", alias)
			}
			gate := map[string]int{"both": 3001, "new": 3002, "old": 3003}[alias]
			if gate == 0 { // asked about its lease only: see what is reported
				return f.RunPhasedTo(ctx, host, user, port, wire, stdin, guard, out, errOut)
			}
			if gates.probe[gate] != nil {
				return 77, nil
			}
			text := gates.statusLine(gate, user)
			_, _ = io.WriteString(out, text)
			return 0, nil
		})
		return f
	}
	hosts := append(fleetHosts("both", "new", "old", "unlisted"), fleetHost{alias: "far", down: true}, fleetHost{alias: "reader", readOnly: true})
	f := fleet(t, hosts...)
	reader := listedAs("reader", "deploy", "reader")
	reader.ReadOnly = true
	f.signer.has(true, listedAs("both", "deploy", "both"), listedAs("far", "deploy", "far"), listedAs("new", "deploy", "new"), listedAs("old", "deploy", "old"), reader)
	f.wantRun("check", 1, nil, "  both: on the list\n    read lease: off\n", "  unlisted: NOT on the list\n    read lease: off\n", "Key ids reported to the signer: 2 of 5 servers.\n", "Checks are on: ")
	want := []aw.ServerReport{{Account: "deploy", Fingerprint: madeFingerprint("both"), KeyIDs: keyIDs("AB")}, {Account: "deploy", Fingerprint: madeFingerprint("new"), KeyIDs: keyIDs("B")}}
	if !reflect.DeepEqual(f.signer.reports, want) {
		t.Fatalf("reported %+v, want %+v", f.signer.reports, want)
	}
	f.signer.reports = nil
	f.wantRun("check new", 0, nil, "Key ids reported to the signer: 1 of 1 servers.\n")
	if len(f.signer.reports) != 1 {
		t.Fatalf("reported %+v for one named server", f.signer.reports)
	}
	f.signer.reports = nil
	f.wantRun("check reader", 0, nil, "!Key ids")
	f.wantRun("check unlisted", 1, nil, "Key ids reported to the signer: 0 of 1 servers.\n")

	for text, answer := range map[string]func(context.Context) (SigningKeys, error){
		"!key ids": func(context.Context) (SigningKeys, error) { return SigningKeys{}, aw.ErrSignerIncompatible },
		"it can't read its key file.\n": func(context.Context) (SigningKeys, error) {
			return SigningKeys{Active: fleetKeyText('B'), Unusable: true}, nil
		},
		"Restart it first.\n": func(context.Context) (SigningKeys, error) {
			return SigningKeys{Active: fleetKeyText('A'), Restart: true}, nil
		},
		"the file of its signing key.\n": func(context.Context) (SigningKeys, error) {
			return SigningKeys{}, &aw.WireError{Code: ap.CodeInvalidRequest, Message: "invalid_request"}
		},
		"makes no sense: ": func(context.Context) (SigningKeys, error) {
			return SigningKeys{Active: base64.StdEncoding.EncodeToString(make([]byte, 32))}, nil
		},
	} {
		f.ceremony.SigningKeys = answer
		f.wantRun("check new", 0, nil, "  new: on the list\n    read lease: off\n", text)
	}
	if f.signer.reports != nil {
		t.Errorf("reported %+v", f.signer.reports)
	}
}

type phasedFunc func(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, out, errOut io.Writer) (int, error)

func (p phasedFunc) RunPhasedTo(ctx context.Context, host, user string, port int, wire string, stdin io.Reader, guard func() error, out, errOut io.Writer) (int, error) {
	return p(ctx, host, user, port, wire, stdin, guard, out, errOut)
}
