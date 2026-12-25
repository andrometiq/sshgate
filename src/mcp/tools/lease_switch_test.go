package tools

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func leaseKeyText(name rune) string { return hex.EncodeToString(fleetPub(name)) }

// leaseHost is one server, web-1, with a home of its own, in which a real sh
// runs what is approved or pasted. Its signer has the lease key A.
type leaseHost struct {
	t        *testing.T
	home     string
	ceremony ServersCeremony
	out      bytes.Buffer
	did      []string // what was asked of the server, the signer and the person, in order

	status   func() (stdout string, exit int, err error) // instead of the gate's answer
	leaseErr error                                       // of the signer
	verdict  approvalplan.ApprovalStatus
	drafts   []approvalplan.ApprovalDraft
	asked    []string // the signer, for a lease
	readSays string   // the gate's refusal of the read, though the key fits
	skips    bool     // the approved command changes nothing
}

func newLeaseHost(t *testing.T, readOnly bool) *leaseHost {
	t.Helper()
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := elapsedtest.NewFake(t0)
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &leaseHost{t: t, home: t.TempDir(), verdict: approvalplan.ApprovalApproved}
	if err := errors.Join(os.Mkdir(filepath.Join(f.home, ".sshgate-gate"), 0o700),
		servers.Add("web-1", registry.Entry{Host: "h", Port: 22, User: "deploy", ReadOnly: readOnly, Fingerprint: madeFingerprint("web-1"), AddedAt: t0})); err != nil {
		t.Fatal(err)
	}
	approvals := &slcFakeApprovals{
		submit: func(_ context.Context, d approvalplan.ApprovalDraft) (approvalplan.Summary, error) {
			f.did = append(f.did, "approval")
			f.drafts = append(f.drafts, d)
			now := clock.Wall()
			return approvalplan.Summary{RequestID: d.RequestID, Kind: d.Kind, PlanHash: strings.Repeat("a", 64), Coordinator: d.Coordinator, CreatedAt: now,
				RequestExpiresAt: now.Add(5 * time.Minute), ApprovalStatus: f.verdict, DecidedAt: &now, AuthMode: "human"}, nil
		},
		claim: func(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
			now := clock.Wall()
			step := f.drafts[len(f.drafts)-1].CommandJob.Steps[0]
			return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, DecidedAt: &now, SignedAt: &now,
				Signatures: []string{slcSignStep(t, ceremonyKey(1), step, now, step.SignatureTTLSeconds)}}, nil
		},
	}
	f.ceremony = ServersCeremony{
		Runner: &Runner{Servers: servers, Phased: f, Approvals: approvals, Clock: clock,
			SyncSleep: func(ctx context.Context, d time.Duration) error { clock.Advance(d); return ctx.Err() }},
		Out: &f.out,
		In:  strings.NewReader(""),
		Lease: func(_ context.Context, account, fingerprint, pub string) (approvalwire.ReadLease, error) {
			f.did = append(f.did, "lease")
			f.asked = append(f.asked, account+" "+fingerprint)
			if !approvalplan.ValidSHA256Hex(pub) {
				t.Errorf("asked for a lease for the holder %q", pub)
			}
			return approvalwire.ReadLease{Lease: "x.y", Key: leaseKeyText('A')}, f.leaseErr
		},
	}
	return f
}

func (f *leaseHost) file() string { return filepath.Join(f.home, ".sshgate-gate", "lease.pub") }

// holds writes lease.pub with these keys, or as it is given.
func (f *leaseHost) holds(text string) {
	f.t.Helper()
	if text != "" && len(text) <= keyset.MaxKeys+1 {
		var lines string
		for _, name := range text {
			lines += leaseKeyText(name) + "\n"
		}
		text = lines
	}
	if err := os.WriteFile(f.file(), []byte(text), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// keys names the keys that the server's gate would accept.
func (f *leaseHost) keys() string {
	keys, err := keyset.LoadLease(f.file())
	if err != nil {
		return "damaged"
	}
	names := ""
	for _, key := range keys {
		for _, name := range "ABCDE" {
			if fleetPub(name).Equal(key) {
				names += string(name)
			}
		}
	}
	return names
}

func (f *leaseHost) statusLine(account string) string {
	keys, err := keyset.LoadLease(f.file())
	state, ids := "off", []string{}
	for _, key := range keys {
		state = "on"
		ids = append(ids, sigwire.KeyID(key))
	}
	if err != nil {
		state = "damaged"
	}
	line, _ := json.Marshal(map[string]any{"format": "legacy", "account": account, "lease": map[string]any{"state": state, "keys": ids}})
	return string(line) + "\n"
}

// sh runs a line as a login of the account does, with a careless umask.
func (f *leaseHost) sh(line string) (stderr string, exit int) {
	f.t.Helper()
	command := exec.Command("/bin/sh", "-c", "umask 000; "+line)
	command.Env = []string{"HOME=" + f.home, "PATH=" + os.Getenv("PATH")}
	command.Dir = f.t.TempDir()
	var errOut bytes.Buffer
	command.Stderr = &errOut
	if err := command.Run(); err != nil && !errors.As(err, new(*exec.ExitError)) {
		f.t.Fatal(err)
	}
	return errOut.String(), command.ProcessState.ExitCode()
}

func (f *leaseHost) RunPhasedTo(_ context.Context, _, _ string, _ int, wire string, _ io.Reader, guard func() error, out, errOut io.Writer) (int, error) {
	switch {
	case guard != nil:
		f.did = append(f.did, "run")
		if err := guard(); err != nil {
			return -1, err
		}
		if f.skips {
			return 0, nil
		}
		_, command, _ := strings.Cut(wire, " ")
		stderr, exit := f.sh(command)
		_, _ = io.WriteString(errOut, stderr)
		return exit, nil
	case wire == keyset.StatusVerb:
		f.did = append(f.did, "status")
		if f.status == nil {
			_, _ = io.WriteString(out, f.statusLine("deploy"))
			return 0, nil
		}
		stdout, exit, err := f.status()
		_, _ = io.WriteString(out, stdout)
		return exit, err
	}
	f.did = append(f.did, "read")
	if !sigwire.NeedsLease(wire) || classify.Classify(wire) != classify.KindRead {
		f.t.Errorf("%q is no read that needs a lease", wire)
	}
	refusal := f.readSays
	if keys := f.keys(); keys != "" && !strings.Contains(keys, "A") {
		refusal = sigwire.GateDenyLeaseKey
	}
	if refusal == "" {
		return 0, nil
	}
	_, _ = io.WriteString(errOut, "gate: "+refusal+"\n")
	return 77, &sshpkg.PhasedError{Class: "failed_not_started", Phase: "lease", Detail: sshpkg.NoReadLease + "the gate refused the read. " + sshpkg.ReadLeaseAdvice}
}

// pastes makes the person run the line that was printed last, then press Enter.
func (f *leaseHost) pastes() {
	f.ceremony.In = iotest.OneByteReader(io.MultiReader(readerFunc(func([]byte) (int, error) {
		f.did = append(f.did, "paste")
		if stderr, exit := f.sh(f.pasteLine()); exit != 0 {
			f.t.Errorf("the pasted line fails: exit %d, %s", exit, stderr)
		}
		return 0, io.EOF
	}), strings.NewReader("\n")))
}

type readerFunc func([]byte) (int, error)

func (r readerFunc) Read(p []byte) (int, error) { return r(p) }

func (f *leaseHost) pasteLine() string {
	f.t.Helper()
	printed := f.out.String()
	at := strings.LastIndex(printed, "\n  sh -c '")
	if at < 0 {
		f.t.Fatalf("no line to paste in:\n%s", printed)
	}
	line, _, _ := strings.Cut(printed[at+3:], "\n")
	return line
}

func (f *leaseHost) run(want LeaseSwitch) (int, string) {
	f.t.Helper()
	f.out.Reset()
	f.did, f.drafts = nil, nil
	code := LeaseCommand(f.t.Context(), f.ceremony, "web-1", want)
	return code, f.out.String()
}

// want runs the command and checks its exit code, what it did and in which order,
// the keys that the server has after it, and the texts.
func (f *leaseHost) want(what LeaseSwitch, exit int, did, keys string, texts ...string) string {
	f.t.Helper()
	code, out := f.run(what)
	if got := strings.Join(f.did, " "); code != exit || got != did || f.keys() != keys {
		f.t.Errorf("%+v: exit %d, did %q, keys %q; want %d, %q, %q; printed:\n%s", what, code, got, f.keys(), exit, did, keys, out)
	}
	wantTexts(f.t, out, texts)
	return out
}

var (
	leaseOn      = LeaseSwitch{On: true}
	leaseAdd     = LeaseSwitch{On: true, Add: true}
	leaseReplace = LeaseSwitch{On: true, Replace: true}
	leaseOff     = LeaseSwitch{}
)

// Each reason for which nothing may be asked for, written or read.
func TestLeaseOnStopsBeforeAnyChange(t *testing.T) {
	t.Parallel()
	answer := func(stdout string, exit int, err error) func(*leaseHost) {
		return func(f *leaseHost) { f.status = func() (string, int, error) { return stdout, exit, err } }
	}
	signer := func(err error) func(*leaseHost) { return func(f *leaseHost) { f.leaseErr = err } }
	holds := func(text string) func(*leaseHost) { return func(f *leaseHost) { f.holds(text) } }
	const other = "its reads need a lease from another signer. To accept both signers, use --add. To accept only this one, use --replace\n"
	const damaged = "its lease.pub is damaged, so it refuses all unsigned reads. To write a new one with only this signer's key, use --replace\n"
	for name, c := range map[string]struct {
		prepare func(*leaseHost)
		want    LeaseSwitch
		did     string
		text    string
	}{
		"v0.3 gate":    {answer("", 77, nil), leaseOn, "status", "its gate is older than v0.4"},
		"no lease yet": {answer(`{"account":"deploy"}`, 0, nil), leaseReplace, "status", "its gate is older than v0.4"},
		"no host key": {func(f *leaseHost) {
			entry, _ := f.ceremony.Runner.Servers.Get("web-1")
			entry.Fingerprint = ""
			if err := errors.Join(f.ceremony.Runner.Servers.Remove("web-1"), f.ceremony.Runner.Servers.Add("web-1", entry)); err != nil {
				f.t.Fatal(err)
			}
		}, leaseOn, "status", "no host key is stored for it. Remove it from servers.json, then run: sshgate add\n"},
		"unreachable":      {answer("", 0, errors.New("dial")), leaseOn, "status", "unreachable: \"dial\"\n"},
		"no usable answer": {answer("Welcome", 0, nil), leaseOn, "status", "its gate gave no usable answer (exit 0)\n"},
		"another account": {func(f *leaseHost) {
			f.status = func() (string, int, error) { return f.statusLine("deploy@example.com"), 0, nil }
		}, leaseOn, "status", `The server calls this account "deploy@example.com", but SSHGate has it registered as "deploy". To fix this, remove web-1 from servers.json and run "sshgate add web-1 deploy@example.com@h:22".`},
		"no account": {func(f *leaseHost) {
			f.status = func() (string, int, error) { return f.statusLine(""), 0, nil }
		}, leaseOn, "status", "check its SSH configuration.\n"},
		"not on the list":  {signer(refusalError(&approvalplan.Refusal{Name: approvalplan.RefusalNotEnrolled, Text: "x"})), leaseOn, "status lease", "it is not on the signer's list. Enroll it first: sshgate servers enroll web-1\n"},
		"reads stopped":    {signer(refusalError(approvalplan.RefuseReadsStopped())), leaseOn, "status lease", "the signer gives no lease for it: the user stopped reads at the signer.\n"},
		"signer silent":    {signer(signpkg.ErrUnreachable), leaseOn, "status lease", "the signer gives no lease for it: the signer does not answer. Writes are off too.\n"},
		"signer too old":   {signer(approvalwire.ErrSignerIncompatible), leaseReplace, "status lease", "the signer gives no lease for it: the signer is too old to give one and must be updated.\n"},
		"another key":      {holds("B"), leaseOn, "status lease", other},
		"three other keys": {holds("BCD"), leaseOn, "status lease", other},
		"damaged":          {holds("nonsense\n"), leaseOn, "status lease", damaged},
		"damaged, --add":   {holds("nonsense\n"), leaseAdd, "status lease", damaged},
		"empty":            {holds(""), leaseOn, "status lease", damaged},
		"a fifth key":      {holds("BCDE"), leaseAdd, "status lease", "it has 4 lease keys, and no more fit. To accept only this signer, use --replace\n"},
	} {
		for _, readOnly := range []bool{false, true} {
			f := newLeaseHost(t, readOnly)
			c.prepare(f)
			before, _ := os.ReadFile(f.file())
			out := f.want(c.want, 1, c.did, f.keys(), "Nothing was changed on web-1: ", c.text)
			if after, _ := os.ReadFile(f.file()); !bytes.Equal(before, after) || strings.Count(out, "\n") != 1 || strings.Contains(out, sshpkg.ReadLeaseAdvice) {
				t.Errorf("%s: lease.pub %q, then %q; printed:\n%s", name, before, after, out)
			}
		}
	}

	// Names and addresses that nothing can be asked for.
	f := newLeaseHost(t, true)
	if code := LeaseCommand(t.Context(), f.ceremony, "web-2", leaseOn); code != 1 || len(f.did) != 0 || !strings.Contains(f.out.String(), `"web-2" is not in `) {
		t.Errorf("exit %d, did %q, printed %s", code, f.did, f.out.String())
	}
	entry, _ := f.ceremony.Runner.Servers.Get("web-1")
	entry.User = "x;id"
	if err := f.ceremony.Runner.Servers.Add("bad", entry); err != nil {
		t.Skipf("servers.json can't have such an account: %v", err)
	}
	for _, want := range []LeaseSwitch{leaseOn, leaseOff} {
		f.out.Reset()
		if code := LeaseCommand(t.Context(), f.ceremony, "bad", want); code != 1 || len(f.did) != 0 || strings.Contains(f.out.String(), "x;id") {
			t.Errorf("exit %d, did %q, printed %s", code, f.did, f.out.String())
		}
	}
}

func leaseWarning(accepts string) string {
	return "From now on web-1 answers reads only from machines that run SSHGate v0.4 and use a signer that it accepts: " + accepts + ". Restart SSHGate on them first. All others lose their reads.\n"
}

func TestLeaseOnAsksForThisLine(t *testing.T) {
	t.Parallel()
	const file, gone = "~/.sshgate-gate/lease.pub", "umask 022; set -C; rm -f ~/.sshgate-gate/lease.pub.new && "
	a := leaseKeyText('A')
	alone := gone + "echo " + a + " > " + file + ".new && mv -fT " + file + ".new " + file
	fresh := strings.Replace(alone, "rm -f", "test ! -e "+file+" && rm -f", 1)
	both := gone + "{ echo " + a + ` && sed -n "/` + a + `/d;/^[0-9a-f]\{64\}$/p" ` + file + "; } > " + file + ".new && mv -fT " + file + ".new " + file
	for name, c := range map[string]struct {
		had   string // "-": no file
		want  LeaseSwitch
		line  string
		after string
	}{
		"off":                 {"-", leaseOn, fresh, "A"},
		"off, --add":          {"-", leaseAdd, fresh, "A"},
		"off, --replace":      {"-", leaseReplace, alone, "A"},
		"another, --add":      {"B", leaseAdd, both, "AB"},
		"three, --add":        {"BCD", leaseAdd, both, "ABCD"},
		"another, --replace":  {"B", leaseReplace, alone, "A"},
		"both, --replace":     {"BA", leaseReplace, alone, "A"},
		"four, --replace":     {"BCDE", leaseReplace, alone, "A"},
		"damaged, --replace":  {"nonsense\n", leaseReplace, alone, "A"},
		"five keys, replaced": {"ABCDE", leaseReplace, alone, "A"},
	} {
		for _, readOnly := range []bool{false, true} {
			f := newLeaseHost(t, readOnly)
			if c.had != "-" {
				f.holds(c.had)
			}
			f.pastes()
			did, printed := "status lease approval run status read", "Asking for approval to run this on web-1:\n\n  "+c.line+"\n\nApprove it only if the card shows the same line. Waiting...\n"
			if readOnly {
				did = "status lease paste status read"
				printed = "Run this line on web-1 over your own login, as deploy. If you log in as root, first run: su -s /bin/sh deploy\n\n  sh -c '" + c.line + "'\n\nThen press Enter here.\n"
			}
			out := f.want(c.want, 0, did, c.after)
			if want := leaseWarning(map[bool]string{true: "this one, and those it accepts already", false: "this one"}[strings.Contains(c.line, "sed")]) + printed + "Reads on web-1 need a lease now, and one just worked.\n"; out != want {
				t.Errorf("%s: printed\n%s\nwant\n%s", name, out, want)
			}
			if want := "deploy " + madeFingerprint("web-1"); !slices.Equal(f.asked, []string{want}) {
				t.Errorf("%s: asked for leases %q", name, f.asked)
			}
			if readOnly {
				continue
			}
			if d := f.drafts[0]; len(f.drafts) != 1 || len(d.CommandJob.Steps) != 1 || d.CommandJob.Steps[0].ExactCommand != c.line ||
				d.CommandJob.Steps[0].Route != approvalplan.RouteSignedWrite || d.Rationale != "sshgate servers lease on: reads need a lease" {
				t.Errorf("%s: asked for %+v", name, d)
			}
		}
	}

	// With the key there, nothing is written, and the read shows whether it works.
	for _, had := range []string{"A", "BA"} {
		f := newLeaseHost(t, false)
		f.holds(had)
		for _, want := range []LeaseSwitch{leaseOn, leaseAdd} {
			if out := f.want(want, 0, "status lease read", had); out != "Reads on web-1 need a lease now, and one just worked.\n" {
				t.Errorf("printed %s", out)
			}
		}
	}
	f := newLeaseHost(t, true)
	f.holds("A")
	f.want(leaseReplace, 0, "status lease read", "A")
}

// The line, run by a real sh as approved and as pasted: twice, and over what may be there.
func TestLeaseLineInSh(t *testing.T) {
	t.Parallel()
	for form, line := range map[string]func(keep bool) string{
		"approved": func(keep bool) string { return writeLeaseKey(leaseKeyText('A'), keep, false) },
		"pasted":   func(keep bool) string { return "sh -c '" + writeLeaseKey(leaseKeyText('A'), keep, false) + "'" },
	} {
		for name, prepare := range map[string]func(f *leaseHost) error{
			"nothing there": func(f *leaseHost) error { return os.Remove(f.file()) },
			"bad modes": func(f *leaseHost) error {
				return errors.Join(os.Chmod(f.file(), 0o666), os.WriteFile(f.file()+".new", []byte("rest\n"), 0o666), os.Chmod(f.file()+".new", 0o666))
			},
			"unreadable rest": func(f *leaseHost) error { return os.WriteFile(f.file()+".new", nil, 0) },
			"a link": func(f *leaseHost) error {
				return errors.Join(os.Symlink(filepath.Join(f.home, "victim"), f.file()+".new"), os.WriteFile(filepath.Join(f.home, "victim"), []byte("keep"), 0o600))
			},
			// "mv" without -T would move the file into the folder.
			"a link to a folder": func(f *leaseHost) error {
				return errors.Join(os.Rename(f.file(), f.file()+".old"), os.Mkdir(filepath.Join(f.home, "folder"), 0o755), os.Symlink(filepath.Join(f.home, "folder"), f.file()))
			},
			"no last line break": func(f *leaseHost) error { return os.WriteFile(f.file(), []byte(leaseKeyText('B')), 0o644) },
		} {
			for _, keep := range []bool{false, true} {
				f := newLeaseHost(t, false)
				f.holds("B")
				if err := prepare(f); err != nil {
					t.Fatal(err)
				}
				want, exit := "A", 0
				if keep {
					want = "AB"
					// It must not drop the keys that it can't read.
					switch name {
					case "nothing there":
						want, exit = "", 1
					case "a link to a folder":
						want, exit = "damaged", 1
					}
				}
				for range 2 {
					stderr, got := f.sh(line(keep))
					if (got != 0) != (exit != 0) || f.keys() != want {
						t.Errorf("%s, %s, keep %v: exit %d, keys %q, want %q; %s", form, name, keep, got, f.keys(), want, stderr)
					}
					if info, err := os.Stat(f.file()); exit == 0 && (err != nil || info.Mode() != 0o644) {
						t.Errorf("%s, %s: %v, %v", form, name, info, err)
					}
					if _, err := os.Lstat(f.file() + ".new"); exit == 0 && !errors.Is(err, os.ErrNotExist) {
						t.Errorf("%s, %s: lease.pub.new is still there", form, name)
					}
				}
				if victim, err := os.ReadFile(filepath.Join(f.home, "victim")); name == "a link" && (err != nil || string(victim) != "keep") {
					t.Errorf("%s: wrote through the link: %q, %v", form, victim, err)
				}
			}
		}
	}
}

// The server's own answer after the change decides, and a read comes only if
// that shows the key.
func TestLeaseOnAsksTheStateAgain(t *testing.T) {
	t.Parallel()
	const off = "To turn it off again: sshgate servers lease off web-1\n"
	const confirmed = "its gate confirmed the change, but this check does not show it\n"
	const ran, read = "status lease approval run status", "status lease approval run status read"
	for name, c := range map[string]struct {
		had     string
		prepare func(*leaseHost)
		want    LeaseSwitch
		did     string
		text    string
	}{
		"declined": {"", func(f *leaseHost) { f.verdict = approvalplan.ApprovalDenied }, leaseOn, "status lease approval",
			"Read lease of web-1: not changed: the approval did not go through: it was declined.\n"},
		"no effect":            {"", func(f *leaseHost) { f.skips = true }, leaseOn, ran, "Read lease of web-1: off: " + confirmed},
		"no effect, --add":     {"B", func(f *leaseHost) { f.skips = true }, leaseAdd, ran, "Read lease of web-1: on, but not with the key asked for: " + confirmed + off},
		"no effect, --replace": {"AB", func(f *leaseHost) { f.skips = true }, leaseReplace, ran, "Read lease of web-1: on, but not with the key asked for: " + confirmed + off},
		"still damaged":        {"nonsense\n", func(f *leaseHost) { f.skips = true }, leaseReplace, ran, "Read lease of web-1: damaged: " + confirmed + off},
		"the command fails":    {"", func(f *leaseHost) { _ = os.MkdirAll(f.file()+".new", 0o755) }, leaseOn, ran, "Read lease of web-1: off: the command failed: \"rm: "},
		"the clock is wrong":   {"", func(f *leaseHost) { f.readSays = "read lease refused: this server's clock says 1970" }, leaseOn, read, "Read lease of web-1: on, but a read fails: \"gate: read lease refused: this server's clock says 1970\"\n" + off},
		"the key was there":    {"A", func(f *leaseHost) { f.readSays = "read lease refused: x" }, leaseOn, "status lease read", "Read lease of web-1: on, but a read fails: \"gate: read lease refused: x\"\n" + off},
		"it is gone after the tap": {"", func(f *leaseHost) {
			f.status = func() (string, int, error) {
				if slices.Contains(f.did, "run") {
					return "", 0, errors.New("dial")
				}
				return f.statusLine("deploy"), 0, nil
			}
		}, leaseOn, ran, "Read lease of web-1: unknown: unreachable: \"dial\"\nIt may be on now. To look: sshgate servers check web-1\nTo turn it off: sshgate servers lease off web-1\n"},
		// Two laptops with a signer each: the later line must not drop the other's key.
		"another key came meanwhile": {"", func(f *leaseHost) {
			lease := f.ceremony.Lease
			f.ceremony.Lease = func(ctx context.Context, account, fingerprint, pub string) (approvalwire.ReadLease, error) {
				f.holds("B")
				return lease(ctx, account, fingerprint, pub)
			}
		}, leaseOn, ran, "Read lease of web-1: another signer's key got there meanwhile, so nothing was written. To accept both signers, use --add. To accept only this one, use --replace\n" + off},
	} {
		f := newLeaseHost(t, false)
		if c.had != "" {
			f.holds(c.had)
		}
		c.prepare(f)
		code, out := f.run(c.want)
		if got := strings.Join(f.did, " "); code != 1 || got != c.did || strings.Contains(out, "just worked") {
			t.Errorf("%s: exit %d, did %q, want %q", name, code, got, c.did)
		}
		wantTexts(t, out, []string{c.text})
		if strings.Contains(out, off) != strings.Contains(c.text, off) {
			t.Errorf("%s: printed\n%s", name, out)
		}
	}

	// Enter without the line changes nothing, and the command sees that.
	f := newLeaseHost(t, true)
	f.want(leaseOn, 1, "status lease status", "", "Read lease of web-1: off: the line did not change it\n")
	// Ctrl-C while it waits for Enter.
	ctx, stop := context.WithCancel(t.Context())
	waiting, end := io.Pipe()
	defer end.Close()
	f.ceremony.In = readerFunc(func(p []byte) (int, error) { stop(); return waiting.Read(p) })
	f.out.Reset()
	f.did = nil
	if code := LeaseCommand(ctx, f.ceremony, "web-1", leaseOn); code != 1 || strings.Join(f.did, " ") != "status lease" {
		t.Errorf("exit %d, did %q", code, f.did)
	}
	wantTexts(t, f.out.String(), []string{"Read lease of web-1: not changed: this command was stopped. If you did run the line, look with: sshgate servers check web-1\n"})
}

func TestLeaseOff(t *testing.T) {
	t.Parallel()
	const paste = "Run this line on web-1 over your own login, as deploy. If you log in as root, first run: su -s /bin/sh deploy\n\n  sh -c 'rm -f ~/.sshgate-gate/lease.pub'\n\nThen press Enter here.\n"
	const done = "Reads on web-1 need no lease.\n"
	for _, had := range []string{"A", "B", "nonsense\n"} {
		f := newLeaseHost(t, false)
		f.holds(had)
		// Not even a dead signer matters: it is not asked for a lease.
		f.leaseErr = signpkg.ErrUnreachable
		out := f.want(leaseOff, 0, "status approval run status", "")
		if out != "Asking for approval to run this on web-1:\n\n  rm -f ~/.sshgate-gate/lease.pub\n\nApprove it only if the card shows the same line. Waiting...\n"+done {
			t.Errorf("printed\n%s", out)
		}
		if step := f.drafts[0].CommandJob.Steps[0]; step.ExactCommand != "rm -f ~/.sshgate-gate/lease.pub" || step.Route != approvalplan.RouteSignedWrite {
			t.Errorf("asked for %+v", step)
		}
		f.want(leaseOff, 0, "status", "", done)

		f = newLeaseHost(t, true)
		f.holds(had)
		f.pastes()
		if out := f.want(leaseOff, 0, "status paste status", ""); out != paste+done {
			t.Errorf("printed\n%s", out)
		}
	}
	// If the approved way fails, the person's own login is left.
	f := newLeaseHost(t, false)
	f.holds("A")
	f.verdict = approvalplan.ApprovalDenied
	f.pastes()
	f.want(leaseOff, 0, "status approval paste status", "", "Read lease of web-1: not changed: the approval did not go through: it was declined.\n"+paste+done)
	f.holds("A")
	f.verdict, f.skips = approvalplan.ApprovalApproved, true
	f.pastes()
	f.want(leaseOff, 0, "status approval run status paste status", "", "Read lease of web-1: on: its gate confirmed the change, but this check does not show it\n"+paste+done)
	f.holds("A")
	f.ceremony.In = strings.NewReader("\n")
	f.want(leaseOff, 1, "status approval run status status", "A", paste+"Read lease of web-1: on: the line did not change it\n", "!"+done)
	// Without a usable answer no approval is asked for.
	f.status = func() (string, int, error) { return `{"error":"gate.pub cannot be loaded"}`, 70, nil }
	f.ceremony.In = strings.NewReader("\n")
	f.want(leaseOff, 1, "status status", "A", "Read lease of web-1: unknown: its gate gave no usable answer (exit 70)\n"+paste+"Read lease of web-1: unknown: its gate gave no usable answer (exit 70)\n")
	f.status = func() (string, int, error) { return "", 77, nil }
	f.want(leaseOff, 0, "status", "A", done)
}

// F7: only the person at the terminal turns the lease on or off, so no text for
// an agent speaks of the command.
func TestNoAgentTextSpeaksOfTheLeaseSwitch(t *testing.T) {
	t.Parallel()
	seen := 0
	for _, tree := range []string{"src/mcp", "src/gate", "src/sigwire", "src/executor", "src/signer", "src/approvalplan", "commands", "skills"} {
		err := filepath.WalkDir(filepath.Join("../../..", tree), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") {
				return err
			}
			text, err := os.ReadFile(path)
			if bytes.Contains(text, []byte("servers lease")) {
				if seen++; !strings.HasSuffix(path, "src/mcp/tools/lease.go") {
					err = fmt.Errorf("%s speaks of it", path)
				}
			}
			return err
		})
		if err != nil {
			t.Error(err)
		}
	}
	if seen == 0 {
		t.Error("not even its own file has the words: this test sees nothing")
	}
}
