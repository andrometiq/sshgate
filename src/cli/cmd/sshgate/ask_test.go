package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/signask"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// These tests run the test binary as sshgate, so that a program can take its place.
// SSHGATE_TEST_ASK names the signer's behaviour; "real" is the real client.
func TestMain(m *testing.M) {
	if as := os.Getenv("SSHGATE_TEST_ASK"); as != "" {
		if as != "real" {
			askSigner = func() signask.Signer { return &askFake{as: as} }
		}
		os.Exit(run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

const askChange = "systemctl restart nginx"

type askFake struct{ as, command string }

func (f *askFake) Ask(_ context.Context, a approvalwire.Ask) (approvalplan.AskState, error) {
	f.command = a.Command
	if f.as == "refused" {
		return approvalplan.AskState{}, &approvalwire.WireError{Code: approvalplan.CodeInvalidRequest, Message: "server_read_only: x"}
	}
	if f.as == "too old" {
		return approvalplan.AskState{}, approvalwire.ErrSignerIncompatible
	}
	if f.as == "silent" {
		return approvalplan.AskState{}, approvalwire.ErrResponseLost
	}
	return approvalplan.AskState{RequestID: a.RequestID, Server: "web-1", Account: "deploy", State: approvalplan.AskWaiting}, nil
}

func (f *askFake) Wait(context.Context, []string, time.Duration) ([]approvalplan.Summary, error) {
	fmt.Fprintln(os.Stderr, "FIRST WAIT")
	s := approvalplan.Summary{ApprovalStatus: approvalplan.ApprovalApproved, ExecutionStatus: approvalplan.ExecutionNone}
	switch f.as {
	case "waiting":
		s.ApprovalStatus = approvalplan.ApprovalPending
	case "denied":
		s.ApprovalStatus = approvalplan.ApprovalDenied
	case "expired":
		s.ApprovalStatus = approvalplan.ApprovalExpired
	case "canceled":
		s.ApprovalStatus = approvalplan.ApprovalCanceled
	case "lapsed":
		s.ExecutionStatus = approvalplan.ExecutionExpiredUnclaimed
	case "ended":
		s.ExecutionStatus = approvalplan.ExecutionPickedUp
	}
	return []approvalplan.Summary{s}, nil
}

func (f *askFake) Claim(context.Context, string, string, [32]byte) (approvalwire.ClaimAnswer, error) {
	switch f.as {
	case "ended":
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimExpired}, nil
	case "revoked":
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: approvalplan.MintReasonRevoked}, nil
	case "failed":
		return approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: approvalplan.MintReasonSigningFailed}, nil
	}
	now := time.Now().Unix()
	p := sigwire.SigPayload{Cmd: f.command, TS: now, Exp: now + 60, Nonce: strings.Repeat("A", 22), Host: "SHA256:x",
		V: sigwire.EnvelopeV2, Ctx: string(sigwire.ContextExec), Kid: strings.Repeat("a", 16), User: "deploy"}
	if f.command == "" || f.as == "other command" {
		p.Cmd = "reboot"
	}
	line, err := sigwire.EncodeSigned(make([]byte, 64), p)
	return approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, Signatures: []string{line}}, err
}

func (f *askFake) CancelAsk(_ context.Context, id string, _ [32]byte) (approvalplan.AskState, error) {
	state := approvalplan.AskState{RequestID: id, State: approvalplan.AskStatus(f.as)}
	if f.as == "picked_up" {
		until := time.Now().Add(time.Minute)
		state.Until = &until
	}
	return state, nil
}

// askRun is one run of sshgate, with a program named ssh that notes its arguments.
type askRun struct {
	stdout, stderr string
	exit           int
	ssh            []string // nil if it never started
}

func runAsk(t *testing.T, as, stdin string, args ...string) askRun {
	t.Helper()
	dir := t.TempDir()
	noted := filepath.Join(dir, "noted")
	script := "#!/bin/sh\nprintf '%s\\0' \"$@\" >'" + noted + "'\necho from ssh\nexit 7\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	cmd := exec.Command(os.Args[0], args...)
	socket := filepath.Join(dir, "s")
	if as == "no access" {
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if err := os.Chmod(socket, 0); err != nil {
			t.Fatal(err)
		}
		as = "real"
	}
	cmd.Env = append(os.Environ(), "SSHGATE_TEST_ASK="+as, "SSHGATE_SIGNER_SOCK="+socket, "PATH="+dir+":/usr/bin:/bin")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	err := cmd.Run()
	var exited *exec.ExitError
	if err != nil && !errors.As(err, &exited) {
		t.Fatal(err)
	}
	out := askRun{stdout: stdout.String(), stderr: stderr.String(), exit: cmd.ProcessState.ExitCode()}
	if raw, err := os.ReadFile(noted); err == nil {
		out.ssh = strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	}
	return out
}

func signArgs(more ...string) []string {
	return append([]string{"sign", "web-1", "--reason", "load new config", askChange}, more...)
}

func signedCommand(t *testing.T, line string) string {
	t.Helper()
	_, p, err := sigwire.DecodeSigned(line)
	if err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	return p.Cmd
}

const aTicket = "a2_AAAAAAAAAAAAAAAAAAAAAA.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestSignStartsSSHWithTheLine(t *testing.T) {
	t.Parallel()
	got := runAsk(t, "approved", "", signArgs("--", "ssh", "-v", "web-1")...)
	if got.exit != 7 || got.stdout != "from ssh\n" || len(got.ssh) != 3 || got.ssh[0] != "-v" || got.ssh[1] != "web-1" {
		t.Fatalf("%+v", got)
	}
	if command := signedCommand(t, got.ssh[2]); command != askChange {
		t.Errorf("signed: %q", command)
	}
	asked, rest, _ := strings.Cut(got.stderr, "FIRST WAIT\n")
	if !strings.HasPrefix(asked, "sshgate: asked. Waiting for human approval: a2_") || !strings.Contains(asked, ", web-1 (deploy).\n") ||
		!strings.Contains(asked, "go on with: sshgate pickup a2_") || !strings.HasSuffix(asked, " -- ssh -v web-1\n") {
		t.Errorf("MUTATION-EFFECT no-ticket-before-the-wait\n%q", asked)
	}
	if !strings.HasPrefix(rest, "sshgate: approved and signed. It can run once, until ") || strings.Contains(got.stderr, got.ssh[2]) {
		t.Errorf("after it: %q", rest)
	}

	got = runAsk(t, "approved", "", signArgs()...)
	if got.exit != 0 || got.ssh != nil || strings.Count(got.stdout, "\n") != 1 || signedCommand(t, strings.TrimSpace(got.stdout)) != askChange {
		t.Errorf("for a script: %+v", got)
	}
	got = runAsk(t, "approved", "", "pickup", aTicket, "--", "ssh", "web-1")
	if got.exit != 7 || len(got.ssh) != 2 || signedCommand(t, got.ssh[1]) != "reboot" || strings.Contains(got.stderr, aTicket) {
		t.Errorf("pickup: %+v", got)
	}
}

// Whatever goes wrong, ssh doesn't start, and a script gets a line that no gate runs.
func TestSSHNeverStartsWithoutASignature(t *testing.T) {
	t.Parallel()
	pickup := []string{"pickup", aTicket, "--wait", "0"}
	for name, c := range map[string]struct {
		as   string
		args []string
		exit int
		text string
	}{
		"denied":        {"denied", signArgs(), 1, "a person denied this."},
		"expired":       {"expired", signArgs(), 1, "nobody decided this."},
		"failed":        {"failed", signArgs(), 1, "the signer couldn't do this."},
		"lapsed":        {"lapsed", signArgs(), 1, "ran out before the pick-up."},
		"canceled":      {"canceled", signArgs(), 1, "this request was taken back."},
		"revoked":       {"revoked", signArgs(), 1, "this request was taken back."},
		"ended":         {"ended", signArgs(), 1, "this signature has ended."},
		"waiting":       {"waiting", signArgs("--wait", "0"), 75, "still waiting for human approval. Go on with: sshgate pickup a2_"},
		"refused":       {"refused", signArgs(), 1, "server_read_only: x"},
		"too_old":       {"too old", signArgs(), 1, "this signer is too old"},
		"other_command": {"other command", signArgs(), 1, "doesn't fit this request"},
		"pickup_denied": {"denied", pickup, 1, "a person denied this."},
		"pickup_open":   {"waiting", pickup, 75, "Go on with: sshgate pickup " + aTicket},
		"pickup_down":   {"real", pickup, 1, "sshgate: the signer doesn't answer. The request may be open. Go on with: sshgate pickup " + aTicket},
		"blank_command": {"approved", []string{"sign", "web-1", "--reason", "x", " \n"}, 1, "the command is blank"},
		"no_access":     {"no access", []string{"pickup", aTicket}, 1, "the user must add it to the group sshgatesigner"},
		"no_reason":     {"approved", []string{"sign", "web-1", askChange}, 2, "it takes a server, --reason"},
		"empty_reason":  {"approved", []string{"sign", "web-1", "--reason", "", askChange}, 2, "it takes a server, --reason"},
		"no_quotes":     {"approved", []string{"sign", "web-1", "--reason", "x", "systemctl", "restart", "nginx"}, 2, "one command in quotes"},
		"bad_flag":      {"approved", signArgs("--now"), 2, "--now is no flag here"},
		"bad_wait":      {"approved", signArgs("--wait", "-1"), 2, "a number of seconds"},
		"no_value":      {"approved", signArgs("--wait"), 2, "lacks its value"},
		"no_arguments":  {"approved", []string{"sign"}, 2, "see sshgate sign --help"},
		"bad_ticket":    {"approved", []string{"pickup", aTicket + "0"}, 2, "this is not a ticket"},
		"too_long":      {"real", []string{"sign", "web-1", "--reason", "x", strings.Repeat("x", 4097)}, 1, "command is 4097 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if name == "no_access" && os.Getuid() == 0 {
				t.Skip("root may use every socket")
			}
			got := runAsk(t, c.as, "", c.args...)
			if got.stdout != signask.NoSignature+"\n" {
				t.Errorf("MUTATION-EFFECT script-gets\n%q", got.stdout)
			}
			if got.exit != c.exit || !strings.Contains(got.stderr, c.text) {
				t.Errorf("exit %d, stderr %q", got.exit, got.stderr)
			}
			got = runAsk(t, c.as, "", append(slices.Clone(c.args), "--", "ssh", "web-1")...)
			if got.ssh != nil {
				t.Errorf("MUTATION-EFFECT ssh-started\n%q", got.ssh)
			}
			if got.exit != c.exit || got.stdout != "" || !strings.Contains(got.stderr, c.text) {
				t.Errorf("with ssh: exit %d, stdout %q, stderr %q", got.exit, got.stdout, got.stderr)
			}
			if strings.Contains(c.text, "Go on with") && !strings.HasSuffix(got.stderr, " -- ssh web-1\n") {
				t.Errorf("not the whole command: %q", got.stderr)
			}
			if strings.Contains(got.stderr, "Trying again") {
				t.Errorf("it doesn't try again: %q", got.stderr)
			}
		})
	}
}

// The request can be there although its answer got lost. Without the ticket nobody
// could pick it up.
func TestSignWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	got := runAsk(t, "silent", "", signArgs("--", "ssh", "web-1")...)
	text, ok := strings.CutPrefix(got.stderr, "sshgate: the signer doesn't answer. The request may be open. Go on with: sshgate pickup ")
	ticket, isWhole := strings.CutSuffix(text, " -- ssh web-1\n")
	if _, err := signask.ParseTicket(ticket); !ok || !isWhole || err != nil || got.exit != 1 || got.ssh != nil || got.stdout != "" {
		t.Errorf("MUTATION-EFFECT ticket-not-shown\n%+v", got)
	}
}

// A line that a full disk swallowed must not look like a signature.
func TestSignedLineNotWritten(t *testing.T) {
	t.Parallel()
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer full.Close()
	var stderr strings.Builder
	cmd := exec.Command(os.Args[0], signArgs()...)
	cmd.Env = append(os.Environ(), "SSHGATE_TEST_ASK=approved")
	cmd.Stdout, cmd.Stderr = full, &stderr
	_ = cmd.Run()
	if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(stderr.String(), "the signed line can't be written: ") ||
		!strings.Contains(stderr.String(), ". Go on with: sshgate pickup a2_") {
		t.Errorf("MUTATION-EFFECT lost-line-not-told\nexit %d, stderr %q", cmd.ProcessState.ExitCode(), stderr.String())
	}
}

func TestParseAskWait(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		args []string
		want time.Duration
	}{{nil, math.MaxInt64}, {[]string{"--wait", "0"}, 0}, {[]string{"--wait", "3"}, 3 * time.Second}} {
		if a, err := parseAsk(c.args); err != nil || a.wait != c.want {
			t.Errorf("MUTATION-EFFECT wrong-wait\n%q: %v, %v", c.args, a.wait, err)
		}
	}
}

// A missing program must not cost an approval.
func TestSignLooksForTheProgramFirst(t *testing.T) {
	t.Parallel()
	got := runAsk(t, "approved", "", signArgs("--", "no-such-ssh", "web-1")...)
	if got.exit != 2 || strings.Contains(got.stderr, "asked") {
		t.Errorf("MUTATION-EFFECT asked-for-nothing\n%+v", got)
	}
	if got := runAsk(t, "approved", "", signArgs("--")...); got.exit != 2 || got.stdout != signask.NoSignature+"\n" {
		t.Errorf("no program: %+v", got)
	}
	broken := filepath.Join(t.TempDir(), "broken")
	if err := os.WriteFile(broken, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	got = runAsk(t, "approved", "", signArgs("--", broken, "web-1")...)
	if got.exit != 1 || got.stdout != "" || !strings.Contains(got.stderr, "didn't start: exec format error. Go on with: sshgate pickup a2_") {
		t.Errorf("a program that can't start: %+v", got)
	}
}

func TestSignReadsTheCommandFromStdin(t *testing.T) {
	t.Parallel()
	args := []string{"sign", "web-1", "--reason", "x", "-", "--", "ssh", "web-1"}
	for _, command := range []string{
		"cat >/etc/motd <<'END'\nit's \"new\" $HOME `date`\n\nEND",
		strings.Repeat("x", 4096),
		"two breaks at the end\n",
	} {
		got := runAsk(t, "approved", command+"\n", args...)
		if len(got.ssh) != 2 || signedCommand(t, got.ssh[1]) != command {
			t.Errorf("%.40q: %+v", command, got)
		}
	}
	if got := runAsk(t, "real", strings.Repeat("x", 4097), args...); got.exit != 1 || got.ssh != nil || !strings.Contains(got.stderr, "command is 4097 bytes; maximum is 4096") {
		t.Errorf("4097 bytes: %+v", got)
	}
}

// A shell must read the printed command as the same arguments.
func TestPrintedCommandSurvivesTheShell(t *testing.T) {
	t.Parallel()
	program := []string{"ssh", "-o", "User=a b", "it's", "$HOME", "`x`", "a\nb", "*", "", "~", `\`, "ü", "web-1"}
	got := runAsk(t, "waiting", "", append(signArgs("--wait", "0", "--"), program...)...)
	_, command, _ := strings.Cut(got.stderr, "Go on with: ")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sshgate"), []byte("#!/bin/sh\nprintf '%s\\0' \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Dir, cmd.Env = dir, []string{"HOME=/", "PATH=" + dir}
	out, err := cmd.Output()
	words := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if err != nil || len(words) < 3 || words[0] != "pickup" || !slices.Equal(words[2:], append([]string{"--"}, program...)) {
		t.Fatalf("MUTATION-EFFECT printed-command-differs\n%q gives %q", command, words)
	}
	if _, err := signask.ParseTicket(words[1]); err != nil {
		t.Error(err)
	}
}

func TestCancelCommand(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		as   string
		exit int
		text string
	}{
		{"canceled", 0, "taken back. Nothing was signed.\n"},
		{"revoked", 0, "taken back. Nothing was signed.\n"},
		{"picked_up", 1, "can still run once, until "},
	} {
		if got := runAsk(t, c.as, "", "cancel", aTicket); got.exit != c.exit || !strings.Contains(got.stdout, c.text) || got.stderr != "" {
			t.Errorf("%s: %+v", c.as, got)
		}
	}
	if got := runAsk(t, "real", "", "cancel", aTicket); got.exit != 1 || got.stdout != "" || !strings.Contains(got.stderr, "the signer doesn't answer") {
		t.Errorf("no signer: %+v", got)
	}
	for _, args := range [][]string{{"cancel"}, {"cancel", "x"}, {"cancel", aTicket, "x"}} {
		if got := runAsk(t, "canceled", "", args...); got.exit != 2 || got.stdout != "" {
			t.Errorf("%q: %+v", args, got)
		}
	}
}

func TestAskHelp(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"sign", "pickup", "cancel"} {
		if got := runAsk(t, "approved", "", command, "--help"); got.exit != 0 || got.stdout != askUsage {
			t.Errorf("%s: %+v", command, got)
		}
	}
	ready := "sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx' -- ssh web-1\n"
	all := runAsk(t, "approved", "", "help").stdout
	for _, want := range []string{ready, "\"ssh web-1\" alone must answer SSHGATE_OK", "IdentitiesOnly yes", "ControlPath none", "grep '^identityfile'", "for up to 60\nseconds"} {
		if !strings.Contains(askUsage, want) {
			t.Errorf("the usage lacks %q", want)
		}
	}
	people, agents, _ := strings.Cut(all, "For agents and scripts")
	if !strings.Contains(agents, ready) || strings.Contains(people, "sshgate sign") || strings.Contains(agents, "sshgate servers") {
		t.Errorf("the help mixes its two parts: %q", all)
	}
}
