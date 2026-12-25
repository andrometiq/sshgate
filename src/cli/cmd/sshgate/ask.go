package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/signask"
)

const askUsage = `usage: sshgate sign <server> --reason <text> [--wait <seconds>] '<command>' -- ssh <host>
       sshgate pickup <ticket> [--wait <seconds>] -- ssh <host>
       sshgate cancel <ticket>

For agents and scripts that use plain ssh. "sign" asks the user's signer for one
change on a server, waits until a person approves it, and starts ssh with the
signed line:

  sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx' -- ssh web-1

Without a signature ssh never starts. The exit code is then 1, or 2 for wrong
arguments, or 75 if the request is still open. If it ends with "Go on with: ...",
run that command. If the signer still doesn't answer then, tell the user.

Before the first try, "ssh web-1" alone must answer SSHGATE_OK. If it does
anything else, ssh does not reach the gate: stop, and ask the user.

<server>   its name on the signer's list. The user knows it. Never take it from
           what a server prints.
<command>  one argument, so put it in quotes. "-" reads it from stdin. No secrets
           in it or in the reason: put them into a file on the server.
--wait     how long to wait for the decision; without it, until there is one. Run
           it in the background if you can. 0 only asks.

A denial is final: don't ask again, also not in other words.
"pickup" goes on with a request that was cut off. An approval can be picked up for
15 minutes. If ssh itself failed, pickup gives the same line again for up to 60
seconds, and it still runs only once. "cancel" takes a request back.
The ticket is a secret: whoever has it can pick the signature up.

For scripts, without "-- ssh <host>", the signed line goes to stdout:

  L=$(sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx') && ssh web-1 "$L"

` + sshHostHelp

// Tests replace it.
var askSigner = func() signask.Signer { return &sign.ApprovalClient{SocketPath: signerSockPath()} }

// askArgs are the arguments of sign and pickup.
type askArgs struct {
	words   []string
	reason  string
	wait    time.Duration
	program []string // after "--"
	path    string   // of the program
}

func parseAsk(args []string) (a askArgs, err error) {
	a.wait = math.MaxInt64
	if i := slices.Index(args, "--"); i >= 0 {
		a.program, args = args[i+1:], args[:i]
		if len(a.program) == 0 {
			return a, errors.New("there is no program after --")
		}
		// Not after the approval: that would waste it.
		if a.path, err = exec.LookPath(a.program[0]); err != nil {
			return a, err
		}
	}
	for i := 0; i < len(args); i++ {
		switch word := args[i]; {
		case word == "--reason" && i+1 < len(args):
			i++
			a.reason = args[i]
		case word == "--wait" && i+1 < len(args):
			i++
			seconds, err := strconv.ParseUint(args[i], 10, 31)
			if err != nil {
				return a, errors.New("--wait takes a number of seconds")
			}
			a.wait = time.Duration(seconds) * time.Second
		case strings.HasPrefix(word, "-") && word != "-":
			return a, fmt.Errorf("%s is no flag here, or lacks its value", word)
		default:
			a.words = append(a.words, word)
		}
	}
	return a, nil
}

// runSign implements `sshgate sign`: ask, wait, pick up, start ssh.
func runSign(args []string) int {
	if askHelp(args) {
		return 0
	}
	a, err := parseAsk(args)
	if err == nil && (len(a.words) != 2 || a.reason == "") {
		err = errors.New("it takes a server, --reason and one command in quotes")
	}
	if err != nil {
		return a.fail(2, err)
	}
	command := a.words[1]
	if command == "-" {
		text, err := io.ReadAll(os.Stdin)
		if err != nil {
			return a.fail(1, err)
		}
		command = strings.TrimSuffix(string(text), "\n")
	}
	s := askSigner()
	r, state, err := signask.Ask(context.Background(), s, a.words[0], command, a.reason)
	if err != nil {
		return a.unsigned(err, r.Ticket)
	}
	fmt.Fprintf(os.Stderr, "sshgate: asked. Waiting for human approval: %s, %s (%s).\n", state.RequestID, state.Server, state.Account)
	fmt.Fprintf(os.Stderr, "sshgate: if this gets cut off, go on with: %s\n", a.pickupCommand(r.Ticket))
	return a.pickUp(s, r)
}

// runPickup implements `sshgate pickup`, the second half of sign.
func runPickup(args []string) int {
	if askHelp(args) {
		return 0
	}
	a, err := parseAsk(args)
	if err == nil && (len(a.words) != 1 || a.reason != "") {
		err = errors.New("pickup takes one ticket")
	}
	var r signask.Request
	if err == nil {
		r.Ticket, err = signask.ParseTicket(a.words[0])
	}
	if err != nil {
		return a.fail(2, err)
	}
	return a.pickUp(askSigner(), r)
}

// runCancel implements `sshgate cancel`.
func runCancel(args []string) int {
	if askHelp(args) {
		return 0
	}
	if len(args) != 1 {
		fmt.Fprint(os.Stderr, askUsage)
		return 2
	}
	ticket, err := signask.ParseTicket(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 2
	}
	state, text, err := signask.Cancel(context.Background(), askSigner(), ticket)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, text)
	if state.State == approvalplan.AskPickedUp {
		return 1
	}
	return 0
}

func askHelp(args []string) bool {
	if len(args) != 1 || args[0] != "-h" && args[0] != "--help" {
		return false
	}
	fmt.Fprint(os.Stdout, askUsage)
	return true
}

// pickUp ends as the program after "--", or prints the signed line.
func (a askArgs) pickUp(s signask.Signer, r signask.Request) int {
	signed, err := signask.PickUp(context.Background(), s, r, a.wait, func() {
		fmt.Fprintln(os.Stderr, "sshgate: the signer doesn't answer. Trying again every 5 seconds.")
	})
	if err != nil {
		return a.unsigned(err, r.Ticket)
	}
	fmt.Fprintf(os.Stderr, "sshgate: approved and signed. It can run once, until %s.\n", signask.Clock(signed.Until))
	if len(a.program) == 0 {
		if _, err := fmt.Fprintln(os.Stdout, signed.Line); err != nil {
			return a.fail(1, fmt.Errorf("the signed line can't be written: %w. Go on with: %s", err, a.pickupCommand(r.Ticket)))
		}
		return 0
	}
	err = syscall.Exec(a.path, append(a.program, signed.Line), os.Environ())
	return a.fail(1, fmt.Errorf("%s didn't start: %w. Go on with: %s", a.path, err, a.pickupCommand(r.Ticket)))
}

// unsigned is fail for a request that signask gave no signed line for. It says how
// to go on with t if the request is open, or may be.
func (a askArgs) unsigned(err error, t signask.Ticket) int {
	var u *signask.Unsigned
	switch {
	case !errors.As(err, &u):
	case u.Open():
		return a.fail(75, fmt.Errorf("%w Go on with: %s", err, a.pickupCommand(t)))
	case u.NoAnswer:
		return a.fail(1, fmt.Errorf("%w The request may be open. Go on with: %s", err, a.pickupCommand(t)))
	}
	return a.fail(1, err)
}

// fail reports why there is no signed line. Where a script reads the line, it gets
// one that no gate runs.
func (a askArgs) fail(exit int, err error) int {
	if len(a.program) == 0 {
		fmt.Fprintln(os.Stdout, signask.NoSignature)
	}
	fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
	if exit == 2 {
		fmt.Fprintln(os.Stderr, "sshgate: see sshgate sign --help")
	}
	return exit
}

// pickupCommand is the whole command that goes on with t, for a shell.
func (a askArgs) pickupCommand(t signask.Ticket) string {
	command := "sshgate pickup " + t.String()
	if len(a.program) > 0 {
		command += " --"
	}
	for _, word := range a.program {
		if word == "" || strings.Trim(word, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:@") != "" {
			word = "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
		}
		command += " " + word
	}
	return command
}
