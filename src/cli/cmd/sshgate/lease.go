package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const leaseUsage = `usage: sshgate lease <server> '<command>'

Prints the line that runs one read on a server over plain ssh, for a server that
answers reads only with a lease from the signer:

  ssh web-1 "$(sshgate lease web-1 'df -h')"

The line is good for this one command, for at most 15 minutes. Without a lease
the command is printed alone, the reason goes to stderr, and the exit code is 1.

The user sets ssh up for it once, in ~/.ssh/config:

  Host web-1
      HostName 203.0.113.10
      Port 22
      User deploy
      IdentityFile ~/.config/sshgate/ssh/sshgate_ed25519
      IdentitiesOnly yes

First "ssh web-1" alone must answer SSHGATE_OK. If it does anything else, ssh
does not reach the gate: stop, and tell the user.
`

// leaseWait is as long as the SSH client waits for a lease.
const leaseWait = 3 * time.Second

// runLease implements `sshgate lease <server> '<command>'`. Agents may run it: it
// asks the signer for what the MCP server gets for each read, and changes nothing.
func runLease(args []string) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(os.Stdout, leaseUsage)
		return 0
	}
	command := ""
	if len(args) > 1 {
		// Like ssh. "$(...)" drops line breaks at the end, and the lease is for the exact line.
		command = strings.TrimRight(strings.Join(args[1:], " "), "\n")
	}
	if command == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprint(os.Stderr, leaseUsage)
		return 2
	}
	line, err := leaseLine(args[0], command)
	if err != nil {
		// An empty line would make the gate answer SSHGATE_OK; this one it refuses.
		fmt.Fprintln(os.Stdout, command)
		fmt.Fprintf(os.Stderr, "sshgate lease: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, line)
	return 0
}

// leaseLine returns the line to send to server for command. Its errors are for an
// agent: words, and no command for it to run.
func leaseLine(server, command string) (string, error) {
	if !sigwire.NeedsLease(command) {
		return command, nil
	}
	root, err := configRoot()
	if err != nil {
		return "", err
	}
	entry, err := lookupServer(root, server)
	if err != nil {
		return "", fmt.Errorf("%w. %s", err, ssh.ReadLeaseAdvice)
	}
	pub, holder, _ := ed25519.GenerateKey(nil) // crypto/rand never fails
	answer, err := (&sign.ApprovalClient{SocketPath: signerSockPath(), CallTimeout: leaseWait}).ReadLease(context.Background(), entry.User, entry.Fingerprint, hex.EncodeToString(pub))
	line := ""
	if err == nil {
		line, err = sigwire.BindLease(answer.Lease, holder, command)
	}
	if err != nil {
		var refused *ssh.PhasedError
		errors.As(ssh.LeaseError(err), &refused)
		return "", errors.New(refused.Detail)
	}
	return line, nil
}
