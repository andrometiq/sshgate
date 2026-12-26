// Command sshgate is the HUMAN-ONLY provisioning CLI. Agents may run only "lease",
// "sign", "pickup" and "cancel": they ask the signer, and a person decides about
// each change. The rest is deliberately
// kept OUT of the agent/MCP surface so an AI agent can never expand its own
// reach by onboarding new machines: only a human at a terminal runs it.
//
// Bootstrap model (different from the legacy MCP add_server, which borrowed
// the operator's personal SSH key):
//
//  1. `sshgate pubkey` prints SSHGate's OWN dedicated public-key line.
//  2. The human MANUALLY pastes that line (plain, unrestricted) into the
//     target server's ~/.ssh/authorized_keys (they already administer it).
//  3. `sshgate add <alias> <user@host>[:port] [--read-only]` connects to the
//     target USING SSHGate's own key (which now has plain shell access),
//     installs the gate, and rewrites the pasted plain line into the
//     restricted command="~/.sshgate-gate/gate" forced-command line — locking
//     the key down. From then on the key is gated.
//
// The ONLY credential involved is SSHGate's own sshgate_ed25519. The brief
// window between the human's paste and the rewrite (where the key has full
// shell) is accepted and human-controlled.
//
// Configuration (all paths in $XDG_CONFIG_HOME/sshgate/, default
// ~/.config/sshgate/):
//
//	servers.json                      — alias → host/port/user registry
//	ssh/sshgate_ed25519[.pub]         — SSHGate dedicated SSH keypair
//	known_hosts                       — TOFU host-key store
//	bin/sshgate-gate-linux-amd64      — cross-compiled gate binary
//	pubkey-distrib/gate.pub           — signer public key (tier-2 writes)
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "pubkey":
		return runPubkey(args[1:])
	case "add":
		return runAdd(args[1:])
	case "revoke":
		return runRevoke(args[1:])
	case "keyset":
		return runKeyset(args[1:])
	case "servers":
		return runServers(args[1:])
	case "lease":
		return runLease(args[1:])
	case "sign":
		return runSign(args[1:])
	case "pickup":
		return runPickup(args[1:])
	case "cancel":
		return runCancel(args[1:])
	case "xfer-register":
		return runXferRegister(args[1:])
	case "xfer-rotate":
		return runXferRotate(args[1:])
	case "xfer-status":
		return runXferStatus(args[1:])
	case "-h", "--help", "help":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "sshgate: unknown subcommand %q\n\n", args[0])
		usage(os.Stderr)
		return 2
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `sshgate — SSHGate on the command line

For people only (an agent asks its user to run these):

  sshgate pubkey
        Print SSHGate's dedicated public-key line (generating the keypair if
        absent). Paste this line into the target server's
        ~/.ssh/authorized_keys, then run "sshgate add".

  sshgate add <alias> <user@host>[:port] [--read-only|--ro] [--net=deny|allow] [--accept-classifier-only]
        Connect to the target with SSHGate's key, rehearse and pin the read jail,
        install the gate, and lock the pasted key down behind a forced-command
        entry. Registers <alias> with the final forced-session capability.
        --read-only (--ro): tier-1 install (no signer pubkey; writes denied
        at the gate).
        --net=deny|allow: read-jail network policy (fresh installs default to
        deny; recovery/repair never repin and verify explicit --net only when
        pinned).
        --accept-classifier-only: allow classifier-only reads when a genuine
        Absent host cannot run the kernel read jail.
        At the end it asks for the approval that puts the server on the signer's
        list, and for its transfer keys.

  sshgate servers enroll [name...]
        Put servers on the signer's list: all of servers.json, or the named ones.
        Without names it also turns on that the signer checks server names. Each
        approval card shows up to 32 servers. Before you approve, compare the
        host keys on the card with each server's own console.

  sshgate servers check [name...]
        Show whether the servers are on the signer's list, and whether their reads
        need a lease. Asks for no approval.

  sshgate servers lease on <server> [--add | --replace]
  sshgate servers lease off <server>
        Make each read on the server need a lease from the signer, or none. A
        machine that you revoke then can't read there any more. One approval; for
        a read-only server it prints a line for your own login instead.
        --add: accept this signer beside the one that the server has.
        --replace: accept only this signer, also if lease.pub is damaged.

  sshgate revoke <alias>
        PRINT-ONLY out-of-band de-provision plan for <alias>. Connects to nothing
        and changes nothing (no remote edit, no registry write, no signer call):
        it prints the precise, copy-pasteable steps to strip SSHGate's dedicated
        key from the host's ~/.ssh/authorized_keys over YOUR own admin access
        (matched on the exact key, so it can't lock you out) and to drop the alias
        from the local registry. For a Tier-2 alias the signed /sshgate:revoke
        agent path is preferred and this is the fallback; for Tier-1 it is the only
        de-provision path.

  sshgate keyset init | switch | prune [--force-prune]
        Replace the signer's signing key on every server that takes writes.
        init adds the new key (approval), switch prints how to make the signer
        use it, prune removes the old key (approval). Each command asks every
        server, says what is missing and prints the next step; to go on after a
        stop, run the same command again.
        --force-prune: also print how to finish without servers that are gone.
        It changes nothing more than prune does.

  sshgate xfer-register <alias> --box-pub '<line>' --id-pub '<line>' [--label <s>]
        (Re)register a server's box→box transfer keys with the signer, under the
        fingerprint and account recorded in servers.json. Human-approved (Telegram
        tap). It contacts the server only if the signer first needs it on its list:
        then it reads the server's host keys and asks for the enrollment card.

  sshgate xfer-rotate <alias> [user@host[:port]]
        Rotate a provisioned Tier-2 host's transfer keys and re-register them.
        Requires the plain bootstrap window re-opened first (see the printed hint).

  sshgate xfer-status [<alias>]
        Show transfer readiness per server: tier, keys-on-host (best-effort),
        and fingerprint.

For agents and scripts that use plain ssh:

  sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx' -- ssh web-1
        Ask for one change on the server web-1, wait until a person approves it,
        and run it over ssh. Without the approval ssh never starts.
        More, also about the next two: sshgate sign --help

  sshgate pickup <ticket> -- ssh <host>
        Go on with a request that was cut off.

  sshgate cancel <ticket>
        Take a request back.

  sshgate lease <server> '<command>'
        Print the line that runs one read on a server that wants a lease for it.
        More: sshgate lease --help

  sshgate help
        Show this help.
`)
}

// runPubkey implements `sshgate pubkey`.
func runPubkey(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "sshgate pubkey: takes no arguments")
		return 2
	}
	root, err := configRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 1
	}
	keyPath := filepath.Join(root, "ssh", "sshgate_ed25519")
	line, err := tools.EnsureSSHGateKeypair(keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 1
	}
	// The bare key line goes to stdout so it can be piped/copied cleanly.
	fmt.Fprintln(os.Stdout, line)
	// The next-step hint goes to stderr so it never contaminates a pipe.
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Next steps:")
	fmt.Fprintln(os.Stderr, "  1. Paste the line above into the TARGET server's ~/.ssh/authorized_keys")
	fmt.Fprintln(os.Stderr, "     (plain, on its own line — you administer that box out-of-band).")
	fmt.Fprintln(os.Stderr, "  2. Run: sshgate add <alias> <user@host>[:port] [--read-only]")
	fmt.Fprintln(os.Stderr, "     SSHGate will install the gate and lock this key down.")
	return 0
}

// provisionAddFn is the test seam for runAdd; production calls tools.Provision.
var provisionAddFn = tools.Provision

// runAdd implements `sshgate add <alias> <user@host>[:port] [--read-only|--ro] [--net=deny|allow] [--accept-classifier-only]`.
func runAdd(args []string) int {
	const addUsage = "usage: sshgate add <alias> <user@host>[:port] [--read-only|--ro] [--net=deny|allow] [--accept-classifier-only]"
	var (
		positional           []string
		readOnly             bool
		explicitNet          string
		seenNet              bool
		acceptClassifierOnly bool
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--read-only" || a == "--ro":
			readOnly = true
		case a == "--accept-classifier-only":
			acceptClassifierOnly = true
		case a == "--net":
			if seenNet {
				fmt.Fprintln(os.Stderr, "sshgate add: --net specified more than once")
				return 2
			}
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "sshgate add: --net requires deny or allow")
				return 2
			}
			i++
			v := args[i]
			if v != "deny" && v != "allow" {
				fmt.Fprintf(os.Stderr, "sshgate add: invalid --net value %q (must be deny or allow)\n", v)
				return 2
			}
			explicitNet = v
			seenNet = true
		case strings.HasPrefix(a, "--net="):
			if seenNet {
				fmt.Fprintln(os.Stderr, "sshgate add: --net specified more than once")
				return 2
			}
			v := strings.TrimPrefix(a, "--net=")
			if v != "deny" && v != "allow" {
				fmt.Fprintf(os.Stderr, "sshgate add: invalid --net value %q (must be deny or allow)\n", v)
				return 2
			}
			explicitNet = v
			seenNet = true
		case a == "-h" || a == "--help":
			fmt.Fprintln(os.Stdout, addUsage)
			return 0
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "sshgate add: unknown flag %q\n", a)
				return 2
			}
			positional = append(positional, a)
		}
	}
	if len(positional) != 2 {
		fmt.Fprintln(os.Stderr, addUsage)
		return 2
	}
	alias := positional[0]
	user, host, port, err := parseUserHostPort(positional[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate add: %v\n", err)
		return 2
	}

	root, err := configRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 1
	}
	cfg := provisionConfig(root)

	out, err := provisionAddFn(context.Background(), cfg, tools.ProvisionInput{
		Alias:                alias,
		Host:                 host,
		Port:                 port,
		User:                 user,
		ReadOnly:             readOnly,
		Net:                  explicitNet,
		AcceptClassifierOnly: acceptClassifierOnly,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate add: %v\n", err)
		if errors.Is(err, tools.ErrProvisionBusy) {
			return 75
		}
		return 1
	}

	mode := "signed-write (tier-2)"
	if out.ReadOnlyMode {
		mode = "read-only (tier-1)"
	}
	fmt.Fprintf(os.Stdout, "added %q\n", out.Alias)
	fmt.Fprintf(os.Stdout, "  host:        %s\n", out.Host)
	fmt.Fprintf(os.Stdout, "  port:        %d\n", out.Port)
	fmt.Fprintf(os.Stdout, "  user:        %s\n", out.User)
	fmt.Fprintf(os.Stdout, "  fingerprint: %s\n", out.Fingerprint)
	fmt.Fprintf(os.Stdout, "  gate:        %s\n", out.BinaryPath)
	fmt.Fprintf(os.Stdout, "  verified:    %t\n", out.VerifiedOK)
	fmt.Fprintf(os.Stdout, "  mode:        %s\n", mode)
	if out.HostCapability.IsComplete() {
		fmt.Fprintf(os.Stdout, "  capability:  %s (enforcement=%s pinned=%t net=%t as of %s)\n",
			out.HostCapability.Label, out.HostCapability.Enforcement, *out.HostCapability.Pinned, *out.HostCapability.Net, out.HostCapability.ProbedAt)
	} else {
		fmt.Fprintf(os.Stdout, "  capability:  unknown\n")
	}
	if out.PreservationRepair {
		fmt.Fprintf(os.Stdout, "  repaired:    true (duplicate plain key removed; existing gate, pin, and keys preserved)\n")
	}
	if out.Idempotent {
		fmt.Fprintf(os.Stdout, "  idempotent:  true (restricted entry already present; verify + register only)\n")
		if !out.ReadOnlyMode {
			// Spec §2.4: on an idempotent Tier-2 re-add genkeys is deliberately
			// skipped (no clobber) — tell the operator how to (re)key.
			fmt.Fprintf(os.Stdout, "  transfer:    keys were NOT (re)generated on the already-gated host; run `sshgate xfer-rotate %s` to (re)key for transfers\n", out.Alias)
		}
	}

	if out.TierNote != "" {
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, out.TierNote)
	}
	if out.PolicyNote != "" {
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, out.PolicyNote)
	}
	if out.CleanupPending != "" {
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "WARNING:", out.CleanupPending)
	}

	enrollAdded(cfg, out)
	if out.ReadOnlyMode { // often there is no signer, so no lease either
		return 0
	}
	fmt.Fprintf(os.Stdout, "To make its reads need a lease from the signer: sshgate servers lease on %s\n", out.Alias)
	return 0
}

// parseUserHostPort parses "user@host[:port]" into its parts. Port defaults to
// 22. The user ends at the last @: an account can be user@domain, a host never
// holds one. IPv6 literals are not bracket-handled here (the registry/host validator
// accepts bare IPv6, but ":port" parsing on a bare IPv6 is ambiguous — use a
// hostname or IPv4 for now, matching the MCP add surface).
func parseUserHostPort(s string) (user, host string, port int, err error) {
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at == len(s)-1 {
		return "", "", 0, fmt.Errorf("target %q is not user@host[:port]", s)
	}
	user = s[:at]
	hostPort := s[at+1:]
	port = 22
	if colon := strings.LastIndexByte(hostPort, ':'); colon != -1 {
		host = hostPort[:colon]
		portStr := hostPort[colon+1:]
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", 0, fmt.Errorf("invalid port %q in target %q", portStr, s)
		}
		port = p
	} else {
		host = hostPort
	}
	if host == "" {
		return "", "", 0, fmt.Errorf("target %q has an empty host", s)
	}
	return user, host, port, nil
}

// gateBinaryPath resolves the cross-compiled gate binary, honouring the same
// $SSHGATE_GATE_BIN override the MCP resolver uses, then falling back to the
// stable <configRoot>/bin/ location `make install-local` writes to.
func gateBinaryPath(root string) string {
	if env := os.Getenv("SSHGATE_GATE_BIN"); env != "" {
		return env
	}
	return filepath.Join(root, "bin", "sshgate-gate-linux-amd64")
}

// configRoot returns the sshgate config root, honouring $XDG_CONFIG_HOME
// (default ~/.config), mirroring sshgate-mcp/main.go and the tools package.
func configRoot() (string, error) {
	if root := os.Getenv("XDG_CONFIG_HOME"); root != "" {
		return filepath.Join(root, "sshgate"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "sshgate"), nil
}
