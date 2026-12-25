package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// Test seams for runServers and runAdd.
var (
	serversCommandFn = tools.ServersCommand
	enrollAddedFn    = tools.EnrollAddedServer
	planXferKeysFn   = tools.PlanXferKeys
	leaseCommandFn   = tools.LeaseCommand
)

// ceremonyRunner is what a command works with that reaches the servers and the
// signer for the person at the terminal.
func ceremonyRunner(cfg tools.ProvisionConfig) (*tools.Runner, error) {
	servers, err := registry.New(cfg.ServersPath)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	signer := &sign.ApprovalClient{SocketPath: signerSockPath()}
	return &tools.Runner{
		Servers:   servers,
		Phased:    &ssh.Client{KeyPath: cfg.SSHGateKeyPath, KnownHostsPath: cfg.KnownHostsPath, Timeout: 30 * time.Second, Lease: signer.ReadLease},
		Approvals: signer, SignerSockPath: signerSockPath(),
	}, nil
}

// serverLookup asks the signer what its list says about servers.
func serverLookup(ctx context.Context, servers []approvalwire.ServerQuery) (approvalwire.ServerLookup, error) {
	return (&sign.ApprovalClient{SocketPath: signerSockPath()}).ServerLookup(ctx, servers)
}

// serverReport tells the signer which keys servers accept.
func serverReport(ctx context.Context, reports []approvalwire.ServerReport) ([]bool, error) {
	return (&sign.ApprovalClient{SocketPath: signerSockPath()}).ServerReport(ctx, reports)
}

func serversCeremony(cfg tools.ProvisionConfig) (tools.ServersCeremony, error) {
	runner, err := ceremonyRunner(cfg)
	return tools.ServersCeremony{Runner: runner, Lookup: serverLookup, SigningKeys: cfg.SigningKeys, Report: serverReport, Out: os.Stdout,
		Lease: (&sign.ApprovalClient{SocketPath: signerSockPath()}).ReadLease, In: os.Stdin}, err
}

const serversUsage = `usage: sshgate servers enroll | check [name...]
       sshgate servers lease on <server> [--add | --replace]
       sshgate servers lease off <server>`

// runServers implements `sshgate servers enroll | check [name...]` and `sshgate
// servers lease`. Like "add", it is human-only: no MCP tool puts a server on the
// signer's list, or says whether its reads need a lease.
func runServers(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, serversUsage)
		return 2
	}
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprintln(os.Stdout, serversUsage)
			return 0
		}
	}
	verb, names := args[0], args[1:]
	if verb == "lease" {
		return runServersLease(names)
	}
	if verb != "enroll" && verb != "check" {
		fmt.Fprintf(os.Stderr, "sshgate servers: unexpected argument %q\n%s\n", verb, serversUsage)
		return 2
	}
	for _, name := range names {
		if name == "" || strings.HasPrefix(name, "-") {
			fmt.Fprintf(os.Stderr, "sshgate servers: unexpected argument %q\n%s\n", name, serversUsage)
			return 2
		}
	}
	return withServers(func(ctx context.Context, ceremony tools.ServersCeremony) int {
		return serversCommandFn(ctx, ceremony, verb, names)
	})
}

func runServersLease(args []string) int {
	want := tools.LeaseSwitch{Add: slices.Contains(args, "--add"), Replace: slices.Contains(args, "--replace")}
	words := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--add" || a == "--replace" })
	if len(words) != 2 || words[1] == "" || words[1][0] == '-' || words[0] != "off" && words[0] != "on" ||
		want.Add && want.Replace || words[0] == "off" && (want.Add || want.Replace) {
		fmt.Fprintln(os.Stderr, serversUsage)
		return 2
	}
	want.On = words[0] == "on" // the server can be called "on" too
	return withServers(func(ctx context.Context, ceremony tools.ServersCeremony) int {
		return leaseCommandFn(ctx, ceremony, words[1], want)
	})
}

func withServers(command func(context.Context, tools.ServersCeremony) int) int {
	root, err := configRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 1
	}
	ceremony, err := serversCeremony(provisionConfig(root))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate servers: %v\n", err)
		return 1
	}
	// The command says what a card means that is still open when it is stopped.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return command(ctx, ceremony)
}

// enrollAdded is the last step of `sshgate add`, whatever way it registered the
// server. The server is added by then, so nothing here fails the command.
func enrollAdded(cfg tools.ProvisionConfig, out tools.ProvisionOutput) {
	newKeys := !out.ReadOnlyMode && out.XferBoxPub != ""
	if newKeys {
		fmt.Fprintln(os.Stdout, "transfer keys generated on host:")
		fmt.Fprintf(os.Stdout, "  box: %s\n", out.XferBoxPub)
		fmt.Fprintf(os.Stdout, "  id:  %s\n", out.XferIDPub)
	}
	added := tools.AddedServer{Alias: out.Alias}
	if newKeys {
		added.BoxPub, added.IDPub = out.XferBoxPub, out.XferIDPub
	}
	ending := tools.AddedNotDone
	if ceremony, err := serversCeremony(cfg); err != nil {
		fmt.Fprintf(os.Stdout, "The signer's list was not read: %v\nTo enroll it later: sshgate servers enroll %s\n", err, out.Alias)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		ending = enrollAddedFn(ctx, ceremony, added)
	}
	if !newKeys || ending == tools.AddedDone {
		return
	}
	next := "The server is added; to enable transfers, run (it enrolls the server too, if the signer needs that):"
	if ending == tools.AddedRegisterKeys {
		fmt.Fprintln(os.Stdout, "registering the transfer keys with the signer…")
		route, err := planXferKeys(context.Background(), cfg, out.Alias, "")
		switch {
		case err != nil:
		case route.Enroll != nil: // the list changed after the last step
			err = errors.New("the server is not on the signer's list")
		default:
			err = registerWithSigner(context.Background(), out.Fingerprint, route, out.XferBoxPub, out.XferIDPub)
		}
		if err == nil {
			fmt.Fprintf(os.Stdout, "  transfer:    registered (label %q)\n", savedLabel(route))
			return
		}
		fmt.Fprintf(os.Stdout, "  transfer:    NOT registered (%s)\n", describeSignerError(err))
		next = "The server is added; to enable transfers, re-run:"
	}
	fmt.Fprintln(os.Stdout, next)
	fmt.Fprintf(os.Stdout, "  sshgate xfer-register %s --box-pub '%s' --id-pub '%s'\n", out.Alias, out.XferBoxPub, out.XferIDPub)
}
