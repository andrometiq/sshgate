package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// signingKeys asks the signer for its keys. The client call for the request
// signing_keys_v2 comes with step R10 of v0.4 slice 2b; until it is connected
// here, "keyset" stops and "add" goes on without the check.
var signingKeys = func(context.Context) (tools.SigningKeys, error) {
	return tools.SigningKeys{}, errors.New("this build of sshgate can't ask the signer for its keys yet")
}

// keysetCommandFn is the test seam for runKeyset.
var keysetCommandFn = tools.KeysetCommand

// runKeyset implements `sshgate keyset init | switch | prune [--force-prune]`.
// Like "add", it is human-only: no MCP tool changes which keys a server accepts.
func runKeyset(args []string) int {
	const keysetUsage = "usage: sshgate keyset init | switch | prune [--force-prune]"
	verb, force := "", false
	for _, a := range args {
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprintln(os.Stdout, keysetUsage)
			return 0
		case a == "--force-prune":
			force = true
		case verb == "" && (a == "init" || a == "switch" || a == "prune"):
			verb = a
		default:
			fmt.Fprintf(os.Stderr, "sshgate keyset: unexpected argument %q\n%s\n", a, keysetUsage)
			return 2
		}
	}
	if verb == "" || force && verb != "prune" {
		fmt.Fprintln(os.Stderr, keysetUsage)
		return 2
	}
	root, err := configRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate: %v\n", err)
		return 1
	}
	cfg := provisionConfig(root)
	servers, err := registry.New(cfg.ServersPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshgate keyset: registry: %v\n", err)
		return 1
	}
	client := &ssh.Client{KeyPath: cfg.SSHGateKeyPath, KnownHostsPath: cfg.KnownHostsPath, Timeout: 30 * time.Second}
	return keysetCommandFn(context.Background(), tools.KeysetCeremony{
		Runner: &tools.Runner{Servers: servers, SSH: client, Phased: client,
			Approvals: &sign.ApprovalClient{SocketPath: signerSockPath()}, SignerSockPath: signerSockPath()},
		SigningKeys: cfg.SigningKeys,
		GatePubPath: cfg.GatePubPath,
		Out:         os.Stdout,
	}, verb, force)
}
