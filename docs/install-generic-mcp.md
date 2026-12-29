# Use SSHGate with any MCP client

SSHGate ships as a Claude Code plugin, but its agent half is a plain **stdio MCP
server** (`sshgate-mcp`) that works with any MCP-capable client — OpenAI Codex,
Cursor, Gemini CLI, or a hand-written `mcpServers` config.

> **Read this first — the MCP server is only half the system.** `sshgate-mcp`
> classifies commands and runs reads directly, but a **write** needs a valid
> signature from the local **signer daemon**, and every target server must first
> be **provisioned with the gate** (the human-only `sshgate` CLI). Installing the
> MCP server alone gives you read-only operation against already-registered
> servers; writes stay denied until you complete the signer + per-server gate
> setup in [`INSTALL.md`](../INSTALL.md). None of the steps below replace that.

## 1. Build / install `sshgate-mcp`

The MCP server is a Go binary (current release **v0.4.0**). Install it from the
GitHub release / MCPB bundle or build from a clone:

```sh
git clone https://github.com/andrometiq/sshgate SSHGate
cd SSHGate
make install-local     # puts sshgate-mcp (+ sshgate, sshgate-signer-telegram) on your $PATH via `go install`
```

`make install-local` installs to `$(go env GOPATH)/bin` (usually `~/go/bin`) —
make sure that is on your `PATH`. It also copies the committed gate binary
(`dist/gate/sshgate-gate-linux-amd64`) to `~/.config/sshgate/bin/`, which is
where `sshgate add` takes the gate it installs on each server. Confirm:

```sh
sshgate-mcp --version   # e.g. sshgate-mcp v0.4.0
```

You can also `go install` the MCP server directly. `@latest` installs the newest
release tag (use `@main` instead for a pre-tag development snapshot from the
default branch):

```sh
go install github.com/karthikeyan5/sshgate/src/mcp/cmd/sshgate-mcp@latest
# Or for the tip of the default branch:
# go install github.com/karthikeyan5/sshgate/src/mcp/cmd/sshgate-mcp@main
```

> Note: a plain `go install` applies no build flags, so the binary reports
> `--version` as `dev`. The version is cosmetic (it appears only in the MCP
> handshake). This route gives you only the MCP server: it does not stage the
> gate binary that `sshgate add` needs, so you still need a clone and
> `make install-local` before you can register a server.

## 2. Generic `mcpServers` snippet (any stdio MCP client)

Point your client at the binary and pass the signer socket via the environment.
This is the same shape as SSHGate's own [`.mcp.json`](../.mcp.json):

```json
{
  "mcpServers": {
    "sshgate": {
      "command": "sshgate-mcp",
      "env": {
        "SSHGATE_SIGNER_SOCK": "/run/sshgatesigner/sock",
        "SSHGATE_EXECUTOR_SOCK": ""
      }
    }
  }
}
```

`SSHGATE_SIGNER_SOCK` is the Unix socket of the local signer daemon. Plain
reads never touch it; writes, secret reveals, and signed `network:true` reads
dial it to get a human Telegram approval. If no signer is configured yet, the
server still starts and serves plain reads (Tier-1 / read-only).
`SSHGATE_EXECUTOR_SOCK` is optional (empty uses `$XDG_RUNTIME_DIR/sshgate/executor.sock`):
async writes (`async:true`) require the Linux `sshgate-executor` user service;
without it, async returns `executor_unavailable` while synchronous tools work
normally.

## 3. OpenAI Codex

Codex reads SSHGate's `.claude-plugin/plugin.json` + `.claude-plugin/marketplace.json`
natively, so installing the whole plugin is two commands (GitHub shorthand is
supported):

```sh
codex plugin marketplace add andrometiq/sshgate
codex plugin add sshgate@sshgate
```

`sshgate@sshgate` is `<plugin-name>@<marketplace-name>` — both are `sshgate`,
from `marketplace.json`. This installs the plugin (the MCP server, plus its
skills/commands surface as far as Codex supports it — MCP registration is
verified; skill invocation has not been smoke-tested in a live Codex session).

Or, for just the bare MCP server without the plugin wrapper:

```sh
codex mcp add sshgate --env SSHGATE_SIGNER_SOCK=/run/sshgatesigner/sock -- sshgate-mcp
```

## 4. Cursor

Cursor installs an MCP server from a deeplink. Use this "Add to Cursor" link
(it encodes exactly the `command` + `SSHGATE_SIGNER_SOCK` env from §2):

```
cursor://anysphere.cursor-deeplink/mcp/install?name=sshgate&config=eyJjb21tYW5kIjoic3NoZ2F0ZS1tY3AiLCJlbnYiOnsiU1NIR0FURV9TSUdORVJfU09DSyI6Ii9ydW4vc3NoZ2F0ZXNpZ25lci9zb2NrIn19
```

(The `config` value is base64 of
`{"command":"sshgate-mcp","env":{"SSHGATE_SIGNER_SOCK":"/run/sshgatesigner/sock"}}`.)
The `sshgate-mcp` binary must already be on your `PATH` from §1.

## 5. Gemini CLI

SSHGate carries a root [`gemini-extension.json`](../gemini-extension.json), so
Gemini CLI can install it as an extension straight from the repo:

```sh
gemini extensions install https://github.com/andrometiq/sshgate
```

The extension launches `sshgate-mcp` with the signer-socket env. Make sure the
`sshgate-mcp` binary from the v0.4.0 release or a source build is on your `PATH`
(§1); a release-archive path that bundles the binary inside the extension is a
future improvement.

## 6. What the agent gets

`sshgate-mcp` registers thirteen tools, the same in every client: `run`,
`run_batch`, `list_servers`, `status`, `ping`, `revoke_server`,
`request_grant`, `revoke_grant`, `list_grants`, `update_gate`, `transfer`,
`await_approvals` and `list_pending_approvals`.
There is no tool to add a server: that stays with the human `sshgate` CLI.
Async writes (`async:true` on `run` / `run_batch`) require the Linux
`sshgate-executor` user service (override its socket path with
`SSHGATE_EXECUTOR_SOCK`; default `$XDG_RUNTIME_DIR/sshgate/executor.sock`). On
macOS or hosts without the executor, async returns `executor_unavailable` while
synchronous tools work normally.
The Claude Code slash commands (`/sshgate:setup`, `/sshgate:run`, …) are
plugin prompts, not MCP tools, so other clients may not show them.

## 7. The hard caveat, again

Whatever client you use, the same boundary applies:

- **Plain reads run directly.** Reachability (`ping`/`status`, which also
  refresh `host_capability` via `SSHGATE_JAIL`) and plain diagnostics work as
  soon as a server is registered. On a host that supports it (unprivileged user
  namespaces and Landlock), the gate runs each read inside a kernel jail that
  cannot write to the host (ordinary jailed reads have no network unless
  host-pinned `net=allow` or granted via `run(network:true, reason:"...")`;
  jailed daemon reads never get network, even under `net=allow`). Elsewhere
  reads run classifier-only (retaining network) when unpinned and accepted.
  Read results always report per-command `enforcement: "unknown"` alongside the
  stored `host_capability`. See
  [Check the server's read jail](install-step-by-step.md#5-check-the-servers-read-jail)
  for how to check or pin a host.
- **Writes, reveals, and signed network reads need the signer daemon + a
  provisioned gate.** Set those up per [`INSTALL.md`](../INSTALL.md). Without
  them, writes and signed reads are denied at the gate — by design, not by bug.
  The security boundary is the Ed25519 signature checked on each host under an
  OpenSSH forced command; the classifier only routes. See
  [`docs/THREAT-MODEL.md`](THREAT-MODEL.md).
- **Provisioning stays human-only.** A new server is onboarded with the `sshgate`
  CLI, never through the agent — the agent can never expand its own reach.
