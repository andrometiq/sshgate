# The read lease on the command line (v0.4, unreleased)

A server can demand a **lease** for each read: a pass from your signer, good for 15 minutes. A machine that you revoke
gets no new one, so it can't read there any more. The MCP server, the executor and the `sshgate` commands get leases by
themselves. This page is about the commands that show or need one. The design is in
[plans/v0.4/read-lease-spec.md](plans/v0.4/read-lease-spec.md).

## Read over plain ssh: `sshgate lease`

For agents and scripts that use `ssh` and not the MCP server:

```sh
ssh web-1 "$(sshgate lease web-1 'df -h')"
```

`sshgate lease <server> '<command>'` prints the line to send. It is good for this one command.

**Set up ssh once per server,** in `~/.ssh/config`, with the address, port and account from `servers.json`:

```
Host web-1
    HostName 203.0.113.10
    Port 22
    User deploy
    IdentityFile ~/.config/sshgate/ssh/sshgate_ed25519
    IdentitiesOnly yes
```

Then run `ssh web-1`. It must answer `SSHGATE_OK`. If you get a shell, ssh used another key: without `IdentitiesOnly yes`
it offers every key that it knows, and one of your own goes past the gate.

- **No lease:** the command is printed alone, the reason goes to stderr, and the exit code is 1. The server then refuses the
  read if it wants a lease. The reason is for the user: an agent passes it on and does not look for a way around it.
- **Writes** get nothing from a lease. They still need an approval.
- **The gate must be v0.4.** An older one takes the line for a write and refuses it.
- It needs the `sshgate` program, the server in `servers.json`, and a signer that this login may ask.

## See which servers want one: `sshgate servers check`

For the person at the terminal, not for agents. The line under each server is the state of its lease:

| `read lease:` | Meaning |
|---|---|
| `off` | Reads need none, or the gate is older than v0.4. |
| `on` | Reads need one, and one just worked. |
| `on, but a read fails: ...` | The reason follows, for example another signer's key or a wrong clock. |
| `damaged` | `~/.sshgate-gate/lease.pub` can't be used, so the server refuses all unsigned reads. |
| `unknown` | The server gave no usable answer. |

For the last three the exit code is 1. After you revoke a machine at the hosted signer, run it once on another machine: its
reads tell each server that has the lease on about the revoke, and those servers then refuse the revoked machine at once.

## Transfer keys: `sshgate xfer-status`

It reads the names of the key files on each server, which needs a lease too. If that read is refused, `keys-on-host` says
`unknown`.
