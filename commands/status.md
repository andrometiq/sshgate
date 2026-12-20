---
description: Show SSHGate health — signer socket + per-server reachability and tier
argument-hint:
allowed-tools: mcp__sshgate__status
---

The user invoked `/sshgate:status`. Print a readable health report for
the local signer socket and every registered server.

Call the MCP tool `mcp__sshgate__status` with an empty input object.
The tool returns:

- `signer_socket`: `{ path, configured, reachable, permission, error }`
  - `configured` is true when the signer socket file exists. On Tier 1
    (no signer installed) it is false, which is normal.
  - `permission` is true when the socket exists but this session was
    refused access to it (not yet in the `sshgatesigner` group).
  - `error` is the dial error, if any.
- `executor_socket` (optional, Linux): `{ path, configured, reachable, error }`
  — health of the optional local `sshgate-executor` user service (`async:true`).
- `approval_queue` (optional): live v2 signer queue summary when the local
  signer is reachable (`pending`, `approved`, `denied`, `canceled`, `expired`,
  `error`, `awaiting_report`, `total`, `oldest_pending_seconds`, `truncated`,
  `probe_error`).
- `executor_queue` (optional): live `sshgate-executor` job queue summary when
  the executor is reachable (`submitted`, `acknowledged`, `approved`,
  `executing`, `final`, `total`, `truncated`, `probe_error`).
- `servers`: array of
  `{ alias, reachable, ping_ms, error, read_only, host_capability, capability_error }`,
  sorted by alias.
  - `read_only: true` means the server was added as Tier 1 (writes are refused
    at its gate); absent or false means signed writes (Tier 2). Write tier comes
    from the local registry and is completely separate from read-jail
    capability and reachability.
  - `host_capability` is the host's last complete `SSHGATE_JAIL` observation:
    either `{ enforcement: "unknown" }` or a complete snapshot
    `{ enforcement, pinned, net, label, label_clause_unmet, probed_at }`.
    `status` refreshes each reachable server via `SSHGATE_JAIL` and persists
    complete observations (including `enforcement: "unavailable"`).
  - `capability_error` (optional) is set when the live capability refresh
    failed. On refresh failure (or when a server is unreachable), the prior
    stored `host_capability` and its `probed_at` timestamp are preserved
    unchanged — never restamped — and the refresh failure is shown separately.

Show the host read-jail capability alongside its `"as of <probed_at>"`
timestamp (or `unknown` if never observed), plus any `capability_error`
separately. Even a recent `host_capability` observation — or a label prefix
alone — establishes neither effective networking nor how a particular command
ran: per-command read-jail enforcement on `run`/`run_batch` results is always
reported as `unknown` (and `await_approvals` rows omit enforcement). To check
pinning details or rehearse the jail directly, a human runs
`~/.sshgate-gate/gate doctor` on the host.

Format the result as two short sections. Signer first — if its socket is
unreachable, every write will fail.

```
Signer
  socket:    /run/sshgatesigner/sock
  reachable: yes
```

Branch on the signer fields before deciding what to print:

- `configured: false` → most likely a **Tier-1 (read-only)** install: no
  signer daemon exists, so an unreachable socket is EXPECTED. Print it
  as normal, e.g.:

  ```
  Signer
    socket:    /run/sshgatesigner/sock
    status:    not configured (read-only / Tier 1) — writes denied at the gate
  ```

  Do NOT suggest debugging the daemon; suggest `/sshgate:setup` to add a
  signer instead.
- `configured: true` AND `permission: true` → the daemon is fine; this
  session is not yet in the `sshgatesigner` group. The user must log out
  and back in AND relaunch Claude Code (`newgrp` in a side terminal does
  not fix the running session).
- `configured: true` AND `reachable: false` (no `permission`) → a real
  Tier-2 daemon problem. Surface the error verbatim and suggest
  `systemctl status sshgate-signer-telegram` and
  `journalctl -u sshgate-signer-telegram -n 30 --no-pager`. Do not run
  them yourself unless the user asks.

Then a per-server summary (use plain text, not markdown tables — they
render poorly in the CLI), keeping liveness, write tier, and host read-jail
capability (with `"as of <probed_at>"` and any separate refresh error) clearly
distinct:

```
Servers
  alias       writes       reachable   ping    host read capability
  prod-db     signed (T2)  yes         42 ms   read-only (kernel) [enforcement=kernel net=false as of 2026-...]
  web-1       denied (T1)  yes         38 ms   classifier-only [enforcement=classifier net=true as of 2026-...]
  staging     signed (T2)  no          —       unknown  (dial tcp: i/o timeout)
```

If `capability_error` is non-empty on a reachable server, keep the retained
`host_capability` and its original `as of` timestamp and print the refresh
error separately (do not describe the stale observation as freshly probed).

To check a single server (including a live `SSHGATE_JAIL` refresh) without
probing all of them, the `ping` tool takes one alias. `list_servers` shows the
stored `host_capability` without contacting any server.

If the registry is empty, say so plainly:

```
No servers registered. A human adds one with `sshgate pubkey` (paste the key into the host), then `sshgate add <alias> <user@host>`.
```

If the tool itself returns an error (not the same as a server being
unreachable — that's data), surface the error and stop. Don't guess
at health.
