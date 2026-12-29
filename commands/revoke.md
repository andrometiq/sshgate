---
description: Revoke a registered server — tear down remote gate and drop the alias
argument-hint: <alias>
allowed-tools: mcp__sshgate__revoke_server
---

The user invoked `/sshgate:revoke <alias>`. This is destructive: it
removes SSHGate's `command="..."` line from the remote's
`authorized_keys`, deletes `~/.sshgate-gate/` on the remote, and drops
the alias from the local registry. The gate keeps a backup of the old
file at `~/.ssh/authorized_keys.sshgate-revoke-backup` on the remote. Since
v0.4, revoking the gate does not remove the server from the
signer's own list; the user removes it there with `/servers` in Telegram
or on the hosted Servers page (or leaves it there if they will re-add the
server later, so the enrollment card flags a changed host key). Because
revoking deletes `~/.sshgate-gate/` (including `nonces.ledger`), wait 6 minutes
before re-adding the same account so a still-valid signature cannot run a second
time (see `docs/THREAT-MODEL.md`).

Parse the first positional argument as `alias`. It must match
`[a-z][a-z0-9-]{0,30}` (the same rule `sshgate add` uses). If it is empty
or malformed, print:

```
Usage: /sshgate:revoke <alias>
Alias must match [a-z][a-z0-9-]{0,30}.
```

…and stop. Do not prompt the user inline; this command is scriptable.

Before calling the tool, tell the user verbatim:

> Revoking `<alias>` issues a signed SSHGATE_REVOKE — you'll get a
> Telegram approval prompt. Approve it to proceed.

(A standing grant never auto-signs a revoke; it always needs a tap.)

Then call `mcp__sshgate__revoke_server` with
`{ "alias": "<alias>", "reason": "<concise one-line rationale>" }`.
Input `reason` is required (1–500 bytes, single line, shown to the approver
marked as unverified; omitting it returns `reason_required` before any signer
call).

Surface the tool's output:

- `execution_status` — execution outcome (`succeeded`, `failed`,
  `failed_not_started`, `indeterminate`, etc.).
- `remote_cleaned` (bool) — did the gate confirm `SSHGATE_REVOKED` on the remote?
- `registry_removed` (bool) — was the alias dropped from `~/.config/sshgate/servers.json`?
- `message` — human-readable summary from the tool.

On success (both bools true and `execution_status == "succeeded"`), print:

```
✓ Revoked '<alias>'.
  Remote cleaned, alias removed from registry.
  Run /sshgate:status to confirm.
```

If the tool returns an error or non-succeeded `execution_status`, surface it
verbatim. Common failure modes — surface but do not invent fixes:

- **`indeterminate` (`execution_indeterminate`)** → the revoke may have run.
  **Do NOT re-run.** Ask a human to check the host (`/sshgate:status`) and the
  local registry (`~/.config/sshgate/servers.json`).
- **Failed partway** → a revoke that failed after dispatch may have left the
  server unreachable (for example, `authorized_keys` modified before cleanup
  finished). Do not blindly re-run; ask a human to check the host
  (`/sshgate:status`) and the registry.
- **Read-only (Tier 1) server** → refused before any tap. A Tier-1 gate
  has no signer pubkey, so it could never verify a signed revoke. A human
  removes it by hand; `sshgate revoke <alias>` (the human CLI) prints the
  exact steps and changes nothing itself. The error text says the same.
- Telegram approval denied or timed out → say so; for a denial do not
  re-submit, and for a timeout ask the user if they want to retry.
- **Server list (since v0.4)** → an unlisted server can still be
  revoked (the approval card warns `NOT ON YOUR LIST` and shows its host
  key to check on the console). If `denial.verdict_class` is
  `server_name_mismatch`, the alias belongs to another listed server: stop
  and ask the user to check `servers.json` against `/servers` or the hosted
  Servers page.
- Remote unreachable before dispatch (`failed_not_started`) → the registry
  entry stays; tell the user the alias is still listed locally and they can
  re-run revoke later or edit `~/.config/sshgate/servers.json` by hand.
- Alias not registered → surface verbatim; suggest
  `/sshgate:status` to see what is registered.

Do not loop. One attempt per invocation.
