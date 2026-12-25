---
description: Run a single command on a registered server (rarely needed — Claude usually calls the tool directly)
argument-hint: <alias> <command...>
allowed-tools: mcp__sshgate__run
---

The user invoked `/sshgate:run <alias> <command...>`. This is the
explicit entry point for the `run` MCP tool (`mcp__sshgate__run`). In
ordinary use, the user types something like "run df -h on prod-db" and
Claude calls the tool directly — this slash command is the scriptable
form.

Parse the arguments:
- `alias` — first positional. Must match `[a-z][a-z0-9-]{0,30}`.
- `command` — everything after the alias, joined with single spaces.
  Preserve the user's quoting as-is; do not re-quote.

If either is missing or alias is malformed, print:

```
Usage: /sshgate:run <alias> <command...>
Alias must match [a-z][a-z0-9-]{0,30}.
```

…and stop. Do not prompt inline.

Call `mcp__sshgate__run` with `{ "alias": "<alias>", "command": "<command>" }`
(adding `"reason": "<one-line rationale>"` whenever the command is a write, a
network read, or `reveal` is set). Plain reads need no `reason`; writes,
network reads, and reveals require a one-line `reason` (1–500 bytes, shown to
the approver marked as unverified; omitting it fails before any signer call
with `reason_required` for writes, `network_needs_reason` for `network:true`
reads, or `reveal_needs_reason` for `reveal:true`).

The tool also accepts optional inputs this slash command does not set on
its own. Use them only when the user asks:
- `max_output_bytes` — per-call cap on each of stdout and stderr. The
  default is 262144 (256 KiB); `0` means no cap up to 64 MiB, the most that is
  kept of a stream (`0` is refused when
  `async:true`). A capped stream ends with
  `[...truncated <dropped> of <total> bytes]`.
- `network` + `reason` — allow network access for one read on a jailed host
  (ordinary jailed reads have no network by default). On a capable host pinned
  `net=allow` (without `reveal`), this uses the pin-authorized confined-network
  envelope without signing; otherwise it requests a per-read signed network
  grant (local Telegram signer only, never covered by a standing grant). Always
  requires a non-empty one-line `reason` (1–500 bytes). Refused for writes and
  `systemctl`/`docker` daemon-read verbs.
- `async` — Linux-only (`sshgate-executor` user service). When `true` on a
  write, submits the approval asynchronously and returns a `request_id`
  immediately (collect results with `await_approvals` or inspect with
  `list_pending_approvals`). Ignored on plain reads; refused with
  `reveal:true`, `network:true`, or `max_output_bytes:0`.
- `reveal` + `reason` — run this one command with output redaction turned
  off, so raw secret values reach the agent. It always needs its own
  Telegram approval (even for a read) and `reason` must be non-empty; the
  approver sees it marked as unverified.

Don't put a secret in the command: the approver can't see it, and the signer
refuses a command that could hide code there (`request_unrenderable`). Ask
the user to put it in a file on the server, and load it from there
(`read -r APP_TOKEN </path/file; export APP_TOKEN; …`).

The tool classifies the command (the result carries a top-level `kind`
field, `"read"` or `"write"`):
- Read → executes immediately, no approval. On a host that supports it,
  the gate runs the read inside the kernel read jail.
- Write → requests approval via the signer; the user gets a Telegram
  prompt. The classification happens before the tap, so you cannot read
  `kind` until the tool returns — if the command is plainly a write
  (e.g. an edit/install/restart), tell the user a tap is coming;
  otherwise just wait.

Surface the tool's output structure:

```
exit:   <exit_code>
stdout:
<stdout>
stderr:
<stderr>
```

Omit empty stdout/stderr sections. If `exit_code` is non-zero, lead
with that. If the result carries a `denial` object, show its `summary`
and `how_to` steps. If the tool itself errors, surface the error
verbatim — do not re-interpret it.

## Refusals (the `denial` object)

When the command did not run and someone must act, the result carries a
`denial` object: `verdict_class` (a stable name such as
`read_only_server`, `approval_denied`, `approval_timeout`,
`signer_unreachable`, `signer_permission`, `bad_signature`,
`missing_signature`, `read_jail_unavailable`), a one-line `summary`,
`required_action`, `retryable`, and `how_to` (ordered steps). Refusals
before the command reaches the server also come back as a tool error
whose text already carries the remediation. Surface it; do not
re-interpret it. The common cases:

- **Read-only server.** A write aimed at a server registered read-only
  (Tier 1, no signer pubkey on the host) is REFUSED before any signing
  or Telegram tap — the tool returns `server "<alias>" is registered
  read-only — writes are denied at the gate …`. Do NOT retry. Changing
  a server's tier is human-only: a person runs `/sshgate:setup` to add a
  signer (if none yet), then de-provisions the server by hand and re-adds
  it without `--read-only`. `sshgate revoke <alias>` (the human CLI) prints
  the exact steps; it changes nothing itself. `/sshgate:revoke` cannot run
  on a read-only host because its gate has no signer pubkey. No phone tap
  was spent.
- **Signer not in group (permission).** `signer socket … is present but
  not accessible (permission denied) — your shell/session is not yet in
  the sshgatesigner group`. This is NOT a dead daemon. The user must log
  out and back in AND relaunch Claude Code so the `sshgatesigner` group
  is active in the session; `newgrp` in a side terminal does NOT fix the
  already-running session. After relaunch, `/mcp` to confirm `sshgate`
  is live, then retry.
- **Signer unreachable.** Two shapes, already disambiguated in the
  message: `no signer configured (Tier-1 read-only)` → a human runs
  `/sshgate:setup`, then re-tiers each read-only server by hand as above;
  or `signer socket … is present but not accepting connections` → a real
  Tier-2 daemon problem, check `systemctl status sshgate-signer-telegram`
  and `journalctl -u sshgate-signer-telegram -n 50`.
- **Denied / timed out.** The user tapped Deny, or no tap landed in the
  approval window. Do NOT re-submit a denial; for a timeout, offer to
  re-run so a fresh prompt is sent.
- **Server not enrolled / name mismatch (v0.4, unreleased).**
  `server_not_enrolled` means the signer checks its server list and this
  server is not on it (nothing was signed): ask the user to run
  `sshgate servers enroll <alias>` in their own terminal and compare the
  host keys on the card with the server's console; never run
  `sshgate servers` yourself or try another alias (plain reads still work, unless the server wants a read lease).
  `server_name_mismatch` means this name belongs to another server or
  account on the signer's list (nothing was signed): stop and ask the user
  to compare `servers.json` with `/servers` in Telegram or the hosted
  Servers page; do not rename, add, enroll, or try other names.
- **Unknown alias.** Surface verbatim; suggest `/sshgate:status` or
  the `list_servers` tool to see what is registered.

## Recognizing gate exit codes

Some exit codes come from the gate itself, not the remote command. Call
them out instead of treating them as a generic command failure:

- **77 on a read — read jail unavailable.** The gate refused to run the
  read because it could not confirm or set up the host's kernel read jail.
  On an unsigned read the command did not run, with one exception: when the line
  says the read may have started, the jail failed after reporting itself ready,
  so the command may have run and its result is not trusted. On a signed route
  (`signed_write` or `signed_reveal`), stderr is not execution evidence, so an
  exit 77 with this line still counts as executed with `read_jail_unavailable`
  remediation and no retry advice. Keep that warning in what you tell the user;
  never report such a command as "nothing ran". stderr contains
  `gate: read jail unavailable`
  and the result's `denial.verdict_class` is `read_jail_unavailable`.
  This happens when the host's jail pin is damaged (or a 0.1.x
  `jail-floor` is left with no pin), when jail setup fails, or when the
  host has no usable jail and is pinned or the read must run confined.
  Do NOT retry and do NOT tell the user to add a signer: reads
  are refused the same way until the host is fixed. Ask a human to
  run `~/.sshgate-gate/gate doctor` on the host (from their own shell);
  it reports the jail state and the pin, and why reads are refused.
- **77 on a read — daemon read refused.** stderr contains
  `gate: daemon read refused: <check>; nothing ran`. A `systemctl`/`docker`
  read verb was refused before it ran because the host's client, its loader,
  a library search path or the daemon socket failed the gate's ownership
  checks (`<check>` says which: `binary`, `binary-elf`, `search-tag`,
  `interp` or `endpoint`). Do NOT retry; tell the user, so a human can fix
  the host (for example start the daemon, or fix the ownership of the file
  named).
- **77 on a write — gate denied the write.** No signer pubkey is
  configured on the remote (read-only / Tier 1), or the write arrived
  without a signature. Check `/sshgate:status`: a `read_only` server or a
  signer that is `not configured` means a human must add a signer (if none
  yet) and re-tier the server by hand, as above. Re-run the command after
  the re-add.
- **65 with denial `bad_signature` — signature rejected.** The signature was
  present but invalid or expired — usually clock skew between laptop and remote,
  or a stale approval.
  Retry once for a single `run` write (first executed step); if it persists,
  check the clocks on both ends. If those agree, the server may not accept the
  signer's current key: ask the user to run `sshgate keyset init`. (A pre-dispatch window expiry returns
  `expired_unexecuted` with `stop_do_not_retry`.)
  If stderr says `signature already used` or `signature predates a ledger
  reset` (denial `signature_already_used`), do NOT retry: the command may
  already have run. Check the host with a read and ask the user.
  If the denial is `signer_key_not_accepted` (stderr `unknown signing key id`) or
  `account_mismatch`, do NOT retry, a new approval changes nothing: pass on the
  denial's `how_to`. The user runs `sshgate keyset init`, or registers the
  server again under its own account name. Never run `sshgate keyset` yourself.
- **65 without a denial,** and no note in stderr that the gate refused the signature: the
  command's own exit status. It ran, so do NOT retry it; read its output.
- **70 — gate configuration error.** The gate could not read its signer
  pubkey file, or the file has an insecure mode. A human must fix the file
  on the host. On a write, `nonce ledger full` or `nonce ledger unavailable`
  means the gate could not record the signature as used, so nothing ran.

Any other exit code is the remote command's own exit status.

Do not run a follow-up command on your own. Stop after one
invocation.
