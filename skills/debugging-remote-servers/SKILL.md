---
name: debugging-remote-servers
description: This skill should be used when the user asks to debug, diagnose, or operate a remote server registered with SSHGate — phrases like "debug X on prod-db", "what's eating disk on staging", "restart nginx on the app server", "is my server reachable", "ssh into prod and check journalctl", "tail the logs on web-1", "fix the broken nginx config on staging", "copy the .env from prod to staging", or "remove web-1 from SSHGate". Teaches the right tool order (list_servers → run for diagnostics → run_batch for fixes), the cost shape (reads are free, writes need one Telegram tap each), the bulk-approval pattern that keeps a multi-step fix to one approval, and how to read denials, exit codes and the read jail.
---

# Debugging remote servers with SSHGate

SSHGate gives you SSH access to the user's registered servers. Read commands
run at once. Write commands need the user to tap an approval button in
Telegram, usually on their phone. Optimise for fast diagnosis, one approval
per fix, and no surprises.

Your tool surface is exactly thirteen tools:

| Tool | What it does | Approval | Reason |
|---|---|---|---|
| `sshgate.list_servers` | Registered aliases, with host, user, write tier (`read_only`), and stored `host_capability` (no network probe) | none | none |
| `sshgate.run` | One command. Plain reads run directly; writes, reveals, and `network:true` reads require a `reason` (writes/reveals/signed network reads need one tap; `network:true` without reveal on an allow-pinned host uses the pin-authorized envelope without signing; `async:true` submits writes via Linux `sshgate-executor`) | write/reveal/signed `network:true`: one tap; allow-pinned `network:true` (no reveal): envelope (no tap) | required for writes, reveals & `network:true` reads; none for plain reads |
| `sshgate.run_batch` | A list of commands; plain reads run directly (`network:true` is refused); all writes share one tap (`async:true` submits write batches via Linux `sshgate-executor`) | one tap for all writes | required if batch has any write; none for all-read batches |
| `sshgate.ping` | Is ONE server reachable right now (short `SSHGATE_OK` + `SSHGATE_JAIL` capability refresh) | none | none |
| `sshgate.status` | Signer health, optional executor health, plus reachability and refreshed `host_capability` of every server | none | none |
| `sshgate.request_grant` | Ask for a standing grant (tap-free write window) | its own tap | required |
| `sshgate.revoke_grant` | Drop a grant early | none | none |
| `sshgate.list_grants` | List live grants | none | none |
| `sshgate.update_gate` | Signed update of the gate binary on a server | its own tap | required |
| `sshgate.transfer` | Move a secret file between two servers, end-to-end encrypted | its own tap | required |
| `sshgate.revoke_server` | Remove SSHGate from a server and forget the alias | its own tap | required |
| `sshgate.await_approvals` | Collect status and stored execution results for 1..100 request IDs (0..55 s wait) | none (read-only) | none |
| `sshgate.list_pending_approvals` | List owned non-terminal approvals joined with executor state | none (read-only) | none |

Every approval-gated request requires an input `reason` (one line, 1–500 bytes,
shown to the approver marked as unverified; one reason covers the whole
request). Plain reads need none. Do not confuse input `reason` with the output
`reason` field (which names why a command counted as a write or why it was
denied). After an MCP restart, or when an async call's reply was lost, call
`sshgate.list_pending_approvals` before resubmitting; under a live standing
grant a resubmitted write runs again without a tap.

Most debugging uses the first three.

**You cannot add a server.** Provisioning is a human-only `sshgate` CLI step
(`sshgate pubkey`, paste the key on the host, then `sshgate add <alias>
<user@host>`). It is deliberately off your tool surface, so you can only reach
servers a human already registered. If the user wants a new server, give them
those steps; never try to onboard one yourself.

## Tool order

1. **`sshgate.list_servers`** first, every session. Confirm the alias the user
   named is registered and note its tier. If it is not registered, say so and
   stop.
2. **`sshgate.run`** for diagnostics. Reads run immediately, with no approval
   and no notification.
3. **`sshgate.run_batch`** for fixes. Put every write of one logical change in
   one batch so the user approves once, not N times.
4. **`sshgate.run`** again at the end, to verify the fix landed.

## Cost shape: reads are free, writes cost a tap

Every write sends the user a Telegram message with the command text and
Approve / Deny buttons. The user is probably away from the laptop, so each
prompt is an interruption.

- One `sshgate.run` with a write costs **one tap**.
- One `sshgate.run_batch` with N writes costs **one tap in total**.
- N separate `sshgate.run` writes cost **N taps**. Avoid this; batch related
  writes.

Reads cost nothing. Run as many as you need.

## Diagnostics: the free part

For "what's wrong with X", start with these (all reads):

- `df -h`: disk full?
- `free -h`: memory pressure?
- `top -bn1 | head -30`: what's hot?
- `uptime` and `who`: load, and who is logged in.
- `systemctl status <unit>`: is the service alive?
- `journalctl -u <unit> -n 50 --no-pager`: recent log lines.
- `ss -tlnp` or `ss -tnp state established`: open sockets.
- `ls -lah <path>` / `cat <file>`: inspect specific paths.

Send them one after another with `sshgate.run`. The user is not pinged.

**Never run a command that does not end on its own** (`tail -f`,
`journalctl -f`, `watch`, `top` without `-b -n1`). The gate puts no time limit
on a read, so the call just hangs. Always bound reads with `-n`, `--since` or
`| tail`.

**Output is capped.** `run` and `run_batch` cut each command's stdout and
stderr at 256 KiB by default and add a truncation marker. Prefer a narrower
read over a bigger cap. `max_output_bytes` overrides the cap for one call
(`0` means unlimited; use it rarely, since the whole output enters your
context). At most 64 MiB of a stream is ever kept, so a total near that in the
marker is a lower bound.

## Reads run in a kernel read jail

On hosts whose kernel supports it, the gate runs every read in a kernel jail.
The jail is what makes "reads can't change anything" true on the server
itself, not just in the classifier. What this means for you:

- **A read cannot write to the host.** The host filesystem is read-only, and
  `/tmp` and `/var/tmp` are visible but read-only. The only writable space is
  a private 64 MiB `/dev/shm` (`TMPDIR` points there), discarded when the read
  ends. Anything that has to change the box is a write: put it in a batch.
- **Network depends on the host and route.** Ordinary jailed reads have no
  network by default (not even `curl http://localhost:<port>/health`); they
  obtain network only through an allow pin (`net=allow`) or an approved
  `sshgate.run(..., network:true, reason:"...")` grant.
  - On a capable host pinned `net=allow`, `sshgate.run` with `network:true`
    (without `reveal`) uses the pin-authorized confined-network envelope
    without signing, still requiring a `reason`.
  - `reveal:true` combined with `network:true` ALWAYS stays signed and
    human-approved (never uses the unsigned envelope).
  - Signed network routes require supported local signing, are never covered
    by a standing grant, and never silently retry or fall back to an ordinary
    read when refused.
  - Permitted unconfined classifier-only fallback retains networking.
  - Jailed daemon reads (the fixed `systemctl`/`docker` list below) NEVER have
    network, even on a host pinned `net=allow` (only permitted unconfined
    fallback retains network). Explicit `network:true` requests for daemon
    reads or writes are refused; `run_batch` refuses `network:true`.
  - When a network tool fails for lack of network, the gate prints a note
    saying so: don't retry blindly — use `sshgate.run` with `network:true` and
    a clear `reason`, or ask the user.
- **No local daemons over Unix sockets.** A fixed set of `systemctl` and
  `docker` reads still works, because the gate runs them in a narrower jail
  that can reach their own daemon (never network, including under `net=allow`
  pins; from Landlock ABI 9 only that socket), but only in their plain
  form: one command, no pipe, no quotes.
  - `systemctl status | is-active | is-failed | list-units |
    list-unit-files | show | cat | get-default`, with display flags such as
    `--no-pager`, `-l`/`--full`, `-a`/`--all`, `--no-legend`, `--plain`,
    `-q`/`--quiet`; `--type=…` and `--state=…` (one value each) on
    `list-units`/`list-unit-files`, `-n`/`--lines` on `status`,
    `-p`/`--property` and `--value` on `show`.
  - `docker ps | inspect | logs | images | version`, `docker top <container>`
    and `docker stats --no-stream`; `--format` takes only `json` or `table`.

  So `systemctl list-units --state=failed` works on a jailed host, but
  `systemctl list-units | grep nginx`, `timedatectl` and
  `systemctl is-system-running` fail there with a "Failed to connect to bus"
  style error. Read the plain output yourself instead of piping it.
- **`systemctl is-enabled`: use the offline form.** It is not on that list
  (for a SysV-only service it runs a helper program), so on a jailed host plain
  `systemctl is-enabled <unit>` fails with "Failed to connect to bus". Use
  `systemctl --root=/ is-enabled <unit>` (with the `=`) or
  `SYSTEMD_OFFLINE=1 systemctl is-enabled <unit>`: both read the unit files,
  give the same answer, and work on every host. The gate never rewrites the
  command for you. `docker info` is likewise off the list; use
  `docker version` or `docker ps`.
- **77 with `gate: daemon read refused: <check>; nothing ran`.** The host's
  `systemctl`/`docker` client, its loader, a library search path or the daemon
  socket failed the gate's ownership checks (for example a missing
  `/run/docker.sock`, or a client another user could replace). Nothing ran. Do
  not retry; tell the user which check failed so a human can fix the host.
- **Root-only kernel reads can fail.** `dmesg` may print "Operation not
  permitted" because the jail drops capabilities. `journalctl -k` reads the
  same kernel messages.
- **Other processes' open files are hidden.** A jailed read cannot look into
  another process's file descriptors, so `lsof -i :80` finds nothing and the
  process column of `ss -tlnp` stays empty (`ss` also prints a harmless
  "Cannot open netlink socket" line). `ss -tln` still shows which ports listen; find the owner with `systemctl status <unit>` or `ps aux | grep <name>`.
- **Checking host capability vs command enforcement.** `sshgate.status` and
  `sshgate.ping` refresh each server's `host_capability` via `SSHGATE_JAIL`
  (carrying `enforcement`, `pinned`, `net`, `label`, `label_clause_unmet`, and
  `probed_at` — or `{enforcement:"unknown"}`). When a refresh fails, the prior
  stored observation and timestamp are kept unchanged (never restamped) and
  `capability_error` is shown separately. `sshgate.list_servers` shows stored
  observations only without probing.
  - **Label prefixes alone establish neither networking nor how a command
    ran**, and even a recent `host_capability` snapshot does not prove how a
    specific command executed.
  - Read results on `run` and `run_batch` therefore always report per-command
    `enforcement: "unknown"` alongside the stored `host_capability`;
    `await_approvals` step rows omit enforcement (`unknown`).
  - Write tier (`read_only`) is independent of read-jail capability. A human
    can run `~/.sshgate-gate/gate doctor` on the host for full mount/rehearsal
    diagnostics or to manage the pin.

If a command comes back with **exit 77 and stderr `gate: read jail unavailable`**
(in `run`, the denial class is `read_jail_unavailable`), on an unsigned read
nothing ran: the gate could not confirm or set up the jail (or the host is
pinned to require it and lacks it), and in that case it never falls back to
running the read unjailed. The one exception is a line saying the read may have
started: the jail failed after reporting itself ready, so the command may have
run and its result is not trusted. On a signed route (`signed_write` or
`signed_reveal`), stderr is not execution evidence, so exit 77 with this line
still counts as executed (`failed`, in `executed_ordinals`) with
`read_jail_unavailable` remediation and no retry advice. Pass that warning on
to the user; don't call it "nothing ran". Don't retry, because every read on
that host fails the same way until it is fixed. Tell the user to run
`~/.sshgate-gate/gate doctor` on the host. Ordinary writes are not blocked by a
broken read jail.

## Fixes: the batched part

Before calling `run_batch`, **show the user the planned writes** in a fenced
block, exactly the commands you will send:

```
Planned writes on prod-db (one Telegram approval covers all 4):

  1. cp /etc/nginx/sites-available/app.conf /etc/nginx/sites-available/app.conf.bak
  2. sed -i 's#/live/old-domain/#/live/new-domain/#' /etc/nginx/sites-available/app.conf
  3. nginx -t                                  # validate before reloading
  4. systemctl reload nginx

Approving the prompt on your phone runs them in order. Reply "go" to
proceed, or tell me what to change.
```

Wait for the user's go. Then call `sshgate.run_batch` with the same list and a
concise one-line `reason` (required whenever any step is a write; shown to the
approver marked as unverified).

`stop_on_error` defaults to **true** for a batch that contains any write: the
batch stops at the first **write** that exits non-zero, so a failed `nginx -t`
never reaches the reload. A read inside a write batch that exits non-zero
(an empty `grep`, a missing file) does not stop it unless you set
`stop_on_error: true` explicitly. An all-read batch defaults to continuing past
failures. A stopped batch can leave earlier steps applied (here, the edited
file), so say how to roll back (`cp …app.conf.bak …app.conf`).

Show the per-step output when it comes back, then run one more read
(`systemctl status nginx`, or `curl -sI http://localhost` with `network:true`
and a one-line `reason` on default `--net=deny` pinned hosts) to confirm the fix.

**Multi-line file content.** To write a file, send the content inline in the
command (a heredoc or `printf`), never as a reference to a file you assume is
already on the box. The command string must contain real newlines and an
unindented closing `EOF`:

```
cat > /etc/systemd/system/app.service <<'EOF'
[Unit]
After=network.target
[Service]
ExecStart=/srv/app/bin/app
EOF
```

**Secrets in a command.** The approver sees `⟦hidden N bytes⟧` in place of a
secret, so the signer refuses a command that could hide code there
(`request_unrenderable`). Ask the user to put the secret in a file on the server,
and load it. Don't write that file with a command: the card would show the secret.

```
read -r APP_TOKEN </etc/app/token; export APP_TOKEN; /srv/app/bin/migrate
read -r P </etc/app/pw; echo "DB_PASSWORD=$P" >>/srv/app/.env
```

Only a command of one program may hold a secret itself: in `NAME=value ./program`,
`--password=value` (no `/` in it, and not `--token=` or `--api-key=`), `docker --env NAME=value`, `curl -H "Name: value"`,
`curl -d '{"password":"value"}'`, `https://user:value@host`, or in a `.env` file of
only `NAME=value` lines that you write with `cat >.env <<EOF`, with nothing behind the last `EOF`. Any
other file with a secret in it (YAML, JSON, INI, code) is refused: write it without the secret, and
with `password: PLACEHOLDER`, and put it in with `read -r P </etc/app/pw; sed -i "s/PLACEHOLDER/$P/" config.yml`, or use `transfer`. Not `--password value`
(refused, or shown in clear), not `export`, and not behind `ssh` or `bash -c`: no other word may hold
a blank or a sign like `(`, `|` or `;`, but for `curl`, `psql` and `mysql`. `cd dir &&` may stand in front, and a pipe into
`cat`, `grep`, `gzip`, `head`, `jq`, `tail`, `tee`, `wc` or `zstd` behind. For more steps use
`run_batch`. Such a command has no `$`, no unquoted `*`, `?`, `[` or `{`, and no backslash but at
the end of a line. The value must look random: 10 or more letters and
digits (both), also `_-/+=`, but no `.`, `:` or `%`. The name must be one of a secret, like
`API_TOKEN` or `DB_PASSWORD`, not a bare `secret` or `key`. Quotes don't help: a
password with a `!`, `@` or `$` is refused, and so is a private key in a heredoc (use `transfer`).

The refusal says which bytes of which command it is about. If they are no secret, write them
another way: a blank in place of the `=` (`--secret name`), a header in lower case, or ask the user to
run the command.

## Standing grants: a tap-free write window

When you expect **many writes** on one server while the user can't tap each
one (an overnight maintenance run, a long unattended build), request a
standing grant instead:

- **`sshgate.request_grant(alias, scope, commands?, duration_hours, reason)`**
  only *asks* (`reason` is required). The user approves a distinct "STANDING GRANT" message. You can
  never grant yourself. Once approved, matching writes are signed without a
  tap until the grant expires.
- **`scope`:** prefer `commands`: only the exact strings you list (exact match,
  no patterns) are signed automatically; everything else still prompts. Use
  `scope=all` only on a throwaway or dedicated box, never a live server that
  holds anything that matters.
- **Bounds:** `duration_hours` is 1 to 24. The grant dies if the signer
  restarts. In v0.4 (unreleased) it also covers only the server entry and account
  it was approved for: after an edit of `servers.json` or a new `sshgate add`,
  writes ask for a tap again, although `list_grants` still shows the grant.
- **Never covered by a grant:** secret-reveal, `update_gate`, `transfer` and
  `revoke_server` always need their own tap.
- **`sshgate.revoke_grant(alias)`** drops the grant early. Always safe, no
  approval. Drop it as soon as the work is done.
- **`sshgate.list_grants(alias?)`** shows live grants. Read-only.

Always show the user the exact scope and command list before requesting.

**If `request_grant` errors or times out, the grant may still be live**: the
user approved but the reply didn't reach you. Call `sshgate.list_grants` before
asking again; a blind re-request prompts the user twice and risks a double
grant.

## Secret-reveal: seeing one value raw

Output is redacted by default. To see ONE secret value raw, call
`sshgate.run(alias, command, reveal=true, reason="…")`. It needs its own
approval and a non-empty `reason` (shown to the approver), works for a single
`run` only (never `run_batch`), and is never covered by a grant. The value
then sits in your context and the transcript, so use it rarely. To move a
secret between servers, use `transfer` instead.

## Moving a secret file: `transfer`

`sshgate.transfer(src_alias, src_path, dest_alias, dest_path, reason, mode?)` copies one
file from one registered server to another without the secret ever reaching
you (`reason` is required). The source gate encrypts it for the destination; the MCP relays only
ciphertext; the destination gate decrypts and writes it. You get back only
metadata (`xfer_id`, byte count) and `execution_status`.

- Paths are absolute. `mode` is optional and only `0600` is accepted today.
  The file is replaced atomically if it exists. The limit is 8 MiB.
- One "SECRET TRANSFER" approval covers both ends; a grant never covers it.
- Both servers must be signed-write (Tier-2) and registered for transfer, and
  it needs the local Telegram signer (the hosted signer refuses transfers).
- `the signer refused this transfer request (invalid_request)` means either a
  hosted signer is configured (no transfers) or one of the servers has no
  transfer key on the local signer yet. The user enrolls keys with
  `sshgate xfer-register <alias> --box-pub '<line>' --id-pub '<line>'` (or
  `sshgate xfer-rotate <alias>` on an already-provisioned host;
  `sshgate xfer-status` shows which servers hold transfer keys); then retry.
  In v0.4 (unreleased) each account of a machine needs its own key.
- **Outcome rules:** a refused send means nothing was transferred (`failed_not_started`).
  If `execution_status` is `indeterminate`, the write may have landed — do not
  re-run; ask a human to check the destination host (`sshgate.status`).

Prefer `transfer` to `cat`-with-reveal plus a write: it keeps the value out of
your context and the logs.

## Updating a server's gate: `update_gate`

When a gate change (a new redaction rule, a classifier fix) must reach an
already-registered server, call **`sshgate.update_gate(alias, reason)`**. You supply
only the alias and a one-line `reason`, never bytes or a hash. The MCP hashes the gate binary the
operator staged locally, and the user approves a distinct "GATE BINARY UPDATE"
message bound to that SHA-256. It refuses and writes nothing on a hash
mismatch, a wrong-architecture binary or a read-only server (never
retry exit 65: the gate refused the binary or the signature). It onboards no
new server and is never covered by a grant. The result carries `execution_status`:
if `indeterminate`, the update may have been applied — do not re-run; ask a human
to check the host (`sshgate.status`).

## Removing a server: `revoke_server`

Use **`sshgate.revoke_server(alias, reason)`** only when the user explicitly asks to
remove SSHGate from a server (`reason` is required). After one approval, the gate removes its
`authorized_keys` line (keeping a backup at
`~/.ssh/authorized_keys.sshgate-revoke-backup`) and its `~/.sshgate-gate/`
directory, and the alias is dropped from the registry. After that you can't
reach the server at all, and only a human can re-add it. A read-only (Tier-1)
server is refused before any tap; a human removes it by hand
(`sshgate revoke <alias>` prints the steps). The result carries
`execution_status`: if `indeterminate`, the revoke may have run — do not re-run,
and ask a human to check the host (`sshgate.status`) and the registry; a revoke
that failed partway may have left the server unreachable.

## Long-running tasks: launch detached, then poll

For anything that runs more than about a minute (dumps, restores, `rsync`,
builds, big installs), don't make a blocking `sshgate.run` call. It holds
your turn, and the job is killed if the SSH connection drops. Launch it
detached instead:

1. **Launch** (a write; under a matching grant it is signed without a tap):
   `nohup <cmd> >~/job.log 2>&1 & echo $!` returns the PID at once. To capture
   the exit code, launch `nohup sh -c '<cmd>; echo done:$? >~/job.done' >~/job.log 2>&1 &`.
2. **Poll with reads** (free): `tail -n 40 ~/job.log`,
   `ps -p <pid> -o pid=,stat=,etime=`, `cat ~/job.done`.
3. **Cancel:** `kill <pid>` (a write).

The detached job survives a dropped connection; its state lives in the log
file on the server.

## Read-only (Tier-1) servers

A server added with `sshgate add … --read-only` has the gate but no signer
key, so it runs reads and refuses every write. `list_servers`, `status` and
`ping` show `read_only: true` for such a server (the field is absent for a
signed-write server). A write to it is refused **before any Telegram prompt**
(denial class `read_only_server`), with an error like:

```
server "prod-db" is registered read-only — writes are denied at the gate (no signer pubkey was pushed).
```

Don't retry. If you meant the command as a read, simplify it and resend. If
it is a real write, the user has to change the tier, which is a human-only
step: set up a signer with `/sshgate:setup` if there is none, remove the
server by hand (`sshgate revoke <alias>` prints the exact steps and changes
nothing), then `sshgate add <alias> <user@host>` without `--read-only`. There
is no in-place tier switch, by design. Reads on the server keep working.

## Without the MCP tools: plain ssh

In v0.4 (unreleased) an agent that has only a shell and `ssh` can ask the
signer itself. **If you have the sshgate tools, use `run`,** also when a gate's
refusal names `sshgate sign` or `request_signature`.

1. **Check that ssh reaches the gate:** `ssh web-1` must answer `SSHGATE_OK`, and
   `ssh -G web-1 | grep '^identityfile'` must show SSHGate's key alone. If not,
   stop and tell the user, who sets it up
   (`docs/install-step-by-step.md`, "An agent with only ssh"). An ssh that goes
   past the gate runs a change with no approval.
2. **Read** with `ssh web-1 'df -h'`. If the gate wants a read lease:
   `ssh web-1 "$(sshgate lease web-1 'df -h')"`.
3. **Change** with
   `sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx' -- ssh web-1`.
   It waits for the user. If it is cut off, or ends with exit 75, go on with the
   `sshgate pickup <ticket> -- ssh web-1` that it printed. `sshgate cancel <ticket>`
   takes the request back. More is in `sshgate sign --help`.

A denial is final: don't ask again, also not in other words. After an exit 65 of the
gate don't ask again by yourself either, as each request costs the user a new card.
Keep tickets and signed lines out of files, chat and logs.

## Denials, timeouts and signer problems

When a command does not run, `run` and `run_batch` return a structured
`denial` object next to the error text:

- `verdict_class`: what happened (for example `approval_denied`).
- `summary`: one line in plain words.
- `required_action`: `retry`, `stop_do_not_retry`, `escalate_to_human`,
  `rephrase_as_read` or `provide_reason`.
- `retryable`: true only for `approval_timeout` and `bad_signature`.
- `how_to`: the concrete next steps.

**Read `required_action` first and follow `how_to`.** The common cases:

| `verdict_class` | Meaning | What to do |
|---|---|---|
| `approval_denied` | The user tapped Deny | Don't resubmit. Ask why and propose an alternative. |
| `approval_timeout` | No tap within the approval window | Resubmit the same call **once**. If it times out again, ask the user when they can approve. |
| `approval_pending` | Sync wait budget ended while the approval is still pending (or busy) | Don't blindly resubmit; check `sshgate.status` and the approval thread with the user. |
| `verdict_unknown` | Approval outcome could not be confirmed (v2 reconcile lost or v1 `run(network:true)` / reveal+network undelivered) | Don't auto-retry. Check `sshgate.status` and ask the user what they tapped. |
| `expired_unexecuted` | Step's signature window closed before dispatch | Don't re-run blindly (`stop_do_not_retry`); check `executed_ordinals` first so earlier writes aren't duplicated. |
| `execution_indeterminate` | Action may have run (`indeterminate`) | Don't re-run. Ask a human to check the host (`sshgate.status`, and for revoke the registry). |
| `bad_signature` | Exit 65 with the gate's own refusal as the only output (`gate: signature …`): expired or invalid (clock skew, stale approval). Any other exit 65 comes without a denial: it is the command's own exit status, so the command ran; don't retry it | Retry once **only** if it was the first executed step of a `run`/`run_batch` write; never re-run earlier writes in a batch, and never retry `update_gate` exit 65. After `sshgate sign` don't retry: ask the user. If it comes back, check the clocks; the server may also not accept the signer's current key: ask the user to run `sshgate keyset init` (v0.4, unreleased). |
| `signature_already_used` | Exit 65: the gate had already seen this signature, or its record of used signatures was reset after signing (v0.4, unreleased) | Don't retry: the command may already have run. Check the host with a read and ask the user. |
| `signer_key_not_accepted` | Exit 65: the server does not accept the signer's current key, usually after the signing key was replaced (v0.4, unreleased) | Don't retry. Ask the user to run `sshgate keyset init`; never run `sshgate keyset` yourself. |
| `account_mismatch` | The server calls the login account by another name than SSHGate has registered, or doesn't name it. Found before the tap (nothing was submitted), or by the gate (exit 65) (v0.4, unreleased) | Don't retry. Give the user the remedy in the denial. It is usually: remove the alias from `servers.json` and run `sshgate add` with the server's own name for the account (`id -un` shows it). |
| `gate_update_required` | The server's gate is older than v0.4. Nothing was submitted and nothing ran (v0.4, unreleased) | Ask the user to approve `sshgate.update_gate(alias, reason)`, then retry. If the denial comes back after that update, the staged gate is an old one: tell the user. |
| `server_not_enrolled` | The signer checks its server list and a server in this request is not on it; nothing was signed (v0.4, unreleased) | Don't retry or try another alias. Ask the user to run `sshgate servers enroll <alias>` in their terminal and compare the host keys on the card with the server's console; never run `sshgate servers` yourself. Plain reads still work, unless the server wants a read lease. Resend only after they say it is done. |
| `server_name_mismatch` | On the signer's list this name belongs to another server or account; nothing was signed (v0.4, unreleased) | Stop and tell the user: `servers.json` may be stale, the server may be reinstalled, or this may be an attack. Ask them to compare `servers.json` with `/servers` in Telegram or the hosted Servers page. Do not rename, add, enroll, or try other names. |
| `read_lease_unavailable` | The server wants a lease from the signer for each read, and this read had none that counts. It did not run, nor did the rest of its batch (v0.4, unreleased) | If the diagnostic starts with `gate:`, run the read once more. Otherwise tell the user what it says. Never touch the server's lease yourself. |
| `missing_signature` | Exit 77 on a write: the host has no signer key, or the signature was missing | Don't retry. Check `sshgate.status`; a human fixes the tier. |
| `read_only_server` | Write to a Tier-1 server | See the read-only section above. |
| `read_jail_unavailable` | Exit 77: the jail could not be set up (on a signed route, stderr is unverified and the step still counts as executed) | Don't retry. A human runs `~/.sshgate-gate/gate doctor`. |
| `no_signer_configured` | No signer installed yet | The user runs `/sshgate:setup`. |
| `signer_permission` | The signer runs, but this session isn't in the `sshgatesigner` group yet (normal right after the first setup) | Stop. The user logs out and back in, restarts Claude Code fully and runs `/mcp`. The daemon is not dead. |
| `signer_unreachable` | The signer socket exists but doesn't answer | Stop. The user checks `systemctl status sshgate-signer-telegram` and `journalctl -u sshgate-signer-telegram -n 50`. |
| `signer_incompatible` | The signer does not serve this request: a hosted signer takes no reveals, transfers or standing grants, a local one no transfer without registered transfer keys, and an older one no v0.4 request. Or it answered in an incompatible format | Don't retry. Follow the denial: its `summary` and `how_to` name the cause for this kind of request. |
| `reason_required` | Approval-gated call missing a valid one-line `reason` (1–500 bytes) | Resend with a clear one-line `reason`. |
| `reveal_needs_reason` | `reveal=true` without a reason | Resend with a real reason. |
| `network_needs_reason` | `network=true` without a valid one-line `reason` | Resend `run` with `network=true` and a one-line `reason`. |
| `network_not_permitted` | Host policy does not permit this network read | Escalate: a human pins `--net=allow` via `gate doctor` or provisions Tier-2 for signed network reads. |
| `network_unsupported_signer` | Signer does not support signed network reads (older signer or hosted signer) | Escalate: upgrade the local Telegram signer (hosted signer refuses network grants). |
| `network_unsupported_gate` | Remote gate binary does not support this network read | Escalate: a human upgrades the remote gate (`update_gate`). |
| `network_grant_read_only` | `network=true` aimed at a write or `systemctl`/`docker` daemon-read verb | Rephrase as a plain read without `systemctl`/`docker`; network cannot authorize a write. |
| `network_requires_confinement` | Network read requires a working kernel read jail | Escalate: a human runs `~/.sshgate-gate/gate doctor` and restores confinement. |
| `request_too_large` | Too many steps or command/request bytes exceed approval display limits | Split the work into smaller requests and submit one at a time. |
| `request_unrenderable` | The display hides secrets, and in this command it would hide something that could run or can't be shown safely | Load the secret from a file on the server (see "Secrets in a command"), use `transfer` for key material, and resubmit. |
| `approval_canceled` | A person canceled or revoked the request before it ran, or changed the signer's server list (v0.4, unreleased) | Don't resubmit; ask the user. |
| `stale_target` | Registry entry changed or became unreadable after the request was built | Check `sshgate.list_servers` (and `executed_ordinals`); confirm with a human before submitting a fresh request. |
| `executor_unavailable` | Local `sshgate-executor` unavailable, untrusted, unsupported OS, or full | Run synchronously (omit `async`), collect finished jobs via `await_approvals` if full, or ask a human to check `sshgate.status` / `scripts/install-executor.sh`. |

An SSH error `host key mismatch (possible MITM)` has no class: the server shows
another host key than before. Stop and give the user the whole message. Checking
the new key and removing the old line from `known_hosts` is theirs alone; never
do either yourself.

In `run_batch`, a denied or timed-out approval returns `denied: true`, no
results and the `denial` object; nothing ran. A gate refusal of one write
inside a batch that otherwise ran shows up in that command's stderr and the
batch-level `denial`. A read refused by the jail inside a batch shows as exit
77 with `gate: read jail unavailable` in its stderr and sets the batch-level
`denial` (carrying `denial.diagnostic` so `"may have started"` survives output
caps) when no earlier refusal is already recorded. If an all-read batch aborts
partway on an SSH transport error, earlier rows keep their results, the failing
row carries `error` and `exit_code: -1`, trailing rows are marked `skipped:
true`, and any earlier recognized refusal is preserved in the batch-level
`denial`.

## What counts as a read

The MCP and the gate classify every command with the same classifier. It
**fails closed**: a command is a read only when every part of it is a
recognised read. Anything it can't confirm is a write and needs a tap. The
classifier only decides the route; on a signed-write server the gate's
signature check is what actually blocks unapproved writes, and on a jailed
host the jail blocks reads from writing.

- **Chains of reads are reads.** `df -h && free -h`, `df -h; free -h`,
  `ps aux | grep nginx` and `cat /x 2>/dev/null || echo missing` are reads.
  One write or unrecognised segment makes the whole command a write:
  `df -h && nginx -t` is a write. One simple command per call is still the
  safest habit.
- **`sh -c`, `bash -c`, `xargs`, `sudo`** are always writes.
- **Redirects into a file** (`>`, `>>`) are writes, even into `/dev/shm`.
  Redirects to `/dev/null` and `2>&1` are fine.
- **`$(...)`, backticks, `<(...)`, `>(...)`** are always writes.
- **An unquoted newline separates commands**, like `;`: `ls` newline `rm -rf x`
  is a write.
- **Tool forms that change state** are writes: `tee`; `sed -i` in any spelling
  (`-ni`, `-Ei`, `-i.bak`); `find -delete` / `-exec` / `-fprint`; `awk` with
  `system()`; `curl -X POST` or `curl -o <file>`; `journalctl --rotate` /
  `--vacuum-*`; `docker exec`; `kill`; `apt update`.
- **Not on the read list, so writes:** `nginx -t`, `sshd -t`, `ufw status`,
  `nft list ruleset`, `iptables -L`, `blkid`, `findmnt`, `dpkg -l`,
  `apt-cache policy`, `openssl x509 …`, and most `--version` flags on tools
  outside the read list (`nginx -v`, `psql --version`, `git --version`,
  `docker --version`, `systemctl --version`). `systemctl --failed` is also a
  write; use `systemctl list-units --state=failed`.
- **Some env prefixes** (`PAGER=`, `LD_PRELOAD=`, `HOME=`, `PATH=` …) make a
  command a write. Plain prefixes such as `LANG=C` are fine.

When a read comes back classified as a write, the error says which segment
and why. **Simplify it** (drop the redirect, split the chain, use a common
tool) instead of resending it unchanged or wrapping it. If a check really
needs an unrecognised tool, fold it into the write batch it belongs to.

## Concrete example: the bulk-approval pattern

User: "The nginx config on prod-db is wrong; ssl_certificate points at the
old path. Fix it."

1. `sshgate.list_servers` → `prod-db` is registered and not read-only.
2. `sshgate.run prod-db "cat /etc/nginx/sites-available/app.conf"` → the
   `ssl_certificate` line points at `/etc/letsencrypt/live/old-domain/`.
3. `sshgate.run prod-db "ls -la /etc/letsencrypt/live/"` → the new directory
   is `new-domain`.
4. Show the plan (the four writes from **Fixes** above) and wait for "go".
5. `sshgate.run_batch` with those four commands and a one-line `reason`: one
   tap covers all four. Each command is still signed separately and audited.
6. `sshgate.run prod-db "systemctl status nginx"` → confirm the reload
   worked and the log shows no errors.

That's the pattern: one read pass, one proposal, one approval, one verify
pass.
