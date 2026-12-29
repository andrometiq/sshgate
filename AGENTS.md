# AGENTS.md — SSHGate

Tool-agnostic rules for any agent working in this repo (Claude Code, Codex and others).
SSHGate is itself a Claude Code plugin and MCP server, so this file covers both using its
tools and developing it.

## What this is

SSHGate lets an agent SSH into Linux servers. Reads run freely. Writes need one
Telegram-button approval from the operator.

A small Go binary (`gate`) sits between OpenSSH and shell exec on each remote server. A local
daemon (`sshgate-signer-telegram`, running as the separate `sshgatesigner` Unix user) holds
the master Ed25519 signing key and asks the operator to approve writes via Telegram. The MCP
server (`sshgate-mcp`) exposes the agent tools below. Provisioning a server is a human-only
`sshgate` CLI, kept off the agent surface so the agent can't expand its own reach.

## Agent tool surface (exactly thirteen tools)

- `run(alias, command, reason?, reveal?, network?, max_output_bytes?, async?)`: one command on a
  registered server. Plain reads run freely with no `reason` (and ignore `async`). Writes, reveals
  and `network:true` reads require `reason` (one line, 1–500 bytes, shown to the approver marked
  as unverified). Set `async:true` on a write to submit through the Linux `sshgate-executor`
  service and return a `request_id` immediately (collect results with `await_approvals`);
  `async:true` with `reveal:true` or `network:true` is refused.
- `run_batch(alias, commands[], reason?, stop_on_error?, max_output_bytes?, async?)`: several
  commands; writes bulk-approve in one Telegram tap. `reason` is required when the batch contains
  any write (one reason covers the whole batch); all-read batches need none and ignore `async`.
  Set `async:true` on a write batch to submit through `sshgate-executor` and return immediately.
- `list_servers()`: registered aliases, each with its `read_only` tier.
- `status()`: signer health and reachability of every server, each with its `read_only` tier.
- `ping(alias)`: READ-class reachability probe of one server. No approval, no signer, no tap;
  cheaper than `status`, which fans out across every server.
- `revoke_server(alias, reason)`: uninstall the gate from a server (needs Telegram approval and
  `reason`).
- `request_grant(alias, scope, commands?, duration_hours, reason, instructions?)`: ask for a
  standing grant so matching writes auto-sign for a window (≤ 24h). A human approves it
  separately; the agent can only request one, and `reason` is required. Since v0.4, give
  `instructions` with every grant (see "Instructions of a grant").
- `revoke_grant(alias)`: drop a server's standing grant (de-escalation, always safe, no approval).
- `list_grants(alias?)`: the signer's live standing grants (read-only, no approval).
- `update_gate(alias, reason)`: signed, in-place update of the gate binary on a registered server
  (requires `reason`). The agent supplies only the alias and a one-line `reason`, never bytes or a
  hash. The MCP hashes
  the operator's locally staged gate binary and the operator approves a distinct "GATE BINARY
  UPDATE" banner bound to that SHA-256. Fail-closed: a hash mismatch, wrong-arch binary or
  Tier-1 host refuses and writes nothing. It is audited, onboards no new server, and a grant
  never auto-signs it.
- `transfer(src_alias, src_path, dest_alias, dest_path, reason, mode?)`: move a secret file
  between two registered servers, end-to-end encrypted through the gate (default mode `0600`;
  requires `reason`). The agent gives only aliases and absolute paths, never keys, fingerprints
  or an id. The MCP relays only ciphertext, so the plaintext never reaches the agent or any log;
  you get metadata only (xfer id, byte count). One "SECRET TRANSFER" approval covers both legs;
  a grant never auto-signs it; Tier-1 servers are refused before any tap. Both endpoints must be
  registered for transfer, and it needs the local (Tier-2) Telegram signer: the hosted (Tier-3)
  signer fails closed.
- `await_approvals(request_ids[], timeout_seconds?)`: inspect or wait (0..55 s) for 1..100
  request IDs and collect stored execution results. Read-only: never signs, claims, or executes.
  Terminal results are idempotently repeatable.
- `list_pending_approvals()`: list owned, non-terminal approval requests (sync and async) joined
  with `sshgate-executor` job state, oldest-first. Read-only; never returns signatures or raw
  secrets.

## Operating a server

- Setup walkthrough: `commands/setup.md`. Entry points: `/sshgate:setup` (one-time install),
  `/sshgate:status` (health), `/sshgate:revoke <alias>` (clean removal).
- For "debug X on server Y", read `skills/debugging-remote-servers/SKILL.md` first. The loop:
  1. `list_servers` to confirm the alias is registered.
  2. Diagnose with `run` and read commands (`df -h`, `top -bn1`, `journalctl`); no approval.
  3. Queue fixes into `run_batch` so the user approves them in ONE tap. ALWAYS show the user
     the planned writes before calling it.
  4. After fixes, re-run a read health check.
- **Input `reason`:** every call that needs approval (`run` write, reveal or `network:true` read,
  `run_batch` with any write, `revoke_server`, `update_gate`, `request_grant`, `transfer`) requires
  a one-line `reason` (1–500 bytes, no newlines or control characters; one reason covers the whole
  request).
  The approver sees it marked as unverified, so state plainly what you are doing and why. Plain
  reads need no `reason`. Do not confuse input `reason` with the output `reason` field (which
  explains why a command counted as a write or why it was denied).
- A Telegram denial is final. Never re-submit a denied write; ask why and propose alternatives.
- A `materialization_error` with reason `revoked` (denial `approval_canceled`) means a human
  revoked the approval request or changed the signer's server list before it ran (nothing ran);
  do not resubmit — ask the user.
- Never log MCP tool args that contain user-supplied secrets to stdout.
- **Secrets in a command:** the approver sees them hidden, so the signer refuses a command that
  could hide code there (`request_unrenderable`). Ask the user to put the secret in a file on the
  server, and load it: `read -r APP_TOKEN </path/file; export APP_TOKEN; …`. Don't write that file
  with a command: the card would show the secret. Only a command of one program may hold one:
  `API_TOKEN=value ./program`, `--password=value` (no `/` in it, and not `--token=`), `docker --env API_TOKEN=value`, `curl -H "X-Api-Token: value"`, `https://user:value@host`,
  or `cat >.env <<EOF` with only `NAME=value` lines and nothing behind it. `cd dir &&` may stand in front, and a pipe into
  `cat`, `grep`, `gzip`, `head`, `jq`, `tail`, `tee`, `wc` or `zstd` behind. It has no `$` or
  backslash, no other word with a blank or a sign like `(`, `|` or `;` (but for `curl`, `psql`, `mysql`), and the value looks random: 10 or more letters and digits (both), also `_-/+=`, but no `.`, `:` or `%`. If the refused bytes are no
  secret, try a blank in place of the `=`: `--secret name`.
- **Admin and transfer `execution_status`:** `revoke_server`, `update_gate` and `transfer`
  results carry `execution_status`.
  - `indeterminate` means **may have run**: do not re-run; ask a human to check the host
    (`sshgate.status`, and for revoke the registry).
  - A refused `transfer` send means nothing was transferred.
  - A `revoke_server` that failed partway may have left the server unreachable.
- **Phantom-live grant.** If `request_grant` errors or times out, the grant may still be live.
  Call `list_grants` before re-requesting: a re-request prompts the human twice and risks a
  double grant.
- **Instructions of a grant (since v0.4).** One line, at most 1,000 bytes, that says what
  you may do under the grant and where it ends:
  `Only restart or reload nginx and read its logs. Don't touch other services or files.` Take the
  user's own words if there are any, and show them the text first. An AI at the signer checks each
  request against it before it is signed; keep to it yourself (`list_grants` shows it). No secret
  in it or in the listed commands (`request_secret`: put it in a file on the server). If the
  answer is `ai_check_unavailable`, the signer has no AI provider: ask the user, and don't ask for
  the grant without instructions on your own.
- **After a stop of the AI check:**
  `The AI check of your standing grant did not clear this request (…)` means that nothing ran and
  a person has been asked. Keep waiting on the same request. Don't resend, reword or split it, and
  don't try another way to the same end. If the call ends without a decision, ask the user before
  you ask again. If the user says that the stop was wrong, ask for a new grant with better
  instructions; it replaces the old one. After five stops the grant has ended.
- **Uncertain approval / verdict undelivered:**
  - On the v2 approval path (all six approval-gated tools), a lost submit or answer reconciles
    by `Get` against the signer rather than re-submitting blindly. If a call ends
    `approval_pending`, `verdict_unknown` or `execution_indeterminate`, do NOT auto-retry: check
    `status` and the approval thread, and confirm with a human before acting.
  - After an MCP restart, or when an async call's reply was lost, call `list_pending_approvals`
    before resubmitting; under a live standing grant a resubmitted write runs again without a tap.
  - Legacy v1 "Verdict undelivered" (`the signer decided but the response did not arrive; a human
    may have DENIED this`) now applies only to `run(network:true)` and reveal+network: do NOT
    auto-retry; check `status` and the Telegram thread first.

## Provisioning is human-only

There is deliberately no `add_server` tool. Provisioning is the control plane: it defines which
machines the agent can reach. Running commands is the data plane. A human onboards a server with
the `sshgate` CLI (installed to `~/go/bin/sshgate` by `make install-local`):

1. `sshgate pubkey`: print SSHGate's dedicated public-key line.
2. Paste that line into the target's `~/.ssh/authorized_keys` by hand, over existing admin access.
3. `sshgate add <alias> <user@host>[:port] [--read-only] [--net=deny|allow] [--accept-classifier-only]`:
   acquires exclusive remote provisioning ownership (`~/.sshgate-provision.lock`), stages the gate,
   proves the provisioning busy guard, runs `gate doctor --pin --net=<deny|allow> --json` BEFORE
   rewriting `~/.ssh/authorized_keys` into the locked `command="~/.sshgate-gate/gate"` forced
   command, verifies the forced session (`SSHGATE_OK` + `SSHGATE_JAIL`), and registers the alias
   in `~/.config/sshgate/servers.json` with its observed `host_capability`. Fresh installs default
   to `--net=deny`; genuine unpinned Absent hosts refuse unless `--accept-classifier-only` is
   explicitly passed. Already-gated recovery is nonmutating and works without unused local install
   materials. If an attempt hits an active lock (exit 75) or uncertain remote outcome, do NOT retry
   automatically — inspect `~/.sshgate-provision.lock/owner.json` on the host.

Transfer keys are enrolled the same way: `sshgate xfer-register <alias> --box-pub '<line>' --id-pub '<line>'`
(`xfer-rotate <alias>` to re-key an existing host, `xfer-status` for tier, on-host keys and fingerprint). Since v0.4
the signer keeps them per host key and account, both commands ask its list before anything changes, and an
unlisted server gets an enrollment card with the new keys on it. If asked to add a server or enrol
a transfer key, don't try; give the user these CLI steps. If `sshgate add` fails on their side,
have them check the host's `/var/log/auth.log` and that the key line was pasted first.

Replacing the signer's signing key is human-only too (since v0.4): `--rotate-key` on the
signer's machine and `sshgate keyset init | switch | prune`. Never run either yourself, also not
from a shell. Ask the user, and point them to `docs/install-step-by-step.md`, "Replace the signing key".

The hosted signer's machine keys are human-only as well (since v0.4): never run `--add-client`
(also not with `--for-agent`) or `--rotate-client` on `sshgate-signer-server`, as whoever sees the printed key is that machine.
Point the user to `src/signer-server/README.md`, "One key per machine".

Enrolling servers on the signer's list is human-only too (since v0.4): `sshgate servers enroll`
and `sshgate servers check`. So is turning the read lease of a server on or off (`docs/read-lease.md`).
Never run `sshgate servers` yourself, also not from a shell. Removing a
server from the list happens only via `/servers` in Telegram or the hosted Servers page.

The read lease (since v0.4): a server that has it on answers a read only with a 15-minute pass
from the signer. The MCP tools get it by themselves. For plain ssh you may run `sshgate lease <server>
'<command>'`, which prints the line to send. Turning it on or off is human-only: never run `sshgate
servers lease`, and never touch `~/.sshgate-gate/lease.pub`, also not in a write that a person approves.

## Plain ssh, without these tools (since v0.4)

- **If you have the MCP tools, use `run`,** also when a gate's refusal names `sshgate sign` or
  `request_signature`.
- **With only a shell and ssh,** the user first sets up ssh for each server
  (`docs/install-step-by-step.md`, "An agent with only ssh"). Then check it: `ssh web-1` must answer
  `SSHGATE_OK`, and `ssh -G web-1 | grep '^identityfile'` must show SSHGate's key alone. If not, stop and
  tell the user: ssh may go past the gate, where a change runs with no approval. Never give ssh another
  key, user or address yourself.
- **A change:** `sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx' -- ssh web-1`. It
  waits for the user, then sends the signed command. If it is cut off, or ends with exit 75 (still
  waiting), go on with the `sshgate pickup <ticket> -- ssh web-1` that it printed; don't ask anew.
  `sshgate cancel <ticket>` takes the request back.
- **With the signer's own tools** (`request_signature`, `pick_up_signature`, `cancel_request`), send the
  line as `ssh web-1 '<line>'`, unchanged, once, and within a minute.
- A denial is final: don't ask again, also not in other words. Keep tickets and signed lines out of files,
  chat and logs.
- **After an exit 65 of the gate (`gate: signature …`) don't ask again by yourself,** as each request costs
  the user a new card. After `signature already used` the command may have run: look first, with a read.

## Tiers and write denials

- **Read-only (Tier-1):** gate deployed, no signer pubkey (`gate.pub` absent), every write
  denied. **Signed-write (Tier-2):** a Telegram signer approves writes (`gate.pub` present).
  `list_servers`, `status` and `ping` report the tier as `read_only` (`true` = Tier-1).
- A write to a read-only server is **refused locally before any tap** (`server "<alias>" is
  registered read-only …`). Don't retry; the agent cannot change a tier. A human de-provisions
  by hand and re-adds: on the host, replace SSHGate's forced `command="..."` line in
  `~/.ssh/authorized_keys` with `sshgate pubkey`'s plain line and remove `~/.sshgate-gate`, drop
  the alias from `servers.json`, then re-run `sshgate add` at the new tier (`/sshgate:setup` first
  if no signer exists). `sshgate revoke <alias>` prints the exact commands and changes nothing. A
  Tier-1 host
  has no working signed revoke, so `/sshgate:revoke` and `revoke_server` refuse it before any
  tap. An in-place tier flip was rejected for security (see #17 in `docs/ROADMAP.md`).
- Gate deny exit codes come back annotated. **77** = missing signature, or the host has no
  signer pubkey (Tier-1): check `status`; with no signer, the user runs `/sshgate:setup` and
  re-tiers as above (a bare re-add of a registered alias is refused). **65** with denial
  `bad_signature` = bad or expired signature (usually clock skew or a stale approval); any other
  65 may be the command's own exit status, so it may have run: don't retry it. With that denial
  (not after `sshgate sign`), retry once **only** if it was the first executed step of a `run`/`run_batch` write — never re-run a batch after earlier writes already
  executed (check `executed_ordinals`; a pre-dispatch window expiry returns `expired_unexecuted`
  with `stop_do_not_retry` and lists executed ordinals). For `update_gate`, never retry exit 65:
  the gate refused the binary or the signature.
- **Denials added in v0.4.** `signature_already_used` (exit 65, stderr `signature
  already used` or `signature predates a ledger reset`): what was signed **may already have run**;
  do not retry, check the host with a read and ask the user. `gate_update_required`: the server's
  gate is older than v0.4; nothing was submitted and nothing ran. Ask the user to approve
  `update_gate`, then retry. `account_mismatch`: the server calls the login account by another
  name than the registry, or doesn't name it. Before the tap, nothing was submitted; from the gate it
  is an exit 65. `signer_key_not_accepted` (exit 65, stderr `unknown signing key id`): the server
  does not accept the signer's current key. Don't retry either one. Give the user the remedy in the
  denial: register the server again under its own account name, or run `sshgate keyset init`.
  `server_not_enrolled`: the server is not on the signer's list (nothing signed); ask the user to
  run `sshgate servers enroll <alias>` and compare host keys with its console (don't try another
  alias; plain reads still work, unless the server wants a read lease). `server_name_mismatch`: this name belongs to another listed server
  or account (nothing signed); stop and ask the user to compare `servers.json` with `/servers` or
  the hosted Servers page (don't rename, add, enroll, or try other names). On async `invalid_request`
  refusals, `await_approvals` hints to ask the user to run `sshgate servers check`.
  `read_lease_unavailable` (nothing ran; in a batch, nothing after it either): the server wants a lease
  for each read, and the signer gave none or the gate refused it. If the diagnostic starts with
  `gate:`, run the read once more. Otherwise tell the user what it says (signer down, reads stopped,
  machine revoked). Do not try to get around it, and do not turn the lease off. Exit 77 with
  `read stopped: its lease ended` is a read that was still running when its lease ended, after 15 minutes at most: run long
  jobs as an approved write into a file and read that.
- **A repeated plain exit 65** has a second cause in v0.4: the server may not accept the signer's
  current key. `update_gate`, `revoke_server` and signed network reads then say only `signature
  verification failed`. Don't try a third time; ask the user to run `sshgate keyset init`.
- **Read jail, host capability, and networking.** On hosts with unprivileged user namespaces and
  Landlock, reads run in a kernel jail: they cannot change host files, reach Unix-socket daemons
  (a few fixed `systemctl`/`docker` read verbs reach their own daemon, in a narrower jail that
  NEVER has network — including under `net=allow` pins; only from Landlock ABI 9 can the kernel
  hold them to that one socket) or touch other processes. They see the host's `/tmp` and
  `/var/tmp` read-only; their only writable space is a private `/dev/shm` (`TMPDIR` points there),
  so a tool that insists on writing to `/tmp` fails.
  - Ordinary jailed reads have no network by default; they get network via an allow pin
    (`net=allow`) or an approved `run(network:true, reason:"...")` grant (`network:true` without
    `reveal` on a capable allow-pinned host uses the pin-authorized confined-network envelope
    without signing; `reveal` + `network` stays signed and approved; signed network routes require
    supported local signing, never auto-sign under standing grants, and never silently retry or
    fall back to an ordinary read). Permitted unconfined classifier-only fallback retains network.
    Explicit `network:true` requests for daemon reads or writes are refused, and `run_batch`
    refuses `network:true`.
  - `status` and `ping` refresh `host_capability` via `SSHGATE_JAIL` and preserve any prior stored
    observation and timestamp unchanged on `capability_error`; `list_servers` reports stored
    observations only. Write tier (`read_only`) is independent of read-jail capability. Label
    prefixes alone establish neither networking nor how a command ran, and even a recent host
    capability snapshot does not prove command enforcement (`run`/`run_batch` read results always
    report per-command `enforcement: "unknown"`, and `await_approvals` rows omit enforcement).
  - `systemctl is-enabled` is not on the daemon list: spell it
    `systemctl --root=/ is-enabled <unit>` (or with `SYSTEMD_OFFLINE=1`), which works in the jail.
    A 77 with `daemon read refused` means the host's client or daemon socket failed the gate's
    ownership checks: don't retry. A read denied with 77 and `read jail unavailable` means the pin
    is damaged, or the host's jail could not be set up (or is missing on a pinned host, or for a
    read that must run confined). On an unsigned read nothing ran, with one exception: if that line
    (also preserved in `denial.diagnostic`) says the read may have started (the jail failed after
    reporting itself ready), the command may have run and its result is not trusted, so pass that
    warning on to the user as it is. On a signed route (`signed_write` or `signed_reveal`), stderr
    is never execution evidence: an exit 77 with `read jail unavailable` still counts as executed
    (`failed`, in `executed_ordinals`) with `read_jail_unavailable` remediation and no retry advice.
    Either way, don't retry; a human runs `~/.sshgate-gate/gate doctor` on the host, and pins it with
    `gate doctor --pin --net=deny` (or `--net=allow`). Details: `docs/THREAT-MODEL.md`.
- `transfer` failing with `the signer refused this transfer request (invalid_request)`: on a local
  signer that endpoint has no transfer key yet (hosted signers serve no transfers). The user runs
  `sshgate xfer-register <alias> --box-pub '<line>' --id-pub '<line>'` (or `sshgate xfer-rotate <alias>`
  on an existing host; `sshgate xfer-status` checks), then you retry. (In v0.4, an unlisted or
  misnamed endpoint returns `server_not_enrolled` or `server_name_mismatch` instead; enroll it first.
  Each account of a machine has its own transfer key, so another account's key doesn't count.)

## Signer problems: when to stop

- After the first `/sshgate:setup` the operator must log out and in (for `sshgatesigner` group
  membership), fully restart Claude Code, and run `/mcp` to confirm `sshgate` is live. A
  `signer socket … permission denied` error means this was skipped; it is NOT a dead daemon.
  STOP and tell the user.
- `status` shows the signer socket UNREACHABLE with `configured:true`: STOP and suggest
  `systemctl status sshgate-signer-telegram` and `journalctl -u sshgate-signer-telegram -n 50`.
- `configured:false` / "not configured" is the NORMAL Tier-1 state, not a fault. Writes wait
  until `/sshgate:setup` adds a signer.

## What to build next

- Read `docs/BUILD-PLAN.md` before starting any development work. It is the committed build
  order: Release v0.4.0 is the shipped baseline, its `v0.4.0 follow-ups` section tracks known
  follow-ups, and Work items 3–5 are the next scheduled work (each step has its own acceptance).
  `docs/plans/` holds the detailed plans for each release.
- Take the first step that is not `done` and whose dependencies are done. Don't start work that
  is not in the plan; unscheduled ideas live in `docs/ROADMAP.md`.
- When a step lands, set its status to `done` in the same commit. A change to the order or
  scope of a step is made in the plan, in the same commit, with the reason in the message.

## Developing SSHGate

- The main session plans, dispatches and verifies, and is accountable for the result. Models
  come from the operator's harness policy, not from this repo. SSHGate is a security backbone
  with real trust boundaries: design, adversarial critique, security analysis and code review
  never go to a weaker model than the rest of the work.
- Verify, never rubber-stamp: read the diffs, run build, vet and tests yourself, and confirm
  green before calling a unit done. The bar is "it works end to end", not "work was dispatched".
- Checks: `make vet`, `make test` (`go test -race ./...`); `make preflight` before any push;
  `make e2e` (needs Docker) before a release. Additional targeted suites:
  `make test-integration-strict`, `make test-srcmut`, `make test-ledger-root`,
  `make test-provision-jail`, and (run by hand before a release, not in CI)
  `SSHGATE_BROWSER=1 go test -tags=integration -count=1 -timeout 20m -v ./tests/integration -run TestHostedBrowser`. A change to the
  read jail or the gate's read path also needs `make test-jail`, `make test-jail-root` (root,
  disposable host) and `make test-jail-mutate MUTATE=<protection IDs>`. `docs/TESTING.md` has
  every target and what it needs.
- Mutation checks never edit source files in place: pass the mutant with `go test -overlay`.
  An agent killed mid-run leaves an in-place mutant behind, and it then looks like shipped code.
- CI runs only after a push, so it is not a pre-push check. Before pushing gate, jail or CI
  changes, run `make vet && make test` on a stock Ubuntu 24.04 host (`/bin/sh` is `dash`,
  AppArmor restricts unprivileged user namespaces) and `make test-jail` with `GOMODCACHE`
  pointed at an empty directory. A dev host with `bash` as `/bin/sh`, no AppArmor clamp and a
  warm module cache hides failures that CI on `ubuntu-latest` then hits.
- CI machines are up for less than 330 s: any test asserting the gate's ledger
  `floor` or full `SSHGATE_KEYSET_STATUS` JSON must stub boot time (`withBootTime`), testable via
  `unshare --user --map-current-user --time --boottime=-$(( $(cut -d. -f1 /proc/uptime)-40 )) --fork`.
- Keep `TMPDIR` short in tests that create Unix domain sockets (Linux `sun_path` 108-byte limit)
  or commands checked by the hidden-code filter.
- When something passes in tests but fails live, first check the build revision of the binaries
  actually deployed (`go version -m <binary>`): a signer and MCP built from different commits
  fail in ways that look like logic bugs.
- This repo is public. Operator notes, per-server inventories and design reviews never go
  in a tracked file; keep them in a gitignored local directory (`local-workspace/` and
  `local-notes/` are ignored for this).
- **Governance:** repository maintainers own merges, pushes, tags, and releases; an agent never
  merges, pushes, tags, or cuts a release on its own.

## Code Review Rules

- Changes touching trust boundaries, wire formats, cryptography, migrations, or the kernel read
  jail require an adversarial review before landing.
- Never weaken frozen tests or goldens without an explicit spec change.
- Never edit `dist/gate/` by hand; only `make release-gate` writes it.
- Verify changes with real tests and proofs, not just passing compilation.

## Layout

- `src/`: Go packages: `gate`, `mcp`, `executor`, `signer`, `signer-server`, `cli/cmd/sshgate` (the CLI),
  `serverlist`, `signask`, `approvalplan`, `approvalwire`, `approvalreview`, `executorwire`,
  plus the policy*, *wire, classify, redact, xfer, hostkey, keyset and gatever packages.
- `pkg/signerkit/`: shared signer core. `internal/`: internal libraries. `cmd/gate-redteam/`:
  the gate red-team tool.
- `commands/`, `skills/`, `.claude-plugin/`: plugin slash commands, skills and manifest.
- `dist/gate/`: the committed, hash-published gate binary, the release trust anchor. Only
  `make release-gate` writes it; `make verify-dist` checks it. Never edit it by hand.
- `docs/`: design, threat model, read lease (`docs/read-lease.md`) and testing docs.
  `docs/BUILD-PLAN.md` is the committed build order; `docs/plans/` holds per-release plans and
  specs; `docs/ROADMAP.md` holds release status and unscheduled ideas; `docs/proposed/` holds
  dated design proposals and records, some built and some still open; check a file's status
  line and `docs/BUILD-PLAN.md` before treating it as current.
- `packaging/mcpb/`, `scripts/` (including `scripts/srcmut/sets/`), `tests/` (including
  `tests/integration`, `tests/journey`, `tests/hostedproxy`): MCPB bundle sources, install and
  mutation scripts, integration and E2E suites.
