# Changelog

All notable changes to SSHGate are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries are ordered newest-first by version. Historical 0.1.x pre-tag code
lines omit dates; tagged releases carry ISO dates.

## [Unreleased]

### Added

- **Signer live control (v0.4 slice 1, SLC-1–SLC-10):**
  - **Sign at pickup for v0.4 clients:** `jobplan` sets `mint_at_pickup` on
    execution-applicable drafts (`run`, `run_batch`, `revoke_server`,
    `update_gate`, `transfer`; bound into `plan_hash` and approver challenges,
    while standing grants stay non-pickup). Signers record `pickup_seconds: 60`
    and mint nothing at approval: the first Claim mints at `TS = minted_at`
    (truncated to the second, write-once; returned as `ClaimAnswer.signed_at`)
    within the 60 s pickup window. Hosted pre-mints outside the transaction are
    bounded to `[trunc(now) − 5 s, now + 5 s]` and `< claim_end`, re-minting
    once on staleness and returning retryable 503 `busy` on a second stale spec.
    Legacy v0.3 clients omit `mint_at_pickup` and keep byte-identical legacy
    records, cards, and `decided_at` minting.
  - **Shorter validity caps:** approvers can shorten validity on pickup
    execution approvals (`{15, 30, 60, 120}` s presets strictly below the
    request's largest step TTL) via one-button Telegram rows (`v:a0`–`v:a3`) and
    the hosted `request.html` "Valid for" selector, and on v2 standing grants
    (`{15 min, 1 h, 4 h}` presets on Telegram). The decision records the minimum
    cap across deciding approvals (never widens), clients verify `exp == base +
    effTTL` and acquire `Held` deadlines with nominal `effTTL`, and audit outbox
    events carry `validity_cap_seconds=<N>` only when capped.
  - **List live approvals and grants:** pure `approvalplan.LiveEntry` view over
    in-memory `Clock`-evaluated records (never writes) exposes `awaiting_pickup`,
    `awaiting_claim`, `signed` (with `+30 s gate skew` note), and `grant`
    entries with time remaining. Added Telegram `/live` (up to 20 items across
    principals with per-row Revoke buttons) and hosted `GET /ui/live` + the
    text-node-only "Live approvals" section in `pending.html`, backed by SQLite
    Migration 11 (`approvals_v2_live_index` / `idx_approvals_v2_live`).
  - **Instant revoke of live approvals and grants:** extended core `Revoke{By}`
    to live approved execution records in addition to standing grants: revoking
    an unclaimed record sets `revoked_at` and `mint {error: revoked}` (`settled`;
    Claim returns `materialization_error{revoked}` with a dedicated MCP denial);
    revoking a claimed bytes-held record sets `revoked_at` and erases held bytes
    (`awaiting_report`; repeat Claim returns `expired`). Added Telegram
    multi-use per-item revoke snapshots (`v:k:<snap12>:<rec16>:<chal16>`) and
    `/revoke <handle>`, and hosted `POST /ui/v2/request/{handle}/revoke` behind
    fail-closed in-transaction operator/admin role checks and Cancel's
    `--require-step-up` + 5-minute grace. UI results explicitly distinguish
    complete pre-pickup revocation from the offline-gate post-delivery residual
    (`≤ effTTL` from pickup + 30 s skew).
  - **Source mutation suite (`scripts/srcmut/sets/v04-slc.json`):** durable Go
    mutation checks covering every S2–S11 guard alongside refapp JS pickup-text
    mutation verification.
- **Single-use signatures, versioned key sets and signing contexts (v0.4 slice 2):**
  - **Each signature runs at most once:** the gate records every signature
    durably before it runs the command, in `~/.sshgate-gate/nonces.ledger`, or
    in `/tmp/.sshgate-ledger-<uid>` when the home file cannot be used. A second
    use exits 65 with `gate: signature already used`. After a reboot, or after
    the record was damaged, signatures from before that moment are refused too.
    A full or unusable ledger refuses signed commands with exit 70; unsigned
    reads keep working. `docs/THREAT-MODEL.md` lists what this does not cover.
  - **Versioned key set in `gate.pub`:** the gate also reads a key set of 1 to 4
    keys, each limited to a role. `SSHGATE_KEYSET` replaces it and needs a
    signature from a signing key that both sets hold and one from each added key;
    `SSHGATE_KEYSET_STATUS` reports it, and the ledger's state, without a
    signature. Existing `gate.pub` files keep working unchanged.
  - **Signatures bound to their purpose:** signatures for commands and
    transfers now name their key and what they are for, so one made for one
    purpose is refused for another. Gate updates and revokes keep the older form, which
    older gates accept.
  - **Two MCP denials:** `gate_update_required` refuses a write, reveal,
    transfer or standing grant for a gate older than v0.4 before anyone is asked to approve;
    `signature_already_used` reports a refused reuse as "may already have run",
    never as retryable.
  - **No downgrade under a key set:** a server that holds a key set refuses an
    update to a gate that could not read it.
  - **Source mutation suite (`scripts/srcmut/sets/v04-gnk.json`)** for these
    rules.
- **Replacing the signing key, and approvals bound to one account (v0.4 slice 2b):**
  - **`--rotate-key=new|use-next|use-old|destroy-old|destroy-next`** on
    `sshgate-signer-telegram` and `sshgate-signer-server` creates, switches and
    destroys the signer's key files. A switch takes effect when the signer
    restarts, and the restart ends live standing grants.
  - **`sshgate keyset init | switch | prune`** adds the new key to every
    signed-write server and later removes the old one, with one approval for up
    to 32 servers. After any stop the same command goes on, and a server that
    drops the change keeps no other server from it. It is for humans: no
    MCP tool can do it, and no standing grant covers it. The steps are in
    `docs/install-step-by-step.md`, "Replace the signing key".
  - **An approval is for one account:** the signature of a v0.4 client names the
    login account, and the gate of another account on that server refuses it.
    **A v0.4 gate refuses the older form,** which names no account, for commands,
    reveals and transfers. Only gate updates, revokes and signed network reads
    still use it. The approval card of a request in that form now says that the
    signature is valid for every account of that server that trusts the signer.
  - **A standing grant covers one server entry and its account:** after an edit
    of `servers.json` a human is asked again. The card shows the account.
  - **Two MCP denials:** `account_mismatch` refuses, before anyone is asked to
    approve, when the server calls the account by another name than the registry.
    `signer_key_not_accepted` says that the server does not accept the signer's
    current key. Neither is retryable.
  - **`sshgate add` accepts more account names,** such as `user@domain`, and
    refuses a staged signing key that is not the one the signer uses.
  - **An older gate and a first key set can't pass each other** on one server:
    the second one is refused. Key sets refuse low-order public keys.
  - **A signer refuses to start with a damaged key file** whose public half does
    not belong to its seed. No gate accepts a signature of such a key.
  - **Source mutation suite (`scripts/srcmut/sets/v04-rot.json`)** for these rules.

- **One key per machine on the hosted signer (v0.4 slice 3):**
  - **Each machine has its own name, key and owner.** The key names the machine
    on every request, approval card and list. A machine sees only its own
    requests and has its own limits. The key of `--api-key-file` becomes the
    first machine, so nothing changes until the machines are separated.
  - **The owner can't approve requests of their own machine,** unless
    `--allow-self-approve` is set. Every deny counts now, also the owner's.
  - **`--add-client`, `--rotate-client` and `--list-clients`** on
    `sshgate-signer-server`. A new key is printed once, on stdout only. Start-up
    warns when a machine's owner leaves too few operators to approve for it.
  - **The new page "Clients" lists the machines, and any operator or admin can
    revoke one there,** always with a fresh code or passkey. A revoked machine is
    locked out at once and its open requests end; it can't be undone.
  - **The machine's name is also shown** on live approvals, on the audit page's
    v2 rows and in the audit log's v1 submits (`client_id`). The page of a request
    tells the machine's owner that only their deny counts.
  - **A machine whose key is refused says so in the local signer's log,** with the
    file to change. To the agent it looks like a signer that can't be reached.
  - The steps are in `src/signer-server/README.md`, "One key per machine".
- **The signer's own server list (v0.4 slice 3):**
  - **Signer-owned server names:** each signing signer keeps its own list of
    server accounts and all of each server's host key fingerprints
    (`server-list.json` beside the signing key on the local signer; SQLite
    Migration 13 `server_list` on the hosted signer). Once checks are turned on,
    every approval card leads with the signer's own name for the server, repeats
    it at the end and on the Approve button (which now gets its own row), and
    warns if the requesting machine calls it something else. Unlisted servers
    are refused (`server_not_enrolled`), except a gate removal (`SSHGATE_REVOKE`),
    whose card warns `NOT ON YOUR LIST`; a name belonging to another listed
    server is refused (`server_name_mismatch`). Any change to an entry, removal
    or turning checks on ends affected open requests, unused approvals and live
    grants.
  - **Human-only enrollment and removal:** `sshgate servers enroll [name...]`
    and `sshgate servers check [name...]`, plus automatic enrollment (and
    transfer-key enrollment on the same card) at the end of `sshgate add`
    without `--read-only`. Up to 32 servers per card; each card shows every host
    key and transfer key and the console commands to compare them both ways.
    Removing a server happens only via `/servers` in Telegram
    (`src/signer/backend/telegram-commands.md`) or the hosted "Servers" page
    (`/servers.html`). No MCP tool can enroll or remove servers.
  - **Transfer keys belong to an account:** the local signer keeps one pair for
    each host key and account (`accounts` in `xfer-registry.json`), so several
    accounts of one machine can send and receive files. Pairs from v0.3 have no
    account and keep working while checks are off; an enrollment moves them to
    their server's account after the person has compared them. While checks are
    on, a transfer uses only the pair of the account that it names.
  - **`sshgate xfer-register` and `xfer-rotate` ask the signer first,** before
    any key on the server changes. `xfer-rotate` registers them for the account it
    logged in as, `xfer-register` for the one in `servers.json`. If checks are on and the list lacks the server, they ask for an
    enrollment card with the new keys on it. The card of a registration shows the
    account and both public keys whole, to compare with `gate genkeys`. A client
    from before v0.4 can't register keys for a server with a known account
    (`client_too_old`).
  - **Transfers end when their keys change:** a local `transfer` from an older
    client is also refused once an account is known for one of its servers, and
    its card ends if a key changes while it is open.
  - **Older requests while checks are on:** local `sign` accepts only network
    reads; local `transfer` and hosted `POST /v1/sign` are refused
    (`client_too_old`), and open `/v1` requests end.
  - **Key rotation integration:** `sshgate keyset` leaves unlisted servers out
    of its batches and lists them under `Not done`. `sshgate keyset` and
    `sshgate servers check` send each writable server's accepted key ids to the
    signer (`server_report_v2`), and `--rotate-key=destroy-old` lists writable
    listed servers not reported on the active key since the switch and stops
    unless `--force` is passed.
  - **Two MCP denials:** `server_not_enrolled` and `server_name_mismatch`
    (neither retryable), plus a refusal hint on async `invalid_request` jobs in
    `await_approvals`.
- **The read lease (v0.4 slice 4), off until you turn it on for a server:**
  - **A revoked machine stops reading.** A server that has
    `~/.sshgate-gate/lease.pub` runs an unsigned read only with a lease from the
    signer, good for 15 minutes on one account of that server. The signer hands
    leases out by itself, without a tap, to every machine or login that it accepts,
    for the servers on its list. MCP server, executor and CLI ask for them by
    themselves.
  - **Faster on a hosted signer:** each lease carries the time of the last revoke, so
    the next read of another machine with a new lease (within about a minute if it is
    reading) ends the revoked machine's reads on that server.
  - **"Stop reads" and "Allow reads"** in `/live` on a local signer. `/live` also
    names the servers that somebody reads with a lease.
  - **Exit code 77** for a read without a good lease (`gate: read lease refused: ...`,
    nothing ran) and for one that its lease ended (`gate: read stopped: ...`). The gate's
    audit log names the machine (`lease_by`).
  - **MCP denial `read_lease_unavailable`.** A batch ends at a read that gets no lease.
  - **What it costs where it is on:** no reads while the signer is down, no read longer
    than 15 minutes, and older clients can't read. Turning it off needs only your own SSH
    login: `rm ~/.sshgate-gate/lease.pub`.
  - **New commands,** for the person at the terminal: `sshgate servers lease on|off <server>`
    turns it on or off, `sshgate lease <server> '<read>'` prints a read with its lease for plain
    ssh, and `sshgate servers check` shows which servers have it on and does one read there.
  - Both signers make a new key file at their first start, `lease.key`. It belongs in
    the backup of the signing key.
  - The steps are in `docs/install-step-by-step.md`, "Turn on the read lease". What it
    doesn't protect against is T11 in `docs/THREAT-MODEL.md`.
  - **Source mutation suite (`scripts/srcmut/sets/v04-lease.json`)** for these rules.
- **An agent with only `ssh` can ask the signer itself (v0.4 slice 5).** Each change still
  needs a person's approval; the agent then sends the signed line over ssh. An agent
  that has the sshgate MCP server stays with that.
  - **New commands:** `sshgate sign <server> --reason <text> '<command>' -- ssh <host>` asks,
    waits, and starts ssh with the signed line. Without a signature ssh never starts.
    `sshgate pickup <ticket>` goes on with a request that was cut off, and
    `sshgate cancel <ticket>` takes it back.
  - **The signer's own MCP tools:** `request_signature`, `pick_up_signature` and
    `cancel_request`, with `sshgate-mcp --signer` on the machine of a local signer, and at
    `POST /mcp` of a hosted one. `--add-client NAME --client-owner LOGIN --for-agent` makes a
    key that opens only `/mcp`.
  - **What a person sees:** the card says `Asked by an agent that sends the command itself.`
    The agent has 15 minutes to pick the signature up, and then it runs once, within 60 s.
  - **Limits:** the server must be on the signer's list and the check of names on. No
    standing grant covers such a request. At most ten of one login are open, or fresh and not
    picked up (`request_limit`). A command or reason that seems to hold a secret is refused
    (`request_secret`).
  - **The gate's refusal** of an unsigned change says what makes it a change and how to ask.
  - **ssh must reach the gate.** An ssh that logs in with another key goes past it, and
    SSHGate can't see that. The guide has one block for `~/.ssh/config` and the check:
    `ssh web-1` must answer `SSHGATE_OK`.
  - The steps are in `docs/install-step-by-step.md`, "An agent with only ssh" and "The
    signer's MCP". What gets worse, and what it doesn't protect against, is T12 in
    `docs/THREAT-MODEL.md`.
  - **Source mutation suites (`scripts/srcmut/sets/v04-ask*.json`)** for these rules.
- **An AI check inside a standing grant, and clearer AI advice (v0.4 part 6).** Both need an AI
  provider at the signer, and are off without one.
  - **Instructions for a grant:** `request_grant` takes an optional `instructions`, like
    `Only restart or reload nginx and read its logs.` You approve them with the grant. An AI then
    looks at each request under the grant before it is signed.
  - **It can only stop a request.** A stopped one comes to you as a normal card that says why. The
    same happens if the AI isn't sure, doesn't answer in 15 seconds, or answers in a form that the
    signer can't use.
  - **Five stops end the grant,** and so do 20 checks that couldn't be made. A stop that you
    approve isn't counted.
  - **Every card with AI advice** now says in plain words whether the reason matches the commands,
    and if not, which command, which piece of it, and why. This is on both signers.
  - **Less goes to the provider:** nothing any more for a request under a grant without
    instructions, whose card now says that no AI checks it. A value that the card shows only
    because it looks like words is hidden from the provider.
  - **New refusals:** `ai_check_unavailable` for a grant with instructions at a signer without an
    AI provider, and `request_secret` for a secret in the instructions or beside them.
  - **Only at the local Telegram signer.** A hosted signer has no standing grants.
  - **It is no wall:** an AI can be fooled. Approve a grant only if you would without the check.
    The steps are in `docs/install-step-by-step.md`, "A standing grant that an AI checks", the
    limits are T13 in `docs/THREAT-MODEL.md`.
  - **Source mutation suites (`scripts/srcmut/sets/v04-check*.json`)** for these rules.

### Security

- **Many commands that write were classified as reads and ran without approval
  on hosts without the kernel read jail.** An audit of every rule in
  `src/classify` found the same mistake in most of them: they searched for
  dangerous words and missed other spellings. Examples: `curl -sSLo FILE URL`,
  `curl -sXPOST URL`, `git --namespace log clean -fdx`, `sed '1!w FILE'`,
  `watch ls ';' CMD`, `GREP=CMD zgrep`, and a quote in a shell comment that hid
  the next line. Rules now list what is harmless and refuse the rest. See
  `docs/security-readonly-bypass.md`. The gate on each server has to be updated
  to get the fix.
- **An approval can no longer hide running code.** The secret filter could hide a
  part of a command that a shell runs: `APP_TOKEN="$(curl … | sh)" systemctl
  restart nginx` showed `APP_TOKEN=⟦hidden 32 bytes⟧ systemctl restart nginx`, on
  the Telegram and hosted cards, in grants, on policy pages and in the input of
  the AI advice. v0.2.0 has this hole. **Upgrade the signer.** Until then, deny a command with a hidden part that you can't explain. Now the signer
  refuses the request (`request_unrenderable`; `/v1/sign` answers 400) unless each
  hidden part stands in one of a few places where it can only be a secret, such as
  `API_TOKEN=… ./program`, `--password=…` or a header of `curl`, holds only
  letters, digits and `_-/+=` and looks random (or is a whole token of a known shape), and the command runs only one program. What is plainly no secret, like a path or
  `$NAME`, is now shown. The path of a transfer can't hide a slash.
  - **What changes for agents:** a secret with other characters or anywhere
    else in a command (`--token value`, `docker -e NAME=value`, `echo password=…`),
    a private key in a command, a file with a secret that is not of plain
    `NAME=value` lines (YAML, JSON, INI, code), and a `$`, a backslash, `;`, `export` or a second program
    in a command that also holds a secret are refused, and so are a few commands without
    a secret that look like one. The refusal names the bytes. Have the user put
    the secret in a file on the server and load it from there:
    `read -r APP_TOKEN </path/file; export APP_TOKEN; …`.
  - **At the upgrade:** look at pending requests and live grants whose cards hide
    something. They keep the card they had.

### Changed

- Some reads need approval now: shell syntax the classifier does not read
  (here-documents, `$'..'`, less common `${..}` forms); a variable (other than
  `$HOME`, `$USER` and a few more), a `{a,b}` list or a leading `*` in an
  argument of a command that has rules (`sort ./*.log` is fine, `sort *.log` is
  not: a file can be named like an option); an environment prefix that is not on
  the short list of harmless names (`LANG` and `LC_*` with a UTF-8 locale, `TZ`,
  `KUBECONFIG`, ...); `htop`; `curl` with an option
  or URL scheme that is not on its list; `< $VAR`; and a backslash right behind
  a letter or sign that is not ASCII, also in quotes (`printf '✓\n'`).
- Some reads no longer need approval: `curl -s -o /dev/null -w '%{http_code}'`,
  `git -C DIR status`, `kubectl -n NAME get`, `docker compose -f FILE ps`,
  `systemctl -n 50 status`, `uniq < FILE`.

### Fixed

- **Hosted signer:** a `/v1/sign` request, or a vote on one, that arrives while
  another audit line is being written waits for its turn, up to 5 s. It got a 500.
- **Hosted pages:** buttons that don't apply, such as the admin's Cancel on an
  operator's page, are hidden. They showed, though the signer refused them.
- **Hosted pages on a phone:** the request page no longer runs off the screen, where the
  ends of the plan hash and of the host keys were lost. The result of a click stays in
  view, and the code box goes when the request is decided.
- **Hosted signer without an AI provider:** a new request can be approved at once. Approve
  did nothing for its first 5 s, and then until the page was loaded again. While advice
  is on its way, the page says so and refreshes itself.
- **Hosted pages:** a passkey prompt that is closed, runs out of time or finds no passkey
  is explained in plain words, and the audit page says when an approval was revoked.
- **Hosted signer:** one damaged approval record no longer stops new requests, the
  expiry of the others, and the pages. It is skipped, logged once and counted (`damaged=` in
  the metrics line). Nothing can be approved or signed from it, and it still
  counts toward the limits.
- **Hosted signer:** a machine that sends many requests at once, or thousands of
  stored requests, no longer slow down the other machines. With 5000 stored
  requests and one machine on 50 connections, another waited 3 to 5 s, or got
  `busy`; now it waits about 0.1 s.
- **`sshgate-signer-server` without `--db`** uses the installer's database,
  `/var/lib/sshgate-signer-server/state.db`. The default was
  `/var/lib/signer-server/state.db`. If a database is still there, the program
  refuses to run without `--db` and says which one to name.
- **Servers with an SSH host certificate:** SSHGate now stores and compares the host key inside the certificate. Before, every connection after the first failed with `no authorities for hostname`.
- **Changed host key:** the refusal now names both keys, the `known_hosts` file and the check that a person must make on the server's console before removing the old line.
- **`sshgate add` with a host key outside `/etc/ssh`:** a signed-write add now stops before it changes the server if the gate could not find the server's host key, as every write would be refused; `--read-only` works as before.
- **Clearer signer refusals:** a secret reveal that a hosted signer refuses, a transfer without registered transfer keys and a refused standing grant now each say what is wrong and what to do.
- **A command that exits 65 is no longer called a refused signature:** the gate uses 65 too, and the advice to retry once could run a write twice. That advice now comes only with the gate's own refusal line.
- **A server can no longer fill the client's memory:** SSHGate keeps at most 64 MiB of each output stream, also with `max_output_bytes: 0`.
- **When the card of `sshgate add` expires,** the command now points to `xfer-register`, whose card has the new transfer keys. `servers enroll` could show the old keys of a server that was revoked and added again.
- **An async request that a person revokes before it starts** now ends as `canceled` (`approval_canceled`: nothing ran, ask the user). It ended as an error without a reason.
- **A tap on a card from before a signer restart** now says what to do: send `/renotify` if the signer stopped while it sent the card, or send the request again if the card is closed. It said only `expired or already resolved`.

### Upgrade & Compatibility

- **v0.4 upgrade order (signer, clients, enroll, gates):**
  1. Upgrade and restart `sshgate-signer-telegram` (or stop every old
     `sshgate-signer-server` process first, back up its SQLite database for
     Migrations 11–13, then upgrade and start it; after that, upgrade the
     `sshgate-signer-telegram` of every machine that forwards to it).
  2. Upgrade `sshgate-mcp`, `sshgate-executor` and `sshgate` together and
     restart every MCP client. A v0.4 MCP refuses to submit against a v0.3
     signer (fails closed with `invalid_request`; no fallback).
  3. Check account names (`id -un` vs `servers.json`; a v0.4 gate refuses writes
     if they differ or if sshd sets another `LOGNAME`) and run
     `sshgate servers enroll` on **every machine and login** that uses the
     signer so gate-update cards show the signer's names.
  4. Update the gate on every signed-write server with `sshgate.update_gate`.
     A v0.4 `sshgate-mcp` sends writes, reveals and transfers only to v0.4
     gates, and a v0.4 gate refuses writes, reveals and transfers from older
     clients (exit 65; plain reads, network reads, gate updates and revokes
     still work). The gate committed in `dist/gate` is still v0.2.0 until v0.4
     is released, so don't use this source tree on real servers before then.
  5. Only then turn on the read lease, server by server, if you want it.
  See `docs/install-step-by-step.md` §"Upgrading to v0.4: signer first".
- **No signer downgrade while v0.4 records are live:** v0.3 signers cannot load
  records carrying `pickup_seconds`, `minted_at`, `validity_cap_seconds`,
  `revoked_at` on execution kinds, `mint_at_pickup`, `resolved_user` on a
  standing grant, mint reason `revoked`, or server-list fields
  (`enroll_servers`, `server_check`, `enrollment`). An older hosted binary
  refuses a database migrated to Migrations 11–13 (roll back only by stopping
  the service and restoring a pre-upgrade backup). A downgraded local signer
  ignores `server-list.json` and stops checking server names until upgraded
  again. It also drops the transfer keys that belong to an account at its next
  save. A v0.4 gate refuses the commands and transfers of a v0.3 signer. So after
  going back, send the older gate to every server with the older client's
  `update_gate`, then run `sshgate xfer-rotate <alias>` for each server that sends
  or receives files.

## [0.2.0] - 2026-12-19

First tagged release and the "daily-usable" v0.2 milestone, shipping work item 1
(#22 kernel read jail Phases 3–7, culminating in `read-only (kernel)`) and work
item 2 (#76 approval-assist and #65 asynchronous approval lifecycle).

### Added

- **`read-only (kernel)` label enabled (read jail #22 Phase 7, `P7.1`).**
  Flips `confine.KernelLabelEnabled = true` after completing the 9-distro VM
  matrix, both independent host-local phase-end mutation unions (Arch Linux
  ABI 11 and Ubuntu 24.04 AppArmor-profiled ABI 4), the 23-filesystem positive
  no-delegation closure, and independent whole-read-path audits. Publishes the
  complete `read-only (kernel)` contract alongside its complete not-covered list
  in `README.md`, `docs/THREAT-MODEL.md`, MCP server instructions, and
  `packaging/mcpb/manifest.json`, and preserves the immutable pre-network v0.1.6
  gate fixture under `tests/testdata/gate-legacy/`.
- **Provisioning ownership locking, jail pinning, and host capability reporting
  (read jail #22 Phase 5).** `sshgate add` and `sshgate xfer-rotate` serialize
  per-account remote mutations via `~/.sshgate-provision.lock` (`owner.json`
  token, post-lock revalidation, conditional SHA-256 `authorized_keys` rollback,
  and exit-75 `SSHGATE_VERSION` busy guard), support `--accept-classifier-only`
  on genuine Absent hosts, and store timestamped `host_capability` snapshots in
  `servers.json` refreshed by `status` and `ping` (preserving prior timestamps
  on `capability_error`). Read results always report per-command
  `enforcement: "unknown"` separately from stored `host_capability`;
  `update_gate` emits a conditional `network_transition_hint` across the v0.1.6
  deny-by-default boundary; Ubuntu 24.04 gains a documented scoped AppArmor
  profile recipe (`/etc/apparmor.d/sshgate-gate`).
- **Full read-jail fidelity suite, 23-FS closure, and 9-distro matrix harness
  (read jail #22 Phase 6).** Adds `internal/fidelity`, `make test-fidelity`,
  `make test-jail-expect-absent`, `make test-jail-matrix`, and
  `make check-readsafe-closure`; denies `QUOTACTL` (179) and `QUOTACTL_FD`
  (443) in seccomp (`P-SC-QUOTACTL`, `P-SC-QUOTACTL_FD`) to close the `Q_SYNC`
  gap; verifies all 9 matrix configurations (Ubuntu 22.04 ABI 1, Ubuntu 24.04
  stock Absent + AppArmor-profiled ABI 4, Debian 12 ABI 2 + `docker.io`,
  Rocky 9.9 ABI 6 SELinux Enforcing, Amazon Linux 2023 ABI 2 + `docker`,
  Fedora 41 actual ABI 5 SELinux Enforcing, Debian 13 actual ABI 6, Arch Linux
  ABI 11).
- **Durable v2 approval lifecycle, review cards, and Telegram queue controls
  (#65, Phases A–D).** Approval-gated operations (`run` writes/reveals,
  `run_batch` with writes, `revoke_server`, `request_grant`, `update_gate`,
  `transfer`) now create durable approval records (file-backed with single-owner
  directory `flock` on the local signer; SQLite migrations 7–9 on the hosted
  signer), mint short-lived signatures only at claim time (sign-at-claim), support
  `Get` reconciliation after lost replies, and enforce dual wall-clock + monotonic
  elapsed-time bounds. Signed `run(network:true)` reads stay on the volatile v1
  `Sign` route (local Telegram signer only; refused on hosted). Review cards
  display redacted command views (`RedactSpans`,
  hidden-byte counts, and SHA-256 digests of the exact original command bytes)
  with fail-closed `request_unrenderable` and `request_too_large` bounds (32
  steps, 4 KiB per command, 24 KiB total). Adds Telegram `/pending`, `/renotify`,
  `/cancel`, and `/deny_all` commands, plus the Linux `sshgate-executor` user
  service and `scripts/{install,uninstall}-executor.sh`.
- **Optional AI advisory approval assist (#76).** Signers accept optional
  OpenAI-compatible explainer settings (`[backend.telegram.explainer]` on
  `sshgate-signer-telegram`; `--assist-*` flags on `sshgate-signer-server`) with
  a 5-second deadline and fail-closed secret redaction before any provider call;
  the advisory assessment never changes what is signed and surfaces as
  unavailable when disabled, slow, or failing.
- **Queue metrics across `status` and structured logs (D3, E59).** Added
  structured queue, cap, outbox-backlog, storage/reservation, quarantine,
  orphan-temp, future-dated startup, `clock_skew` mint, owed-report,
  `storage_uncertain`/reopen-attempt, and >2 s wall-step metrics across local
  signer (`sshgate-signer-telegram`), local executor (`sshgate-executor`),
  hosted structured logs (`sshgate-signer-server`, plain WAL reads with no new
  HTTP endpoint), and MCP `status` (`approval_queue` and `executor_queue`).
- **Thirteen-tool MCP surface and asynchronous execution (C3, K9, OQ2).**
  Added `await_approvals` and `list_pending_approvals` alongside `async:true`
  on `run` and `run_batch`, backed by an authenticated `src/mcp/execclient`
  client (`SO_PEERCRED` + `0700` same-user socket dir check before any byte is
  sent; configured via optional `SSHGATE_EXECUTOR_SOCK`, Linux-only). Added
  `executor_unavailable` denial (27 pinned verdict classes, including
  `executor_full` remedy), executor probing in `status`, and OQ2 rejection of
  `async:true` with `reveal:true`.
- **Gate support for per-read signed network grants** (read jail #22 P4.2). A
  verified `Net=true` read runs in a strict jail with network; an unavailable
  jail or an unmet clause refuses it with exit 77. `SSHGATE_JAIL` reports
  `net_grants=true`.
- **`SSHGATE_READ1 confined[,net] <cmd>`**, an unsigned read envelope that
  requires a strict jailed run on either signer tier. It never grants network:
  `net` requires a valid `net=allow` pin at admission, or exit 77. Executed-read
  and denial audits carry `envelope` and `net_grant` to distinguish the sources.
- **Hosted signer: `--bootstrap-admin <name>`** creates an admin account
  offline, the way `--bootstrap-operator` creates an operator: a TOTP secret
  generated in the process, written once to a 0600 artifact. Admins read the
  approval views and cancel pending requests one at a time; they never vote or
  count toward N. A blank bootstrap flag, or a bootstrap combined with
  `--init-signing-key` or a policy maintenance flag, is now refused. Each
  bootstrap run prints one outcome line (`created`, `resumed` or `unchanged`).
- **Hosted signer: startup roster line.** Each `--ui` start logs one
  `account roster:` line with the operator and admin counts and up to 32 IDs
  per role, each quoted; an ID longer than 128 bytes (only possible by writing
  the database directly) is cut and its length shown, so the line is never
  split or dropped. A failed roster read fails the start.
- **Installer: `SIGNER_SERVER_BOOTSTRAP_ADMIN`.** One optional admin name,
  checked (operator name grammar as given, not in the operator roster) before
  the installer needs root; the admin is bootstrapped as the service account
  after the operators.
- **Hosted signer: `--clear-totp-lock <account>`** ends one account's TOTP
  lockout offline: it deletes both of that account's wrong-code buckets and
  prints how many it removed. Run it as the service account; it refuses root,
  a blank or unknown name, account bootstrap, `--init-signing-key`, policy
  maintenance, a database from before schema version 9, and one from a newer
  schema than the binary knows (with `--version` it prints the version and
  clears nothing). It opens the existing database without migrating it and
  may run while the service runs. There is no HTTP route for it. The reference
  UI has no passkey registration control in this release, so this command is
  the only way out of a sign-in lock.

### Security

- **Standing grants bound to host and principal; v1 `sign` spends no grant
  (E24, OQ3 ruling (b)).** v2 standing grants are durable approval records
  bound to `(principal, alias, trusted_host_fingerprint)` that die with the
  store epoch, cover only their own principal, and never cover v1 requests,
  reveals, admin verbs, or transfers. Frozen v1 `sign` no longer spends any
  standing grant (every v1 `sign` prompts), closing the pre-existing cross-host
  v1 grant gap in this release.
- **Synchronous validity and async reveal rulings (OQ1, OQ2).** Synchronous
  requests send `requested_validity_seconds = 300` (signer freezes
  `min(requested, configured)`, floor 300 s) so unanswered sync cards expire
  with the call. `run` with `async:true` and `reveal:true` is rejected at input
  validation (`run_batch` has no `reveal` field and rejects unknown `reveal` at
  schema validation) so revealed secrets never sit in the executor's durable
  job or body files.
- **Network grants cover reads only.** A grant on an admin verb, write or
  unknown command is denied before dispatch (exit 77,
  `gate: network grant covers reads only`). Signed inner read envelopes are
  denied with `gate: the read envelope is unsigned-only`. A daemon-read verb
  refuses either a signed grant or an envelope `net` flag (exit 77,
  `gate: network is not available for daemon-read verbs`), whatever the pin or
  jail availability. An envelope with `confined` alone still permits a daemon
  read in its jail without network.
- **The `systemctl`/`docker` read verbs are admitted before they run** (read
  jail #22 Phase 3). A typed grammar decides which lines are these verbs, and
  the gate runs its own canonical command: long flag spellings, a fixed binary
  path, and a prefix that fixes the daemon (`--no-pager --no-ask-password` for
  `systemctl`, `--host=unix://<socket>` for `docker`, the pin's `docker_socket`
  when set). The client binary, its ELF interpreter, its library search paths
  and the daemon socket must be owned by root (a pinned `docker_socket`: by the
  gate's user) and replaceable by no other user. An untrusted client,
  interpreter or search path, or a missing or mis-owned daemon socket, refuses
  the read with exit 77 (`gate: daemon read refused: <check>; nothing ran`);
  before, the read ran, or ran and failed to connect. The verbs run from `/`
  with `TMPDIR=/dev/shm`.
- **Hosted signer: wrong TOTP codes are limited per account and stored.**
  Each account has two buckets of ten wrong codes, each getting one try back
  every 2.4 hours: `signin` (code sign-in and `/auth/totp/verify`) and
  `session` (every step-up: approve, deny, cancel, policy votes, factor
  changes, passkey registration). A wrong code spends a try; a right or
  replayed code spends none, and a code that is not six digits is refused
  before it counts.
  An empty bucket refuses every code, right or wrong, with 429
  `{"error":"too many wrong codes; try again later"}` and a `Retry-After`.
  Guessing one known account falls from about 5% a day (the old in-memory limit
  of 12 a minute, reset by a restart) to about 1% a year per bucket. Each
  counted wrong code logs one `auth: totp wrong code` line with the account,
  bucket, count, address, route and `server_time`. The cost: anyone who knows
  an account name can lock its code sign-in with ten requests a day, and the
  429 and the answer's timing tell a real name from an unknown one; the
  threat model states both. Passkey sign-in is not counted.
- **Hosted signer: admin cancel takes the step-up.** With `--require-step-up`
  (the installer default) cancelling a pending request needs a fresh TOTP
  code, counted on the `session` bucket, after the checks that would refuse a
  cancel that changes nothing. One verified code covers that session's
  cancels for five minutes, in memory only. The cost: a hosted cancel then
  depends on the server clock and the admin's bucket, and a stolen session
  inside the five minutes can cancel without a code.
- **Hosted signer: a sign-in flood no longer refuses signed-in people
  (pre-existing).** The per-minute limiter kept sign-in and signed-in
  step-ups in one table of 4,096 keys that refuses every new key when full,
  so about 2,048 sign-in requests a minute, each from its own address, made a
  signed-in person's approve, deny, cancel, policy vote or factor change
  answer 429. Signed-in step-ups now have a table of their own, one key per
  account and kind, that only a session can add to; they are limited per
  account (12 a minute), no longer per address. The flood still blocks new
  sign-ins for everyone while it lasts; the threat model states it.

### Changed

- **Mandatory `reason` input on all approval-gated MCP tools (breaking).** Every
  approval-gated call (`run` writes/reveals/`network:true` reads including
  allow-pinned envelopes, `run_batch` with writes, `revoke_server`,
  `request_grant`, `update_gate`, `transfer`) now requires a non-empty one-line
  `reason` (1–500 bytes), surfaced to the human approver as requester-supplied
  unverified intent (on an allow-pinned host without `reveal`, `network:true`
  still validates `reason` locally even though it runs via the unsigned envelope
  and reaches no approver); omitting it fails locally (`reason_required`,
  `network_needs_reason`, or `reveal_needs_reason`). Plain reads need no reason.
- **Mandatory signer-first upgrade order, private-DM Telegram requirement, and
  hosted migrations 7–9 (breaking).** Back up the hosted SQLite database before
  upgrading, and upgrade `sshgate-signer-telegram` (or `sshgate-signer-server`,
  which applies SQLite migrations 7–9) **before** upgrading `sshgate-mcp`; a
  v0.2.0 MCP client talking to a pre-v0.2 signer refuses writes with
  `signer_incompatible`, and during the brief window where a pre-v0.2 MCP talks
  to a v0.2 signer a legacy v1 `request_grant` will not auto-sign legacy v1
  `sign` calls. On the local Telegram signer, v2 approvals require the allowed
  user's private DM chat — operators who linked a group chat in 0.1.x must send
  `/start` to the bot in a private DM. See `docs/install-step-by-step.md`
  ("Upgrading from 0.1.x") for the full upgrade sequence.
- **Minimum Go toolchain bumped to Go 1.26 (`go1.26.12`) and
  `golang.org/x/crypto v0.56.0`.** Clears all Go stdlib and `x/crypto/ssh`
  `govulncheck` advisories and updates the reproducible `dist/gate` toolchain.
- **MCP Registry namespace and repository URLs cut to `andrometiq`.** Updated
  `server.json` (`io.github.andrometiq/sshgate`), `.claude-plugin/plugin.json`,
  `packaging/mcpb/manifest.json`, and `Makefile` `verify-dist` to point at
  `https://github.com/andrometiq/sshgate`.
- **The `systemctl`/`docker` read verbs now run in the read jail,** in a
  narrower form: Unix stream sockets to their pinned daemon only (from Landlock
  ABI 9), `EXECUTE` only on the client and its interpreter, no `memfd`, and
  never network, whatever the pin. A host pinned `net=allow` runs them jailed
  without network instead of refusing them. Like any read, one on a pinned host
  whose jail is Absent or has an unmet clause, or on any host whose jail is
  Failed, is now denied (exit 77) where before it ran outside the jail; only an
  unpinned host without the jail runs them unjailed. A daemon restart that
  recreates its socket between admission and the jail fails that one read
  (exit 77, `jail:failed:lane2id:…`).
- **Fewer lines count as `systemctl`/`docker` read verbs.** A line outside the
  new grammar is no longer one of these verbs and runs as an ordinary read
  instead (jailed, it cannot reach the daemon; on an unpinned host without the
  jail, classifier-only as before):
  - `docker info`, which runs the CLI's plugins;
  - `systemctl is-enabled`, which runs a helper program for a SysV-only service.
    In the jail plain `systemctl is-enabled <unit>` fails (`Failed to connect to
    bus`); `systemctl --root=/ is-enabled <unit>` or
    `SYSTEMD_OFFLINE=1 systemctl is-enabled <unit>` gives the same answer as an
    unjailed run. The gate does not rewrite the command;
  - `--format` other than `json` or `table`; `docker top` with more than one
    argument; `systemctl` `--type`, `--state`, `--lines` or `--property` on a
    verb that does not use them, and list values such as `--type=service,socket`
    or `--state=a,b`.
- **Hosted signer: schema versions 7–9 (`approvals_v2` and `totp_lockout`)**,
  applied at the first start. An older binary refuses a v0.2.0 database. Take a
  SQLite backup before upgrading; to roll back to 0.1.x, stop the service,
  restore the pre-upgrade database backup, and install the older binary (every
  v2 approval record and TOTP lockout state created after the upgrade is lost).
- **Integrator note for embedders of `pkg/signerkit` (E23).** Custom
  `AuditSink` implementations consuming approval-lifecycle events must check
  the optional `Approval` (`*approvalplan.AuditMetadata`) field:
  - A `Verdict` with `Approval != nil && Approval.Replay` is an **inert**
    duplicate or refused vote, never a resolution (`AppendOnlySink` emits kind
    `"verdict_inert"`; `AuditLog` writes status `"approval-<transition>"`).
    Verdict counters must exclude replay lines.
  - A `Call` whose `Lifecycle` starts with `"approval-"` is an
    approval-lifecycle event, not key custody or signature minting.
- **Hosted signer: Go API of `pkg/signerkit`.** `hosted.AuthManager.VerifyTOTP`
  takes a `store.TOTPClass`. `store.Store` drops `ConsumeTOTPStep` and gains
  `AttemptTOTP`, now the only way to consume a TOTP step, so a custom store
  must implement it. New in `hosted`: `ErrTOTPLocked`, `TOTPLockedError` and
  `TOTPWrongCodeError` (which matches `ErrAuthFailed`).
- **Hosted signer: answers.** A busy store at a v2 vote's step-up now answers
  503 "busy — retry", not "…with a fresh code": nothing was spent. The
  reference UI clears its code box after every answer except "busy — retry",
  so a stale code is not sent again and counted, and shows the server's text
  on a 429.
- **Hosted signer: cancel answers.** Both cancel bodies accept
  `step_up_totp`; with step-up on a cancel can answer 401 "step-up required",
  429, or (v2) 503 "busy — retry" at the step-up. The reference UI sends the
  code box's code and keeps the control armed after a 401.
- **Hosted signer: Approve and Deny are offered only to operators** on the
  request pages. The approval detail views give any other signed-in viewer (an
  admin, or a session whose account row is gone) a vote challenge with no
  allowed actions, so the reference UI disables both buttons. The vote routes
  already refused non-operators.
- **Hosted signer: bootstrap artifacts name the account by role**
  (`operator=<name>` or `admin=<name>`), and an artifact naming the other role
  is refused. The refusals say what to do: an artifact that no longer matches
  the stored factor ("remove the artifact if the factor was rotated, then
  rerun"), a readable file ("chmod 600 it"), and an entry found before the
  account exists ("if it is a leftover bootstrap artifact for this database,
  remove it and rerun").
- **Installer: all configuration checks run before root** and before any
  external command.
- **Installer: a running service is stopped before any bootstrap** and started
  again at the end, so an older binary never serves while accounts are created
  or the database is migrated. If a run fails or is interrupted after the
  stop, an exit trap starts the service again on the already-installed new
  binary; fix the cause and rerun.
- **Installer: names are checked in the C locale.** Under a UTF-8 locale (kept
  by `sudo`), bash's `[A-Za-z0-9]` matched letters such as `é`, which the
  binary refuses, so such a name passed the installer's own check and failed
  later, mid-install. The script now sets `LC_ALL=C`, for operator and admin
  names alike.

### Fixed

- **`make install-local` builds on macOS again.** Since v0.1.5 it stopped with
  a compile error on every Mac, before installing anything: the hosted
  `sshgate-signer-server` called a durable policy audit sink that exists only
  on Linux, and `make build` also compiled the Linux-only gate natively. The
  sink now has a non-Linux stub that returns a "requires Linux" error, so off
  Linux the signer-server compiles and only its policy plane refuses to start.
  `make build` skips the native gate off Linux, as it already skipped the
  executor; the gate for your servers is still the committed `dist/gate/`
  build. The darwin `sshgate-signer-server` builds in `release.yml` compile
  again too. A new `make verify-darwin-build`, run in CI and in
  `make preflight`, cross-compiles the macOS binaries so this cannot break
  silently again. Linux builds and `dist/gate` are unchanged.
- **A command that exited 0 is no longer reported as indeterminate because of
  a late connection error.** If the connection closed just after the exit
  status arrived (a cancel or a network drop), a write that then failed, such
  as the end of stdin, replaced the exit status with an error. A received exit
  status now always stands, and output that had already arrived is read to
  the end.

## [0.1.6]

Phase 2 of the kernel read jail (work item #22): P2.1 and P2.2, released
together, plus two security fixes carried over from the v0.2 work: an SSH
library update and an owner check in the hosted signer. This is a code line,
not a tagged release, and not the v0.2 milestone (see `docs/ROADMAP.md`).

### Added

- **`gate doctor --pin --net=allow|deny [--accept-fs=network[,autofs]]`** pins
  a host after a rehearsal: doctor builds test fixtures (a file, a named pipe,
  Unix and TCP listeners, a running process, a `/tmp` file), runs a fixed probe
  menu inside the exact read jail the pin would give, checks every effect from
  outside, and writes the `jail` pin (0600, atomically) only if every check
  passed; otherwise it exits 77 and writes nothing. A matching pin is left
  unchanged. `--pin` also repairs a damaged pin or a leftover `jail-floor`.
- **`SSHGATE_JAIL`**, an unsigned, unaudited verb that read-only hosts answer
  too: one jail attempt of `:` and one JSON line saying how reads are enforced,
  whether the host is pinned, whether reads have network, the Landlock ABI, the
  read label and any denial reason. No byte the agent sends runs.
- **The read label.** Doctor and the verb report what a read here is:
  `classifier-only (jail available; pin to claim)` on an unpinned host with the
  jail, `kernel-jailed (read-only label not enabled in this build)` on a pinned
  one, `kernel-jailed, network open — not read-only` with `net=allow`, and so on.

### Security

- **A server can no longer hang or crash `sshgate-mcp`.** With
  `golang.org/x/crypto` v0.52.0, a server that dropped the connection just
  after the SSH session opened could leave the tool call running forever, with
  `sshgate-mcp` at full CPU, and cancelling the call did not stop it. A server
  that sent a malformed exit status (shorter than four bytes) crashed
  `sshgate-mcp`. Both now end the call with an error. The `sshgate add`
  bootstrap had the same exposure. Fixed by moving to `golang.org/x/crypto`
  v0.55.0 (and `golang.org/x/sys` v0.45.0 -> v0.47.0), the newest that keeps
  `go 1.25.0`. Nothing to do beyond updating: pull `main`, run
  `make install-local` and restart Claude Code. The gate does not run SSH
  sessions; it is rebuilt for the new version, and updating it on your
  servers is optional.
- **The hosted signer reads its API key file and bootstrap files only if it
  owns them.** `sshgate-signer-server` refused a file that group or others
  could read, but did not check who owned it. If a manual bootstrap wrote into
  a directory other local users can write, one of them could plant the
  bootstrap file first, and the TOTP secret in it became the operator's second
  factor. The file must now belong to the account the server runs as, and a
  named pipe is refused at once instead of hanging the start. `deploy.sh`
  already creates both files as that account, so nothing to do beyond
  updating. A hand-made setup that now stops with `is owned by uid N, not the
  effective uid M` needs `chown` of that file to the account the server runs
  as.
- **The gate process seals itself while a jailed read runs.** It becomes
  non-dumpable right after the read's jail starts, so another process of the
  same user outside the jail can no longer reach the gate's own session file
  descriptors, environment or redaction key through `/proc`. The jailed command
  itself stays reachable by such processes (its environment, and its output
  pipes); the threat model lists this. A gate binary its owner cannot read
  refuses every jailed read; doctor says so.

### Changed

- **Network is off by default for unsigned reads.** On a host where the
  kernel jail runs, an unsigned read can no longer open a TCP or UDP socket,
  not even to localhost. Turn it back on per host by pinning the host
  `net=allow` (`gate doctor --pin --net=allow`); a per-read signed network grant
  is planned. A jailed network tool that fails for this reason gets one note on
  stderr. Hosts without a usable jail run reads classifier-only, as before, and
  keep network.
- **Every read attempts the jail; there is no separate probe.** A setup
  failure caused by the host lacking the jail (user namespaces off, Ubuntu's
  AppArmor userns restriction, an LSM-refused mount, a missing kernel feature)
  is *Absent*: an unpinned host runs the read classifier-only. Any other
  failure is *Failed* and refuses the read (exit 77), as does any failure on a
  pinned host. A command the jail may have started is never run again.
- **The `jail` pin replaces `jail-floor`.** A `jail` file in the gate
  directory (`profile=ro-v1`, `net=allow|deny`, optional `accept_fs=`), written
  by `gate doctor --pin`, pins the host: reads never run outside the jail, runs are strict (a mount the jail
  cannot hide refuses the read), and the pin sets network. A damaged pin
  refuses every read. **Upgrading:** a leftover `jail-floor` with no `jail` pin
  refuses every read until the host is re-pinned or the file is removed.
- **On Ubuntu with the AppArmor userns restriction** each read makes one jail
  attempt, which logs one AppArmor `userns_create` denial. Install an AppArmor
  profile for the gate, accept classifier-only reads, or pin the host to refuse
  them.
- **Audit.** Executed reads record `enforcement`, `profile`, `pinned`,
  `landlock_abi`, `net`, `accept_fs`, `requires_confinement`, `cwd_reset`,
  `jail_absent` and `label_clause_unmet`; jail denials record `deny_reason`.
  The `rung` field is gone.
- **`gate doctor`** is rewritten: it reports the read label, the host's jail
  features with the errnos of its attempts, every mount and whether the jail
  shows it, the rehearsal, the pin and advice. A host whose gate directory the
  jail cannot show (FUSE, ZFS, `overlay`, a block device behind LVM, LUKS, md,
  a loop device or device-mapper) cannot be pinned in this build.

## [0.1.5]

The kernel read jail (phase 1 of work item #22), plus public-release polish:
lead with the threat model, cut the daily-driver tap tax, close the remaining
forced-command gap, and make the repo page trustworthy (CI and honest docs). This
is a code line, not a tagged release, and not the v0.2 milestone: v0.2 is cut
only when its release gates pass (see `docs/ROADMAP.md`).

### Added

- **Kernel read jail (`ro-v1`)** — on a host with unprivileged user namespaces
  (able to mount) and Landlock, the gate runs every command the classifier calls
  a read inside a jail: its own user, mount and IPC namespaces (the host PID
  namespace is kept), a read-only view of the host (host `/tmp` and `/var/tmp`
  stay visible, read-only), a private 64 MiB `/dev/shm` as the only scratch
  space, Landlock, and a seccomp filter that rules on every syscall. A read
  there cannot write files or file metadata on the host, reach a local daemon
  over a Unix socket, or signal or trace other processes. The jail checks itself
  before the command runs and refuses the read (exit 77) if setup or any check
  fails; it never falls back to running the read unconfined. Reads keep TCP/UDP
  network access. A fixed allowlist of `systemctl`/`docker` read verbs runs
  outside the jail, shell-free, because it needs the daemon sockets. Signed
  writes and the admin verbs run exactly as before. A host without both user
  namespaces and Landlock runs reads unconfined, as before.
- **`gate doctor`** — run on the host, it reports whether reads there are
  jailed, unconfined or denied. `gate doctor --pin` writes a `jail-floor` file
  holding `full`, after which the gate refuses reads (exit 77) rather than run
  them unconfined if the jail becomes unavailable. Residual gaps are listed in
  `docs/THREAT-MODEL.md`.
- **Exact exit status** — when the jailed worker's status is known, the gate
  returns the command's real exit code (or 128 + signal), also after a
  cancellation or when the client went away. When that status is unavailable it
  returns 143 if the read was cancelled, and otherwise the jail shim's own
  status. The audit record keeps the process status apart from output delivery
  (dropped bytes, delivery and cleanup errors).
- **Jail proof suite** — `make test-jail` runs the jail's acceptance matrix (CI
  workflow `jail`), and `make test-jail-mutate MUTATE=<ids>` proves each of the
  jail's 195 protections is load-bearing by removing it and requiring a named
  test to catch the change.
- **Build plan** — `docs/BUILD-PLAN.md` lists the work that comes next, in
  order.
- **`ping` tool** — a read-class single-server reachability probe (a
  short-timeout `SSHGATE_OK` check against one named server). No approval, no
  signer, and cheaper than `status` because it does not fan out across every
  registered server. The agent MCP surface is now **eleven tools**.
- **Per-command output cap** — a single command's output is bounded before it
  reaches the conversation, so one noisy read can't flood the context.
- **Server tier surfacing** — `list_servers`, `status`, and `ping` now report
  each server's tier as a `read_only` boolean (`true` = Tier-1 read-only,
  absent/`false` = signed-write).
- **CI test workflow** — a `tests` GitHub Actions workflow runs `go vet` plus
  the race-enabled unit suite (including the classifier regression corpus in
  `tests/testdata/classifier-corpus.txt`) on every push and pull request. A
  status badge is on the README so the test gate is verifiable from the repo
  page. `verify-gate` (the reproducible-build check on the committed gate
  binary) continues to run as a separate workflow.
- **`docs/THREAT-MODEL.md`** — an honest one-page threat model: what SSHGate
  enforces and where, what the classifier is and is **not**, what each tier
  buys, and the residuals it does **not** protect against. The README points
  to it before install.

### Changed

- **README rewritten** for a first-time reader: what SSHGate is and why, a
  read-only quick start, how it works, and what it does and does not protect
  (linking the threat model), then install, tiers, tools and the read jail. It
  states plainly that the signature plus the OpenSSH forced command is the
  security boundary, while the read/write classifier only *routes*.
- **Read-batch default is now continue-on-error** — a read-only `run_batch` no
  longer aborts the rest of a diagnostic sweep when one read fails. Write
  batches still stop on the first failure (each write is individually signed).
- **Single interactive installer pass** — Tier-2 signer setup now prompts for
  the Telegram user-id and bot token in one run. The old flow (install.sh →
  hand-edit a root-owned TOML with tee/sed → install.sh a second time) is gone.
- **Classifier false-positive cut** — allowlisted common read utilities and
  additional read subcommands (kubectl/docker/git/systemctl) and treated
  stderr-only redirects (`2>&1`, `2>/dev/null`) as non-writes, cutting the tap
  tax on daily use. Fail-closed remains the default: anything not affirmatively
  a known-safe read still routes to approval.
- **`uninstall.sh --purge`** now warns before destroying the master signing key
  (which would orphan the whole fleet) instead of silently wiping it.
- **Honest install claims** — removed the "30-second install" framing in favor
  of real time estimates (~2 min Tier 1, ~10 min Tier 2), consistent with
  `INSTALL.md`.

### Fixed

- **Tier-1 revoke short-circuit + honest re-tier messaging** — `revoke_server`
  now short-circuits a read-only (Tier-1) host with a clear message *before*
  spending a Telegram tap, and the docs/error strings no longer prescribe the
  structurally-impossible in-place tier-upgrade path.
- **#62 tier-reconcile** — a probe-idempotent re-add now reconciles a server's
  recorded tier instead of leaving the registry marked signed-write while the
  host stays read-only.
- **Friendlier denials** — when the gate or classifier refuses or routes to
  approval, the message says *why* (which segment, which rule) and what to do.
- **Redaction — certificate/public-key over-redaction** — completed PEM blocks
  are now type-checked: certificates, public keys, and CSRs are no longer
  hard-redacted, so `cat server.crt` stays readable. Only private-key blocks
  (and unrecognized BEGIN labels, fail-closed) redact wholesale.
- **Redaction — SSH public-key false positive** — the generic/high-entropy net
  no longer eats SSH public-key bodies (`AAAA…`) on `authorized_keys`-style
  lines, via an ssh-line veto with an anti-spoof body-prefix check.

### Security

- **Two classifier bypasses closed** — `sed --i` (GNU sed reads any prefix of
  `--in-place`) and git configuration passed through the environment
  (`GIT_CONFIG_PARAMETERS` or `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n`, which can
  make `git status` or `git diff` run a command) were classified as reads. Both
  are now writes. A leading assignment of any `GIT_*` or `LD_*` variable, or of
  `SSH_ASKPASS`, `EDITOR`, `VISUAL`, `SYSTEMD_PAGER` or `SYSTEMD_EDITOR`, now
  makes the command a write.

- **`restrict` forced-command hardening** — the OpenSSH forced-command option
  template now leads with `restrict` (OpenSSH ≥ 7.2), in addition to the explicit
  `no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding` list.
  `restrict` is the deny-all catch-all: it closes the one gap the explicit list
  left open — **`no-user-rc`** (with a forced command, sshd otherwise runs a
  pre-existing `~/.ssh/rc` as a full shell *before* the forced command, so an
  agent that ever landed a write to `~/.ssh/rc` would get a shell outside the
  gate on the next connection) — and auto-includes any future OpenSSH
  restriction, so the line is deny-by-default rather than allowlist-by-omission.
  The gate never asks for a PTY or `~/.ssh/rc`, so this only removes out-of-band
  escape surfaces and never affects SSHGate's own traffic. Requires OpenSSH ≥ 7.2
  on the target (2016; a safe floor for modern hosts — a pre-7.2 sshd would
  reject the line). New provisions get `restrict` automatically. **Already-
  provisioned hosts keep their old `authorized_keys` line until re-provisioned**
  (a re-`add` on a registered alias is refused with a de-provision-first error,
  and the idempotent recovery path never rewrites an already-gated line): to
  harden an existing host, strip SSHGate's forced `command="..."` line from its
  `~/.ssh/authorized_keys`, drop the alias from `~/.config/sshgate/servers.json`,
  then re-run `sshgate add`.
- **`no-pty` forced-command hardening** — the OpenSSH forced-command option
  template now pins `no-pty` alongside `no-port-forwarding`,
  `no-X11-forwarding`, and `no-agent-forwarding`. Without it, a third-party SSH
  client holding the SSHGate key could request a PTY and turn a read-allowlisted
  pager/editor (`less`, `man`, `vi`) interactive for a `!sh` escape that bypasses
  the gate. New provisions get `no-pty` automatically. **Already-provisioned
  hosts keep their old (PTY-permitting) `authorized_keys` line until they are
  manually re-provisioned** — a bare `sshgate add` on an already-gated host is
  idempotent and does NOT rewrite the forced-command line, so it does not apply
  `no-pty` to an existing host. To harden an existing host, de-provision it by
  hand (strip SSHGate's forced `command="..."` line from the host's
  `~/.ssh/authorized_keys` so the gate stops answering, and drop the alias from
  `~/.config/sshgate/servers.json`), then re-run `sshgate add`.

## [0.1.4]

Box→box secret transfer, and the gate binary release that ships it.

### Added

- **`transfer` MCP tool** — moves a secret file between two registered servers,
  end-to-end encrypted through the gate under one human approval. The agent
  supplies only aliases and absolute paths; the source gate seals the value to
  the destination's registered box key and the MCP relays only ciphertext.
- **`sshgate` CLI transfer verbs** — `xfer-register`, `xfer-rotate`, and
  `xfer-status` enroll, re-key, and inspect a host's transfer keypairs. Like
  provisioning, these are human-only — there is no agent tool for them.
- **Gate `genkeys` subcommand** — generates each host's transfer keypairs
  (X25519 box key + Ed25519 identity key) on the host; the private keys never
  leave it. Tier-2 provisioning runs it over the bootstrap leg and registers the
  host under its computed fingerprint.

### Changed

- **VERSION `0.1.3` → `0.1.4`**, and the gate binary in `dist/gate/` was
  regenerated (now carrying the transfer/genkeys code paths) and re-published
  with its `.sha256`, verified reproducible by the `verify-gate` check.

### Security

- **Transfer plaintext never reaches the agent or any log** — the MCP relays
  ciphertext only; the agent gets metadata only (transfer id, byte count). One
  human "SECRET TRANSFER" Telegram approval covers both signed, host-bound legs;
  a standing grant can **never** auto-sign a transfer; read-only (Tier-1)
  endpoints are refused before any tap.
- **Signer trust registry** — transfer keys are taken **only** from a
  human-maintained per-server registry on the signer, and the sign path rejects
  any `SSHGATE_XFER_*` payload before grant-matching. Transfers require the local
  Tier-2 Telegram signer; the hosted Tier-3 signer does not support them yet and
  fails closed.
