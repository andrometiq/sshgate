# Changelog

All notable changes to SSHGate are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries are ordered newest-first by version. Historical 0.1.x pre-tag code
lines omit dates; tagged releases carry ISO dates.

## [Unreleased]

## [0.4.0] - 2026-12-27

This release follows v0.2.0 directly. There was no v0.3 release; that work is in here.

**New, in short:**

- **Take an approval back.** `/live` in Telegram, or the web page of a hosted signer,
  shows what is approved and still open, and revokes it. A signature is made only when
  the approved command is about to run, and each one runs at most once.
- **An approval says which server it is for in your words.** The signer keeps its own
  list of your servers, so an agent can't call one server by the name of another.
- **Approve on a server of your own.** The hosted signer has passkeys, one key per
  machine, "Deny all", and a page that locks a machine out.
- **More for agents, still with your tap.** An agent that has only `ssh` can ask for an
  approval, and an AI can check each request under a standing grant and stop it.
- **You can replace the signing key** on all your servers with one approval, and make
  a revoked machine stop reading too.

**Two security fixes. If you run v0.2.0 or older, do both:**

1. **Update the gate on every server, read-only ones too.** v0.2.0 runs some commands that
   write as if they were reads, without asking, on servers without the kernel read jail.
2. **Update the signer,** if you approve writes. On v0.2.0, an approval card can hide a part of a command that
   runs. Until then, deny a command with a hidden part that you can't explain.

Details of both are under [Security](#security).

**What breaks, and the order of the upgrade:** signer first, then the client programs, then
the gate on every server, in one sitting. From the second step until its gate is updated,
a server refuses writes. See [Upgrade and compatibility](#upgrade-and-compatibility) and the
steps in [the guide](docs/install-step-by-step.md#upgrading-to-v04-signer-first).

### Security

- **Many commands that write were classified as reads and ran without approval
  on hosts without the kernel read jail.** An audit of the rules for text and
  system tools found the same mistake in most of them: they searched for
  dangerous words and missed other spellings. The rules for network and
  container programs were rewritten the same way but have not had an audit of
  their own. Examples: `curl -sSLo FILE URL`, `curl -sXPOST URL`,
  `git --namespace log clean -fdx`, `sed '1!w FILE'`, `watch ls ';' CMD`,
  `GREP=CMD zgrep`, and a quote in a shell comment that hid the next line. Most
  rules now list what is harmless and refuse the rest (a few text and
  inspection tools still use prefix-matched deny lists; see
  `docs/security-readonly-bypass.md`). **The gate on each server has to be
  updated to get the fix.**
- **An approval can no longer hide running code.** The secret filter could hide a
  part of a command that a shell runs: `APP_TOKEN="$(curl … | sh)" systemctl
  restart nginx` showed `APP_TOKEN=⟦hidden 32 bytes⟧ systemctl restart nginx`, on
  the Telegram and hosted cards, in grants, on policy pages and in the input of
  the AI advice. **The signer has to be updated to get the fix.**
  - **The rule now:** the signer refuses the request (`request_unrenderable`;
    `/v1/sign` answers 400) unless each hidden part stands in one of a few places
    where it can only be a secret, such as `API_TOKEN=… ./program`, `--password=…` or
    a header of `curl`, holds only letters, digits and `_-/+=` and looks random (or is
    a whole token of a known shape), and the command runs only one program. What is
    plainly no secret, like a path or `$NAME`, is now shown. The path of a transfer
    can't hide a slash.
  - **What changes for agents:** a secret with other characters or anywhere
    else in a command (`--token value`, `docker -e NAME=value`, `echo password=…`),
    a private key in a command, a file with a secret that is not of plain
    `NAME=value` lines (YAML, JSON, INI, code), and a `$`, a backslash, `;`, `export`
    or a second program in a command that also holds a secret are refused, and so are a
    few commands without a secret that look like one. The refusal names the bytes. Have
    the user put the secret in a file on the server and load it from there:
    `read -r APP_TOKEN </path/file; export APP_TOKEN; …`.
  - **At the upgrade:** look at pending requests and live grants whose cards hide
    something. They keep the card they had.
- **The signer's secret files** (bot token, API keys) must belong to the account that it
  runs as and be at most 64 KiB. A symbolic link or a pipe in their place is refused.

### Upgrade and compatibility

- **The order.** Each step in full, with its checks: `docs/install-step-by-step.md`,
  "Upgrading to v0.4: signer first".
  1. Upgrade and restart `sshgate-signer-telegram`. With a hosted signer: stop every old
     `sshgate-signer-server` process, back up its SQLite database (Migrations 10 to 13
     run at the first start), upgrade and start it, then upgrade the
     `sshgate-signer-telegram` of every machine that forwards to it.
  2. Upgrade `sshgate-mcp`, `sshgate-executor` and `sshgate` together and restart every
     MCP client.
  3. Compare the account names (`id -un` on the server with `servers.json`), and run
     `sshgate servers enroll` on every machine and login that uses the signer.
  4. Update the gate on every signed-write server with `sshgate.update_gate`, and on
     read-only servers by hand.
  5. Only then turn on the read lease, server by server, if you want it.
- **Older and newer programs together:**
  - A v0.4 `sshgate-mcp` gets `invalid_request` from an older signer, for everything
    that needs approval. It doesn't fall back to the older way.
  - A v0.4 `sshgate-mcp` sends writes, reveals and transfers only to v0.4 gates
    (`gate_update_required`).
  - A v0.4 gate refuses writes, reveals and transfers of older clients (exit 65).
  - Plain reads and network reads work in all these cases, unless the read lease is on. Gate
    updates and server revokes do too, but not from a v0.4 `sshgate-mcp` with an older signer.
- **A v0.4 gate refuses a write if the account has another name** in `servers.json` than on
  the server, or if sshd sets another `LOGNAME`.
- **Some reads need approval now, and some no longer do:** see [Changed](#changed).
- **Commands with a secret in them** are refused more often: see [Security](#security).
- **Going back:** an older hosted signer refuses the upgraded database, so you need the
  backup. An older local signer starts, but it sets most v0.4 records aside, ignores the server
  list and forgets the transfer keys that belong to an account. The gates and the client programs
  have to go back too. The guide has the steps.

### Added

**Control over what is approved**

- **A signature is made when the command is about to run,** not when you tap. The client has 60 s
  to pick it up. Older clients get theirs at the tap, as before.
- **`/live` in Telegram and "Live approvals" on the hosted page** list approvals that can still be
  used and live standing grants, with the time left. Each has a Revoke button; `/revoke <handle>`
  does the same.
- **Revoke says what it reached.** Before the pick-up, nothing can run any more. After it, the
  signature may still work until it ends (90 s at most, for a normal command), and a command that has started
  isn't stopped.
- **Shorter validity:** an approver can shorten a signature to 15, 30, 60 or 120 s, where the
  request asks for more, and a standing grant on Telegram to 15 minutes, 1 hour or 4 hours.
  With several approvers the shortest counts.
- **Each signature runs at most once.** The gate records it before it runs the command, in
  `~/.sshgate-gate/nonces.ledger`, or in `/tmp/.sshgate-ledger-<uid>` when the home file can't be
  used. A second use exits 65 with `gate: signature already used`. After a reboot, or after the
  record was damaged, earlier signatures are refused too. A full or unusable record refuses
  signed commands with exit 70; unsigned reads keep working. `docs/THREAT-MODEL.md` lists what this
  does not cover.
- **An approval is for one account of one server, and for one purpose.** The gate of another
  account on the same server refuses it. Only gate updates, revokes and signed network reads still
  use the older form, which names no account; the card says so.
- **A standing grant covers one server entry and its account.** After an edit of `servers.json` a
  person is asked again. The card shows the account.

**The signer's own server list**

- **`sshgate servers enroll`** puts your servers on the signer's list, up to 32 on one card, with
  their host keys and transfer keys to compare. `sshgate add` ends with it, unless the server is
  read-only. `sshgate servers check` compares the list with the servers. Servers are removed only in
  Telegram (`/servers`) or on the hosted page "Servers". No MCP tool can do either.
- **With the check on,** every card starts with the signer's name for the server and repeats it at
  the end and on the Approve button. It warns if the requesting machine calls the server something
  else. A server that isn't on the list, or a name that belongs to another one, is refused, except to
  remove its gate. A change to an entry ends its open requests, unused approvals and grants.
- **Older clients while the check is on** can only ask for signed network reads
  (`client_too_old`).
- **Transfer keys belong to an account,** so several accounts of one machine can send and receive
  files. `sshgate xfer-register` and `xfer-rotate` ask the signer before they change a key, and the
  card shows both public keys whole. Older pairs keep working while the check is off; an enrollment
  moves them to their account.

**Replacing the signing key**

- **`--rotate-key=new|use-next|use-old|destroy-old|destroy-next`** on both signers makes, switches
  and destroys the key files. A switch takes effect at the restart, which ends live grants.
- **`sshgate keyset init | switch | prune`** adds the new key to every signed-write server and later
  removes the old one, with one approval for up to 32 servers. After a stop, the same command goes
  on. It is for people: no MCP tool can do it and no grant covers it. The steps are in
  `docs/install-step-by-step.md`, "Replace the signing key".
- **A gate can hold a set of 1 to 4 keys,** each limited to a role. Existing `gate.pub` files keep
  working. A server with a key set refuses a gate that can't read it. `destroy-old` stops while a
  listed server may still need the old key.
- **A signer refuses to start with a damaged key file.**

**The hosted signer**

- **Passkeys:** the new page "Passkeys" adds, lists and removes them. A passkey signs a person in and
  confirms approve, deny, cancel and revoke in place of a code, also while wrong codes have locked the
  account. The device must check the person. The last way to sign in can't be removed. Votes on
  permanent policies take codes only.
- **"Deny all pending"** for admins: it lists the open requests, at most 256, and ends exactly those,
  always with a fresh code or passkey if step-up is on. It doesn't cover requests of clients from
  before v0.2.0, and warns if there are any.
- **One key per machine:** each machine has a name, its own key and an owner. It sees only its own
  requests and has its own limits, and cards, lists and the audit log name it. The owner can't approve
  the requests of their own machine, unless `--allow-self-approve` is set; every deny counts. The key
  that you have now becomes the first machine. `--add-client`, `--rotate-client` and `--list-clients`
  manage them.
- **The page "Clients"** lists the machines, and any operator or admin can revoke one there. It is
  locked out at once, its open requests end, and it can't be undone.
- The steps are in `src/signer-server/README.md`. What the hosted signer still refuses: standing
  grants, secret reveals, signed network reads and transfers.

**The read lease, off until you turn it on for a server**

- **A revoked machine stops reading.** A server that has `~/.sshgate-gate/lease.pub` runs an unsigned
  read only with a lease from the signer, good for 15 minutes on one account of that server. The signer
  hands leases out without a tap to every machine that it accepts. The programs ask for them by
  themselves. On a hosted signer, the next lease that another machine uses there cuts the revoked one
  off, mostly within a minute.
- **"Stop reads" and "Allow reads"** in `/live` on a local signer.
- **`sshgate servers lease on|off <server>`** switches it, and `sshgate lease <server> '<read>'` prints
  a read with its lease for plain ssh.
- **What it costs where it is on:** no reads while the signer is down, no read longer than 15 minutes,
  and older clients can't read. Turning it off needs only your own SSH login:
  `rm ~/.sshgate-gate/lease.pub`.
- A read without a good lease, and one that its lease ended, exit 77. Both signers make a new key file,
  `lease.key`: back it up with the signing key.
- The steps are in `docs/install-step-by-step.md`, "Turn on the read lease"; the limits are T11 in
  `docs/THREAT-MODEL.md`.

**An agent with only `ssh`**

- **`sshgate sign <server> --reason <text> '<command>' -- ssh <host>`** asks, waits, and starts ssh with
  the signed line. Without a signature ssh never starts. `sshgate pickup <ticket>` goes on with a
  request that was cut off, and `sshgate cancel <ticket>` takes it back.
- **The signer's own MCP tools** `request_signature`, `pick_up_signature` and `cancel_request`: with
  `sshgate-mcp --signer` on the machine of a local signer, and at `POST /mcp` of a hosted one.
  `--add-client NAME --client-owner LOGIN --for-agent` makes a key that opens only `/mcp`.
- **The card says** `Asked by an agent that sends the command itself.` The agent has 15 minutes to pick
  the signature up. Then it runs once, within 60 s.
- **Limits:** the server must be on the signer's list with the check on. No standing grant covers such a
  request. One login has at most ten open or not picked up. A command or reason that seems to hold a
  secret is refused.
- **ssh must reach the gate.** An ssh that logs in with another key goes past it, and SSHGate can't see
  that. The guide has the block for `~/.ssh/config` and the check: `ssh web-1` must answer `SSHGATE_OK`.
- The steps are in `docs/install-step-by-step.md`, "An agent with only ssh" and "The signer's MCP"; the
  limits are T12 in `docs/THREAT-MODEL.md`.

**The AI check of a standing grant, and clearer AI advice.** Both are off until the signer has an AI
provider.

- **Instructions for a grant:** `request_grant` takes `instructions`, like
  `Only restart or reload nginx and read its logs.` You approve them with the grant. An AI then looks at
  each request under the grant before it is signed. Without instructions nothing is checked, and
  the card says so.
- **It can only stop a request.** A stopped one comes to you as a normal card that says why. The same
  happens if the AI isn't sure, doesn't answer in 15 seconds, or answers in a form that the signer can't
  use. Five stops end the grant, and so do 20 checks that couldn't be made.
- **Cards with AI advice** say in plain words whether the reason matches the commands, and if not, which
  command, which piece of it, and why.
- **Less goes to the provider:** nothing for a request under a grant without instructions, and no value
  that the card shows only because it looks like words.
- **It is no wall:** an AI can be fooled. Approve a grant only if you would without the check. It works
  only at the local Telegram signer. The steps are in `docs/install-step-by-step.md`, "A standing grant
  that an AI checks"; the limits are T13 in `docs/THREAT-MODEL.md`.

**New refusals that an agent can get**

- Before anyone is asked: `gate_update_required`, `account_mismatch`, `server_not_enrolled`,
  `server_name_mismatch`, `request_limit`, `request_secret`, `ai_check_unavailable`,
  `read_lease_unavailable`.
- After the approval: `signature_already_used` (the command may have run; never retry it blindly) and
  `signer_key_not_accepted` (the server doesn't accept the signer's current key).
- The gate says why an unsigned change was refused and how to ask for it.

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
- **`sshgate-signer-server` without `--db`** uses the installer's database,
  `/var/lib/sshgate-signer-server/state.db`. The default was
  `/var/lib/signer-server/state.db`. If a database is still there, the program
  refuses to run without `--db` and says which one to name.
- **`sshgate add`** accepts more account names, such as `user@domain`, and refuses a staged signing
  key that is not the one the signer uses.

### Fixed

- **Permanent policies with a hosted signer** could not be used from the laptop: its local program
  compared the server's policy key with a key of its own, and refused.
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
- **A card without AI advice says why.** The line was empty on Telegram. Without an AI provider it
  now says so, in place of `assist failed`.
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
- **Servers with an SSH host certificate:** SSHGate now stores and compares the host key inside the certificate. Before, every connection after the first failed with `no authorities for hostname`.
- **Changed host key:** the refusal now names both keys, the `known_hosts` file and the check that a person must make on the server's console before removing the old line.
- **`sshgate add` with a host key outside `/etc/ssh`:** a signed-write add now stops before it changes the server if the gate could not find the server's host key, as every write would be refused; `--read-only` works as before.
- **Clearer signer refusals:** a secret reveal that a hosted signer refuses, a transfer without registered transfer keys and a refused standing grant now each say what is wrong and what to do.
- **A command that exits 65 is no longer called a refused signature:** the gate uses 65 too, and the advice to retry once could run a write twice. That advice now comes only with the gate's own refusal line.
- **A server can no longer fill the client's memory:** SSHGate keeps at most 64 MiB of each output stream, also with `max_output_bytes: 0`.
- **When the card of `sshgate add` expires,** the command now points to `xfer-register`, whose card has the new transfer keys. `servers enroll` could show the old keys of a server that was revoked and added again.
- **An async request that a person revokes before it starts** now ends as `canceled` (`approval_canceled`: nothing ran, ask the user). It ended as an error without a reason.
- **A tap on a card from before a signer restart** now says what to do: send `/renotify` if the signer stopped while it sent the card, or send the request again if the card is closed. It said only `expired or already resolved`.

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
