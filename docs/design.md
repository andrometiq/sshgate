# SSHGate — Design, Architecture, and Threat Model

SSHGate is a Claude Code plugin that lets an AI agent SSH into Linux servers to
diagnose and operate them. **Read** commands run freely; **write** commands
require explicit human approval: a phone tap for the local Telegram signer or
the hosted signer's web UI. A small binary on each remote server enforces this
split independently of the agent.

This document describes what SSHGate is, the trust boundaries it draws, how the
remote gate and the signed-write protocol work, and what the design does and
does not protect against.

---

## The security goal

Full SSH access for an autonomous agent is dangerous. A mistaken `rm -rf`, an
accidental `truncate`, a hallucinated `systemctl stop`, or a prompt-injection
that turns into a destructive command — any of these on a production host is a
bad day. The conventional safeguard is to keep a human in the loop, relaying
every command by hand. That is slow and wasteful.

SSHGate's goal is a gate that does not waste the human's time:

```
read command              → execute
write command + signature → verify → execute
write command, no sig     → deny
```

Diagnostics stream through automatically. Anything that mutates state pauses for
an explicit human "yes." The signing key that authorizes writes is held outside
the agent's reach, so the agent can *request* an approval but cannot *produce*
one.

---

## The three trust domains

SSHGate separates three parties so that no single one can both decide to run a
write and authorize it:

1. **The user domain** — the operating-system user that runs Claude Code, the
   SSHGate MCP server, and the SSHGate SSH client key. This domain initiates
   commands. It holds the dedicated SSH client key but **not** the master
   signing key.

2. **The signer domain** — a separate, dedicated Unix user that owns the master
   Ed25519 signing key, the Telegram bot token, and the approval socket. Because
   it is a different OS user with `0600` key files and (on modern Linux)
   `kernel.yama.ptrace_scope=1`, the user domain cannot read its key file or
   trace its process memory. The signer signs a write only after a verified
   human approval.

3. **The Telegram domain** — the operator's phone. Telegram authenticates the
   approver at the protocol level: the signer only honors a callback whose
   `from.id` matches the single allowlisted operator id, and the agent has no
   Telegram identity tied to that id and no path to obtain one. (With the hosted
   signer, Tier 3, this role is played by operators who sign in to its web UI
   with TOTP or WebAuthn.)

The separation is what makes "approver ≠ runner" real. If the signing key lived
in the same domain as the agent, the agent could forge its own approvals and the
gate would be theater. (See *Install tiers* below for the honest limits of
same-machine separation.)

---

## The remote gate

On every registered server a single small Go binary, the **gate**, sits between
OpenSSH and shell execution. It lives at `~/.sshgate-gate/gate` and is reached
through OpenSSH's forced-command mechanism.

### Forced command and key pinning

When a server is provisioned, the SSHGate SSH public key is pinned in the
remote's `~/.ssh/authorized_keys` as a restricted entry:

```
restrict,command="~/.sshgate-gate/gate",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding ssh-ed25519 AAAA... sshgate
```

The `command="..."` clause traps **every** connection made with that key into
the gate. The key can run the gate and nothing else — never an interactive
shell, never an arbitrary program. OpenSSH enforces this server-side; it is not
something the client can opt out of. The real command the client requested
arrives to the gate in `SSH_ORIGINAL_COMMAND`.

A dedicated key is used precisely so this forcing is total. Reusing a normal
login key would route every interactive `ssh`, `git push`, and `scp` through the
gate, and an existing unrestricted `authorized_keys` entry for that key would let
any process holding it bypass the gate entirely. The dedicated key also bounds
blast radius: if it leaks, the damage is limited to gate-mediated operations on
the registered servers.

### What the gate does per command

1. **Classify** the command as read or write (see *Read/write classification*).
2. If **read**, run it without asking anyone: inside the kernel read jail on a
   host that supports it (see *Read confinement*), otherwise classifier-only
   unless the host is pinned, and stream the output back through the inline secret redactor (see
   below).
3. If **write**, require a valid signature: the command must arrive wrapped in an
   `SSHGATE_SIG` envelope that verifies against the signing public key deployed
   to the host. A valid, unexpired signature whose payload matches the command
   is executed; anything else is denied.

The gate is stateless between commands and keeps no mutable state of its own
beyond its append-only audit log. Its classifier is compiled in. It reads a few
static files from its own directory (`~/.sshgate-gate/`), which only a human
with shell access (or an approved signed write) can change:

- `gate.pub` — the signing public key, the gate's trust anchor. On a read-only
  host it is absent, so writes can never be authorized there regardless of
  what the client sends.
- `jail` (optional, created automatically on fresh `sshgate add` unless
  `--accept-classifier-only` is passed on a genuine Absent host) — the jail
  pin: reads never run outside the jail, and it sets whether ordinary jailed
  reads get network (`net=deny` or `net=allow`; jailed `systemctl`/`docker`
  daemon reads never get network even under `net=allow`). A damaged pin denies
  reads, and so does a leftover `jail-floor` from 0.1.x when there is no `jail`
  pin. Host capability observations (`SSHGATE_JAIL`) are refreshed by `status`
  and `ping` and stored with a `probed_at` timestamp, separately from write
  tier (`read_only`) and separately from per-command `enforcement: "unknown"`
  on read results. Per-read network access on a `net=deny` capable host uses a
  human-approved signed network grant (or the pin-authorized confined-network
  envelope without signing when `net=allow` and `reveal` is false).
- `audit-level` and `audit-path` (optional) — how much the gate's audit log
  records and where it is written (default: all commands with output metadata,
  in `audit.log` in the gate directory).
- `xfer-box.key` and `xfer-id.key` — the host's keys for encrypted
  box-to-box `transfer`, present once transfer is set up for the host.

None of these locations can be overridden from the environment.

### Signed-write wire format

A write is carried as a single envelope prefixed to the command, of the shape:

```
SSHGATE_SIG:<signature>:<payload> <command>
```

The signed `payload` is a small JSON object — the command text plus an issued-at
timestamp and an expiry. The gate:

- decodes the envelope and re-marshals the payload to obtain the exact bytes that
  were signed,
- verifies the Ed25519 signature over those bytes against the deployed public
  key, then executes the command carried in the signed payload — integrity comes
  from the signature over those bytes, not from any comparison against the
  forwarded `SSH_ORIGINAL_COMMAND`,
- rejects malformed or non-positive timestamps, and rejects a token whose
  validity window (`exp − ts`) exceeds the maximum allowed lifetime, and
- rejects a token whose timestamp is more than 30 s ahead of the gate's clock
  (`now < ts − 30 s`), so a token is admissible for at most 330 s of gate time, and
- rejects an expired token (`now ≥ exp`). Expiry limits admission, not a command
  already running.

Only a payload that passes every check is executed. Because each command is
signed individually, the audit trail is per command even when many are approved
in one tap. The bounded validity window caps how long an approved signature
remains usable.

Denials are reported with conventional sysexits-style exit codes so the agent can
react precisely — for example, a missing signature or a host with no signer
public key is distinguishable from a bad or expired signature (the latter usually
clock skew or a stale approval; safe to retry once only when it was the first
executed step of a `run`/`run_batch` write — never re-run earlier executed
steps in a batch, and never retry `update_gate` exit 65).

---

## Read/write classification

The gate and the MCP share one classifier so that both agree on which commands
need approval (the signer signs what the MCP hands it; it does not classify).

The classifier is **fail-closed**: anything that is not affirmatively a known
read command is treated as a write and routed through approval. Pipes,
redirects, control operators (`;`, `&&`, `||`), command substitution, `sudo`
prefixes, and unknown binaries all collapse to *write* by design. Read status is
granted only to an allowlist of known-read binaries invoked with known-safe
flags.

### Known limitation

The classifier is a heuristic that reasons about `/bin/sh` syntax and about each
allowlisted tool's write/exec-capable flags. Because reads are ultimately handed
to a shell, this is an inherent arms race: an obscure flag or a shell-parsing
mismatch can let a command the classifier deemed "read" try to do more than
read. The default-deny structure holds — unknown binaries are always writes —
but per-tool flag enumeration cannot be proven complete against every tool on
every server.

SSHGate's answer is not a better parser but a wall behind it: the kernel read
jail below limits what a misjudged read can do on hosts that support it. The
fail-closed posture and a standing regression corpus remain the mitigation on
hosts without the jail.

---

## Read confinement (the kernel read jail)

Every command the classifier calls a read, signed or not, runs inside a kernel
jail with one profile, `ro-v1` (`src/gate/confine/`), when the host has both
unprivileged user namespaces that can mount and Landlock. The gate re-executes
itself to build the jail, and the jailed worker then runs `/bin/sh` with the
command. Inside the jail the command has:

- its own user, mount and IPC namespaces, but the host's PID namespace (so `ps`
  and `top` still show host processes);
- a read-only, `nodev`, `nosuid` view of the whole host filesystem, including
  `/proc`, `/tmp` and `/var/tmp`; mounts whose filesystem type is not on a
  reviewed read-safe list (FUSE, network filesystems, `overlay`, unknown types)
  are hidden behind empty covers where the jail can place one;
- a private 64 MiB `/dev/shm` as its only writable space (`TMPDIR` points
  there), discarded at exit;
- no capabilities (when SSHGate runs as root, the read keeps only
  `CAP_DAC_READ_SEARCH`, inside its own user namespace, so root can still read
  files across permission bits; `open_by_handle_at` is denied), `no_new_privs`,
  Landlock, and a seccomp filter that rules on every syscall (unknown syscalls
  get `ENOSYS`).

The jail checks the state it built before the command starts and refuses the
read if any check fails. A jailed read cannot change host files or file
metadata, reach local daemons over Unix sockets, or signal, trace or re-tune
other processes. Whether it can open TCP/UDP sockets is a per-host setting
(see [THREAT-MODEL.md](THREAT-MODEL.md)).

Every read attempts the jail; there is no separate probe. A setup failure that
comes from the host lacking the jail (user namespaces off, an AppArmor or LSM
refusal, a missing kernel feature) is *Absent*; anything else is *Failed*. On an
unpinned host an Absent jail runs the read classifier-only, and the audit log
says `enforcement: classifier`. A Failed jail, or any failure on a host pinned
with the `jail` file, refuses the read (exit 77, `read jail unavailable`); the
gate never re-runs a command the jail may have started. The operator runs
`~/.sshgate-gate/gate doctor` on the host to see which case applies.

A fixed allowlist of `systemctl` and `docker` read verbs that need a daemon
socket runs in a narrower form of the jail: Unix stream sockets (from Landlock
ABI 9 only to its pinned daemon; below ABI 9 to any socket the SSH user may
reach, and below ABI 6 abstract sockets too), `EXECUTE` only on the admitted
client and its interpreter, no `memfd`, never network. It runs shell-free, from
a fixed path, as a canonical command built from a typed flag grammar, with a
closed environment, after admission checks the client, its loader and the
daemon socket (THREAT-MODEL.md has the rules and residuals). Where an ordinary
read would run classifier-only (an unpinned host whose jail is Absent, the read
not required to run confined), a daemon read runs unjailed instead, with
network, keeping the grammar, admission and closed environment. Otherwise two
things deliberately stay outside the jail: signed writes; and the admin verbs
(`SSHGATE_REVOKE`, `SSHGATE_UPDATE`, `SSHGATE_XFER_*`). A jail problem never
blocks a signed write or an admin verb.

For a jailed read the gate returns the command's real exit code or signal when
the worker's status is known, also when the read was cancelled or the client went
away. If the status is unavailable (for example the read was cancelled before the
jail reported it), the gate returns 143 on cancellation and otherwise the jail
shim's status. The audit record keeps
process status, output delivery and cleanup outcome as separate fields. The
accepted residual risks of the jail are listed in
[THREAT-MODEL.md](THREAT-MODEL.md) §"The kernel read jail".

---

## Inline secret redaction

Command output can contain secret-shaped strings — private keys, tokens,
passwords in config dumps. The gate redacts these inline as it streams output
back — for reads and writes alike — so secrets are scrubbed before they ever
reach the agent's context. The only bypass is a human-approved secret-reveal
carried in a single signed command. Redaction runs in the gate itself; it is
part of the remote-side trust boundary, not a client-side courtesy.

---

## Provisioning: control plane vs data plane

SSHGate draws a deliberate line between **defining** which machines the agent may
reach and **operating** within those machines.

- **Provisioning is the control plane and is human-only.** There is no agent tool
  to add a server. A human registers a machine with the `sshgate` CLI at a
  terminal:
  1. `sshgate pubkey` prints SSHGate's dedicated public-key line.
  2. The human pastes that line into the target's `~/.ssh/authorized_keys`
     out-of-band, using existing admin access to the box.
  3. `sshgate add <alias> <user@host>[:port] [--read-only]` connects with
     SSHGate's own key, installs the gate, and rewrites the pasted plain line
     into the locked `command="~/.sshgate-gate/gate"` forced-command entry. The
     alias is recorded in the local server registry that the MCP reads.

  Keeping provisioning off the agent surface means the agent can never expand its
  own reach. It only ever operates within boundaries a human established.

- **Operating is the data plane and is the agent's surface.** The MCP exposes
  exactly thirteen tools:

  | Tool | Purpose | Reason |
  |---|---|---|
  | `run` | Run one command on a registered server. Reads run immediately; writes, reveals, and signed `network:true` reads request approval, then run (non-reveal `network:true` on a capable allow-pinned host uses the pin-authorized envelope without signing; writes can submit asynchronously via Linux `sshgate-executor` when `async:true`). | Required for writes, reveals and `network:true` reads (1–500 bytes, single line, shown as unverified); none for plain reads |
  | `run_batch` | Run several commands; writes bulk-approve together in one Telegram tap (or submit asynchronously via Linux `sshgate-executor` when `async:true`). `stop_on_error` defaults to true for a batch containing any write and to continue-on-error for an all-read batch (override explicitly). | Required when the batch contains any write (one reason covers the batch); none for all-read batches |
  | `list_servers` | List the registered server aliases (each with its `read_only` tier). | None |
  | `status` | Report signer health, v2 approval queue summary (per-view counts + oldest pending age), optional executor health and job queue summary, and per-server reachability (each with its `read_only` tier). | None |
  | `ping` | Probe reachability of ONE named server (short `SSHGATE_OK` check) and refresh its `SSHGATE_JAIL` capability snapshot. READ-class — no approval, no signer, no fan-out across every server. | None |
  | `revoke_server` | Uninstall the gate from a server (itself an approved action). Result carries `execution_status`. | Required |
  | `request_grant` | Request a standing grant so matching writes auto-sign for a window (≤ 24h); the human must approve a distinct "STANDING GRANT" Telegram message — the agent can only request, never self-grant. | Required |
  | `revoke_grant` | Drop a server's standing grant so writes prompt again. De-escalation only — always safe, needs no approval. | None |
  | `list_grants` | List the live standing grants the signer currently holds (optionally filtered to one alias). Read-only, no approval — used to reconcile true grant state after a `request_grant` whose approval may have timed out. | None |
  | `update_gate` | Request a signed, in-place update of the gate binary on an already-registered server. The agent supplies only the alias and a one-line `reason` (never bytes or a hash); the MCP hashes the operator's locally-staged gate binary and the human must approve a distinct "GATE BINARY UPDATE" Telegram banner bound to that exact SHA-256. Fail-closed (hash mismatch / wrong-arch binary / Tier-1 all refuse and write nothing), signed, and audited; onboards no new server (so it can't expand the agent's reach) and a standing grant never auto-signs it. Result carries `execution_status`. | Required |
  | `transfer` | Move a secret file between two registered servers end-to-end encrypted through the gate under one human approval. The agent supplies only aliases + absolute paths (never keys, fingerprints, or an id); the MCP relays only ciphertext (SEND stdout → RECV stdin), so the plaintext never reaches the agent or any log. A standing grant can never auto-sign it, and read-only (Tier-1) servers are refused before any tap. Requires the local Tier-2 Telegram signer (the hosted Tier-3 signer fails closed on transfers). Result carries `execution_status`. | Required |
  | `await_approvals` | Inspect or wait (0..55 s) for 1..100 approval request IDs and collect stored execution results. Read-only: never signs, claims, or executes; terminal results are idempotently repeatable. | None |
  | `list_pending_approvals` | List owned, non-terminal approval requests (sync and async) joined with `sshgate-executor` job state, oldest-first. Read-only; never returns signatures or raw secrets. | None |

  There is intentionally no provisioning tool here. If asked to add a server, the
  agent directs the human to the CLI steps above.

For reads the MCP SSHes directly and returns output. For writes it assembles a
v2 approval draft, submits it to the signer (directly for synchronous tools, or
through the Linux `sshgate-executor` user service when `async:true`), waits for
the operator's decision, claims short-lived signatures only after approval is
audited, executes over SSH, and reports the client-observed outcome back to the
signer. When several writes are queued together they share one approval card
while each command stays individually signed.

### Durable approval lifecycle, retention, and storage bounds

Approval records persist across signer restarts (on Linux; macOS local signer
keeps v2 records in memory only) and follow write-once facts with bounded
storage:

- **Local signer (`[approvals]` in `config.toml`):**
  - `journal_root` (default `<dir of paths.key>/approvals`) — single-owner
    local directory (`flock`-locked, mode `0700`).
  - `pending_validity` (default `24h`, range `5m..168h`) — maximum lifetime of a
    pending async request (synchronous calls request `300s`).
  - `report_horizon` (default `24h`, range `1h..168h`) — time after the last
    signed window ends before an unreported claimed job provisionally displays
    as `unreported` (a later report still lands while the header is retained).
  - `retention` (default `168h` / 7 d, range `1h..168h`) — age from decision at
    which settled, fully audited records shed their payloads (local record
    deletion runs at the fixed `168h` / 7 d max age or under the 65,536-record
    cap, never before `submit_not_after + 24h`).
  - Caps: ≤100 live/principal, ≤256 live total, ≤512 full-payload records,
    96 MiB reserved payload budget, ≤65,536 total records.
- **Hosted signer (`sshgate-signer-server` CLI flags):**
  - `--approval-validity` (`24h`), `--approval-report-horizon` (`24h`),
    `--approval-retention` (`168h`), `--approval-max-age` (`0` = keep terminal
    headers indefinitely; set positive to enable eligible deletion past
    `submit_not_after + 24h`), `--approval-max-full-rows` (`4096`),
    `--approval-max-rows` (`200000`), `--legacy-v1-pending-ttl` (`24h`).
  - E59 queue metrics are emitted via `status` (bounded list probe) and
    structured daemon log lines (local signer, executor, and hosted worker); no
    new HTTP endpoint is added.
- **Local async executor (`sshgate-executor`):**
  - Stores job records in `$XDG_CONFIG_HOME/sshgate/executor/` and raw output
    bodies beside them in `executor-bodies/` (both single-owner `flock`-locked
    local directories).
  - Caps: ≤100 live jobs, 256 MiB reserved storage budget, ≤10,000 job files.
    Bodies are removed 7 d after `final_at` (or under budget pressure once
    delivered ≥24 h earlier); job files are deleted 30 d after `final_at` (or
    earlier under count pressure) once final, bodies removed, report settled,
    and past `submit_not_after + 24h`.

### Integrator note for embedders of `pkg/signerkit` (E23)

Applications embedding `pkg/signerkit` with a custom `AuditSink` must inspect
the optional `Approval` (`*approvalplan.AuditMetadata`) field rather than
assuming every callback represents a custody decision:

- A `Verdict` event whose `Approval != nil && Approval.Replay` is set is an
  **inert** duplicate or refused vote (`vote_replay`, `vote_duplicate`,
  `vote_refused`, `legacy_vote_*`), **never** a resolution. Any `AuditSink`
  that counts approvals or denials must skip replay lines.
- A `Call` event whose `Lifecycle` begins with `approval-` records an
  approval-lifecycle transition (submission, assist, decision, cancel, expiry,
  report), **not** key custody or signature minting.
- On the local `AuditLog` file sink, approval-lifecycle and inert replay lines
  use `status: "approval-<transition>"` (and on `AppendOnlySink`, kind
  `"verdict_inert"` for replays) so ordinary `"approved"` / `"denied"` counters
  never miscount replays.

---

## Install tiers

The three tiers below share the same signed-command wire format, timeout chain,
and audit seam. The strength of approval depends on where the signer runs
relative to the agent, not merely on which interface presents an approval. For
the full reasoning, see [approval-architecture.md](approval-architecture.md).

- **Tier 1 — read-only.** The gate is deployed to each remote, but **no** signing
  public key is uploaded. Reads work; every write is denied at the gate. No
  Telegram bot, no signer daemon, no `sudo` required. This is the fastest install
  and the natural starting point. Here the classifier is the only thing deciding
  what runs, so the read jail matters most on Tier-1 hosts.

- **Tier 2 — local Telegram signer (signed-write).** A signer daemon runs on the
  operator's machine under a dedicated Unix user, holding the master signing key
  and the bot token. Writes are approved with one tap on Telegram and then
  signed. This is a same-machine safety rail with the documented privileged-agent
  caveat, not a hard boundary.

- **Tier 3 — hosted signer (separate machine).** The intended deployment runs
  the signer on a separate host the agent cannot reach, giving the hard boundary
  against a privileged laptop-side agent once its policy-authority work and
  release gates close. The repository's foundation includes the hosted web UI,
  TOTP/WebAuthn, N-of-M approval, and centralized audit, but it is not yet a
  release-ready boundary. Hosted Telegram remains deferred. This tier is the
  recommended future investment where a hard guarantee is required; its open
  release work is tracked in [ROADMAP.md](ROADMAP.md).

---

## What the design protects against, and what it does not

**Protected:**

- The agent cannot run a write on any server without a valid signature, and it
  cannot mint one on a server with no deployed signing key (read-only hosts).
- The pinned forced command means the SSHGate key can only invoke the gate —
  never a shell or arbitrary program — and OpenSSH enforces this server-side.
- An *unprivileged* rogue agent on the operator's machine cannot read the signing
  key, trace the signer, or impersonate the operator on Telegram.
- Command output is redacted of secret-shaped strings before it reaches the
  agent (reads and writes alike; only an approved secret-reveal bypasses it).
- A bounded signature validity window caps the lifetime of any approved write.
- On a host with the read jail, a command that runs as a read cannot change host
  files, reach Unix-socket daemons, or touch other processes, even if the
  classifier misjudged it.

**Not protected (be honest about it):**

- On the same machine (Tier 2 local signer), a *privileged* rogue
  agent that can escalate to root or to the signer's user can read the key and
  forge approvals. The same-machine tier is a safety rail against mistakes and
  naïve injection, not a wall against a determined privileged adversary. After
  its release gates close, use the hosted signer (Tier 3) when a hard guarantee
  is required.
- The read/write classifier is a fail-closed heuristic over shell syntax;
  obscure tool flags or shell-parsing mismatches remain a residual risk on the
  read path. On a host with the read jail the damage is bounded by the jail; on
  a host without it, only default-deny and the regression corpus stand in the way.
- Where a read has network (a host without the jail, or one that allows it), it
  can send data out or ask a local TCP service to change state. Reads can also see anything the SSH user
  can read. See [THREAT-MODEL.md](THREAT-MODEL.md) for the jail's full residual
  list.
