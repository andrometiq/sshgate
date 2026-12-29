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
   `SSHGATE_SIG` envelope that verifies against the signing public key (or
   versioned key set) deployed to the host, passes host-binding and window
   checks, and is admitted once through the gate's nonce ledger. Anything else
   is denied.

**(v0.4 GNK-1)** Beyond its append-only audit log, the gate keeps its **nonce
ledger** (`nonces.ledger`), which enforces single-use admission for signed
commands (v1 and v2), and — when the read lease is enabled (`lease.pub`
present) — `lease.cut` beside it to record the latest lease cutoff time. Its
classifier is compiled in. The gate directory (`~/.sshgate-gate/`) holds static
operator files (changeable only with shell access, an approved signed write, or
— for `gate.pub` — a signed `SSHGATE_KEYSET` update) plus those state files:

- `gate.pub` — the signing trust anchor. **(v0.4 GNK-1)** It may be either a
  legacy single Ed25519 public key (raw 32 bytes or PEM, treated as `seq 0` with
  one `sign` key) or a **versioned keyset document** (`format:
  "sshgate-keyset-v1"`, strict JSON with `DisallowUnknownFields`, no trailing
  data, ≤ 4096 bytes, monotonic `seq` in `1..2^53`, 1 to 4 keys with at least
  one `sign` key, roles `sign` and `lease` only, canonical standard base64
  32-byte `pub`, derived 16-hex `kid = hex(sha256("sshgate-sig\x00kid-v1\x00" ‖
  pub))[:16]`, no duplicate `pub` or `kid`). On a read-only (Tier-1) host it is
  absent, so writes can never be authorized there regardless of what the client
  sends. `lease` keys verify nothing: the role is unused, as the read lease has a
  file of its own (`lease.pub`). A low-order public key (one of the eight points whose
  order divides 8, in any encoding) is refused in a key set document, an update
  and a digest: anyone can make a signature that verifies under such a key. A
  legacy `gate.pub` that holds one still loads for commands, but its status probe
  and every update fail. `gate.pub.lock` is the empty flock file used by
  `SSHGATE_KEYSET`, and by `SSHGATE_UPDATE` for a binary that cannot read a key
  set.
- `nonces.ledger` (and fallback `/tmp/.sshgate-ledger-<uid>`) — **(v0.4 GNK-1)**
  the gate's single-use nonce ledger. Each location is a preallocated
  262,208-byte regular file (mode `0600`, owned by the gate uid, `nlink == 1`):
  a 64-byte checksummed header followed by 4,096 × 64-byte aligned, checksummed
  slots. Creation writes real zeros to a sibling `.nonces.ledger.<rand>.tmp`
  file (best-effort `FS_NOCOW_FL` while empty; stale temps older than 1 hour
  are removed), `fsync`s it, publishes it atomically without replacement via
  `link` (or `renameat2(RENAME_NOREPLACE)` where `link` is unsupported), and
  `fsync`s the directory; admissions then overwrite expired slots
  (`|now − admitted_at| ≥ 360 s`) in place with one 64-byte `pwrite` +
  `fdatasync` and never grow the file.
  - **Early creation:** `nonces.ledger` is created best-effort inside `run()`
    just before returning exit 0 (after flushing output, excluding
    `SSHGATE_REVOKE`) and on exit-0 `doctor` / `doctor --pin` runs, so the file
    is already preallocated before the filesystem can fill; creation errors are
    ignored and never affect reads or non-zero exits. It is skipped when the
    gate dir belongs to another uid, so `sudo gate doctor` never leaves a ledger
    that the gate's own user cannot open.
  - **Fallback ledger:** `/tmp/.sshgate-ledger-<uid>` (fixed path, never read
    from `TMPDIR`) keeps signed commands working when the home ledger is
    read-only, unwritable (`EROFS`/`ENOSPC`/`EDQUOT`/`EPERM`), unlockable
    (`ENOLCK`), damaged, or absent and uncreatable, but not when a write to it
    fails with `EIO`. A foreign, non-regular or unreachable fallback file, one
    whose mode is not `0600`, or a mount at its path, is ignored in home mode so
    another local user cannot block signed commands. The gate decides this
    before it opens the file, from an `O_PATH` descriptor: `openat2` with
    `RESOLVE_NO_XDEV`, or, where `openat2` is missing, the `mnt_id` of the file and
    of its directory in `/proc/self/fdinfo`. Temp names are examined in the same
    way, and a fallback that could not be examined later is not created. The
    exceptions (a private file of the account moved there, an unreadable
    `fdinfo`) are in `THREAT-MODEL.md`, T2(f).
  - **Replay floors:** three floors protect records lost to restarts, damage, or
    corruption (each refuses `ts ≤ floor + 30 s` and heals within 330 s):
    - **boot floor** (`time.Now() − CLOCK_BOOTTIME`), covering records lost to a
      kernel restart or wiped `/tmp`;
    - **damage floor** (`min(ctime, now)` of an unusable or unreadable owned file,
      persisted once with an `(inode, ctime)` stamp into the other file's header);
    - **header floor** (stored in a ledger header — written and `fsync`ed with
      `floor = now` *before* any slot is zeroed during an in-place rebuild of a
      corrupt file, or carrying a persisted damage floor; rewritten to `now` and
      synced if ahead of `now` after a backward clock step, or stored once in the
      other ledger if this file cannot be written).
- `jail` (optional, created automatically on fresh `sshgate add` unless
  `--accept-classifier-only` is passed on a genuine Absent host) — the jail
  pin: reads never run outside the jail, and it sets whether ordinary jailed
  reads get network (`net=deny` or `net=allow`; jailed `systemctl`/`docker`
  daemon reads never get network even under `net=allow`). A damaged pin denies
  reads, and so does a leftover `jail-floor` from 0.1.x when there is no `jail`
  pin. Host capability observations (`SSHGATE_JAIL`) are refreshed by `status`
  and `ping` and stored with a `probed_at` timestamp, separately from write
  tier (`read_only`) and separately from per-command `enforcement: "unknown"`
  on read results; **(v0.4 GNK-1)** `SSHGATE_JAIL` also reports `"sig_v2": true`
  (whether or not a read jail is present) so the MCP can detect pre-v0.4 gates
  before spending an approval tap (`gate_update_required`), and `"account"`, the
  login name that the gate runs as, always present and empty when `LOGNAME` is.
  If that is not the registered user, the MCP refuses before the tap too
  (`account_mismatch`). Per-read network
  access on a `net=deny` capable host uses a human-approved signed network grant
  (or the pin-authorized confined-network envelope without signing when
  `net=allow` and `reveal` is false).
- `audit-level` and `audit-path` (optional) — how much the gate's audit log
  records and where it is written (default: all commands with output metadata,
  in `audit.log` in the gate directory).
- `lease.pub` (optional) — **(v0.4)** the public lease keys of up to four signers,
  one per line, 64 lowercase hex characters each. While the file is there, every
  unsigned read needs a read lease (below); if it is damaged or others can write
  it, all of them are refused. Beside it the gate keeps `lease.cut`, the time of the
  last revoke that a lease told it of, and the lock file `lease.cut.lock`.
- `xfer-box.key` and `xfer-id.key` — the host's keys for encrypted
  box-to-box `transfer`, present once transfer is set up for the host.

None of these locations can be overridden from the environment.

### Keyset management verbs and downgrade guard (v0.4 GNK-1)

- **`SSHGATE_KEYSET`** — signed one-line update verb
  (`SSHGATE_KEYSET <b64url(update payload)> <kid>:<b64url(sig)>...`), dispatched
  after keyset load and before the signed/unsigned split while holding
  `flock(<gateDir>/gate.pub.lock)`. Tier-1 hosts (absent `gate.pub`) refuse it
  with exit 77 so it can never perform an in-place tier flip. Under the lock,
  the gate reloads `gate.pub`, parses the line strictly (≤ 8192 bytes, ≤ 8
  signatures, no duplicate `kid`, strict JSON payload with no trailing data),
  checks `host`, `user` (required; the account the gate runs as, `LOGNAME`),
  `prev_seq == current.seq`, `prev_digest == Digest(current)`,
  `seq == prev_seq + 1`, new-keyset validity, the admission window
  (`ts − 30 s ≤ now < exp`, `exp − ts ≤ 300 s`), and fixed roles for keys
  retained across sets. Every signature must verify over
  `sigwire.KeysetSigningBytes` (the `keyset` context) against `current ∪ new`,
  satisfying both **authority** (at least one `sign` key present in both current
  and new sets) and **possession** (every newly added key). A first key set (the
  current `gate.pub` is legacy) also needs an installed gate binary with the
  capability marker below: without it exit 65, unreadable exit 70. On success the gate
  writes canonical JSON via `gate.AtomicReplace` (mode `0644`), audits as a
  signed write, and prints `SSHGATE_KEYSET_OK seq=<n> digest=<hex>` (exit 0).
  Validation or signature refusal exits 65 and writes nothing; I/O failure exits
  70 and leaves the old file intact. Keyset updates are **not** ledgered because
  `prev_seq`, `prev_digest`, and `seq + 1` already make every update single-use.
- **`SSHGATE_KEYSET_STATUS`** — unsigned, unaudited probe handled before the
  main key load (like `SSHGATE_JAIL`). A gate older than v0.4 doesn't know it and logs
  it as a denied write. It prints one JSON line reporting
  `format` (`absent|legacy|keyset`), `seq`, `digest`, `keys` (`[{kid, role}]`),
  `ledger` (`home`, `fallback`, `live_records`, `floor`), `account` (as in
  `SSHGATE_JAIL`) and `lease` (`state`: `off`, `on` or `damaged`, and the key ids
  in `lease.pub`), or `{"error":"…"}` with exit 70 on a load error. The ledger part is what the next admission would
  find. Reading it repairs nothing, waits for no lock and holds none. The error
  names no path.
- **Gate downgrade guard (`SSHGATE_GATE_CAPS{keyset1}`):** v0.4+ gate binaries
  embed the capability marker `SSHGATE_GATE_CAPS{keyset1}`, which the gate
  searches for as those exact bytes anywhere in the binary. While `gate.pub` is in keyset format,
  `SSHGATE_UPDATE` refuses any binary lacking the marker (exit 65, leaving the
  existing gate intact); on a legacy `gate.pub`, any approved binary still
  installs. `gate.pub` is read again after the binary has arrived. For a binary
  without the marker, the gate takes `gate.pub.lock` before that read and holds it
  until the binary is replaced (lock failure: exit 70, nothing changed). A first
  key set checks the installed binary under the same lock, so whichever of the two
  comes second is refused. A binary with the marker takes no lock, so a filesystem
  without locks never blocks its update. `THREAT-MODEL.md`, T5 has the residual.
  In the same way, while `lease.pub` exists, an update to a binary without the marker
  `SSHGATE_GATE_CAPS{lease1}` is refused: it would let every read run again.
- **Who sends an update:** only `sshgate keyset init | switch | prune`, a command
  for humans. Each server's change is one step of an approval record, up to 32
  servers in one approval, and the signer signs it at pickup. Steps:
  [`install-step-by-step.md`](install-step-by-step.md#replace-the-signing-key).
  Limits: `THREAT-MODEL.md`, T8.

### Signed-write wire format

A write is carried as a single envelope prefixed to the command, of the shape:

```
SSHGATE_SIG:<signature>:<payload> <command>
```

The signed `payload` is a small JSON object — the command text, issued-at
timestamp, expiry, nonce, optional host/reveal/net flags, and **(v0.4 GNK-1)**
four additive `omitempty` fields for envelope v2: `v` (`0` = legacy v1; `2` =
v2), `ctx` (signing context, v2 only), `kid` (16-hex derived key ID, v2 only) and
`user` (the login account on the host, v2 only: 1 to 64 printable ASCII bytes
without space, quote, backslash, `<`, `>` or `&`). `DecodeSigned` rejects any
other `v`, a v1 payload carrying `ctx`, `kid` or `user`, and a v2 payload without
`user`. One shared helper (`sigwire.SigningBytes`) owns the signed byte
construction:

- **v1 (legacy):** `v` omitted (0), `ctx`, `kid` and `user` empty; signed bytes are
  `json.Marshal(payload)` (first byte `{`). Verified against any `sign` key in
  `gate.pub` (never `lease` keys). Kept for legacy non-pickup drafts, legacy
  socket `sign`/`transfer` (including signed network reads), and admin verbs
  (`SSHGATE_UPDATE`, `SSHGATE_REVOKE`, so pre-v0.4 gates remain updatable and
  revocable in band). It names no account, so it is valid for every account of
  the host that trusts the signer, and the approval card says so. A v0.4 gate
  therefore runs only admin verbs and signed network reads on one.
- **v2 (v0.4 GNK-1):** `v == 2`, `ctx` from the context table below, 16-char
  lowercase hex `kid`, a `user`, and a 22-char URL-safe base64 `nonce` (16 bytes). Signed
  bytes are `"sshgate-sig\x00" ‖ ctx ‖ "-v2\x00" ‖ u64be(len(p)) ‖ p`, where
  `p = json.Marshal(payload)` includes `v`, `ctx`, `kid`, and `user` (first byte `s`,
  disjoint from v1 `{` and policy manifests `sshgate-policy\x00`). Emitted for
  v0.4 pickup records (`plan.MintAtPickup`) on execution and transfer steps via
  `sigwire.ExpectedEnvelope(cmd, pickup)`.

| Context (`sigwire.Context`) | Carried in | Inner command | Key role |
| --- | --- | --- | --- |
| `exec` | v2 `SSHGATE_SIG` | anything not starting `SSHGATE_` | `sign` |
| `admin` | v2 `SSHGATE_SIG` | exactly `SSHGATE_REVOKE`, or `SSHGATE_UPDATE ` prefix | `sign` |
| `xfer` | v2 `SSHGATE_SIG` | `SSHGATE_XFER_` prefix | `sign` |
| `keyset` | `SSHGATE_KEYSET` verb only | n/a | `sign` (authority), any role (possession) |
| `lease` | the read lease: signed by the signer's lease key (`SSHGATE_LEASE:`, below) | n/a | none: the keys of `lease.pub` |
| `lease-use` | one use of a lease: signed by the program that asked for it | the exact command after the lease | none: the key named in the lease |
| `manifest` | reserved (refused by this gate) | n/a | `sign` |

The gate:

- decodes the envelope and constructs `sigwire.SigningBytes(payload)` (re-marshaling
  the payload to obtain the exact signed bytes),
- for v2, looks up `kid` in the loaded key set, requires the key's role to
  permit `ctx`, and requires `payload.ctx == sigwire.ContextFor(payload.cmd)`
  (refusing `keyset`, `lease`, `lease-use` and `manifest` inside `SSHGATE_SIG`),
- verifies the Ed25519 signature over those bytes against the resolved key (or
  against any `sign` key for v1), then executes the command carried in the
  signed payload — integrity comes from the signature over those bytes, not from
  any comparison against the forwarded `SSH_ORIGINAL_COMMAND`,
- rejects malformed or non-positive timestamps, and rejects a token whose
  validity window (`exp − ts`) exceeds the maximum allowed lifetime,
- rejects a token whose timestamp is more than 30 s ahead of the gate's clock
  (`now < ts − 30 s`), so a token is admissible for at most 330 s of gate time,
- rejects an expired token (`now ≥ exp`). Expiry limits admission, not a command
  already running,
- **(v0.4)** for v2, compares `user` with its own account last, after the host
  binding. The account is `LOGNAME`, which sshd sets to the login name; an empty
  one refuses every v2 envelope. This comes before the ledger, so a refusal uses
  nothing up (exit 65, `signed payload account does not match this gate's
  account`), and
- **(v0.4 GNK-1)** after signed-envelope and net-grant refusals and before any
  dispatch, admits the signature once through the nonce ledger (keyed by
  `sha256("sshgate-ledger-v1\x00" ‖ SigningBytes(payload))`) and re-checks
  `now < exp` after the record is durable. Unsigned reads, `SSHGATE_READ1`
  envelopes, read leases, and `SSHGATE_KEYSET` updates are not ledgered.

Only a payload that passes every check is executed. Because each command is
signed individually, the audit trail is per command even when many are approved
in one tap. The bounded validity window and single-use nonce ledger together
prevent signature reuse within the window as well as after expiry.

Denials are reported with conventional sysexits-style exit codes so the agent can
react precisely — for example, a missing signature or a host with no signer
public key (exit 77) is distinguishable from a bad or expired signature (exit 65
with the gate's own refusal line, as a command can exit 65 too; safe to retry once only when it was the first executed step of a `run`/`run_batch`
write — never re-run earlier executed steps in a batch, and never retry
`update_gate` exit 65). **(v0.4 GNK-1)** Exit 65 with `signature already used`
or `signature predates a ledger reset` means the signature was already seen or
predates a boot/damage/rebuild floor — the command may already have run, so the
MCP maps it to non-retryable `signature_already_used` (never retryable
`bad_signature`). Two more v2 refusals are not retryable: `unknown signing key id`
(`signer_key_not_accepted`: the server does not accept the signer's current key)
and the account text above (`account_mismatch`). A v0.4 gate also refuses a v1
signature for anything but an admin verb or a network read; that text holds its
own remedy, because the client that gets it is an older one. A v1 signature by a key that the
server does not accept gives only `signature verification failed`, the same as a
damaged one. Exit 70 also reports a full or unavailable nonce ledger.

### The read lease (v0.4)

A server that has `lease.pub` runs an unsigned read only with a lease, one word in front
of the command:

```
SSHGATE_LEASE:<payload>.<signer's signature>.<holder's signature> <command>
```

- **The payload** names a host key fingerprint of the server, the account, the machine
  that got the lease, the holder's public key, two times at most 15 minutes apart, and the
  time when the hosted signer last revoked a machine or gave one a new key. The signer
  signs the payload with `lease.key`, a key of its own; the holder signs the payload with
  the exact command after the space.
- **The signer** hands leases out without an approval (`read_lease_v2`), to a caller that it
  accepts, for a server on its list, unless reads are stopped (`/live` in Telegram). A
  local signer that forwards to a hosted one passes the request on.
- **The client** (`src/mcp/ssh/lease.go`) asks each gate once per process whether it wants
  leases. It keeps lease and key in memory only, asks for a new lease before a read when
  the last one is older than a minute, and waits at most 3 seconds for the signer. While
  the signer doesn't answer, it goes on with the lease that it has. After a refusal it
  drops the lease.
- **The gate** cuts the lease off before it does anything else with the line, so it is
  neither in the audit log nor in the command's environment. It checks both signatures,
  host, account and clock (`iat - 300 s <= now < exp`), then refuses a lease that is not
  newer than the latest revoke time that it has seen. It keeps that time in `lease.cut`. A
  kept time more than 5 minutes ahead of its own clock counts as damaged. A read that is
  still running when its lease ends is ended.
- **Exit code 77** for both. A refusal is one line, `gate: read lease refused: ...`, and
  nothing ran. A read ended by its lease has printed its output so far, then
  `gate: read stopped: its lease ended; ...`. The audit rows have the `deny_reason`
  `lease:refused` or `lease:ended`, and the machine in `lease_by`; a refused row has it
  only if the lease was older than the last revoke.
- **No lease is needed** for signed commands, `SSHGATE_KEYSET`, the empty probe,
  `SSHGATE_VERSION`, `SSHGATE_JAIL`, `SSHGATE_KEYSET_STATUS` and the one command that reads the
  public host keys (`sigwire.NeedsLease`; gate and client both use it).

How to turn it on and off, and what it costs:
[`install-step-by-step.md`](install-step-by-step.md#turn-on-the-read-lease). Its limits:
`THREAT-MODEL.md`, T11.

### An agent asks the signer itself (v0.4)

An agent that has only a shell and `ssh` asks for one signature, waits for the approval,
picks the signed line up and sends it over ssh. It classifies nothing: the gate's refusal
of the unsigned command tells it to ask (`sigwire.GateWriteHelp`).

- **Three ways in, one package** (`src/signask`): `sshgate sign`, `pickup` and `cancel`; the
  tools `request_signature`, `pick_up_signature` and `cancel_request` over stdin/stdout
  (`sshgate-mcp --signer`); the same tools at `POST /mcp` of the hosted signer, for keys made
  with `--for-agent`.
- **The request** (`approval_ask_v2`) names a server, the command and a reason. The signer
  writes the draft from its list (`serverlist.AskDraft`): a job with one signed step,
  coordinator `agent`, signed at the pick-up. The list must be in force, so a change of the
  server's entry ends the request. An ordinary submit with this coordinator is refused.
- **The ticket** is the request's ID and claim token. It alone leads back to the request,
  and only for the login or key that asked. `approval_cancel_v2` takes the request back:
  a waiting one is canceled, an approved one revoked.
- **What is different from a job:** 15 minutes to pick up instead of 60 seconds, no
  standing grant, no report (`picked_up` is the last status), and at most ten requests of
  one caller that are open, or younger than 10 minutes and not picked up
  (`approvalplan.AskRoom`).
- **What comes back is checked** before anything is printed or started: it must be one line
  for this command that has not ended. If there is none, `sshgate sign` never starts the
  program after `--`. Without a program, it prints `SSHGATE_SIG:none` for the script,
  which every gate refuses.

How to set it up: [`install-step-by-step.md`](install-step-by-step.md#an-agent-with-only-ssh).
What it costs and its limits: `THREAT-MODEL.md`, T12.

### The AI check of a standing grant (v0.4)

A standing grant can carry `instructions`, one line that the person approves with it. An AI
compares each request under such a grant with them, before the grant approves it.

- **When:** at the submit, if a live grant with instructions covers the request. The record gets
  `grant_check` with the state `checking`. It is not approved yet, a claim gets `not_ready`, and
  no card goes out. The check has 15 seconds, then the record's own clock closes it.
- **What the provider gets** (`pkg/signerkit/assist`): the redacted reason and commands, and
  the instructions from the grant's stored record. The secret filter hides more from it than from
  the person (`redact.ProviderSpans`).
- **Who judges:** fixed rules (`approvalplan.JudgeCheck`), not the AI. `clear` needs the
  instructions `followed`, the reason `aligned` or `partial`, no mismatch listed, no concern
  marked `high`, and nothing hidden from the AI. The grant must still be live and still cover the
  request. Only then it approves, and the claim looks at the check once more before it signs.
- **Everything else goes to a person:** `veto`, `unsure`, `unusable` (an answer without a usable
  form), `unavailable` (no answer) and `ended` (the grant ended meanwhile). The state is written
  once, and the card says it first.
- **Limits:** the fifth stop (`veto`, `unsure` or `unusable`) ends the grant, and so does the
  twentieth `unavailable`. A stop that a person approves is taken off the count. Three checks can
  run at once; with all three busy, the submit answers `busy`, and the client sends it again.
- **What the agent hears:** the state, and that a person has been asked. It doesn't get the AI's
  own words, because they would teach a misled agent how to word it better.
- **Without a provider** the signer refuses a grant with instructions (`ai_check_unavailable`).
  Under a grant without instructions it sends nothing to a provider.

The same answer format gives the advice on every other card: whether reason and commands match, and
up to four places where they don't. The signer looks for each quote in the commands
itself, so a quote that is nowhere in them points to no command. How to use it:
[`install-step-by-step.md`](install-step-by-step.md#a-standing-grant-that-an-ai-checks). Its limits:
`THREAT-MODEL.md`, T13.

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
     alias is recorded in the local server registry that the MCP reads. Since v0.4,
     a signed-write `sshgate add` ends with an enrollment approval card
     for the server and its transfer keys (or all of `servers.json` while
     server-name checks are off), and `sshgate add --read-only` asks for nothing
     and prints `sshgate servers enroll <alias>`. Existing servers are enrolled
     with the human-only `sshgate servers enroll` command, and servers are
     removed from the signer's list only at the signer (`/servers` in Telegram
     or the hosted Servers page).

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
  | `request_grant` | Request a standing grant so matching writes auto-sign for a window (≤ 24h); the human must approve a distinct "STANDING GRANT" Telegram message — the agent can only request, never self-grant. Since v0.4 with optional `instructions`: an AI at the signer then checks each request under the grant against them and can stop it. | Required |
  | `revoke_grant` | Drop a server's standing grant so writes prompt again. De-escalation only — always safe, needs no approval. | None |
  | `list_grants` | List the live standing grants the signer currently holds (optionally filtered to one alias). Read-only, no approval — used to reconcile true grant state after a `request_grant` whose approval may have timed out. Since v0.4 it also shows a grant's `instructions`. | None |
  | `update_gate` | Request a signed, in-place update of the gate binary on an already-registered server. The agent supplies only the alias and a one-line `reason` (never bytes or a hash); the MCP hashes the operator's locally-staged gate binary and the human must approve a distinct "GATE BINARY UPDATE" Telegram banner bound to that exact SHA-256. Fail-closed (hash mismatch / wrong-arch binary / Tier-1 all refuse and write nothing), signed, and audited; onboards no new server (so it can't expand the agent's reach) and a standing grant never auto-signs it. Result carries `execution_status`. | Required |
  | `transfer` | Move a secret file between two registered servers end-to-end encrypted through the gate under one human approval. The agent supplies only aliases + absolute paths (never keys, fingerprints, or an id); the MCP relays only ciphertext (SEND stdout → RECV stdin), so the plaintext never reaches the agent or any log. A standing grant can never auto-sign it, and read-only (Tier-1) servers are refused before any tap. Requires the local Tier-2 Telegram signer (the hosted Tier-3 signer fails closed on transfers). Result carries `execution_status`. | Required |
  | `await_approvals` | Inspect or wait (0..55 s) for 1..100 approval request IDs and collect stored execution results. Read-only: never signs, claims, or executes; terminal results are idempotently repeatable. | None |
  | `list_pending_approvals` | List owned, non-terminal approval requests (sync and async) joined with `sshgate-executor` job state, oldest-first. Read-only; never returns signatures or raw secrets. | None |

  The signer has three tools of its own, for agents that send the signed line
  themselves (see "An agent asks the signer itself"). They are not part of this server.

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

- **Tier 3 — hosted signer (separate machine).** The signer runs on a separate
  host the agent cannot reach. This gives the hard boundary against a privileged
  laptop-side agent, as long as the person approves from a device that the agent
  doesn't control. It has web pages for the approvals, sign-in with one-time codes
  or passkeys, N-of-M approval and a central audit. It has no Telegram, and refuses
  grants, reveals, signed network reads and transfers. Setup and limits:
  [`src/signer-server/README.md`](../src/signer-server/README.md).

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
- A bounded signature validity window and **(v0.4 GNK-1)** the gate's single-use
  nonce ledger and domain-separated v2 signing contexts cap both the lifetime
  and reuse of any approved write across commands and purposes (see
  [THREAT-MODEL.md](THREAT-MODEL.md) for the ledger's named residuals).
- On a host with the read jail, a command that runs as a read cannot change host
  files, reach Unix-socket daemons, or touch other processes, even if the
  classifier misjudged it.

**Not protected (be honest about it):**

- On the same machine (Tier 2 local signer), a *privileged* rogue
  agent that can escalate to root or to the signer's user can read the key and
  forge approvals. The same-machine tier is a safety rail against mistakes and
  naïve injection, not a wall against a determined privileged adversary. Use the
  hosted signer (Tier 3) when a hard guarantee is required.
- Under a standing grant, requests run without a person. The AI check (v0.4) stops
  some wrong ones, but it can be fooled. Judge a grant as if the check didn't exist.
- The read/write classifier is a fail-closed heuristic over shell syntax;
  obscure tool flags or shell-parsing mismatches remain a residual risk on the
  read path. On a host with the read jail the damage is bounded by the jail; on
  a host without it, only default-deny and the regression corpus stand in the way.
- Where a read has network (a host without the jail, or one that allows it), it
  can send data out or ask a local TCP service to change state. Reads can also see anything the SSH user
  can read. See [THREAT-MODEL.md](THREAT-MODEL.md) for the jail's full residual
  list.
