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
  admission, not a command already running) and a
  **per-host binding** (the target's TOFU-pinned host-key fingerprint), so an
  approved write cannot be replayed indefinitely or against a different host. It
  *can* be replayed on the same host inside its window: the gate keeps no nonce
  ledger (`TESTING.md` §4.4).

That chain — forced command + signature verification + host binding — is what a
skeptical reader should evaluate. It holds independently on each remote and does
not depend on the agent, the laptop, or Telegram behaving.

## What is enforced, and where

| Control | Enforced by | Where it runs |
|---|---|---|
| Key can only invoke the gate (no shell) | OpenSSH forced command | remote server |
| Write requires a valid signature | gate signature check | remote server |
| Read-only host refuses all writes | gate (no pubkey present) | remote server |
| Per-host binding + bounded TTL on a signed write | gate ⇄ signer | remote + signer |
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
  cannot read the key or forge an approval. **This is the only tier designed to
  be a hard boundary against a privileged rogue laptop agent.** The repository
  contains the hosted backend, embedded TOTP/WebAuthn UI, SQLite approval
  foundation, and systemd deployment, but its policy-authority work and release
  gates are still open ([ROADMAP.md](ROADMAP.md)), so treat it as a foundation,
  not a finished boundary. TLS/DNS, backups, and secret distribution remain
  operator responsibilities. Hosted accounts are created only offline, by
  whoever controls the service account (`--bootstrap-operator`,
  `--bootstrap-admin`); there is no HTTP sign-up or first-factor enrollment.
  Admins can cancel pending requests but never approve, deny or count toward
  N; with step-up on, a cancel takes a fresh code as a vote does, and one code
  covers that session's cancels for five minutes. (`design.md` §"Install
  tiers", `src/signer-server/README.md`,
  `plans/v0.2/hosted-admin-bootstrap.md`.)

## The kernel read jail (profile `ro-v1`)

Code: `src/gate/confine/` (the jail) and `src/gate/cmd/sshgate-gate/readjail.go`
(how a read is routed). The remaining phases are work item 1 of
[BUILD-PLAN.md](BUILD-PLAN.md).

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
file system that needs `--accept-fs=network`. A gate directory on FUSE, ZFS,
`overlay`, or a block device behind LVM, LUKS, md, a loop device or device-mapper
cannot be pinned in this build: doctor says so, and reads there stay
classifier-only.

| | Absent | Failed |
|---|---|---|
| **Pinned** | denied, exit 77 | denied, exit 77 |
| **Unpinned** | runs **classifier-only**, audited `classifier` | denied, exit 77 |

A denial exits 77 with one `read jail unavailable` line on stderr, and the
command did not run, with one rare exception: if the jail fails after reporting
itself ready, the line says the read may have started and its result is not
trusted. A read whose session ends before the jail starts exits 143 instead. A
damaged pin denies every read. A read that **requires confinement** — any read on
a host pinned `net=allow` — never runs outside the jail. The fallback runs the
command once, only when the attempt provably never started it: the failure came
before the jail reported itself ready, and nothing was written.

On an unpinned host, a kernel feature that is missing, or a mount refused by an
LSM or AppArmor, now means classifier-only rather than a deny. Pin the host to
refuse instead. A leftover `jail-floor` file from earlier releases, with no `jail`
pin, denies every read (exit 77) until the host is re-pinned or the file is
removed: its operator asked never to run reads outside the jail. Under a valid
`jail` pin it is ignored.

On stock Ubuntu 24.04 the AppArmor userns restriction refuses the jail's
clone, so unsigned reads there run classifier-only, and each read logs one
AppArmor `userns_create` denial in the kernel audit log. Install an AppArmor
profile for the gate, accept classifier-only reads, or pin the host to refuse
them.

**Asking a host what reads get.** The unsigned `SSHGATE_JAIL` verb (those exact
bytes; answered before the key is loaded, so read-only hosts answer it too, and
not audited) makes one jail attempt of the shell builtin `:`, with the
environment cleared, and prints one JSON line: how reads are enforced (`kernel`,
`classifier` or `unavailable`), whether the host is pinned, whether reads have
network, the Landlock ABI, the read label, the reason for a denial, the unsafe
mounts the jail could not hide (they stay visible, read-only; mounts it did hide
are not listed), the pin's `accept_fs`, and `core_pattern`. The same caller
could already read each of these. No byte the agent sends runs: any other line is
an ordinary command, and on a read-only host an unknown command counts as a
write and is denied. A gate older than this verb answers it with exit 77 and no
JSON.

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

### Residual risks in phase 1 (accepted, stated plainly)

These are known gaps of the shipped jail. Some close in later phases of work
item 1; others are outside what a read jail can promise.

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
- **Side effects of reading.** Some reads are not inert: filesystem watchers
  (inotify/fanotify) see them; some driver-specific `/proc` and `/sys` entries
  change when read; filesystems can do housekeeping on access (for example ext4
  noting the last mount point, XFS releasing preallocated space, btrfs repairing
  a damaged copy, or reacting to on-disk corruption the read runs into).
- **Kernel boundaries.** "Cannot" means "cannot without a kernel bug". On kernels
  before 6.14 a read can make the kernel try to load a module. A binary format
  handler that root registered with a fixed interpreter runs that interpreter even
  if it lives on a hidden mount. A read can squat an abstract Unix socket name so a
  daemon starting at that moment cannot bind it.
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

## What SSHGate does NOT protect against (be honest)

- **A privileged rogue agent on the same machine (Tier 2 local signer).** If the
  agent can escalate to root or to the signer's user, it can read the
  key and forge approvals. Once its release gates close, use the hosted signer
  (Tier 3) when you need a hard guarantee. (`design.md` §"What the design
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
  approvers and leave the quick one. This release has no passkey registration
  control in the reference UI, so the only way out is `--clear-totp-lock` on the
  server (`src/signer-server/README.md` §"Sign-in lockout").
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
  keeps one table of at most 4,096 live keys, and each request from a new
  address with a new name adds two, so about 2,048 such requests a minute fill
  it (one IPv6 /64 holds enough addresses). While it is full, a sign-in from
  an address or name not already in it is refused, so in practice nobody can
  sign in. It fails closed: nothing is approved. Signed-in actions (approve,
  deny, cancel, policy votes, factor changes) are limited per account in a
  table of their own that only a session can add to, so the flood does not
  reach people already signed in.
- **A session thief locking its victim's approvals (Tier 3).** The second
  bucket, for codes a signed-in person enters (approve, deny, cancel, factor
  changes, policy votes), is closed to strangers but not to whoever holds a
  stolen session: ten wrong step-ups empty it, and the real person cannot
  approve, deny or cancel until 2.4 hours after the thief stops. The person's
  own typos do the same.
- **Hosted cancel depends on the clock (Tier 3, step-up on).** A cancel's code
  is a clock reading checked against the admin's `session` bucket. With the
  server clock off by more than 90 seconds, or that bucket empty, no hosted
  cancel is possible until the clock is fixed, 2.4 hours pass, or someone runs
  `--clear-totp-lock`; pending requests then end only by expiry. One verified
  code covers its session's cancels for five minutes, held in memory only, so a
  stolen session inside that window can cancel without a code. A cancel only
  ends requests; it never approves one.

## The trust the operator machine holds

Even at Tier 2, the operator's laptop is inside the trust boundary: it
holds the signing key (under a separate Unix user), the server registry (which
hosts the agent may reach), the staged gate bytes that `update_gate` pushes, and
the Telegram bot token. Provisioning — *defining* which machines the agent can
reach — is deliberately **human-only** and off the agent's tool surface, so the
agent can never expand its own reach; it only operates within boundaries a human
established (`design.md` §"Provisioning: control plane vs data plane"). A
compromise of the laptop is therefore a compromise of the Tier-2 boundary.
Once its policy-authority work and release gates close, Tier 3 is intended for
operators who need the key off the agent's machine entirely.

## Where to read more

- [`design.md`](design.md) — full architecture, the three install tiers, the read
  jail's place in the gate, and the protected/not-protected list this page
  condenses.
- [`approval-architecture.md`](approval-architecture.md) — why the boundary is
  *where the signer runs*, and the current approval surface for each tier.
- [`security-readonly-bypass.md`](security-readonly-bypass.md) — the read-only
  bypass landscape and per-item CLOSED/open status.
- [`BUILD-PLAN.md`](BUILD-PLAN.md) — what is built next, including the remaining
  phases of the read jail (signed network grants, labels).
- [`TESTING.md`](TESTING.md) — how the jail's protections are proved.
- [`FUTURE.md`](FUTURE.md) — the honest limitations list and deferred directions.
