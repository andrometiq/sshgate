# Security Policy

SSHGate is a security gate for AI-agent SSH access. If you have found a way to
make it run a write without a human approval, to break out of its kernel read
jail, or to read what it is meant to protect, we want to hear about it.

## Reporting a vulnerability

**Please report privately, not in a public issue.**

Use GitHub's private vulnerability reporting on this repository:

1. Go to the repository's **Security** tab → **Advisories** → **Report a
   vulnerability** (this opens a private draft advisory visible only to you and
   the maintainers).
2. Describe the issue, the affected component (gate / signer / MCP / CLI), the
   version or commit, and a reproduction if you have one.

If GitHub private reporting is unavailable to you, open a public issue that
contains **only** "requesting a security contact" — with no details — and a
maintainer will open a private channel.

Please do not disclose the details publicly until a fix is released or we have
agreed on a coordinated disclosure date.

### What to expect

This is a small open-source project, so responses are best-effort rather than
SLA-backed:

- **Acknowledgement:** we aim to reply within about 5 business days.
- **Triage:** we will tell you whether we consider it in-scope (see the boundary
  model below), and our assessment of severity.
- **Fix + disclosure:** for an in-scope issue we will work with you on a fix and
  a coordinated disclosure, and credit you in the advisory and CHANGELOG unless
  you prefer to stay anonymous.

## Supported versions

SSHGate is pre-1.0 and moves fast. The current release line is **v0.4.0**.
Security fixes land on the default branch (`main`) and cut in new releases;
there are no backport maintenance branches. Run the latest release or `main`.

## Scope — what SSHGate actually enforces

Read [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for the full, honest treatment.
The short version, stated factually:

- **The boundary is the Ed25519 signature checked by the on-host gate under an
  OpenSSH forced command.** A write runs on a remote only if it carries a valid
  signature the gate verifies against the signing pubkey deployed on that host,
  within a bounded validity window and bound to that host's key. OpenSSH enforces
  the forced command server-side, so SSHGate's key can only ever invoke the gate.
- **The read/write classifier only *routes*; it is not the wall.** It decides
  whether a command needs a signature. If it ever misjudges a write as a read,
  that command runs without approval. This is why the classifier is documented
  honestly rather than described as a security guarantee — a classifier bypass
  that causes a *write to run unapproved* is in scope and worth reporting.
- **Fail-closed:** a command counts as a read only when every part of it is a
  recognized read; anything unrecognized, or any write segment, routes to
  approval. Writes to a read-only (Tier-1) host have no signer pubkey to verify
  against and are refused at the gate before any approval is even consulted.
- **The kernel read jail bounds reads on hosts that support it.** On a host with
  unprivileged user namespaces and Landlock (`gate doctor` on the host reports
  which), the gate runs every command the classifier calls a read inside a
  kernel jail (profile `ro-v1`): the read cannot write host files or file
  metadata, connect to local daemons over Unix sockets, or signal or trace other
  processes. Whether jailed reads get network is a per-host setting. Hosts
  without the jail run reads classifier-only unless the operator pins the host
  (the `jail` file), in which case reads there are refused.
- **The signing key is isolated** under a dedicated Unix user the agent cannot
  read from. On a single machine this is a safety rail, not a hard wall: an agent
  that can escalate privileges on the host (e.g. has `sudo`) could read the key
  directly. A signer on a separate machine that the agent can't log in to (the hosted
  Tier 3) holds against that too, if you approve from a device that the agent
  doesn't control. See
  [`docs/approval-architecture.md`](docs/approval-architecture.md).

We make **no claim that SSHGate is "proven secure."** It is a defense-in-depth
design with one hard boundary (the signature) and several softer layers around
it; the threat model spells out exactly what each layer does and does not stop.

### Especially in scope

- A **write executing on a remote without a valid, human-approved signature**.
- A **classifier bypass** that routes a state-changing command as a read.
- A **read jail escape**: on a host where `gate doctor` reports `reads:
  kernel-jailed`, a read that writes or changes metadata of a host file, connects
  to a local daemon over a Unix socket (other than a daemon read reaching its own
  daemon), signals or traces another process, or
  otherwise does something [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) says a
  jailed read cannot do.
- A read that **runs unconfined when it should not**: on a jail-capable host, or
  on a pinned host, a read that runs outside the jail, a jailed read that opens a
  network socket where the host's pin does not allow it, a `systemctl`/`docker`
  daemon read that reaches anything but its own daemon (from Landlock ABI 9;
  below it, see the residuals in the threat model) or runs another program,
  or one of those fixed verbs being made to change state.
- Anything that lets the **agent read the signing key** or forge a signature.
- A **signature replayed** a second time, outside its validity window, on
  another host or account, or for another purpose than approved.
- Secret **plaintext leaking** to the agent or any log via the `transfer` path.

### Likely out of scope

- The classifier being conservative (routing a harmless read to approval) — that
  is fail-closed working as intended, not a vulnerability.
- The read jail's documented residuals: network where a host allows it, reads seeing
  what the SSH user can read, unpinned hosts without the jail running reads
  classifier-only,
  and the other phase-1 residuals listed in
  [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md). An attack that goes further
  than a listed residual describes is in scope.
- Attacks that require pre-existing privileged access on the operator's laptop or
  the target host beyond what SSHGate grants (documented as a known limit in the
  threat model), though we still want to hear about anything surprising.
