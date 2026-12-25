# SSHGate — approval authority and install tiers

SSHGate has three install tiers. The approval authority changes only when a
signer is present; the remote gate always remains the enforcement point.

## What enforces a write

Every writable remote pins SSHGate's dedicated SSH key to an OpenSSH forced
command. The gate accepts a write only with a fresh Ed25519 signature for that
remote. The signature is time-bounded and host-bound, so an approval cannot be
replayed indefinitely or against another server.

The read/write classifier decides whether a command is sent for signing; it is
not the security boundary. If it misclassifies a write as a read, that command
runs unsigned. On a host with the kernel read jail it then runs inside the jail,
where it cannot change host files, reach local daemons over Unix sockets or touch
other processes, and uses the network only where the host allows it; on a host
without the jail it runs classifier-only, unless the host is pinned. The full residual-risk treatment is in
[THREAT-MODEL.md](THREAT-MODEL.md).

## Tier 1 — read-only

Tier 1 deploys the gate but does not give it a signing public key. Reads work
(inside the read jail where the host supports it); writes are refused locally
by the gate. There is no signer, master key, or approval channel.

Use Tier 1 to try SSHGate or when read-only access is the intended boundary.

## Tier 2 — local Telegram signer

Tier 2 adds `sshgate-signer-telegram` on the laptop. It runs under the
dedicated `sshgatesigner` Unix user, owns the signing key and Telegram token,
and uses its own dedicated Telegram bot and signer-owned poller. A write is
signed only after an Approve tap from the configured Telegram account; the gate
then verifies that exact signature on the remote.

This separation keeps the approval authority out of the agent process and
makes the normal write path explicit and auditable. It is still a **safety
rail, not a hard boundary**, when the agent can obtain root or the signer's
host privileges: that agent could read the local signing key and bypass the
approval flow. The dedicated user, private key/token files, and signer-owned
poller raise the bar for an unprivileged compromise; they do not change that
same-machine limit.

`/sshgate:setup` installs and configures the local signer, then stages
`gate.pub` for the human to deploy. It does not silently turn an existing
Tier 1 alias into a writable remote: those aliases remain read-only until the
human manually de-provisions and re-adds them with the staged public key.
Re-running setup is safe.

On v0.4 clients, Tier 2 supports **signer live control** from the private
allowlisted Telegram DM:
- **Sign at pickup:** nothing is signed at tap time; the first Claim mints
  within a 60 s pickup window and counts signature validity from pickup. An agent
  that [asks the signer itself](install-step-by-step.md#an-agent-with-only-ssh) has 15
  minutes for that (v0.4, unreleased).
- **Shorter validity:** pickup execution cards and v2 standing-grant cards offer
  preset rows to approve with a shorter signature TTL (`15` / `30` / `60` /
  `120` s below the request's largest step TTL) or shorter grant duration
  (`15 min` / `1 h` / `4 h` below the requested duration); caps never widen.
- **List live & revoke:** `/live` lists still-usable approvals and standing
  grants across principals with time remaining and one-tap per-item Revoke
  buttons; `/revoke <record handle>` revokes a live record by handle. Revoking
  before pickup prevents any signature from being minted; revoking after
  delivery erases the signer's copy, while already-delivered envelopes stay
  admissible at the offline gate until `exp` + 30 s skew.

An AI provider at the signer is optional and off by default. On a card it only advises: it says
whether the reason matches the commands, and where not. In v0.4 (unreleased) a standing
grant can also carry instructions. Then the AI checks each request under the grant before
the grant approves it. It can only stop a request, which then becomes a normal card. **The AI is
no approval authority:** it can approve nothing that the grant doesn't cover, and it can be
fooled (T13 in [THREAT-MODEL.md](THREAT-MODEL.md)). The steps are in
[the install guide](install-step-by-step.md#a-standing-grant-that-an-ai-checks).

## Tier 3 — hosted signer server

The Tier 3 design runs `sshgate-signer-server` on a separate system the
laptop-side agent cannot administer. It keeps the signing key and approval
state there, serves the embedded approval UI, authenticates operators with TOTP
or WebAuthn, and applies N-of-M approval with deny-veto before signing.

Once its policy-authority and release gates close, this is the approval boundary
that continues to hold against a privileged rogue agent on the laptop: the
agent may request a signature but cannot read the key or forge the server's
human approval. The repository contains the hosted foundation, not yet a
release-ready deployment; its remaining release gates are tracked in the
[roadmap](ROADMAP.md). It is separate from the local setup menu; its
DNS, HTTPS, backups, reverse proxy, and credential-distribution requirements are
documented in
[the hosted signer guide](../src/signer-server/README.md).

The local and hosted signers use the same signer core. The hosted signer is the
approval surface for the current Tier 3 foundation; its policy-authority
corrections are release blockers, while hosted Telegram, grants, secret
reveal, and transfer are intentionally deferred or fail closed as documented in
the [roadmap](ROADMAP.md) and hosted guide. For command approvals, Tier 3 also provides v0.4 signer live control: sign-at-pickup
within the 60 s pickup window, or 15 minutes for an agent that asks itself (with bounded pre-minting), a shorter-validity
selector on pickup review pages (`15` / `30` / `60` / `120` s presets; deciding
quorum minimum), `/ui/live` listing live approved requests, and
`POST /ui/v2/request/{handle}/revoke` behind fail-closed in-transaction
operator/admin role checks and Cancel's `--require-step-up` + 5-minute grace.

## Why the local signer owns its Telegram channel

A shared channel administered in the agent's trust domain was considered and
rejected. If a compromised on-machine agent can change the approval routing or
its allowlist, it can turn the supposed off-machine human verdict into an
agent-controlled oracle. Tier 2 therefore keeps the dedicated, signer-owned
Telegram poller as its approval authority. This does not solve the
same-machine privileged-agent limit; Tier 3 solves that by moving custody and
approval to a separate system after that deployment's release gates close.

## Common invariants

- A channel verdict never replaces the Ed25519 signature; every remote gate
  verifies the signature itself.
- With the sshgate MCP server and the executor, an agent never holds a signature. In
  v0.4 (unreleased) an agent can also ask the signer itself, with `sshgate sign` or the
  signer's own tools. That agent gets the signed line, after the same approval, and
  sends it itself. What this costs is T12 in [THREAT-MODEL.md](THREAT-MODEL.md).
- Provisioning remains human-only, so an agent cannot add a new server to its
  own reach. In v0.4 (unreleased), putting servers on the signer's own list
  (`sshgate servers enroll` and the end of `sshgate add`) also requires a human
  approval tap after comparing host keys with the server's console, and removing
  a server happens only at the signer (`/servers` in Telegram or the hosted
  Servers page).
- Tier 2 is a single-operator phone-tap flow. Tier 3 supports its own
  authenticated multi-operator policy.
- A denial, timeout, unsupported hosted capability, or absent signing key
  fails closed. So does the AI check of a standing grant: without a clear answer, a person
  decides.
- **Upgrade order and downgrade (v0.4, unreleased):** upgrade and restart
  signers first (with a hosted signer: that one, then the
  `sshgate-signer-telegram` on every machine that forwards to it), then client programs (`sshgate-mcp`, `sshgate-executor`,
  `sshgate`), then enroll servers on every machine and login
  (`sshgate servers enroll`), then update the remote gates. v0.4 clients fail
  closed against older signers with no fallback. Do not downgrade a signer
  while v0.4 records (including enrollments or `server_check` plans) are live,
  and do not run an older hosted binary against a migrated SQLite database
  (Migrations 11–13; roll back only by restoring a pre-upgrade backup). A
  downgraded local signer ignores `server-list.json` and stops checking server
  names until upgraded again.
- Revocation is complete before pickup/claim (nothing signed) and for live
  grants' future auto-signs; envelopes already signed and delivered stay subject
  to the offline gate's expiry window ([THREAT-MODEL.md](THREAT-MODEL.md)).
