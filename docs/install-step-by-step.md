# SSHGate — install step-by-step

This is the human-readable install guide. The quick path is to let
Claude Code drive: open a Claude Code session in this repo and run
`/sshgate:setup`. The slash command walks the tiered flow below and
pauses for your input where needed.

If you'd rather do it by hand (or don't have Claude Code installed),
follow the manual path.

---

Launch Claude Code normally with `claude`; SSHGate needs no special
launch flags.

The current release is **v0.4.0**. Coming from an older one? Go to
[Upgrading to v0.4](#upgrading-to-v04-signer-first): the order matters.

Build from a release, not from the tip of `main`: `git checkout v0.4.0` in the
clone. The gate for your servers is in `dist/gate` of the same clone, and
`make install-local` puts it next to the programs.

**Names used below.** The signer's Unix user is `sshgatesigner` (no
hyphen). The signer binary and its systemd service are both
`sshgate-signer-telegram`. The program that runs on each server is the
*gate*, installed at `~/.sshgate-gate/gate` in the SSH user's home.

---

## Tiers

SSHGate defines three install tiers. Tier 1 and Tier 2 are set up as described
here; Tier 3 has [a guide of its own](../src/signer-server/README.md). Pick the tier
whose trust boundary matches your needs.

### Tier 1 — Read-only

- gate is deployed on each remote; the SSHGate dedicated SSH key
  is forced through it via `command="~/.sshgate-gate/gate"`.
- **No** signer is installed: `sshgatesigner` user/daemon does not exist,
  no master key, no Telegram bot.
- gate's keystore treats the absent `gate.pub` as "no signing
  key configured" — reads execute, writes exit 77 with:
  `gate: no signing key configured (read-only install — re-run /sshgate:setup to add a signer)`.
- **Trust model:** the agent can read whatever the SSH user can read
  (files, logs, process lists); whether reads get network depends on the
  host (see [step 5](#5-check-the-servers-read-jail)). Writes are
  denied by the gate itself, with no approval channel at all. On a server
  that supports it (see [step 5](#5-check-the-servers-read-jail)), the gate
  also runs reads inside a kernel jail, so a command the classifier
  wrongly took for a read still cannot write files on the host, reach a
  local daemon over a Unix socket, or signal other processes. On a server
  without the jail, the classifier is the only thing standing between a
  disguised write and the host.
- **Use when:** you want to try the gate quickly; you don't yet have
  a phone you want tied to the laptop; the remotes are low-stakes.

### Tier 2 — Local Telegram signer

- Everything in tier 1, plus:
  - The `sshgatesigner` system user (no shell, no login) owns
    `/var/lib/sshgatesigner/keys/gate.key` — the master signing key.
  - `sshgate-signer-telegram.service` systemd unit talks Telegram.
  - Each write command queues for a phone-tap approval before
    signer signs it; gate verifies the signature against
    `gate.pub` on the remote.
- **Trust model:** the master key is isolated under a dedicated Unix
  user. Claude (running as you) cannot read it. On the same machine this
  is a safety rail, not a hard wall — an agent that can escalate privileges
  on the host (e.g. has `sudo`) could read the signing key directly and
  bypass approval. For a guarantee that holds against a privileged rogue
  agent, the signer has to run on a separate machine (Tier 3). See [approval-architecture.md](approval-architecture.md).
  Every write requires your active tap on Telegram. The bot's
  `allowed_user_id` pins the channel to your account.
- **Use when:** you want active human-in-the-loop approvals; you're
  comfortable with a Telegram bot as the second factor.

### Tier 3 — Hosted server signer

- The signer (`src/signer-server`) runs on a separate Linux machine and holds the
  master key. You approve on its web pages, signed in with a one-time code or a
  passkey. Several people can share the approvals, and you can ask for more than
  one approval per request.
- `/sshgate:setup` does not install this tier. Follow
  [`src/signer-server/README.md`](../src/signer-server/README.md), which has a
  systemd installer. HTTPS, DNS, backups and the way each laptop gets its key are
  up to you.
- It refuses standing grants, secret reveals, signed network reads and transfers.
- **Trust model:** the boundary holds even if the agent gets root on your laptop,
  as long as it has no login on the signer's machine and you approve from a device
  that it doesn't control.
- **Use when:** you need that boundary, or approval by several people.

---

## Prerequisites

**Tier 1 (read-only) needs only:**

- Go 1.26 or newer on `$PATH` (https://go.dev/dl/) — to build the
  binaries. The repo pins toolchain go1.26.12 in `go.mod`, so an older Go
  downloads it on the first build (this needs network access). The local
  side is plain Go; no sudo, no systemd, no Telegram.
- One or more remote **Linux** servers (x86-64) reachable over SSH; you
  provision them yourself with the human-only `sshgate` CLI
  (`sshgate pubkey` + `sshgate add`). The gate runs on the remote — that's
  the only side that must be Linux.

**For the kernel read jail, each server additionally needs** (optional —
without them reads still work, classifier-only):

- **Landlock** enabled in the running kernel (Linux 5.13 or newer, with
  `landlock` in the active security-module list).
- **Unprivileged user namespaces** that may mount. Some systems turn these
  off: `user.max_user_namespaces=0`, Debian's
  `kernel.unprivileged_userns_clone=0`, or the AppArmor restriction
  `kernel.apparmor_restrict_unprivileged_userns=1` that Ubuntu 23.10 and
  newer enable by default.

The jail needs both. [Step 5](#5-check-the-servers-read-jail) shows how to
check a server.

**Tier 2 (local Telegram signer) additionally needs:**

- A **systemd-based Linux** local machine (Ubuntu 22.04+, Debian 12+,
  Arch — anything systemd-based); the signer runs as a systemd service.
- `sudo` access on the local machine — we create a system user, install
  binaries to `/usr/local`, and drop a systemd unit.
- A Telegram account and access to @BotFather to create the approval bot.
- `jq` on `$PATH` — `/sshgate:setup` uses it to enumerate registered
  servers during the Tier-2 steps.

### macOS users

On macOS, `make install-local` builds `sshgate-mcp`, `sshgate` and
`sshgate-signer-telegram` and stages the committed `dist/gate/` build for
your Linux servers, which is all Tier 1 needs (it skips the native builds of the Linux-only gate and executor). CI cross-compiles
these for macOS (`make verify-darwin-build`) but does not run them there.
The Tier 2 signer install (`scripts/install.sh`, the systemd unit, the
`sshgatesigner` user) is Linux-only; a native macOS signer install (a
launchd plist and `install-darwin.sh`) is a deferred roadmap item with no
committed release. The Tier 2 steps in this guide assume Linux.

---

## Quick path — `/sshgate:setup`

```
/sshgate:setup
```

Claude Code probes on-disk state, classifies the current
tier, and either offers a tier menu (fresh install) or a re-run menu
(upgrade an existing install). Tier 1 needs no sudo at all; Tier 2
pauses for `sudo ./scripts/install.sh` runs. The command is
idempotent; re-running is safe.

Adding servers is not part of `/sshgate:setup`: you do that yourself with
the `sshgate` CLI ([Tier 1 step 4](#4-provision-a-server-read-only-deploy)).
After adding one, check whether its reads get the kernel jail
([Tier 1 step 5](#5-check-the-servers-read-jail)).

---

## Manual path — Tier 1 (read-only)

Four steps, plus an optional check of each server. No sudo.

### 1. Verify Go is installed

```bash
go version
```

You need 1.26 or newer. If missing, install from https://go.dev/dl/.

### 2. Build the binaries onto your PATH

```bash
make install-local
```

This puts `sshgate-mcp`, the human-only `sshgate` provisioning CLI (used
in step 4), and `sshgate-signer-telegram` (unused in Tier 1) in `~/go/bin`.
It also copies the committed, verified gate binary
(`dist/gate/sshgate-gate-linux-amd64`; it is copied, never rebuilt) to
`~/.config/sshgate/bin/sshgate-gate-linux-amd64`. That copy is what
`sshgate add` installs on each server and what `update_gate` later pushes.
The MCP server is spawned from your `$PATH`, so confirm it resolves:

```bash
command -v sshgate-mcp || echo "NOT ON PATH — add ~/go/bin (or \`go env GOPATH\`/bin) to PATH"
```

`make install-local` is required even if you installed the plugin with
Claude Code's `/plugin install`: that installs the plugin files only, not
the Go binaries.

### 3. (Optional) Create the SSHGate SSH key + registry

`sshgate pubkey` (step 4) creates the key if it does not exist, and the
registry is created on the first `sshgate add`, so you can skip this
step. To create them by hand:

```bash
mkdir -p ~/.config/sshgate/ssh && chmod 700 ~/.config/sshgate/ssh
ssh-keygen -t ed25519 -N '' -C 'sshgate-dedicated' \
    -f ~/.config/sshgate/ssh/sshgate_ed25519
echo '{}' > ~/.config/sshgate/servers.json
```

Confirm the private key is mode 0600:

```bash
stat -c '%a' ~/.config/sshgate/ssh/sshgate_ed25519
# expect: 600
```

### 4. Provision a server (read-only deploy)

Provisioning is a **human-only** step run from your terminal with the
`sshgate` CLI (installed to `~/go/bin/sshgate` by `make install-local`).
It is deliberately NOT an agent/MCP tool: onboarding a machine is the
control plane — it defines which servers the agent can reach — so the
agent can never expand its own reach by adding a host.

First, print SSHGate's dedicated public-key line:

```bash
sshgate pubkey
```

Paste that single line, plain, into the **target** server's
`~/.ssh/authorized_keys` by hand — you already administer that box
out-of-band. Then lock the key down and register the alias:

```bash
sshgate add <alias> <user@host> --read-only
```

The alias must match `[a-z][a-z0-9-]{0,30}`. For a non-standard SSH
port, use `<user@host>:<port>`.

`sshgate add` connects to the target **using SSHGate's own key** (the
line you just pasted, which currently has full shell), installs the gate,
and rewrites that plain line into the restricted
`command="~/.sshgate-gate/gate"` forced-command entry — locking the key
down. The `--read-only` flag skips uploading `gate.pub`, so the remote
runs in read-only mode: reads succeed, writes return exit 77 with the
"no signing key configured" message.

> There is a brief window — between pasting the plain key and
> `sshgate add` rewriting it — where that key grants full shell. This is
> accepted and human-controlled. If setup fails, `sshgate add` rolls the
> key back to the plain line you pasted and tells you to remove it (or
> re-run `sshgate add` to finish the lockdown); if even the rollback
> fails, it tells you to inspect `authorized_keys` by hand.

**Keep the server's `AcceptEnv` narrow.** The SSH client can send
environment variables that sshd passes on to the gate, and the gate does not
filter them before running a command. Most distributions ship
`AcceptEnv LANG LC_*` in `/etc/ssh/sshd_config`, or no `AcceptEnv` at all;
both are fine. Do not widen it on a server you register with SSHGate.

To move a tier-1 server to tier-2 later (after you've added a signer),
**de-provision and re-add** it by hand: on the host, replace SSHGate's forced
`command="..."` line in `~/.ssh/authorized_keys` with `sshgate pubkey`'s plain
line and remove `~/.sshgate-gate` (`rm -rf ~/.sshgate-gate`), drop the alias
from the registry (`~/.config/sshgate/servers.json`), then
`sshgate add <alias> <user@host>` **without** `--read-only`.
`sshgate revoke <alias>` prints these exact commands for one alias; it
changes nothing itself. A tier-1 gate has no signer pubkey, so a signed
remote revoke can't run on it — `/sshgate:revoke` refuses a read-only host
before any tap, which is why the tier change is a manual de-provision rather
than a `revoke`. An in-place tier flip was also considered and rejected for
security (any unsigned upgrade path the CLI could exercise, the agent could
emulate) — see #17 in [ROADMAP.md](ROADMAP.md).

### 5. Check the server's read jail

The gate decides per read whether it can run it inside the kernel read jail
(profile `ro-v1`): every read attempts the jail. Inside the jail a read sees
the host's files read-only; its only writable space is a private 64 MiB
scratch area at `/dev/shm` (and `/dev/null`). It cannot write files or file
metadata on the host, connect to a local daemon over a Unix socket, or signal
or trace other processes. A short, fixed list of `systemctl` and `docker`
read commands reaches those daemons' sockets from a narrower form of the jail,
without network (only from Landlock ABI 9 is that jail held to the daemon's own
socket); on an unpinned host without a usable jail they run unjailed, like
other reads there. Signed writes never run in the jail.

**Network.** Ordinary unsigned reads in the jail have **no network** by default:
they cannot open TCP or UDP sockets, not even to services on localhost. They
obtain network only through a host `net=allow` pin (below) or a per-read
`sshgate.run(..., network:true, reason:"...")` grant: on a capable host pinned
`net=allow`, `network:true` without `reveal` uses the pin-authorized
confined-network envelope without signing; otherwise (and always for
`reveal:true` + `network:true`) it requires a human-approved signed network
grant via a supported local signer (never covered by a standing grant, and
never silently retried or fallen back to an ordinary read). When a network tool
such as `curl` fails for lack of network, the gate prints one note on stderr
saying so. A host without a usable jail (when unpinned) runs reads
classifier-only, and those retain network. Jailed `systemctl`/`docker` daemon
reads NEVER have network, including under a `net=allow` pin (only permitted
unconfined fallback retains network), and explicit `network:true` requests for
daemon reads or writes are refused.

To see what applies, log in to the server **with your own admin access**
(not SSHGate's key, which only runs the gate) as the same user you
registered, and run:

```bash
~/.sshgate-gate/gate doctor
```

It changes nothing. It prints the verdict for an unsigned read on its `reads:`
line and the read label on its `label:` line, then rehearses the jail: it runs
a fixed probe menu inside the jail against test files, sockets and a process
it creates in the gate directory, `/tmp` and `/dev/shm`, checks from outside
that nothing changed, and removes them. The `rehearsal:` line says whether
that passed. The `reads:` line is one of:

- `kernel-jailed, no network` or `kernel-jailed, network open` — reads run in
  the jail.
- `classifier-only (no usable jail)` — this host lacks the jail (user
  namespaces off, the AppArmor restriction, no Landlock), so reads run
  guarded by the classifier only. The `attempt:` line names the failing step.
- `denied (<reason>)` — the gate is refusing reads (see below).

`--json` prints the full report as JSON: the same fields the `SSHGATE_JAIL`
verb returns, the host's jail features, every mount and whether the jail shows
it, the rehearsal's rows, the pin, and advice.

On Ubuntu 24.04 (tested on Ubuntu 24.04.5, kernel `6.8.0-155-generic`),
`apparmor_userns_clamp: yes` means the default AppArmor restriction
(`kernel.apparmor_restrict_unprivileged_userns=1`) blocks the namespaces the
jail needs, so reads run classifier-only (and fresh `sshgate add` refuses
unless `--accept-classifier-only` is passed), with each read logging an
AppArmor `userns_create` denial in the kernel audit log.

**Recommended Ubuntu 24.04 scoped AppArmor profile** (keeps
`kernel.apparmor_restrict_unprivileged_userns=1` enabled globally — remove any
earlier `/etc/sysctl.d/` override that disabled it):

First, resolve the registered SSH account's canonical home directory on the
server (`readlink -f "$HOME"`, e.g. `/home/<user>` — replace `<user>` with the
exact account name; `/home/*/.sshgate-gate/gate` should be used ONLY on
single-user hosts). Then create `/etc/apparmor.d/sshgate-gate` owned
`root:root` mode `0644` and load it with `apparmor_parser -r -W`:

```bash
sudo tee /etc/apparmor.d/sshgate-gate >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile sshgate-gate /home/<user>/.sshgate-gate/gate flags=(unconfined) {
  userns,
}
EOF
sudo chown root:root /etc/apparmor.d/sshgate-gate
sudo chmod 0644 /etc/apparmor.d/sshgate-gate
sudo apparmor_parser -r -W /etc/apparmor.d/sshgate-gate
```

Verify the profile is loaded, persistent across reboots, and that the global
restriction stays enabled:

```bash
sudo aa-status | grep sshgate-gate
systemctl is-enabled apparmor
sysctl kernel.apparmor_restrict_unprivileged_userns
```

**Important caveats and operational limits:**

- **Not a local-user security boundary:** `<user>` owns
  `~/.sshgate-gate/gate`, so a local shell compromise of `<user>` can replace
  that binary and gain `userns` under `sshgate-gate`; and any child process
  spawned by the gate (jailed reads or signed writes) inherits the
  `sshgate-gate` AppArmor label (on a host without
  `kernel.apparmor_restrict_unprivileged_unconfined=1`, local users may also
  exercise `aa-exec` transitions if permitted). This profile scopes the `userns`
  exception away from unrelated system daemons and other accounts — it is NOT a
  substitute for host account isolation.
- **Immediate effect on unpinned hosts:** loading the profile immediately
  enables the kernel read jail for that account, so unpinned ordinary reads
  move from classifier-only (with network) to jailed (no network unless pinned
  `--net=allow` or granted via `run(network:true)`).
- **Pinned-host removal warning:** if `~/.sshgate-gate/jail` is pinned on that
  host, unloading or removing `/etc/apparmor.d/sshgate-gate` makes every read
  fail closed (`exit 77`, `gate: read jail unavailable`) until you either reload
  the profile or manually delete `~/.sshgate-gate/jail` (`gate doctor` has no
  unpin command). To roll back cleanly:

```bash
rm -f ~/.sshgate-gate/jail
sudo apparmor_parser -R /etc/apparmor.d/sshgate-gate
sudo rm -f /etc/apparmor.d/sshgate-gate
```

**Pinning on fresh installs and manual re-pinning.** Fresh `sshgate add` runs
`gate doctor --pin --net=deny` (or `--net=allow` if passed) automatically
BEFORE locking `authorized_keys`, requiring a passing rehearsal and pin unless
`--accept-classifier-only` is passed on a genuine unpinned Absent host.
Already-gated recovery and duplicate-key preservation repair never overwrite or
repin an existing installation. If an add or `xfer-rotate` hits an active lock
(exit 75) or an uncertain remote outcome, inspect
`~/.sshgate-provision.lock/owner.json` on the host before retrying.

Without a pin, a host that loses the jail (a kernel or sysctl change) goes back
to classifier-only reads. A pin makes the gate refuse reads instead (exit 77,
`gate: read jail unavailable`; the agent is told to ask you to run
`gate doctor`), and sets the host's network policy for ordinary jailed reads.
To pin an existing host or change an existing pin manually, run doctor as the
registered user:

```bash
~/.sshgate-gate/gate doctor --pin --net=deny
```

Doctor rehearses the jail the pin would give and writes the pin only if the
rehearsal passed; otherwise it exits 77 and writes nothing. Running it again
leaves the pin unchanged. `--net=allow` gives ordinary jailed reads network
(jailed `systemctl`/`docker` daemon reads still run without network, even under
`--net=allow`). `--accept-fs=network` (or `network,autofs`) makes the jail show
those mounts instead of hiding them.

The host can be pinned only if the jail shows the gate directory. If the gate
directory is on a network file system, add `--accept-fs=network`. If it is on
FUSE, ZFS, `overlay`, or a block device behind LVM, LUKS, md, a loop device or
device-mapper, this build cannot pin the host: doctor says so, and reads there
stay classifier-only.

The pin is the file `~/.sshgate-gate/jail`, mode 0600. It must stay a regular
file (not a symlink) with one link, at most 4 KiB, owned by the gate's user and
not group- or world-writable; anything else makes it *damaged*, and a damaged
pin refuses every read. `gate doctor --pin` repairs a damaged pin. To remove
the pin, delete the file.

**Upgrading from 0.1.x.** The older `jail-floor` file is no longer read as a
floor. If it is present and there is no `jail` pin, the gate refuses every
read until you pin the host with `gate doctor --pin` or delete `jail-floor`.

Even without a pin, the gate never re-runs a read the jail may have started:
a jail that fails to set up for an unexplained reason refuses the read with
exit 77.

---

## Manual path — Tier 2 (local Telegram signer)

Assumes Tier 1 is already in place (binaries built, SSH key + registry
exist). ONE sudo touchpoint: a single interactive `install.sh` pass that
prompts for your Telegram user_id and bot token in the same run — no
hand-editing of the root-owned config, no second pass. Every step is
idempotent: re-running after a partial failure is safe.

### 1. Build the binaries

`make install-local` is the single build command — it depends on
`make build`, so it produces the clone's `bin/*` artifacts AND puts the
laptop binaries on your `$PATH` and stages the gate. `scripts/install.sh`
(step 2) needs `bin/sshgate-mcp` and `bin/sshgate-signer-telegram` from that
build, plus the committed gate binary `dist/gate/sshgate-gate-linux-amd64`,
which is already in the clone. If you already ran `make install-local` for
Tier 1, skip to step 2. Otherwise:

```bash
make install-local
```

There is no separate `make build` to run: `install-local` already covers
it.

### 2. Run the installer (single pass — user_id + token in one run)

Have two things ready before you run it — the installer prompts for each in
order:

- **Your numeric Telegram user_id.** Message @userinfobot; it replies with
  `Id: NNNN`. That number is your `allowed_user_id` — the only account whose
  taps can approve writes.
- **A Telegram bot token.** Create the bot via @BotFather: send `/newbot`,
  choose a name and a username ending in `bot`. BotFather replies with a token
  shaped like `7123456789:AAH...`. Copy it.

Then run:

```bash
sudo ./scripts/install.sh
```

One idempotent pass does all of the following:

- Creates the `sshgatesigner` system user (no shell, no login).
- Creates `/var/lib/sshgatesigner/{keys,tokens,config,log,bin}` with the
  right ownership and modes.
- Adds your account (`$SUDO_USER`) to the `sshgatesigner` group. This is
  REQUIRED for the MCP server to work: the signer's Unix socket is mode
  `0660`, owned by `sshgatesigner`, and the MCP server runs as you — so
  without this group membership active in the session, every write is
  permission-denied at the socket. (Being able to stat the runtime dir and
  read the audit log without sudo is a secondary convenience of the same
  group.) Membership only activates in a NEW login session — `newgrp
  sshgatesigner` in a side terminal does NOT help an already-running Claude
  Code. You must log out and back in and relaunch Claude Code (see step 4).
- Copies `bin/sshgate-signer-telegram` to `/usr/local/bin/sshgate-signer-telegram` and
  the committed `dist/gate/sshgate-gate-linux-amd64` to `/usr/local/share/sshgate/`.
- Writes `/etc/systemd/system/sshgate-signer-telegram.service` with hardened
  settings (`NoNewPrivileges`, `ProtectSystem=strict`,
  `MemoryDenyWriteExecute`, etc.).
- Runs `signer --init` (as the `sshgatesigner` user) to generate
  `keys/gate.{key,pub}`, the approval store directory `keys/approvals`
  (mode 0700; `[approvals] journal_root`) and the skeleton
  `config/config.toml` (initial `type = "stub"`). Only one signer may own
  an approval store: a second signer pointed at the same directory exits
  at startup naming it.
- **Configures the Telegram backend in the SAME run.** It prompts:

  ```
  [install] Telegram user_id (numeric), or press Enter to skip:
  ```

  Paste your user_id. The installer appends the `[backend.telegram]` block
  (with the `token_path` / `allowed_user_id` / `chatstore_path` pointers) and
  flips the backend type from `stub` to `telegram`, idempotently (a re-run
  does not duplicate the block). Then it prompts:

  ```
  [install] Paste the BotFather token (input hidden), or press Enter to skip:
  ```

  Paste the token. Input is hidden (terminal echo disabled) — nothing appears
  on screen. Press Enter. The installer writes it to
  `/var/lib/sshgatesigner/tokens/telegram.token` (mode `0600`, owned by
  `sshgatesigner:sshgatesigner`).
- `systemctl enable --now sshgate-signer-telegram`.
- Copies the new signer public key to
  `~/.config/sshgate/pubkey-distrib/gate.pub` in your home, where
  `sshgate add` looks for it.

The script exits non-zero with a clear message if the daemon fails to come up.
Verify the daemon, the config, and the token file:

```bash
systemctl is-active sshgate-signer-telegram
# expect: active

sudo grep -E '^type|allowed_user_id' /var/lib/sshgatesigner/config/config.toml
# expect: type = "telegram"  and a non-zero numeric allowed_user_id

sudo stat -c '%a %U:%G' /var/lib/sshgatesigner/tokens/telegram.token
# expect: 600 sshgatesigner:sshgatesigner
```

If the type is still `stub` or `allowed_user_id = 0`, you pressed Enter past
the user_id prompt — re-run `sudo ./scripts/install.sh` and enter the id (it's
idempotent and won't duplicate the block). If the daemon fails after the token
write, run `journalctl -u sshgate-signer-telegram -n 30 --no-pager`; a common
cause is a token copy-paste with a stray newline (the installer's regex catches
this and refuses to write it).

**Optional — `api_base_url` (api.telegram.org bypass).** If `api.telegram.org`
is IP-blocked from this host (the rest of the internet works, but Telegram's
IPs time out), route the approval bot through a **reverse proxy you run**
somewhere that can reach Telegram. It must forward
`<base>/bot<token>/<method>` → `https://api.telegram.org/bot<token>/<method>`.
Add an `api_base_url` line to the `[backend.telegram]` block the installer
wrote (or set the env var `SSHGATE_TELEGRAM_API_URL`, which overrides the
config), then `sudo systemctl restart sshgate-signer-telegram`:

```bash
# append inside the [backend.telegram] block in
# /var/lib/sshgatesigner/config/config.toml:
#   api_base_url = "https://tg-proxy.example.com"
```

It must be `https://` (plain `http://` is allowed **only** for a
`localhost`/`127.0.0.1` proxy, since the bot token transits the URL path).
Empty/absent ⇒ `api.telegram.org` (default). On startup the daemon logs
`telegram: routing Bot-API via custom endpoint <base>` so you can confirm the
bypass is active. The core of an nginx config for such a proxy is
`location / { proxy_pass https://api.telegram.org; proxy_ssl_server_name on; }`
inside an HTTPS `server` block. The bot token travels in the URL path, so
serve the proxy over TLS and keep its access logs private.

### 3. Capture chat_id from `/start` and validate

Open Telegram, find the bot you created (search the username you
gave to BotFather), and send it `/start`. signer's polling loop
captures the chat_id and writes it to
`/var/lib/sshgatesigner/config/peer.json`.

**Expected reply on Telegram:**

> Linked — SSHGate approvals will now reach you here.

If you see that text in the bot DM, the link succeeded. If you sent
`/start` from a Telegram account whose user_id does not match
`allowed_user_id`, the bot replies with "this bot only serves
…" and silently drops the message — signer stays in the
unlinked state.

Confirm on the laptop side:

```bash
sudo cat /var/lib/sshgatesigner/config/peer.json
# expect a JSON object containing your chat_id
```

If nothing appears after ~30 seconds, check the logs:

```bash
journalctl -u sshgate-signer-telegram -n 30 --no-pager
```

What to look for in the log:

- `telegram backend ready` — the daemon reached its polling loop.
- `/start: linked chat_id=NNN for user_id=NNN` — capture succeeded.
- `/start from unauthorized user_id=NNN ignored` — wrong Telegram
  account; check `allowed_user_id` matches your @userinfobot reply.
- `401 Unauthorized` from `getMe` / `getUpdates` — the bot token is
  wrong or was revoked in BotFather.

Final validation:

```bash
sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram --version
systemctl status sshgate-signer-telegram --no-pager
```

You should see `Active: active (running)` and the version string.

If you upgraded from Tier 1 — that is, you had read-only servers
already registered — each of them still has no `gate.pub` and stays
read-only. `scripts/install.sh` already staged the new pubkey at
`~/.config/sshgate/pubkey-distrib/gate.pub`. Copy it by hand only if you
run SSHGate with a custom `$XDG_CONFIG_HOME` (the installer cannot see
it under `sudo`), into the matching directory:

```bash
mkdir -p "$XDG_CONFIG_HOME/sshgate/pubkey-distrib"
sudo cp /var/lib/sshgatesigner/keys/gate.pub \
    "$XDG_CONFIG_HOME/sshgate/pubkey-distrib/gate.pub"
sudo chown "$USER" "$XDG_CONFIG_HOME/sshgate/pubkey-distrib/gate.pub"
chmod 644 "$XDG_CONFIG_HOME/sshgate/pubkey-distrib/gate.pub"
```

Then bring each existing read-only server up to signed-write. A tier-1 gate has
no signer pubkey, so a signed remote revoke can't run on it — `/sshgate:revoke`
refuses a read-only host before any tap — so the tier change is a manual
de-provision + re-add: for each registered alias, on the host replace SSHGate's
forced `command="..."` line in `~/.ssh/authorized_keys` with `sshgate pubkey`'s
plain line and remove `~/.sshgate-gate` (`rm -rf ~/.sshgate-gate`), drop the
alias from the registry (`~/.config/sshgate/servers.json`),
then run `sshgate add <alias> <user@host>` **without** `--read-only`, which now
finds the staged `gate.pub` and deploys signed-write. `sshgate revoke <alias>`
prints the exact commands for one alias. (Servers you provision fresh from
here on pick up `gate.pub` automatically. An in-place read-only→write upgrade
was rejected for security, as explained in Tier 1 step 4.) Since v0.4,
`sshgate add` without `--read-only` also asks for an approval card that puts the
server and its transfer keys on the signer's list (see
[step 6 of the v0.4 upgrade](#upgrading-to-v04-signer-first)).

### 4. Activate the sshgatesigner group, relaunch Claude Code (REQUIRED before writes)

This is a mandatory happy-path step, not troubleshooting. `scripts/install.sh`
added your account to the `sshgatesigner` group, but a Unix group only
activates in a NEW login session. The MCP server inherited its group set from
the session Claude Code was launched in, so it does not yet have
`sshgatesigner` active — and the signer socket is `0660 sshgatesigner`, so
every write is permission-denied until the group is active. `newgrp
sshgatesigner` in a side terminal does NOT fix the already-running Claude
Code.

You must:

1. **Log out and back in** (or restart your login session) so `sshgatesigner`
   joins your active group set.
2. **Relaunch Claude Code** from that fresh login session.
3. **Resume** in the new session: run `/sshgate:status`, then `/sshgate:setup`
   — it re-probes on-disk state, detects Tier 2, and confirms you're ready for
   writes. (`scripts/install.sh` prints these same resume steps in its final
   banner.)

Then confirm the group is active:

```bash
id -nG | tr ' ' '\n' | grep -qx sshgatesigner && echo 'group:active' || echo 'group:INACTIVE — log out/in and relaunch Claude Code before writes'
```

Tier 2 is ready for writes only once this prints `group:active`. Until then,
reads work but every write returns permission-denied at the signer socket.

### 4b. (Optional) AI advice and the AI check

> **You can skip this step (opt-in, disabled by default).** Tier 2 works without it.
> The approval messages show every command, with detected secrets hidden, how many
> bytes are hidden, and the command's SHA-256.
>
> **What leaves your machine (K7):** for each approval request the signer sends the
> **redacted** commands and the agent's `reason` to the AI provider that you configure
> below, and in v0.4 also a grant's standing instructions. The filter knows secrets by name
> and shape, so some can get through. The server's name, the account and the output of
> commands are not sent, unless they stand in a command or the reason. If you don't want that,
> leave this step out, or point `endpoint` at a model on your own machine.

With this step, the signer asks an AI about each request. You get two things:

- **Advice on each card:** what the commands do, and whether the agent's reason matches
  them. It only advises. You approve or deny, and Approve waits for it 5 seconds at most. If the
  AI is slow or down, the card says `unavailable` and works as before.
- **The AI check of a standing grant.** A grant can carry instructions, and
  then the AI looks at each request under it before it is signed. It can only stop
  one. See [A standing grant that an AI checks](#a-standing-grant-that-an-ai-checks).

The AI can be wrong, and a command can be written to fool it. Read the commands yourself.

**a. Pick a provider and a model.** Any endpoint that speaks OpenAI's Chat Completions
protocol works. Two choices:

- **OpenRouter:** pay as you go, many models. Endpoint
  `https://openrouter.ai/api/v1/chat/completions`.
- **OpenAI:** endpoint `https://api.openai.com/v1/chat/completions`.

The model must be quick: a card waits 5 seconds for it, a check 15. It must also be able to answer
with plain JSON in a fixed form. Model names change often, so the one below is an example and not
a recommendation: we tried the check of v0.4 with one large Claude model only, not with this one
([T13 in the threat model](THREAT-MODEL.md#trust-boundary-properties-and-named-residuals-v04) says
what came out).

Local servers (LM Studio, llama.cpp's `server`) work too: point
`endpoint` at the local URL and put any word into the key file.

**b. Write the API key to disk.** Substitute your real key on stdin:

```bash
sudo install -o sshgatesigner -g sshgatesigner -m 600 /dev/null \
    /var/lib/sshgatesigner/tokens/llm-api.key
sudo -u sshgatesigner tee /var/lib/sshgatesigner/tokens/llm-api.key >/dev/null
# paste key, ctrl-D
sudo stat -c '%a %U:%G' /var/lib/sshgatesigner/tokens/llm-api.key
# expect: 600 sshgatesigner:sshgatesigner
```

**c. Add the `[backend.telegram.explainer]` block to the config.**
Replace the endpoint and model with your choice:

```bash
sudo tee -a /var/lib/sshgatesigner/config/config.toml >/dev/null <<'EOF'

[backend.telegram.explainer]
enabled      = true
endpoint     = "https://openrouter.ai/api/v1/chat/completions"
model        = "anthropic/claude-haiku-4.5"
api_key_path = "/var/lib/sshgatesigner/tokens/llm-api.key"
timeout_sec  = 5     # for cards only, 5 at most; a check always has 15
EOF
```

**d. Restart and verify.** The restart ends live standing grants.

```bash
sudo systemctl restart sshgate-signer-telegram
systemctl is-active sshgate-signer-telegram
# expect: active
```

If it doesn't start, `journalctl -u sshgate-signer-telegram -n 20 --no-pager` names the
setting that is wrong. The start doesn't contact the provider. So have the agent ask for one
harmless write, for example `touch /tmp/sshgate-test`, and look at the card.

**What the card says:**

| Line under `AI advice` | What it means |
| --- | --- |
| `The AI found no mismatch between reason and commands.` | The AI saw nothing wrong. That is no proof |
| `Reason and commands match only in part: see command 2.` | Command 2 does something that the reason doesn't say |
| `Reason and commands DON'T MATCH: see command 2.` | Something else is changed, a secret is read, data is sent out, or fetched code runs. Read `Where:` |
| `Serious concern: see below.` | Read that before the rest, also if the next line says that all matches |
| `The AI can't tell whether reason and commands match.` | Decide by the commands alone |
| `It did not see the hidden parts.` | A value was hidden from the AI |
| `AI advice: unavailable. Approve on your own review.` | No usable answer. The reason stands below it |

`Where:` names the command, quotes the piece in question and says why. If the AI names no place
that the signer can find, the card says `The AI names no exact place.` Unless all is a plain
match, one short line about it also stands right above the buttons.

To turn all this off, set `enabled = false` (or remove the block) and restart the signer.
Then it accepts no grant with instructions.

### 4c. (Optional) Local approval journal and retention settings

The local Telegram signer persists v2 approval records in a single-owner
`flock`-locked directory (`[approvals]` in
`/var/lib/sshgatesigner/config/config.toml`). Defaults work out of the box;
you can tune them with Go duration strings (`pending_validity` in `5m..168h`;
`report_horizon` and `retention` in `1h..168h`):

```toml
[approvals]
journal_root     = "/var/lib/sshgatesigner/keys/approvals" # default: <dir of paths.key>/approvals
pending_validity = "24h"   # async pending lifetime (5m..168h; sync requests ask for 300s)
report_horizon   = "24h"   # time after signed window before unreported claimed job shows unreported (1h..168h)
retention        = "168h"  # age from decision before settled, audited records shed payloads (1h..168h)
```

Keep `journal_root` on a local filesystem with working `flock`: a second signer
process on the same directory, a non-local filesystem, or unsafe directory mode
causes startup to exit non-zero naming the path. If an unexpected entry is found
inside `journal_root`, the signer logs the entry, starts in degraded
`lifecycle_unavailable` (refusing all v2 commands fail-closed while retrying
reopen, leaving v1 serving), and recovers once the entry is removed. Local
record deletion runs at the fixed `168h` (7 d) max age or under the 65,536-record
cap (never before `submit_not_after + 24h`). Local bounds are ≤100 live records
per principal, ≤256 live total, ≤512 full-payload records, 96 MiB reserved
payload budget, and ≤65,536 records in total. The signer logs E59 queue metrics
(`approval queue metrics: ...`) on startup and every 5 minutes to
`journalctl -u sshgate-signer-telegram`, and `sshgate.status` reports a live
summary.

---

## Upgrading to v0.4: signer first

These steps take you from v0.2.0 straight to v0.4.0; no v0.3 was released. If you
still run 0.1.x, read [Upgrading from 0.1.x](#upgrading-from-01x) first.

v0.4 adds sign-at-pickup, shorter approver validity caps, live approval listing
and revocation, gates that run each signature only once, and the signer's own
server list. The order is **signer (a hosted one first, then the local signer on
every machine that uses it), then `sshgate-mcp`, `sshgate-executor` and
`sshgate`, then `sshgate servers enroll` on every machine and login, then every
gate**, with **no client fallback**. Plan the gates for the same sitting: from
step 3 until a server's gate is updated, its writes, secret reveals and
transfers are refused.

**Only read-only servers, and no signer?** Then you need four things from this list. In
your clone, run `git fetch --tags && git checkout v0.4.0 && make install-local`. Restart
every MCP client, with the plugin update of step 3. Check the gate file (step 4). Then
update the gate on each server by hand (the end of step 7).

**Before you start,** approve or deny the requests that are open, and let approved
work finish. On a local signer, a live standing grant ends when the signer restarts
(step 1). Requests that are still open stay until step 6, which cancels them. Ask
again for what you need after the upgrade.

1. **Upgrade the signer first:**
   - **Local (Tier 2):** in your clone:

     ```bash
     cd ~/src/SSHGate   # your clone path
     git fetch --tags && git checkout v0.4.0
     make install-local
     sudo ./scripts/install.sh
     ```

     The installer keeps your signing key, your settings and the Telegram token, and
     restarts the signer. It ends with a box, `ACTION REQUIRED before writes will
     work`, which is for a first installation: you don't have to log out. `make
     install-local` puts the new `sshgate-mcp` on disk too, so don't restart your MCP
     client before step 3.
   - **Hosted (Tier 3):** stop every old `sshgate-signer-server` process first
     (the schema version is checked only when the database is opened, so an old
     process left running would sign without checking the server list), back up
     `/var/lib/sshgate-signer-server/state.db` (v0.4 applies SQLite migrations
     10 to 13, and the v0.2.0 program can't open the database after that),
     then upgrade `sshgate-signer-server` and start it. With `deploy.sh`, use the same
     `SIGNER_SERVER_…` settings as the first time. Your accounts, authenticator codes,
     open requests and the audit list stay. Next, on **every machine
     that uses it**, upgrade the `sshgate-signer-telegram` there with the
     commands above: it forwards the requests to the server, and an older one
     refuses those of v0.4 programs. Afterwards give
     [each machine its own key](../src/signer-server/README.md#one-key-per-machine).
2. **Restart the signer** (`sudo systemctl restart sshgate-signer-telegram` or
   `sudo systemctl restart sshgate-signer-server`) and verify it is healthy.
   v0.2.0 clients keep working with a v0.4 signer, as long as the gate is old too.
3. **Then upgrade `sshgate-mcp`, `sshgate-executor` and `sshgate` together**
   (`make install-local` installs all three; on Linux, re-run
   `scripts/install-executor.sh` if you use the async executor service),
   and fully restart every open MCP client, so that each spawns the v0.4
   `sshgate-mcp`. One left running with a v0.4 executor doesn't check the gate
   before it asks for an async approval, and a gate not yet updated then refuses
   the approved write. Do this on **every computer that sends requests to these
   servers**: a v0.4 gate refuses the writes of an older client.

   In Claude Code, update the plugin before the restart, or the agent keeps the commands
   and instructions of v0.2.0:

   ```bash
   claude plugin marketplace update sshgate
   claude plugin update sshgate@sshgate
   ```
4. **Check the gate you are about to send.** `update_gate` sends the file that
   `make install-local` staged:

   ```bash
   gate="${XDG_CONFIG_HOME:-$HOME/.config}/sshgate/bin/sshgate-gate-linux-amd64"
   grep -c 'SSHGATE_GATE_CAPS{keyset1}' "$gate"
   sha256sum "$gate"
   cat dist/gate/sshgate-gate-linux-amd64.sha256
   ```

   The first command must print a number above 0. A `0` means the file is an
   older gate: stop, because writes would still be refused. The two hashes must be
   equal.
5. **Compare each server's account name, before you update its gate.** A v0.4 gate
   accepts the writes of a v0.4 client only for the login name that its own server uses. Run `id -un`
   on the server (a plain read, `sshgate.run(alias, "id -un")`; it works with the
   old gate) and compare it with `user` in that server's entry in
   `~/.config/sshgate/servers.json`.
   - **The same:** go on.
   - **Another spelling,** such as `user@domain`: remove the alias from
     `servers.json` and run `sshgate add <alias> <name>@<host>:<port>` with the name
     that `id -un` printed. The gate on the server stays as it is. A live standing
     grant for that alias then covers nothing.
   - **A name that `sshgate add` refuses,** such as `DOMAIN\user`: v0.4 can't run
     writes for this account. Use another account on that server.

   `id -un` doesn't show an sshd that sets the name itself. With `SetEnv LOGNAME=…`
   in its configuration, the gate refuses every write of a v0.4 client, with the
   denial `account_mismatch`. Don't register the name from that message: take the
   setting out of the sshd configuration.
6. **Enroll your servers on the signer's list**, before you update their gates,
   so the gate update cards show the names from your list. Run this yourself on
   **every machine and login** that uses this signer, in one sitting (an agent
   has no tool for it, and must never run it):

   ```bash
   sshgate servers enroll
   ```

   Without server names, it reads every server in `servers.json` (read-only
   servers too), sends up to 32 servers per card, and turns server-name checks
   on with the last card. Once checks are on, the signer signs only for servers
   on its list (except a gate removal, whose card warns `NOT ON YOUR LIST`), so
   servers known only to another machine or login get no signature until you run
   `sshgate servers enroll` there too. A server entry in `servers.json` without
   a stored host key fingerprint cannot be enrolled: remove it from
   `servers.json` and run `sshgate add` again.

   One name stands for one server on the list. If two machines use one name for two
   different servers, rename one of them in its `servers.json` first. Else each
   enrollment takes the name from the other server, whose writes then stop.

   Before you tap Approve on an enrollment card, compare **every** host key
   fingerprint on the card with the server's own console (not over SSH):

   ```bash
   grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
   ```

   The comparison goes **both ways**: every key on the card must appear in the
   output, and no extra key may appear there that is missing from the card. Only
   lines that end in `(RSA)`, `(ECDSA)` or `(ED25519)` count, unless the card lists
   another one: SSHGate doesn't use the other types, for example the
   `(MLDSA44-ED25519)` key that OpenSSH 10.6 adds. If the card shows transfer keys, compare them on the same console with
   `~/.sshgate-gate/gate genkeys`, logged in as the account that the card names:
   each account of a machine has its own keys. If they differ, tap Deny and run
   `sshgate xfer-rotate <alias>`. The last card also lists servers from recent
   approved v2 requests that are not on the list (they stop working until
   enrolled) and counts live grants and open requests that end when checks turn
   on.

   Example enrollment card (for one server; multi-server cards put each server's
   keys in its numbered part above the decision card):

   ```text
   ENROLL 1 SERVER on your signer's list:
   USES the transfer keys registered earlier for web-1.
   NEW: web-1 · deploy@203.0.113.7:22
   SHA256:mSfz+ABFpgh9137LY8XNXfYcNpJiQxDtaTyEV67VQ3g
   Check the host keys. On the server's own console, not over SSH, run:
   grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
   The output must show exactly this 1 key. If it is missing, or there is another one, tap Deny.
   Only lines that end in (RSA), (ECDSA) or (ED25519) count. Others, such as (MLDSA44-ED25519), (DSA) or CERT, count only if their key is above.
   Transfer keys of web-1:
   sshgate-xfer-box-x25519 oM3KLv9asE0RIXxA6oYzrYxIIzP0jAoI/ZAHXkQuHDg=
   sshgate-xfer-id-ed25519 iBv1bQZkVtKcw64dask7QDUcAKm1HE00jOgxbTx6S9A=
   On the same console, as deploy, run: ~/.sshgate-gate/gate genkeys
   It must print exactly these two keys. If not, tap Deny and run: sshgate xfer-rotate web-1
   🔐 SSHGate approval — DECISION CARD
   Review the 1 numbered part(s) above before deciding; Approve covers every server line.
   Request: a2_AAAAAAAAAAAAAAAAAAAAAA · Card: k7m2q3x4c5v6
   Plan hash: e5f6fc33f4b839c0d43b761eddfea467e7010af1f893e617d14ff035982b422a
   Requester: local-uid:0
   Submitted: 2026-10-15T09:30:00Z
   Expires: 2026-10-15T09:35:00Z
   Contents: enrollment of 1 server(s)
   AI advice: unavailable. Approve on your own review. Reason:
   │ not used for enrollment

   ENROLL 1 SERVER on your signer's list.

   [✓ Enroll web-1]
   [✗ Deny]
   ```

   To check which servers are enrolled without asking for approval, run
   `sshgate servers check [name...]`. To enroll or update specific servers
   without changing whether checks are on, run `sshgate servers enroll <name...>`.
   After the upgrade, `sshgate add` without `--read-only` asks for one approval
   card covering the new server and its transfer keys (if checks are still off,
   it sends all of `servers.json` and turns checks on only if every writable
   server is covered); `sshgate add --read-only` asks for nothing and prints the
   enroll command.

   `sshgate xfer-register <alias> ...` and `sshgate xfer-rotate <alias>` ask the
   signer before anything changes on the server. If checks are on and the server
   isn't on the list, they ask for its enrollment card, with the new transfer
   keys on it. If the card of `sshgate add` expires, run the `xfer-register`
   command that it printed, not `servers enroll`: the signer may still have older
   transfer keys of that server, and that card would show them. To rotate the keys of another account of that machine, add its
   login under its own name first.

   To remove a server from the signer's list, use `/servers` in Telegram on a
   local signer ([`telegram-commands.md`](../src/signer/backend/telegram-commands.md))
   or the **Servers** page on a hosted signer
   ([`src/signer-server/README.md`](../src/signer-server/README.md#the-server-list)).
   No agent or CLI command can remove a server from the list.
7. **Update the gate on every signed-write server** with
   `sshgate.update_gate(alias, reason)`. Approve only if the SHA-256 on the card
   is the one from step 4. Then send one harmless write to that server to
   confirm it.

   **Several accounts on one machine?** v0.2.0 kept one pair of transfer keys for the
   whole machine, the pair registered last. A transfer with another account of it is
   refused with `signer_incompatible` until you register that account's own keys. As
   that account, on the server, run `~/.sshgate-gate/gate genkeys`, and pass its two
   lines on, box key first:

   ```bash
   sshgate xfer-register <alias> --box-pub '<first line>' --id-pub '<second line>'
   ```

   **Update read-only servers too, by hand.** `update_gate` can't reach them, and the
   v0.2.0 gate still runs some writes as if they were reads
   ([what was wrong](security-readonly-bypass.md)). Copy the gate with your own SSH
   key and as the account that SSHGate uses, never as root:

   ```bash
   scp ~/.config/sshgate/bin/sshgate-gate-linux-amd64 <user>@<host>:.sshgate-gate/gate.new
   ssh <user>@<host> 'chmod 755 ~/.sshgate-gate/gate.new && mv -fT ~/.sshgate-gate/gate.new ~/.sshgate-gate/gate'
   ```
8. **Two parts stay off until you turn them on:**
   - [The read lease](#turn-on-the-read-lease), per server. Without it, a machine
     that you revoked at the signer can still read.
   - [The AI check of a standing grant](#a-standing-grant-that-an-ai-checks). It needs an AI
     provider at the local Telegram signer.

**Mixed versions during the upgrade**

- **v0.4 `sshgate-mcp`, older signer:** writes, reveals, transfers, new standing
  grants, gate updates and `revoke_server` are refused with `invalid_request`, and the message says to
  upgrade the signer first. Do that; there is no fallback. With an older gate too, a
  write is refused with `gate_update_required` before it gets to the signer: upgrade
  the signer all the same, then the gate. Plain reads and `network: true` reads
  still work.
  `sshgate servers` reports that the signer is older than v0.4 and keeps no
  server list; `sshgate add`, `xfer-register` and `xfer-rotate` then register
  transfer keys without an account, as v0.2.0 did.
- **v0.4 `sshgate-mcp`, older gate:** writes, reveals, transfers and new standing
  grants are refused with `gate_update_required` before anyone is asked to
  approve, also under an existing grant. Plain reads, `network: true` reads, `update_gate` and
  `revoke_server` still work. The older gate's audit log can show `SSHGATE_KEYSET_STATUS` as a
  denied write: that is the client asking for the gate's version, and it is harmless.
- **Older client, v0.4 gate:** the gate refuses writes, reveals and transfers with
  exit 65, after the approval, and says `this gate no longer accepts old-style
  signatures for commands and transfers`. Nothing ran. A v0.2.0 client calls this
  `bad_signature` and tells the agent to send the request once more: don't, it is
  refused again. For a transfer it says `source gate refused the transfer send
  (exit 65)`; the cause is the same. Upgrade that client and its signer, then ask again. Its plain reads, `network: true` reads, `update_gate` and `revoke_server`
  still work, except that a server with the read lease on refuses its plain reads.
- **Older client, v0.4 signer, older gate:** while server-name checks are off,
  everything works and cards say `SERVER NAMES NOT CHECKED`. Once checks are on,
  listed servers still work on v2 requests (matched by fingerprint alone, since
  their envelopes name no account), while older local `sign` accepts only
  network reads, and older local `transfer` and hosted `/v1/sign` are refused
  with `client_too_old`. An older client also can't register transfer keys for a
  server whose account the signer knows, or send files to or from it with the
  older `transfer`. Approvals that yield v1 envelopes are not bound to one
  account: the signature is valid for every account of that server that trusts
  the signer, and the card says so. Approvals of gate updates, revokes and
  `network: true` reads are always of this kind.

**Going back**

- **First turn the read lease off** on every server that has it, while everything is still
  v0.4: `sshgate servers lease off <name>`. An older signer gives out no leases and an older
  client sends none, so reads there would stop. An older gate is refused as long as the lease is on.
- **Gate:** an approved `update_gate` can install an older gate, and writes from
  a v0.4 `sshgate-mcp` are then refused again. A server whose `gate.pub` is a
  versioned key set refuses an older gate (exit 65), because that gate could not
  read the file. `sshgate keyset init` gives a server its first key set, so from
  then on that server can't go back to an older gate in this way. If an older gate
  and a first key set reach a server together, the second one is refused.
- **Local signer, programs and gates, in this order.** Wait until nothing is open or
  live (`/pending` and `/live` in Telegram), then:
  1. Check out v0.2.0 in your clone, and run `make install-local`,
     `sudo ./scripts/install.sh` and, with the async executor, `scripts/install-executor.sh`.
  2. Restart every MCP client.
  3. Send the v0.2.0 gate to every signed-write server with `update_gate`, and to the
     read-only ones by hand. Until then a v0.4 gate refuses their writes. A server that
     has had `sshgate keyset init` can't take the older gate:
     [re-key it by hand](#re-key-a-server-by-hand).
  4. For each server that sends or receives files, register its transfer keys again,
     with `sshgate xfer-register` and the two lines of `gate genkeys`, as in step 7
     above. v0.2.0 doesn't know keys that belong to an account.

  The v0.2.0 signer starts, but it can't read most v0.4 records. It sets them aside and
  counts them (`quarantined=` in its log) against its limit of 256 live requests, for
  good. To begin with an empty store, stop the signer, move
  `/var/lib/sshgatesigner/keys/approvals` away, and start it again. The older signer also
  ignores `server-list.json`, so server names are no longer checked. Upgrading again
  brings the list back; run `sshgate servers check` then, and enroll what it calls
  changed.
- **Hosted signer:** the v0.2.0 program refuses the upgraded database, with
  `schema_migrations contains unsupported version 10`. Stop the service, put back the
  copy from step 1, then install and start the old program. Requests and decisions made
  since the upgrade are lost. Go back with the signer, the programs and the gates of every
  machine that uses it, as above.
- **Turning server-name checks off:** there is no command to turn checks off
  while keeping the list. On a local signer, moving `server-list.json` away
  (beside `gate.key`) and restarting turns checks off and forgets every enrolled
  server. On a hosted signer, only restoring a backup from before checks were
  turned on does so.

---

## A standing grant that an AI checks

**New in v0.4.** Under a standing grant the signer signs what the
grant covers without asking you. You can now give a grant instructions, like "only restart nginx
and read its logs". An AI then compares each request with them before it is signed. If all is
clear, the request runs without a tap. If not, you get a normal card.

**What it isn't:** a wall. The AI can be fooled, and then you have a grant without a check. So
approve a grant only if you would also approve it without instructions. It helps against mistakes
and against an agent that drifts from its task.
[T13 in the threat model](THREAT-MODEL.md#trust-boundary-properties-and-named-residuals-v04)
says what it can't do, and what little we have measured.

### Turn it on

1. Set up an AI provider at the signer ([step 4b](#4b-optional-ai-advice-and-the-ai-check)). The
   check works only with the local Telegram signer: a hosted signer has no standing grants.
2. Tell the agent what you want, in your words: *"Ask for a grant on web-1 for two hours, with the
   instructions: Only restart or reload nginx and read its logs. Don't touch other services or
   files."*
3. Read the grant's card. It shows the instructions whole. If they aren't what you meant, tap Deny
   and tell the agent what to write. Nobody can change them after your tap.

A grant without instructions works as before: no AI looks at its requests. Its card says
`No standing instructions: no AI checks the requests under this grant, also if it replaces one with that check.`

### Write good instructions

One line, at most 1,000 bytes. Two examples:

> Only restart or reload nginx and read its logs. Don't touch other services or files.

> Deploy new versions of the shop app in /srv/shop and restart its service. Change nothing outside
> /srv/shop.

- **Say what is allowed, by name:** the service, the folder, the task. "Do the maintenance" allows
  everything or nothing, depending on how the AI reads it.
- **Say where it ends,** as in the second sentence of both examples. Name what must never happen,
  like "Never delete its volumes".
- **Leave out the small steps.** Looking at state, a backup and a test of the configuration
  count as part of the task, unless you rule them out.
- **No secrets.** They would go to the provider, so the signer refuses a grant with a detected
  secret in its instructions or its listed commands (`request_secret`). It also refuses
  instructions with invisible characters.
- **Keep the grant itself small.** A list of exact commands (scope `commands`) and a short time
  protect you more than any instructions.

### When a request is stopped

Nothing has run. The card is a normal one, and its first line says why it came:

| The card says | What happened |
| --- | --- |
| `STOPPED BY THE AI CHECK. Your grant covers this, but the check says no.` | The AI says that the request breaks the instructions or doesn't match its reason, or that you should see it first. A stop |
| `Your grant covers this, but its AI check isn't sure.` | The AI couldn't tell, or a part of the request was hidden from it. A stop |
| `Your grant covers this, but its AI check gave no usable answer.` | The answer had no usable form. The request's own text can cause this. A stop |
| `Your grant covers this, but its AI check couldn't be made.` | No answer in 15 seconds, the provider is down, or the filter could make no safe copy of the request (`redaction unavailable`). Not a stop |
| `Your grant ended while the AI check ran.` | The answer was clear, but came too late |

1. **Read `Where:` and the commands.** If you didn't expect them, tap Deny and ask the agent
   what it is doing. With `/live` in Telegram you can revoke the grant.
2. **If the stop is wrong, tap Approve.** This one request runs and the stop isn't counted. The
   grant stays, unless this was the fifth stop.
3. **If it happens again,** the instructions are too narrow or unclear. Tell the agent to ask for a
   new grant with better ones. It replaces the old one.

**Five stops end the grant,** and so do 20 checks that couldn't be made. The card then says so.
From then on each change asks you again, until you approve a new grant. A batch is one request: if
one command is stopped, the whole batch waits for you.

## Turn on the read lease

**New in v0.4.** Without it, a machine can read a server for
as long as its key line stays there, whatever the signer says. With it, the gate runs a
read only with a pass from your signer, a lease, which is good for 15 minutes on one
account of one server. The signer hands leases out by itself, without a tap, to every
machine that it accepts. So a machine that you revoke can read for 15 more minutes at
most (up to 5 more on a server whose clock is slow). It is off until you turn it on, for each server.

**What it costs**

- **When the signer is down, reads stop too:** at once for a new session and for plain
  ssh, within 15 minutes for a session that was just reading. A local signer doesn't
  start while Telegram can't be reached, so then its reads wait as well.
- **A read ends after 15 minutes at most,** also `journalctl -f`. Run a longer job as an
  approved write into a file, and read that.
- **Every login that reads must be allowed to ask the signer.** On a local signer that is
  the group `sshgatesigner`: a cron job, or a login from before the group was added,
  could read until now and can't any more.
- **Clocks count now:** a server more than 5 minutes behind the signer, or 15 ahead,
  refuses every lease. The text names the times.

It pays most on servers that several machines read through a hosted signer. A server that
only one laptop reads, with its own local signer, gains little.

**Never needing a lease:** your own SSH login, signed writes, secret reveals, signed
network reads, transfers, gate updates and revokes, the questions about the gate itself (`ping`,
`status`), and reading the server's public host keys. So a wrong lease key locks nobody out.

### Steps

1. **Update in this order: signer, clients, gates**
   ([the upgrade](#upgrading-to-v04-signer-first)). Restart every open session, and the
   executor if you use it, on every machine that reads the server. An older one, or one
   that wasn't restarted, loses its reads when you turn the lease on.
2. **Put the server on the signer's list** (`sshgate servers enroll <name>`), also a
   read-only one, and also if the signer doesn't check server names. It hands out no lease
   for any other server.
3. **A read-only server takes no signed update,** so bring the new gate there yourself, with
   your own SSH key and as the account that SSHGate uses, never as root:

   ```bash
   scp ~/.config/sshgate/bin/sshgate-gate-linux-amd64 <user>@<host>:.sshgate-gate/gate.new
   ssh <user>@<host> 'chmod 755 ~/.sshgate-gate/gate.new && mv -fT ~/.sshgate-gate/gate.new ~/.sshgate-gate/gate'
   ```

4. **Turn it on yourself,** never through an agent, at your own terminal on a machine that
   reads the server:

   ```bash
   sshgate servers lease on web-1
   ```

   It asks for one approval, or prints a line to paste on a read-only server. Then it does one
   read with a lease and says whether that worked. For a second signer or a new lease key there
   are `--add` and `--replace`; see [`read-lease.md`](read-lease.md).

   It writes the signer's public lease key to `~/.sshgate-gate/lease.pub` on the server. That
   file is the switch: while it is there, every unsigned read needs a lease.
5. **Check it:** `sshgate servers check` reads once from every server that has the lease on.

Reads through the MCP server then go on as before. Plain ssh needs a lease for each
command, and [its own block in the ssh configuration](#set-up-ssh-once-for-each-server):
without that, ssh may log in with a key of your own, past the gate.

```bash
ssh web-1 "$(sshgate lease web-1 'df -h')"
```

### Turn it off

```bash
sshgate servers lease off web-1
```

It asks for one approval. Without the signer, it prints a line for your own SSH login; as the
account that SSHGate uses, that is `rm -f ~/.sshgate-gate/lease.pub`.

Reads need no lease from the next command on. `lease.cut` and `lease.cut.lock` may stay.

### When a machine is stolen

1. **Hosted signer: revoke the machine** on the page "Clients". It gets no new lease.
   (For a machine that you keep, a new key with `--rotate-client` cuts the old one off in
   the same way.) **Local signer:** if the machine is only misused, tap "Stop reads" in
   `/live`: no program that uses this signer gets a new lease, and those already out end
   within 15 minutes. Live grants go on, and so do servers without the lease. If the laptop
   with the signer itself is stolen, the thief has its keys. Then remove its key lines
   and replace `gate.pub` and `lease.pub` on every server, over your own login.
2. **Hosted signer: run `sshgate servers check` on another machine.** It reads every server once, and
   that read brings the time of the revoke with it. From then on these servers refuse every
   lease from before it. A server that nobody reads keeps accepting the stolen machine's
   last lease until it ends, 15 minutes at most. A read that is already running also goes
   on until its lease ends.
3. **Remove the machine's key line** from `~/.ssh/authorized_keys` on every server. Until
   then it can still log in to the gate, ask about its version and state, and repeat a
   command that it sees another machine send, until that lease ends. `sshgate pubkey` on
   each machine that you still have prints its line; the one left over is the stolen one.

### When something went wrong

- **The signer is lost:** turn the lease off by hand, as above. With a new signer, turn it
  on again.
- **The lease key was stolen,** for example with a backup of the signer: move `lease.key`
  away and restart the signer, which makes a new one. Then run
  `sshgate servers lease on <name> --replace` for every server in one go. Until its turn, a server refuses
  your reads and accepts the thief's, if he also has a key line there.
- **Every read is refused as "issued before the last revoke",** also when you run it again:
  a clock was wrong for a while, and the server remembers a revoke that lies ahead. This
  ends by itself after about 20 minutes at most. To end it now, delete the file over your
  own login, as the account: `rm ~/.sshgate-gate/lease.cut`. Leases from before the last real
  revoke then count again until the next read with a new one, or until they end.
- **"this server's lease.pub is damaged, its account can't read it, or others can write
  it":** the file must hold 1 to 4 lines of 64 lowercase hex characters, the account must be
  able to read it, and only its owner may write it (`chmod 644`).
- **The gate can't go back to an older one** while `lease.pub` is there: the update is
  refused. Turn the lease off first.
- **Backup:** `lease.key` is beside `gate.key` on a local signer
  (`/var/lib/sshgatesigner/keys`) and beside the database on a hosted one
  (`/var/lib/sshgate-signer-server`). Back it up with the signing key. Without it, a
  restored signer makes a new one, and every server with the lease on refuses your reads.

What the lease doesn't protect against is in [`THREAT-MODEL.md`](THREAT-MODEL.md), T11.

---

## An agent with only ssh

**New in v0.4.** An agent that has a shell and `ssh`, but not the
sshgate MCP server, can ask your signer itself. Each change still needs your approval. Where an
agent has the MCP server, stay with that: there no agent ever holds a signature.

**What it needs:** a v0.4 gate on the server, the server on the signer's list with the check of
names on (`sshgate servers enroll`), the program `sshgate`, and the local signer service on this
machine with a login in the group `sshgatesigner`. That holds with a hosted signer too: there the
service forwards the requests. Without the service, use [the signer's MCP](#the-signers-mcp).

### Set up ssh, once for each server

Do this yourself, in `~/.ssh/config` of the login that the agent uses, above every `Host *`:

```
Host web-1
    HostName web-1.example.net
    User deploy
    IdentityFile ~/.config/sshgate/ssh/sshgate_ed25519
    IdentitiesOnly yes
    UserKnownHostsFile ~/.config/sshgate/known_hosts
    ControlPath none
```

`Host` is the name on the signer's list. `HostName`, `User` and, if it isn't 22, `Port` are those
of `servers.json`. The gate sits only on SSHGate's own key. Without this block, ssh may log in
with a key of yours, for example from `ssh-agent`, and then **a change runs with no approval**.
SSHGate can't see that, and can't stop it. So check two things:

```bash
ssh web-1
ssh -G web-1 | grep '^identityfile'
```

- The first must answer `SSHGATE_OK`. At a terminal, `PTY allocation request failed` stands above
  it, which is fine. If you get a shell or anything else, ssh doesn't reach the gate.
- The second must show SSHGate's key alone. ssh adds up the `IdentityFile` lines of all blocks
  that match, and once the gate's key line is gone from the server, it would log in with yours.
  If `Host *` names a key, make that line `Host * !web-1`.

### How the agent makes a change

Reads need nothing more: `ssh web-1 'df -h'`, or with the read lease on
`ssh web-1 "$(sshgate lease web-1 'df -h')"`. For a change, the gate's refusal names the way:

```bash
sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx' -- ssh web-1
```

This asks the signer, waits for you, picks the signature up and starts ssh with it. Without a
signature ssh never starts. The first lines show a command that begins with `sshgate pickup`: it goes
on with the request if this one was cut off. `sshgate cancel <ticket>` takes the request back. The
ticket stands in for the request, so it is a secret. All texts and exit codes: `sshgate sign --help`.

In a script, the line can go through a variable:

```bash
L=$(sshgate sign web-1 --reason 'load new config' 'systemctl restart nginx') && ssh web-1 "$L"
```

Never write `ssh web-1 "$(sshgate sign ...)"`: if `sshgate` is missing or was stopped, ssh sends an
empty command, the gate answers `SSHGATE_OK`, and a change that never ran looks like a success.

### What is different for you

- **The card says** `Asked by an agent that sends the command itself.` Nothing is signed when you
  approve. It is signed when the agent picks it up, within 15 minutes, and then runs once.
- **Until the pick-up you can take it back:** in `/live`, or at a hosted signer on the page
  "Pending", under "Live approvals". After it, the line can still run for up to 90 seconds.
- **The signer doesn't hear whether it ran.** The gate's audit log on the server says so.
- **No standing grant covers these requests.** Each one has a card of its own.
- **At most ten at a time** for one login: those that are open, or were asked in the last 10 minutes
  and not picked up.
- **A command or reason that seems to hold a secret is refused.** Put the secret into a file on the
  server and use that.

What this doesn't protect against is in [`THREAT-MODEL.md`](THREAT-MODEL.md), T12.

---

## The signer's MCP

**New in v0.4.** The same for an agent that has no `sshgate` program: the
signer offers three tools, `request_signature`, `pick_up_signature` and `cancel_request`. None of
them approves anything. The signer never connects to a server, so the agent still sends the signed
line itself, over ssh: [set up ssh](#set-up-ssh-once-for-each-server) for it first. The key and
the `known_hosts` that the block there names come from `sshgate pubkey` and `sshgate add`. Run those once
yourself, in the login that the agent uses; the agent doesn't need the program.

On a server with the [read lease](read-lease.md) on, such an agent can't read without an approval for
each read, because a lease needs the `sshgate` program.

Don't add it beside the sshgate MCP server, whose `run` does all of this itself.

**A local signer,** on the same machine and with a login that may ask it. For Claude Code, in the folder
where the agent works (or with `--scope user` for every folder):

```bash
claude mcp add sshgate-signer -- sshgate-mcp --signer
```

**A hosted signer** serves the tools at `/mcp`. The agent can read its key there, so give it one
that opens nothing else: `--add-client ci-agent --client-owner bob --for-agent`, run on the signer as
in [`src/signer-server/README.md`](../src/signer-server/README.md#one-key-per-machine). The key
starts with `sgm_`. On the agent's machine, in the folder where it works:

```bash
claude mcp add --transport http sshgate-signer https://signer.example.com/mcp --header "Authorization: Bearer <key>"
```

### A hosted signer with curl

`/mcp` also takes one plain JSON request at a time, for an agent with only `ssh`, `curl` and `jq`. Save
the key first, yourself, as a header in a file: run this, paste `Authorization: Bearer <key>`, then
Enter and Ctrl-D.

```bash
(umask 077 && mkdir -p ~/.config/sshgate && cat > ~/.config/sshgate/agent-key)
```

The agent asks, and gets a ticket:

```bash
jq -n --arg server web-1 --arg reason 'load new config' --arg command 'systemctl restart nginx' \
  '{jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: "request_signature", arguments: $ARGS.named}}' |
  curl -sS -H @"$HOME/.config/sshgate/agent-key" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' --data-binary @- https://signer.example.com/mcp |
  jq '.result.structuredContent // .'
```

Then it picks the signature up and sends it:

```bash
L=$(jq -n --arg ticket '<ticket>' \
  '{jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: "pick_up_signature", arguments: $ARGS.named}}' |
  curl -sS -H @"$HOME/.config/sshgate/agent-key" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' --data-binary @- https://signer.example.com/mcp |
  jq -er '.result.structuredContent.line // halt_error') && ssh web-1 "$L"
```

This waits up to 55 seconds for your approval. Without a signature it prints the signer's answer, and
ssh never starts. With the status `waiting` or `approved`, run it again. Every other status is final.
The signed line doesn't pass through the model here, as it does with the tools.

---

## Replace the signing key

**New in v0.4.** These steps replace the signer's
signing key on every signed-write server, without setting the servers up again.
For a while the servers accept both keys, so writes go on. SSH login keys, transfer
keys and API keys stay as they are.

The commands below are for the local signer. For a hosted signer, take the signer
commands and paths from
[its guide](../src/signer-server/README.md#replace-the-signing-key); the
`sshgate keyset` commands are the same.

**Before you start**

- The signer, the clients and the gate of every signed-write server must be v0.4
  ([upgrade](#upgrading-to-v04-signer-first)). An older gate can't hold two keys.
  After the switch it refuses everything signed, its own update included.
- **Enroll your writable servers on the signer's list first** (when server-name
  checks are on). `sshgate keyset` leaves unlisted servers out of its batches
  and lists them under `Not done`, so one unlisted server does not block the
  rest; run `sshgate servers enroll` for them before retrying.
- You need `sudo` on the signer's machine, and every client machine that has
  servers registered. `sshgate keyset` reaches only the servers in the
  `servers.json` of the login that runs it. "Each client machine" below means each
  such login too.
- Type these commands yourself. An agent has no tool for them.
- The switch needs a signer restart, and the restart ends live standing grants.
- **If the old key may be stolen, this is not a safe recovery.** Until step 7 has
  reached a server, a thief can sign for it and change its keys first. If you can't
  accept that race, do steps 1, 3 and 4 at once, so that the signer uses the new
  key. Then [re-key every server by hand](#re-key-a-server-by-hand) over your own
  admin access, and go on at step 5. Until you have re-keyed a server, it refuses
  your writes and accepts the thief's.

**If you lose track:** nothing stores your progress. Each `sshgate keyset` command
asks the signer and every server, lists them and prints the next step. After any
stop, run the same command again. `sshgate keyset switch` changes no server and
asks for no approval, so use it to see where you are.

### Steps

1. **Create the new key**, on the signer's machine:

   ```bash
   sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram \
       --config /var/lib/sshgatesigner/config/config.toml --rotate-key=new
   ```

   This adds `gate.key.next` beside `gate.key`. The old key still signs, and no
   restart is needed. The command prints both public keys: keep them for step 2.
   Running it again keeps the same new key.
2. **Add the new key to every server**, on each client machine:

   ```bash
   sshgate keyset init
   ```

   You approve one card per 32 servers. It says `SIGNING KEY CHANGE`. Approve it
   only if the key after `ADD key:` is one of the two from step 1. A server that
   answers with an error doesn't stop the others. One that drops out during the
   change, or whose answer is lost, ends that approval's batch. The command says
   which one it was and asks for one more approval for the servers after it.
   It is done (exit 0) when every server `accepts both keys` and the signer can still
   read the new key. Otherwise it lists the servers that are not done and why: run it
   again for them. If a server never takes the change, go on without it: step 3 says
   what it loses.
3. **Switch the key files.** First run `sshgate keyset switch` on each client
   machine. It lists the servers that are not ready and what they lose, and ends with
   exit 1 because the switch is still to do. Then, on the signer's machine:

   ```bash
   sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram \
       --config /var/lib/sshgatesigner/config/config.toml --rotate-key=use-next
   ```

   The new key is now in `gate.key` and the old one in `gate.key.old`. The running
   signer still signs with the old one. From here **any** restart, a reboot too,
   completes the switch, as long as `gate.key` is intact. If that file is damaged or
   gone, don't restart the signer: it would not start. Put the file back first.
4. **Restart the signer.** The new key signs from now on, and live standing grants
   are gone:

   ```bash
   sudo systemctl restart sshgate-signer-telegram
   ```

5. **Check, on every client machine:**

   ```bash
   sshgate keyset switch
   ```

   It names the key that signs and the servers that don't accept it. It also puts
   the new key into `~/.config/sshgate/pubkey-distrib/gate.pub`, which
   `sshgate add` installs on new servers. A machine that you skip keeps the old key
   there. Then send one harmless write.
6. **Back up the key directory now**, `/var/lib/sshgatesigner/keys`: `gate.key`,
   `gate.pub`, `lease.key` and the files whose names start with `gate.key.`. The next step makes
   servers accept only the new key, and a backup from before step 1 does not hold
   it. The backup can sign for every server, so store it like the key itself.
7. **Remove the old key from every server**, on each client machine:

   ```bash
   sshgate keyset prune
   ```

   Again one card per 32 servers, and one more after a server that ends a batch. The
   key after `REMOVE key:` must be the old one. A server that never takes the change
   stays on the list as not done and goes on accepting the old key: if you don't
   know why, treat it as compromised. `sshgate keyset prune --force-prune` prints how
   to finish without it.
   It is done (exit 0) when every server `accepts only the active key`. It then
   names every server that it checked. **Compare that list with the servers you
   know:** a server missing from `servers.json` was not checked.
8. **Destroy the old key**, only after step 7 is done on every client machine. This
   can't be undone:

   ```bash
   sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram \
       --config /var/lib/sshgatesigner/config/config.toml --rotate-key=destroy-old
   ```

   It first checks the servers on the signer's list that take writes. `sshgate keyset`
   and `sshgate servers check` tell the signer which keys each server accepts. If
   nobody has reported since the switch that a server accepts the new key, the command
   names that server and why, and **destroys nothing**. It also stops with `Nothing was
   checked`, for example when no server is enrolled on the list. Then:
   - run `sshgate keyset prune` on the client machine that has the server, and run
     this command again. If the server is not on the signer's list yet, run
     `sshgate servers enroll` first;
   - or add `--force`, if you know that the server is gone or that you will re-key it
     by hand. It prints the same lines and destroys the key.

   A server that is not on the list is not checked, so step 7 on every machine still
   counts. A server that the list has as read-only is checked only if somebody
   reported keys for it; the output names the others.

   Only its public half stays (`gate.key.old.pub`), so that a server that comes back
   late can still drop it. The file is deleted, not overwritten on the disk.
9. **Make a new backup of the signer's state, and delete the older ones.** They
   still hold the old key.

Until step 8 you can go back: `--rotate-key=use-old`, restart the signer, then
`sshgate keyset init` on each client machine, because servers that finished step 7
refuse writes until `init` has added the old key again. You are then at step 3 again.

### What `sshgate keyset` says about a server

| Printed | What to do |
|---|---|
| `accepts both keys` | Ready for the switch. After the switch: `prune` |
| `accepts only the active key` | Before the switch: `init`. After it: done |
| `does not accept the active key` | It refuses writes now. `sshgate keyset init` |
| `accepts only a key that no longer exists: re-key it by hand` | [Re-key it by hand](#re-key-a-server-by-hand) |
| `unreachable: …` | Unknown. Bring it back, then run the same command. You can switch without it, but if it lacks the new key it then refuses writes until `init` reaches it |
| `gate is older than v0.4: update it first (sshgate.update_gate)` | Update it **before** the switch |
| `its gate.pub is missing or cannot be read: repair it by hand` | Look at the file over your own admin access. If it is damaged, [re-key the server by hand](#re-key-a-server-by-hand) |
| `holds a key this signer does not know. …` | If you didn't put it there, treat the server as compromised. No `sshgate keyset` command changes it |
| `The server calls this account "…", but SSHGate has it registered as "…".` | Register it again under that name, before the switch. See step 5 of the [upgrade](#upgrading-to-v04-signer-first) |

Read-only servers have no signing key and are skipped.

### When something went wrong

- **The new key file is damaged or lost after `init`.** The old key signs, and
  writes go on. `sshgate keyset init` says so and ends with exit 1. Until
  `destroy-next` has run, the signer refuses to take a damaged new key off a server.
  In this order:
  1. `--rotate-key=destroy-next` on the signer's machine (no restart);
  2. `sshgate keyset prune` on each client machine;
  3. start again at step 1.
- **You want to give up the new key before the switch.** In this order:
  1. `sshgate keyset init` on each client machine. A server that accepts only the new
     key (you had switched and gone back) gets the old one again. Without this it
     needs re-keying by hand after the next command;
  2. `--rotate-key=destroy-next` on the signer's machine (no restart);
  3. `sshgate keyset prune` on each client machine.

  If a server that accepts only the new key never takes the change, `sshgate keyset
  prune --force-prune` prints how to go on without it.
- **You switched while a server still had an older gate.** It refuses writes and its
  own update.
  1. `--rotate-key=use-old`, then restart the signer.
  2. `sshgate.update_gate` on that server.
  3. `sshgate keyset init`.
  4. Go on at step 3.

  This works only while the old key still exists. After `destroy-old`, re-key that
  server by hand.
- **You destroyed the old key too early.** Servers that accept both keys work: run
  `sshgate keyset prune`, the new key alone can remove the old one. Servers that
  accept only the old key refuse every write: re-key them by hand.
- **A server is gone for good, so `prune` never finishes.**
  `sshgate keyset prune --force-prune` runs a normal prune, then prints how to
  finish and which servers you will have to re-key by hand if they come back. It
  deletes nothing. The `destroy-old` that it prints has `--force`: without it, the
  command would stop at that server.
- **A server comes back after `destroy-old`.** If it accepts both keys:
  `sshgate keyset prune`. Do that before the next `--rotate-key=new`. After `new`
  the signer has forgotten the retired key, the server shows as holding an unknown
  key, and you have to re-key it by hand.
- **The signer was restored from a backup.**
  - Made between steps 1 and 3: the old key signs and the new one is still there.
    Run `--rotate-key=use-next` and restart.
  - Made before step 1: the new key is lost. Servers that accept both keys take
    writes, but show as holding an unknown key. Servers that finished step 7 refuse
    writes. Re-key both kinds by hand. The backup of step 6 prevents this.
- **A `--rotate-key` command reports a failed file operation.** The message says
  whether the switch is done and which key signs after a restart. Fix the cause (a
  full disk, wrong permissions) and run the same command again.
- **`destroy-old` or `destroy-next` says that the key file has another name.** A
  second hard link would outlive the key, so nothing was destroyed. Make sure that
  no `--init` is running, remove the name that it prints, and run the command again.

### Re-key a server by hand

This makes a server accept only the signer's current key. Run
`sshgate keyset switch` first, so that the staged file holds that key. Then use your
own admin login for the same account, not SSHGate's key:

```bash
scp ~/.config/sshgate/pubkey-distrib/gate.pub <user>@<host>:.sshgate-gate/gate.pub.new
ssh <user>@<host> 'chmod 644 ~/.sshgate-gate/gate.pub.new && mv ~/.sshgate-gate/gate.pub.new ~/.sshgate-gate/gate.pub'
```

If a thief may have changed the server's keys, this alone is not enough: whoever
could sign for the server could run any command there.

What these steps don't protect against is in
[`THREAT-MODEL.md`](THREAT-MODEL.md), T6 and T8.

---

## Upgrading from 0.1.x

Go straight to v0.4: you don't need v0.2.0 in between. Follow
[Upgrading to v0.4: signer first](#upgrading-to-v04-signer-first) from its first
step. The order is the same, and so is what happens with a server whose gate is
still the old one. This is different for 0.1.x:

- **Open requests** (before step 1): on a local signer they are lost when it restarts,
  so decide them first.
- **A private chat with your bot** (after step 2): if your bot was linked in a Telegram
  group, open a private chat with it and send `/start`. The approvals of v0.4 programs,
  and `/pending`, `/cancel`, `/deny_all` and `/renotify`, work only there.
- **Hosted signer** (step 1): v0.4 applies migrations 7 to 13 to the database of 0.1.6.
  Going back needs the copy that you made before.
- **The async executor** (step 3) is new for you, and optional. It runs on Linux only:
  `scripts/install-executor.sh`, as your login user.
- **A server with a `jail-floor` file** in `~/.sshgate-gate` (after step 7): if it has no
  `jail` pin, its reads are refused. On that server, run
  `~/.sshgate-gate/gate doctor --pin --net=deny`, or remove `jail-floor`.

---

## Troubleshooting

**`systemctl status sshgate-signer-telegram` shows `failed`.**
Run `journalctl -u sshgate-signer-telegram -n 50 --no-pager`. The most common
causes are a missing or malformed `config.toml` (the daemon refuses
to start if `backend.telegram.allowed_user_id` is 0 or the token file
is unreadable), or a permissions mismatch on `/var/lib/sshgatesigner/`
(re-run `scripts/install.sh` to repair — it's idempotent and re-applies
the canonical modes).

**`401 Unauthorized` in the log.**
The bot token is wrong. Re-run `sudo ./scripts/install.sh` after
removing the bad token: `sudo rm /var/lib/sshgatesigner/tokens/telegram.token`.
The installer will prompt again.

**`peer.json` never appears.**
You sent `/start` to the wrong bot, or your `allowed_user_id` doesn't
match the user that sent the message — signer drops messages from
other users silently. Double-check `Id:` from @userinfobot.

**"Address already in use" on the socket.**
A previous signer is still running. `sudo systemctl restart sshgate-signer-telegram`
clears it; if that fails, find the holder with
`sudo fuser /run/sshgatesigner/sock`.

**A read fails with exit 77 and `gate: read jail unavailable`.**
The gate on that server refused to run the read: its jail pin is damaged,
a 0.1.x `jail-floor` is left with no `jail` pin, or the kernel read jail
could not be set up (on a pinned host, or for a read that must run
confined). Nothing ran, unless the line says the read may have started
(the jail failed after reporting itself ready). Run `~/.sshgate-gate/gate doctor` on the server
(Tier 1 step 5) and read its `pin:`, `attempt:`, `reads:` and `note:`
lines. Fix the host or the pin, or delete the pin (or the leftover
`jail-floor`) to make the host unpinned: reads then run in the jail where it
works and classifier-only where it does not.

**`host key mismatch (possible MITM)`.**
The server shows another host key than the one SSHGate stored on first contact.
Somebody may be posing as the server, so check this yourself and don't leave it
to an AI agent. On the server's own console, not over SSH, run
`grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -`. Go on only if the output
has the new key that the message names, for example because the server was
reinstalled: delete the lines for that server from `~/.config/sshgate/known_hosts`
(a port other than 22 is written `[host]:port`), then run `sshgate add` again. If
the alias is still registered, `sshgate revoke <alias>` prints how to remove it
first.

**`sshgate add` says that the gate would refuse every write.**
The gate finds the server's host keys only in `/etc/ssh/ssh_host_*.pub`, and
sshd showed a key that is not there, usually because of a `HostKey` line for
another folder in its configuration. Nothing was changed on the server. On its
own console, list the keys that sshd uses with `sudo sshd -T | grep -i '^hostkey '`
and compare them (`ssh-keygen -lf <file>.pub`) with the key in the message. If
one is the same, copy its `.pub` file to `/etc/ssh/ssh_host_extra_key.pub` and run
`sshgate add` again. If none is, another machine may have answered: don't add it.
With `--read-only` a server is added without this check, as it takes no writes.

**`go build` fails with "cannot find module".**
You're not in the SSHGate repo root. `cd` to the directory containing
`go.mod` and re-run.

**Every card says `AI advice: unavailable`.**
The line below it says why. The signer's log says no more.

- `no AI provider is set up`: the AI check is off. This is normal until you set a provider.
- `assist failed`: the provider refused the call or can't be reached. Usually the key, the model's
  name or the URL is wrong.
- `assist deadline`: the answer took too long. Use a quicker model, or raise `timeout_sec` if it
  is below 5.
- `unusable answer` (v0.4): the model doesn't keep to the form. Use another model.
- `redaction unavailable`: the filter couldn't make a safe copy of this request, so nothing was
  sent.
- `assist busy`: too many requests at once.
- `not used for enrollment`: this is normal on a card that enrolls servers.

To see the provider's own error, ask it yourself. Put in your endpoint and model. The key doesn't
show up in the process list this way:

```bash
sudo -u sshgatesigner sh -c 'printf "header = \"Authorization: Bearer %s\"\n" \
  "$(cat /var/lib/sshgatesigner/tokens/llm-api.key)" |
  curl -sS -K - -H "Content-Type: application/json" \
  -d "{\"model\":\"anthropic/claude-haiku-4.5\",\"messages\":[{\"role\":\"user\",\"content\":\"Say ok\"}]}" \
  https://openrouter.ai/api/v1/chat/completions'
```

The signer reads the key file at each call, so a new key needs no restart. Until it works again,
you can set `enabled = false` in `[backend.telegram.explainer]` and restart the signer.

**A standing grant is refused with `ai_check_unavailable`** (v0.4).
The grant has instructions,
but this signer has no AI provider. Do [step 4b](#4b-optional-ai-advice-and-the-ai-check), or tell
the agent to ask without instructions. Then no AI looks at the requests under that grant.

**The AI check stops the same harmless command every time** (v0.4).
Look at the card. If it says
`A part of the reason or a command was hidden from the AI`, better instructions don't help. The signer hides
from the provider whatever could be a secret, also where your card shows it: in
`tool --key=backups-blue` the value is hidden, because random keys can look like that too. Give
the value in another way, for example from a file on the server, or approve this command by hand.

---

## Uninstall

If a server has the read lease on, turn it off first, with `sshgate servers lease off
<name>`. Without a signer nobody gets a lease, and its reads stop within 15 minutes.

```bash
sudo ./scripts/uninstall.sh
```

This stops + disables the systemd unit, removes the unit file, removes
`/usr/local/bin/sshgate-signer-telegram` and `/usr/local/share/sshgate/`, and prompts
before removing `/var/lib/sshgatesigner/` (which holds the master signing
key and audit log — destructive). Pass `--purge` to skip the prompts.

Removing `/var/lib/sshgatesigner/` invalidates every gate deployment
keyed against this signer; you'll need to re-provision every server with
the `sshgate` CLI (`sshgate pubkey` + `sshgate add`) after re-installing.

## Optional Linux async executor

The executor runs as your login user in a systemd user service. Install the
signer first for signed writes, then refresh `sshgatesigner` group membership:
log out of **all** sessions and log back in. If the user manager remains alive
(for example because lingering is enabled), an administrator must restart
`user@$(id -u).service`; this terminates user services, so save your work first.
Restart the MCP client too. A stale user manager cannot access the signer socket.

From the clone, as your login user (no sudo):

```bash
make install-local
scripts/install-executor.sh --dry-run
scripts/install-executor.sh
loginctl enable-linger "$USER"
systemctl --user status sshgate-executor.service
journalctl --user -u sshgate-executor.service -n 50 --no-pager
```

`make install-local` installs the Linux binary but never enables a service.
The script resolves `sshgate-executor` on PATH; use `--binary /absolute/path/to/sshgate-executor`
to select another installed binary. The executable path must not contain quotes,
`$`, backslashes or control characters. Keep it available for service restarts.
Only invoking the script without `--dry-run` writes the unit and enables/starts it.
Lingering keeps the user manager and executor alive after logout; the command may
require administrator authorization. The executor restarts on failure and has a
90-second stop timeout to let pending work shut down.

The unit directory comes from the user manager's first persistent
`systemd/user.control` entry in `UnitPath`, with `.control` removed.
`XDG_CONFIG_HOME` selects the executor's data root, not its unit directory.
Both scripts reload the manager before checking for conflicts. They refuse if
no persistent directory is available or the manager loads the unit from another
path; remove that conflicting installation and retry. Install also refuses a
symlink destination. If the manager does not load the written unit, install
restores the previous unit and refuses.

The unit uses the install-time `${XDG_CONFIG_HOME:-$HOME/.config}`; use the same
configuration root for the MCP client. Jobs persist in `$XDG_CONFIG_HOME/sshgate/executor/`
(on the default configuration, `~/.config/sshgate/executor/`). The socket is
`$XDG_RUNTIME_DIR/sshgate/executor.sock`. Keep job storage on a local filesystem.

Release assets include `sshgate-executor-linux-amd64` and
`sshgate-executor-linux-arm64`; choose your host architecture and verify it against
that release's `SHA256SUMS` before installing. There is no Darwin executor.
MCPB and Smithery installs do not include the executor; async on those installs
or macOS returns `executor_unavailable`. Synchronous use needs no executor.

After replacing the executor binary, re-run `scripts/install-executor.sh`
(with the same `--binary PATH` and data configuration root, if used). Every
successful installation enables and restarts the service. Retry a failed
installation by running the same command again.

To remove only the user service, as the same user with the same configuration root:

```bash
scripts/uninstall-executor.sh --dry-run
scripts/uninstall-executor.sh
```

The name `sshgate-executor.service` is reserved for SSHGate. Uninstall stops it
even if its file was deleted, disables it, removes the unit and any remaining
links to it in the verified directory's `*.target.wants` directories, then reloads
the manager. Systemd disable may remove other links with this reserved name.
The binary and job records are retained.
Removal does not disable lingering, which other services may use.
