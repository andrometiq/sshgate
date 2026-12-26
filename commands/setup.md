---
description: One-time setup for SSHGate — tiered install (read-only, local Telegram signer, or hosted)
argument-hint:
allowed-tools: Read, Bash, Write, Edit, AskUserQuestion
disable-model-invocation: true
---

You are walking the user through SSHGate installation. The command
is tiered and idempotent — every run starts by probing on-disk state,
then either offers tier selection (fresh install) or a re-run menu
(upgrade an existing install).

Be terse. Surface every command verbatim. Stop on the first failure
and print the literal error. PAUSE markers mean "wait for user input
before proceeding."

## When to surface to the user

Stop and ask the user for direction (do not silently retry) in any of
these situations. Surface the literal command, its full error output,
and one concrete next step.

- **`scripts/install.sh` exits non-zero.** Print the script's last 20
  lines of output and ask the user to re-run it manually in their
  sudo terminal so they see the prompts directly. Do not loop.
- **`systemctl is-active sshgate-signer-telegram` returns anything
  other than `active` after two install attempts.** Surface
  `journalctl -u sshgate-signer-telegram -n 50 --no-pager` and ask
  the user whether to continue debugging or roll back.
- **The Telegram `/start` capture poll exits with "not yet" after the
  full 30-second window AND a manual re-poll.** Ask the user to
  confirm the bot username they sent `/start` to, and to confirm the
  `allowed_user_id` matches @userinfobot's reply. Do not silently
  re-poll a third time.
- **Step 0 classifies the install as `PARTIAL`.** Report each on-disk
  probe (`ssh/user/key/tg`) verbatim and ask the user whether to run
  `scripts/uninstall.sh` or to clean state by hand. Never auto-clean.
- **The user denies any approval-related step (token paste, sudo
  prompt, Telegram link).** Stop. Do not re-prompt — ask why and
  offer to skip the tier or roll back.
- **A required external dependency is missing (Go < 1.26 — a newer Go is
  fine; `go.mod` pins toolchain go1.26.12, which Go downloads on the first
  build if needed, so the first build needs network access — `jq`
  missing for the registry-enumeration step, `systemctl` absent
  because the user is on macOS or a non-systemd distro).** Tell the
  user which dependency is missing and stop; do not try to install
  it yourself.
- **`sshgate-mcp` cannot read `~/.config/sshgate/servers.json`
  during T2.4.** Surface the file's perms and ask the user to fix
  them; do not chmod-by-yourself.

## Tier overview (for your own reference; do not narrate verbatim)

- **Tier 1 — Read-only:** gate is deployed on remotes but NO
  gate.pub is uploaded. Reads work; writes are denied locally at
  the gate. No signer, no Telegram, no master key. Fastest install.
- **Tier 2 — Local Telegram signer:** master keypair under the
  `sshgatesigner` system user, `sshgate-signer-telegram` systemd
  unit, Telegram bot for approvals. Writes get a phone-tap
  approval. `gate.pub` is staged locally; each existing Tier-1 alias
  must be manually de-provisioned and re-added before it becomes
  signed-write.
- **Tier 3 — Hosted server signer:** `sshgate-signer-server` on a
  separate Linux machine; approvals on its web pages with one-time codes
  or passkeys. This local setup command does not configure it; hand off
  to `src/signer-server/README.md`.

**Naming bridge (used throughout the rest of this file):** the Unix
user is `sshgatesigner` (no hyphen). The binary, the `/usr/local/bin`
filename, and the systemd service unit are all `sshgate-signer-telegram`.
If you see `sshgatesigner` in a `useradd`/`getent`/`-u`-style context
it is the Unix user; if you see `sshgate-signer-telegram` in a
`systemctl`/`journalctl`/`./bin/`-style context it is the binary or
service unit.

---

## Step -1 — Plugin-load preflight

The MCP binary must be on the user's `$PATH`: Claude Code's `/plugin
install` copies the plugin files, not built Go binaries. Verify the
binary resolves AND locate the user's clone (which has `src/` for builds).

```bash
command -v sshgate-mcp >/dev/null 2>&1 && echo "mcp-bin:ok ($(command -v sshgate-mcp))" || echo "mcp-bin:missing"
```

Ask the user for their clone path if you don't already have it (it is where
they ran `git clone` / `make install-local` — typically `~/src/SSHGate`).
Verify the clone has the build inputs:

```bash
CLONE="${SSHGATE_CLONE:-$HOME/src/SSHGate}"
test -f "$CLONE/go.mod" && echo "clone:ok ($CLONE)" || echo "clone:missing"
```

(`SSHGATE_CLONE` is only a convenience for this walkthrough; nothing else
in SSHGate reads it.)

If `mcp-bin:missing`, tell the user verbatim:

> "The `sshgate-mcp` binary is not on your `$PATH`. Claude Code's
> `/plugin install` only copies the plugin subtree — it does not build or
> ship binaries. Build them from your clone:
>
> 1. Clone if you haven't: `git clone https://github.com/andrometiq/sshgate ~/src/SSHGate`
> 2. Build onto PATH: `cd ~/src/SSHGate && make install-local`
> 3. Persist `~/go/bin` (or `\`go env GOPATH\`/bin`) to your LOGIN profile
>    (`~/.zprofile`/`~/.bash_profile`/`~/.zshenv`, not just `~/.zshrc`/`~/.bashrc`)
>    — Claude Code spawns the MCP server with its launch-time env.
> 4. QUIT and RELAUNCH Claude Code from a shell where `command -v sshgate-mcp`
>    resolves, then re-run `/sshgate:setup`."

If `clone:missing`, ask the user for the actual clone path and re-probe.
Stop on either failure. Do not silently proceed. Remember the clone path as
`$CLONE` — the build steps below run there, NOT in `${CLAUDE_PLUGIN_ROOT}`.

Binary-on-PATH is necessary but NOT sufficient: the `sshgate-mcp` stdio MCP
server must also be spawned and connected. A freshly `/plugin install`ed
plugin's MCP server only spawns on a fresh Claude Code start — `/reload-plugins`
activates the slash commands and skills but does NOT spawn the new MCP server.
So a QUIT+RELAUNCH of Claude Code is the UNCONDITIONAL final step of plugin
install, not a PATH edge-case. Tell the user to confirm the server is live:

> "In the Claude Code UI, run `/mcp` and confirm an `sshgate` server appears
> and is connected. Treat the plugin as loaded ONLY once `/mcp` shows
> `sshgate` connected — the slash commands appearing is not enough.
>
> If `/mcp` does NOT list `sshgate`: fully quit and relaunch Claude Code, then
> re-run `/mcp`. If it is still missing, run `sshgate-mcp </dev/null` in a
> shell to see the startup error (usually `sshgate-mcp` not resolving on the
> PATH Claude Code was launched with — persist `~/go/bin` to the login profile
> and relaunch Claude Code from that login shell)."

Do not proceed past Step -1 until the user confirms `/mcp` shows the `sshgate`
server connected.

---

## Step 0 — Probe on-disk state

Run these to detect the current tier. Capture each one's result; you
will branch on them below.

```bash
test -f "${HOME}/.config/sshgate/ssh/sshgate_ed25519" && echo "ssh:yes" || echo "ssh:no"
```

```bash
getent passwd sshgatesigner >/dev/null 2>&1 && echo "user:yes" || echo "user:no"
```

```bash
systemctl is-active sshgate-signer-telegram 2>/dev/null || echo inactive
```

```bash
sudo test -f /var/lib/sshgatesigner/keys/gate.key 2>/dev/null && echo "key:yes" || echo "key:no"
```

```bash
sudo grep -E '^[[:space:]]*type[[:space:]]*=[[:space:]]*"telegram"' /var/lib/sshgatesigner/config/config.toml 2>/dev/null && echo "tg:yes" || echo "tg:no"
```

Classify:

- `ssh:no` AND `user:no` → **FRESH** install.
- `ssh:yes` AND `user:no` → **TIER-1 PRESENT** (read-only).
- `ssh:yes` AND `user:yes` AND `tg:yes` → **TIER-2 PRESENT** (local Telegram signer).
- Anything else → **PARTIAL** (mid-install; report the mismatch and ask the user to clean up before continuing).

Tell the user the detected tier in one line, e.g.
`Detected: fresh install (no SSHGate SSH key, no sshgatesigner user).`

## Step 1 — Branch on detected tier

### Branch A: FRESH install

Use `AskUserQuestion` to offer the three tiers. Question:
`"Which install tier do you want? You can add the local Tier-2 signer later by re-running this command; existing Tier-1 aliases stay read-only until you manually de-provision and re-add them."`

Options (header / description):

1. `"Read-only"` / `"Tier 1 — deploy gate to remotes, NO signer.
   Reads work; writes are denied at the gate. Fastest install, no
   sudo for the rest of the flow. Recommended for first try."`
2. `"Local Telegram signer"` / `"Tier 2 — install sshgate-signer-telegram +  master
   key + Telegram bot. Writes require a phone-tap approval. Adds
   ~10 minutes of setup."`
3. `"Hosted server signer"` / `"Tier 3 — the signer runs on a separate Linux
   machine and you approve on its web pages. This local setup menu does not
   install it; follow the hosted signer guide."`

Branch on the answer:

- Tier 1 → continue to **Tier 1 flow**.
- Tier 2 → continue to **Tier 2 flow** (do tier-1 prep first, then tier-2 add-ons).
- Tier 3 → print:
  `The hosted signer needs a separate Linux machine with HTTPS. This local setup command does not install it. Follow src/signer-server/README.md on that machine, and don't give the agent a login there.`
  Stop; do not run hosted deployment commands from this local setup flow.

### Branch B: TIER-1 PRESENT (re-run)

Use `AskUserQuestion` with:
`"Tier 1 is already installed. What would you like to do?"`

Options:

1. `"Verify"` / `"Re-check on-disk state, confirm the SSHGate SSH key is intact."`
2. `"Add local Telegram signer"` / `"Add the local signer and Telegram approval. Existing Tier-1 aliases remain read-only until you manually de-provision and re-add each one."`
3. `"Hosted server signer"` / `"Tier 3 — a signer on a separate machine; open its guide."`
4. `"Upgrade"` / `"Upgrade to the newest release: rebuild, relaunch the client, then update each server's gate by hand."`

Branch on the answer:

- Verify → run **Verify flow**.
- Upgrade → in the clone, run step 1 of the upgrade in Branch C. Then follow "Only read-only servers, and no signer?" in the section "Upgrading to v0.4" of `docs/install-step-by-step.md`. The user copies the gate to each server with their own SSH key.
- Tier 2 → continue to **Tier 2 flow**.
- Tier 3 → print the hosted-guide handoff from Branch A and stop.

### Branch C: TIER-2 PRESENT (re-run)

Use `AskUserQuestion` with:
`"Tier 2 is already installed. What would you like to do?"`

Options:

1. `"Verify"` / `"Re-check on-disk state, confirm sshgate-signer-telegram is active and the Telegram link works."`
2. `"Upgrade"` / `"Upgrade to the newest release, signer first (rebuild binaries, update the signer, relaunch the client, enroll the servers, then update every gate)."`
3. `"Reconfigure Telegram"` / `"Re-prompt for the bot token and/or allowed_user_id. Useful if you rotated the bot."`
4. `"Hosted server signer"` / `"Tier 3 — a signer on a separate machine; open its guide."`

Branch on the answer:

- Verify → run **Verify flow**.
- Upgrade → walk through these steps one by one (do not relaunch `sshgate-mcp` before `sshgate-signer-telegram` is upgraded). After step 1, read the section "Upgrading to v0.4" of `docs/install-step-by-step.md` in the clone (coming from 0.1.x, also "Upgrading from 0.1.x"): it has the checks that belong to each step:
  1. `cd "$CLONE" && git fetch --tags && git checkout "$(git tag -l 'v[0-9]*' --sort=-v:refname | grep -v -- - | head -n 1)" && make install-local` (builds the newest release and stages its verified `dist/gate` binary; `git pull` would build unreleased code that may not work with that gate).
  2. In a separate terminal: `sudo "$CLONE/scripts/install.sh"` (upgrades and restarts `sshgate-signer-telegram` first; preserves keys, config, and token).
  3. If 0.1.x was linked to a Telegram group chat, open a **private DM** with the bot and send `/start` (v2 approvals require the allowed user's private chat).
  4. If the async executor is installed, run `"$CLONE/scripts/install-executor.sh"` as the login user. Update the plugin with `claude plugin marketplace update sshgate` and `claude plugin update sshgate@sshgate`. Then fully quit and relaunch Claude Code (and every other MCP client) so it spawns the updated `sshgate-mcp`, and run `/sshgate:status`.
  5. The user runs `sshgate servers enroll` in their own terminal, on every machine and login that uses this signer, and compares the host keys on the card with each server's console. Never run it yourself.
  6. Upgrade each Tier-2 remote gate with `sshgate.update_gate(alias, reason)`. The user updates read-only servers by hand, as the guide shows.
- Reconfigure → jump to **Tier 2 — Telegram configure** section.
- Tier 3 → print the hosted-guide handoff from Branch A and stop.

### Branch D: PARTIAL

Print the detected state line by line (which of `ssh/user/key/tg`
came back yes/no) and tell the user the install is incomplete. The most
common case is `user:yes` with `tg:no`: `scripts/install.sh` ran but the
Telegram prompts were skipped or the run was cut short. `install.sh` is
idempotent, so re-running `sudo $CLONE/scripts/install.sh` usually
finishes it. Otherwise suggest `scripts/uninstall.sh` or cleaning state
by hand. Stop.

---

## Tier 1 flow — read-only

### T1.1 — Probe prerequisites

```bash
go version
```

If not 1.26 or newer, tell the user to install Go from
https://go.dev/dl/ and stop.

### T1.2 — Build binaries (in the user's clone, NOT the plugin cache)

Build runs in `$CLONE` (the git clone, which has `src/`), never in
`${CLAUDE_PLUGIN_ROOT}` (the cache has no `src/`). `make install-local`
puts `sshgate-mcp` on `$PATH` and stages the remote gate binary at
`~/.config/sshgate/bin/sshgate-gate-linux-amd64`. (`sshgate-signer-telegram`
is also built but unused in Tier 1.)

```bash
cd "$CLONE" && make install-local
```

Confirm the gate cross-binary was staged and the MCP binary is on PATH:

```bash
ls -la "${HOME}/.config/sshgate/bin/sshgate-gate-linux-amd64" && command -v sshgate-mcp
```

Report both. If `sshgate-mcp` does not resolve, tell the user to add
`~/go/bin` (or `` `go env GOPATH`/bin ``) to their `$PATH` and re-open the
shell, then re-run. Because `.mcp.json` invokes the bare PATH command
`sshgate-mcp`, after adding `~/go/bin` to PATH the user must fully **restart**
Claude Code (quit and relaunch) — not just `/reload-plugins` — so the
`sshgate-mcp` server is spawned with the updated PATH.

### T1.3 — Create the SSHGate SSH key

(`sshgate pubkey` would also create this key on first use; creating it
here keeps the walkthrough explicit.)

The SSHGate dedicated SSH key (`sshgate_ed25519`) is what the
`sshgate add` CLI lays into each remote's `authorized_keys` behind
the `command="~/.sshgate-gate/gate"` forcing entry. The key never
leaves the laptop; the public half goes to the remote.

```bash
mkdir -p "${HOME}/.config/sshgate/ssh" && chmod 700 "${HOME}/.config/sshgate/ssh"
```

Skip key generation if it already exists (idempotent):

```bash
test -f "${HOME}/.config/sshgate/ssh/sshgate_ed25519" && echo "exists" || ssh-keygen -t ed25519 -N '' -C 'sshgate-dedicated' -f "${HOME}/.config/sshgate/ssh/sshgate_ed25519"
```

Verify mode is 0600:

```bash
stat -c '%a' "${HOME}/.config/sshgate/ssh/sshgate_ed25519" 2>/dev/null || stat -f '%Lp' "${HOME}/.config/sshgate/ssh/sshgate_ed25519"
```

Expect `600`. If looser (e.g. 644), tighten:

```bash
chmod 600 "${HOME}/.config/sshgate/ssh/sshgate_ed25519"
chmod 644 "${HOME}/.config/sshgate/ssh/sshgate_ed25519.pub"
```

### T1.4 — Initialise the registry

(Optional: a missing registry counts as empty, and the first `sshgate add`
creates it. Writing `{}` now lets the Verify flow count servers.)

```bash
mkdir -p "${HOME}/.config/sshgate" && touch "${HOME}/.config/sshgate/servers.json"
```

If the file is empty (a fresh `touch` left it 0 bytes), write the
empty-registry JSON skeleton:

```bash
test -s "${HOME}/.config/sshgate/servers.json" || echo '{}' > "${HOME}/.config/sshgate/servers.json"
```

### T1.5 — Summarise

Print verbatim:

> SSHGate tier 1 (read-only) is ready.
>
> - SSH key: ~/.config/sshgate/ssh/sshgate_ed25519
> - Registry: ~/.config/sshgate/servers.json
> - gate binary: ~/.config/sshgate/bin/sshgate-gate-linux-amd64
>
> Add a server (read-only — no signer yet on Tier 1). Provisioning is a
> human-only CLI step; paste SSHGate's key (`sshgate pubkey`) into the host
> first, then:
>
>     sshgate add <alias> <user@host> --read-only
>
> Fresh installs run `gate doctor --pin --net=deny` automatically before locking
> down `authorized_keys` (pass `--net=allow` to pin allow-network reads, or
> `--accept-classifier-only` on a genuine Absent host without kernel jail
> support). Write tier (`--read-only`) is independent of read-jail capability.
> Already-gated recovery is nonmutating and does not require unused local
> installation files; duplicate-key preservation repair keeps existing gate/pin
> state. If provisioning reports an active lock (busy) or uncertain remote state,
> inspect `~/.sshgate-provision.lock/owner.json` on the host before retrying.
>
> Reads will work through the gate; writes will be denied locally with:
>
>     gate: no signing key configured (read-only install — re-run /sshgate:setup to add a signer)
>
> On servers with Landlock and unprivileged user namespaces, the gate runs each
> read inside a kernel jail that cannot write to the host. `/sshgate:status` and
> `sshgate.ping` refresh and display each host's observed `host_capability` (with
> `probed_at` age); to inspect mount details or change a host pin manually, log
> in with your own admin access as the registered user and run
> `~/.sshgate-gate/gate doctor`.
> Details: docs/install-step-by-step.md, "Check the server's read jail".
>
> Re-run /sshgate:setup any time to add a Telegram signer.

If the caller picked Tier 1, stop here. If they picked Tier 2,
continue to **Tier 2 flow** (Tier-1 state is the prerequisite).

---

## Tier 2 flow — local Telegram signer

This builds on Tier 1 (which must be in place — re-probe Step 0 if you
got here without running Tier 1 first).

### T2.1 — Confirm the files install.sh needs (already built by install-local)

`make install-local` (run in T1.2) depends on `make build`, so it already
produced `bin/sshgate-mcp` and `bin/sshgate-signer-telegram`, which
`scripts/install.sh` (T2.2) takes from `$CLONE/bin/`. The gate binary it
installs is the committed `dist/gate/sshgate-gate-linux-amd64`, which is
part of the clone (never rebuilt locally). Do NOT run a separate
`make build`; `install-local` is the single build command.

Just confirm the files install.sh needs are present:

```bash
ls -la "$CLONE/bin/sshgate-mcp" "$CLONE/bin/sshgate-signer-telegram" "$CLONE/dist/gate/sshgate-gate-linux-amd64"
```

If a `bin/` file is missing (e.g. T1.2 was skipped), run
`cd "$CLONE" && make install-local`. If the `dist/gate/` file is missing,
the clone is damaged: restore it with `git checkout -- dist/gate/`.

### T2.2 — Run the installer (single pass — user_id + token in one run)

`scripts/install.sh` is the single entry point for the system-level install.
ONE idempotent run does everything: creates the `sshgatesigner` user, the
`/var/lib/sshgatesigner/` skeleton, the systemd unit, the `--init` signing
keypair, AND — in the same pass — configures the Telegram backend (prompts for
your numeric user_id, writes the `[backend.telegram]` block, flips the backend
type from `stub` to `telegram`), prompts for the bot token, and copies the new
`gate.pub` to `~/.config/sshgate/pubkey-distrib/gate.pub` for the user who ran
`sudo`. There is no second pass and no hand-editing of the root-owned config.

Have TWO things ready before the user runs it — the script prompts for each in
order:

1. **Numeric Telegram user_id** — message @userinfobot on Telegram; it replies
   with an `Id:` line. That number is the `allowed_user_id` (the only account
   whose taps can approve writes).
2. **A Telegram bot token** — create the bot via @BotFather
   (https://t.me/BotFather): send `/newbot`, pick a name, pick a username
   ending in `bot`. BotFather replies with a token shaped like `7123456789:AAH...`.

**PAUSE** and tell the user verbatim:

> Open a separate terminal and run:
>
>     sudo $CLONE/scripts/install.sh
>
> (replace `$CLONE` with the actual path printed below).
>
> It runs ONE idempotent pass. When it reaches the Telegram backend it prompts:
>
>     [install] Telegram user_id (numeric), or press Enter to skip:
>
> Paste your user_id (from @userinfobot). Then it prompts:
>
>     [install] Paste the BotFather token (input hidden), or press Enter to skip:
>
> Paste the bot token — input is hidden, nothing echoes — and press Enter. The
> script writes the token (mode 0600, owned by `sshgatesigner`), enables and
> starts the daemon. It is safe to re-run if it fails partway. Tell me when
> it's done.

Print the resolved path with:

```bash
echo "$CLONE/scripts/install.sh"
```

After confirmation, verify the daemon, the config, and the token file:

```bash
systemctl is-active sshgate-signer-telegram
```

Expect `active`. If `failed`, run:

```bash
journalctl -u sshgate-signer-telegram -n 30 --no-pager
```

…surface the output and stop.

```bash
sudo grep -E '^type|allowed_user_id' /var/lib/sshgatesigner/config/config.toml
```

Expect `type = "telegram"` and a non-zero numeric `allowed_user_id`. If the
type is still `stub` or `allowed_user_id = 0`, the user pressed Enter past the
user_id prompt — have them re-run `sudo $CLONE/scripts/install.sh` and enter
the id when prompted (the script is idempotent and picks up where it left off,
appending the `[backend.telegram]` block without duplicating it).

```bash
sudo stat -c '%a %U:%G' /var/lib/sshgatesigner/tokens/telegram.token
```

Expect `600 sshgatesigner:sshgatesigner`. (If the user skipped the token
prompt too, this file is absent and the daemon will not start — re-run the
installer and paste the token.)

`scripts/install.sh` adds the user's account to the `sshgatesigner` group.
This is load-bearing: the signer's Unix socket is mode `0660`, owned by
`sshgatesigner`, so the MCP server (which runs as the user) can connect to it
ONLY if the user is in the `sshgatesigner` group AND that membership is ACTIVE
in the session. Without an active group membership every write is
permission-denied at the socket. (Reading the audit log under
`/var/lib/sshgatesigner/` without sudo is a secondary convenience of the same
group.) Group membership only activates in NEW login sessions — `newgrp
sshgatesigner` in a side terminal does NOT help the already-running Claude
Code, because the MCP server inherited the group set from the session Claude
Code was launched in. The user must log out and back in AND relaunch Claude
Code before writes work (enforced as a mandatory step in T2.6).

### T2.3 — Capture chat_id from /start

**PAUSE** and tell the user:

> Open Telegram, find the bot you just created (search the username
> you gave to @BotFather), and send `/start`. the signer's poller will
> capture your chat_id and write it to
> `/var/lib/sshgatesigner/config/peer.json`.

Poll for the file (up to ~30 seconds):

```bash
for i in $(seq 1 30); do
  if sudo test -f /var/lib/sshgatesigner/config/peer.json; then
    echo "captured"
    break
  fi
  sleep 1
done
sudo test -f /var/lib/sshgatesigner/config/peer.json || echo "not yet"
```

If captured, read it and report the chat_id back:

```bash
sudo cat /var/lib/sshgatesigner/config/peer.json
```

If still not present after 30s, tell the user to double-check they
sent `/start` to the right bot, then re-poll once. If still nothing,
stop and surface `journalctl -u sshgate-signer-telegram -n 30 --no-pager`.

### T2.4 — Confirm gate.pub is staged; manually re-provision each existing alias

The signer is now live with a new master key, and `scripts/install.sh`
staged its public key for the human-only provisioning CLI. This does
**not** alter any existing Tier-1 server: each remains read-only until the
user manually de-provisions and re-adds that exact alias.

Confirm the staged pubkey:

```bash
ls -la "${HOME}/.config/sshgate/pubkey-distrib/gate.pub"
```

Only if it is missing (the user runs SSHGate with a custom
`$XDG_CONFIG_HOME`, which `sudo` hides from the installer, or the staging
step warned), copy it by hand into the config directory SSHGate actually
uses:

```bash
CFG="${XDG_CONFIG_HOME:-$HOME/.config}/sshgate/pubkey-distrib"
mkdir -p "$CFG"
sudo cp /var/lib/sshgatesigner/keys/gate.pub "$CFG/gate.pub"
sudo chown "$USER" "$CFG/gate.pub"
chmod 644 "$CFG/gate.pub"
```

Then enumerate the existing aliases so the user can explicitly re-provision
each one:

```bash
jq -r 'keys[]' "${HOME}/.config/sshgate/servers.json" 2>/dev/null || echo "(no servers registered)"
```

If the list is empty, skip to T2.5 — there are no existing aliases to
re-provision.

> ⚠️ **There is no in-place tier-1 → tier-2 upgrade — by design.**
> Re-running `sshgate add <alias> <user@host>` on an already-registered
> alias is **rejected** ("alias already registered — de-provision it
> first") — it does NOT upgrade in place. An in-place tier flip was
> considered and rejected for security: any unsigned upgrade path the CLI
> could exercise is a path the agent could emulate — read-only is
> read-only (see #17 in `docs/ROADMAP.md`). Re-tiering
> is a manual de-provision + re-add: a Tier-1 gate has no signer pubkey, so
> `/sshgate:revoke` can't run on it — instead, on the host, replace SSHGate's
> forced `command="..."` line in `~/.ssh/authorized_keys` with `sshgate
> pubkey`'s plain line and remove `~/.sshgate-gate`, drop the alias from the registry
> (`~/.config/sshgate/servers.json`), then `sshgate add <alias> <user@host>`
> without `--read-only` (with the signer already set up), which finds the
> staged `gate.pub` and deploys signed-write. `sshgate revoke <alias>`
> prints the exact strip + forget commands for one alias; it changes
> nothing itself. Since v0.4, `sshgate add` without `--read-only`
> also asks for an approval card to enroll the server and its transfer keys
> on the signer's list (compare host keys with the server's console), and
> `sshgate servers enroll` enrolls registered servers and turns server-name
> checks on (`docs/install-step-by-step.md`).

Do not claim an alias is upgraded until the user has completed those manual
steps for that alias. If the user does not want to re-provision an alias now,
leave it unchanged and read-only.

### T2.5 — Final summary

First check whether the `sshgatesigner` group is ACTIVE in the session this
Claude Code (and thus the MCP server) is running in:

```bash
id -nG | tr ' ' '\n' | grep -qx sshgatesigner && echo 'group:active' || echo 'group:INACTIVE — log out/in and relaunch Claude Code before writes'
```

If this prints `group:INACTIVE`, the install is complete on disk but the MCP
server CANNOT connect to the signer socket yet (socket is `0660
sshgatesigner`; the user's group set was fixed when Claude Code was launched).
Do NOT declare Tier 2 ready-for-writes. Print the group-activation step below
and tell the user writes will be permission-denied until they complete it.

Print verbatim:

> SSHGate tier 2 (local Telegram signer) is installed.
>
> - Daemon: sshgate-signer-telegram (active, running as user `sshgatesigner`)
> - Socket: /run/sshgatesigner/sock
> - Audit log: /var/lib/sshgatesigner/log/approvals.log
> - Telegram bot chat_id captured: <N>
> - gate.pub staged locally: ~/.config/sshgate/pubkey-distrib/gate.pub
> - Explicit aliases re-provisioned as signed-write: <list supplied by the user, or none>
>
> Reads route directly; writes will buzz your phone for approval.
>
> Re-run /sshgate:setup any time — it's idempotent and detects the
> current tier.

### T2.6 — MANDATORY: activate the sshgatesigner group (required before writes)

This is a required happy-path step, not troubleshooting. `scripts/install.sh`
added your account to the `sshgatesigner` group, but a Unix group only
activates in NEW login sessions. The MCP server inherited its group set from
the session Claude Code was launched in, so it does NOT yet have
`sshgatesigner` active — and the signer socket is `0660 sshgatesigner`, so
every write will be permission-denied until the group is active.

`newgrp sshgatesigner` in a side terminal does NOT fix the already-running
Claude Code. You MUST:

1. **Log out and back in** (or fully restart your login session) so the
   `sshgatesigner` group becomes part of your active group set.
2. **Relaunch Claude Code** from that fresh login session.
3. **Resume** in the new session: run `/sshgate:status`, then `/sshgate:setup`
   — setup re-probes on-disk state, classifies the tier as TIER-2 PRESENT, and
   confirms you're ready for writes. (The relaunch discards this session's
   context, so this breadcrumb — not agent memory — is what carries you across
   the relaunch. `scripts/install.sh` prints the same three steps.)

Then confirm the group is active:

```bash
id -nG | tr ' ' '\n' | grep -qx sshgatesigner && echo 'group:active' || echo 'group:INACTIVE — log out/in and relaunch Claude Code before writes'
```

Only once this prints `group:active` is Tier 2 ready for writes. Until then,
reads work but every write returns a permission-denied at the signer socket.

---

## Verify flow

Run these checks in order; report each one's pass/fail.

```bash
test -f "${HOME}/.config/sshgate/ssh/sshgate_ed25519" && { stat -c '%a' "${HOME}/.config/sshgate/ssh/sshgate_ed25519" 2>/dev/null || stat -f '%Lp' "${HOME}/.config/sshgate/ssh/sshgate_ed25519"; }
```

Expect `600`.

```bash
test -f "${HOME}/.config/sshgate/servers.json" && jq -r 'length' "${HOME}/.config/sshgate/servers.json"
```

Reports the count of registered servers.

If Tier 2 is supposed to be present:

```bash
getent passwd sshgatesigner
systemctl is-active sshgate-signer-telegram
sudo test -f /var/lib/sshgatesigner/keys/gate.key && echo "key:yes" || echo "key:no"
sudo test -f /var/lib/sshgatesigner/config/peer.json && echo "peer:yes" || echo "peer:no"
sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram --version
id -nG | tr ' ' '\n' | grep -qx sshgatesigner && echo 'group:active' || echo 'group:INACTIVE — log out/in and relaunch Claude Code before writes'
```

Report each line. Any failure tells the user which tier-2 piece is
missing and points back at the relevant section. If the last line reports
`group:INACTIVE`, do NOT declare Tier 2 ready-for-writes: the MCP server
cannot reach the `0660 sshgatesigner` socket until the user logs out/in and
relaunches Claude Code (T2.6) so the `sshgatesigner` group is active.

## Optional Linux async executor

After signer setup, point the operator to
`docs/install-step-by-step.md#optional-linux-async-executor`. `make install-local`
installs the executor binary on Linux but does not enable a unit. The operator
runs `scripts/install-executor.sh --dry-run`, then `scripts/install-executor.sh`
as their login user, without sudo. Never enable or start this unit automatically.
They must refresh `sshgatesigner` group membership by logging out and back in,
or have an administrator restart `user@` if it persists, and run
`loginctl enable-linger "$USER"` for execution after logout. Restarting `user@`
terminates user services: save work first. `scripts/uninstall-executor.sh`
removes the service while retaining jobs and the binary; it also has `--dry-run`.
macOS, MCPB and Smithery installs have no executor and return
`executor_unavailable` for async requests.

For executor binary upgrades, re-run `scripts/install-executor.sh` as the login
user, with the same data configuration root and `--binary PATH` if used. Every
successful install enables and restarts the service, even when its unit is unchanged.

The unit directory comes from the user manager's first persistent
`systemd/user.control` entry in `UnitPath`, with `.control` removed.
`XDG_CONFIG_HOME` selects the executor's data root, not its unit directory.
Both scripts reload the manager before checking for conflicts. They refuse if
no persistent directory is available or the manager loads the unit from another
path; remove that conflicting installation and retry. Install also refuses a
symlink destination. If the manager does not load the written unit, install
restores the previous unit and refuses.

The name `sshgate-executor.service` is reserved for SSHGate. Uninstall stops it
even if its file was deleted, disables it, removes the unit and any remaining
links to it in the verified directory's `*.target.wants` directories, then reloads
the manager. Systemd disable may remove other links with this reserved name.
The binary and job records are retained.
