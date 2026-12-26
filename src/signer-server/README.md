# sshgate-signer-server

The hosted SSHGate signer keeps the approvals and the signing key on a machine of
its own, away from the laptop where the agent runs. It knows each laptop by its
own bearer token, queues their signing requests in SQLite, serves the web pages
where people approve, signs them in with one-time codes (TOTP) or passkeys
(WebAuthn), applies N-of-M and deny-veto policy, signs only after approval, and
writes an append-only audit stream.

It holds against an agent with root on the laptop only if the agent has no login
on this machine, and if people approve from a device that the agent doesn't
control. What it refuses and what it leaves to you: [Current scope and
limits](#current-scope-and-limits).

The server listens on private HTTP. A reverse proxy must provide the stable public HTTPS origin used by WebAuthn and the session-CSRF boundary.

## Fresh VPS install

Prerequisites: Linux with systemd, Go, OpenSSL, a public DNS name, and an HTTPS reverse proxy configuration ready for that name.

```bash
git clone https://github.com/andrometiq/sshgate.git SSHGate
cd SSHGate/src/signer-server
sudo env \
  SIGNER_SERVER_RP_ID=signer.example.com \
  SIGNER_SERVER_RP_ORIGIN=https://signer.example.com \
  SIGNER_SERVER_BOOTSTRAP_OPERATORS=alice,bob \
  SIGNER_SERVER_MACHINE_CLIENT_ID=alice \
  SIGNER_SERVER_REQUIRED_APPROVALS=1 \
  ./install/deploy.sh
```

To create an admin account at install time as well, see [Add an admin](#add-an-admin).

The installer creates an unprivileged service account, a private SQLite database, a 0600 bearer token for the first machine, a 0600 Ed25519 signing key, the initial TOTP operators and the optional admin, and a hardened systemd unit with the approval UI enabled. With self-approval disabled (the default), the requester and at least one other operator are required for a one-approval policy. Each new operator's TOTP URI and secret are written once to a 0600 `bootstrap-<operator>.txt` artifact under the state directory. Read it directly into the operator's authenticator, then securely remove it; never copy it to shell history, chat, or source control.

The installer deliberately does not configure TLS. Route the exact `SIGNER_SERVER_RP_ORIGIN` to `127.0.0.1:8443`. With Caddy, which also gets the certificate, this is the whole `/etc/caddy/Caddyfile`:

```caddyfile
signer.example.com {
	reverse_proxy 127.0.0.1:8443
}
```

Another proxy must also let a request wait 60 seconds, and must set `X-Forwarded-For` itself instead of passing on what the client sent.

Then open that origin in a browser and sign in with the bootstrapped TOTP code. Then register a passkey on the page "Passkeys" and use it from there on.

Important generated files:

- `/etc/sshgate-signer-server/keys/api-key.txt` — the key of the first machine, the one named by `SIGNER_SERVER_MACHINE_CLIENT_ID`. Copy it securely to that machine only; every other machine [gets its own](#one-key-per-machine).
- `/etc/sshgate-signer-server/keys/signing-key.ed25519` — master private key; never copy to a laptop.
- `/etc/sshgate-signer-server/keys/signing-key.ed25519.pub` — copy to `~/.config/sshgate/pubkey-distrib/gate.pub` on each laptop (where `sshgate add` looks for the gate signing public key) before provisioning hosts. After a [key replacement](#replace-the-signing-key), `sshgate keyset switch` updates that copy.
- `/var/lib/sshgate-signer-server/state.db` — approval, operator, factor, session, machine, and audit-index state. Keep every copy of it as you keep the signing key: it holds the TOTP secrets and the session ids as they are.
- `/var/lib/sshgate-signer-server/lease.key` — signs the [read leases](../../docs/install-step-by-step.md#turn-on-the-read-lease). Back it up with the signing key: without it a restored signer makes a new one, and every server with the lease on refuses unsigned reads until its `lease.pub` is replaced.
- `/var/lib/sshgate-signer-server/bootstrap-<operator>.txt`, and `bootstrap-<admin>.txt` for the admin — one-time 0600 TOTP enrollment artifact; remove after enrollment. Its first line names the account by role (`operator=<name>` or `admin=<name>`).
  - A partial artifact left by a crash is refused until you remove it; the next run then writes a new one.
  - While an account does not exist yet, any entry at its artifact path is refused, such as an artifact left over from an older database: remove it before bootstrapping that name again. Once the account row exists, a matching artifact is taken as that account's own (the crash-recovery case).
  - An artifact that no longer matches the stored factor (rotated after sign-in) is refused; remove it and rerun.

Re-running the installer preserves all keys and the database. An incomplete signing-key pair is a hard failure rather than an implicit rotation. The installer checks its settings before it needs root, then stops a running service before any bootstrap and starts the new binary at the end. If a run fails after the stop, it starts the service again on the new binary; fix the cause and rerun.

## Replace the signing key

The procedure, what `sshgate keyset` prints and what to do when it stops halfway are in [`docs/install-step-by-step.md`](../../docs/install-step-by-step.md#replace-the-signing-key). Read that section first. This one has only what differs for the hosted signer.

Run `--rotate-key` as root on the server. Only root can write the key directory, and the running service is not disturbed. Run `sshgate keyset` on every laptop that uses this server: each one reaches only the servers in its own `servers.json`. Its approvals go through the usual operators and quorum.

| Step | Where | Command |
|---|---|---|
| 1. Create the new key | server | `sudo /usr/local/bin/sshgate-signer-server --signing-key-file /etc/sshgate-signer-server/keys/signing-key.ed25519 --rotate-key=new` |
| 2. Add it to every server | every laptop | `sshgate keyset init` |
| 3. Switch the key files. First run `sshgate keyset switch` on every laptop: it lists the servers that are not ready | server | the command of step 1 with `--rotate-key=use-next` |
| 4. Restart: the new key signs from now on | server | `sudo systemctl restart sshgate-signer-server` |
| 5. Check, and put the new key where `sshgate add` takes it from | every laptop | `sshgate keyset switch` |
| 6. Back up `/etc/sshgate-signer-server/keys`, `state.db` and `lease.key` | server | your own backup |
| 7. Remove the old key from every server | every laptop | `sshgate keyset prune` |
| 8. Destroy the old key, only after step 7 is done on every laptop | server | the command of step 1 with `--db /var/lib/sshgate-signer-server/state.db --rotate-key=destroy-old` |
| 9. Make a new backup and delete the older ones, which still hold the old key | server | your own backup |

- Step 8 first reads the server list and the reported key ids from the database that `--db` names. It stops, and destroys nothing, if a server on the list that takes writes was not reported since the switch as accepting the new key, or if it can't check that. It then says why. `--force` prints the same and destroys the key all the same. A server that is not on the list is not checked. The service can keep running: the database is only read.
- The new key is `signing-key.ed25519.next` until the switch, and the old one `signing-key.ed25519.old` after it.
- If you keep the public key somewhere else than `signing-key.ed25519.pub` beside the private one, add `--signing-public-key-file <path>` to every `--rotate-key` command.
- Don't run `--rotate-key` with `sshgate-signer-telegram` on a laptop. With the hosted backend its own key signs no command, and it refuses.

**If the laptops pin a policy key** (`policy_pubkey_file`, see [Laptop backend](#laptop-backend)), it is this same signing key, and nothing updates that file for you. After step 4, print the new key on the server as 64 hexadecimal characters:

```bash
sudo od -An -v -tx1 /etc/sshgate-signer-server/keys/signing-key.ed25519.pub | tr -d ' \n'; echo
```

On each laptop, replace the file and restart its signer:

```bash
printf '%s\n' '<64 hexadecimal characters>' | \
  sudo install -o sshgatesigner -g sshgatesigner -m 600 /dev/stdin /path/to/hosted-policy-public-key.hex
sudo systemctl restart sshgate-signer-telegram
```

Until then that laptop refuses hosted policy approvals. Ordinary command approvals don't use the pin. A policy that the old key signed can't be changed after the switch: the server answers `policy_key_transition_required`, and there is no command for that transition yet.

## Add an operator

Run the offline bootstrap command as the service account. It creates a new operator but refuses to rotate an existing operator's factor. Without `--db` it uses the installer's database, the one shown here. Until v0.4 the default was `/var/lib/signer-server/state.db`; if a database is still there, the binary refuses to run without `--db` and says so.

```bash
sudo -u sshgate-signer-server \
  /usr/local/bin/sshgate-signer-server \
  --bootstrap-operator bob \
  --bootstrap-output-file /var/lib/sshgate-signer-server/bootstrap-bob.txt \
  --db /var/lib/sshgate-signer-server/state.db \
  --rp-id signer.example.com \
  --rp-origin https://signer.example.com
```

## Add an admin

Choose your own name for the admin, not one from this guide: anyone who knows an account name can lock its code sign-in (see [Sign-in lockout](#sign-in-lockout)). The name must not be in the operator roster.

With the installer, add `SIGNER_SERVER_BOOTSTRAP_ADMIN=<name>` to the `sudo env` settings of the install command above; the admin is bootstrapped as the service account after the operators.

By hand, upgrade the server and restart it first: an older binary lets an admin vote on legacy requests. Then run the bootstrap as the service account, with the output file in the state directory:

```bash
read -r -p 'admin name: ' admin
sudo -u sshgate-signer-server \
  /usr/local/bin/sshgate-signer-server \
  --bootstrap-admin "$admin" \
  --bootstrap-output-file "/var/lib/sshgate-signer-server/bootstrap-$admin.txt" \
  --db /var/lib/sshgate-signer-server/state.db \
  --rp-id signer.example.com \
  --rp-origin https://signer.example.com
```

The command prints only its outcome (`created`, `resumed` or `unchanged`), never the secret. Read the artifact as root (`sudo cat <path>`), load it into the admin's authenticator, then delete it. A name that already belongs to an operator is refused; an account's role never changes. There is no command to remove an account or reset its factor yet.

Factor changes after bootstrap require an authenticated session plus a fresh current TOTP proof. Successful TOTP timesteps are one-use across login, factor changes, and approval and cancel step-up; after signing in, wait for the authenticator code to rotate before re-authenticating. HTTP self-bootstrap is intentionally absent.

## Passkeys

Open the page "Passkeys", type a fresh one-time code and add one. From then on a passkey signs that person in and confirms approve, deny, cancel, revoke and "Deny all", instead of a code. The device must check the person (finger, face or PIN). Votes on permanent policies still take a code.

- Adding or removing one always needs a fresh code or another passkey. The last way to sign in can't be removed.
- [`--require-step-up`](#roles) (the installer's default) asks for a fresh code or passkey at each vote.

## Sign-in lockout

Each account has two buckets of ten wrong TOTP codes, and each bucket gets one try back every 2.4 hours. `signin` covers code sign-in (`/auth/login`, `/auth/totp/verify`); `session` covers every code a signed-in person enters (approve, deny, cancel, revoke, policy votes, factor changes, passkey registration). A wrong code spends a try; a right code spends none. An empty bucket refuses every code for that account and purpose, right or wrong, with 429 and a `Retry-After`, until a try returns. The buckets are in the database, so a restart does not reset them. Each counted wrong code logs one line (`auth: totp wrong code account="<id>" class=<bucket> count=<n>/10 ip=<address> path="<route>" server_time=<time>`), with `locked_until=` on the code that empties the bucket.

A sign-in lock stops only the codes: whoever has registered a passkey on the page "Passkeys" (`/account.html`) still signs in with it. Without one, only `--clear-totp-lock` helps. Anyone who knows an account name can keep it from signing in by code with ten requests a day; a person already signed in keeps approving, denying and cancelling until the session ends. A flood of about 2,048 sign-in requests a minute, each from its own address, blocks new sign-ins for everyone while it lasts; it does not reach people already signed in, whose step-ups are limited per account. To end a lock, run as the service account:

```bash
sudo -u sshgate-signer-server \
  /usr/local/bin/sshgate-signer-server \
  --db /var/lib/sshgate-signer-server/state.db \
  --clear-totp-lock alice
```

It clears both of that account's buckets and prints how many it removed. It needs no restart and may run while the service runs. It refuses root, a blank or unknown name, a database from before this release, and one from a later release that this binary does not know; there is no HTTP route for it. If the server clock was off by more than about 90 seconds, right codes were counted as wrong ones (`server_time` in the log shows the server's view): fix the clock, then clear each affected account.

## One key per machine

Each machine that asks this server has a name, its own key and an owner. The name is on every request, and the owner's own approval doesn't count for that machine unless self-approval is allowed. The first machine is the one the installer set up: its name is `SIGNER_SERVER_MACHINE_CLIENT_ID` and its key is `api-key.txt`.

The commands run on the server as the service account, and the service may go on running. Run them by hand, never through SSHGate or an agent: whoever sees a key is that machine.

| What | Command, after `sudo -u sshgate-signer-server /usr/local/bin/sshgate-signer-server --db /var/lib/sshgate-signer-server/state.db` |
|---|---|
| Add a machine | `--add-client bob-laptop --client-owner bob` |
| Give a machine a new key | `--rotate-client bob-laptop` |
| Add an agent that asks at `/mcp` | `--add-client ci-agent --client-owner bob --for-agent` |
| List the machines | `--list-clients` |

- The key is printed once, alone on stdout, and never logged. If it is lost, rotate again.
- The owner must be an operator: for a shared machine, the person responsible for it. The owner can't be changed later.
- A name can't be the name of an operator, an admin or another machine, in upper or lower case, and can never be used again.
- `--rotate-client` stops the old key at once. The machine's open requests stay and work with the new key. For a stolen machine that isn't enough: revoke it, which also ends its requests.
- **To revoke a machine,** open the page "Clients" (`/clients.html`) as any operator or admin, not only as its owner. It always needs a fresh code or passkey. The machine is locked out at once and its open requests end within seconds. Its reads end within 15 minutes on servers with the read lease on; elsewhere, remove its key line there. It can't be undone: a machine that comes back gets a new name. Signatures it already holds work until they end, at most 330 seconds. Revoking the first machine also ends permanent-policy requests on this server for good.
- Start-up warns when a machine's owner leaves too few operators to approve its requests.
- Each added machine makes every share of stored rows smaller (`--approval-max-full-rows` and `--approval-max-rows`). Older request details can be shed sooner. If a machine reaches its share of `--approval-max-rows`, its submits answer `queue_full` and the server log says `no share left`; raise `--approval-max-rows` or set `--approval-max-age`.

To bring a key onto a machine, add the machine on the server, then run these lines **on the machine**. They make a fresh key, and the one that `--add-client` printed is never copied. `SIGNER` is this server and `KEYFILE` is `api_key_file` in the machine's signer configuration.

```bash
umask 077
ssh SIGNER sudo -u sshgate-signer-server /usr/local/bin/sshgate-signer-server --db /var/lib/sshgate-signer-server/state.db --rotate-client bob-laptop > new.key
test -s new.key && sudo install -m 0600 -o sshgatesigner -g sshgatesigner new.key KEYFILE.new &&
  sudo mv KEYFILE.new KEYFILE && rm new.key && sudo systemctl restart sshgate-signer-telegram
```

Don't redirect onto the key file itself: that empties it before the command runs. Don't use `ssh -t`: it mixes the messages into the file. If `sudo` on the server asks for a password, run the command there and carry the key over yourself.

While a machine still sends an old or revoked key, its MCP only reports that the signer can't be reached, or, for a read that needs a lease, that the signer no longer accepts this machine. The local signer's log says why, at most once a minute: `the hosted signer refused this machine's key (401): put the new one in KEYFILE, restart.`

**Machines that share one key.** Before this version every machine used `api-key.txt`. After the upgrade they still work, but they count as one machine with one owner, so the other people can approve their own requests. To separate three machines:

1. Add the second and bring its key onto it with the lines above. Do the same for the third.
2. Then rotate the first one, with the same lines on the first machine. This stops the shared key, so do it last.

Open requests stay with the first machine. Until the last step, start-up, `--list-clients` and the page "Clients" say that it uses the key in the key file.

**The key file.** `api-key.txt` is read at each start. As long as its content doesn't change, the machine's own key counts, also one made by `--rotate-client`. A new content becomes the first machine's key at the next restart; a key that was ever used before is refused.

**Going back and restored copies.** An older program refuses the upgraded database: stop the service, put back the copy from before the upgrade, then start the old program. It knows only the key in `api-key.txt`, so put a new one there first if the shared key was rotated out. Any restored copy brings back old keys and revoked machines: open the page "Clients", then revoke or rotate again. If a copy of the database leaks, end all sessions and replace every account's TOTP factor.

### An agent without a local signer

An agent can ask this server itself, at `/mcp`: for a signature for one command, on a server that is on [the server list](#the-server-list) while its check is on. It gets three tools, and none of them approves: `request_signature`, `pick_up_signature` and `cancel_request`. A person approves on the usual pages. Then the agent sends the signed line itself, over ssh.

The agent can read its key, so it gets one of its own: `--for-agent` makes a key that starts with `sgm_` and opens only `/mcp`. All other keys are refused there. `--rotate-client` keeps what a key is for. On the agent's machine, in the folder where it works, for Claude Code:

```bash
claude mcp add --transport http sshgate-signer https://signer.example.com/mcp --header "Authorization: Bearer <key>"
```

It also needs [ssh set up](../../docs/install-step-by-step.md#set-up-ssh-once-for-each-server) so that it reaches the gate. The guide has the same with [`curl`](../../docs/install-step-by-step.md#a-hosted-signer-with-curl), and [`THREAT-MODEL.md`](../../docs/THREAT-MODEL.md), T12, says what this way costs.

- The server keeps no session, so the ticket from `request_signature` is all that leads back to a request. It works only with the same client's key.
- One pick-up waits up to 55 seconds, then it says to call again. The reverse proxy must let a request wait that long.
- A body may have 64 KiB, and a key 600 calls a minute.

## The server list

This signer keeps its own list of servers in its database. Once a person has turned the check on, it signs only for servers on the list, under the names they have there.

- **A server gets onto the list** by an enrollment that an operator approves; so does a change of its host keys, and turning the check on. Quorum, self-approval, the deny veto and step-up apply as for any request. The page shows what came of the approval: if the list has changed since the request was made, nothing is enrolled.
- **To take a server off it,** open the page "Servers" (`/servers.html`) as any operator or admin. With `--require-step-up` every removal needs a fresh code or passkey. While the check is on, its open requests and grants end within a second or so, and it gets no more signatures, except to remove its gate. Signatures already handed out work until they end, at most 330 seconds. Its read leases end within 15 minutes, also while the check is off. While it is off, a removal ends nothing else and the server still gets signatures once a person approves: deny or revoke its open requests on the page "Pending". If another account of the same machine stays on the list, signatures that name no account still work for the removed one; the page says so and names the other account before you remove. If you enroll it again, the card says NEW, not DIFFERENT HOST KEY: check its host keys.
- **While the check is on,** the `/v1` requests of older clients get no signatures: `/v1/sign` answers `client_too_old`, and open `/v1` requests end.
- **If the list can't be read,** the signer signs nothing and logs why. Approved requests get no signature and expire, most of them after about a minute. Put the last good copy of the database back, then make the requests again.
- **A restored copy** brings back the list of that time, also servers that were removed since. Open the page and remove them again.

## Offline policy maintenance

Policy terminal compaction and recovery-lease owner clearing are offline-only
operations. Stop the serving process first; the command takes the exclusive
maintenance lease before opening either resource. Both paths require absolute
paths, an existing database already at schema version 6 (the migration that
adds the policy tables) with a verified authority binding, and
an existing owner-only archive whose binding matches the database. They never
create or migrate a database and never repair an archive during preflight.

```bash
sudo -u sshgate-signer-server \
  /usr/local/bin/sshgate-signer-server \
  --db /var/lib/sshgate-signer-server/state.db \
  --policy-archive-dir /var/lib/sshgate-signer-server/policy-archive \
  --compact-policy-before 2026-08-01T00:00:00Z

sudo -u sshgate-signer-server \
  /usr/local/bin/sshgate-signer-server \
  --db /var/lib/sshgate-signer-server/state.db \
  --policy-archive-dir /var/lib/sshgate-signer-server/policy-archive \
  --clear-policy-recovery-lease pr_0123456789abcdef0123456789abcdef
```

The two maintenance actions are mutually exclusive. Compaction publishes a
content-addressed full archive record before replacing the terminal database
row with its tombstone. Owner clearing increments the recovery generation, so
all outstanding workers remain fenced.

## Permanent-policy serving

The permanent-policy plane is requested when any policy flag is set. Serving
requires the complete set below plus the existing `--ui`, RP, machine
principal, quorum, database, API-key, and signing-key configuration:

```text
--policy-authority-id pauth_0123456789abcdef0123456789abcdef
--policy-archive-dir /var/lib/sshgate-signer-server/policy-archive
--policy-archive-id parch_0123456789abcdef0123456789abcdef
--policy-audit-file /var/log/sshgate-signer-server/policy-audit.jsonl
--policy-max-rejection-bytes-per-principal 8388608  # optional
```

The database, archive directory, and audit file paths must be absolute. The
optional rejection cap defaults to 8 MiB and may only be reduced to a positive
decimal value. A partial policy flag set is a startup error; leaving every
policy flag empty preserves ordinary hosted signing without mounting v2 policy
routes.

## Laptop backend

Put the machine's own key into a 0600 local file ([One key per machine](#one-key-per-machine)), then select the hosted backend in the signer configuration:

```toml
[backend]
type = "hosted"

[backend.hosted]
base_url = "https://signer.example.com"
api_key_file = "/path/to/hosted-api.key"
client_id = "alice"
policy_pubkey_file = "/path/to/hosted-policy-public-key.hex"
policy_authority_id = "pauth_0123456789abcdef0123456789abcdef"
poll_wait_sec = 30
timeout_sec = 60
```

The two policy fields are an inseparable trust anchor. The public-key file must
be owned by the signer process, must not be a symlink, must have no group/world
permission bits, and must contain exactly 64 lowercase hexadecimal characters
with at most one trailing newline. Omitting both leaves hosted policy approval
disabled while ordinary hosted command approval continues to work.

The key decides which machine this is. The server stores that name with each
request and shows it to approvers; it ignores the `client_id` of ordinary
requests, which must only be set. The two policy fields work only on the first
machine, and there `client_id` must be the server's
`SIGNER_SERVER_MACHINE_CLIENT_ID`: the policy authority has one fixed requester.

The gate on every writable server must trust the hosted signer's public key. Place the generated public-key file at `~/.config/sshgate/pubkey-distrib/gate.pub` on the laptop before running the human-only `sshgate add` flow, which installs it on each server it provisions without `--read-only`. `sshgate add` without `--read-only` then asks for an enrollment approval on this signer (omitting transfer keys, which the hosted signer does not keep); while [the server list](#the-server-list) check is off, it proposes all of `servers.json` and turns checks on only if every writable server is covered. `sshgate add --read-only` asks for nothing and prints `sshgate servers enroll <alias>`.

## HTTP planes

The credentials are structurally separated:

| Plane | Routes | Authentication |
|---|---|---|
| Machine | `POST /v1/sign`, `GET /v1/poll/{id}`, `GET /v1/audit`, `/v2/approvals/*` | The machine's bearer key; each machine sees only its own requests |
| Agents | `POST /mcp` | A key made with `--for-agent`, which opens nothing else |
| Human | `/auth/*`, `/ui/*` | Opaque HttpOnly session cookie; mutations also require the exact configured Origin and JSON content type |
| Static UI | `/`, `/*.html`, `/*.js`, `/app.css` | Login page is public; data APIs remain session-gated |
| Health | `GET /healthz` | Public liveness only |

While [the server list](#the-server-list) check is on, `POST /v1/sign` is refused before its body is read (`400`, `client_too_old`), and open `/v1` requests end without signatures: `GET /v1/poll/{id}` answers `error` (`server_list_changed`), and `denied` once the signer has ended the request. Current clients use `/v2/approvals/*` (including `POST /v2/approvals/server-lookup` and `POST /v2/approvals/server-report`).

The policy human surface is five session-only JSON routes under
`/ui/policy`: the full pending queue, request detail, approve, deny, and audit.
Its dedicated pages render the admission-frozen
`sshgate-policy-review-v2` document, frozen signer/digest evidence, and audited
votes using text nodes only. Terminal tombstones retain their opaque review ID;
detail and audit resolve the verified content-addressed archive record instead
of consulting the current policy head. The ordinary command UI and its v1
routes remain separate and unchanged.

The embedded UI has no external assets and enforces a restrictive Content
Security Policy. The ordinary pages render display-redacted commands (with
hidden-byte counts and original command SHA-256; K20), target server, host-key
fingerprint, validity, tally, voters, and final audit rows.

## Current scope and limits

- SQLite is single-node; do not run multiple server replicas against one local database file.
- TLS termination, DNS, backups, and log shipping remain operator responsibilities.
- `SIGNER_SERVER_REQUIRED_APPROVALS` sets the positive N copied into each new request. The installer rejects a fresh roster that cannot satisfy N after self-approval policy is applied. There is no operator-facing policy-management screen yet.
- Machines share the limits on stored rows: each gets an equal part of `--approval-max-full-rows` and `--approval-max-rows`. The permanent-policy plane serves only the first machine.
- Hosted standing grants, secret reveal, signed network reads (`run` with `network=true`), box-to-box transfer, and transfer-key registration fail closed; use the local Telegram signer for those features. In practice the agent's `request_grant`, `transfer`, `run` with `reveal=true`, and signed `run` with `network=true` are refused under the hosted backend, and so is `sshgate xfer-register`.
- An account starts with a TOTP code. Each person adds passkeys on the page "Passkeys" and then signs in and confirms with them; votes on permanent policies always take a code. A passkey belongs to `--rp-id`: under another domain, everybody registers again.
- `/healthz` is liveness, not dependency readiness; production monitoring should also exercise an authenticated workflow.
- The database holds the TOTP secrets and the session ids as they are: guard every copy of it like the signing key.
- A signature that is already out works for up to 90 seconds (330 for gate updates and key changes), and a command that has started is not stopped. No single command locks everything at once.

The embeddable implementation lives under `pkg/signerkit` and `pkg/signerkit/hosted`; this binary is the reference deployment surface over the same signing core used by the local signer.

## Durable ordinary approvals

The `/v2/approvals` machine routes require a machine's bearer key in both
machine-only and UI modes, and the first machine's name, `--machine-client-id`,
must be set. The ordinary worker
runs with or without the policy plane. It expires requests, sheds settled
payloads, flushes durable audit events, logs E59 structured queue metrics
(`approval queue metrics: ...`) on startup and every 5 minutes (no new HTTP
endpoint is added), and deletes eligible rows only when maximum age is enabled.
Shutdown stops and joins it and the advisory pool before closing SQLite.

A damaged record in the database holds up neither the worker nor new requests,
and the pages, "Deny all" and a machine's own list show the other requests
without it. It is logged once per start as `damaged approval record skipped`, and the metrics
line counts them as `damaged=`. Nobody can approve, claim or sign anything from
such a record, and it keeps its place under the limits. To repair it, stop the
signer and restore the database from a backup.

The signer takes one new request of each machine at a time, so a machine that
sends on many connections doesn't hold up the others. Its further requests wait,
and after 5 seconds get `busy`; sending them again is safe.

With `--ui`, operators and admins view and act on v2 records via
handle-addressed `/ui/v2/request/{handle}` routes, inspect live approved
requests on `GET /ui/live` (shown in the "Live approvals" section of
`pending.html`, backed by SQLite Migration 11 `idx_approvals_v2_live` and
filtered in memory with pure `Clock`), and revoke live approvals via
`POST /ui/v2/request/{handle}/revoke`. For v0.4 clients, which set
`mint_at_pickup`, nothing is signed at approval: the first Claim pre-mints
outside the transaction within `[trunc(now) − 5 s, now + 5 s]` inside the 60 s
pickup window (re-minting once on a stale spec, then returning retryable 503
`busy`), and `request.html` offers shorter execution validity presets (`15`,
`30`, `60`, `120` s strictly below the request's largest step TTL; deciding
approvals take the minimum cap and never widen). Older clients continue to
receive legacy `decided_at` minting and unchanged review views. Hosted standing
grants remain fail-closed, so hosted live controls apply to command approvals
only.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--approval-validity` | `24h` | Pending validity, `5m` through `168h` |
| `--approval-retention` | `168h` | Positive age for shedding settled payloads |
| `--approval-max-age` | `0` | Zero keeps terminal rows indefinitely; a positive age enables eligible deletion |
| `--approval-report-horizon` | `24h` | Report horizon, `1h` through `168h` |
| `--approval-max-full-rows` | `4096` | Positive full-row ceiling, at most the total ceiling |
| `--approval-max-rows` | `200000` | Positive total-row ceiling |
| `--legacy-v1-pending-ttl` | `24h` | Positive lifetime frozen into new v1 pending requests |
| `--assist-timeout` | `5s` | Positive advisory timeout, capped at five seconds |

Durations use Go duration syntax (`168h`, not `7d`). The installed unit spells
out these defaults. Customize its `ExecStart` with a systemd override, retaining
the credential, identity and UI arguments. `--config` remains reserved; no new
TOML configuration is read. `--required-approvals` cannot exceed 256 in either
mode. Existing rows keep their frozen policy and expiry. A draft may request a shorter
validity; its expiry uses the smaller of that request and the configured validity.

Advisory assessment is **opt-in and disabled by default** (K7). Enabling it by
setting all three of `--assist-endpoint` (the full Chat Completions URL),
`--assist-model`, and `--assist-key-file` (a non-symlink, owner-only key file,
normally mode 0600) sends **redacted** command text and the agent-supplied
`reason` for each approval request to that configured external provider (never
raw secrets caught by the redactor). Startup validates the configuration
without contacting the endpoint. Four calls may run concurrently, with no
queue; saturation or failure yields an unavailable advisory and never an
approval. Each call receives a separately redacted copy with a fresh salt.

The request page shows the advice under `AI advice (written by a model; it can be wrong)`. It says
whether the stated reason matches the commands, and if not, which command,
which piece of it, and why. That is all the AI does here. The AI check of a standing grant with
instructions exists only at the local Telegram signer, because a hosted signer has no standing
grants. What the advice is worth, and what the provider gets: T13 in
[THREAT-MODEL.md](../../docs/THREAT-MODEL.md).

The stored review also uses the complete redaction rules and a fresh per-request
salt. No salt is persisted.

Ordinary audit JSON lines and diagnostics share one process-owned stderr
transport, including HTTP errors and the default logger. Regular files, pipes,
and journald are supported without changing descriptor flags. Audit lines are written one at a
time, and a request or vote that needs one waits for its turn. A stalled writer
bounds that wait to five seconds; a bounded diagnostic queue counts dropped
lines. Audit failures leave durable outbox events pending for retry. Delivery
is at least once: deduplicate by `event_key`. The installer uses journald;
configure collection and retention on the host. The separate permanent-policy
audit file remains required for the policy plane.

Starting this version migrates SQLite forward, including approval records,
the legacy-expiry outbox, and, from v0.2.0, Migration 10
(`approvals_v2_pending_index`), Migration 11 (`approvals_v2_live_index`),
Migration 12 (`machine_clients`) and Migration 13 (`server_list`). Accounts,
authenticator codes, open requests and old decisions stay. Stop every
old process first: the version is checked only when the database is opened, so
an old process that keeps running signs without any look at the server list.
Back up the database before the upgrade: an older binary refuses the migrated
database (`schema_migrations contains unsupported version 10`), so going back means
putting that copy back, and what was asked and decided since then is lost.

The rest follows in this order; `docs/install-step-by-step.md` §"Upgrading to
v0.4: signer first" has each step:

1. This signer server.
2. On every laptop that uses it, the local signer `sshgate-signer-telegram`,
   which forwards the requests to this server. An older one refuses those of v0.4
   programs.
3. On every laptop, `sshgate-mcp`, `sshgate-executor` and `sshgate` together, then
   a restart of every MCP client.
4. `sshgate servers enroll`, on every machine and login.
5. Every gate.

## Roles

Operators approve and deny, and count toward N. Admins can sign in, read the
approval views and cancel a pending request, one at a time or all at once; they
never approve, deny or count toward N.

"Deny all pending…" on the page "Pending" is for admins only. It first shows the
list of what would end, and then ends exactly those. With more than 256 pending
requests it refuses. It always needs a fresh code or passkey when `--require-step-up` is on, and the list
is good for five minutes. Requests of clients older than v0.2.0 are not on it:
cancel those one by one.

Both operators and admins can revoke a live approved v2
request (`POST /ui/v2/request/{handle}/revoke`); the role check runs fail-closed
inside the SQLite transaction, and revoking an unclaimed record prevents any
signature from being minted (`nothing_signed`), while revoking an already-claimed
record erases the signer's copy (`signer_copy_erased`; delivered envelopes
remain admissible at the offline gate until `exp` + 30 s skew). With
`--require-step-up` (the installer's default) both cancel and revoke need a
fresh TOTP or passkey proof, as a vote does, and one proof covers that session's
cancels and revokes of requests for the next five minutes (no-op checks for unknown or
already-not-live records run first so they spend no code); a restart ends that
window. Revoking a machine always needs its own fresh proof, whatever
`--require-step-up` says. A
cancel or revoke then depends on the server clock and on the account's code
bucket: with
the clock off by more than about 90 seconds, or the bucket empty, no code can
cancel or revoke until the clock is fixed, 2.4 hours pass or `--clear-totp-lock`
runs. A passkey still can; without one, pending or live requests end only by
expiry. On request
pages the UI disables an admin's vote buttons;
the policy review page still shows them, and the server refuses an admin's
policy vote. Accounts are created only offline (`--bootstrap-operator`,
`--bootstrap-admin`). Each start with the UI logs one `account roster:` line
naming the operators and admins; read it with
`journalctl -u sshgate-signer-server`.
