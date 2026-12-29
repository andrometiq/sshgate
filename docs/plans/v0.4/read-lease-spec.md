# v0.4 part 4: the read lease (spec, revised after two critiques)

Status: built in v0.4.0.

1. **You get:** a machine that you revoke can no longer read your servers, at the latest 15 minutes later. With the hosted signer,
   on a server that another machine is reading, it is about a minute; with one command from another machine, seconds.
2. Today it can read for as long as its key line stays on the server, whatever the signer says.
3. **How:** each read carries a signed pass (a "lease"), good for 15 minutes on one server account. The gate checks it on every
   command. Your signer hands passes out by itself, without a tap, as long as the machine is allowed.
4. **Plain ssh without the MCP still works:** `ssh web-1 "$(sshgate lease web-1 'df -h')"`, after one block in `~/.ssh/config`.
5. **Day to day you do nothing extra.** But when the signer is down, reads stop: after up to 15 minutes for a session that was
   just reading, at once for a new session and for plain ssh.
6. One read can run for at most 15 minutes (`journalctl -f` then ends). Longer jobs need an approved write.
7. **You must do, once per server:** `sshgate servers lease on web-1` and one tap. For a read-only server, one line that you paste
   over your own login instead. Its gate must be v0.4 and the server on the signer's list first.
8. **To cut a machine off:** hosted signer: revoke it on the clients page, as today. Local signer: `/live`, "Stop reads".
9. **If the signer is lost:** your own SSH login never needs a lease. `rm ~/.sshgate-gate/lease.pub` ends the demand.
10. Size: about 895 lines of code without tests, no new service, no new database table. Which servers get it: §12.

Line references are to `feat/v0.4-server-list` (1177d30). "Measured" means a small experiment on the development machine.

## 1. The whole design in one picture

```
client ── "a lease for web-1; my key for it is P" ──> signer: caller allowed? server on the list? reads not stopped?
       <── lease: "holder of P may read as deploy on web-1 until 10:15" ──   signed with lease.key, never the write key
client ── ssh: "SSHGATE_LEASE:<lease>.<command signed with P's private half> df -h" ──> gate: checks both, runs the read
```

Four new things exist: `lease.key` at the signer; `lease.pub` on each server that has the lease on; a small file `lease.cut` beside
it; and the prefix.

## 2. The lease itself (question 1)

One word in front of the command, then a space:
`SSHGATE_LEASE:<payload>.<signature of the signer>.<signature of the holder>`, each part base64url.

Payload: `{"v":1,"host":"SHA256:...","user":"deploy","by":"laptop","pub":"...","iat":1766600000,"exp":1766600900,"cut":1766500000}`

| Field | Why |
|---|---|
| `host` | One host key fingerprint, the one that the client saw. The gate accepts any of its own, as for writes (`src/hostkey/load.go:14`). |
| `user` | The account, as in writes. Without it, a lease for `deploy` would also read as `root` on the same server. |
| `by` | The machine's name at the hosted signer, or `local-uid:1000`. Only for the gate's audit log. |
| `pub` | The holder's public key. The client makes the pair in memory, one per lease, and never writes it to disk. |
| `iat`, `exp` | The gate itself refuses a lease that is longer than 900 seconds. |
| `cut` | When the hosted signer last revoked a machine or gave one a new key. Absent if it never did. See §7. |

- **Two signatures.** The signer signs `domainSigningBytes("lease", payload)`; the context is reserved already
  (`src/sigwire/context.go:48`), so a lease never passes as a write signature, nor the other way round. The holder signs the
  payload and the exact command after the space, under a new context `lease-use`: `domainSigningBytes("lease-use", payload)`, then
  the command. That context can't be named in an `SSHGATE_SIG` payload.
- **Why the holder signs.** The prefix stands in the environment of the login shell and the gate. On a server without the kernel
  read jail (stock Ubuntu 24.04 until root adds a profile, `docs/THREAT-MODEL.md:198`) any read of the same account can see it
  there. With a plain pass, a revoked machine could take the next machine's pass, again and again. With this one it can only
  repeat the very same command. Cost: about 35 lines.
- The gate checks the signatures over the bytes that it received. It refuses a payload that isn't exactly what our own encoder
  writes: unknown and repeated fields, and anything behind the JSON. In it, `pub` is standard base64.
- **Size, measured:** 456 characters for `deploy` on `laptop`, at most 696: an account of 64 and a machine name of 128 characters, as
  `--add-client` takes them (a longer first `--machine-client-id` gets no lease). No spaces, nothing that a shell changes. One
  signature check takes 0.1 ms.
- **No key id:** the gate tries its lease keys, four at most. **No counter:** a signer restored from a backup would count from too
  low and lock everybody out. A time doesn't have that problem.

## 3. How it reaches the gate (question 2)

**In the command line.** The other ways lose:
- An environment variable (`SetEnv`) needs `AcceptEnv` in each server's sshd configuration, so root and an sshd reload.
- A file left on the server would serve everybody. The gate can't tell which key line logged in (the forced command has no
  arguments, `src/gate/cmd/sshgate-gate/main.go:127-134`), so a revoked machine would read on another machine's file.
- Standard input: here sshd gives the gate a pipe, and every process of the account can open it. Measured: a watcher took 14 of
  30 leases although the gate hid itself first. It also costs a round trip per read.

| Who | What happens |
|---|---|
| MCP, and the executor's read steps | The SSH client adds the prefix. The agent sees nothing. |
| `sshgate` CLI | The same client. Almost everything that it sends is a probe, which needs no lease (§6). |
| `sshgate xfer-status` | Today it runs `ls` over an SSH path of its own (`src/mcp/tools/provision.go:1095`). It moves to the shared client. Without a listing, also after a refusal, it prints `unknown`, not `no`. |
| Transfers, update, revoke, key set change | Signed. No lease. |
| Plain ssh | `ssh web-1 "$(sshgate lease web-1 'df -h')"` |

`sshgate lease <server> '<command>'` prints the whole line to send. If it gets no lease it prints the command alone, says why on
stderr and exits 1; the gate then refuses with its own text. (Printing nothing would be worse: an empty command answers
`SSHGATE_OK`.) A command that needs no lease is printed alone too, with exit 0 and without asking the signer. Line breaks at the
command's end are dropped, as `$(...)` drops them and the lease is for the exact line.
- **For plain ssh the user sets up one block per server** in `~/.ssh/config`: address, account, SSHGate's key, `IdentitiesOnly yes`.
  Without that word ssh may log in with another key, past the gate. So `ssh web-1` alone must answer `SSHGATE_OK` first. The usage
  text of `sshgate lease` says both; the gate's refusal sends agents there.
- **A refusal is told in words,** with "tell the user" at the end, and never with a line that an agent could paste.

It needs the `sshgate` program and a signer that this machine may ask: the local daemon, or a daemon that
forwards with the machine's hosted key.

**In the gate:** the prefix is cut off right after the command is read (`main.go:194`), before the empty probe and the log. The rest
is handled exactly as today, so the audit log and the child never see the lease; the record gets `lease_by`, and a
refused or ended read the `deny_reason` `lease:refused` or `lease:ended`. A refusal names `lease_by` only for a good lease that is
older than the last revoke. A lease that nobody demands is ignored. A prefix with no command after it is not cut off: the gate
refuses that line as an unknown command, because an empty command would answer `SSHGATE_OK`. That line is logged whole; its lease
is good for no command.

## 4. The key, and why a gate trusts it (question 3)

**At the signer:** `lease.key`, mode 0600, its own random key. Not derived from the signing key, because replacing the signing
key must not end the leases. Both signers make it at start if it is missing, with one shared function, and log that:
- Local: beside `gate.key`, where the daemon already writes `server-list.json`
  (`src/signer/cmd/sshgate-signer-telegram/main.go:688`).
- Hosted: beside the database. The service may write there and not into its key directory. `deploy.sh` doesn't change. The lease
  key alone opens nothing: a reader also needs a key line on the server.

**At the server:** `~/.sshgate-gate/lease.pub`: one public key per line, 64 hex characters, one to four lines.
- **The file is the switch.** Absent: no lease needed. Present: every unsigned read needs one. Damaged, writable by others,
  or a link to nothing: unsigned reads are refused and the text says so. Same checks as for `gate.pub`
  (`src/keyset/keyset.go:184`); the owner of the file doesn't matter, so root may write it.
- The same for read-only and writable servers. The same account already owns `gate.pub`, so the trust is the same.
- **More than one line** is for two laptops with a Telegram signer each, and for a move to the hosted signer without a gap.
- Hex, not base64: the secret filter hides about half of all base64 keys on a card, and no hex key (measured).

**Why not the reserved `lease` role in `gate.pub`?** A read-only server has no `gate.pub`; a key set needs a `sign` key; and the
rotation ceremony would have to learn roles (`docs/plans/v0.4/key-rotation-plan.md:980`). A file is far smaller. The role stays
reserved and unused.

**Putting the key there needs no new gate command.** It is one shell line, for the classifier a write (measured):
- on: `umask 022; set -C; test ! -e F && rm -f F.new && echo <hex key> > F.new && mv -fT F.new F`, where F is `~/.sshgate-gate/lease.pub`. The file
  is always written whole and moved into place. `--add` writes the new key and then the keys that F has. With `set -C` the shell
  makes a new file, so it has the mode of the umask. `test` is there only if the gate said "off": the file of a second laptop that
  came meanwhile is not replaced.
- off: `rm -f ~/.sshgate-gate/lease.pub`
- For pasting, the same line stands inside `sh -c '...'`. It is run as the account, never as root: the account owns the folder, and
  a link in it would lead root elsewhere. For a login as root the message says `su -s /bin/sh deploy` first.

**Order for one server, `sshgate servers lease on web-1`:**
1. Ask the gate for its state. Older than v0.4: stop and say how to update the gate. Stop also if the account name in the answer
   isn't the registered one.
2. Ask the signer for one lease for this server. The answer brings the public key. Not on the list: stop with the enroll command.
   Nothing has changed yet.
3. Say: "From now on web-1 answers reads only from machines that run SSHGate v0.4 and use a signer that it accepts: this one.
   Restart SSHGate on them first. All others lose their reads."
4. Writable: the line above, for approval (one tap), with the runner that the MCP uses (`src/mcp/tools/run.go:452`). Read-only:
   print the line to paste, and wait for Enter.
5. Ask the gate for its state again. If it has the key, do one read with a lease. If anything is wrong, say why (for example the
   server's clock) and offer `off`.

If this signer's key is there already, it does only the read. If only another signer's key is there, it stops and offers `--add` or
`--replace`. `--add` stops at a fifth key. A damaged file needs `--replace`.

**Nobody can be locked out:** signed writes, the probes, the host key read and the admin's own login never need a lease. So a wrong
key on a writable server is one more tap, and on a read-only server one more pasted line.

**Replacing the lease key** is only needed after a theft, for example of a signer backup. Move `lease.key` away, restart the signer,
then `on --replace` for each server, all in one go. Until its turn a server refuses your reads, and still accepts leases that the
thief makes; he needs a key line there too. `lease.key` belongs in the same backup as the signing key.

## 5. Turning it on and off, old software (question 4)

Opt-in per server. It can't be the default: a read-only installation may have no signer at all.

| Gate | Client | Result |
|---|---|---|
| lease off, or v0.3 | any | As today. A client never sends a lease before the gate has said that it wants one: a v0.3 gate takes the prefixed line for a write and refuses it. |
| lease on | v0.4 | Works. |
| lease on | older, or a session from before the update | Exit 77 and the gate's text, which says to update and restart SSHGate there. Writes still work as far as v0.4 allows them. |

- `SSHGATE_KEYSET_STATUS` gets one more field: `"lease":{"state":"off|on|damaged","keys":["<key id>"]}`. Clients ignore unknown
  fields there (`src/mcp/tools/keyset_ceremony.go:360`).
- `sshgate servers check` already asks every server for this status. Under each server it gets one more line: off, on, damaged, or **on
  with a key that is not this signer's**. It no longer skips read-only servers. Where the lease is on, it also does one leased read
  and says why that failed. A gate from before the lease counts as off, no usable answer as `unknown`. The exit code is 1 if the
  lease is damaged or unknown, or the read failed.
- `sshgate servers lease off web-1`: an approved write. If that fails, the server is read-only or its gate gives no usable answer:
  the line to paste.
- For the person at the terminal only: no MCP tool, and no text for an agent names it as something to run.
- `sshgate add` ends with one line that says how to turn it on. It does not turn it on.
- A gate update keeps the file. An update to a gate that doesn't know leases is refused while `lease.pub` exists, also a damaged
  one, like the guard for the key set (`src/gate/cmd/sshgate-gate/update.go:182`). The new marker is
  `SSHGATE_GATE_CAPS{lease1}`. A revoke removes the whole directory (`src/gate/revoke.go:97`).
- **Signer lost:** over your own login, remove `lease.pub`. With a new signer, turn it on again.

Order for the whole thing: signer, clients (restart sessions and the executor), gates, then `on`. The gate part must be in the one
v0.4 gate update. Otherwise every server needs a second one.

## 6. What needs a lease (question 5)

| Needs one | Needs none, and why |
|---|---|
| Unsigned reads, on read-only and writable servers | Everything with `SSHGATE_SIG` (writes, reveals, network reads, transfers, update, revoke): a human or a grant allowed it, and the signature is 5 minutes long |
| The confined read envelope `SSHGATE_READ1` | `SSHGATE_KEYSET`: carries its own signature |
| Unsigned read steps in a batch | The empty probe, `SSHGATE_VERSION`, `SSHGATE_JAIL`, `SSHGATE_KEYSET_STATUS`: constant questions about the gate, and the way to find out what is wrong |
| | Exactly `grep -h . /etc/ssh/ssh_host_*.pub` (`src/mcp/tools/server_enroll.go:36`): public keys, and enrolment comes before the first lease |

**Gate:** every read goes through `execRead` (`src/gate/cmd/sshgate-gate/readjail.go:201`), called at `main.go:280` (read-only),
`main.go:387` (writable) and `envelope.go:75`. If the approval is `unsigned` and `lease.pub` exists, a valid lease is needed.
**Client:** one shared function `NeedsLease(line)` gives the same answer, so `ping` and `status` never wait for a dead signer. Both
pass the whole line without its lease, so inside an envelope the host key command does need one. That command becomes a constant in
`src/sigwire`, not in `src/hostkey`, which would bring the ssh library into both signers.

## 7. Who gets a lease, and how it is cut (question 6)

New request `read_lease_v2 {account, fingerprint, pub}` with the answer `{lease, key}` (`key`: the signer's public lease key),
built like `server_report_v2` (`src/approvalwire/servers.go`, `pkg/signerkit/daemon_approvals.go:684`): no approval engine, no
tap. A local daemon that forwards passes it on with the machine's key.
- `pub` and `key` are 64 lowercase hex characters, as in `lease.pub`. `lease` has at most 1024 characters: base64url and dots.
- Refusals: `not_found` (locally): this account or machine isn't accepted. `invalid_request` with a named reason: `reads_stopped` (new),
  `server_not_enrolled` or `server_list_unusable`. `signer_incompatible`, or the old "unsupported kind": the signer is too old.
  The hosted server never answers `not_found` once it serves the request, because there it means an older server.

The signer gives a lease if all of this is true:
1. The caller is allowed today. Local: the socket's peer, and `allowed_uids` if set (`daemon_approvals.go:676`). Hosted: the
   machine's key, looked up on every request, so a revoke counts at once.
2. Host key and account are on the signer's server list, also while name checks are off. Read-only servers too.
3. Reads are not stopped, and the list can be read.
4. The signer is not locked (its kill switch): it signs no lease then either.

**It gives no access by itself.** The caller still needs an SSH key line on the server. So there is no list of which machine may
read which server; the key lines are that list. A stolen SSH key alone now reads nothing.

- **Rate limit:** hosted: the existing 600 requests a minute per machine (`pkg/signerkit/hosted/approvals_v2_handlers.go:42`).
  Local: none; a signature is cheap and a renewal writes nothing to disk.
- **Log:** one audit row when a machine starts to read a server (it had no live lease there), and one per refusal. No row for a
  renewal, nor for a revoked or unknown machine key: the hosted server answers 401 before it knows who asks, and that is only in
  its request log. For this and for `/live` the signer keeps "who, which server, until when" in memory.

| Signer | See | Cut |
|---|---|---|
| Hosted | The audit log | Revoke the machine (exists, fresh code needed) |
| Local | `/live` gets one more line: "Reads with a lease: web-1, db-1" | Button "Stop reads" on that message; then "Allow reads" |
| Both | | Take one server off the list (`/servers`, Servers page): its writes and its reads end |

**The cut, for the hosted signer.** Each lease carries the time when a machine was last revoked or given a new key, which is what
one does after a theft (`revoked_at`, `token_at`; not in the future). The gate keeps the latest one that it has seen in `lease.cut`, and refuses leases
that are not newer (`iat <= cut`).
- So the first lease that another machine gets after the revoke, and uses there, ends the revoked machine's new reads on that
  server. A client that is reading gets a new one every minute.
- **At once, everywhere:** run `sshgate servers check` on another machine. It does one leased read per server.
- The other machines' older leases are refused too; their next read gets a new one. The signer never issues a lease that isn't
  newer than its own cut: in the second of the revoke, the lease is dated one second ahead.
- A revoke time ahead of the signer's clock (the clock was set back) doesn't count until the clock gets there.
- If `lease.cut` can't be read or written, the cut counts for this command only, and the 15 minutes hold. Parallel gates take turns
  with a lock on `lease.cut.lock`.
- A time in `lease.cut` more than 5 minutes ahead of the server's clock counts as damaged: that clock was wrong when it was stored.
- A read that is already running ends with its lease, not at the cut.

**"Stop reads", for the local signer.** The agents share one login, so it is for all of them. It is an empty file `reads-stopped`
beside the key (any other error on reading it also means stopped), so it survives a restart and can't damage the server list.
Our clients stop within a minute, because a refusal drops their lease; a program that ignores that, within 15 minutes. The
answer is a new message with the other button: "No more read leases. Servers with the lease on stop answering reads within
15 minutes; servers without it still answer. Grants still live: 2. They can also read: revoke them with /live." It always names both kinds
of server, as the signer can't know which ones have the lease on.
An old "Allow reads" doesn't end a later stop: the button carries the time of the stop that it ends. Line and button also show when nothing
else is live (today `/live` ends early there, `src/signer/backend/telegram_v2_commands.go`, `handleLive`).
`/revoke <handle>` and `/deny_all` stay what they are: approvals only.

**After a theft, also remove the machine's key line,** by an approved write or your own login. New key lines get the machine's
host name as their comment (letters, digits and `._-`, at most 64); before they had none (`src/mcp/tools/authorizedkeys.go`). For old lines: `sshgate pubkey` on each
machine that you still have; the line that is left over is the stolen one.

## 8. Clocks (question 7)

- Only two clocks count: the signer's and the server's. The gate accepts `iat - 300 <= now < exp`.
- 5 minutes, not the 30 seconds of a write: today reads need no clock at all, and a laptop's clock is often a minute off after
  sleep. Price: on a server that is slow by up to 5 minutes, a lease lives that much longer.
- A server more than 5 minutes behind, or 15 ahead, refuses. The text names both times, so you see which clock is wrong.
- The client's clock doesn't matter. It counts the seconds since it got the lease. The gate ends a read by a timer, not by the
  wall clock.

## 9. The client (question 8)

In `src/mcp/ssh` (one client for the MCP, the executor and the CLI), with one new field: a function that asks the signer.

- **Does this server want a lease?** Before the first read on a server, the client asks `SSHGATE_KEYSET_STATUS` on the same
  connection, once per process. No second login and no refusal in the audit log. (A v0.3 gate logs that question as one
  refused write.) If a lease is refused or can't be got, it forgets the answer and asks again at the next read. If the question
  itself gets no answer, the read goes out without a lease, and the gate decides. After the question comes one empty round trip: a
  server with `MaxSessions 1` otherwise refuses the read's own session (measured: 94 of 150; with it 0 of 600).
- **Cache:** in memory only, per address, host key and account. Two servers can have the same host key, and only one of them the
  lease on. The fingerprint comes from the handshake.
- **Renewal on demand, no background job:** before a read, if the lease is older than one minute, the client asks for a new one.
  No answer within 3 seconds, or "busy": it uses the old one while it is good, and waits a minute before it asks again. Without
  an old one, the read fails after these 3 seconds. **A refusal drops the old lease at once.**
- **Parallel commands** on one server wait for one shared request. If the signer doesn't answer it, they fail with it; after a refusal the next one in line asks again.
- **Batches:** a read step that gets no lease, or that the gate refuses for its lease, counts as "not started", as for the read jail
  today (`src/mcp/jobplan/outcome.go:215`). That ends the batch, so a write never runs without the look before it. A batch of
  reads alone ends there too. The SSH client returns both cases as one error, so a small output limit can't hide the refusal.
- **A read that outlives its lease is ended by the gate** at `exp`: `gate: read stopped: its lease ended; run long jobs as an
  approved write into a file and read that`. Its output so far arrives. The client doesn't repeat it. While the signer answers,
  a read gets at least about 14 minutes. Without this rule a revoked machine keeps an open `journalctl -f` for good.
  In the gate: the time limit goes on a context of its own around the command, not on the session's, because the client's output
  is closed 500 ms after the session's ends (`src/gate/client_sink_linux.go`). The text is written beside `networkHint`
  (`main.go:666`). A lease that ends while the jail is being set up gives the same text.
  The exit code is 77. Without the jail, `tail -f x & true` writes on after its shell has ended, and Go then no longer watches the
  time limit, so the executor ends that process group itself (`src/gate/executor.go`).

**Texts for the agent:** one new class, `read_lease_unavailable`, with "tell the user" as the step. The client's texts are fixed and
say "this server", because they are also stored as the annotation of a batch step (at most 256 characters, no `<` or `>`).

| Cause | Text |
|---|---|
| Signer unreachable | The signer does not answer. Writes are off too. |
| Login not allowed at the signer's socket | This login may not use the signer's socket: the user must add it to the group sshgatesigner. |
| Signer too old | The signer is too old to give one and must be updated. |
| Machine revoked | The signer no longer accepts this machine. (Needs one mapping: today a forwarding daemon turns that answer into "unavailable", `daemon_approvals.go:703`. For this request it becomes `not_found`.) |
| Reads stopped | The user stopped reads at the signer. |
| Not on the list | This server is not on the signer's list: ask the user to run `sshgate servers enroll` with its name. |
| Any other refusal | The signer refused to give one; its log says why. |
| Refused by the gate | "Run it once more", and the gate's own text (clock, other account, other key, "issued before the last revoke: run it again"). |

Each refusal by the gate starts with `read lease refused: ` (`sigwire.GateDenyLease`), and the client knows it by that. Every text for
the agent ends with: "Tell the user. Do not try to get around it, and do not turn the lease off."

## 10. What a lease does not protect against (question 9)

- **Up to 15 minutes after the revoke** where no other machine reads the server, and everything that was read before.
- **Repeating a command.** Who has a key line for the account and sees another machine's line can run exactly that command again
  until its lease ends. On a server without the read jail a revoked machine can see such lines. So remove the key line too.
- **An agent on a machine that is not revoked.** It reads freely, as intended.
- **A stolen laptop with a local signer.** The thief has the lease key and the signing key. Remove its key lines and replace
  `gate.pub` and `lease.pub`, over your own login. "Stop reads" helps against an agent, not against root on that laptop.
- **Whoever may write as the account:** an approved write, an "all" grant or the admin can delete `lease.pub`, and the server
  then reads as today, without a warning. `sshgate servers check` shows it.
- **Small facts stay readable** without a lease: gate version, jail state, key ids, host keys.
- **A server whose clock is set back** accepts old leases again.
- **Servers where it is not turned on.**

New costs, to be said in the guide: a local signer that restarts while Telegram can't be reached doesn't start
(`src/signer/backend/telegram.go:387`), so reads stop then too; and a login without the signer's group (cron, a fresh install
before the next login) could read until now and can't any more.

## 11. Build steps (question 10)

A1 and B come first, side by side: they fix the contracts. Then A2, C and E side by side, then D and F, then G.

| Lane | Files | What | Lines |
|---|---|---|---|
| A1 wire | `src/sigwire/{lease,context,net}.go` | Make, bind to a command, cut off and verify a lease; `NeedsLease` and the host key command; the gate's texts | 115 |
| A2 gate | `src/gate/cmd/sshgate-gate/{main,readjail,keyset,update,caps}.go`, new `lease.go`; `src/gate/{audit,executor}.go`; `src/keyset/{lease,keyset}.go` | Cut the prefix, `lease.pub`, check, `lease.cut`, end at `exp`, status field, `lease_by`, downgrade guard | 165 |
| B request | `src/approvalwire`, `src/approvalplan/enroll.go`, `src/mcp/sign`, `pkg/signerkit/hosted_v2_client.go` | `read_lease_v2`, local and hosted route, client call | 120 |
| C signers | `pkg/signerkit/read_lease.go`, `daemon*.go`, `hosted/approvals_v2_*.go`, `sqlitestore/machine_clients.go`, both `main.go` | Rules, key file, `reads-stopped`, time of the last revoke, who reads, audit, the 401 mapping | 165 |
| D Telegram | `src/signer/backend/telegram_v2_commands.go`, `_callback.go` | `/live` line and two buttons | 60 |
| E client | new `src/mcp/ssh/lease.go`, `client.go`, `phased.go`; `src/mcp/jobplan/outcome.go`; `src/mcp/tools/{run,run_batch,netroute,denial}.go`; the three places that build the client | Ask, cache, renew, prefix, texts, batch outcome, errors without the prefix | 145 |
| F CLI | new `src/cli/cmd/sshgate/lease.go`, `servers.go`; new `src/mcp/tools/lease.go`; `server_enroll.go`, `provision.go`, `authorizedkeys.go` | `sshgate lease`, `servers lease on/off`, one more word in `servers check`, `xfer-status`, name in the key line | 125 |
| G proof | `docs/`, `tests/integration`, `scripts/srcmut/sets/v04-lease.json` | Below | 0 |
| | | **Total** | **895** |

The numbers are estimates. If a lane goes a third over its number, stop and ask before adding more.

**Tests per lane**
- **A1:** round trip; other host, account, signer key, holder key or command; changed byte; unknown field; 901 seconds; each time
  limit to the second; a write signature is refused as a lease and a lease as a write; largest size; a fuzz test for the parser.
- **A2:** the table in §6 row by row, on a read-only and a writable gate; file absent, damaged, writable by others, owned by
  another user (needs root), two keys, five keys; the cut: older lease refused, survives the process, file not writable; no lease in any audit record nor
  in the child's environment; a read that ignores SIGTERM ends at `exp` and its reason arrives, jailed and not jailed; the
  update guard; the status field.
- **B:** strict decoding both ways, size limits, an older signer's answer.
- **C:** each rule of §7 refuses alone; a revoked machine is refused on its next request, **also through a forwarding daemon, with the
  right text**; the cut is never in the future; the stop survives a restart; one audit row per start and none per renewal; key
  file made once, damaged key file refused.
- **D:** the line with none, one and many servers, and with nothing else live; Stop and Allow by the admin only; the sentence about
  live grants; an old button does no harm.
- **E:** one status question per process; 20 parallel reads make one request; signer down with a good and with an ended lease; a
  refusal drops the lease; with the signer down `ping` and `status` make no lease request; a refused batch step stops the batch
  before its write; an exec that sshd rejects is "not started" and its error has no prefix.
- **F:** stdout holds only the line; no lease: the plain command and exit 1; `on` stops before any change for each reason in §4;
  the pasted lines work as the account; `xfer-status` says `unknown` when refused.
- **G, with real sshd:** plain ssh with and without a lease; hosted revoke, then refused after another machine's read, and after `exp`
  when nobody else reads (the test shortens the lease, not the clock); **a seen line repeats its own command and nothing else**;
  signer lost, then `rm lease.pub`; an old client's text; v0.3 gate unchanged; `on` for a read-only server.
- **Deliberate faults that a test must catch:** skip the check on the read-only path, on the envelope, for the account, the host,
  `exp`, the 900 seconds, the holder's signature, the cut; treat a damaged file as absent; no end at `exp`; ignore "stopped".

**Documents**
- `docs/THREAT-MODEL.md`: a new entry from §10; the signing contexts name `lease` and `lease-use`; a machine revoke and a removal
  from the list now end reads where the lease is on.
- `docs/install-step-by-step.md`: "Turn on the read lease" (after "Upgrading to v0.4"): order of the update, read-only servers,
  plain ssh, a stolen machine in three steps (revoke, `servers check`, key line), a lost signer, replacing the key, backup, costs.
- `docs/design.md`, `docs/BUILD-PLAN.md`, `CHANGELOG.md`; F3 in `key-rotation-plan.md` and `gate-nonces-keyset-plan.md`: closed, the
  role is not used.
- `AGENTS.md`: the new denial class; agents may run `sshgate lease`, never `sshgate servers lease`. No new MCP tool.

**Left out on purpose:** certificates, a revocation counter, a push to servers, per-machine read rights, a lease length setting,
background renewal, any lease file on the client, "Reading now" on the hosted page, a gate command for the key.

## 12. Which servers get it

Opt-in per server, so nothing here stops the build; the owner decides when it is turned on.
- **Recommended:** every server that is read through the hosted signer, right after its v0.4 gate update: revoke one machine, and
  only that one loses its reads. Servers that only one laptop reads, with its own Telegram signer, can stay as they are.
- **The price there:** a stolen SSH key still reads until its line is deleted. Turning it on would close that, but the thief of the
  whole laptop has the signer too, and each signer outage would stop the reads.

Ruled, as it follows from the approved decision:
- A read is ended when its lease ends. It costs `journalctl -f` and other reads over 15 minutes. Without it, a revoked machine
  keeps any read that it has open, without limit.
- The time of the last revoke is in the lease. About 45 lines, and it brings "near instant".
- Plain ssh needs the `sshgate` program on that machine for each command. That is the price of a check on every command.
