# v0.4 slice 3: the signer's own server list

Status: draft plan, nothing built. Base `564741a`. Builds on slices 1, 2 and 2b. Checked once against the code and once
as an attacker; both sets of findings are folded in. The wire, schema and card texts get their own spec before code.

## 1. The problem

The approval card names the server with facts the requesting machine sent. The signer checks none of them
(`src/approvalplan/plan.go:40-43`, `src/approvalreview/hosted.go:331-341`). A signature is bound to a host key
fingerprint (and in v2 to an account), but the requester chose that fingerprint. So a compromised client can send
production's fingerprint under the name `staging`: the card says `staging`, and the signature runs on production. The
only sign is a raw fingerprint in the detail part of the card.

Registering transfer keys has the same hole: the client picks the label and the fingerprint, and the approval replaces
that server's keys without saying so (`pkg/signerkit/daemon.go:1368-1434`).

**Goal:** the name a human reads on a card is the name a human gave that server at the signer.

**What it does not do:** stop reads (slice 4), prove what a gate reports, or tell apart machines that share a host key.

## 2. The list

One entry per server account:
- **One name,** unique on the list, compared without case.
- The account, `read_only`, and the address seen at enrolment (for display).
- **All host key fingerprints of the server.** The gate accepts any of them (`src/hostkey/load.go:10-14`), so an entry
  that knew one would miss the others. `(fingerprint, account)` belongs to one entry.
- Kept apart, and never used to allow anything: `reported`, the last gate facts a client sent (§6).

Read-only servers are enrolled too. The list lives at the signer that signs: a local daemon that only forwards has none.

- **Local signer:** a file beside the signing key, 0600. The daemon is its only writer: temp file, fsync, rename, then
  memory. An unknown version or a damaged file refuses every signature, with the reason.
- **Hosted signer:** a table in migration 12. The list changes in the same transaction as the decision.

## 3. What the signer does with a request

| Case | Result |
|---|---|
| On the list | The signer's name leads, on the message with the buttons. If the client's name differs, the card adds "the requesting machine calls it X" |
| The client's name belongs to another server on the list | Refused: `server_name_mismatch` |
| Not on the list | Refused: `server_not_enrolled` |
| Not on the list, and the command removes the gate | Allowed, with "NOT ON YOUR LIST" at the top of the card |

- **A gate update gets no exception.** Admin verbs are signed in v1, which names no account, so an update asked for under
  an unknown account would run on a listed server. An unlisted server is enrolled first.
- **A request that ends in a v1 signature matches on the fingerprint alone,** and the card shows every name of it. That
  covers gate updates, removals and signed network reads.
- **Several servers in one request:** every signed step and both ends of a transfer are checked. One failure refuses the
  whole request and names each server that failed. Unsigned reads are not checked, and their line says so.
- **Where:** v2 jobs, grants and transfers, the older `sign` and `transfer`, and transfer key registration, whose label
  then comes from the list. The older `request_grant` signs nothing and stays as it is. Policy manifests are out: no
  shipped client sends one.
- **When:** when the request arrives, before signing, and before a stored signature is handed out (hosted `/v1/poll`).
- **An approval holds only while the list still says what its card showed.** A change to an entry ends that server's open
  requests, live grants and unused approvals, through the existing revoke. Turning the rule on does it for all.
- **Key rotation:** `sshgate keyset` leaves unlisted servers out of its batches and lists them as not done, so that one
  server doesn't stop the others.
- **Refusals are for the human.** The agent is told that a person must run the enrolment, not to run it. Older clients
  can't decode a new error code, so v2 answers with the existing `invalid_request` and a text that starts with the name.

## 4. Turning it on

While the rule is off, the signer works as today and the card says "server names not checked".
- Any first enrolment, also from `sshgate add`, sends this machine's whole `servers.json`, 32 servers to a card.
- The rule turns on with the last card, which says so in its own line and names the servers of recent approvals that are
  not on the list: "these will stop working until you enrol them".

## 5. Enrolling

- `sshgate servers enroll [name…]`, and the end of every `sshgate add` path. For `add`, one card covers the server and
  its transfer keys, so a new server costs one tap, as today.
- New approval kind `enroll_servers`: always a human tap, never covered by a grant, never an agent tool. An agent under
  the same login can send the request too, so the tap is the control.
- The client reads the server's public host keys through the gate. The card shows name, account, address, all
  fingerprints, and the one command that prints them on the server's own console. A compromised client can propose a
  wrong name, so an enrolment is only as good as that comparison.
- **Each line says what changes:** new server; other account; now takes writes, or now read-only; renamed; **a known name
  with a different host key** ("reinstalled, or something is posing as it"), which takes the name from the old entry.
- **Suspicious lines come first:** a known name with another key, a fingerprint known under another label, two lines with
  one fingerprint, a name one look-alike character away from a listed one. Naming servers leaves a bad line out.
- **The changes are worked out again at the tap.** If they differ from the card, nothing is applied: "the list changed,
  ask again".
- The record ends as *applied* or *failed*, and the client reports success only on *applied*. After a restart, approved
  but not applied counts as failed.
- A machine that shares its host key and account with a listed one can't be enrolled. It needs its own host keys.
- Removing: `/servers` in Telegram, or the servers page on the hosted signer. No agent can reach either. A client can ask
  only about servers it names, and never gets the whole list.

## 6. Gate facts, as reported

`sshgate keyset` and `sshgate servers check` send what they saw at each gate: sequence, digest, key ids, `sig_v2`,
version, ledger state. Stored as "reported by X at T". They are unsigned and pass through a client.
- `--rotate-key=destroy-old` lists the writable servers on the list that nobody has reported on the new key since the
  switch, and stops unless forced. With an empty list it says that nothing was checked, and stops too.
- The instruction to run `prune` on every other machine and login stays: the list can't know a server nobody enrolled.
- They help plan the retirement of v1 (`gate-nonces-keyset-plan.md` F2). They never decide it.

## 7. Per-machine credentials: a separate, later step

Only the hosted signer has a shared key. On the local signer the kernel identifies the caller, and one socket serves one
machine. Slice 4 doesn't need this step: a read lease names an SSH key, not this credential.

**It is due before a second machine uses the hosted signer, and before slice 5 offers a request API on anything but the
local socket.** It is then:
- a clients table with hashed tokens, with the current key imported as the first client;
- **an owner per client,** because the self-approval rule compares the voter with the client id
  (`src/approvalplan/decide.go`) and would silently stop working;
- `/v1/poll` and `/v1/audit` limited to the caller's own requests, which they are not today;
- revocation checked inside the submit and claim transactions, and rate limits per client.

## 8. Out of scope

Read leases, a request API for agents, AI review, retiring v1, gate-signed status answers, and any gate change. The
servers still take one gate update, at the v0.4 release.

## 9. Steps

1. **L1. Rules.** A pure package: entries, the table of §3 over a list of targets, the changes of §5.
2. **L2. Wire and card.** The `enroll_servers` kind and its outcome, the lookup request, the refusals, the card lines.
   First check: reading `/etc/ssh/ssh_host_*.pub` through the gate works inside the read jail and comes back unredacted.
3. In parallel, one worktree each:
   - **L3. Local signer:** the file, the checks, ending approvals, `/servers`.
   - **L4. Hosted signer:** migration 12, the checks, the servers page.
   - **L5. Client:** `sshgate servers enroll|check`, `sshgate add`, `sshgate keyset`, the two denials.
4. **L6. Reported facts** and the `destroy-old` list.
5. **L7. Docs, deliberate-fault set, end-to-end test, final review.**

L2 to L4 change a wire format, a schema and a trust boundary: spec critique before code, two reviews after.

## 10. Done when

End-to-end tests against a real gate and signer show all of these:
- production's fingerprint under the name `staging` is refused when `staging` is on the list, and otherwise the card
  leads with production's name; the same with another of production's host keys;
- a gate update asked for with production's fingerprint and an unknown account shows production's name;
- a server not on the list gets no signature, except for a gate removal;
- a server removed between approval and pickup gets no signature, also from a hosted signer's `/v1/poll`;
- a grant approved before the rule was on doesn't sign after it;
- an enrolment card that the list has overtaken applies nothing;
- a v0.3 client prints the reason, through v2 submit and through the older `sign`;
- a signer upgraded with six servers in use keeps signing for all six when a seventh is added.
