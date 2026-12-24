# v0.4 slice 3: the signer's own server list

Status: steps L1 to L6 and M are built, and of L7 the documents and the deliberate faults. The end-to-end tests and the
transfer keys per login (`transfer-keys-spec.md`) are being built. Base `564741a`. Builds on slices 1, 2 and 2b. The
wire, schema and card texts are in `server-list-spec-core.md`, `-signers.md` and `-client.md`. Where they are more
exact, they count.

## 1. The problem
The approval card names the server with facts the requesting machine sent. The signer checks none of them
(`src/approvalplan/plan.go:40-43`, `src/approvalreview/hosted.go:331-341`). A signature is bound to a host key
fingerprint (and in v2 to an account), but the requester chose that fingerprint. So a compromised client can send
production's fingerprint under the name `staging`: the card says `staging`, and the signature runs on production. The
only sign is a raw fingerprint in the detail part of the card. Registering transfer keys has the same hole: the client
picks the label and the fingerprint, and the approval replaces that server's keys without saying so
(`pkg/signerkit/daemon.go:1368-1434`).

**Goal:** the name a human reads on a card is the name a human gave that server at the signer. **What it does not do:**
stop reads (slice 4), prove what a gate reports, or tell apart machines that share a host key.

## 2. The list
One entry per server account. Read-only servers are enrolled too.
- **One name,** unique on the list, compared without case. It starts and ends with a letter or digit.
- The account, `read_only`, and the address seen at enrolment (it allows nothing).
- **All host key fingerprints of the server.** The gate accepts any of them (`src/hostkey/load.go:10-14`), so an entry
  that knew one would miss the others. `(fingerprint, account)` belongs to one entry. Host certificates and DSA keys are
  left out: `ssh-keygen` on the console shows them differently or not at all. A request with such a key is refused.
- Kept apart, and never used to allow anything: the key ids that a client last reported (§6).
- The list lives at the signer that signs: a local daemon that only forwards has none.
- **Local signer:** a file beside the signing key, 0600. The daemon is its only writer: temp file, fsync, rename, then
  memory. If a save is uncertain, or saved but its outcome can't be recorded, the approval engine restarts and reads the
  file again. An unknown version or a damaged file stops every signature until it is repaired.
- **Hosted signer:** tables in migration 13 (12 is the per-machine credential, §7). The list changes in the same
  transaction as the decision.

## 3. What the signer does with a request
| Case | Result |
|---|---|
| On the list | The signer's name leads. If the client's differs, the card adds "the requesting machine calls it X" |
| The client's name belongs to another server on the list | Refused: `server_name_mismatch` |
| Not on the list | Refused: `server_not_enrolled` |
| Not on the list, and the command removes the gate | Allowed, with "NOT ON YOUR LIST" at the top of the card |

- **A gate update gets no exception.** Admin verbs are signed in v1, which names no account, so an update asked for
  under an unknown account would run on a listed server. An unlisted server is enrolled first.
- **A request that ends in a v1 signature matches on the fingerprint alone,** and the card shows every name of it. That
  covers gate updates, removals and signed network reads.
- **Several servers in one request:** every signed step and both ends of a transfer are checked. One failure refuses the
  whole request and names the servers that failed, as many as fit. Unsigned reads aren't checked, and say so.
- **Where:** v2 jobs, grants and transfers, and transfer key registration: its label then comes from the list, and the
  keys are saved for its account, under every host key of the entry.
- **Older requests while the rule is on:** `sign` takes only network reads, and `transfer` and the hosted `/v1/sign` are
  refused, as no client since v0.2.0 needs more. The older `request_grant` signs nothing and stays as it is. Policy
  manifests are out: no shipped client sends one.
- **When:** when the request arrives, before signing, and before a stored signature is handed out again.
- **An approval holds only while the list still says what its card showed.** A change to an entry ends that server's
  open requests, live grants and unused approvals: approved ones by the existing revoke, pending ones by the existing
  cancel. Turning the rule on does it for all. The hosted signer needs about a second for it; the checks cover that.
- **Key rotation:** `sshgate keyset` leaves unlisted servers out of its batches and lists them as not done, so that one
  server doesn't stop the others.
- **The card repeats the name** as its last line, and on the Approve button, which gets its own row.
- **Refusals are for the human.** The agent is told that a person must run the enrolment, not to run it. Older clients
  can't decode a new error code, so v2 answers with the existing `invalid_request` and a text that starts with the name.

## 4. Turning it on
While the rule is off, the signer works as today and the card says "server names not checked".
- `sshgate servers enroll` without names sends this machine's whole `servers.json`, 32 servers to a card, and the last
  card turns the rule on. Before that the terminal names every server that takes writes and is not covered. With names,
  only those are sent and the rule stays as it is.
- `sshgate add` with checks off also sends the whole file. It turns the rule on only if every server that takes writes
  is covered, as adding one server must not stop another; else it says to run `sshgate servers enroll`.
- The last card says that checks turn on, names the servers of recently approved v2 requests that are not on the list
  ("these will stop working until you enroll them"), and counts the live grants and open requests that end.

## 5. Enrolling
- `sshgate servers enroll [name…]`, and the end of every `sshgate add` path. For `add`, one card covers the server and
  its transfer keys, so a new server costs one tap, as today. If the server is already listed, new keys use the older
  key card. `sshgate add --read-only` asks for nothing and prints the enroll command.
- New approval kind `enroll_servers`: always a human tap, never covered by a grant, never an agent tool. An agent under
  the same login can send the request too, so the tap is the control.
- The client reads the server's public host keys through the gate. The card shows name, account, address, all
  fingerprints, the transfer keys, and the commands that print them on the server's own console. **The comparison goes
  both ways:** exactly these keys, none missing and none more, because the gate accepts a key that the list lacks. A
  compromised client can propose a wrong name, so an enrolment is only as good as that comparison.
- **Each line says what changes:** new server; other account; now takes writes, or now read-only; new address; host keys
  added or removed (removed ones are printed too); renamed; **a known name with a different host key** ("reinstalled, or
  something is posing as it"), which takes the name from the old entry.
- **Suspicious lines come first:** a known name with another key, a renamed server, changed host keys, one host key
  under two accounts, a name that looks like a listed one, transfer keys that are replaced or dropped. Naming
  servers leaves a bad line out.
- **The changes are worked out again at the tap.** If they differ, nothing is applied: "the list changed, ask again".
- The record ends as *applied* or *failed*, the answer to the tap says which, and the client reports success only on
  *applied*. After a restart, approved but not saved counts as failed.
- A machine that shares its host key and account with a listed one can't be enrolled. It needs its own host keys.
- Removing: `/servers` in Telegram, or the servers page on the hosted signer. No agent can reach either. A client can
  ask only about servers it names, and never gets the whole list.

## 6. Reported key ids
`sshgate keyset` and `sshgate servers check` send the ids of the keys that each gate accepts, as `SSHGATE_KEYSET_STATUS`
gives them. Stored as "reported by X at T". They are unsigned and pass through a client: a hint, never a permission. A
server that is removed or whose entry changes loses its reports.
- `--rotate-key=destroy-old` lists the writable servers on the list that nobody has reported on the new key since the
  switch (the time of `K.old.pub`), and stops unless forced. With an empty list it says "nothing was checked" and stops.
- The instruction to run `prune` on every other machine and login stays: the list can't know unlisted servers.

## 7. Per-machine credentials
Only the hosted signer has a shared key. `machine-credential-spec.md` replaces it (step M, migration 12). Fixed here:
- a clients table with hashed tokens, with the current key imported as the first client;
- an owner per client, or the self-approval rule (`src/approvalplan/decide.go`) silently stops working;
- `/v1/poll` and `/v1/audit` limited to the caller's own requests;
- revocation checked inside the submit and claim transactions, and rate limits per client.

## 8. Out of scope
Read leases, a request API for agents, AI review, retiring v1, gate-signed status answers, and any gate change. The
servers still take one gate update, at the v0.4 release.

## 9. Steps and who owns which file
**Order:** L1, then L2, with M in parallel to both; then L3, L4 and L5 in parallel; then L6; then L7. One worktree per
step. `kit` is `pkg/signerkit`. A step edits only its own files and their tests. M and L2 to L4 get two reviews each.

| Step | Builds | Owns |
|---|---|---|
| L1 | the rules of §3 and §5, as a pure package | `src/serverlist/`, `src/approvalplan/enroll.go` |
| L2a | kind, outcome, lookup, refusals, cards | `src/approval{plan,wire,review}/`, `src/signer/backend/`, see below |
| M | the per-machine credential | `kit/hosted/`, `kit/sqlitestore/`, `kit/store/`, `src/signer-server/` |
| L2b | the shared signer code (signers 1.1), one commit **after M is merged** | the shared files below |
| L3 | local signer: the file, the checks, ending approvals, `/servers` | `kit/*.go`, `kit/lifecycle/`, `src/signer/` |
| L4 | hosted signer: migration 13, the checks, the servers page | the folders of M |
| L5 | client: `servers enroll` and `check`, `add`, `keyset`, the denials | `src/mcp/`, `src/cli/` |
| L6 | reported key ids, the `destroy-old` list | see below |
| L7 | documents, deliberate faults, end-to-end tests, final review | documents, end-to-end tests |

**Shared files** have one editor at a time, in this order:
- `src/approvalplan/{apply,decide,live}.go`, `src/approvalwire/{wire,hosted}.go`: **M first, in one commit merged before
  L2a starts.** `enroll.go`: L1, then L2a.
- `kit/lifecycle/{deps,engine,assist,notify}.go`, `kit/{server_freeze,hosted_v2_client,daemon,daemon_approvals}.go`:
  L2b, then L3. One exception, or L2a can't be green: it changes the call at `daemon_approvals.go:916` (core 6) and the
  tests `kit/{daemon_approvals_legacy,hosted_v2_client}_test.go` and `kit/lifecycle/snapshots_test.go`.
- `kit/hosted/config.go`, `approvals_v2_{engine,handlers,worker}.go`: M, L2b, L4; `migrations.go`: M, L4.
- Test freezers, for the new argument: L2b, everywhere. Nothing else changes in `src/executor/`.
- `src/signer/backend/`: L2a, L3. `kit/audit_sink.go` and the local `main.go`: M, L3. `approval_client.go`: L2a, L5.
- L6 starts when L3, L4 and L5 are merged: report storage and handlers of both signers, `kit/rotation_files*.go`, both
  `main.go`, `src/mcp/tools/{keyset_ceremony,server_enroll}.go`. `docs/THREAT-MODEL.md`: M, L7.

## 10. Done when
End-to-end tests against a real gate and signer show all of these:
- production's fingerprint under the name `staging` is refused when `staging` is on the list, and otherwise the card
  leads with production's name; also with another of its host keys;
- a gate update asked for with production's fingerprint and an unknown account shows production's name;
- a server not on the list gets no signature, except for a gate removal, whose card says "not on your list";
- a server removed between approval and pickup gets no signature;
- a grant approved before the rule was on doesn't sign after it, and the hosted `/v1/poll` hands out nothing;
- transfer keys that were registered without an account are named on the card, or moved to it after a check;
- an enrolment card that the list has overtaken applies nothing, and the tap says so;
- a v0.3 client prints the reason: for a refused command job, and for a refused network read through the older `sign`;
- a signer upgraded with six servers in use keeps signing for all six when a seventh is added.
