# STATE MODEL — #76/#65 approval lifecycle, as planned in r4.1

> **What this is:** the state model of the v0.2 approval lifecycle as the build plan stood at revision r4.1, written on 2026-10-03 after three review rounds kept finding state defects; the r5 redesign is built on it. Other documents cite it as STATE-MODEL.
> **Amended by:** [approval-lifecycle-spec.md](approval-lifecycle-spec.md) from r5 on (§1.5, §10, §12.8), which replaces the r4.1 mechanisms described here. `PLAN:n` cites are r4.1 line numbers; r4.1 is not in the repository.

- **Date:** 2026-10-03.
- **Base:** `53c2ed6` (code identical to `fb515f9`).
- **Describes:** the build plan at r4.1 (cited `PLAN:n`; its current revision is [approval-lifecycle-spec.md](approval-lifecycle-spec.md)), the ratified design v5 ([approval-lifecycle-base-spec-v5.md](approval-lifecycle-base-spec-v5.md), cited `SPEC:n` or "spec §n", K1–K20 unchanged), and the code they build on (`file:line`).
- **Maps:** independent reviews 1–3 of the plan (`R1.n`, `R2.n`, `R3.n`; precision items `R2.p1`, `R2.p2`; smaller corrections `R1.s1`, `R1.s2`). That is 30 review items: 13, 10 and 7.
- **Why it exists:** the owner's operating rule. Five subsystems have now had a finding in each of three review rounds (§6.2). Stop patching, write down how it actually works, then redesign.
- **What it is not:** a redesign. It changes no K-ruling and no plan text. §8 lists properties a redesign must make structural; it proposes no mechanism.
- **(r5.3 addendum, 2026-10-03.)** The build plan's r5.3 redesigned the time model ([approval-lifecycle-time-redesign.md](approval-lifecycle-time-redesign.md), cited as `STATE-REDESIGN-NEEDED.md`; plan §1.5 SA-1 rule 3, §12.8). This file still describes r4.1. Two additions record r5.3's time obligations: §4's notes on M1, M3 and M4 ((r5.3, critique pass 1) and M14), and §5's new obligation OC-1.
- **Confidence:** every record, state and rule below is read from the plan text or the code at the cited line. In §5, **held** means "r4.1 specifies it and no review finding is open against it". It does not mean proven. Items marked **found here** were raised by no review; each one says what was checked.

---

## 0. Summary

**If you read one thing:** the defects are not inside any one record's state machine. They sit in the agreements *between* records. r4's §1.5 specifies each record's machine as a table, but it never lists what each record must agree with in the other records. 23 of the 28 state findings across three rounds are cross-record (§6.1). Every fix round also added records, states or writers (tombstones, report stubs, proxy reservations, the notifier actor, poison-and-reopen, signer-derived execution states, legacy reduced entries). Each addition brought new unwritten obligations, which is why the finding count went 11 → 8 → 7 instead of converging to zero.

Inventory:
- 3 owning processes (local signer, hosted signer-server, executor), the MCP as a client with memory-only state, and 4 external stateful parties (`servers.json`, the transfer-key registry, Telegram, the target gate).
- 13 durable record types (§3) and 15 in-memory capabilities (§4).
- 27 identifiers and keys, minted at 9 different hops (§2).
- One signer approval record carries 7 coupled sub-machines (approval, materialization, assist, execution report, retention class, notification, card), all under one `state_version`.
- 41 cross-record consistency obligations (§5). 14 are open in r4.1: 13 are touched by review 3's seven findings, and 1 (OX-5) was found here. Three more open sub-items (F-2 to F-4) and two accepted divergences (F-5, F-6) were also found here.
- Five seams had a finding in every round (§6.2): executor evidence, the execution report, the vote protocol, retention, and identity/ownership.

Seven structural properties generate the defects (§7):
- **G1. Many writers per fact.** Ordering between writers is written as pairwise precedence, one pair at a time. The approval status has about 10 write sites in 5 execution contexts.
- **G2. One outcome, several copies.** Each copy has its own write order, retention and recovery. The execution outcome lives in 7 places.
- **G3. Identifiers minted at different hops.** Idempotency is defined hop by hop, not end to end.
- **G4. Memory-only capabilities shadow durable decisions.** Examples: grants, legacy v1 records, the registry cache, the Phase-A proxy index.
- **G5. Two-phase protocols leave about 19 durable intermediate states.** Each needs its own named driver, and the drivers were discovered one at a time.
- **G6. Reads cause writes.** Each operation has its own ordered answer table, which must agree with lazy state changes and put the owner check first.
- **G7. One record shape carries three semantic regimes** (v2, local legacy v1, hosted v1). Global rules then need per-regime exceptions, and the exceptions conflict.

---

## 1. Processes and owners

```
 agent uid                                         | sshgatesigner uid                   | hosted host
 MCP (one per stdio session)                       |                                     |
   |-- sync: approval_*_v2 ------------------------+--> Local signer (lifecycle engine)  |
   |-- async: exec_* --> Executor (singleton) ------+--> (SO_PEERCRED principal)          |
   |                       |-- SSH (RunPhased) --> target gate                           |
   |                       |-- claim / report --->  Local signer --backend=hosted-------+--> Signer-server (/v2/approvals,
   |-- sync SSH (reads; signed via jobplan)        |    |-- Telegram Bot API             |    one bearer = one principal)
                                                    |    (parts, cards, callbacks)       |    |-- human web UI (sessions)
```

| Process | Identity and lifetime | Durable stores it owns | External effects it causes | Cites |
|---|---|---|---|---|
| Local signer (`sshgate-signer-telegram`) | `sshgatesigner` uid, system unit. A restart loses all memory. Socket peers are authenticated by `SO_PEERCRED` (E17). | `approvals.json` and `approvals-tombstones.json` (securestate, `…/keys/approvals`); `hosted-owners.json` when `backend=hosted` (B1); the audit log (append plus fsync per write, `pkg/signerkit/audit.go:70,114-126`). Already existing: master key, xferregistry, policy journal, linked-chat store. | Telegram sends and edits; hosted HTTP (proxy); signatures on the socket | PLAN:338-339, 634, 724 |
| Hosted signer-server | One bearer key maps to one machine principal (`hosted/server.go:310-326`). Human sessions on the web plane. | SQLite: `requests`, `approvals` (v1 votes), `approvals_v2`, `approval_votes_v2`, `vote_challenges`, `deny_all_snapshots`, `sessions`, `users` | Audit to stderr, which is not durable (§1.3 item 5, PLAN:884) | PLAN:1591-1611 |
| Executor (`sshgate-executor`) | Agent uid, systemd user unit, singleton flock | `index.json` (jobs, step markers, job tombstones, raw claim tokens, journaled signatures); `result-<id>.json` | SSH to targets; Claim and Report to the signer | PLAN:1919-1924 |
| MCP (`sshgate-mcp`) | Agent uid, one process per stdio session, dies with the session | None. Synchronous-coordinator state is memory-only (M3). | Signer socket (sync), executor socket (async), SSH (sync), live log | PLAN:1771-1781 |
| External | — | `servers.json` (operator-owned, written by the CLI); Telegram (messages that cannot be read back; callbacks redelivered from offset 0, `telegram.go:339`); the target gate (accepts a signature until its TTL, replay allowed, K15) | — | — |

The executor, the MCP and an agent shell share one uid. The trust boundary is the signer plus the human tap plus the gate (E17, PLAN:334).

---

## 2. Identifiers and keys: who mints them, and where

| # | Identifier or key | Minted by (hop) | When | Stored in | What it keys |
|---|---|---|---|---|---|
| 1 | v2 `request_id` (`a2_…`) | **MCP synchronous coordinator** (per call) **or executor** (per job) | Before the first Submit | S1, S2, S9, X1, M3 | Signer idempotency, with principal and `draft_hash` |
| 2 | v1 `request_id` | MCP (`r_…`, `src/mcp/tools/run.go:541-548`) for local v1; the server for hosted v1 | Per v1 call | M2, S7 | v1 only |
| 3 | `job_id` | Executor | At `exec_submit` admission | X1, X2, X3 | Executor job. **The MCP holds no caller-known id for it** (R3.7). |
| 4 | `attempt_id` | Executor | At the `claimed` commit | X1 marker, X2 | Result-file validity (E74) |
| 5 | Raw claim token | Executor (async) or MCP (sync, in process) | Before Submit | X1 (0600 journal) or M3 | Claim and Report authority |
| 6 | `executor_claim_token_hash` | Same hop, inside the draft | Draft build | S1, S2, inside `draft_hash` | Makes the draft unforgeable by another uid (E66) |
| 7 | `draft_hash` | Requester; **recomputed** by the proxy and by the freezing signer | Draft build, proxy, freeze | S1, S2, S9 | Idempotency (E27) |
| 8 | `plan_hash` | The freezing signer: local, or hosted when proxied | Freeze | S1, S2, S4, S6 | Display binding, report binding |
| 9 | `LegacyHostedPlanHash` | Hosted human plane | Per v1 row | S4 (plane v1) | v1 challenge binding (E7) |
| 10 | Principal | **Three authorities:** kernel peer uid (local), bearer → `MachineClientID` (hosted), the `local-uid` in a proxy entry | Per call | S1, S2, S9 | Ownership (L7) |
| 11 | `state_version` | Signer or hosted | Every commit | S1 | CAS |
| 12 | `signature_claim_id` | Signer | In the approval commit | S1.M | Single minter |
| 13 | `decided_at` | The vote S1 commit (the human tap's `ts`), or submit time for a grant | S1, or Submit | S3, S1 | Signature timestamp and window |
| 14 | Signature bytes | Minter; **each mint differs** (payload nonce, `src/sigwire/payload.go:29`) | Mint | S1, X1, M3, M4 | Execution authority at the gate |
| 15 | Transfer id and legs | Signer | Freeze | S1 plan | Transfer |
| 16 | `registry_entry_digest` (route) | **MCP or executor**, from `servers.json` | Draft build | S1 plan, X1 draft | `stale_target` check |
| 17 | xfer entry digest | Signer, from xferregistry | Freeze | S1 plan | `stale_transfer_key` |
| 18 | Card handle | Signer notifier actor | Card mint | S5, S4, callback data | Callback routing |
| 19 | `message_id` | **Telegram** | After send | S5, S4 binding | Challenge validity (E51) |
| 20 | Challenge | Signer actor (Telegram) or the hosted detail GET | Per card, or per GET | S4 (hashed) | One vote |
| 21 | Session id → `session_binding` | Hosted login | Login | S8, S4 | Challenge validity (E7) |
| 22 | Grant id and expiry | **Daemon memory, at install** (`daemon.go:851-868`) | After approval | M1 only; copied into `decided_by=grant:<id>` | Grant coverage |
| 23 | Snapshot id | Signer `/deny_all`, or the hosted snapshot POST | Creation | S6 | Deny-all |
| 24 | `event_key` | Derived: `vote:<rid>:<op>` or `transition:<rid>:<state_version>` | Audit write | S10 | Recognisable audit duplicates |
| 25 | `report_sequence` | Executor per-job reporter, or the sync coordinator | Per report | S1.X `last_seq`; **not stated to be persisted in X1** | Report monotonicity |
| 26 | `result_digest` | Executor | Final result | X1, X2, S1.X, S2 | Report binding |
| 27 | `submit_not_after` | Requester (executor: +3600 s; sync: +120 s) | Draft build | S1, S2, S9 rules | The idempotency-memory horizon (E73) |

The 27 rows are minted at 9 hops: MCP, executor, local signer, proxy (recompute), hosted engine, hosted human plane, Telegram, kernel and registry/CLI. Only the requester→signer hop (executor or sync coordinator to signer) has a full lost-reply and retention contract (E27, E73, E74, A13b).

---

## 3. Durable records

Each entry gives: storage; owner; writers; identity and idempotency; states; transitions; crash cuts; retention; facts it copies from elsewhere; and what it must agree with. Transition tables are referenced, not repeated.

### S1 — Signer approval record (v2)

- **Storage:** locally, one entry in `approvals.json`, a single canonical snapshot that every commit rewrites and fsyncs (PLAN:634, 641). On hosted, one full row in `approvals_v2` (PLAN:1596-1607). With `backend=hosted` the record is hosted's, and the local daemon keeps only S9.
- **Owner:** the local lifecycle engine, or the hosted v2 engine.
- **Writers (local):**
  1. socket handlers (Submit, Get, Wait, Claim, Report), each first running SC-0.4's lazy commit; Get, Wait and Claim also run decision catch-up (S3), which can start a mint (PLAN:919, 791);
  2. the Telegram callback handler (vote);
  3. the per-record notifier actor (notification, card, challenges, approval=`error`);
  4. the assist job (assist);
  5. the minting claimant (materialization);
  6. the lifecycle tick;
  7. startup or reopen recovery (SC-6);
  8. the admin commands `/cancel`, `/deny_all` items and `/renotify`.
- **Writers (hosted):** machine handlers, the human vote POST, the detail GET (mints a challenge), the LIFECYCLE worker, and admin cancel and deny-all.
- **Identity:** `{principal, request_id}`. Idempotency is on `draft_hash` (E27, PLAN:450-457). Content identity is `plan_hash`, which covers signer-assigned fields, so a requester cannot recompute it. `state_version` increments on every commit.
- **Sub-machines** (PLAN:931):
  - **A (approval)** — `pending` → `approved`, `denied`, `canceled`, `expired` or `error` (SC-1.A, 8 rows).
  - **M (materialization)** — `none`, `minting`, `ready` (plus `zeroed`), `expired`, `error` (SC-1.M, 6 rows).
  - **S (assist)** — `not_applicable`, `preparing` (revision 0), then `ready` or `unavailable` (revision 1) (SC-1.S, 3 rows).
  - **X (execution report)** — `not_applicable`, `none`, `executing`, `final`, `expired_unclaimed`, `not_executable`, `unreported`, plus `client_detail` (SC-1.X: 10 report rows and 3 derived rows).
  - **R (retention class)** — derived, not stored: `Class(record, now)` is `live`, `awaiting_report` or `settled`, plus `audited_through` (SC-1.R).
  - **N (notification)** — local only: `not_applicable`, `not_started`, `sending`, `sent`, `uncertain` or `error`.
  - **Card** — local only: `{handle, chat_id, message_id, rendered_revision}`, plus superseded receipts (SC-5, 16 rows).
  - Votes (S3) and challenges (S4) live inside the local entry.
  - All the tables are encoded as data in `approvalplan/state.go` (PLAN:912, 1297).
- **Crash cuts with a missing dependent effect:**
  - after the Submit commit, before the `sending` CAS → the tick or startup sends (PLAN:1201);
  - after the approval commit, before `ready` → the stale `minting` claim is finished inside its window, otherwise it becomes `expired` (PLAN:964);
  - after the `claim_count` commit, before the signatures are returned → a repeat Claim returns the same set (PLAN:961, 1160);
  - after a final-report commit, before `Notifier.Terminal` → best effort;
  - between the lazy commit and the operation's own commit: SC-0.4 applies the lazy checks "in one commit" first (PLAN:919), and the plan does not say whether the operation's own write shares that commit;
  - any uncertain commit (SC-0.5, PLAN:920-925).
- **Retention:**
  - `live` counts against the hard live caps;
  - `awaiting_report` (claimed, window ended, no final report) is compacted into a stub (S2), under pressure only;
  - `settled` and audited is tombstoned at retention (7 d) or under pressure;
  - caps are at PLAN:1038-1042.
- **Facts it copies from elsewhere:**
  - the principal (kernel, bearer or S9);
  - the route snapshot and its digest (`servers.json` via the MCP or executor);
  - the transfer-key snapshot (xferregistry);
  - the claim-token hash (the raw token is in X1 or M3);
  - `decided_at` (the counted votes' `ts`, S3);
  - `decided_by` (votes, or the grant id from M1);
  - the assist digest;
  - the card's `message_id` (Telegram);
  - the X class, mask and digest (X2, via reports);
  - the signatures (also held in X1, M3 and M4).
- **Must agree with:** S2, S3, S4, S5 and Telegram, S6, S9, S10, X1, X2, M1, M3, E1 and E2.

### S2 — Tombstone and report stub

- **Storage:**
  - locally, `approvals-tombstones.json`, a second securestate file (PLAN:634);
  - on hosted, the same `approvals_v2` row with `tombstoned_at` set and the heavy columns NULLed (PLAN:1606).
- **Writers:**
  - reclamation, inside the Submit commit and on the tick or worker;
  - a Report against an open stub;
  - stub close (lazy, tick or worker, startup);
  - tombstone deletion.
- **Identity:** the same `{principal, request_id, draft_hash, plan_hash}`.
- **States:** report stub (`report_open=true`) → closed tombstone → deleted. A settled record becomes a closed tombstone directly.
- **Fields:** E73's list plus SC-1.R's report fields, ≤768 B (PLAN:804, 1030).
- **Answers by operation:**
  - Submit with the same tuple → the summary with `pruned: true`;
  - Submit with another `draft_hash` → `conflict`;
  - Get, Wait and List → the summary;
  - Claim → `pruned`;
  - Report → the SC-1.X precondition, whose **step 1 is the tombstone check, before the principal check in step 2** (PLAN:986-987; this is R3.4).
- **Crash cut:** a prune writes the tombstone file, then the snapshot, inside one `Update` callback. On reload, a record found in both files is kept and its duplicate dropped (PLAN:637, 916). This is the only transition that spans two files.
- **Retention:**
  - never dropped before `submit_not_after + 24 h`; an open stub is never dropped;
  - after that, 7 d locally and 30 d on hosted, or oldest first under pressure;
  - local ceilings are 65 536 entries and 48 MiB; hosted counts all rows against ≤200 000.
- **Must agree with:**
  - S1: a lossless projection of the report state, and stub close must not overwrite a final report (R3.3);
  - S9: the proxy entry becomes removable only once the stub is closed;
  - X1: the executor adopts the tombstone's terminal state;
  - the requester's retry horizon (`submit_not_after`).

### S3 — Vote (v2)

- **Storage:**
  - locally, inside the S1 entry (in memory in Phase A, journaled from B1, PLAN:622);
  - on hosted, `approval_votes_v2`, with PK `(request_id, operator_id)`, `ts`, `challenge_hash` and `audited` (PLAN:1608).
- **States:** absent → `prepared` → `audited` → `counted` or `uncounted` (SC-2.V, PLAN:1062-1079).
- **Writers:**
  - **S1 (prepare):** the vote handler (Telegram callback or hosted POST), in the same commit as the challenge consumption.
  - **S2 (audit):** the same handler, a resume by the same operator, the tick or worker, startup, and the inline step inside expiry and cancel.
  - **S3 (decide):** the same, plus decision catch-up inside Get, Wait and Claim.
- **Identity:** `(request_id, operator)`. The audit `event_key` is `vote:<rid>:<op>`.
- **Crash cuts** (PLAN:1073-1077):
  - after S1;
  - after the audit write, before `audited`;
  - after S2, before S3;
  - after S3, before the mint.
  - An uncertain S1 commit answers "not recorded yet" (PLAN:1079).
- **Retention:** kept with the record. On hosted the votes are deleted at tombstoning, and the tombstone keeps the decision (PLAN:843).
- **Must agree with:**
  - S4: `consumed{decision}` is written in the same commit as the vote;
  - S10: the vote is audited before it is counted;
  - S1.A: `decided_at` is the largest counted `ts`;
  - the deadline: `request_expires_at` for v2, or the legacy deadline for M2.

### S4 — Vote challenge

- **Storage:**
  - **locally,** inside S1, hashed (E41, PLAN:560), bound to the card handle, `chat_id`, `message_id`, the rendered revision and the allowed actions;
  - **on hosted,** `vote_challenges`: hash PK, plane `v1|v2`, `request_id`, operator, `session_binding`, `plan_hash`, revision, digest, actions, timestamps and `consumed_decision`. A partial unique index allows one unconsumed challenge per `(plane, request, operator)` (PLAN:1609).
- **States:** `minted` (inactive) → `active` → `consumed{decision}`, `invalidated` or `expired` (SC-2.C, PLAN:1048-1060).
- **Writers:**
  - the local notifier actor mints a challenge, and activates it in the receipt commit;
  - vote S1 consumes it;
  - a new card, edit, replacement, reattach, renotify or terminal transition invalidates it;
  - startup invalidates any challenge still inactive;
  - the hosted detail GET mints an active one, and a reissue invalidates the old one;
  - hosted logout deletes the session's challenges;
  - the hosted worker garbage-collects.
- **Identity:** the challenge hash. The raw value exists only in callback data (`v:a:<handle>:<16hex>`) or in the browser.
- **Crash cuts:**
  - minted, then a crash before the receipt → invalidated at startup; the card may exist but is inert (PLAN:1203-1204);
  - hosted v1: consumed, then a crash before `SubmitVote` → inert, and the next GET issues a new one (PLAN:206). This is an accepted two-transaction gap, because the frozen engine is not edited.
- **Retention:** unconsumed challenges are deleted at expiry, replacement or logout. Consumed ones are kept until the record settles, and never while a prepared vote references them (PLAN:844, 1060).
- **Must agree with:** S5 (the card actually shown and its rendered revision); S8 (the session); S1 (`plan_hash`, assist revision and digest); S3 (the vote).

### S5 — Notification and decision card (local Telegram)

- **Storage:**
  - inside the S1 entry: N, the card, and superseded receipts;
  - externally: the Telegram messages, which the signer cannot read back;
  - part receipts are held **in memory** during a burst and committed with the card row (PLAN:1199).
- **Writer:** the record's notifier actor only (r4, PLAN:1179). Assist completion, terminal transitions and `/renotify` only commit their own state and nudge the actor. Startup turns `sending` into `uncertain`.
- **Identity:** the card handle (signer-minted) and the `message_id` (Telegram-minted, known only after the send).
- **States and rows:** SC-5 (PLAN:1181-1197).
- **Crash cuts:**
  - `not_started` → exactly one burst on the tick or at startup;
  - `sending` → `uncertain`, never resent automatically;
  - a minted, inactive challenge → invalidated, and the record is reattached;
  - a crash during a reattach can leave an inert second card (PLAN:1200-1208).
- **Must agree with:** Telegram (one burst, one active card); S4 (the active challenge belongs to the current card); S1.S (the rendered revision); S1.A (the terminal edit, best effort).

### S6 — Deny-all and cancel snapshot

- **Storage:** locally, inside `approvals.json` (D1a, PLAN:848); on hosted, `deny_all_snapshots`.
- **States:** `created` → `confirmed` → `done` or `expired`. Each item is its own SC-1.A AdminCancel commit (PLAN:1081-1085).
- **Bound:** ≤16 live per admin, 5-minute lifetime.
- **Crash after confirm:** the tick or startup resumes the unprocessed items.
- **Must agree with:** each item's S1 `plan_hash` and pending status, and S3 (a prepared vote on an item is finished inline first).

### S7 — Hosted v1 request row and v1 votes

- **Storage:** `requests` (gains `request_expires_at` and `terminal_reason`) and `approvals` (v1 votes, with an `audited` flag).
- **Writers:**
  - v1 intake, which sets the expiry;
  - the **frozen** `SubmitVote`: `PrepareVote` (`approval_engine.go:157`), audit, `MarkVoteAudited` (`:192`), `Decide`, then a mint at `time.Now()` **before** the CAS (`:263`), then `UpdateStatus`, guarded by `pending` and by no unaudited vote (`sqlitestore/sqlite.go:347`). A same-decision duplicate resumes the audit (`operators.go:359`);
  - the `handleVote` checks (E7);
  - the LIFECYCLE worker: audit-only completion of votes unaudited for more than 30 s, and `ExpireLegacy`;
  - admin `CancelLegacy`.
- **States:** `pending` → `approved`, `denied` or `error`, with `terminal_reason` `expired` or `canceled`.
- **Retention:** never pruned (pre-existing; `/v1/audit` exposes every row, K17).
- **Must agree with:** S4 plane v1 (`LegacyHostedPlanHash`); S10; and the frozen client, which reads `error` as terminal and `denied` as non-retryable (`pkg/signerkit/hosted.go:333-351`).

### S8 — Hosted session

- Existing `sessions` table. It is now load-bearing: a challenge's `session_binding` hashes the session id, and logout deletes the session's challenges before revoking it (PLAN:192, 1696).

### S9 — Hosted-proxy ownership entry

- **Storage:** in memory in A12; `hosted-owners.json` from B1, with each `reserved` entry fsynced before its forward (PLAN:724).
- **Owner:** the local signer, when `backend=hosted`.
- **States:** absent → `reserved{U, H}` → `accepted{U, H}` → removed. The owner U and draft hash H never change (SC-3, PLAN:1087-1107).
- **Writers:** the proxy Submit path; reconciliation (triggered by any operation by the owner, by a foreign Submit for the same id, or by the tick); and removal (the tick).
- **Identity:** `request_id`, keyed with the owner `local-uid:<uid>` and `draft_hash`.
- **Crash cuts:**
  - after the reserve commit, before the forward → the owner's resubmit, or the tick reconciles it;
  - after the forward, before `accepted` → the next reconcile marks it accepted;
  - an uncertain reservation is never forwarded until the reload shows it.
- **Retention:** ≤100 entries per uid and ≤4096 in total. An accepted entry becomes removable once `now > submit_not_after + 24 h` and hosted shows the record settled, a closed tombstone, or `not_found`.
- **Must agree with:** hosted S1 and S2 (`draft_hash`, settled state, open stub); the owner's resubmissions (X1 or M3).

### S10 — Audit stream

- **Storage:**
  - local `AuditLog`: append-only, fsynced on every write, so durable (`audit.go:70,114-126`);
  - hosted ordinary sink: **stderr, not durable** (§1.3 item 5, PLAN:884).
- **The store's view of it:** `audited_through` and the vote `audited` flag record that the sink *accepted* the event. Nothing reads the sink back. The `event_key` makes a re-run a recognisable duplicate, so delivery is at least once (PLAN:394).
- **Three ordering rules apply:**
  1. v2 transitions: audit before the commit, fail closed (SC-0.2);
  2. votes: prepare, then audit, then count (SC-2.V);
  3. the v1 response: audited after the response, fail open (PLAN:917).
- **Must agree with:** every S1 transition, S3, S7 and the M2 vote.

### X1 — Executor job (`index.json`)

- **Storage:** the executor's securestate journal `<configRoot>/executor` (PLAN:1921). It holds:
  - the draft;
  - the raw claim token;
  - the journaled signatures (PLAN:1129);
  - the result reservation;
  - the state and `attempt_id`;
  - the `executing{k, A}` marker;
  - two sub-states: report (`pending`, `acked` or `refused{code}`) and delivery (`undelivered` or `delivered{count, first_at}`) (PLAN:1111-1115).
- **States:**
  - the path `submitted → awaiting → approved → claimed{A} → executing{k, A}`;
  - 12 terminals: `succeeded`, `failed`, `failed_not_started`, `indeterminate`, `expired_unexecuted`, `stale_target`, `denied`, `canceled`, `expired`, `error`, `approval_lost` and `report_auth_lost`;
  - finally a job tombstone (X3).
- **Writers:**
  - the `exec_submit` handler (admission);
  - the job engine (submit and reconcile, wait adoption, claim, step markers, terminal state);
  - the per-job reporter (report sub-state);
  - the await handler (delivery sub-state);
  - recovery (SC-4, PLAN:1146-1166);
  - retention.
- **Identity:** `job_id` and `request_id` are both executor-minted; `attempt_id` is minted at the claim. **No identity is supplied by the MCP caller** (R3.7).
- **Crash cuts** (C2 list, PLAN:1953):
  - before Submit;
  - after Submit with the response lost;
  - after approval, before the claim;
  - after the marker, before `Start`;
  - after `Start`, before the result;
  - after a non-final result, before the next marker;
  - between the final file and the terminal index;
  - after the terminal index, before the report;
  - after the report.
- **Retention:** ≤100 live jobs, and a 256 MiB result budget reserved per job at admission. The raw token is deleted after an acked report plus retention (PLAN:1173).
- **Must agree with:**
  - X2: the index state must match the evidence (R1.6, R2.1, R3.1);
  - S1: the adopted approval state, the Claim answers, and the reports that become S1.X;
  - E1: a fresh registry read before each step;
  - the MCP caller (R3.7).

### X2 — Executor result file (`result-<id>.json`)

- **Contents:** steps 1..k with their output bodies (≤1 MiB per stream, ≤8 MiB per job), `attempt_id`, a content digest, the `final` flag, the class and `result_digest` (PLAN:1142).
- **Writers:**
  - the runner's `AfterStep(k, result, final)`;
  - the **check-failure path, which writes a final file with no marker** (PLAN:1139);
  - recovery finalization.
- **Must agree with:** X1 (the marker and the terminal state) and S1.X (the reported class, mask and digest).

### X3 — Executor job tombstone

- **Contents:** `{job_id, request_id, state, class, result_digest, removed_at, cause: evicted | expired}`, ≤10 000 entries, kept 30 d. It lives inside `index.json`. Await then answers `result_evicted` or `result_expired` (PLAN:1172).

### External state the system reads or writes

| Id | Party | Owner | What the plan freezes or relies on | Read path |
|---|---|---|---|---|
| E1 | `servers.json` | Operator (CLI) | `RouteSnapshot` plus its digest, frozen into the plan at draft build; re-checked before each step (`stale_target`) | `registry.Servers`, which keeps the **last-known** entries on a read, parse or permission failure (`src/mcp/registry/servers.go:222-263`); A13a adds `Snapshot()` with no stated error contract (PLAN:1747) |
| E2 | xferregistry | Signer | Source and destination key snapshots with digests, frozen at freeze and re-verified at approval, recovery and mint (E34) | Signer |
| E3 | Telegram | Bot API | Messages (unreadable back), `message_id`s, callbacks redelivered from offset 0, the linked chat id (chatStore) | Signer poller |
| E4 | Target gate | Remote host | Accepts a signature until `decided_at + TTL`; allows replay inside the TTL (K15) | SSH |

---

## 4. In-memory capabilities

A capability here is memory-only state that confers power, or that some durable record's correctness depends on.

| Id | Capability | Holder | Created by / when | Power it confers | Durable record it should mirror | On restart |
|---|---|---|---|---|---|---|
| M1 | **Standing grant** `{id, alias, scope, commands, expiry, hostFP}` | Daemon map keyed by alias (`daemon.go:53-59`) | The grant handler after approval; **the id and the expiry are minted at install** (`:851-868`); the same alias overwrites, which supersedes; revoke deletes by alias (`:900-904`) | Auto-approves v2 Submits (SC-1.A row 2, PLAN:938) and v1 `sign` (`daemon.go:604-606`) | The S1 `standing_grant` record (approved, `execution_applicable=false`); the relation is undefined: "tracked separately" (PLAN:246) | Lost; the durable approval remains |
| M2 | **Local legacy v1 record** (SC-1.L) | Signer memory table | `SubmitLegacy`, per v1 connection | A tap approves it; the v1 respond path signs at response time (`signAll(now)`) | None (it is never journaled), yet its vote is audit-first like v2 (PLAN:917, §1.3 item 20) | Lost, including reduced entries that hold a prepared vote |
| M3 | **Synchronous coordinator** | MCP process | Per `run`/`run_batch` call: `request_id`, raw token, `submit_not_after` = +120 s, signatures after Claim | Claim, execute, report | S1 (pending for up to 24 h after the call returns `approval_pending`, E26) | Dies with the call; a later approval becomes `expired_unclaimed` |
| M4 | Signatures in flight | MCP, or the executor before journaling | Claim | Execution at the gate | S1.M and X1 | Re-claim returns the same set inside the window |
| M5 | Notifier actor (keyed mutex, nudge flag, part receipts during a burst) | Signer | Per record | Sole card I/O | S5 | Mid-burst receipts are lost; `sending` → `uncertain` |
| M6 | Mint in progress | The claimant | After the approval commit | Signing | S1.M claim id | A stale claim is finished in its window or expired |
| M7 | **Undone-effect facts** and the poison flag (SC-0.5) | Each securestate store owner | An uncertain commit | Permission to continue an effect after reload (send the burst, dispatch the step, return signatures, forward) | The reloaded store | Dropped; the conservative crash cuts apply |
| M8 | Waiters (WaitMany, `exec_await`) | Signer, executor | Per call | Wake-ups | S1, X1 | Callers re-wait |
| M9 | **Registry cache** | MCP and executor `registry.Servers` | Load and reload | The `stale_target` comparison | E1 | Reloaded; **on a failure it keeps the last-known entries** |
| M10 | Redaction salt | Freeze only | Freeze | Marker keys | None; zeroed, never persisted (E37) | — |
| M11 | Assist job and pool slot | Signer, hosted | Freeze | Provider call | S1.S (`assist_deadline` persisted, E68) | Startup sets `unavailable` |
| M12 | Per-job reporter `(seq, body)` | Executor | Per report | Report | S1.X `last_seq` and digest; **X1 has no stated `seq` field** | Unspecified (§5.3, F-1) |
| M13 | `exec_submit` reply | MCP↔executor connection | `exec_submit`, which waits up to 65 s (E63) | **The only carrier of the executor-minted `request_id` to the MCP** | X1 | Lost reply ⇒ the MCP cannot find the job (R3.7) |
| M14 | Process gates ("signer starting", process start time) | Signer | Startup | `v:` callbacks are refused until SC-6 step 6; E64 drops redelivered commands | — | Re-set |
| M15 | Telegram direct-path `pendingState` | Backend library | Direct `Backend` methods (`telegram.go:115-121, 762-795`) | Request-ID callbacks with no challenge | None | Production never reaches it after A8 (E8e); it existed as a fallback in r2 (R1.11) |

**(r5.3) Time in the in-memory capabilities** (plan §1.5 SA-1 rule 3.4). r5 made M1 a durable grant record and M4 a held set; r5.3 fixes how each one's time is held:
- **M1 (grant):** liveness is grant-projection membership. Each grant holds a (wall, elapsed) deadline pair acquired once when its approving commit is confirmed; the projection's single writer removes it at the first finding that either end has passed (tick, Submit grant match, grant-decided first Claim) and never re-adds it in that epoch. Every grant dies with its epoch.
- **M3 (synchronous coordinator):** its sync wait budget is a (wall, elapsed) pair (nominal 300 s, wall end `sync_claim_deadline − 5 s`), and it judges K16 on its held set like the executor.
- **M4 (signatures in flight):** K16 is judged on the holder's (wall, elapsed) pair for the step about to be dispatched only, (r5.3, critique pass 1) acquired once per step per process at the first Claim whose answer carries that step's window, never at a repeat Claim; the set is dropped at the first of the last signed step's `Start`, a K16 failure, the job or run becoming final, or process exit.
- **(r5.3, critique pass 1) M14 (process gates):** the "signer starting" gate is gone (r5). E64's redelivery filter for slash commands no longer compares `Message.Date` with the signer's wall clock at process start, which a fast boot-time clock turned into a refusal of every `/cancel`, `/deny_all` and `/renotify` for the life of the process, and a slow one into a replay. It is now an `update_id` cut on the batches the poller drains at Startup (plan E64), so it holds no time at all.

---

## 5. Cross-record consistency obligations

Each obligation reads "A must agree with B". Records are named by their §3 and §4 ids. "Discharged by" names the plan text that specifies it. Status is **held** (specified in r4.1, no open finding), **open** (violated or unspecified in r4.1), or **accepted** (a stated, deliberate divergence).

### 5.1 The obligations

#### Identity and ownership (OI)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OI-1 | A request identity is end to end and never reused: `{principal, request_id}` names at most one approval for as long as any hop can still resubmit or reconcile it | S1, S2, X1, M3, S9, **MCP caller** | E27, E73 (executor and sync to signer) | **open**: no identity for the MCP→executor hop | R1.2, R1.4, R3.7 |
| OI-2 | `draft_hash` is the same function over the same bytes at requester, proxy and signer, and it covers the secret-derived claim-token hash | S1, S9, X1 | E27, E66, E25 (r3.1) | held | — (r3.1 self-found) |
| OI-3 | The owner is checked before **every** state-dependent answer or effect, in every operation, for full records, open stubs and closed tombstones alike; foreign and absent ids are indistinguishable | S1, S2, S9, every answer table | E27 conflict, E66 reads, L7 | **open**: Report checks the tombstone first (PLAN:986); see also F-2 | R1.2, R3.4 |
| OI-4 | Every MCP `exec_submit` is bound to exactly one executor job by a caller-known identity, so a lost reply reconciles without creating a second job or request | M13, X1, S1 | — | **open**: unspecified | R3.7 |
| OI-5 | `job_id` ↔ `request_id` ↔ `attempt_id` are 1:1:1, and the result file is validated against all three plus `plan_hash` | X1, X2 | E74, SC-4 | held | — |
| OI-6 | Proxy ownership is immutable; a reservation exists and is committed before any forward; a reserved entry is reconciled against hosted `draft_hash` before use | S9, hosted S1 and S2 | E66, SC-3 | held (after R1.2, R2.2) | R1.2, R2.2 |

#### Approval authority (OA)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OA-1 | A terminal decision equals `Decide(policy, counted audited votes)` at the S3 commit, with `decided_at` the largest counted `ts`; a grant decision names a live grant; cancel and expiry name their trigger | S1.A, S3, S10, M1 | E72 S3, SC-1.A | held | — |
| OA-2 | A vote exists if and only if exactly one challenge was consumed for it in the same commit; a resume consumes nothing; a consumed challenge outlives its prepared vote | S3, S4 | E72 S1, SC-2.C/V, E75 challenge GC | held (hosted v1's two-transaction gap is accepted, PLAN:206) | R1.3, R2.2 |
| OA-3 | A vote counts only after its audit, every prepared vote has a driver that audits it, and there is **one** stated ordering rule for votes | S3, S10, S1 | SC-2.V, contradicted by SC-0.2 (PLAN:917) | **open** | R1.3, R3.2 |
| OA-4 | The vote, the deadline and the caller's outcome agree. v2: a vote with `ts < request_expires_at` beats expiry and cancel. Local legacy: the deadline beats a prepared vote, and the caller's `timeout` is final. Hosted v1: audit-only, then CAS | S3, S1/M2/S7, caller response | E72, SC-1.L, E7 step 2 | held (after R1.3, R2.6); **three regimes** | R1.3, R2.6 |
| OA-5 | A challenge's binding `{request, plan_hash, operator, session or card, revision, digest, actions}` equals the view the operator acts on; only an active challenge on the current card or session can vote | S4, S5, S8, S1.S | E7, E48, SC-2.C, SC-5 | held (after R1.9, R2.3) | R1.9, R2.3 |
| OA-6 | One approval surface: every production approval goes through the challenge-bearing lifecycle path, with no parallel direct path | M15, S1, S5 | E8e, E64 | held (after R1.11) | R1.11 |
| OA-7 | **A live grant capability exists if and only if** a durable approved grant record was activated exactly once and is not revoked, superseded, expired or lost to a restart; the id and expiry returned to the requester equal the capability's; records approved under a grant name one that was live at that commit | M1, S1 (`standing_grant`), S1 (`decided_by=grant:`), S10 | E9 says only "tracked separately" (PLAN:246) | **open**: unspecified; see also F-4 | R3.5 |
| OA-8 | A step's requester-supplied route agrees with its command bytes at every intake, at grant matching and at mint | S1 plan, M1, M6 | E71 | held (after R1.1) | R1.1 |

#### Signature material (OS)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OS-1 | Signatures exist only on an approved record whose M is `ready`, minted by the single claimant at `decided_at` after the approval commit; they leave the signer only from a committed `ready` read and after the `claim_count` commit | S1.A, S1.M, M6, Claim | E21, SC-1.M, SC-0.5 | held (after R2.2) | R2.2 |
| OS-2 | One window: `decided_at + TTL_k` and `last_window_end` are the single source for the Claim answers, the signer-derived X, zeroing, the executor's K16 check, `report_horizon` and the live/awaiting_report class | S1.M, S1.X, S1.R, S2, X1 | E10, E25, E54, SC-1.M/X/R | held | R1.7, R2.4 |
| OS-3 | The signature copies (S1, X1, M3, M4) are zeroed by one rule and never reach an error, result file, report or log | S1, X1, M3, M4, X2, logs | E28, E54 | held (after R2.p2) | R2.p2 |
| OS-4 | Every reachable `(A, M, X, tombstone)` combination has exactly one Claim answer, and that answer tells the executor its next step | S1, S2, X1 | E25, SC-1.C, SC-4 | held (after R1.7 and the r4.1 self-fix) | R1.7, R2.5 |

#### Execution outcome (OX)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OX-1 | The executor index is a function of the evidence (markers plus the result file): a valid final file overrides **any** nonterminal index state, in **every** recovery path; a marked step is never re-dispatched; nothing is dispatched once a final file exists | X1, X2 | E74, SC-4 recovery | **open**: `claimed` recovery ignores a final file (PLAN:1139 vs 1158-1160) | R1.6, R2.1, R2.2, R3.1 |
| OX-2 | The job class is one function of the step statuses (`AggregateJobClass`), used by the runner, executor recovery and the signer's report check; an abort status ends the run, live and in recovery | X2, X1, S1.X | E29, SC-4 (b)1 | held (after R1.5, R2.1) | R1.5, R2.1 |
| OX-3 | The signer's X equals the executor's final file (class, mask, digest); reports are monotonic; a signer-derived state never overwrites an accepted final report and agrees with what Claim told the executor | S1.X, S2, X1, X2 | E25, SC-1.X, SC-1.R | **open**: stub close (PLAN:1027) | R1.7, R2.5, R3.3 |
| OX-4 | A progress mask claims only steps whose exec request was accepted (`Started`), so the final report can always extend it | S1.X, X2, `RunPhased` | E28, SC-1.X cutpoint | held (after R2.5) | R2.5 |
| OX-5 | The executor's `(seq, body)` for a job can be reproduced after a restart, so a resend after a lost ack is an exact duplicate | X1, M12, S1.X | — | **open**: found here (F-1) | — |
| OX-6 | What `await_approvals` returns equals the final file, or its tombstone class; await never re-executes | X2, X3, MCP | E74, E75, SC-4 retention | held | R2.p1 |

#### Notification and cards (ON)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| ON-1 | Every accepted pending record gets exactly one review burst and one active decision card; `not_started` always has a driver; `sending` at a restart becomes `uncertain`; there is no automatic second burst | S5, E3 | E63, SC-5 | held (after R1.8) | R1.8 |
| ON-2 | The active card's rendered revision equals its challenge's revision; an edit or replacement happens only to a card that exists, after all parts are delivered; one actor per record | S5, S1.S, S4 | SC-5, E48 | held (after R2.3) | R2.3 |
| ON-3 | The card's terminal text reflects the committed terminal state (best effort, and allowed to lag) | S1, E3 | E49, SC-0.3 | held | — |

#### Retention and bounds (OR)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OR-1 | Idempotency memory lasts at least as long as the retry horizon: a record or tombstone exists for as long as any holder may resubmit or reconcile, and the executor's resubmit guard and the signer's delete guard read the same `submit_not_after` | S1, S2, X1, M3 | E73, E74 | **open**: holds on the inner hop only; the MCP→executor hop has no horizon | R1.4, R3.7 |
| OR-2 | A record can be tombstoned only when every sub-machine has settled (A terminal; M settled; X final or signer-derived; no prepared vote; fully audited) | S1, S2, S3, S10 | SC-1.R `Class` | held (after R1.4, R2.4) | R1.4, R2.4 |
| OR-3 | The signer accepts a report for as long as the executor may legitimately produce one, up to `report_horizon` | S1, S2, X1 | SC-1.R (`awaiting_report`, stubs), SC-1.X | held; **accepted** divergence after the horizon (F-6) | R1.4, R2.4 |
| OR-4 | A stub is a lossless projection of the record's report state; closing a stub never overwrites a final report | S2, S1.X | SC-1.R | **open** | R3.3 |
| OR-5 | Every store has a hard bound, an operation that actually reduces the bounded quantity, atomic admission, and a fail-closed refusal when only protected history remains | S1, S2, hosted rows, S4, S6, S9, X1–X3 | E75, SC-1.R | held (after R1.10, R2.7) | R1.2, R1.10, R2.7 |
| OR-6 | Dependent retentions nest, with stated precedence: a proxy entry outlives the hosted record's horizon; a consumed challenge outlives its prepared vote; executor delivery and age expiry; token deletion after the ack | S9 and hosted, S4 and S3, X2 and X3, X1 | E66, E75, SC-4 | held (after R1.10, R2.p1) | R1.10, R2.p1 |

#### Durability semantics (OD)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OD-1 | A dependent effect follows only a confirmed commit; an uncertain commit is never read as a refusal or a rollback; the store fails closed until reload | Every store, every effect, M7 | SC-0.3, SC-0.5 | held (after R2.2) | R2.2 |
| OD-2 | There is **one** audit-ordering rule per transition type, and it agrees with the store protocol; an `audited` mark implies a durable audit fact | S10, S1, S3, M2 | SC-0.2, SC-2.V | **open**: rules conflict; F-5 (hosted sink) is accepted | R1.3, R2.6, R3.2 |
| OD-3 | Every durable intermediate state has exactly one named driver that completes it after a crash, and every input that driver needs is persisted | All (§7 G5) | SC-6, SC-0.5 (reopen) | **open**: R3.1 | R1.2, R1.3, R1.6, R1.8, R1.s1, R2.2, R3.1 |
| OD-4 | The one two-file commit (tombstone file, then snapshot) has a reload rule | S1, S2 | E54, SC-0.1 | held | — |

#### Time (OC) (r5.3)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OC-1 | Every time-based closure that any answer, effect or read reflects is a committed write-once slot or job result, or the end of an in-memory deadline that its single driver latched. In-memory deadlines are (wall, elapsed) pairs, acquired once and never extended. Ids no store holds are residual R-2 | R1 slots (decision, assist, mint), R2 results, M1, M3, M4 | Held by construction (plan SA-1 rule 3); tested by C-35 and C-39 | held (r5.3) | [`STATE-REDESIGN-NEEDED.md`](approval-lifecycle-time-redesign.md) D1–D8 |

#### Trust inputs and the agent's view (OT, OV)

| Id | Obligation | Records | Discharged by | Status | Findings |
|---|---|---|---|---|---|
| OT-1 | Dispatch requires a fresh, validated read of the current registry whose entry digest equals the frozen one; any read, parse or permission failure refuses dispatch (no last-known cache) | E1, M9, S1 plan, X1 | E35, E74 (digest only) | **open** | R3.6 |
| OT-2 | The frozen transfer keys equal the current xferregistry at mint and at recovery | E2, S1 plan | E34 | held | — |
| OT-3 | Every requester-supplied field the signer acts on (route, TTL, verbs, `submit_not_after`, `coordinator`, `trusted_display`) is either validated by the signer or labelled as unverified | S1 plan | E33, E35, E60, E71, E73 | held (after R1.1) | R1.1 |
| OV-1 | The agent tools (`list_pending_approvals`, `await_approvals`) have a stated source of truth that covers every request the principal can hold, async and sync | MCP, X1, S1 | — | **open**: unspecified; R3.7 touches it; see also F-3 | R3.7 |

**Process obligations, not state:**
- **P-1.** Build defaults equal the ratified K-rulings: R1.11 (OQ1 and OQ2 as defaults).
- **P-2.** Every sub-phase is green on its own, and the DAG is complete: R1.s2, R2.8.

### 5.2 Counts

- 41 state obligations: OI 6, OA 8, OS 4, OX 6, ON 3, OR 6, OD 4, OT 3, OV 1. (r5.3) OC-1 makes 42; it was not scored against r4.1.
- **14 are open in r4.1:** OI-1, OI-3, OI-4, OA-3, OA-7, OX-1, OX-3, OX-5, OR-1, OR-4, OD-2, OD-3, OT-1 and OV-1. Review 3's seven findings touch 13 of them. OX-5 was found here.
- Obligations with a finding in all three rounds: OX-1 (R1.6, R2.1, R3.1), OX-3 (R1.7, R2.5, R3.3), OD-2 (R1.3, R2.6, R3.2) and OD-3 (R1.x, R2.2, R3.1).

### 5.3 Found here (raised by no review)

- **F-1 (OX-5): the executor's report sequence is not persisted.**
  - *Checked:* the SC-4 job sub-state is report `pending | acked | refused{code}` only (PLAN:1111-1115). The report step and recovery say "report again" (PLAN:1144, 1224), and C2 says "strictly in sequence" (PLAN:1943). No `seq` or body is journaled in X1.
  - *Consequence:* suppose `seq` comes from an in-memory counter. A final report whose earlier attempt landed before a crash is resent after restart with a different or lower `seq`. That gets `invalid_report` (PLAN:989), the job's report becomes `refused`, and the signer later settles `unreported` although the executor holds a known result.
  - *When it is discharged:* only if `seq` is a deterministic function of the report kind (for example progress=1, final=2) and the final body is a pure function of the durable final file. The plan states neither.
- **F-2 (OI-3): R3.4's ordering defect has the same shape in two more places.**
  - E25's Claim answer list starts with "a tombstone → `pruned`" (PLAN:419-420) and never places the principal and token check relative to it.
  - SC-0.4 runs lazy commits "before every signer operation" (PLAN:919) and never says whether that is before or after the owner check. Any state-dependent work done before the owner check is the same class of defect: a commit, its failure mode (an uncertain lazy commit answers 503 where an absent id answers `not_found`), or its timing.
- **F-3 (OV-1): the agent tools have no stated source of truth.**
  - *Checked:* C1 defines `exec_await` and `exec_list` (PLAN:1917), and C3 adds `await_approvals.go` and `list_pending_approvals.go` (PLAN:1971). Neither says whether the tools read the executor or the signer, and [spec §7.3](approval-lifecycle-base-spec-v5.md#73-list_pending_approvals) ("owned, nonterminal jobs") does not settle it.
  - If the tools read the executor, a synchronous request left `pending` after `approval_pending` (up to 24 h, E26) is invisible to the agent. If they read the signer, they do not hold the executor's results.
- **F-4 (OA-7): `revoke_grant` does not reach records already approved under the grant.**
  - A record approved under a grant (`decided_by=grant:<id>`) mints at Submit (PLAN:938). `revoke_grant` deletes only the memory map entry (`daemon.go:900-904`).
  - So an approved, still-unclaimed grant-covered record stays executable inside its window after the revoke. The plan does not say whether a revoke should reach such records.
- **F-5 (OD-2, accepted): hosted audit marks rest on a non-durable sink.**
  - On hosted the ordinary audit sink is stderr (PLAN:884). `audited=true` and `audited_through` therefore record acceptance by a non-durable sink, yet vote counting and prunability depend on them.
  - The plan accepts the sink. The obligation "audited implies a durable audit fact" is therefore not met on hosted.
- **F-6 (OR-3, accepted): two copies of one fact disagree permanently, by design.**
  - After `report_horizon` the signer shows `unreported`, while the executor keeps and returns a known result (§1.3 item 17, PLAN:896).

---

## 6. Findings mapped onto obligations

### 6.1 Every review item

Generator tags refer to §7.

| Item | Short | Records | Obligations violated | Kind | Generators |
|---|---|---|---|---|---|
| R1.1 | v2 signing path drops the byte-level reserved-verb guards; the route label replaces them | S1 plan, M1, M6 | OA-8, OT-3 | cross | G7 |
| R1.2 | The proxy ownership index has no atomic reserve/accept; owners can be overwritten; index loss | S9, hosted S1 | OI-6, OI-3, OI-1, OR-5, OD-3 | cross | G3, G4, G5 |
| R1.3 | The challenge is consumed before the vote; an operator who voted is refused; no driver for unaudited votes; an unaudited vote blocks expiry and cancel | S3, S4, S10, S1.A, S7 | OA-2, OA-3, OA-4, OD-2, OD-3 | cross | G1, G5 |
| R1.4 | Pruning erases outstanding execution and resurrects denied ids | S1, S2, X1 | OR-1, OR-2, OR-3, OI-1 | cross | G2, G1 |
| R1.5 | "First non-success step" aggregation hides `indeterminate` | X2, X1, S1.X | OX-2 | within | G2 |
| R1.6 | Result file written but index still `executing` → recovery says `indeterminate` | X1, X2 | OX-1, OD-3 | cross | G2, G5 |
| R1.7 | Negative reports need a claim and signatures; Claim after zeroing is undefined | S1.X, S1.M, X1 | OX-3, OS-4, OS-2 | cross | G1, G6 |
| R1.8 | No recovery for notification `not_started` | S5, E3 | ON-1, OD-3 | cross | G5 |
| R1.9 | Hosted challenge not bound to the session | S4, S8 | OA-5 | cross | G3 |
| R1.10 | No bound or cleanup for executor results, hosted terminal rows, challenges, or the proxy index | X1–X3, hosted S1/S2, S4, S9 | OR-5, OR-6 | within | G2 |
| R1.11 | OQ1 and OQ2 built as defaults (process); E64 legacy direct path without challenge or label (state) | M15, S1, S5 | OA-6; P-1 | cross; process | G7, G4 |
| R1.s1 | A9 schema omits `assist_deadline` | S1 hosted | OD-3 (driver input not persisted) | within | G5 |
| R1.s2 | A6a lacks the A4 edge | — | P-2 | process | — |
| R2.1 | Recovery resumes after an abort status under `stop_on_error:false` | X1, X2 | OX-1, OX-2 | cross | G1, G2 |
| R2.2 | `ErrCommitUncertain` treated as a refusal (vote, challenge, reservation, marker) | every securestate store, S3, S4, S9, X1, M7 | OD-1, OD-3, OA-2, OI-6, OX-1, OS-1 | cross | G5, G4 |
| R2.3 | Assist completion races the multipart burst (edit before the card exists, replacement before the parts are done) | S5, S1.S, S4, E3 | ON-2, OA-5 | cross | G1, G3 |
| R2.4 | A record is settled ten minutes after its window even while the command still runs | S1, S2, X1 | OR-2, OR-3, OS-2 | cross | G2, G1 |
| R2.5 | The report matrix contradicts itself; an `executing` report at the marker blocks `failed_not_started` | S1.X, X1, X2 | OX-3, OX-4, OS-4 | cross | G1, G6 |
| R2.6 | Local legacy deadline vs prepared-vote recovery (K12) | M2, S3, S10, v1 caller | OA-4, OD-2 | cross | G7, G4, G1 |
| R2.7 | The hosted ceiling counts tombstones, so tombstoning cannot reduce it | hosted S1/S2 | OR-5 | within | G2 |
| R2.8 | A7's acceptance needs A8's notifier | — | P-2 | process | — |
| R2.p1 | Seven-day expiry vs "undelivered never evicted" | X2, X3 | OR-6, OX-6 | within | G2 |
| R2.p2 | `Session.Start` error carries the signed command | S1, X1, M3, M4, errors and logs | OS-3 | cross | G2 |
| R3.1 | `claimed` recovery ignores a durable final file from a check failure | X1, X2 | OX-1, OD-3 | cross | G2, G5 |
| R3.2 | SC-0.2's universal audit-first contradicts SC-2.V's prepare-first | S3, S10 | OA-3, OD-2 | cross | G7 |
| R3.3 | Stub close writes `unreported` over an accepted final report | S2, S1.X | OR-4, OX-3 | cross | G1, G6 |
| R3.4 | Report answers `pruned` before checking the owner | S2, S1, principal | OI-3 | cross | G6, G2 |
| R3.5 | Grant activation has no lifecycle: durable approval vs memory capability | M1, S1 | OA-7 | cross | G4, G3 |
| R3.6 | Registry `Snapshot()` fails open through the last-known cache | E1, M9, S1 plan, X1 | OT-1 | cross | G4 |
| R3.7 | No idempotency for MCP→executor `exec_submit`; a lost reply loses the id | M13, X1, S1 | OI-4, OI-1, OR-1, OV-1 | cross | G3 |

Of the 28 state items (all 30, less R1.s2 and R2.8; R1.11 counted once), **23 are cross-record**. The 5 within-record items are R1.5, R1.10, R1.s1, R2.7 and R2.p1.

Generator tallies over the 28 state items: G1 9, G2 11, G3 5, G4 6, G5 7, G6 4, G7 4. Every item has at least one tag.

The plan's own fix rounds found more items of the same kinds (§8.1, §9 and §9.1 of the plan):

| Plan self-found item | Obligation | Generator |
|---|---|---|
| r3.1: a foreign stale reservation locks out the owner; the claim-token hash is not mandatory | OI-6, OI-2 | G3, G5 |
| r3.1: resume keyed on the challenge instead of the vote; the v1 rule; `GetOperatorVote` (v1 `ListVotes` hides prepared votes); step-up position | OA-2, OA-4, OA-5 | G1, G2, G7 |
| r3.1: submit-window check placed before idempotency | OI-1 | G6 |
| r3.1: a job interrupted between steps ended as `failed_not_started` | OX-1 | G5 |
| r3.1: a negative report accepted after `executing` | OX-3 | G1 |
| r3.1: local snapshots unbounded | OR-5 | G2 |
| r4: the live-bytes cap exceeded the file cap; `executed_mask` undefined; no snapshot crash rule; tombstone too small for stub fields | OR-5, OX-4, OD-3, OR-4 | G2, G5 |
| r4.1: the first Claim after the window answered `execution_reported`, so `expired` was unreachable | OS-4, OX-3 | G1, G6 |
| r4.1: SC-1.L deleted the legacy record before the tick could audit its vote; SC-0.2 vs SC-1.L audit | OA-4, OD-2, OD-3 | G4, G7 |
| r4.1: `storage_uncertain` undefined for the sync coordinator and the executor; no not-installed seam; a re-mint has a new nonce | OD-1, OS-1 | G5, G2 |
| r4.1: retention precedence (24 h after delivery vs 7 d) | OR-6 | G1 |

### 6.2 Recurrence by seam

| Seam | Round 1 (r2) | Round 2 (r3.1) | Round 3 (r4.1) | Plan self-found | Stop rule |
|---|---|---|---|---|---|
| Executor evidence: index ↔ markers ↔ result file (X1/X2) | R1.5, R1.6 | R2.1 | R3.1 | r3.1 resume at k+1 | **fires** |
| Execution report: signer X ↔ executor outcome (S1.X/S2 ↔ X1/X2) | R1.7 | R2.5 | R3.3 | r3.1 #7, r4 mask, r4.1 Claim | **fires** |
| Vote: challenge ↔ vote ↔ audit ↔ deadline (S3/S4/S10/M2) | R1.3, R1.9 | R2.6, R2.2 (S1) | R3.2 | r3.1 #3 (four items), r4.1 SC-1.L and SC-0.2 | **fires** |
| Retention: record ↔ tombstone or stub ↔ retry horizon ↔ bounds | R1.4, R1.10 | R2.4, R2.7, R2.p1 | R3.3 | r3.1 #4 and #10, r4 caps and size, r4.1 precedence | **fires** |
| Identity and ownership across hops (S9, principal, ids) | R1.2 | R2.2 (reservation) | R3.4, R3.7 | r3.1 #2 (two items) | **fires** |
| Memory capability vs durable record | R1.2 (A12 index), R1.11 | R2.6 | R3.5, R3.6 | r4.1 legacy reduced entry | fires (cross-cutting) |
| Notification and card (S5/E3) | R1.8, R1.11 | R2.3 | — | — | two rounds |
| Commit ↔ effect semantics (SC-0) | — | R2.2 | R3.2 | r4.1 seam and nonce | two rounds |

---

## 7. The structural properties that generate the defects

### G1. Many writers per fact; precedence written pair by pair

- **Evidence:**
  - **Approval status (S1.A)** has 5 events (decide, expire, cancel, error, legacy deadline) written from about 10 sites in at least 5 execution contexts: the socket or HTTP handler (Submit grant row, lazy expiry in every operation, decision catch-up in Get/Wait/Claim), the Telegram callback (S3), the notifier actor (`error`), the tick or worker, startup, the admin command and snapshot items, and the legacy waiter (M2).
  - **Execution report state (S1.X)** has 8 writers: progress and final reports, `expired_unclaimed` (lazy, tick, and the M=`expired` commit), `not_executable` (the M=`error` commit), `unreported` (lazy, tick, startup), a stub report, stub close, and `client_detail`.
  - **Executor "job ended" (X1/X2)** has about 12 paths: the runner's `AfterStep(final)`, the check-failure path, recovery (a)–(d), claim-answer adoption (6 cases), approval adoption, `approval_lost`, `report_auth_lost`, and uncertain-commit re-runs.
  - **Card and challenge state (S4/S5)** has 7 writers.
- **Mechanism:** correctness needs a stated precedence for every pair of writers that can race, or follow each other across a crash. The plan writes each precedence in the erratum that introduced the second writer. Each review then finds a pair nobody wrote down:

  | Writer pair | Finding |
  |---|---|
  | expiry × prepared vote | R1.3 |
  | cancel × prepared vote | R1.3 |
  | legacy deadline × prepared vote | R2.6 |
  | signer-derived × client negative report | R2.5 |
  | assist completion × burst | R2.3 |
  | prune × outstanding claim | R1.4, R2.4 |
  | recovery × abort status | R2.1 |
  | lazy `expired_unclaimed` × Claim answer | r4.1 |
  | stub close × final report | R3.3 |
  | `claimed` recovery × check-failure final file | R3.1 |

- **Why patching grows it:** most fixes add a writer: worker audit completion, decision catch-up, signer-derived states, stub close, the actor. With n writers there are about n²/2 pairs.

### G2. One outcome, several copies, each with its own lifecycle

- **Evidence:**
  - **The execution outcome** is held in 7 places, each with a different writer, write order and retention:
    1. X2, the result file (24 h–7 d);
    2. the X1 index class and digest;
    3. S1.X, client-reported, via the reporter;
    4. the S2 stub or tombstone (to the horizon, then 7 d or 30 d);
    5. X3, the job tombstone (30 d);
    6. the MCP output and live log;
    7. the signer-derived inference (`expired_unclaimed`, `unreported`), a competing value computed from the clock without the evidence.
  - **Signatures** are held in S1, X1, M3, M4, and (until R2.p2) error strings.
  - **The approval decision** is held in S1.A, the S3 counted votes, S10, S7 for v1, X1's adopted state, the S2 summary, and the card text.
  - **The job class** was computed in three places until `AggregateJobClass` (R1.5).
- **Mechanism:** every pair of copies is an obligation: OX-1, OX-3, OR-3, OR-4, OR-6, OS-3, OI-3 (a stub has its own answer table). Findings land on those pairs. Retention is per copy, so copies age out of step: R1.4, R2.4, F-6.

### G3. Identifiers minted at different hops; idempotency defined per hop

- **Evidence (§2):**
  - `request_id` is minted by the executor, not by the MCP caller that may retry;
  - `plan_hash` is minted by whichever signer freezes;
  - the principal comes from three authorities (kernel uid, bearer, proxy entry);
  - challenge validity depends on a Telegram-minted `message_id` or a hosted session;
  - the grant id and expiry are minted at a memory install, not with the durable approval;
  - the report `seq` is minted by an unpersisted reporter.
- **Mechanism:** each hop that mints an identity needs its own lost-reply reconciliation, ownership check and retention horizon. The plan gives the requester→signer hop a full contract (E27, E73, E74). Every other hop was found later: the proxy (R1.2), the session (R1.9), the Telegram `message_id` (R2.3), the grant (R3.5), MCP→executor (R3.7), and the report `seq` (F-1).

### G4. Memory-only capabilities shadow durable decisions

- **Evidence:**
  - M1 grants: the durable approval vs the memory capability, with the id and expiry minted at install;
  - M2 legacy records: a memory record whose vote is audit-first and durable in the audit log;
  - M9 registry cache: last-known on failure, vs the operator's file;
  - the A12 memory proxy index vs hosted records;
  - M3 sync tokens vs a 24 h durable approval;
  - M7 undone-effect facts vs the reloaded store;
  - M15 direct-path pending state vs lifecycle records.
- **Mechanism:** a durable record says "approved", "owned" or "trusted", while the power to act sits in memory with its own creation time, id and expiry. A restart, a revocation, a cache failure or a poisoned store breaks the correspondence, and nothing states which side wins.
- **Findings:** R1.2, R1.11, R2.2, R2.6, R3.5, R3.6; plus F-4.

### G5. Two-phase protocols leave many durable intermediate states, each needing its own driver

- **Evidence:** about 19 intermediate durable states:
  - prepared vote; audited but undecided vote;
  - stale `minting` claim; assist `preparing`;
  - notification `not_started`, `sending` and `uncertain`;
  - a challenge minted but inactive;
  - a confirmed snapshot with items left;
  - a `reserved` proxy entry;
  - executor jobs in `submitted` and in `claimed` (with or without journaled signatures);
  - an `executing{k}` marker; a non-final result file; a final file before the terminal index;
  - a terminal job with report `pending`;
  - an open stub; an `awaiting_report` record;
  - a poisoned store.
- **Mechanism:** every protocol that crosses a store boundary or an external effect (the audit sink, Telegram, SSH, hosted HTTP) leaves a durable "started, not finished" state. It needs exactly one named driver, and that driver's inputs must be persisted. SC-6 lists drivers per process, but recovery is written as one handler per index state, not as one reconciliation over all the evidence. So a state reached by an unusual path is missed: R3.1's `claimed` plus a final file reached through the check-failure path.
- **Findings:** R1.2, R1.3, R1.6, R1.8, R1.s1, R2.2, R3.1; plus the plan's snapshot crash rule.

### G6. Reads cause writes; every operation carries its own ordered answer table

- **Evidence:**
  - SC-0.4 runs a 5-step lazy commit before every operation (PLAN:919);
  - decision catch-up in Get, Wait and Claim can trigger a mint;
  - Claim has 7 ordered answers (PLAN:419-426);
  - Report has a 4-step precondition, a 10-row matrix and 3 derived rows (PLAN:985-1012);
  - Submit has an ordered guard list (PLAN:937);
  - the hosted vote has an 8-step order (PLAN:195-207).
- **Mechanism:** an operation's answer depends on state the same operation just changed, and on the order of its own checks. Each table must be correct against the post-lazy state, and must put the owner check first. These orderings drift apart independently.
- **Findings:** R1.7, R2.5, R3.3 and R3.4; r3.1's submit-window order; r4.1's unreachable Claim answer; and F-2 (Claim's tombstone-first list, lazy work before the owner check).

### G7. One record shape, three semantic regimes; global rules with exceptions

- **Evidence:**

  | Concern | v2 record | Local legacy v1 (M2) | Hosted v1 row (S7) |
  |---|---|---|---|
  | Prepared vote at the deadline | the vote wins | the deadline wins; the vote is audited as uncounted | audit-only, then CAS; the vote is not counted |
  | Audit timing | audit-first (SC-0.2), prepare-first for votes | vote audit-first; response audit after, fail-open | frozen engine: prepare, audit, mark |
  | Signing | CAS, then mint at `decided_at` | sign at response time, `signAll(now)` | mint at `time.Now()`, then CAS |
  | Challenge and vote commit | one commit | one commit | two transactions (accepted gap) |
  | Persistence | journal or SQLite | memory only | SQLite, never pruned |

  Rule conflicts: SC-0.2 vs SC-2.V (R3.2); "a terminal never changes" vs `client_detail` on signer-derived states (R2.5); "uncertain means refused" vs securestate (R2.2). Parallel paths: the E64 direct path (R1.11); the v2 intake built beside v1's byte guards without porting them (R1.1).
- **Mechanism:** frozen v1 is wrapped inside v2 machinery, so one record type carries several precedence and audit rules. Global rules then need per-regime exceptions, and each exception is a place where two rules disagree.
- **Findings:** R1.1, R1.11, R2.6, R3.2.

### How the generators compound

Each round's fix added state:
- **r3:** tombstones, the submit window, proxy reservations, prepared-vote recovery, `attempt_id` and markers, signer-derived X states.
- **r4:** report stubs, `awaiting_report`, `unreported`, the notifier actor, minted/inactive challenges, poison-and-reopen with undone-effect facts, job-tombstone causes, final-file-on-abort.
- **r4.1:** legacy reduced entries, `storage_uncertain` retries, a second test seam.

Every addition is a new writer (G1), a new copy (G2) or a new intermediate state (G5), and each brings obligations that §1.5's per-record tables do not list. That is why the finding count fell slowly (11 → 8 → 7) and why the round-3 findings sit on the same five seams as rounds 1 and 2.

---

## 8. What a redesign must make structural (properties, not mechanisms)

Each property removes one generator. It does so by construction, not by adding another row.

1. **One writer per fact (G1, G6).** One serialized owner per record applies every event, including clock events: expiry, window end, horizon. Precedence then becomes an event order, not a table of pairs. A read never mutates.
2. **One authoritative copy per outcome (G2).** Decide which process owns the truth of the execution outcome, the approval decision and the signatures. Every other copy is a derived, disposable view with no independent retention or recovery.
3. **Each identity minted once, at the outermost hop that can retry (G3).** It is carried inward unchanged, and every hop reconciles on that same identity. This includes the MCP caller, the grant id and the report sequence.
4. **No memory-only capability (G4)** unless it is a pure projection of a durable record and is rebuilt or voided from that record on restart and on revocation. Caches fail closed.
5. **Few intermediate durable states (G5).** Each that remains has one named driver whose inputs are persisted. Recovery is one reconciliation function over all the evidence, not one handler per state.
6. **The owner scope wraps every operation (G6),** before any lookup, lazy work or answer table.
7. **Frozen v1 as a separate, small record type (G7),** not a regime inside the v2 record. Global rules with no exceptions.

Acceptance test for a redesign: walk §5.1. Each of the 41 obligations must be either impossible to violate by construction, or kept as one explicit, tested row. The count of explicit rows is the redesign's surface. r4.1 leaves all 41 as rows, and 14 of them open.

---

## 9. What held across all three rounds

The reviews confirmed these against the code: the `/v2` routing correction (E3, all three); the migration-ledger bump and migration-fixture changes (E53, all three); the named frozen-response fixture adjustments (reviews 1 and 2); the reserved-verb checks after E71 (reviews 2 and 3); the role-fixture change (review 2); and the A7→A8 ordering (review 3). The peer-credential boundary (E17) drew no finding in any round. No review found a fault in the gate-closure, no-SQLite or frozen-wire constraints. The recurring defects are confined to the durable lifecycle state described above.
