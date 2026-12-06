# WI2 gap rulings: all 43 sweep items (2026-10-22, revision 4; owner answers 2026-11-01; Q3 port folded 2026-12-06; wind-up fold 2026-12-06)

## Revision 7 changelog (2026-12-06: the wind-up fold)
- The lane rulings and owner decisions of the 2026-12-06 build, after the Q3 fold, are recorded in
  "Rulings 2026-12-06 — wind-up fold" at the end of this file, grouped by lane: A13b, A13c, D1a,
  D1b, ADM, ADM-L, the C2 fault cutpoints, C2 body files, x/crypto, flaky tests and the Q3 fold.
- Nothing above is rewritten. Ruling 29 carries its own amendment line of the same date.
- Three designs became plans: [c2-body-files.md](c2-body-files.md),
  [hosted-totp-lockout.md](hosted-totp-lockout.md) and
  [executor-fault-hooks.md](executor-fault-hooks.md).

## Revision 6 changelog (2026-12-06: the Q3 port design folded)
- The Q3 port design's §5 edits are applied in place: items 17, 18 and 34 are replaced by their
  ORCH rulings, item 20's last sentence narrows to network, the DAG fold gains the A13c edges and
  the jobplan writer order, and "Startable now" names A13c and C2f-C2i.
- Its orchestrator rulings O1-O17 (design §6.1) are recorded as Q3-O1 to Q3-O17 in "Rulings
  2026-12-06" at the end of this file. The prefix keeps them apart from the #22 Phase 5 owner
  questions O1-O5.
- The design's §8 (verify r3 fold) is binding and is applied wherever it touches the folded text:
  O14's scope, O16's remedy text, the jobplan writer order (disjoint hunks of one file) and the
  journey edits.
- The spec texts (E10, E28, E29, the new E29a, E38, E74, §1.3 item 40, A13a's `StepOutcome`,
  C-52, C-64, C-68 to C-70) are in the spec; the lane cut is in `wave3-lanes.md`.

## Revision 5 changelog (2026-11-01: the owner answered Q3 and Q4)
- **Q3 answered NO:** all six tools move to the v2 path in v0.2. Items 17, 18 and 34 are in scope
  and become ORCH rulings under the Q3 port design
  ([q3-tool-port-design.md](q3-tool-port-design.md); spec E29a). Item 34's refusal branch is dead:
  the executor runs every kind it admits (C2f-C2i). A new lane, A13c, owns the shared jobplan code.
  Item 20 narrows to network. `async` stays on `run`/`run_batch` (K9 unchanged, ruling O12).
- **Q4 answered YES as recommended:** Telegram `/deny_all` and `/cancel` are v2-only; hosted keeps
  per-request admin cancel for v1 and v2 rows with durable v1 cancel evidence; hosted deny-all moves
  to v0.3. Items 27, 28 and 32 take their recommended cuts; items 26, 30 and 31 are built as
  recommended.
- The answers are recorded under each question and in "Rulings 2026-11-01" at the end of this file.
  Earlier changelogs are history and are not edited.

## Revision 4 changelog (third verify: 5 points, all checked against code and accepted)
- **#34:** the interim refusal is gone. C2 builds the command-job paths in isolation. Production
  admission is unchanged and stays gated on Q3. Existing admission tests
  (`src/executor/submit_linux_test.go:245`) are untouched.
- **Q4 premise corrected:** hosted grant and transfer requests fail before any HTTP call and
  create no rows (`pkg/signerkit/hosted.go:369-381`). Only accepted v1 **sign** requests make
  24 h hosted rows (`sqlite.go:280-283`). The recommendation is unchanged, because those rows
  still need cancel.
- **#31:** `null` evidence (an expiry with no votes marshals a nil slice,
  `sqlitestore/legacy.go:81`) is accepted as an empty legacy vote list.
- **Q5:** r3's page could exceed its own bound: executor-only jobs aren't capped by live slots,
  because refused Submits leave final jobs (`approvalplan/jobnext.go:152`,
  `executor/submit_linux.go:153`). **The recommendation is now a cut:** list only signer records,
  in pages of 100 with the signer's cursor; executor-only jobs are reached by ID. The
  alternative is one combined, phase-tagged cursor. Its "one bounded call" claim is withdrawn.


## Revision 3 changelog (second X-High verify: 7 narrow points, all accepted after checking)
- **#4:** a refusal audit line sets `AuditEvent.TS`. `AuditLog.Write` marshals the event as
  given (`pkg/signerkit/audit.go:118-121`), so an unset TS would be written as zero.
- **#16:** A1a-auth and its edges no longer depend on which way Q3 goes. Both Q3 options keep
  `auth_mode`.
- **Q4 changed:** hosted v1 rows default to 24 h expiry (`sqlitestore/sqlite.go:280-283`), and
  accepted v1 sign requests create them (r4 correction: grant and transfer fail before HTTP). Cutting hosted v1 cancel would
  leave day-long requests with no admin cancel. **The recommendation now keeps hosted
  per-request cancel for v1 and v2** (v1 with durable cancel evidence) and cuts only hosted
  deny-all. That loss is stated plainly.
- **#34:** names the C2 commits that are independent of Q3, and gates the rest.
- **Q5 changed:** "settled in the last 24 h" can't be implemented: neither Summary nor Job
  carries a settle time (`approvalplan/viewtypes.go:163-187`, `executorwire/response.go:9-21`).
  Live caps also don't bound settled records (65,536 local and 200,000 hosted, `bounds.go:79-89`).
  **The recommendation is now a bounded page (100) with a continuation cursor over the signer's
  existing List**. That needs no new wire fields: both sides already page, `approvalwire/local.go:30-35`
  and `executorwire/wire.go:71-72`. Executor execution facts win when present, and signer state
  is the fallback. r2's unconditional "no new wire fields" claim is removed.

## Revision 2 changelog
- I re-checked every point of the X-High verification (`WI2-GAP-RULINGS-VERIFY.md`) against the
  code. I accept all of them except 3, which I rebut in part: #4 (no new audit field is needed), #6 (the
  custody and daemon writers are not reachable from signer-server, so the seam shrinks) and #12
  (one constructor covers both paths).
- 16 items are now OWNER (7, 8, 10, 16, 17, 18, 25, 27, 28, 30, 31, 32, 34, 37, 38, 43); #4 stays ORCH
  because it no longer adds any persisted field.
  They are grouped into **5 one-tap questions**. Three of the questions recommend cutting scope to
  v0.3 where that makes v0.2 smaller and safer: transfer, revoke and update stay on today's path;
  v1 requests leave deny-all and cancel; and the async surface is minimal.
- I fixed the ORCH rulings the verification found broken: 1, 3/5, 6, 11, 12, 15, 22, 26, 29, 35,
  36, 41. #35 now follows the spec (`sending` at the bound) and no longer needs the owner.
- I redid "startable now": each lane names the question it waits on.

Abbreviations: **S** `docs/plans/v0.2/approval-lifecycle-spec.md`, **W**
`docs/plans/v0.2/wave3-lanes.md`, **A** `a10-audit-model.md`, **J** `journey-e2e-plan.md`,
**P** `phase-a-plan.md`, **BP** `docs/BUILD-PLAN.md`. Code paths are relative to the
integration worktree at `2b54fd4`. Quoted blocks are ready to append to `wave3-lanes.md` (no
person names, personal paths or infrastructure). "Check" lines are working notes and are not for
committing.

**Result:** 27 ORCH, 16 OWNER (5 questions). The critical path's first owner gate is **Q1**
(A8 commit 6, the config section).

---

## Owner questions (5, in critical-path order)

**Q1 — Config file grammar (blocks A8 c6, then B1w; item 25).**
Durations in `[approvals]` are written Go-style (`"24h"`, `"168h"`). An empty, zero, negative
or out-of-range value refuses to start and names the key. `retention` (when settled records lose
their details) is limited to 1h..168h, so it can never outlast the fixed 7-day deletion.
`allowed_uids` is a list of whole numbers.
- **Recommended: yes.** One strict format. A typo stops the signer loudly instead of silently
  keeping data longer or shorter.
- Alternative: also accept day units (`"7d"`). Friendlier, but we would write and test our own
  parser.

**Q2 — Hosted signer refusals and lists (blocks A10 c6, then A11; items 7, 8, 10).**
(a) When the new approvals endpoint is over its rate limit, it answers "busy — retry", the
answer it already gives under database contention. The budget is its own bucket of 600/min,
like `/v1/poll`, and the agent-side coordinators retry with their usual backoff. (b) A vote
whose challenge is stale, from another login session, from before a restart, or forged is
refused and logged as one reason, "stale_challenge". The server can't tell these apart. (c) The
operator's pending list pages with an opaque cursor in a `v2_cursor` parameter, 50 per page; a
bad cursor gets a 400.
- **Recommended: yes to all three.** No new error code. Every bad vote is still refused; only
  the log reason is less specific, as v1 rows already are. The cursor stays opaque to the UI.
- Alternative: a new `rate_limited` error code, and a larger vote token that carries its own
  binding so "other session" can be logged separately.

**Q3 — Scope of the new approval path in v0.2 (blocks A13b, and C2's execution of
non-command kinds; A1a-auth needs any answer; items 16, 17, 18, 34).**
`run`, `run_batch` and `request_grant` move to the new path (sync, and async for run/run_batch).
**`transfer`, `revoke_server` and `update_gate` stay on today's v1 path, synchronous only**,
exactly as network reads already do. Their cards still get the new challenge and legacy label.
The executor refuses them. **Under either answer** the agent's result keeps showing *how* a
write was authorized (`auth_mode` = human or grant, approved records only, one new field on the
unshipped v2 wire). Answering either way approves that field.
- **Recommended: yes.** It cuts the two-leg transfer report, the "exit 0 but not confirmed"
  rules and executor admin/transfer support to v0.3. None of them is needed for the v0.2
  journey, and today's paths for them already work and are tested.
- Alternative: port all six tools to the new path now. That needs a new transfer
  success/failure table (including receipt checks) and new meanings for "failed" on admin tools.

> **Answered (owner decision, 2026-11-01): NO**, the alternative: "port all six tools to the new
> path now". `run`, `run_batch`, `request_grant`, `transfer`, `revoke_server` and `update_gate` all
> move to the v2 approval path in v0.2. See "Rulings 2026-11-01" (R-Q3) at the end of this file and
> [q3-tool-port-design.md](q3-tool-port-design.md).
> ORCH reading (Q3-O12): `async` stays on run/run_batch only (K9); the other four tools are sync on the
> v2 path. The executor executes every kind it admits.

**Q4 — Cancel and deny-all scope (blocks D1a, then D2; items 26-32).**
Background: an old-style v1 request on the **local** Telegram signer lives at most 5 minutes.
On the **hosted** signer, each accepted v1 **sign** request is a row that lives **24 hours** by
default. Hosted grant and transfer requests are refused before any network call and create no
row.
Proposal:
- Telegram `/deny_all` and `/cancel` cover new-path records only; local v1 requests expire within
  5 minutes and can be denied with one tap.
- The hosted signer keeps **per-request admin cancel for both v1 and v2 rows**. A v1 cancel's
  audit record survives a crash: it uses the expiry outbox, with a versioned evidence object
  naming the admin.
- **Hosted deny-all ("cancel everything pending") moves to v0.3.**
- The `/deny_all` confirmation is one button under the full list. It works only for you, in your
  private chat, within 5 minutes, and once. If the list is too long to show in full, deny-all
  refuses rather than truncating.
- **Recommended: yes.** Nothing that can live for a day loses its cancel button. What we give up
  is hosted one-click cancel-all: in an emergency, a hosted admin cancels row by row (each row
  also expires within 24 h). That avoids a whole snapshot API, and the v1 snapshot binding on
  Telegram.
- Alternative: build all of it as specified. Local v1 requests join snapshots and get a
  "canceled" result (answered to old clients as "denied"), and hosted deny-all gets its HTTP API.

> **Answered (owner decision, 2026-11-01): YES, as recommended.** See "Rulings 2026-11-01" (R-Q4)
> at the end of this file.

**Q5 — Async results surface for the agent (blocks C3, then D3; items 37, 38, 43).**
- **Cut to the simple form.** `list_pending_approvals` lists **signer records only**: one page
  of at most 100, in the signer's List order, with the signer's own `cursor` as the only
  continuation. Each record's execution facts come from the executor when it holds that job
  (joined by request ID), otherwise from the signer, tagged with their source. Approval status
  always comes from the signer.
- Jobs the signer never recorded aren't listed. These are a Submit still in flight, or one the
  signer refused. They are reached only through `await_approvals` with their ID. Such a job has
  no card and can't run until the signer records it. After an MCP restart, an agent that
  resubmits while the executor is still retrying could cause a second card. The docs say so.
- `status` shows only the agent's own queue counts; signer-wide health goes to the operator's
  logs.
- The MCP live log records an async result only in the MCP process that submitted it.
- **Recommended: yes.** One bound (100), one continuation, no new wire fields, no producer
  change.
- Alternative: one combined, phase-tagged cursor. It walks the signer's records first, then the
  executor's jobs that have no signer record. Every page holds at most 100 items across both
  phases. That needs a per-page signer lookup for the executor phase. Adding settle and creation
  times (wire fields) would allow a time filter, but the result still has to be paged: the
  stores hold up to 65,536 local and 200,000 hosted records.

---

## Items

### A8

**1. Early taps on lifecycle cards: ORCH (fixed in r2: edits covered).**
Check: `pkg/signerkit/lifecycle/legacy_prepare.go:173-184` (`live` is set after `Deliver`);
`notify.go:290-294` (`SendCard` before `CardDone`); `notify.go:177-180` (`EditCard` before its
confirmation is committed); S:692 (the new challenge is valid only once the edit is confirmed).
The carry-forward fix exists only on the direct path (`6851765` on `wi2/a8`).
> **Ruling 2026-10-22 — early taps on lifecycle cards (orchestrator).** A8 carries the
> early-callback fix onto three cases: a legacy request still delivering, a v2 card whose
> `CardDone` is not committed, and a v2 edit entry whose confirmation is not committed. The tap
> must already match the destination's user and chat; it is then held in a per-handle FIFO
> (4 per handle, 64 in total). The lifecycle signals readiness per handle (legacy live,
> `CardDone` committed, edit confirmed). Held taps then go through the normal
> `VoteLegacy`/`Vote` path in arrival order, before any later tap on that handle, with every E51
> check re-run on committed state. A tap that overflows the FIFO is answered "not ready — tap
> again" and changes nothing. A failed delivery, send or edit, retirement, recovery (a new
> generation), Close, or 10 s → each held tap is refused like a stale tap (one audit line). A held
> tap never makes a revision-0 Approve valid. **Lane:** A8. **OWNS exception:** readiness hooks
> in `pkg/signerkit/lifecycle/{legacy.go,legacy_prepare.go,notify.go}` and their tests.
> **Tests:** Approve and Deny before registration on the legacy path, the first-card path and
> the edit path; edit failure; retirement; recovery. The preparing-refusal tests stay unedited.

**2. Legacy terminal edit: ORCH (verify: fine).**
> **Ruling 2026-10-22 — legacy terminal edit (orchestrator).** The resolution that wins in
> `LegacyService` (approved, denied, deadline/disconnect → "expired") schedules exactly one
> `LegacyNotifier.EditStatus` call. It runs only for a request that reached `live`, outside the
> service mutex, on a goroutine in the service's join group, and Close cancels it. Its error is
> logged and ignored. **Lane:** A8. **OWNS exception:** `pkg/signerkit/lifecycle/legacy.go` and
> its tests.

**3. Record handle and status reasons: ORCH (fixed in r2: adapters named, serialized with #5).**
Check: as in r1. The verification is right that the interface change touches three test
adapters: `pkg/signerkit/daemon_approvals_test.go:342`, `lifecycle/close_test.go:437` and
`lifecycle/lifecycletest/notifier.go:49`.
> **Ruling 2026-10-22 — card display inputs (orchestrator).** `Notification` gains
> `RecordHandle` (memory only). `Notifier.EditStatus` takes a `StatusDisplay{State, Reason,
> Provenance}`, built by a new pure `approvalplan.DisplayStatus(rec, now, s)`. `DisplayState`
> stays unchanged and remains the dedup key. The renderer adds a `Record: <handle>` line to
> every v2 card (a legacy card shows its legacy handle), and the E49 edit renderer prints the
> reason. R1 is unchanged. **Lane:** A8. **OWNS exception:** the additive function in
> `src/approvalplan/notify.go`; `lifecycle/{deps,notify}.go`; the three test adapters named above
> (signature only); `src/approvalreview/telegram.go` with **named** golden updates. **Order:**
> this commit merges before A10 c8 is cut (see #5).

**4. Slash-command refusal audit: ORCH (rebutted in r2: no new field needed; r3: TS set).**
> **Superseded in part 2026-10-23** by the A8 command-gate security ruling in `wave3-lanes.md` (Rulings 2026-10-23 — A8): `wrong_user` and `not_private` refusals are silent and coalesced, authenticated refusals are rate-limited, and `replay` is set only for `redelivered`.
Check: the verification is right that no existing structure has command, sender or chat fields
(`src/approvalplan/audit.go:11-26`, `pkg/signerkit/audit.go:39-50`). r2 drops those fields, so
nothing new is persisted.
> **Ruling 2026-10-22 — E64 refusal audit and reply (orchestrator).** Each slash command the E64
> gate refuses writes one fail-open local AuditLog line in A6E's existing inert encoding: an
> `AuditEvent` with `status = approval-command_refused{<reason>}` and `approval = {transition:
> "command_refused{<reason>}", replay: true}`. `<reason>` is one of `wrong_user`, `not_private`,
> `forwarded`, `redelivered`, `unknown_command`, `ambiguous_id`. `ts` is set to the signer's
> wall-clock time at refusal (`AuditLog.Write` marshals the event as given). `request_id`,
> `commands` and `servers` are empty, and no command text, arguments, sender ID or chat ID is
> written. A reply is sent only when the linked chat ID
> equals `allowed_user_id`; otherwise nothing is sent. `/start` is unchanged. **Lane:** A8 (the
> gate).

### A10 commits 6-8

**5. `lifecycletest` against hosted: ORCH (fixed in r2: serialized with #3).**
> **Ruling 2026-10-22 — hosted conformance (orchestrator).** A10 c8 may refactor
> `pkg/signerkit/lifecycle/lifecycletest/**` (except `runtime.go`) so that the store-agnostic R1
> properties sit behind a small engine interface: replay and idempotence, clock facts, crash
> prefixes through an uncertain-commit wrapper, stop, and flush recovery. Every existing subtest
> name and every local `Run` behaviour stays. Local-only: `Grants`, `EditRetry`,
> `LiveFailureContrast`, notifier. New `pkg/signerkit/hosted/approvals_v2_conformance_test.go`
> runs the common set against `ApprovalV2Engine`, with a counting wrapper showing each mutation
> went through `BeginV2`. **Order:** A10 c8 is cut after A8's `EditStatus` interface commit (#3)
> merges. From then, no other lane writes `lifecycletest` until c8 merges.

**6. Hosted diagnostic writers: ORCH (fixed in r2: reachability corrected).**
Check: signer-server never calls the custody or v1 socket handlers. Custody events come only
from `Service.Lock/Unlock/RotateTo*` (`service.go:191-237`), and nothing under
`pkg/signerkit/hosted/` or `src/signer-server/` calls them (grep finds none). The `daemon.go`
stderr lines (`:745,779,1056,1085,1100,1340,1471`) sit in local socket handlers. Hosted signing
goes through `hosted_sign.go:56` and the sink (`:138`). So r1's `custody.go`/`daemon.go` edits
are dropped. The reachable writers are `main.go:257,264,884`, `http.Server.ErrorLog`
(`main.go:354`) and `approvals_v2_engine.go:106`.
> **Ruling 2026-10-22 — hosted diagnostics (orchestrator).** A10 c7 routes every writer on the
> signer-server path through the process transport (A item 1): the append-only sink at
> `main.go:257`, the logger at `:264`, `logf` at `:884`, `http.Server.ErrorLog`, the engine's
> `log.Default()` fallback and `log.SetOutput`. `custody.go`, `daemon.go` and `socket.go` don't
> change: signer-server never reaches them. The commit's fd-2 test proves this. If an embedder
> later calls custody methods on a hosted `Service`, that is a D3 note, not v0.2 code. **Lane:**
> A10 c7; no exception beyond its OWNS.

**7. Approvals limiter: OWNER → Q2(a).**
Check: the existing limits are 120/min for sign and 600/min for poll (`hosted/server.go:164-165`).
`src/mcp/sign/approval_client.go:28` "never retries" (r1's claim that clients retry was wrong;
the coordinators retry, E25). The spec pins `busy` to `SQLITE_BUSY` (S:456). If Q2(a) is yes: A10
c6 adds the bucket and the refusal, and the busy-detection text in S:456 gains "or the
approvals rate limit".

**8. Challenge refusal classes: OWNER → Q2(b).** If yes: as r1's ruling, with
`session_mismatch` not emitted for v2 and A11's other-session test expecting `stale_challenge`.

**9. Operator-role check: ORCH (verify: fine).**
> **Ruling 2026-10-22 — v2 operator role (orchestrator).** E7's HTTP step 4 stays for both
> planes. In addition, `ApprovalV2Engine.Vote` re-reads the voter's role inside its transaction
> and refuses a non-`operator` with `invalid_request` and no event. **Lane:** A10 c6.

### A11

**10. Global v2 pending pagination: OWNER → Q2(c).** If yes: as r1's ruling (A11 owns a new
`sqlitestore/approvals_v2_pending.go`; ordered by `created_at, client_id, sub_principal,
request_id`; opaque base64url cursor; D2 reuses it).

**11. v1 UI redaction: ORCH (fixed in r2: the sweep was right).**
The spec's unconditional byte requirement (S:1843) conflicts with redaction. This ruling grants
an acceptance exception; it does not reconcile the two.
> **Ruling 2026-10-22 — v1 human-UI redaction (orchestrator; named acceptance exception).**
> `/ui/pending` and the v1 detail view put the redacted command in both `commands[]` and
> `command_details[].cmd`; `sha256` stays the hash of the raw bytes. S:1843's "v1 bytes
> unchanged" is narrowed to rows whose commands the redactor leaves unchanged. A named golden pins
> a secret-bearing row. Machine `/v1/*` bytes are untouched. **Lane:** A11.

**12. Vote MAC key: ORCH (fixed in r2; partly rebutted).**
Check: `hosted.New` (`config.go:104`) builds through `NewServer` (`config.go:129`), and direct
embedders call `NewServer` (`server.go:114`) and then `AttachHuman` (`server.go:211`). So one
point covers both paths. With Go 1.25 (`go.mod:3`), `crypto/rand.Read` cannot return an error:
the runtime crashes instead. So there is no failure path and no zero key.
> **Ruling 2026-10-22 — vote key placement (orchestrator).** `NewServer` fills a 32-byte key
> from `crypto/rand`. It is never persisted, never lazy and never global. `AttachHuman` uses that
> key. **Tests:** two servers get different, non-zero keys; a challenge from one fails on the
> other; both `New` and `NewServer`+`AttachHuman` construction issue verifiable challenges.
> **Lane:** A11. **OWNS exception:** that hunk in `pkg/signerkit/hosted/server.go`.

**13. Duplicate POSTs: ORCH (verify: fine).** As r1: the core's precedence (`apply.go:497-509`)
decides; the A11 acceptance cases are amended as listed in r1.
> **Ruling 2026-10-22 — v2 vote replay precedence (orchestrator).** E7 step 3's v2 refusal is
> `vote_refused` or `vote_replay` as the frozen core classifies it. A11 tests: N=1 approve, then a
> same-operator POST → 409 and `vote_replay`; another operator → 409 and `vote_refused{resolved}`;
> N>1 pending, a stale challenge → `vote_refused{stale_challenge}`, a fresh one → `vote_replay`.

### A12

**14. Malformed IDs: ORCH (verify: fine).**
> **Ruling 2026-10-22 — malformed IDs (orchestrator).** Strict decoding stays. A malformed ID
> through the daemon gets local `invalid_request` with zero hosted requests. The grammar 404s are
> tested at A10's HTTP boundary (c6). The proxy test uses a valid ID answered with the hosted
> `not_found` envelope. S:1862 is amended to this.

**15. Hosted forwarder: ORCH (fixed in r2: grant handlers and the legacy switch).**
Check: `daemon.go:917-925` and `:992-995` call `caller.runtime.Current()` whenever a runtime is
attached; `daemon_approvals.go:607` keeps the direct path only when `PrepareLegacy == nil`.
Hosted holds no v2 grants (S:1866: "v2 reveal, grant and transfer fail closed" through the
proxy).
> **Ruling 2026-10-22 — hosted forwarder runtime (orchestrator).** `ApprovalRuntimeConfig` gains
> `Forwarder`. `NewApprovalRuntime` requires exactly one of {`Forwarder`} or {`Store`, `Legacy`,
> `NewEngine`}, and refuses `PrepareLegacy` in forwarder mode, so v1 stays on `d.Backend`. Peer
> and `AllowedUIDs` checks run as today. No engine, Reopen or recovery loop; `Run` returns when
> its context ends; Close joins in-flight calls; Status reports "hosted forwarder". `revoke_grant`
> and `list_grants` in forwarder mode act on the v1 map only, as with no runtime: hosted mode
> holds no v2 grants. **Lane:** A12. **OWNS exception:** a mode check in `daemon.go`'s
> `handleRevokeGrant`/`handleListGrants` (the two `caller.runtime != nil` branches).

### A13b

**16. Authorization provenance: OWNER → Q3 (either answer approves it).** One-commit lane **A1a-auth** adds
`Summary.auth_mode` (omitempty), set **only when the decision is `approved`**: `grant:<id>` when
`DecidedBy` carries the grant prefix, otherwise `human`. This matches `daemon.go:320`'s
`authMode`. A deny has an operator in `DecidedBy` (`apply.go:521`) and gets no `auth_mode`.
Named view and `approvalwire` golden updates, and a critique pass.

**17. Transfer two-leg report: ORCH (Q3 = NO).** One job step, two legs. Table T1-T16 (design
§1.2; spec E29a): every case where the RECV exec request was never sent is not executed (S:555's
rule), with no stored `exit_code`. Exit-0 RECV with a missing, malformed or wrong-ID receipt
(`transfer.go:184-194`) is `indeterminate`, never `failed` (`failed` = a known non-zero exit of
the write, S:562). E10, E28, S:1880 and C-64 gain the transfer carve-out. The code lives in the
new lane A13c (`src/mcp/jobplan`), which replaces the A13b exception.

**18. Admin postconditions: ORCH (Q3 = NO).** `AdminOutcome` (A13c), rows A1-A5 and U1a-U7
(design §1.3). A missing receipt, a malformed receipt, a confirmed hash different from the
approved one (`update_gate.go:219-231`), or a size different from the buffer streamed is
`indeterminate`, with no retry advice. Revoke with a receipt but a non-zero exit is `failed`,
"may have been revoked" (named change). Every non-zero admin exit has a fixed annotation; texts
after a possible write say so. Receipts are read from an uncapped 4 KiB evidence buffer.

**19. OQ1 fold: ORCH (verify: fine).**
> **Ruling 2026-10-22 — OQ1 in A13b (orchestrator).** Synchronous drafts carry
> `requested_validity_seconds = 300`. One named edit to `src/mcp/jobplan/draft.go` is allowed if
> `DraftOptions` must carry it. Acceptance follows J:79 (frozen expiry, terminal timeout, rejected
> late tap), plus a separate shortened-wait abandonment test.

### A13b-docs

**20. Network keeps v1 guidance: ORCH (verify: fine).**
> **Ruling 2026-10-22 — reason sweep scope (orchestrator).** "Reconcile by Get" applies to v2
> records only. The v1 "verdict undelivered — do not auto-retry" guidance stays for
> `run(network:true)` and reveal+network only; Q3 = NO keeps no other tool on v1.

**21. WI1 writers: ORCH (verify: fine).**
> **Ruling 2026-10-22 — cross-work-item writers (orchestrator).** P5.2 and P7.1 land on main. The
> orchestrator merges main into integration before cutting A13b-docs and before cutting C3. A WI1
> change to `src/mcp/server.go`, `src/mcp/tools/**`, `README.md`, `AGENTS.md` or
> `docs/design.md` that lands while A13b, A13b-docs or C3 is open is merged into that lane's
> branch by the orchestrator before the lane merges.

### B1w and the new lane B1f

**22. Performance gates: ORCH (fixed in r2: cap ownership).**
Check: `src/approvalplan/bounds.go:87` (`LocalRecordsTotal`);
`filestore_acceptance_linux_test.go:207` hard-codes 65 536/512.
> **Ruling 2026-10-22 — B1 performance gates (orchestrator).** Acceptance adds two non-race runs
> under `$LOCK`: `go test -count=1 -run '^TestFileStoreGrantStress$' ./pkg/signerkit/lifecycle/`
> and `go test -count=1 -run '^$' -bench '^BenchmarkFileStoreStartupMeasurement$' -benchtime=1x
> ./pkg/signerkit/lifecycle/`, with filesystem, CPU and disk recorded. If Startup exceeds 10 s,
> B1f lowers `LocalRecordsTotal` (S:2016 already authorizes it) and moves the benchmark's
> population check with it, as one named commit. **Lane:** B1f. **OWNS exception (conditional):**
> that constant in `src/approvalplan/bounds.go` and `filestore_acceptance_linux_test.go`.

**23. Process fault seams: ORCH (verify: fine).**
> **Ruling 2026-10-22 — test-only fault protocol (orchestrator).** New `internal/faultpoint`,
> compiled in only under build tag `sshgate_faults`; untagged it is no-ops. It is activated by
> `SSHGATE_TEST_FAULT=<cutpoint>`; a cutpoint exits with a fixed code or returns an injected error
> (`EBADF` for flock). Release proof: without the tag, `go tool nm` on the signer and executor
> binaries shows no `faultpoint` symbols, and the closure checks stay green. B1f owns the package
> and the file-store cutpoints. B1w adds `src/signer/cmd/sshgate-signer-telegram/process_faults_test.go`.
> B2 adds Renotify/send/edit cutpoints in `lifecycle/notify.go` (narrow exception). C2 adds the
> executor's (item 41).

**24. Typed fatal store errors: ORCH (verify: fine).**
> **Ruling 2026-10-22 — typed fatal store errors (orchestrator).** `AcquireFileStore` also
> fstats the held descriptor and refuses a wrong owner UID or mode. Every acquisition failure
> wraps `lifecycle.ErrStoreFatal`. B1w's `main.go` exits non-zero on `errors.Is(err,
> ErrStoreFatal)` before attach and `Listen`. Later failures stay recoverable (diagnosed
> `lifecycle_unavailable`, ownership kept, retry). Never classified by string. **Lanes:** B1f
> (store; `filestore_linux.go`, `filestore_other.go`), B1w (main.go).

**25. Config grammar: OWNER → Q1.** The spec already sets the `pending_validity` and
`report_horizon` ranges (S:1679). The new choices are the syntax, the zero/empty handling and the
`retention` range. Deletion stays fixed at 7 days.

### B2

**26. `/renotify` and admin resolution: ORCH (fixed in r2: composite resolver).**
Check: `lifecycle/projections.go:169-170` (v2 handle and request-ID indexes only); legacy
requests live in `LegacyService` (`legacy.go:55`).
> **Ruling 2026-10-22 — admin resolution (orchestrator).** New `pkg/signerkit/lifecycle/admin.go`:
> `Engine.ResolveAdmin(handleOrRequestID)` over the v2 indexes, and `Engine.Renotify(handle)`
> through `mutateLocked` (Clock first). `/renotify` is v2-only. The runtime composes the resolver
> for D1b's `/cancel`. If Q4 is answered yes, it is v2-only. If Q4 keeps v1 items, the resolver
> checks both owners: a match in both, or more than one match, → "ambiguous id — use the handle
> from /pending". While the v2 generation is unavailable, every resolution answers "signer
> recovering — try again", because ambiguity can't be ruled out. No machine admin kind. **Lane:**
> B2 (`admin.go`; the composition hunk in `daemon_approvals.go`, which B2 already writes).

### D1a / D1b

**27. Legacy snapshot binding: OWNER → Q4 (recommended: no v1 items).** *(Answered 2026-11-01: no
v1 items. Snapshots hold v2 records only. See R-Q4.)* If v1 is kept: items bind
the live request instance and its handle, compared and canceled under the same `LegacyService`
mutex; preparing requests are excluded.

**28. Local v1 cancel semantics: OWNER → Q4 (recommended: no v1 cancel).** *(Answered 2026-11-01:
no local v1 cancel. See R-Q4.)* If kept: canceled maps
to the frozen v1 `denied`, the audit reason is `canceled`, and tombstone taps get
`legacy_vote_refused{canceled}`.

**29. Snapshots across recovery: ORCH (fixed in r2: uncertain outcome).**
Check: a commit can land and still return uncertain (`filestore_linux.go:249-255`).
> **Ruling 2026-10-22 — snapshot ownership and per-item outcomes (orchestrator).** The snapshot
> manager (new `lifecycle/snapshots.go`) is held by the stable `ApprovalRuntime`. Publishing a
> new v2 generation invalidates every snapshot; confirming one then answers "snapshot expired —
> send the command again". A confirm applies each item as its own AdminCancel and reports one of
> three outcomes per item: `canceled` (commit confirmed); `not attempted` (with a reason:
> resolved, plan changed, signer recovering, busy); or **`outcome unknown — check /pending`**
> when the AdminCancel returned `storage_uncertain`. An attempted item is never reported "not
> canceled". **Tests:** landed and unlanded uncertain cuts on one item; replacement in the middle
> of a confirm. **Lane:** D1a. **OWNS exception:** a runtime field and the invalidate-on-publish
> hunk in `daemon_approvals.go`.
>
> Amended 2026-12-06 (orchestrator): neutral text, per §1.3 item 24; the old text sent a /cancel
> user to /deny_all.

**30. Selection and confirmation: OWNER → Q4 (the confirmation contract).** *(Answered 2026-11-01:
the contract in Q4 is approved; no v1 items, so no "—" hash column. See R-Q4.)* Fixed in r2: legacy
reservation has no live cap (`legacy.go:126-151`), so r1's "can't happen" was false. The
12-message overflow refusal stays real, and enumeration is bounded (stop at the render limit plus
one). If v1 items are kept, their hash column shows "—".

### D2

**31. Hosted v1 cancel evidence: OWNER → Q4 (r3: recommended to keep, durable).** *(Answered
2026-11-01: kept and durable; built in D2. See R-Q4.)* Under Q4
yes, D2 builds it to this design: `store.LegacyResolver.CancelLegacy` gains an `admin` parameter
(`store/store.go:329-332`; named change). Its transaction writes an outbox row with event key
`legacy-cancel:<sha256(request_id)>:<unix>`. The `evidence` becomes a versioned object
`{"v":1,"reason":"canceled","admin":…,"votes":[…]}`. A bare JSON array, or `null` (an expiry with
no votes marshals a nil slice), still decodes as v0 expiry evidence: `null` is an empty vote list
(today's format, `sqlitestore/legacy.go:80-84`). Anything else is recorded
as `evidence_malformed` and still flushed. The flusher (`approvals_v2_legacy.go:66-69`) takes
`Lifecycle` from the key namespace and sets `AuditCall.Operator` to the admin. No DDL change; the
frozen-wire checks are extended. **OWNS exception (D2):** `pkg/signerkit/store/store.go` (that
signature), `sqlitestore/legacy.go`, `hosted/approvals_v2_legacy.go`. Critique pass before code.

**32. Hosted deny-all API: OWNER → Q4 (recommended: moves to v0.3).** *(Answered 2026-11-01: moves
to v0.3. See R-Q4.)* If kept: the r1 HTTP
schema plus a named `sqlitestore` operation for the cross-plane read (the connection is private,
`sqlite.go:84`), with the specified per-item admin and busy checks preserved.

### C2

**33. Contention test: ORCH (verify: fine).**
> **Ruling 2026-10-22 — C2 contention test (orchestrator).** Run 100 concurrent submitters at
> unchanged production limits and report admitted-job latency and refusals separately, early in
> C2. If the latency gate fails, C2 stops and a separate durable-format design goes to the owner.
> No implicit schema change.

**34. Executor intake scope: ORCH (Q3 = NO).** Admission (`src/executor/draft_linux.go:17-53`)
refuses no tool. It adds one bound: a staged update binary over 64 MiB is `invalid_request`.
Already done (C2a-C2d) as before. New: C2f (`executable` covers `signed_admin` and transfer),
C2g (admin dispatch, the update re-read check, no registry writes, the two-slot large-buffer
bound), C2h (transfer via A13c's `TransferRunner`; after C2e), C2i (production wiring,
`exec_submit` and `exec_get` goldens for the admin and transfer tools). `submit_linux_test.go:245`
stays; `TestCommandJobsIgnoreAdminAndTransfer` is deleted.
*(Fold note 2026-12-06: "C2e" here is the executor fault-hook commit of ruling 41, which is not
built yet. The merged "C2 commit e" on integration is the hosted-proxy busy case.)*

**35. Submit wait bound: ORCH (fixed in r2: follows the spec).**
Check: S:2082 (at the bound, answer `sending` explicitly) and S:2116 (test: `sending` after 65 s
when the notifier stalls). r1's "omit `notification_status`" was wrong.
> **Ruling 2026-10-22 — exec_submit response bound (orchestrator).** The 65 s starts when the
> executor's local job commit returns, and covers the signer Submit, its retries and
> reconciliation. The answer is the job's committed view. `notification_status` is the observed
> value once the signer record exists, `sending` at the bound when the notifier has not left
> `not_started`/`sending`, and omitted only when no signer record was ever observed. C3's 75 s
> deadline is unchanged. **Tests:** slow Submit, persistent `busy`, lost response, notifier
> stall. C2 commits the response golden before C3 is cut.

**36. Remediation after restart: ORCH (fixed in r2: read-jail only).**
Check: exits 65 and 77 share an annotation but differ in class and retry advice
(`jobplan/outcome.go:86-98`), so a general mapper lacks inputs.
> **Ruling 2026-10-22 — read-jail remediation projection (orchestrator).** jobplan exports its
> three read-jail annotation texts as constants and a pure `ReadJailRemediation(annotation)
> (message string, ok bool)`. The class is `read_jail_unavailable`, with no retry advice. A drift
> test keeps it in step with `StepOutcome`. C3 matches `Results[i].Annotation` exactly; any other
> annotation gets no remediation and is never parsed. No wire change; `Hint` keeps its meaning.
> **Lanes:** C2 (narrow `src/mcp/jobplan` export), C3 (the consumer). **Test:** restart with
> tiny output caps.

### C3

**37. Live-log after collection elsewhere: OWNER → Q5.** The verification is right: `Entry`
has no `request_id` (`livelog.go:33-45`), logging can be off (`:83-85`), and the log rotates.
Under Q5 yes, only the submitting process logs; this needs no schema change.

**38. Joined tools' schema: OWNER → Q5 (r3: made implementable).** There is no time filter: no
settle time is exposed (`viewtypes.go:163-187`, `executorwire/response.go:9-21`). Paging uses
the existing cursors (`approvalwire/local.go:30-35`, `executorwire/wire.go:71-72`). Page = one
signer List page (≤100) in the signer's order. The executor join walks `exec_list`, which the executor's job-file cap bounds
(`ExecutorJobFiles = 10000`, `bounds.go:92`). **r4:** under Q5 yes, the page holds signer
records only (≤100) and the tool's `cursor` is the signer's cursor, passed through opaquely.
Executor-only jobs are not listed. Precedence:
- approval fields come from the signer;
- execution fields come from the executor's `Job` when the executor holds the job
  (`JobState`, steps, class, executed ordinals; `jobview.go:45`);
- otherwise they come from the signer's `ExecutionStatus` (`view.go:62`);
- each field carries a `source` tag.
A signer `executing` or `unreported` never hides an executor `final`. C3 freezes the structs and
goldens with a critique pass before its commit 2.

**39. async + network: ORCH (verify: fine).**
> **Ruling 2026-10-22 — async and network (orchestrator).** OQ2's async+reveal refusal is checked
> first. Otherwise reads ignore `async`, and a network read keeps P4.4's synchronous route. The
> network flag is never dropped while building an executor job. Tested with OQ2.

### C5

**40. C5 contract: ORCH (verify: fine).**
> **Ruling 2026-10-22 — C5 contract (orchestrator).** C5 is cut after the journey branch reaches
> main and integration. It also owns J5's files (`tests/journey/async_test.go` and the durable
> restart cases). Acceptance splits into C5a (async and restart, after C2, C3 and C4) and C5b
> (final card display, merge-only after D1a). The async-reveal success scenarios become OQ2
> refusal tests. The orchestrator reconciles the J4/C4 Makefile and docs at the journey merge.

**41. Executor crash hooks: ORCH (fixed in r2: build gate).**
> **Ruling 2026-10-22 — executor fault hooks (orchestrator).** C2 owns the executor cutpoints on
> `internal/faultpoint` and the executor's release-absence proof; C5 only uses them. B1f is
> merged into C2's branch **before** C2 builds the hook commit, so that commit passes on its own.

### A0b

**42. Gate byte proof: ORCH (verify: fine).**
> **Ruling 2026-10-22 — A0b proof (orchestrator).** BP's proof is authoritative: same sorted
> closure, identical unstripped `.text`, same symbol names, sizes and kinds. P's stripped-hash
> recipe is superseded. The exact commands go into A0b's contract when it is cut (after all of
> WI1), with a re-check then that only `src/redact` changes inside the closure.

### D3

**43. Metrics visibility: OWNER → Q5.**

### Ownership and DAG fold

> **Ruling 2026-10-22 — DAG and ownership fold (orchestrator).** The serial orders A10 → A11 →
> D2, A8 → A12 → B1w and A13b-docs → C3 stand. New edges: A8's `EditStatus` interface commit →
> A10 c8 (cut); B1f → B1w; B1f → C2's hook commit (build, not just merge); journey-on-main → C5;
> D1a → C5b (merge-only); P5.2 and P7.1 writer-serial with A13b, A13b-docs and C3; A1a-auth →
> A13b and C3 (under either Q3 answer). **C2's early start:** cut after C1 and A6; A12 → C2 becomes
> merge-only for its last commit (the hosted-proxy harness). Shared protocol is frozen before its
> consumer is cut: C2's `exec_submit` golden before C3's cut; C3's tool schema before C3 c2.
> Already-adopted prerequisites are written into §2: A1a-oq1 → A7 and A10, the recovery
> ownership ruling, and PhaseB-close → D1a (merge-only).
>
> *(Q3 port, folded 2026-12-06.)* "(under either Q3 answer)" stays true. Added edges: A13c →
> A13b c5/c6; A13c → C2f-C2i (merged into `wi2/c2` first); the executor fault-hook commit
> (ruling 41; the design's C2e) → C2h. jobplan writer order: C2's ruling-36 hunk, A13b's
> ruling-19 `draft.go` hunk, A13c (its own new files, `capture.go`, `runner.go`, and in
> `outcome.go` a hunk disjoint from C2's ruling-36 hunk in the same file).

---

## Startable now (A8 c1 and A10 c5 merging)

- **A8 c2-c5:** go now (rulings 1-4). **c6** (`main.go`, `[approvals]`) waits for **Q1**.
- **A10 c7 and c8:** go now; c8 is cut after A8's `EditStatus` interface commit (#3) merges.
  **c6** goes now except the limiter-refusal hunk, which waits for **Q2(a)**.
- **B1f** (items 22-24): go now.
- **C2e** (hooks; B1f merged) and the proxy-harness commit (A12 merged): go now. **C2f-C2i**: after
  A13c merges into `wi2/c2`; C2h also after C2e. *(Fold note 2026-12-06: C2a-C2d and the
  proxy-harness commit are merged as "C2 commits a-e"; the hook commit, the design's C2e, is
  the one still to build.)*
- **A13c**: go now (cut from `756298d`). *(Fold note 2026-12-06: cut from the integration tip
  after this fold, BUILD-PLAN step 2; see the A13c contract in `wave3-lanes.md`.)*
- **Orchestrator:** fold the ORCH rulings and the acceptance corrections (13, 14, 19, 20, 40,
  42), and merge the reviewed journey branch to main ahead of C5.
- A1a-auth: merged (`756298d`).
- **Not yet:**
  - A11: waits for all of A10 and Q2.
  - A12.
  - A13b: c1-c4 go now; c5-c6 after A13c.
  - A13b-docs: waits for P3's docs on main.
  - B1w: waits for A12, B1f and Q1.
  - B2.
  - D1a, D1b and D2: wait for Q4. *(2026-11-01: Q4 answered; D2 is merged.)*
  - C3: waits for A13b-docs, Q5 and C2i's goldens.
  - C5, A0b.
  - D3: waits for Q5.

---

## Rulings 2026-11-01 — owner answers to Q3 and Q4

**R-Q3 — owner decision (2026-11-01): Q3 = NO.** All six MCP tools (`run`, `run_batch`,
`request_grant`, `transfer`, `revoke_server`, `update_gate`) move to the v2 approval path in v0.2;
nothing is deferred to v0.3.
- Items 17 (transfer two-leg report, including missing, malformed and wrong-ID receipts, with the
  E28/E29 amendments), 18 (exit-zero postconditions: missing or malformed receipt, hash mismatch,
  with the E29 amendment) and 34 (the executor runs every kind it admits) are in scope.
- The design is [q3-tool-port-design.md](q3-tool-port-design.md) (design GO, not built). Its
  orchestrator rulings O1-O17 (§6.1) and its verify-r3 fold (§8) are binding for the lanes it
  names: A13c (new, first), A13b c1-c7, C2f-C2i, C3 and A13b-docs.
- **O12:** `async` stays on `run` and `run_batch` only (K9 unchanged). The other four tools run
  synchronously on the v2 path. Reversible: adding the flag later is a K9 amendment plus a C3
  schema change, with no executor work.
- **Fold step:** the spec texts in the design's §1.5 (E10, E28, E29, the new E29a, E38, E74,
  §1.3 item 40, S:1880, C-64, and ledger entries C-68 to C-70) and the rulings and lane-plan edits
  in its §5 are folded into the spec, this file and `wave3-lanes.md` on the integration branch
  before A13c is cut. *(Done 2026-12-06: see "Rulings 2026-12-06" below.)*

**R-O14 — exit code of a lowered row (orchestrator, 2026-11-01; Q3 port).** When `AdminOutcome` or
`TransferStepOutcome` lowers a step's status to `indeterminate`, the step stores **no**
`exit_code`; its fixed annotation says the gate exited 0 without a valid receipt.
- Scope: admin (`revoke_server`, `update_gate`) and transfer steps only. It never applies to
  `RunStep`'s `unsigned_read` jail-refusal row, which keeps its exit 77.
- Basis: the executor store admits `indeterminate` only with no exit code
  (`src/executor/store_linux.go:309-318` on `wi2/c2`) and stays unchanged, so a lowered row commits
  and reloads; `indeterminate` means the completion is not trusted, so no exit is reported for it.

**R-Q4 — owner decision (2026-11-01): Q4 = YES, as recommended.**
- Telegram `/deny_all` and `/cancel` cover v2 records only. Local v1 requests expire within 5
  minutes and can be denied with one tap. No v1 snapshot items (item 27) and no local v1 cancel
  (item 28). B2's composite resolver (item 26) resolves v2 only.
- The hosted signer keeps **per-request admin cancel for both v1 and v2 rows**. A v1 cancel's audit
  record is durable: it goes through the expiry outbox with versioned evidence naming the admin
  (item 31). Built in D2.
- **Hosted deny-all moves to v0.3** (item 32). `docs/BUILD-PLAN.md` no longer lists it for v0.2,
  and the D2 row in `wave3-lanes.md` §3 ("deny-all snapshot/confirm") is read with this ruling: D2
  shipped without it.
- The `/deny_all` confirmation is one button under the full list. It works only for the owner, only
  in a private chat, for 5 minutes, and once. If the list cannot be shown in full, deny-all refuses
  rather than truncating (item 30). Built in D1a and D1b.

---

## Rulings 2026-12-06 — Q3 port fold (orchestrator)

The Q3 port design ([q3-tool-port-design.md](q3-tool-port-design.md), revision 3, verify r3 GO) is
folded: its §1.5 spec texts into the spec (new E29a), its §5 edits into this file and
`wave3-lanes.md`, and its §4 lane cut into `wave3-lanes.md`. Its orchestrator rulings O1-O17
(§6.1) are recorded here as **Q3-O1 to Q3-O17**; the prefix keeps them apart from the #22 Phase 5
owner questions O1-O5. Its §8 (verify r3 fold) is binding and overrides its earlier sections; its
corrections are applied below. No item needs the owner (design §6.2): every ruling stays inside the
existing status vocabulary, adds no wire field, changes no K-ruling, and can be reversed before
release. Cites: S is the spec and R this file, both at `756298d` (before the fold moved their
lines); "design" is `q3-tool-port-design.md`; code paths are at `756298d`, and `c2:` paths are on
`wi2/c2` @ `b73d629`.

- **Q3-O1 — a transfer step whose RECV was never sent is not executed.** Every transfer outcome in
  which the RECV exec request was never sent is not executed (T4-T10, including a known SEND
  refusal → `failed_not_started`), and E10, E28, S:1880 and C-64 say so.
  - Basis: S:555 already counts SEND-ran/RECV-refused as nothing transferred; SEND only reads
    (`xfer.go:100`); otherwise the agent would hear "may have run" about a provably absent write.
    Reversible before release.
- **Q3-O2 — exit 0 without a confirmed receipt.** It is `indeterminate` with
  `execution_indeterminate`; no new verdict class.
  - Basis: E29: `failed` = a known non-zero exit (S:562); `indeterminate` is in the executed set
    (S:570), so it is never reported as not run; this reuses an E11 class (S:343).
- **Q3-O3 — strict receipt grammars.** Strict anchored receipt grammars (design §1.4), plus the
  update size check against the streamed buffer.
  - Basis: v1's any-field scans (`update_gate.go:317-342`, `transfer.go:244-266`) let a stray token
    decide success. The grammars accept every gate format since `7084696` (A13c c1 test).
- **Q3-O4 — two large buffers at most.** At most two large in-memory buffers (transfer envelope or
  update body) in the executor at once; the slot is taken before the step's checks.
  - Basis: envelope bound `2×8 MiB+64 KiB` (`xfer.go:45,52`), update cap 64 MiB (`update.go:35`),
    100 live jobs (E75); K16 still guards a slot wait.
- **Q3-O5 — the executor never writes `servers.json`.** A succeeded executor revoke carries
  `AnnRevokeRegistryKept`.
  - Basis: `Servers.Remove` persists the process's cached map (`servers.go:323-341`), which can
    lose concurrent adds; `executorwire.Job` has no `registry_removed` field and none is added; the
    MCP never submits async revoke (Q3-O12).
- **Q3-O6 — no SSH probe at admission.** Executor update cards show `running_version: unknown`.
  - Basis: display-only and labelled unverified (E33); keeps SSH out of admission.
- **Q3-O7 — re-read the staged binary at dispatch.** The executor re-reads and re-hashes the staged
  binary at dispatch; a mismatch is `failed_not_started` (U7).
  - Basis: keeps v1's read-once rule (`update_gate.go:117-122`) by construction; the gate would
    refuse a mismatch with 65 anyway (`update.go:130-135`).
- **Q3-O8 — one transfer marker.** One marker before SEND's `Start`; not-executed results after it
  sit beside it (E74 amended); a crash in either leg recovers as `indeterminate`.
  - Basis: SA-5's marker-before-`Start` rule and E74; `ApplyJob` already accepts it
    (`jobview.go:256-261`); conservative, no new durable shape.
- **Q3-O9 — `VerifyTransferLegs`.** The coordinator refuses signed legs that disagree with the draft
  before any dial.
  - Basis: fail-closed defence in depth; the legs are signer-frozen (E34) and returned only inside
    the signatures.
- **Q3-O10 — lane A13c.** A new lane, A13c, owns the new jobplan code instead of an A13b exception.
  Writer order for `src/mcp/jobplan/**`: C2's ruling-36 hunk, then A13b's ruling-19 `draft.go`
  hunk, then A13c. A13c's files are its own, except one named serial edit to `outcome.go` (design
  §1.6), a hunk disjoint from C2's ruling-36 hunk in the same file (§8).
  - Basis: one writer per file, with two consumers (A13b and C2) and two existing named hunks.
- **Q3-O11 — revoke receipt with a non-zero exit.** It is `failed`, annotated "may have been
  revoked; not confirmed" (named change, spec §1.3 item 40).
  - Basis: a gate killed after printing (`main.go:700`) gives this case, so the revoke may have
    happened; never report an unconfirmed revoke as success, and never claim it was refused.
- **Q3-O12 — K9 unchanged.** `async` only on `run`/`run_batch`; the other four tools are sync on v2.
  - Basis: the owner chose "port all six tools to the new path now" (R:101), which never mentions
    async; Q3 gives async to run/run_batch only (R:92); K9 (S:907, S:2138); S:12. Reversible.
    The owner is told in one line.
- **Q3-O13 — a not-executed transfer step stores no `exit_code`.** SEND's exit appears only in its
  fixed annotation.
  - Basis: E38 readers read `exit_code` as the step's exit, and the step is the RECV write; this
    avoids "exit 65 + not started"; the executor store already requires it (`store_linux.go:313`).
- **Q3-O14 — a lowered row stores no `exit_code`** (verify-r2 V1; the same ruling as R-O14 above).
  When `AdminOutcome` or `TransferStepOutcome` lowers a status to `indeterminate`, the step stores
  no `exit_code`; the fixed annotation says the gate exited 0 without a valid receipt.
  - Scope (§8): only rows that `AdminOutcome` or `TransferStepOutcome` lowers (admin and transfer
    steps). It never applies to `RunStep`'s `unsigned_read` jail-refusal row, which keeps its exit
    77 (`runner.go:205-207`). The design's invariant 8 and its §1.1 exit-code bullet read with this
    carve-out.
  - Basis: the executor store's rule (`src/executor/store_linux.go:309-318`: `indeterminate`
    carries no exit code) stays unchanged, so a lowered row commits and reloads; `indeterminate`
    means the completion is not trusted, so no exit is reported for it.
- **Q3-O15 — who makes the journey edits.** They land in the change that first joins A13b and the
  journey: c3 for the shared helper and `run`, c4 for `run_batch`, c6 for `transfer` and the
  `signerDecision` deletion (design §4.3a as corrected by §8; `wave3-lanes.md` §3.6).
  - §8 (R3-1, R3-2): `v2Decision` filters the audit rows by the request ID that `cards()` parses
    from the card's `Request:` line (the callback data carries none); card results match the v2
    terminal text `Approval: approved|denied|expired`; `assertWindow` checks the card's RFC 3339
    `Expires:` line; the controller `auditCount` checks move to `v2Decision` and no-mint checks
    keyed by request ID.
  - Basis: one writer per file; JP §4's same-integration-change rule (JP:80); ruling 40's
    reconcile-at-merge precedent.
- **Q3-O16 — transfer legs that disagree with the draft (T1).** They end the job with the
  `signer_incompatible` outcome, with no step result and no report, on both paths.
  - Remedy text (§8): the `signer_incompatible` Denial for a transfer leg mismatch says "transfer
    legs disagree — do not retry; check both servers", not the version-skew "upgrade the signer"
    advice.
  - Basis: the command-job precedent for a signature mismatch at Claim
    (`c2:execute_linux.go:239-241`); nothing was dispatched, so fail-closed either way; one rule for
    both kinds.
- **Q3-O17 — overflow is malformed.** A stdout longer than the 4096-byte evidence head is a
  `malformed` receipt.
  - Basis: a gate prints one receipt line and nothing else; `capture` reports the overflow, so
    `AdminOutcome` and `TransferStepOutcome` can see it.
- **Known pre-existing gap (flag only; design §6.3, P3-11).** `Servers.Remove` persists the
  process's cached map without reloading (`servers.go:323-341`), so a sync `revoke_server` can drop
  an alias that another process added; v1 has the same window. A13b c5 narrows it by calling `Get`
  (which reloads) immediately before `Remove`. The full fix (reload and compare under a file lock
  inside `Remove`) belongs to the `src/mcp/registry` owner; the orchestrator names that lane.
- **Lanes these rulings bind:** A13c (new, first), A13b c1-c7, C2f-C2i, C3 and A13b-docs, and the
  journey edits. Their contracts are in `wave3-lanes.md`: the A13c block, A13b's Q3 bullet,
  A13b-docs, §3.4's C2 and C3 rows, and §3.6.

---

## Rulings 2026-12-06 — wind-up fold (lane rulings and owner decisions)

Every orchestrator ruling and owner decision of the 2026-12-06 build that came after the Q3 port
fold above, grouped by lane. Each entry gives the ruling, its basis and where it is built. A lane's
own IDs (A13b's `D19`, `R-F6`; ADM-L's `ORCH-L-9`, `R-L5b`; C2's `R17`) are kept because code
comments cite them. "Built" names a commit subject; a commit on a lane branch that is not merged
into the integration branch names that branch too. In this section, S:n cites the spec as it
stands at the end of the wind-up (revision r5.9). Ruling 29's amendment of the same date is
recorded under ruling 29 and is not repeated. The longer designs are plans of their own:
[hosted-admin-bootstrap.md](hosted-admin-bootstrap.md),
[hosted-totp-lockout.md](hosted-totp-lockout.md), [c2-body-files.md](c2-body-files.md) and
[executor-fault-hooks.md](executor-fault-hooks.md).

### Cross-lane

- **W-1 — no new scope cuts in v0.2 (orchestrator).** The v0.2 build takes no cuts beyond the
  ones already ruled. Hosted deny-all stays in v0.3.
  - Basis: R-Q4 moved hosted deny-all to v0.3 on the owner's own decision; nothing since reopened
    it.
- **W-2 — Owner decision (2026-12-06): wind up the v0.2 build.** Each lane stops at its nearest
  checkpoint, every plan goes into the repo, and what is left for v0.2 is written down. A small
  point release from `main` is allowed while v0.2 is not releasable.
  - Orchestrator ruling under it: the point release is **v0.1.6**, which is `main` plus two
    security fixes already built and reviewed for v0.2: the bootstrap-file owner check (ADM) and
    the `golang.org/x/crypto` bump (below). Nothing of the admin bootstrap goes with it. This
    replaces the same day's earlier owner decision to ship both fixes only with v0.2.
  - Built: v0.1.6 is `main` (release commit `01d6d8d`), untagged.

### A13b (MCP tools on the v2 sync path)

c1-c4 and both review fix rounds were merged into the integration branch first (`f6e4f32`); c5-c9
and the fix round for the c5-c9 review followed (`0bbdf01`). Commit messages on
`wi2/a13b` cite "Departures Dnn in the lane notes"; those notes are not in the repo. The
departures that change a contract or a reading of the spec are recorded here; the rest are
test-construction choices that the tests themselves show.

- **D4-D7 — Denial class texts.** `read_jail_unavailable`'s summary starts from P2's wording plus
  the signed-step clause, not the spec's "did not run" sentence; `approval_canceled`'s action is
  `stop_do_not_retry`; `signer_unreachable`'s how-to is E26's one sentence; the lane writes the
  class-level summary and how-to of `reason_required`, `request_too_large`,
  `request_unrenderable`, `expired_unexecuted`, `approval_canceled`, `stale_target`,
  `signer_incompatible` and `approval_pending`, and A13b-docs reviews them.
  `signer_incompatible` is used only before anything is sent.
  - Basis: the spec's sentence is untrue of P2's after-start line; E11 names no action for
    `approval_canceled`, so it follows `approval_denied` (a human decision; nothing ran); the spec
    quotes only per-instance texts.
  - Built: `mcp: the nine v2 Denial classes and three reworded texts (A13b c2)`.
- **D19 and R-F2 — retry advice only when nothing ran.** A batch Denial that carries retry advice
  (`bad_signature`'s "resubmit once", or any retryable class) is given only when no step ran other
  than the refused step itself (D28), whatever `stop_on_error` says. Otherwise the step result
  says what happened, with no retry advice: "gate refused (signature) (exit 65); other steps of
  this batch ran: …".
  - Basis: E10 forbids retry advice once an earlier step ran; a resubmit would run it again.
  - Built: `mcp: run_batch writes go through the v2 approval sync (A13b c4)` and both fix rounds.
- **D20 — when `run_batch` returns a Go error.** Only when the batch ended abnormally after
  dispatch: `indeterminate`, `expired_unexecuted`, `stale_target`, `failed_not_started` other than
  a jail-refused read, or a signed step's jail line. A signature refusal keeps `err == nil` with
  the stderr note and the Denial.
  - Basis: keeps v1's contract for signature refusals; an error only where something may have run.
  - Built: A13b c4.
- **R-F1 — an unknown Submit stays unknown.** Once a Submit's outcome is unknown
  (`storage_uncertain`, or a full write with no decodable answer that `Get` did not settle; D26),
  every later end of the call (dial failure, definitive code, budget end, cancel) gets E26's
  verdict-undelivered class and text, never "nothing ran, retry". A restarting signer met while
  reconciling is retried with the same draft up to the Submit bound (D41).
  - Basis: E26; telling the agent to retry after a lost Submit makes a duplicate card. Submit is
    idempotent by ID and body, so a resend after a restart settles it.
  - Built: `mcp: A13b review fix round 1 (sticky unknown, wait to W, transient restarts, report
    delivery)`; D41 in `mcp: A13b review fix round 2 (wall-clock wait rows, past-expiry text, claim
    bound, restart after a lost submit)`.
- **R-F3 and D29 — OQ1 over E26's budget end.** When the 300 s wait budget ends with the request
  pending and `request_expires_at` is not after W (`sync_claim_deadline` − 5 s), the call keeps
  waiting to W: expired gives `approval_timeout`, approved is claimed inside W, still pending at W
  gives `approval_pending`. W is held on both clocks (elapsed capped at 305 s). Every Claim is
  bounded by W; an approval seen only after W is not claimed.
  - Basis: the owner-adopted OQ1 outcome wins over E26's "the wait ends at the budget". With
    ruling 19's 300 s validity every sync wait now runs to W, so a shorter `SyncWaitBudget` no
    longer shortens it; the integration case for S:2026 moves the elapsed clock past W instead
    (D61).
  - Built: fix rounds 1 and 2; D61 in `tests: the integration suite on the v2 approval path;
    hosted-proxy fixtures and contention (A13b c9)` on `wi2/a13b`.
- **R-F4 — report delivery.** Inside the report bound, the report is resent on a dial failure or
  `lifecycle_unavailable` (it is idempotent by body digest). A report finally not accepted, the
  negative report included, logs one line: request ID, class and cause.
  - Built: fix round 1.
- **R-F5 — restarts inside the budget are transient.** Against S:1661's sentence: inside the
  budget, a dial failure and `lifecycle_unavailable` on Wait and Claim are retried with backoff. A
  budget that ends that way returns `approval_pending` with a sentence saying the request may still
  be pending and cannot run from this call.
  - Basis: Wait and Claim are idempotent, and a signer restart is the usual cause.
  - Built: fix round 1.
- **R-F6 — a negative report after every Claim that ran nothing.** When dispatch refuses after a
  successful Claim, or an approved and claimed job ends with nothing run, the MCP sends the
  negative report: `failed_not_started` for step 1 and `not_run` after it; a Claim expiry keeps
  `expired_unexecuted` (D32).
  - Built: fix round 1.
- **R-F7 — `verdict_unknown`'s text is true for v1 and v2.** Class, action and `Retryable` are
  unchanged. Overrides the lane's departure D16.
  - Built: fix round 1.
- **D48 — on the sync `transfer` tool, T1 sends the negative report.** Legs that disagree with the
  draft after a Claim send the one negative report (R-F6). The executor job path keeps "no
  report", as Q3-O16 says. This narrows Q3-O16 for the sync path only.
  - Basis: R-F6 is later and more specific; the sync command-job signature mismatch already
    reports.
  - Built: `mcp: transfer and request_grant on the v2 sync path (A13b c6)`; the line under T1 in
    `q3-tool-port-design.md` in `mcp: one receipt parser, drift tests against jobplan (A13b c7)`;
    both on `wi2/a13b`.
- **D49-D53 — transfer and grant binding.** The claimed summary's `request_id` must be this
  draft's, and the Claim's `decided_at` must equal the summary's; a mismatch is T1. The RECV leg's
  deadline is 600 s from dispatch. `invalid_request` at Submit for a transfer or a grant becomes
  `signer_incompatible` with its own text (the hosted proxy, or a local signer without the transfer
  registration). A grant waits to W like the other sync calls.
  - Basis: A13c's binding checks the draft only (its open P3 below); E32 asks for a typed Denial.
  - Built: A13b c6, on `wi2/a13b`.
- **D68-D69 — command-free SSH errors on signed network routes.** On a signed network dispatch
  (`run` with `network:true`, and reveal plus network), a raw SSH error is replaced by E28's
  command-free shape before it reaches the error, the Denial or any log. An error shape the client
  does not name maps to `indeterminate`. The confined, unsigned network read keeps the raw text.
  - Basis: the raw error carries the signed envelope and the command; the lane contract scopes the
    rule to signed routes.
  - Built: `mcp: signed network dispatches return command-free SSH errors (A13b c8)`, merged
    (`0bbdf01`).
- **D71-D73 — the c5-c9 review's fix round.** The review found three P2s, fixed before the merge:
  - F1: a transfer endpoint with no usable transfer key (not registered, no transfer registry, a
    malformed key) is refused at Submit with a typed `invalid_request` naming `transfer.source` or
    `transfer.destination`. Before, a plain error became `lifecycle_unavailable`, which the tool
    read as `signer_unreachable` ("retry once it is serving"). D71: the tool keeps the Denial class
    `signer_incompatible` (escalate to a human, not retryable), because the 20 classes are pinned
    and `invalid_request` cannot tell this case from the hosted proxy's refusal; its text names
    both causes (register the endpoint with `sshgate xfer-register <alias>`, or a hosted signer
    serves no transfers).
  - F2: `request_grant` ended while still pending now ends `approval_pending` and says that a human
    can still approve it before its deadline, which makes the grant live, and not to resubmit. D72:
    this covers every early ending after Submit landed except a Wait answered `not_found` or
    `record_corrupt`, whose record can no longer be approved.
  - F3: `TestLocalSignerV2_TransferAndGrant` drives `transfer` and `request_grant` through a real
    local signer. D73: the hosted contention test asserts two mints for two Claims served (the busy
    Claim's discarded set and the released one).
  - Basis: the c5-c9 review's three P2s; its P3s are open items in `docs/BUILD-PLAN.md`.
  - Built: `mcp, signer: typed refusal for a transfer endpoint not registered; pending
    request_grant says the grant may still go live; real-signer integration for transfer and
    request_grant (A13b fix round)`, merged (`0bbdf01`). Its re-check is GO; fix round 2
    (`a870bfd`) made the contention pin flake-free, corrected D73 (a Claim that arrives before
    the decision's audit flush answers not_ready and mints nothing), reworded the two texts and
    ported the gate's transfer end-to-end test to v2.
- **Open v0.2 item: the real-lifecycle sync cases** (S:2038-2040: `not_ready` with the flusher
  delayed, the window-close cases, the jail report accepted). They need the MCP coordinator against
  `signerkit.Server` and the file store, sharing one fake elapsed clock with the engine. Not built.
- **Routed to A13b-docs** (spec or design text the code now overrides): S:2043's "the draft has no
  validity field" (ruling 19 gives 300 s; D17); S:1993's read-jail sentence (D4); the
  `verdict_unknown` class summary (D16); `run_batch`'s "batch denied" header for batches that were
  never dispatched; and A13c's table changes listed below.

### A13c (jobplan)

c1-c4 and the review fix round are merged with A13b (`2b70f98` into `wi2/a13b`, then `f6e4f32`).

- **D1 and D2 — reading receipts.** A grammar-matching `size=` or `bytes=` past int64 is
  `malformed`. A receipt line is a line that begins with the prefix: other lines are tolerated, and
  a prefix that appears only mid-line is `malformed` on its own.
  - Basis: fail-closed; no gate can print such a value; a shell rc may print before the forced
    command.
  - Built: `jobplan: receipt grammars and annotation constants (A13c c1)`.
- **D3 and D4 — the cautious admin readings.** Q3-O14's carve-out holds in code: the jail-refused
  read keeps exit 77. A stray or mid-line revoke prefix at exit 65 or 77 is A1, never "refused".
  - Built: `jobplan: admin postconditions for revoke and update (A13c c3)`.
- **Bind the legs.** `TransferLegs` is opaque. `Run` refuses, before any dial, legs whose request
  ID is not its draft's, and re-runs `VerifyTransferLegs` against its own draft, so a validly signed
  pair for other paths dispatches nothing.
  - Basis: `Run` checked only the prefix and ID before.
  - Built: `jobplan: A13c review fix round (leg binding, exit range, receipt-aware refusals,
    deadlines)`.
- **The runner owns both transfer bounds.** `TransferRunner.Run` refuses a context with no
  deadline (no dispatch, `OnRelease` once). SEND ends when K16 can no longer pass on the held
  window (T9); the caller's deadline bounds RECV. jobplan builds no timer: the caller passes a
  `wake` function (D11). C2h and the sync `transfer` tool must pass both.
  - Basis: K16; jobplan's no-direct-time-reads test globs the whole package.
  - Built: the A13c fix round.
- **Receipts beside refusal exits.** At exit 65, 70 or 77, an update or RECV whose stdout head
  holds the verb's prefix, or whose stdout overflowed, is the unexpected-exit row (U1d,
  T12-other) with the "may have been" text. An overflowed revoke at 65 or 77 is A2b (not
  confirmed), not A2a (refused).
  - Built: the A13c fix round.
- **Other fix-round rules, for A13b-docs to copy into the design tables:** a known exit outside
  0..255 is no known exit (SEND gives T5, RECV T11, admin and command steps `indeterminate` with
  no `exit_code`); T11 carries `execution_indeterminate`; `rev=` is 1-64 of `[A-Za-z0-9._+-]` and
  `bytes=` at most 8 MiB.
  - Built: the A13c fix round.
- **`StreamedLen` (after c3).** Every caller that dispatches an update sets
  `Dispatch.StreamedLen` to the length of the exact buffer it streamed, or U5 lowers every update
  to `indeterminate`.
  - Built: the sync `update_gate` in `mcp: revoke_server and update_gate on the v2 sync path (A13b
    c5)`; the executor's update dispatch (C2) is not built yet.
- **Open (P3):** jobplan does not check the legs against the Claim it holds (the sync tool does,
  D49-D53; C2h must too); `AdminOutcome`'s forced-failed path keeps the caller's message.

### D1a (deny-all and cancel snapshots)

Merged with D1b into the integration branch (`b66ce7e`).

- **D-a — the enumeration bound is the live cap.** `Pending` and `DenyAll` read every pending
  record, sort oldest first and refuse past the limit. The refusal is the same as "stop at the
  limit plus one".
  - Basis: oldest-first needs the whole set, and E54's live cap (256) bounds it.
  - Built: `lifecycle: in-memory deny-all and cancel snapshots (D1a c1)`.
- **D-b — no `busy` outcome locally.** Local commits never return busy (E21).
  - Built: D1a c1.
- **D-c — the admin is checked once per snapshot.** Locally the admin identity is fixed by
  config, so the confirm checks that the confirming admin owns the snapshot, and each AdminCancel
  carries that operator ID.
  - Built: D1a c1.
- **R3 — snapshot overflow.** At an admin's 16 snapshots, expired ones are pruned first, then
  that admin's oldest is discarded (its button answers "snapshot expired"). A total of 64 evicts
  the oldest of all. `Discard` drops only the owner's snapshot.
  - Basis: SA-3 requires an overflow rule for every set and E75 gave none; discarding keeps the
    emergency path open.
  - Built: D1a c1; the total cap in the review fixes.
- **A snapshot's 5 minutes run on the elapsed clock only.** A wall step neither ends nor
  stretches it. Replaces the lane's two-clock deadline.
  - Basis: SA-1 rule 3.1: no clock reading refuses deny-all or cancel.
  - Built: `lifecycle: D1a review fixes (redacted v1 rows, neutral refusals, bounds)`.
- **`/pending` lists live v1 requests too.** No cut: D1a adds a read-only `LegacyService.Pending()`,
  and `/pending` shows those rows marked, with no cancel button. v1 stays out of deny-all and
  cancel (R-Q4). A v1 row carries only the card's redacted display, never the challenge or the raw
  command.
  - Basis: the spec's `/pending` line names "pending v2 records and legacy requests"; R-Q4 named
    only deny-all and cancel.
  - Built: `signerkit: snapshots outlive generations; read-only v1 pending list (D1a c2)`; the
    redaction in the review fixes.
- **Refusals.** A record already decided answers "already resolved"; a refused confirm is audited
  with its reason (unknown, expired, wrong admin, wrong challenge).
  - Built: the D1a review fixes.
- **F-c3 had to close in D1b.** The Telegram adapter refused every execution display state, so
  those card edits failed while the record counted them as sent. D1b renders all 15 E49 states
  with their source label.
  - Built: `telegram: render every E49 execution state with its source label (D1b c1)`.

### D1b (Telegram `/pending`, `/deny_all`, `/cancel`)

Merged with D1a into the integration branch (`b66ce7e`).

- **`/deny_all` works at the live cap.** The list comes in up to 12 numbered parts ("(part i of
  N)"), sent through the 429-aware burst, with the one button under the last part. Only a list past
  12 parts is refused, and its snapshot discarded. 256 worst-case items fit in 7 parts. This
  replaces the lane's one-message list, which refused anything past about 49 items.
  - Basis: ruling 30 puts the overflow refusal at 12 messages; R-Q4's single button under the
    full list still holds.
  - Built: `telegram: /deny_all lists in up to 12 parts; 429-aware offer and report; review fixes
    (D1b c5)`.
- **Rate limits.** A status edit honors a 429 inside its 60 s budget, and every failure is logged.
  A permanent render refusal is recorded as sent (a retry would refuse the same way). The approval
  chat's not-before time from any 429 is remembered (Telegram's `retry_after` capped at 10
  minutes); a burst waits it out before it takes the policy lock and only then starts its 60 s
  budget. Only a spread wait (a status or offer edit) fails at once. When a list or report cannot
  be sent, the operator is told that nothing was canceled, or to send `/pending`.
  - Basis: E50 honors 429 for sends; a `/deny_all` of 20 items makes 20 status edits to one chat.
  - Built: D1b c1, c5 and `telegram: wait out the chat's rate limit before a burst; tell the
    operator when a list fails (D1b c6)`.
- **`/pending`.** One message of at most 20 items: v2 records first, then v1 rows in the space
  left, each oldest first. The header counts both, and a "Not shown" line counts the rest. Every
  rendered field is neutralized. With nothing pending, the reply names how many v1 cards are still
  waiting.
  - Built: `telegram: /pending lists new-path and older-style requests (D1b c2)`; the wording in
    `telegram: /deny_all, /cancel and the confirm button (D1b c3)`.
- **The confirm.** Only the allowed user, only from their private chat. Every refusal answers the
  snapshot-expired text and is audited `confirm_refused{<reason>}`. If the linked chat is not that
  private chat, nothing is sent and the snapshot is discarded.
  - Built: D1b c3.
- **Ownership.** D1b's files include `src/signer/backend/telegram_v2_callback.go` (the command map,
  `Snapshots()` on the callback runtime, `v:x:` routing), three approved `callback.go` hunks and the
  nil-`Snapshots` guard.
- **Ruled, not built (polish):** an offer that starts after its snapshot's 5 minutes sends the
  refusal line instead of a button that is already dead. The 5 minutes keep running from the
  command, as R-Q4 says. The chat-limit field moves into `TelegramBackend` later.
- **Open spec question:** retrying a status edit after a 5xx or transport error needs an actor
  change and a spec amendment ("one best-effort edit"). Edits are idempotent, so it would be safe.

### ADM (hosted admin bootstrap)

C1-C3, the review fixes and step O are merged into the integration branch (`79ac7f4`).

- **Owner decision (2026-12-05): re-enable hosted admin setup in v0.2.** The design and its
  orchestrator rulings ORCH-1 to ORCH-11 are in
  [hosted-admin-bootstrap.md](hosted-admin-bootstrap.md) §8, and the build record, including the
  `expectedOwnerUID` seam and the `O_NONBLOCK` open that refuses a planted FIFO, is in its §12.
  They are not repeated here.
  - Built: `signer-server: re-enable --bootstrap-admin; owner-check bootstrap files (ADM C1)`,
    `hosted: admin roster log, operator-only vote display, account-writer closure (ADM C2)`,
    `install: bootstrap the hosted admin as the service account (ADM C3)`, `signer-server: ADM
    review fixes (installer recovery, locale, role-tagged artifacts)`.
- **Login lockout and step-up on cancel are a binding v0.2 release-gate item.** They become their
  own lane, ADM-L. Until it lands, the README's main install example creates no admin.
  - Basis: with admin accounts live, residual R5 (an admin's TOTP guessable at about 5% a day;
    cancel needs no fresh code) is no longer theoretical.
  - Built: `docs: hosted admin bootstrap lands (ADM step O)` (the release-gate line in
    `docs/BUILD-PLAN.md`, the design's §9).
- **The bootstrap-file owner check also ships on `main`** as part of v0.1.6 (W-2).

### ADM-L (hosted TOTP lockout and step-up on cancel)

Built on `wi2/adml` and merged (`007ccda`). The design is
[hosted-totp-lockout.md](hosted-totp-lockout.md).

- **Owner decision (2026-12-06): D1 = B.** No passkey-registration control in v0.2. Nobody escapes
  a sign-in lock except through `--clear-totp-lock`, and the README says so. L3 is not built.
  - Cost: residual R-L1 (anyone who knows an account name can block its sign-in by code with ten
    requests a day) stands at full strength.
  - Built: the README text in `signer-server: --clear-totp-lock and the lockout docs (ADM-L L1c)`.
- **Owner decision (2026-12-06): D2 = A.** One verified cancel code opens a 5-minute cancel grace
  for that session: cancels only, in memory, on the monotonic clock, dropped by a restart. SA-1
  rule 3.1 names the hosted cancel under step-up as its one exception to challenge-free cancels,
  with the cost.
  - Built: `hosted: a cancel's code opens a 5-minute cancel grace for that session (ADM-L L2, owner
    D2 = A)`.
- **ORCH-L-1 to ORCH-L-11 (design review).** Two buckets per account (`signin`, `session`); 10
  tries and one back every 2.4 h; one transaction per attempt with no refund; the clock shift
  persisted; an offline clear command; every counted wrong code logged; `ON DELETE CASCADE`;
  migration 9 reserved for ADM-L; the closure table covers every non-GET route (ORCH-L-9); the
  outer limiter's weakness is a named residual. Each, with its basis, is in the design's §7.
  - Basis: as first designed, a stranger who knew an operator's name could lock that person's
    sign-in, approve, deny and cancel for 24 h with 10 requests.
  - Built: `signerkit: per-account TOTP attempt buckets in migration 9 (ADM-L L1a)`, `hosted: TOTP
    checks go through the per-account buckets (ADM-L L1b)`, ADM-L L1c.
- **Migration 9 belongs to ADM-L.** Another lane that needs a schema change takes 10.
- **R-L5b — signed-in step-ups get their own per-minute table.** Votes, cancels, policy votes,
  enroll and passkey register-begin count in a table keyed by the account alone, which only a
  session can add to.
  - Basis: the public table (4,096 live keys) was shared with signed-in step-ups; 2,048 stranger
    sign-in requests from distinct addresses made a signed-in Deny with a right code answer 429.
  - Built: `hosted: signed-in step-ups get their own limiter table; lockout review fixes (ADM-L
    fix round 1)`, merged (`007ccda`).
- **Sequencing.** L1 was built before the owner answered, since it depends on neither decision;
  L2 after D2; L3 only if D1 had been A.

### C2 fault cutpoints (gap ruling 41)

- **O1-O6 ruled as designed:** a testdata child binary until C2i; the A12 hosted-proxy harness as
  the signer; constant cut names that fire at first occurrence; the uncertain cuts on the marker
  commit only; the release proof as a Go test; cut 5 must survive C2h. Each is in
  [executor-fault-hooks.md](executor-fault-hooks.md) §7.
  - Basis: every cut is test-only, compiled out of release builds, proven absent and reversible.
  - Built: `executor: process fault cutpoints and release proof (gap ruling 41)` on `wi2/fh`,
    merged (`8e2350b`).

### C2 body files

The design is [c2-body-files.md](c2-body-files.md). Built on `wi2/fh` and merged (`8e2350b`);
the lock-hold fallback the owner chose is not built yet.

- **The durable format waited for the owner.** C2's contention test failed its gate (marker p99
  4.92 s against 1 s), so gap ruling 33 applied: C2 stopped and a separate format design went to
  the owner, with nothing built until the answer. C2f-C2i did not wait: they change nothing outside
  R2's existing rules.
- **Owner decision (2026-12-06): yes to the body-file design, revision 2, as written.** Its spec
  and doc amendments are licensed, and both open questions take the recommended answer (the stored
  form and the verified-body skip live in approvalplan; bodies go in a separate `executor-bodies/`
  store). Ownership exceptions: `src/approvalplan` (`jobview.go`, `record.go`, the new `stored.go`
  and their tests) and one batched-remove method in `internal/securestate`.
  - Built: `approvalplan, securestate: verified bodies, R2 stored form, batched removes
    (C2-bodyfile stop 1)`, `executor: body files beside the job store, facts-only reads
    (C2-bodyfile stop 2)`, `executor: contention re-measure harness on the built code (C2-bodyfile
    stop 3)`.
- **The written stop.** Set before the build: if any of three ext4 runs of the built code has a
  marker p99 over 1 s, C2 stops again and the numbers go to the owner. One run measured 1.685 s,
  so C2 stopped.
- **Owner decision (2026-12-06): find the cause first; change no code.** The diagnosis is in
  [c2-body-files.md](c2-body-files.md) §13: the marker latency is queueing on `Service.mu`
  (waiting is 92-96% of it), and each hold is about 7 ms of CPU plus a 6-8 ms record write on
  ext4.
  - Built: `executor: split the perf contention test's lock hold into its parts (stop-3
    diagnosis)`, a test file under the `sshgate_perf` tag; the production binary is unchanged.
- **Owner decision (2026-12-06): build the named fallback in v0.2.** `Load`, `ApplyJobVerified`
  and `EncodeR2Stored` move off `Service.mu`, so only the record write is serialized. It is the
  next C2 step; the 1 s step-marker gate stays a v0.2 release item. Not built.
- **R16 and R22 — the spec text waits.** The spec amendments the owner licensed are applied
  together once the latency decision is made, because the C2 rows record the measured margin.
  Applied in spec revision r5.9 (C2 fix round 2), with §1.3 item 41.
- **R17 — a lost view becomes durable once a transition commits on it.**
  - Basis: without it, a record could grow past its reservation after a loss, and a restored file
    could quarantine a job whose token was already dropped.
  - Built: `executor: the lost view is durable once a transition commits on it; review fixes
    (C2-bodyfile fix round 1)`.
- **R26 — retention never commits a lost view before `final_at` + 7 days.** Operators back up and
  restore `executor/` and `executor-bodies/` together.
  - Basis: a kept file no longer stays forever while a report is unsettled, and a start with the
    body directory missing or half restored changes nothing on disk for 7 days, so a restore heals.
  - Built: `executor: hold a lost body view's record for a 7-day repair window; partial
    RemoveNames; spec r5.9 (C2 fix round 2)`, merged (`8e2350b`). Its re-check is GO.
- **R27 — the R26 gate is one check, in `retainJobLocked`.** A second skip in `retainLocked`
  would only save a full `Load`, and no test could tell it from its absence.
  - Built: C2 fix round 2.
- **R28 — `RemoveNames` makes a partial batch durable.** A definite unlink failure after the first
  name fsyncs the directory and returns `PartialRemoveError`, instead of `ErrCommitUncertain`; the
  executor's drain keeps the removed prefix and goes on with the rest.
  - Basis: a review nit. A known partial batch read as uncertain, which poisons the body store
    ([c2-body-files.md](c2-body-files.md) §7 row 10); the method's only caller is the executor's
    drain.
  - Built: C2 fix round 2.
- The lane's own rulings R1-R28 are in the design's §12.

### x/crypto

- **Bump `golang.org/x/crypto` v0.52.0 → v0.55.0 and `golang.org/x/sys` v0.45.0 → v0.47.0, on a
  branch of its own.** v0.52.0's SSH channel drain loop spins forever on a closed channel: a host
  that drops the connection after the session opens hangs the runner at full CPU, and the context
  cannot stop it. v0.55.0 is the newest release that keeps `go 1.25.0`.
  - Basis: pre-existing on `main`; found in the A13c review and confirmed in the module source; a
    regression test hangs on the old `go.mod` and passes on the new one.
  - Built: `deps: bump golang.org/x/crypto to v0.55.0 (SSH runner spin on a dropped session)`,
    merged (`b2e47f5`). It also ships on `main` as part of v0.1.6 (W-2).
- **A received exit status wins over late stream I/O errors.** This fixed a flake (about 1 in 300
  under `-race`) in which a late write error beat a known exit 0 after a cancel.
  - Built: `mcp/ssh: a received exit status wins over stream I/O errors`.
- **Keep draining output after a window-adjust error**, plus the review's small fixes.
  - Built: `mcp/ssh: keep draining output after a window-adjust error; review fixes`.
- **Open (design call, pre-existing):** a received exit status does not mean stdout is complete.
  A cancel or a dropped connection in that gap returns the known exit with short stdout and no
  error. It matters for read and reveal steps.

### Flaky tests

- **A load flake is fixed by waiting for the effect, not by a longer sleep.** A wall-clock cap
  stays only as a hang bound. `TestRestartAfterFastClockCorrectionKeepsWindow` now waits until the
  record has no work left, and its post-restart sleeps became a direct `Engine.Reconcile()`; the
  lifecycle conformance suite's effect waits are bounded at 30 s instead of 5 s. Neither test is
  frozen.
  - Basis: the CI failure reproduced every time with a delayed status edit, and 15 times in about
    240 runs under load; afterwards 180 runs under load passed.
  - Built: `test: anchor two load-sensitive waits on the effect, not the clock`, merged
    (`9e5e0e6`).
- **`TestCommandJobMaximumCaptureAndReportAfterBodyRemoval`** (`src/executor`): its 30 s
  wall-clock deadline becomes an effect-wait bound in the next C2 commit (C2f). Not built.
- **Open (not ruled):** under `-race` on a loaded machine, `pkg/signerkit/lifecycle` took up to 52
  minutes against the 60-minute per-binary timeout; `TestAdmissionMatchesFullScanReference` alone
  took about 15 minutes. One idea: run its heavy iteration count only without `-race`. It needs a
  look before the release gate.

### Q3 fold

- **Fixes made while folding.** E10 and A13a name the transfer coordinator as A13c's shared
  `TransferRunner` (Q3-O10). C-68 and C-69 join A13b's ledger; C-70 joins C3's.
  - Basis: the design's §5 did not list these lines, but they contradicted Q3-O10 and the new
    ledger entries.
  - Built: `docs: fold the Q3 tool port into the spec, rulings and lanes` (`3d08d80`).
- **Readings recorded as fold notes.** "C2e" in the Q3 design is the fault-cutpoint commit (gap
  ruling 41), not the merged "C2 commit e" (the hosted-proxy busy case). A13c's `outcome.go` diff
  check reads from `756298d`, the design's base.
  - Built: the same commit, in this file and `wave3-lanes.md`.
- **The fold's review fixes** (journey edits follow the tool that moves; see Q3-O15).
  - Built: `docs: Q3 fold verify fixes (journey edits move to c4/c6, cites)`.
- **D48 narrows Q3-O16** for the sync `transfer` tool (see A13b).
- **Still owed:** the journey edits on `feat/journey-e2e`, at the journey merge. Its
  `replayRefused` helper matches only v1 callback data and fails on v2 cards.
