# SSHGate v0.4, slice 1: signer live control

**Status:** plan r2 (2026-12-21), still before any code. The owner approved the scope. No owner
question is open.

**Base:** branch `feat/v0.3-tier3-release` at `d7246ee`. Cut `feat/v0.4-signer-live-control`
from it, or from the `v0.3.0` tag once that exists.

**Builder:** this is for an agent that has not seen the design discussion. This file and the
files it cites are the whole brief.
- Before anything else, read `AGENTS.md` and `docs/BUILD-PLAN.md` §0, the ground rules.
- Before S3, also read `docs/plans/v0.2/approval-lifecycle-spec.md`: E21 (line 451), and §1.5
  SA-1 rule 3 (lines 1060–1130).

## r2 changelog

This revision folds in two spec-gate reviews, both GO WITH FIXES, and the orchestrator's rulings
C1–C5 (§9).

Design changes:
- **v0.3 fallback dropped.** Signers are upgraded before clients (C1, §3.1, S12).
- **Pickup window is 60 s** (C2). The owner question that r1 left open is now ruled.
- **Revoke under `--require-step-up`** follows Cancel's step-up rule, including the 5-minute
  cancel grace (C3).
- **Legacy cards stay byte-identical** (C4).

Corrections to r1:
- **Frozen bumps are named** (C5). The changed values are `R1Reservation`/`bounds.txt` and
  `TestA1aGoldensUnchanged`. New mutable fields enter `grownR1`.
- **Held authority.** Every `Acquire` site now passes `effTTL`.
- **Hosted revoke role check** runs inside the transaction and fails closed, for operator and
  admin.
- **Stale pre-mint.** `transact` no longer masks a stale-spec `MintRequired`.
- **Telegram revoke** uses a multi-use, per-item snapshot, and record handles are 16 characters.
- **`plan_hash` covers pickup mode.** `PickupSeconds` is set in `submitNew`.
- **`ListLive` applies pure Clock at `now`.**
- **Claimed-then-revoked** records are `awaiting_report`, not `settled`.
- **Hosted pickup text** goes in `renderV2Review`.
- **The flag flips last**, after the UI steps.
- **Smaller fixes:**
  - sync cap stated;
  - cap rule made consistent;
  - `MintSpec` survives `Apply`;
  - event detail grammar;
  - future-dated checks;
  - the no-downgrade list.

---

## 1. Goal

The approver gets four controls. None of them depends on the open decisions about
approve-via-MCP, one or two MCPs, or AI auto-approve.

1. **Shorter validity.** On Telegram and in the hosted UI, the approver can approve with less
   validity than was requested:
   - a shorter signature validity for a command, transfer or update;
   - a shorter duration for a standing grant.
2. **List live.** Telegram and hosted each list every approval and grant that is still usable,
   with the time it has left.
3. **Instant revoke.** Telegram and hosted can revoke any live approval or grant. §6 says exactly
   what "instant" means today.
4. **Sign at pickup.** For a v0.4 client, an approval is signed when the agent side picks it up
   (the first Claim), not when the human approves. Validity is counted from pickup, and the
   approval UI says so.

Out of scope:
- the redesign of reads revocation and key custody;
- the shape decisions for the MCP;
- AI review and auto-approve;
- any change to the gate binary;
- any change to the 13-tool agent surface.

## 2. Current behaviour (with citations)

### 2.1 Three "validities" exist today

| Name | Bounds | Where |
|---|---|---|
| Request validity (time for the human to decide) | 300 s to 7 d, default 1 d | `src/approvalplan/bounds.go:22-24`, `freeze.go:49` |
| Signature TTL per step (the gate admission window) | write, reveal and revoke 60 s; update and transfer 300 s | `bounds.go:62-65`, `MaxStepTTL` `:122`. The planner always asks for the max (`src/mcp/jobplan/draft.go:104`). |
| Grant duration | 1 to 24 h | `src/mcp/tools/request_grant.go:87-88`. Expiry is `decided_at + duration` (`src/approvalplan/view.go:157-159`). |

When the owner says "shorten validity", he means the second row for one-off approvals and the
third row for grants. Request validity is not an authority window, so it stays as it is.

### 2.2 Minting and timestamps (v2)

- **The first Claim mints.** `firstClaim` (`src/approvalplan/claim.go:74-113`) writes the mint
  slot and sets `claim_count = 1` (`:111-112`). Repeat Claims return the same set (`:64-72`).
- **The timestamp `ts` is `decided_at`, wherever the mint happens.**
  - Locally, `Engine.claimLocked` calls `Minter.Mint(ctx, plan, Decision.DecidedAt)`
    (`pkg/signerkit/lifecycle/mutations.go:216`). The adapter then calls
    `daemon.signAt(commands, at.Unix())` (`pkg/signerkit/daemon_approvals.go:418`).
  - On hosted, `claimOnce` mints outside the transaction (`approvals_v2_engine.go:559`), and
    `ApprovalV2Minter.Mint` (`:590`) calls `SignApproved(commands, decidedAt)` (`:617`). That
    call sets `ts := approvedAt.Unix()` (`pkg/signerkit/hosted_sign.go:64`).
  - This is spec E21 (`approval-lifecycle-spec.md:451-472`, invariant 5).
- **The window function.** `windowEnd(decidedAt, ttl)` is at `clock.go:47-50`, `StepWindows` at
  `:54-67` and `ClaimEnd` at `:92-107`.
  - Before a Claim, `claim_end = decided_at + min TTL`. After it, `claim_end` is `+ max TTL`.
  - An `in_process_sync` record is always capped at `created_at + 310 s` (`:102-106`).
  - So an unclaimed write already has a deadline of 60 s from the decision.
- **The `Held` deadline.** Each client takes it with `Acquire(sentAt, end, nominal)`
  (`held.go:22`):
  - `jobnext.go:234` uses `stepTTL`;
  - `jobplan/runner.go:114` and `jobplan/transfer.go:254` use the step TTL.
- **Both clients pin `ts == decided_at` and compute windows from `decided_at`:**
  - the executor at `src/executor/execute_linux.go:408-455`;
  - MCP sync at `src/mcp/tools/sync.go:595-660`, including `HoldWindows` (`:600`).

  So moving the timestamp is a wire change.
- **The Claim answer** carries `decided_at` and the signatures (`src/approvalwire/wire.go:139-149`).
  Mint-error reasons are a closed set (`wire.go:406-410`).
- **Submit-time refusals hide their cause.** v0.3 signers reduce a draft decode error to a bare
  `invalid_request`: locally at `daemon_approvals.go:545-546` and `:673-674`, on hosted at
  `approvals_v2_handlers.go:41-46`. The executor persists the draft before it calls Submit
  (`src/executor/submit_linux.go:208-236`).

### 2.3 The gate

`gate.Verify` (`src/gate/verify.go`) admits a signature only if all of these hold:
- `ts − 30 s ≤ now < exp`;
- `exp − ts ≤ 300 s`;
- the host fingerprint is one of the host's own.

The constants are in `src/sigwire/payload.go:20,25`. The gate keeps **no nonce ledger**, so a
signature can be replayed on the same host inside its window (`docs/THREAT-MODEL.md:27-33`).

### 2.4 Revoke today

- Only grants can be revoked:
  1. MCP `revoke_grant` reaches `handleRevokeGrant` (`pkg/signerkit/daemon.go:903`).
  2. That calls `Engine.Revoke(alias)` (`lifecycle/mutations.go:71-112`).
  3. That calls `change.revoke` (`src/approvalplan/apply.go:611-623`), which refuses every
     kind except `standing_grant`, sets `revoked_at` and emits `revoked` with no operator.
- Header validation refuses `revoked_at` on non-grant kinds (`record.go:585`).
- A grant-decided record that has not been claimed is stopped at its first Claim with
  `grant_not_live` (`claim.go:85-93`).
- There is no revoke at all for an approved command, transfer or update.
- Telegram registers only `renotify`, `pending`, `deny_all` and `cancel`
  (`src/signer/backend/telegram_v2_callback.go:46`).
- Hosted has no revoke route (`pkg/signerkit/hosted/human_handlers.go:238-249`).

### 2.5 Listing today

- Telegram `/pending` (`telegram_v2_commands.go:281-290`) and hosted `/ui/pending`
  (`ListPendingV2`, `sqlitestore/approvals_v2_pending.go:16`) list only undecided records.
- `/ui/audit` shows the last 100 decided records (`approvals_v2.go:230`).
- MCP `list_grants` is scoped to a principal (`lifecycle/grants.go:23`).
- `approvalplan.Class` (`class.go:9-30`) already defines live:
  - pending;
  - approved, with the window open (mint empty or bytes held) and no final report;
  - a live grant.

  A claimed record whose bytes are erased is `awaiting_report` until its horizon (`:26`).

### 2.6 UI today

**Telegram:**
- `DecisionCard` (`src/approvalreview/telegram.go:220-246`) shows only "Expires:", the request
  expiry.
- `approvalView` (`src/signer/backend/telegram_v2.go:115-128`) appends "Record:" outside the
  review snapshot.
- The buttons are built at `:179-185`. The callback is `v:a|d:<card handle 12>:<challenge 16>`,
  33 bytes.
- `approvalStatusText` (`:431`) renders the card's status edits.
- `Notification` (`lifecycle/deps.go:43-52`) carries no timing.
- Snapshots (`lifecycle/snapshots.go:20-22`) serve pending records only, are single-use and
  allow 16 per admin. Their TTL is 5 min.

**Handle lengths** (`src/approvalplan/ids.go:18-24`):
- card handle and snapshot ID: 12 characters;
- record handle: 16;
- challenge: 16.

**Hosted:**
- `app.js` `renderCommand` (`:101`, the "signature valid Ns after approval" text at `:111-112`)
  is v1 only. v2 records render through `renderV2Review` (`:274`).
- `request.js:121` shows "Approved — awaiting execution." The vote POST body is
  `{challenge, step_up_*}` (`:83-85`).
- Roles are `operator` and `admin` only (trigger at `sqlitestore/migration7.go:9-20`).
- `viewerRole` (`human_handlers.go:1145-1155`) is display-only and **fails open** on a lookup
  error.
- Cancel under `--require-step-up` uses `cancelStepUp` with a 5-minute grace (`human_cancel.go`,
  ADM-L owner decision D2).

### 2.7 Hosted grants

Hosted grants fail closed (`pkg/signerkit/hosted.go:362-371`). On hosted, features 1 to 3 cover
command approvals only.

## 3. Design

### 3.1 Feature 4: sign at pickup

**State.** All new fields are omitempty, so existing records and drafts encode byte-identically.

- **`ApprovalDraft.MintAtPickup bool`** (`json:"mint_at_pickup,omitempty"`).
  - It sits next to `RequestedValiditySeconds` (`plan.go:149`).
  - `FreezeDraft` (`freeze.go:38`) copies it into **`ApprovalPlanV1.MintAtPickup`**, with the
    same tag.
  - So `plan_hash` (`canon.go:75`) covers pickup mode, and the approver's challenge is bound to
    it.
  - `planMatchesDraft` (`apply.go:422`) checks that the two values are equal.
- **`R1Header.PickupSeconds int`** (`json:"pickup_seconds,omitempty"`).
  - `submitNew` (`apply.go:394-400`) sets it to `PickupWindowSeconds` when
    `plan.MintAtPickup` is set and the kind is execution-applicable. Otherwise it is 0.
  - Header validation requires `PickupSeconds == PickupWindowSeconds` iff the plan flag is set
    on an execution kind, and 0 otherwise.
  - A record with this field set is a **pickup record**. Every other record is a **legacy
    record**, and its behaviour does not change.
- **`MintSlot.At *time.Time`** (`json:"minted_at,omitempty"`).
  - This is the TS of the minted set: the first Claim's wall reading, truncated to the second.
  - It is write-once and set only on pickup records.
- **`PickupWindowSeconds = 60`** (C2).
  - It equals today's deadline for an unclaimed write.
  - Honest clients pick up within about 3 s: a 55 s long-poll Wait with backoff of at most 2 s
    (`sync.go:27-30,399`, `executor/wait_linux.go:106-122`, `execute_linux.go:161-197,216`).

**Window function.** This is SA-1 rule 3.3, applied to pickup records only.

- `pickup_end = decided_at + PickupSeconds`.
- **Unclaimed:**
  - `windows()` returns `first = last = pickup_end`;
  - `StepWindows` returns zero ends;
  - `claim_end = pickup_end`.
  - So `next_due_at`, `Class`, `LastEnd` and the hosted `last_window_end` projection
    (`approvals_v2.go:111`) all see `pickup_end`, never NULL.
- **Minted:**
  - step k ends at `minted_at + effTTL_k`;
  - `effTTL_k = min(TTL_k, decision.validity_cap_seconds)` when a cap is set (§3.2), and
    `TTL_k` otherwise.
- **The sync cap still applies before and after the Claim.** For `in_process_sync`,
  `claim_end = min(..., created_at + 310 s)` (`clock.go:102-106`).
- Legacy records keep today's code path, gated by `PickupSeconds == 0`.

**Claim.**

- **The core tells the minter what to sign.**
  - For a pickup record that needs a mint, `firstClaim` answers `MintRequired` with
    `Answer.MintSpec{At, TTLs []int}`:
    - `At = now.Wall.Truncate(1 s)`;
    - one effective TTL per signed leg.
  - For a legacy record the spec is `{At: decided_at, TTLs: plan TTLs}`.
  - `Apply` (`apply.go:316`) today strips everything but `MintRequired`. It must keep
    `MintSpec` too.
  - `Minter.Mint` changes from `(ctx, plan, time.Time)` to `(ctx, plan, ap.MintSpec)`
    (`lifecycle/deps.go:19-21`).
- **What the commit stores.**
  - It writes only `MintSlot.At = spec.At`, and only for pickup records.
  - It does not store the TTLs. They are recomputed from the decision every time.
- **Hosted pre-mint.**
  1. The probe computes the spec at its own `now` and passes it as `Inputs.MintSpec`.
  2. Inside the transaction, the core accepts the spec only if all of these hold:
     - `spec.At ≥ now.Wall.Truncate(1 s) − MaxPreMintLag`;
     - `spec.At ≤ now.Wall + ReleaseSkew`;
     - `spec.At` is before `claim_end`.

     `MaxPreMintLag` is 5 s.
  3. If not, the core answers `MintRequired{Stale: true}`.
  4. `transact` (`approvals_v2_engine.go:226-227`) currently turns every `MintRequired` into
     `ClaimNotReady`. It must pass a stale-spec `MintRequired` through to `claimOnce` (`:545`).
  5. `claimOnce` discards the bytes and re-mints once. A second stale spec answers `busy`,
     which is retryable and leaves the record unchanged.
  6. A plain, non-stale `MintRequired` keeps today's `ClaimNotReady` path.
- **Rule 3.2.**
  - A first Claim keeps today's check, `decided_at ≤ now + 5 s`.
  - A repeat Claim of a pickup record checks `minted_at ≤ now + 5 s`. If that fails, it erases
    and answers `expired`.
  - Startup's `futureDated` (`lifecycle/startup.go:73-79`) and hosted `hostedFutureDated`
    (`approvals_v2_metrics.go:89`) also check `minted_at` on pickup records.

**Wire.** `approvalwire.ClaimAnswer` (`wire.go:144-149`) gains two omitempty fields:
- **`signed_at`** is present exactly when the record is a pickup record and the status is
  `signatures`. It must be a non-zero UTC time.
- **`validity_cap_seconds`** is present when the decision carries a cap. It must be in
  `ValidityCapPresetsExec`.

The draft flag travels inside the existing draft object. Legacy fixtures do not change.

**Clients** (S8). This covers the executor's `acceptSignatures`, MCP sync's `acceptSignatures`,
`claimedLegs` and `HoldWindows`, and `jobplan.VerifyTransferLegs`.

- `base = signed_at` for a draft with `MintAtPickup`, otherwise `decided_at`.
- `effTTL_k = min(TTL_k, cap)` when a cap is present. The cap is not required to be ≤ each TTL:
  a mixed 60/300 s job with cap 120 gives 60 and 120.
- Every envelope must have `ts == base` and `exp == base + effTTL_k`.
- A pickup draft whose answer has no `signed_at` is refused as `signer_incompatible`.
- `decided_at` is still required to equal the summary's value.
- **`Held` nominal is `effTTL_k`** at all three `Acquire` sites:
  - `jobnext.go:234`: `stepTTL` takes the cap carried on `SignerAnswer`;
  - `runner.go:114`;
  - `transfer.go:254`.

  Otherwise a client whose clock trails the signer's would hold a capped set past its cap
  (SA-1 rule 3.4, R-4).

**Compatibility and upgrade order (C1).**

- **Signers upgrade first, then MCP and executor.** This is the same rule v0.2.0 set
  (`docs/install-step-by-step.md:812`).
- **v0.3 client, v0.4 signer.** The client never sets the flag, so it gets legacy records,
  byte for byte.
- **v0.4 client, v0.3 signer.** The signer refuses Submit with a bare `invalid_request`, and the
  request fails closed. There is no fallback: v0.3 signers hide the cause (§2.2), and the
  executor has already persisted the flagged draft.
  - The MCP denial text for an `invalid_request` on Submit gains one sentence: "If the signer is
    older than this client (v0.4), upgrade the signer first."
  - The denial's class, action and shape do not change, so `TestNewDenial_ShapePinned` holds.
    Check that test pins shape and not the text; if it pins the text, this is a named change in
    S8.
- **No downgrade while v0.4-shaped records are live.** A v0.3 signer cannot load a record that
  carries any of these: `pickup_seconds`, `minted_at`, a vote or decision cap, `revoked_at` on
  an execution kind, the plan flag, or mint reason `revoked`.

**UI text (C4: legacy cards and pages are byte-identical).**

- **Telegram.**
  - `Notification` (`deps.go:43`) gains `PickupSeconds int` and `MinEffTTL int`.
  - For pickup records only, `approvalView` appends one line after "Record:", outside the
    snapshot:
    > After you approve, nothing is signed until the agent picks it up (within 60 s). Each
    > command's signature is then valid for 60 s.

    The validity figure is the minimum effective TTL, or a range such as "15–60 s" when the
    commands differ.
  - Legacy cards get no line.
- **Hosted.**
  - `renderV2Review` (`app.js:274`) shows this when the detail JSON has `pickup_seconds`:
    > Signed when the agent picks it up (within 60 s of approval), then valid N s.
  - Legacy v2 output and v1 `renderCommand` stay as they are.
  - After an approve on a pickup record, `request.js:121` shows: "Approved — will be signed
    when the agent picks it up (within 60 s)."

### 3.2 Feature 1: shorter validity

**The rule.** An Approve vote may carry `validity_cap_seconds`. The decision takes the minimum
over the approving votes that decided it; with N = 1 that is the one vote's cap. Nothing ever
widens.

**Execution kinds.**
- Presets: `ValidityCapPresetsExec = {15, 30, 60, 120}` s.
- A cap is allowed only on pickup records. A capped vote on a legacy record answers
  `invalid_request`, and no UI offers it there.
- `effTTL_k = min(TTL_k, cap)`.
- A UI offers only presets below the record's largest `TTL_k`.

**Grants.**
- Presets: `ValidityCapPresetsGrant = {900, 3600, 14400}` s.
- `GrantExpiresAt(h)` becomes `decided_at + min(duration, cap)` (`view.go:157`). It uses the
  same effective duration in `AcquireGrant` (`grant.go:24-26`) and wherever the grant projection
  computes `grant_expires_at`.
- A UI offers only presets below `duration_seconds`.
- A cap is allowed on any grant.

**State.**
- New fields, write-once, with the same tag:
  - `Vote.ValidityCapSeconds int` (`json:"validity_cap_seconds,omitempty"`, `record.go:142`);
  - `Decision.ValidityCapSeconds int` (`record.go:167`).
- `CastVote` gains `ValidityCap int`.
- `vote()` (`apply.go:491`) checks three things:
  - the cap appears only on an approve vote;
  - it is in the preset set for the record's kind;
  - the pickup rule above holds.

  A capped Deny answers `invalid_request`.
- `decide()` (`apply.go:277`) records the minimum.

**Audit.**
- The `vote` and `decision` outbox events carry the cap in `Detail` as the route token
  `validity_cap_seconds=15`.
- `audit.go:79-81` requires `isRouteToken`. Confirm `=` is allowed; if it is not, use `cap15`.
- Events with no cap are byte-identical to today's.

**Telegram.**
- Extra rows, one button per row, offered only when `Revision == 1`:
  - commands: "Approve · valid 30 s", "Approve · valid 15 s";
  - grants: "Approve · 1 h", "Approve · 15 min".
- The callback is `v:a<i>:<card handle 12>:<challenge 16>`: 34 bytes.
- `parseApprovalCallback` (`telegram_v2_callback.go:64`) accepts `v:a:` and `v:a0` to `v:a3`.
- The card entry's `Actions` stay `[approve, deny]`.

**Hosted.**
- `request.html` gets a "Valid for" select under Approve, shown only on pickup records.
- The vote POST gains an optional `validity_cap_seconds`. `handleVote`
  (`human_handlers.go:1221`) passes it on as `CastVote.ValidityCap`.
- The cap is not MAC-bound (R4).

### 3.3 Feature 2: list live

**Pure view.** `LiveEntry(rec, now, grantLive) (Live, bool)` is in a new file,
`src/approvalplan/live.go`.

- **Precondition.** The caller has already applied pure `Clock(rec, now, epoch)` in memory and
  committed nothing (SA-1 rule 3: views never derive a closure from time and never write). So a
  record past `claim_end` that the tick has not yet closed is not listed as live.
- **What it lists.** A record appears when its decision is approved and its `Class` is `live`.
  Revoked records never appear:
  - an unclaimed revoked record is settled;
  - a claimed revoked record is `awaiting_report`.
- **Fields:**
  - `record_handle` (16 characters), `kind`, `aliases[]`;
  - `headline`: the first command, within the renderer's bounds, or the grant scope;
  - `validity_cap_seconds`, `decided_by`, `decided_at`;
  - `state`, which sets how "time left" is measured:

| `state` | Applies to | Time left |
|---|---|---|
| `awaiting_pickup` | pickup record, unclaimed | `claim_end − now` |
| `awaiting_claim` | legacy record, unclaimed | `claim_end − now` |
| `signed` | bytes held | `last_end − now`, with a "+30 s gate skew" note |
| `grant` | live grant | effective expiry − now |

**Local.**
- `Engine.ListLive(now)` covers every principal: it is the operator's view.
- It sorts by time left and is bounded by the existing live caps.
- Grants come from the grant projection.

**Hosted.**
- `sqlitestore.ListLiveV2(ctx, limit)` selects
  `WHERE decision_status='approved' AND class='live' ORDER BY last_window_end`.
- The engine then runs pure Clock and `LiveEntry` at `now` on each row and drops any row that
  is no longer live.
- **Migration 11, `approvals_v2_live_index`:**
  `CREATE INDEX IF NOT EXISTS idx_approvals_v2_live ON approvals_v2(last_window_end) WHERE decision_status='approved' AND class='live';`
- Route: `GET /ui/live`, behind `withSession`.

**Telegram `/live`.**
- It is gated by `handleApprovalCommand` (`telegram_v2_commands.go:90`).
- It shows at most 20 lines, like `pendingLimit` (`:277`).
- Each item has one Revoke button on its own row (§3.4).

**Hosted UI.** `pending.js` gains a "Live approvals" section with time left and Revoke. It uses
text nodes only.

### 3.4 Feature 3: revoke

**Core.** `Revoke` becomes `Revoke{By string}` (`apply.go:118`). Header validation
(`record.go:585`) now also allows `revoked_at` on an approved execution kind.

| Record | Effect | Later |
|---|---|---|
| Live grant | sets `revoked_at` | unclaimed grant-decided records: `grant_not_live` |
| Approved execution record, mint empty | sets `revoked_at`; mint becomes `{error: revoked}` | Claim answers `materialization_error{revoked}`; class `settled` |
| Approved execution record, bytes held, no final report | sets `revoked_at`; Erase | repeat Claim answers `expired` (`claim.go:44-46`); class `awaiting_report` until the horizon |
| Anything else | nothing | answer `not_live` |

- The new reason `MintReasonRevoked = "revoked"` is added to `validMintReason` (`wire.go:406-410`).
- On hosted it is stored as `mint_state='error'`, which the CHECK at `migration7.go:28` already
  allows. `mint_error_reason` has no CHECK.
- `approvalStatusText` (`telegram_v2.go:431`) gains a case for `revoked`: "approved — revoked
  before it ran".
- No clock reading ever refuses Revoke (SA-1 rule 3.1).

**Audit.**
- When `By != ""`, the `revoked` event carries `Operator: By`.
- MCP `revoke_grant` keeps `By = ""`, so its bytes do not change.

**Local.**
- New: `Engine.RevokeRecord(handle, by)`. It resolves the handle through `admin.go:11` and
  commits `Revoke{By}`.
- `Engine.Revoke(alias)` itself does not change.

**Telegram revoke snapshot (new kind).** This is in `lifecycle/snapshots.go`; the deny-all and
cancel snapshots do not change.

- `/live` takes one **revoke snapshot**. It holds up to 20 record handles and one challenge.
- It is **multi-use**: each item can be consumed once.
- It lasts `SnapshotTTL` (5 min) and counts as one snapshot toward `SnapshotsPerAdmin`.
- Callback: `v:k:<snapshot ID 12>:<record handle 16>:<challenge 16>`, which is 50 bytes.
- A tap revokes at once, with no confirm step.
  - The tapped line is edited to show the result in the wording from §6.
  - The other buttons stay valid.
- A record that is no longer live answers "already not live".
- `/revoke <record handle>` does the same thing from text.

**Hosted.**
- Route: `POST /ui/v2/request/{handle}/revoke`, behind `withSessionMutation`.
- **Role check.** It runs inside the transaction and fails closed:
  - the session's user row must exist;
  - `role IN ('operator','admin')`;
  - any lookup error refuses: `busy` gives 503, anything else gives 403.
- It never uses `viewerRole`.
- **Step-up (C3).** Under `--require-step-up`, Revoke uses `cancelStepUp` exactly as Cancel
  does: a step-up code, or a live 5-minute cancel grace.
  - Checks that would change nothing run first, so they spend no code: the record is not live,
    or the handle is unknown.
  - Without `--require-step-up`, Revoke needs no step-up.
- **Answers:**
  - `200 {record_handle, revoked: true, effect: "nothing_signed" | "signer_copy_erased"}`;
  - `409 not_live`;
  - 401 when step-up is required;
  - `503 busy`.

## 4. Persistence

| Store | Change | Migration |
|---|---|---|
| Local R1 file | new omitempty fields: plan `mint_at_pickup`, `pickup_seconds`, `minted_at`, the vote and decision caps; `revoked_at` on execution kinds | none |
| Hosted `record_json` | the same fields | none |
| Hosted projection | `last_window_end` from the new window function | **11**: `idx_approvals_v2_live` |
| SA-9 reservation | `grownR1` (`bounds.go:356`) grows to fill every new mutable field | none (named golden bump, S2) |

## 5. Spec amendments (folded in S1, marked "(v0.4 SLC-n)")

1. **SLC-1, E21 and invariant 5.**
   - A pickup record mints at `TS = minted_at`, the first Claim's own wall reading truncated to
     the second, and stores it in the mint slot.
   - Legacy records do not change.
   - Invariant 5 becomes: "the signature timestamp is the terminal human approval for a legacy
     record and the first pickup for a pickup record, each write-once; `decided_at` stays the
     audited approval time."
2. **SLC-2, rule 3.1.** `minted_at` joins the R1 stamps.
3. **SLC-3, rule 3.2.**
   - A repeat Claim checks `minted_at`.
   - The hosted pre-mint band is `[trunc(now) − 5 s, now + 5 s]`, with one re-mint and then
     `busy`.
   - The startup future-dated observation also covers `minted_at`.
4. **SLC-4, rule 3.3.**
   - Add `pickup_end` and `PickupWindowSeconds = 60`.
   - Unclaimed windows are `pickup_end`.
   - Step ends are `minted_at + effTTL_k`.
   - The sync cap applies throughout.
   - A step end still equals the gate `Exp`.
5. **SLC-5, E60 and rule 3.4.**
   - Approver cap: `effTTL_k = min(TTL_k, cap)` and the grant duration becomes
     `min(duration, cap)`.
   - Add the preset sets.
   - The decision cap is the minimum over the deciding approvals.
   - The `Held` nominal is `effTTL_k`.
6. **SLC-6, SA-4 Revoke.**
   - Add the §3.4 table.
   - Add the mint reason `revoked` to A5's closed set.
   - Add `Revoke.By` and the event operator.
   - Hosted revoke follows Cancel's step-up rule (ADM-L D2 applied to Revoke).
7. **SLC-7, A5.**
   - Draft and plan `mint_at_pickup`, covered by `plan_hash`.
   - `ClaimAnswer.signed_at` and `validity_cap_seconds`.
   - The client acceptance rule.
   - The signer-first upgrade order, with no client fallback.
8. **SLC-8, SA-3 and SA-9.** `grownR1` covers the new mutable fields.
9. **SLC-9, SA-6, D1 and D2.**
   - The `LiveEntry` view, with Clock applied first.
   - `/ui/live`, `/ui/v2/request/{handle}/revoke`, and Telegram `/live` and `/revoke`.
   - The multi-use revoke snapshot.
10. **SLC-10, THREAT-MODEL.** Add the residual after revoke (§6) and the pickup exposure
    (§8 T1).

The gate needs no amendment:
- `exp − ts = effTTL_k ≤ 300`;
- `ts` is the signer's own `now`;
- nonce and replay behaviour are unchanged.

## 6. What "instant revoke" can and cannot mean today

| Where the authority is | After Revoke | Bound |
|---|---|---|
| Approved, not picked up (pickup record) | **Complete.** Nothing was ever signed. Claim answers `revoked`. | immediate |
| Approved, unclaimed (legacy) | Complete. | immediate |
| Live grant | Complete for future auto-signs and for grant-decided records not yet claimed. | immediate |
| Signed, but the Claim answer was lost in transit | The signer's copy is erased and repeat Claims answer `expired`. | immediate |
| **Signed and delivered** to the MCP (sync) or the executor (async) | **The signer cannot stop it.** The envelopes stay admissible at the gate until `exp`. | ≤ `effTTL_k` from pickup + 30 s skew: 90 s for a write (45 s with a 15 s cap), 330 s for an update or transfer |
| Command already started on the host | Never stopped. | n/a |

- **A gate-side revocation check is out.** The gate verifies offline and has no channel to the
  signer. Giving it one is the key-custody research question.
- **A cooperative per-step stop** in the executor or MCP is out too (F1). It only helps an
  honest client.

What the UI says after a revoke:
- "Revoked. Nothing had been signed — it can no longer run."
- "Revoked. Already signed and handed to the agent at hh:mm:ss; those signatures stop working
  by hh:mm:ss (at most N s)."

## 7. Commit-by-commit build

**For every commit:**
- run its own check, plus STD: `make vet` and `go test -race -count=1` on the packages it
  touches;
- run the frozen selectors it can reach (`docs/TESTING.md:906-915`: FROZEN-LOCAL, FROZEN-HOSTED,
  FROZEN-MCP);
- change no golden or frozen test unless the step names it (C5);
- carry the agent trailers.

**Mutants.** Every mutant below goes into `scripts/srcmut/sets/v04-slc.json` in S12, using the
`adml.json` format. The named test must be its `red`.

**S1 — spec amendments (docs only).**
- Files:
  - `docs/plans/v0.2/approval-lifecycle-spec.md`: SLC-1 to SLC-9 at their sites;
  - `docs/THREAT-MODEL.md`: SLC-10.
- Check: `make vet`.

**S2 — core types and reservation (no behaviour).**
- Files:
  - `plan.go`: draft and plan `MintAtPickup`;
  - `freeze.go:38`: copy the flag;
  - `apply.go`:
    - `planMatchesDraft` checks the flag;
    - `submitNew` sets `PickupSeconds`;
  - `record.go`:
    - the new fields;
    - header validation of `pickup_seconds`;
    - `minted_at` allowed only on pickup records in mint state signatures;
    - `revoked_at` allowed on approved execution kinds;
  - `bounds.go`:
    - `PickupWindowSeconds`, the presets and `MaxPreMintLag`;
    - **`grownR1` (`:356`)**:
      - fill `MintSlot.At` and `Decision.ValidityCapSeconds`;
      - give every one of the `VoteCap` votes a 6-digit `ValidityCapSeconds`;
      - set `RevokedAt` on execution kinds;
      - set the plan flag;
  - `record_test.go:76`: the test copy of `grown()` gets the same changes.
- Tests:
  - round-trip and strict-decode tests for each field;
  - `TestLegacyRecordBytesUnchanged`: every file in `testdata/` (`r1-write*.json`, `drafts/`,
    `plans/`) re-encodes byte-identically;
  - `plan_hash` differs with and without the flag;
  - a header with `pickup_seconds` but no plan flag is invalid;
  - `submitNew` sets 60 for a flagged command job and 0 for a flagged grant;
  - a fully grown record encodes within `R1Reservation`, and a record one byte over it is
    refused.
- Mutants:
  - drop `omitempty` on `pickup_seconds`;
  - `submitNew` ignores the flag;
  - `grownR1` omits the vote caps (killed by the reservation test);
  - validation accepts `revoked_at` on a pending record.
- **Named frozen bump (C5):**
  - `src/approvalplan/testdata/bounds.txt`: the `R1Reservation(r1-write)` value and the
    reservation lines that change;
  - its pin in `TestA1aGoldensUnchanged` (`network_test.go:167`).
  - Reason: SA-9 requires the reservation to cover every mutable field. Otherwise `checkR1Size`
    (`record.go:362`) refuses a vote or Revoke commit as `record_corrupt`.
  - The commit message names both tests and SLC-8.
  - No other line of `testdata/` changes.
- Check: `go test -race -count=1 ./src/approvalplan/...`.

**S3 — core semantics: window, Claim at pickup, cap.**
- Files:
  - `clock.go`:
    - the pickup branch in `windows`, `StepWindows`, `ClaimEnd` and `LastEnd`;
    - the sync cap kept;
  - `claim.go`:
    - `MintSpec`;
    - the acceptance band and `Stale`;
    - the `minted_at` write;
    - the repeat-Claim check;
    - `SignedAt` and `ValidityCap` in the answer;
  - `apply.go`:
    - `Apply` keeps `MintSpec` (`:316`);
    - the `vote()` cap;
    - the `decide()` minimum;
    - the `Detail` token;
  - `view.go:157`: `GrantExpiresAt`;
  - `grant.go:24`: `AcquireGrant`;
  - `jobnext.go:234`: `stepTTL` takes the cap from `SignerAnswer`. This adds a field to
    `SignerAnswer`; existing JobNext tests do not change.
- Tests:
  - (a) A pickup record claimed 50 s after the decision has windows `claim + 60`.
  - (b) A pickup record still unclaimed at `decided_at + 60` gets Clock's `window_closed`.
  - (c) Legacy records behave as before (table).
  - (d) Cap 15 on a 60 s write gives 15. Cap 120 on a mixed 60/300 job gives 60 and 120.
  - (e) Vote caps of 30 and 15 give 15. Caps of 30 and none give 30.
  - (f) Each of these is `invalid_request`: a capped Deny, a cap that is not a preset, a cap on
    a legacy execution record.
  - (g) A 4 h grant with a 1 h cap is not live at +1 h, in both `GrantLive` and the `Held`
    deadline.
  - (h) A pre-mint spec 6 s old gives `MintRequired{Stale}`. One 4 s old is accepted.
  - (i) A repeat Claim with `minted_at` more than 5 s ahead gives Erase and `expired`.
  - (j) A `statetest` property: for every reachable pickup record that is claimed and not sync,
    `claim_end` equals the gate `Exp` of the last leg. For sync records,
    `claim_end ≤ created_at + 310 s`.
  - (k) JobNext's `Held` nominal is 15 for a capped answer.
- Mutants:
  - the window base for pickup records is `DecidedAt` (kills a and j);
  - `min` becomes `max` (kills d and e);
  - `GrantExpiresAt` ignores the cap (kills g);
  - the pickup `claim_end` uses TTL (kills b);
  - the lag bound is dropped (kills h);
  - the repeat check reads `DecidedAt` (kills i);
  - `stepTTL` ignores the cap (kills k);
  - `Apply` drops `MintSpec` (kills the S6 envelope test and a).
- Must not change: existing cases in `clock_test.go`, `claim_test.go`, `decide_test.go` and
  `jobnext_test.go`, and existing `statetest` rows. Additions only.
- Check: `go test -race -count=1 ./src/approvalplan/...`.

**S4 — core revoke and the live view.**
- Files:
  - `apply.go`: `Revoke{By}`, `revoke()`, `MintReasonRevoked`, the operator;
  - new `live.go`.
- Tests:
  - each row of the §3.4 table;
  - an unclaimed revoked record is `settled`, and a claimed revoked one is `awaiting_report`;
  - the event from `Revoke{}` on a grant is byte-identical to today's;
  - `LiveEntry` for each state;
  - pending, denied, final-reported and revoked records are not listed;
  - a record past `claim_end` that Clock has not yet committed is not listed once the caller
    applies Clock.
- Mutants:
  - revoking an unclaimed record writes no mint error;
  - no Erase when bytes are held;
  - `LiveEntry` lists pending records;
  - the operator is set when `By` is empty.
- Check: same as S3.

**S5 — approvalwire.**
- Files: `wire.go` (`ClaimAnswer` fields, checks, `validMintReason`), plus the draft and plan
  pass-through.
- New fixtures, local and hosted:
  - `claim-signatures-pickup.json`;
  - `claim-materialization-revoked.json`;
  - `submit-draft-pickup.json`.
- Tests:
  - the fixtures round-trip byte-identically;
  - `signed_at` on a non-signatures status is refused;
  - a cap that is not a preset is refused.
- Mutant: drop the check that `signed_at` appears only with signatures.
- Must not change: existing files in `src/approvalwire/testdata/` and the `TestWireFrozen_*`
  tests.
- Check: `go test -race -count=1 ./src/approvalwire/...` and FROZEN-HOSTED.

**S6 — local signer.**
- Files:
  - `lifecycle/deps.go`: `Minter`'s `MintSpec`, and `Notification` gains `PickupSeconds` and
    `MinEffTTL`;
  - `mutations.go`: `claimLocked` passes the spec, plus `RevokeRecord`;
  - `ListLive`, which applies Clock;
  - `lifecycle/snapshots.go`: the multi-use revoke snapshot kind;
  - `daemon_approvals.go:405-425`: the adapter uses `spec.At` and `spec.TTLs`, and transfer uses
    `signTransferLegsAt` with TTLs;
  - `startup.go:73` `futureDated`: also checks `minted_at`.
- Tests:
  - a pickup Claim 50 s after the vote (inside the 60 s window): the decoded envelope has
    `ts` = the Claim time and `exp = ts + 60`;
  - the capped envelope has `exp = ts + 15`;
  - the legacy Claim golden is unchanged;
  - `RevokeRecord` before a Claim gives `revoked`, and the signer seam records no sign call;
  - `RevokeRecord` after a Claim erases the bytes in the file;
  - `ListLive` across two principals;
  - the revoke snapshot:
    - three items, two taps consume two of them, and the third still works;
    - a reused item is refused;
    - after 5 min every item is refused;
    - it counts as one toward `SnapshotsPerAdmin`;
    - deny-all and cancel snapshot behaviour is unchanged (their existing tests);
  - the startup future-dated check flags a future `minted_at`.
- Mutants:
  - the adapter uses the plan TTLs;
  - the adapter signs at `decided_at`;
  - each item of the revoke snapshot can be consumed twice.
- Must not change: FROZEN-LOCAL and `daemon_sign_at_test.go`.
- Check: `go test -race -count=1 ./pkg/signerkit/ ./pkg/signerkit/lifecycle/...`, FROZEN-LOCAL
  and `make verify-lifecycle-closure`.

**S7 — hosted signer.**
- Files:
  - `approvals_v2_engine.go`:
    - `transact` passes a stale `MintRequired` through (`:226`);
    - `claimOnce` re-mints once and then answers `busy` (`:545-586`);
    - `ApprovalV2Minter.Mint` takes the spec and uses `effTTL`;
    - `SignApproved` and the v1 caller do not change.
  - `approvals_v2_metrics.go:89` `hostedFutureDated`;
  - `sqlitestore/migrations.go` and `migration11.go`;
  - `ListLiveV2`;
  - `human_handlers.go`:
    - `GET /ui/live`, which applies Clock;
    - `POST .../revoke`, with the in-transaction role check and `cancelStepUp`;
    - the vote cap;
    - detail JSON gains `pickup_seconds`, `validity_cap_seconds`, `minted_at` and `revoked_at`;
  - the operator on `revoked` in `approvals_v2_worker.go:383-410`.
- Tests:
  - a hosted pickup Claim with a fixed clock gives `ts` = the Claim time;
  - a stale spec twice gives the `busy` golden envelope, and the row is unchanged;
  - a stale spec once re-mints, and exactly one set leaves;
  - revoke:
    - the user row was deleted after login: 403;
    - a bad Origin is refused;
    - a pending record: 409;
    - approved and unclaimed: `nothing_signed`, and the machine Claim answers `revoked`;
    - under `--require-step-up`:
      - no code: 401;
      - a valid code: 200, and the grace opens;
      - a second revoke inside the grace needs no code;
      - an already-not-live record spends no code;
    - `busy` contention (file-backed, a held `BEGIN IMMEDIATE`) gives 503 and the row is
      unchanged;
  - `/ui/live` lists only approved live rows;
  - `EXPLAIN QUERY PLAN` uses `idx_approvals_v2_live`;
  - the cap reaches the decision.
- Mutants:
  - the revoke role check is skipped (killed by the deleted-user test);
  - a lookup error is treated as allowed;
  - the step-up check is skipped;
  - `ListLiveV2` drops the `approved` filter;
  - the minter ignores the cap;
  - `transact` masks a stale spec (killed by the re-mint test).
- **Named frozen bump (C5):**
  - `TestMigrationLedgerRejectsNameAndFutureVersionDrift`: its future version goes from 11 to 12
    (`sqlitestore/policy_migration_test.go:171`).
  - The same bump in `TestClearTOTPLockoutRefusesNewerSchema` (`totp_lockout_test.go`) and in
    `TestClearTOTPLockNewerSchema`
    (`src/signer-server/cmd/sshgate-signer-server/clear_totp_lock_test.go`).
  - Reason: migration 11 exists. The precedent is Migrations 9 and 10.
  - Grep every literal schema pin first.
- Check: `go test -race -count=1 ./pkg/signerkit/hosted/... ./pkg/signerkit/sqlitestore/... ./src/signer-server/...`,
  FROZEN-HOSTED and `make verify-no-sqlite-local verify-no-humanauth-local`.

**S8 — clients accept v0.4 answers (the flag is still off).**
- Files:
  - `src/executor/execute_linux.go:408-455`;
  - `src/mcp/tools/sync.go:595-660`;
  - `jobplan` `VerifyTransferLegs`, `runner.go:114` and `transfer.go:254`, all using
    `effTTL`;
  - the MCP denial mapping:
    - `revoked`: "The approver revoked approval request <id> before it ran. Nothing ran. Do not
      resubmit; ask the user." Use the existing materialization-error denial constructor.
    - the signer-first sentence on Submit `invalid_request`.
- Tests:
  - the executor and sync each accept a pickup set with `ts = signed_at`, and refuse one with
    `ts = decided_at`;
  - a pickup draft with no `signed_at` is refused;
  - `exp = ts + 15` is accepted only together with cap 15;
  - `HoldWindows` and `Acquire` get `signed_at + effTTL` with nominal `effTTL`;
  - the existing legacy tests do not change.
- Mutants:
  - the executor compares `ts` to `DecidedAt` for a pickup draft;
  - sync drops the cap from `end_k`;
  - the runner's `Acquire` uses the uncapped TTL.
- Must not change: FROZEN-MCP, and the K16 and JobNext tests.
- Check: `go test -race -count=1 ./src/mcp/... ./src/executor/...`, FROZEN-MCP and
  `make verify-mcp-closure verify-executor-closure`.

**S9 — Telegram UI.**
- Files:
  - `telegram_v2.go`:
    - the cap rows;
    - the pickup line, on pickup records only;
    - `approvalStatusText` handles `revoked`;
  - `telegram_v2_callback.go:46,64`: `/live`, `/revoke`, and the `v:a<i>` and `v:k` parsers;
  - `telegram_v2_commands.go`: `handleLive` and `handleRevoke`;
  - `daemon.go`: wiring.
- Tests:
  - the parser table:
    - accepted: `v:a:`, and `v:a0` to `v:a3`;
    - refused: `v:a4`, `v:a00`, a 65-byte callback, and a `v:k` with a 12-character record
      handle;
  - every callback that is built is ≤ 64 bytes;
  - a "valid 15 s" tap gives decision cap 15;
  - `/live` shows the right time left with a fake clock;
  - a revoke tap edits only its own line, and the other buttons still work;
  - a non-allowlisted user or a group chat is refused;
  - **the card for a legacy record is byte-identical to today's fixture** (C4), and it has no
    cap rows.
- Mutants:
  - the parser maps `v:a1` to preset 0;
  - cap rows or the pickup line appear on a legacy record;
  - `/live` skips the allowlist gate.
- Must not change: the `src/approvalreview` fixtures, the snapshot bytes and `TestDaemon_*`.
- Check: `go test -race -count=1 ./src/signer/... ./src/approvalreview/...` and FROZEN-LOCAL.

**S10 — hosted refapp UI.**
- Files: `app.js` `renderV2Review` (`:274`), `request.html`, `request.js` and `pending.js`.
- Tests (Node, `refapp/test/approvals.test.js`):
  - a pickup v2 record shows the pickup text;
  - a legacy v2 record's output is unchanged, and so is v1 `renderCommand`;
  - the select posts the cap;
  - Revoke works, including the step-up box on 401, and shows both §6 wordings;
  - the live list uses text nodes only.
- Mutant: `renderV2Review` never shows the pickup text.
- Must not change: `TestAssetsEmbedded`, `TestAssetsSelfContained`, `TestHTMLHasNoInlineScript`,
  `TestCommandRenderingSafetyIsPinned` and `TestPolicyAssetsHaveOnlyTextNodeDataSinks`.
- Check: `make test-refapp-js` and `go test ./pkg/signerkit/hosted/refapp/...`.

**S11 — turn the flag on.**
- File: the `jobplan` draft builder (the `draft.go:104` region). It sets `MintAtPickup = true`
  for execution kinds.
- Tests: an end-to-end run with the local lifecycle and a fake clock:
  - approve, wait 50 s, run;
  - `gate.Verify` at a fixed `now` admits the envelope;
  - the record has `pickup_seconds: 60`;
  - a capped approve runs with `exp − ts = 15`.
- Mutant: the builder never sets the flag.
- Check: `make test-integration` and FROZEN-MCP.

**S12 — docs, srcmut, phase end.**
- Files:
  - `scripts/srcmut/sets/v04-slc.json`;
  - `docs/THREAT-MODEL.md`;
  - `docs/approval-architecture.md`;
  - `src/signer-server/README.md`;
  - `CHANGELOG.md` (the features, signer-first upgrade and no downgrade);
  - `docs/BUILD-PLAN.md`;
  - **`docs/install-step-by-step.md`**, a new "Upgrading to v0.4: signer first" section beside
    the v0.2.0 one (`:812`). It covers:
    1. Upgrade `sshgate-signer-telegram`, or `sshgate-signer-server` on hosted.
    2. Restart it.
    3. Then upgrade `sshgate-mcp` and `sshgate-executor`.
    4. A v0.4 MCP refuses to submit against an older signer.
    5. Do not downgrade a signer while v0.4 approvals are live.
  - `AGENTS.md`: one line saying that `materialization_error` `revoked` means a human revoked
    the request, so do not resubmit.
- Phase-end check:
  - STD;
  - the three frozen selectors;
  - `make test-srcmut SRCMUT_WORKERS=4`, with every mutant killed;
  - `make test-integration-strict`, 8/8;
  - `make preflight`;
  - the pii-audit gate before any push.

**Reviews.**
- A fresh review after S4, after S7 and at the end of the phase.
- The second strong model reviews S3, S7, S8 and S11.

## 8. Trust-boundary analysis

**T1. Attacker with the agent's MCP.**
- It cannot:
  - approve;
  - set or raise a cap;
  - lengthen any window (`PickupSeconds` is a signer constant; the flag only chooses legacy or
    pickup, and `plan_hash` binds that choice);
  - list or revoke anything other than its existing `revoke_grant` (no new tool).
- It gains the choice of when the clock starts, within the 60 s pickup window.
  - The worst case from tap to last admission for a write is 60 + 60 + 30 = 150 s, against
    90 s today.
  - For an update or transfer it is 60 + 300 + 30 = 390 s, against 330 s.
- In return:
  - nothing is signed before pickup, so revoking before pickup is complete;
  - signatures are absent from the signer store during that window;
  - a slow honest executor no longer receives sets that are already stale.
- Clearing the flag gives legacy timing, which is stricter.

**T2. Attacker holding the hosted session.**
- It can:
  - revoke live approvals (DoS);
  - lower caps;
  - read the live list, data that `/ui/audit` already shows.
- Under `--require-step-up`, a revoke needs step-up or the cancel grace, the same as Cancel.
  That closes the stolen-cookie DoS that r1 left open.
- It can widen nothing.

**T3. Telegram.**
- Commands are gated like `/cancel`.
- Buttons are bound to server-side card challenges or revoke-snapshot challenges.
- A callback carries only a handle, a challenge and a preset index.

**T4. Gate.** Unchanged. Every envelope from this slice passes the existing admission rule.

**T5. Hosted pre-mint.**
- A stored `minted_at` is always within `[trunc(now₂) − 5 s, now₂ + 5 s]` of the transaction's
  own reading.
- Clients check `ts == signed_at` exactly.
- When a Revoke races a pre-mint, the bytes are discarded (`approvals_v2_engine.go:574-582`,
  `claim.go:54`).

## 9. Ruled calls

Orchestrator rulings (2026-12-21):

- **C1. No v0.3 fallback; signers upgrade first.** The fallback could not be built, for three
  reasons:
  - v0.3 signers hide the decode cause behind a bare `invalid_request`;
  - the executor persists the flagged draft before Submit;
  - JobNext is frozen.

  The precedent is the v0.2.0 signer-first upgrade.
- **C2. The pickup window is 60 s.** That is today's deadline for an unclaimed write, and both
  reviewers recommended it. Honest pickup takes under 3 s. Making it configurable is deferred
  (F3).
- **C3. Hosted revoke under `--require-step-up` takes Cancel's step-up and its 5-minute grace.**
  This is ADM-L D2. It is not a new owner question.
- **C4. Legacy cards and pages stay byte-identical.** Pickup text appears only on pickup records.
- **C5. Every frozen bump is named with its reason:**
  - `bounds.txt`/`R1Reservation` and `TestA1aGoldensUnchanged` (S2, SA-9);
  - the three migration ledger and schema pins (S7, Migration 11).

Planner rulings (r1's R2, a 120 s pickup constant, is superseded by C2):

- **R1. Pickup mode is chosen by the client for each draft, and `plan_hash` binds it.** Both
  clients pin `ts == decided_at` today, so a switch on the signer side would break v0.3 clients.
- **R3. One cap knob, applied as a minimum.** Per-step caps would be over-design. The minimum
  under quorum respects every approver.
- **R4. The cap is not bound into the hosted vote MAC or the card challenge.** It can only
  shorten, and binding it would change the frozen challenge structure (`vote_challenge.go:20-26`).
- **R5. Telegram revoke takes one tap with no confirm.** A deliberate tap on an
  allowlisted-private chat is already the authentication, and local Telegram has no step-up.
  For hosted, see C3.
- **R6. New UI lines go outside the frozen review snapshot.** The precedent is "Record:".
- **R7. A revoked record that was already claimed answers `expired` on a repeat Claim.** That
  keeps A5's Claim status set closed, and only the mint reason set grows.
- **R8. Hosted grant controls stay out,** because hosted grants fail closed.
- **R9. No gate change and no cooperative per-step probe** (F1).
- **R10. Migration 11 is included.** Hosted keeps records forever by default.
- **R11. The revoke snapshot is a separate, multi-use kind.** Deny-all and cancel snapshots stay
  pending-only and single-use, so their semantics are untouched.
- **R12. `ListLive` applies pure Clock in memory and never commits.** SA-1 rule 3 says views
  write nothing and the tick owns closures.

## 10. Owner questions

None open. r1's pickup-window question is ruled as C2.

## 11. Follow-ups

- **F1.** A cooperative per-step revocation probe in the executor and sync coordinator.
- **F2.** A Revoke button on the approved Telegram card. It needs a new card-edit kind.
- **F3.** A configurable pickup window.
- **F4.** Hosted standing grants, with caps and revoke.
- **F5.** A gate-side revocation check, from the key-custody research.
- **F6.** Show `pickup_ends_at` in `list_pending_approvals` (FROZEN-MCP review).

## 12. Builder notes

- **S3 — `MintRequired{Stale: true}` representation and exported fields:** `Answer.MintRequired`
  is an existing `bool` checked across `approvalplan`, `lifecycle`, `hosted`, and `statetest`,
  so it stays `bool`. `MintSpec` is `{At time.Time, TTLs []int}` (with `Inputs.MintSpec *MintSpec`
  and `Answer.MintSpec *MintSpec`), and stale pre-mint specs are signalled via `Answer.MintStale
  bool` (preserved alongside `MintSpec` in `Apply`). `Answer` also gains `SignedAt time.Time`
  and `ValidityCap int`, `CastVote` gains `ValidityCap int`, `SignerAnswer` gains `ValidityCap
  int`, and `EffectiveTTL(ttl, capSeconds int) int` is exported for S6/S7/S8 reuse.
- **S3 — `stepTTL` file location:** `stepTTL` is defined in `src/approvalplan/jobview.go` and
  called from `src/approvalplan/jobnext.go`, so both files were updated to pass `ans.ValidityCap`.
- **S3 — mixed 60/300 job in test (d):** `CommandJob.validate` (`src/approvalplan/plan.go`)
  enforces that a `signed_admin` step (the only 300 s `command_job` route) must be its job's
  only step, so no valid multi-step `command_job` mixes 60 s and 300 s steps. Test (d) covers
  full `Apply` on a valid mixed `[read, write(20), write(60)]` job with cap 30 (`[20, 30]`),
  single-step 300 s update (`[120]`), and 300 s transfer (`[120, 120]`), plus `StepWindows` /
  `ClaimEnd` directly on `StepTTLs: [60, 300]` with cap 120 (`[60, 120]`).
- **S4 — `MintReasonRevoked` location:** the `MintReason*` constants and `MintSlot.validate`'s
  closed-reason switch live in `src/approvalplan/record.go`, so `MintReasonRevoked = "revoked"`
  was added there alongside the existing reasons (in addition to `apply.go` and `live.go`).
- **S4 — `LiveEntry` signature, `Live` fields, and `Headline` redaction:** `LiveEntry` takes
  `s Settings` (`LiveEntry(rec R1, now Now, s Settings, grantLive bool) (Live, bool)`), matching
  `Class` and `View` so `RecordHandle(RecordKeyOf(h, s.Hosted))` derives the right 16-char
  handle on both local and hosted planes. `Live` carries `RecordHandle`, `Kind`, `Aliases`,
  `Headline`, `ValidityCapSeconds`, `DecidedBy`, `DecidedAt`, `State` (`LiveState`:
  `awaiting_pickup`, `awaiting_claim`, `signed`, `grant`), `ExpiresAt`, `TimeLeft`
  (`time.Duration`, `json:"-"`), `TimeLeftSeconds` (`int64`), and `GateSkewNote` (`bool`, true
  for `signed`). `liveHeadline` prefers pre-redacted `ReviewSnapshot` segments (using
  `HiddenMarker` so secrets in `Plan` never leak into `/live` or `/ui/live`) and falls back to
  printable-ASCII neutralized `Plan` fields when a snapshot omits them, bounded to
  `MaxLiveHeadlineBytes` (120 bytes) without splitting escapes or markers.
- **S4 — `Revoke` non-clock guards:** `change.revoke` keeps non-clock grant semantics (SA-1
  rule 3.1; does not require `Inputs.GrantLive` so existing `Apply` callers remain unchanged),
  also returns `not_live` for shed records and prior-epoch grants (`c.epoch != ""` and
  `Decision.Epoch != c.epoch`), and refuses a non-empty `Revoke.By` that fails
  `ValidOperatorID` with `invalid_request`.
- **S5 — `ClaimAnswer` validation and fixture filenames:** `ClaimAnswer` appends `SignedAt`
  (`json:"signed_at,omitempty"`) and `ValidityCapSeconds` (`json:"validity_cap_seconds,omitempty"`)
  after `Signatures` so all legacy responses encode byte-identically. `validateClaimAnswer` /
  `validateSignatures` refuse `signed_at` and `validity_cap_seconds` on non-`signatures`
  statuses, require `signed_at` to be a non-zero UTC time when present, and require
  `validity_cap_seconds` (when non-zero) to be in `approvalplan.ValidityCapPresetsExec` and
  paired with `signed_at != nil` (since execution caps exist only on pickup records, §3.1/§3.2).
  The six new fixtures follow the existing `testdata/{local,hosted}` prefix convention:
  `local/{response-claim-signatures-pickup,response-claim-materialization-revoked,request-submit-draft-pickup}.json`
  and `hosted/{response-claim-signatures-pickup,response-claim-materialization-revoked,body-submit-draft-pickup}.json`,
  with `claim-signatures-pickup` carrying both `signed_at` and `validity_cap_seconds: 15`.
- **S6 — `lifecycle.Minter` signature across dependents & local Claim wire wiring:**
  `hosted.ApprovalV2Config.Minter` uses `lifecycle.Minter`, so changing `Minter.Mint` from
  `time.Time` to `approvalplan.MintSpec` in S6 also updated the method signatures in
  `pkg/signerkit/hosted/approvals_v2_engine.go` (forwarding `probe.MintSpec` and `spec.At` while
  leaving hosted `effTTL`, `inputs.MintSpec`, and stale-spec re-minting for S7) and test
  adapters across `lifecycle`, `signerkit`, `hosted`, `src/signer`, `src/executor`, and `tests/`.
  `dispatchApproval` in `pkg/signerkit/daemon_approvals.go` now populates `ClaimAnswer.SignedAt`
  and `ValidityCapSeconds` on local socket `Claim` responses when set (legacy responses stay
  byte-identical). `approvalMinter.Mint` validates `spec.At` and per-leg `spec.TTLs` fail-closed
  (non-zero, exact count, never widening past plan TTLs, equal transfer leg TTLs) and passes
  `spec.TTLs[0]` into `signTransferLegsAt` without changing `signTransferLegsAt`'s signature or
  `daemon_sign_at_test.go`.
- **S6 — `Engine.ListLive`, `Engine.RevokeRecord`, and revoke-snapshot API:**
  `Engine.ListLive() ([]ap.Live, error)` takes no clock argument and reads `e.now()` internally
  (matching `Engine.Pending()`, `Get`, and `List`, since `TelegramBackend` does not hold the
  engine clock), applies pure `ap.Clock` in memory without committing, and tracks
  `publishedState.grantHeld` so grants whose `Held` deadline has passed before a tick are
  excluded without writing. `Engine.RevokeRecord(handle, by string) (RevokeResult, error)`
  resolves via `resolveAdminLocked` (`admin.go:11`) and returns
  `RevokeResult{Handle, Revoked, NotLive, Effect, SignedAt, ExpiresAt, At}`
  (`RevokeEffectNothingSigned` / `RevokeEffectSignerCopyErased`) so S9 has all §6 formatting
  inputs. Multi-use revoke snapshots are added on `Snapshots` via `Revoke(e, admin, limit)`
  (`RevokeSnapshotLimit = 20`, `ErrNothingLive`, `RevokeSnapshot{ID, Challenge, Items, Total}`)
  and `ConfirmRevoke(admin, id, handle, challenge) (RevokeResult, error)`
  (`RefusedItemUsed = "item_used"`, wrapping `ErrSnapshotExpired`), sharing `SnapshotTTL`,
  `SnapshotsPerAdmin`, `SnapshotsTotal`, `Discard`, and `Invalidate` with strict cross-kind
  isolation from deny-all/cancel snapshots.
- **S7 — hosted Claim wire, audit metadata, UI JSON shapes, and migration9 step-down:**
  - `dispatchApprovalHTTP` (`pkg/signerkit/hosted/approvals_v2_handlers.go`) now populates
    `ClaimAnswer.SignedAt` and `ClaimAnswer.ValidityCapSeconds` on `ClaimSignatures` answers
    when set (matching S6's local `dispatchApproval`; legacy responses stay byte-identical).
  - `hostedApprovalMetadata` (`pkg/signerkit/hosted/approvals_v2_worker.go:383-407`) already
    appends `{operator:<id>}` to `Transition` (and `AuditCall.Lifecycle`) for any outbox event
    with `event.Operator != ""`, including `EventRevoked`, matching `lifecycle/flush.go`; no
    edit to `approvals_v2_worker.go` was needed, and S7 verifies the flushed
    `approval-revoked{operator:<id>}` audit lines in `slc_hosted_test.go`.
  - `GET /ui/live` returns `200 {"live": [...]}` (array of `ap.Live` with `decided_by` and
    `aliases` neutralized via `approvalreview.NeutralizeText`). `POST /ui/v2/request/{handle}/revoke`
    returns `200 {record_handle, revoked: true, effect: "nothing_signed" | "signer_copy_erased",
    signed_at?, expires_at?}` (`signed_at` and `expires_at` omitempty, populated only for
    `signer_copy_erased` so S10 can render both §6 wordings without an extra fetch), and is
    registered as `guardStepUp` in `stepup_closure_test.go`.
  - `handleVote` probes `ap.Apply` for `answer.Code != ""` before step-up and maps
    `ap.CodeInvalidRequest` to HTTP 400 in `voteV2Error` so invalid `validity_cap_seconds`
    refuses cleanly without spending a step-up code.
  - Alongside the three C5 named future-version bumps (`11 -> 12`),
    `TestMigration9UpgradeCascadeWayBack` (`pkg/signerkit/sqlitestore/migration9_test.go`)
    steps down v11 (`idx_approvals_v2_live`) before v10 and v9's way-back, following
    Migration 10's precedent (`0f12857`).
- **S8 — additive `jobplan` cap APIs, denial mapping location, and strict legacy/pickup checks:**
  - To leave every existing K16 and legacy `jobplan`/`executor` test untouched, `Runner` and
    `TransferRunner` add `HoldWindowsWithCap(sentAt, windows, capSeconds)` and `jobplan` adds
    `VerifyTransferLegsWithCap(draft, base, capSeconds, sigs)`; `HoldWindows` and
    `VerifyTransferLegs` delegate with `capSeconds = 0`. `TransferLegs` adds `capSeconds int`
    (zero-valued for legacy legs so `TestVerifyTransferLegs` struct equality is unchanged) and
    `TransferRunner.Run` re-verifies with `VerifyTransferLegsWithCap`.
  - `TestNewDenial_ShapePinned` pins denial class/action/retryable shape (not text) while
    `TestNewDenial_A13bTextsPinned` pins static `newDenial` strings, so `denial.go` stays
    untouched. Both S8 denial mappings live in `src/mcp/tools/sync.go`: `ClaimMaterializationError`
    with `MintReasonRevoked` calls the existing `j.end(VerdictSignerUnreachable, ...)` constructor
    with the S8 revoked sentence, and Submit `CodeInvalidRequest` appends `"If the signer is older
    than this client (v0.4), upgrade the signer first."` across command, transfer, and grant
    submit refusal branches without changing denial classes or shapes.
  - Both clients (`execute_linux.go` and `sync.go`) refuse non-nil `signed_at` or non-zero
    `validity_cap_seconds` on legacy drafts (`!MintAtPickup`) as `signer_incompatible`, and
    executor `acceptSignatures` sets `answer.ValidityCap` so `JobOnAnswer`/`JobNext` and
    `Runner`/`TransferRunner` all acquire `Held` with nominal `effTTL`.
- **S9 — `CallbackReadiness.Kind`, parser compatibility, daemon wiring, and `/live` line edits:**
  - Added `Kind ap.Kind` to `lifecycle.CallbackReadiness` (`pkg/signerkit/lifecycle/legacy.go`,
    populated in `Engine.CallbackReadiness` at `notify.go`) so `castApprovalCallback` resolves
    preset indices `v:a0`..`v:a3` against `ValidityCapPresetsExec` vs `ValidityCapPresetsGrant`
    from the record's persisted kind (restart-safe, without altering `Engine`'s external API or
    any `CallbackReadiness` test). Forged out-of-range presets (e.g. `v:a3` on a grant) refuse as
    `"invalid request"`, and forged `v:a<i>` on legacy v1 requests force refusal.
  - Kept `parseApprovalCallback`'s 4-return signature (delegating to `parseApprovalVoteCallback`)
    so `TestApprovalCallbackGrammar` stays untouched while `parseApprovalCallback` also accepts
    `v:a0`..`v:a3`; `parseRevokeCallback` validates 50-byte `v:k:<snap12>:<rec16>:<chal16>` and
    both parsers enforce the 64-byte Telegram callback limit.
  - No edit to `pkg/signerkit/daemon.go` was needed: `ApprovalRuntime` already satisfies
    `ApprovalCallbackRuntime` (`Current`, `ResolveAdmin`, `Snapshots`, `Legacy`) and
    `AttachApprovalCallbacks` registers `/live` and `/revoke` automatically behind the E64 gate.
  - `/live` tracks its per-snapshot rendered lines and button rows in a bounded map on
    `telegramApprovalCallbacks` (capped at `lifecycle.SnapshotsTotal`) so each `v:k` tap
    deterministically edits only the tapped line in place with the §6 wording (computing the
    signed-copy stop-by time as `ExpiresAt + sigwire.MaxClockSkew` in UTC and ceiling remaining
    seconds) and removes only that row's button while keeping all other lines and buttons valid;
    a `RefusedItemUsed` re-tap answers `"already not live"` without retiring other buttons.
- **S10 — `pending.html`/`app.css` additions, TTL extraction, §6 upper bound, and `page()` stub:**
  - Added the `#live-section` markup (`<h2>Live approvals</h2>`, `#live-status`, `#live-step-up`
    with TOTP + passkey controls, `#live-list`) to `pkg/signerkit/hosted/refapp/assets/pending.html`
    and styled `<select>` alongside `input[type=text]` in `app.css` so the live-approvals panel
    and `request.html`'s "Valid for" select render cleanly in the embedded UI.
  - Because `uiV2Request` carries `pickup_seconds` and `validity_cap_seconds` without a separate
    TTL array, `app.js` (`v2SignedTTLs`/`v2MaxTTL`/`v2PickupText`) reads signed step TTLs from
    the renderer-authored `approvalreview.View` headings (`Command N/M [...] ttl=<N>s sha256=...`)
    and transfer leg notes (`Signed SEND/RECV leg ... ttl=<N>s (signer-built)`), offering only
    `ValidityCapPresetsExec` entries strictly below the largest `TTL_k` and keeping legacy v2 and
    v1 `renderCommand` output byte-identical (C4).
  - `formatRevokeResult` formats UTC `hh:mm:ss` timestamps and computes `(at most N s)` from
    `expires_at + 30 s - signed_at` (matching S9's server-clock-absent upper bound) so client
    browser clock skew can never understate the gate admission window.
  - Extended `approvals.test.js`'s `page()` fetch stub to route `GET /ui/live` to `liveResult` /
    `liveGets` so every existing pending pagination assertion remains untouched and unweakened.
- **S11 — `newDraft` site, pre-v0.4 test fake updates, and untagged E2E placement:**
  - Setting `MintAtPickup: kind.ExecutionApplicable()` in `newDraft` (`src/mcp/jobplan/draft.go`)
    enables pickup for every execution-applicable draft (`BuildRun`, `BuildBatch`, `BuildRevoke`,
    `BuildUpdate`, `BuildTransfer`) while keeping `BuildGrant` (`standing_grant`) non-pickup.
  - Pre-v0.4 unit-test fakes that emulate a v2 signer (`hookApprovals.Claim` in
    `src/mcp/livelog_hook_test.go`, `fakeApprovals.Claim` in `src/mcp/tools/parity_v2_test.go`,
    `commandClaim` in `src/executor/execute_linux_test.go`, and
    `commandLifecycleAdapter.Claim` / `commandMinter.Mint` in
    `src/executor/execute_lifecycle_linux_test.go`) were updated to return `SignedAt` (and
    forward `ValidityCapSeconds` / sign at `spec.At` and `spec.TTLs`) for pickup drafts; two S8
    legacy refusal subtests (`src/mcp/jobplan/slc_clients_test.go` and
    `src/executor/slc_clients_linux_test.go`) now explicitly clear `MintAtPickup = false` on
    their legacy fixtures instead of relying on the old builder default. No frozen test or golden
    changed.
  - `tests/integration/slc_pickup_test.go` is placed untagged (matching `hosted_proxy_test.go`,
    no Docker required) so `TestSLCPickupEndToEnd` and `TestSLCLocalLifecycleGrantStaysNonPickup`
    run in `go test ./tests/integration/...`, `make test`, `make test-integration`, and
    `scripts/srcmut` (S12), alongside `TestDraftBuilderSetsMintAtPickupByKind` in
    `src/mcp/jobplan/slc_pickup_flag_test.go`.
- **S12 — `scripts/srcmut` marker instrumentation, leaf subtests, and S10 JS mutant scope:**
  - `scripts/srcmut` requires every declared `red` entry to be a leaf test (no child `t.Run`
    subtests) emitting exact `MUTATION-EFFECT <marker>` failure lines on the mutated run and
    zero markers on baseline. Because S2–S11 SLC Go tests had assertions without
    `MUTATION-EFFECT` markers (and three tests checked assertions in a parent body alongside
    sibling `t.Run` subtests), S12 adds `MUTATION-EFFECT` failure lines to the non-frozen
    S2–S11 SLC tests only (`slc*_test.go`, `statetest/pickup_test.go`, `migration11_test.go`)
    and wraps the parent bodies of `TestPickupRepeatClaimFutureMintedAt`,
    `TestRevokeSnapshotMultiUsePerItemAndExpiry`, and `TestHostedPickupClaimFixedClockAndCap`
    into leaf subtests without removing or weakening any assertion or touching any frozen test
    or golden.
  - `scripts/srcmut/sets/v04-slc.json` carries 39 Go mutant entries across 12 `P-SLC-*` IDs
    covering every Go mutant in S2–S9 and S11 (including dual-site splits for `min`→`max` in
    `EffectiveTTL` and `minValidityCap`, `Apply` drops `MintSpec` in `approvalplan` and
    `signerkit`, pickup window `DecidedAt` in `approvalplan` and `statetest`, `Acquire`
    uncapped TTL in `Runner` and `TransferRunner`, Telegram legacy pickup line and cap rows,
    and draft-builder `MintAtPickup` in `jobplan` and `tests/integration`). The S2
    `grownR1`-omits-vote-caps mutant targets `worst-command_job` (`VoteCap = 320`), where
    omitting vote caps breaks `R1Reservation`, whereas `n = 1` (`VoteCap = 64`) stays within
    the reservation's fixed slack. The S6 local-minter-signs-at-`decided_at` mutant targets
    `pkg/signerkit/lifecycle/mutations.go` (where `before.Header.Decision.DecidedAt` sits
    beside `spec.At`) and is killed end-to-end by `pkg/signerkit`'s envelope verification test.
  - S10's JS mutant (`renderV2Review` never shows pickup text in `app.js`) cannot live in
    `scripts/srcmut/sets/v04-slc.json` because `scripts/srcmut` strictly enforces `.go` files
    in a Go test binary's dependency closure (matching `adml.json`, which omits refapp JS
    mutants); it is verified out-of-place via a temporary `REFAPP_ASSETS` copy with
    `node --test pkg/signerkit/hosted/refapp/test/approvals.test.js` failing solely with
    `MUTATION-EFFECT ui-pickup-text-missing`.
  - `.gitleaks.toml` adds one anchored, path-scoped allowlist entry for the synthetic erase
    sentinel `SSHGATE_SIG_v1_unique_erase_probe_bytes_9f8e7d6c5b4a` in
    `pkg/signerkit/lifecycle/slc_local_linux_test.go:20` (introduced in S6 `8c38f69`), which
    otherwise tripped `generic-api-key` during `make gitleaks` / `make preflight`.
  - Updated the pre-v0.4 `e2eSigner.Claim` test double in
    `src/gate/cmd/sshgate-gate/xfer_e2e_test.go` (missed in S11 when `BuildTransfer` enabled
    `MintAtPickup: true`) to populate `ClaimAnswer.SignedAt` when `s.plan.MintAtPickup` is set,
    restoring `TestXferE2E_GrepTheLogs` in `make preflight`.
- **Review round 1 — F2 local `ListLive` ordering ruling:** local `Engine.ListLive()` /
  `listLive()` (`pkg/signerkit/lifecycle/live.go`) sorts live standing grants
  (`KindStandingGrant`) ahead of execution-applicable records, preserving the existing
  shortest-time-left (`TimeLeft`, `ExpiresAt`, `key`) order within each group. Because Telegram
  `/live` shows at most 20 items (`RevokeSnapshotLimit`), sorting grants first prevents an agent
  from burying a live standing grant behind 20+ short-lived records. The hosted engine is
  unchanged because hosted signers serve no standing grants (R8).
