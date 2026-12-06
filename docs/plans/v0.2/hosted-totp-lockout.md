# Hosted TOTP lockout and step-up on cancel (lane ADM-L)

**Status: built and merged into the integration branch** (`007ccda`), from `wi2/adml` (cut from
the integration branch after ADM merged, 79ac7f4).
- Committed: L1a `signerkit: per-account TOTP attempt buckets in migration 9 (ADM-L L1a)`; L1b
  `hosted: TOTP checks go through the per-account buckets (ADM-L L1b)`; L1c `signer-server:
  --clear-totp-lock and the lockout docs (ADM-L L1c)`; L2 `hosted: a cancel's code opens a
  5-minute cancel grace for that session (ADM-L L2, owner D2 = A)`; review fix round 1 `hosted:
  signed-in step-ups get their own limiter table; lockout review fixes (ADM-L fix round 1)` (the
  separate signed-in limiter, ruling R-L5b, and the reviews' small items).
- Reviewed: two independent reviews of L1, then a re-check of L2 and fix round 1: GO, with two
  new P3s (§10).
- Not built: L3 (a passkey-registration control), by owner decision D1 = B.
- Step O (§6): done except the source-mutant set `scripts/srcmut/sets/adml.json`.

It closes the hosted-admin design's follow-up "login lockout and step-up on cancel" (residual R5 in
[hosted-admin-bootstrap.md](hosted-admin-bootstrap.md) §3.10 and §9) and the v0.2 release-gate line
for it in `docs/BUILD-PLAN.md`. Paths with no directory are in `pkg/signerkit/hosted/`.

## 0. Summary

- **Two buckets per account, kept in `state.db`.** `signin` (login, TOTP verify) and `session`
  (enroll, passkey register, vote, policy vote, both cancels). Each holds 10 tries and gets one back
  every 2.4 h. A wrong code spends a try; a matching code spends nothing; an empty bucket refuses
  every code, right or wrong, with 429. A stranger can only spend `signin`, so a sign-in lock never
  stops a person who is already signed in from denying or cancelling.
- **Odds.** Guessing one known account's code falls from about 5% a day to at most 1.1% a year per
  bucket. The longest honest wait is 2.4 h, and `--clear-totp-lock <account>` ends a lock offline.
- **One transaction per attempt.** The time step is matched in memory; then one `BEGIN IMMEDIATE`
  reads the bucket, refuses if it is empty, consumes a matched step or counts a wrong code. No
  refund.
- **Cancel takes the vote's step-up** when it would change a pending request and step-up is on. One
  verified code covers that session's cancels for 5 minutes (owner decision D2 = A).
- **No passkey control in v0.2** (owner decision D1 = B): nobody escapes a sign-in lock except
  through `--clear-totp-lock`.
- **Cost.** Migration 9 and one named frozen-test bump. No change to the machine wire, audit, the
  local signer or the MCP.

## 1. Before this lane

- **Six callers, one check** (`VerifyTOTP` in `auth.go`): login, verify, enroll, passkey register
  begin, vote step-up and policy-vote step-up. Three time steps are accepted, so one guess wins with
  p = 3 × 10⁻⁶.
- **The only limit was in memory** and lost on restart: 12 a minute per (scope, address) and per
  (scope, name). A right code was consumed in its own upsert; a wrong code wrote nothing.
- **Cancel had no step-up.** The reference UI registers no passkey: it only signs in with one.

## 2. Lockout

**2.1 Key: (account, class).** The account is `users.id` (login resolves it from the name; a
step-up takes it from the session). Not the typed name (attacker-chosen rows; an unknown name keeps
its 401 and writes nothing), not the address (it rotates, and NAT puts bystanders behind one), and
not (account, address) (that multiplies the budget). Two classes, because a `signin` hit only yields
a session, which is worth nothing to someone who already holds one; the guessing bound per class is
unchanged.
- `signin`: `POST /auth/login`, `POST /auth/totp/verify`.
- `session`: everything through `StepUp`, which always passes `session`.

**2.2 The bucket.** Size 10, one try back every I = 2.4 h (8,640 s); the constants live in
`auth.go` and reach the store as `TOTPBucket{Size, Refill}`, so the store holds no policy. A row
stores `full_at` (when the bucket is full again) and `seen_at` (server time of its last write).
With d = `full_at` − now:
- tries left = 10 − ⌈max(0, d) / I⌉; the bucket is empty when d > 9·I; `Retry-After` = d − 9·I;
- a counted wrong code sets `full_at` = max(`full_at`, now) + I, so it never passes now + 10·I;
- a match leaves the bucket as it is. Refilling on a match would let each honest sign-in refill an
  attacker's tries;
- a malformed code (not 6 ASCII digits after trimming) is refused as before and never reaches the
  store; it cannot match, and the vote page's first click sends no code;
- a replayed step (matched, but at or below the last consumed step) is not counted and answers 401
  as before: it was a real code, and counting it would punish an honest double tap.

**2.3 Arithmetic.** Over any span T a class answers at most 10 + ⌊T/I⌋ wrong codes, whatever the
addresses, routes or concurrency. P(win) ≈ 1 − e^(−pn).

| Span | Before (12/min, no lock) | Bucket bound, per class |
|---|---|---|
| 1 hour | 720 tries, 0.22% | 10 tries, 0.003% |
| 1 day | 17,280 tries, 5.1% | 20 tries, 0.006% |
| 30 days | 518,400 tries, 79% | 310 tries, 0.093% |
| 1 year | 6.3 M tries, about 100% | 3,660 tries, 1.09% |

- Six known names give about 6.5% a year that some account falls by `signin`.
- A stolen one-hour session gets at most 10 `session` tries (p ≤ 3 × 10⁻⁵), against 1,440 (0.43%)
  before, where a right code on `/auth/totp/enroll` rotated the factor: a takeover with no reset.
- Holding someone's `signin` empty costs 10 requests, then one per 2.4 h (10 a day).

**2.4 Flow in `VerifyTOTP(ctx, userID, code, class)`.**
1. Load the factor (not enrolled: `ErrTOTPNotEnrolled`, as before). Then the form check (trim,
   exactly 6 ASCII digits, else `ErrAuthFailed` with no store call). The form check comes after the
   factor load, so "not enrolled" keeps its meaning for a malformed code.
2. Compare all three steps in memory with no early exit, keeping the first match
   (`matchTOTPStep`), so the timing does not tell which step matched.
3. One store call, `AttemptTOTP(ctx, userID, class, secret, matched, now, bucket)`, returning
   `Accepted`, `Replay`, `Counted{TriesLeft}` or `Locked{Until}`. Only `Accepted` returns nil. A
   store error accepts nothing (fail closed); an error before COMMIT changed nothing and keeps the
   driver's busy code, so `SQLITE_BUSY` is still seen as busy.
4. Errors: `*TOTPLockedError{Class, Until, Started}` matches the new `ErrTOTPLocked`;
   `*TOTPWrongCodeError{Class, Count}` matches `ErrAuthFailed`, so every existing `ErrAuthFailed`
   branch keeps its answer. The counted code that empties the bucket returns
   `TOTPLockedError{Started: true}`.

**2.5 Store.**
- `store.Store` gains `AttemptTOTP` and loses `ConsumeTOTPStep`, so no path can consume a step
  without the count. The consume upsert moves inside `AttemptTOTP`'s transaction with the same
  secret binding.
- **Migration 9, `totp_lockout`** (reserved for this lane): `user_id TEXT NOT NULL REFERENCES
  users(id) ON DELETE CASCADE`, `class TEXT NOT NULL CHECK (class IN ('signin','session'))`,
  `full_at INTEGER NOT NULL`, `seen_at INTEGER NOT NULL`, `PRIMARY KEY (user_id, class)`. At most
  two rows per account; no sweep.
- **Clock step back.** If `seen_at` is more than 15 s ahead of now, the clock stepped back: shift
  both columns back by the gap and persist that in the same transaction, so a lock runs at most
  2.4 h from the first read after the step. Up to 15 s ahead is a racing attempt, judged at
  `seen_at` with no shift (the slack covers the two 5 s busy waits).
- **`AttemptTOTP`:**
  1. A plain read outside any transaction. If the bucket is empty and no shift is due, return
     `Locked` without taking the write lock, so hammering a locked account cannot make the
     approvals store busy.
  2. Else `BEGIN IMMEDIATE`; read the row through the transaction; apply the shift. Empty: commit
     the shift if any, return `Locked`.
  3. A matched step: run the consume upsert; `Accepted` if it changed a row, else `Replay`. The
     bucket is untouched.
  4. No match: write `full_at` and `seen_at` = now; return `Counted`, or `Locked{Started}` if now
     empty.
  5. Commit. At most one write transaction per attempt, none for a refusal.
- Inputs are validated: the class is one of the two, the matched step ≥ −1, the bucket size ≥ 1 and
  the refill a whole number of seconds ≥ 1.
- **Offline clear.** `sqlitestore.DB.ClearTOTPLockout(ctx, username)` (a concrete method, not on
  `store.Store`) first validates the migration ledger read-only: a database from before migration 9
  is refused in plain words, and so is a newer, unknown schema. It resolves the name (an unknown
  name is an error), deletes that account's rows and returns the count.

**2.6 Answers and log.**
- **Locked: 429**, `Retry-After` = whole seconds until a try returns, rounded up, at least 1; body
  `{"error":"too many wrong codes; try again later"}`. One helper, `totpRefused`, writes the 429 and
  the log line at every TOTP site; other failures keep their answers. The policy vote checks the
  lock before its `ErrAuthFailed` branch.
- **Busy at the attempt:** nothing was spent, so v2 votes answer 503 "busy — retry", not the old
  "…with a fresh code". Busy after a spent step keeps the fresh-code text.
- **Log.** Each counted wrong code writes one line through the server logger:
  `auth: totp wrong code account=%q class=<c> count=<n>/10 ip=<address> path=<path>
  server_time=<RFC3339>`, plus `locked_until=<RFC3339>` on the code that empties the bucket. The
  account ID is cut to 128 bytes before quoting. At most 10 lines per class in a burst, then one per
  2.4 h. Replays, malformed codes and refusals add none.
- **Names are not secret.** The 429 stays, and the code comments that claimed login does not reveal
  whether a name exists are deleted; THREAT-MODEL states the fact.
- **No audit event.** The audit wire is keyed by request and frozen.

**2.7 Passkeys.** Assertions are signatures, not guessable secrets: never counted and never
refused by a bucket. Passkey sign-in therefore escapes a `signin` lock, but only for someone who has
a passkey, and the reference UI cannot register one in v0.2 (D1 = B). A `session` lock still blocks
a passkey holder's step-ups, which are TOTP only.

**2.8 Denial of service and recovery.**
- **The lever.** Anyone who knows a name can hold that account's `signin` empty for 10 requests a
  day. The agent machine learns names in band: poll answers carry `approved_by_user`, which the
  bootstrap sets to the login name. Sessions last an hour, so most of the day this blocks the
  person entirely: sign-in, then approve, deny and cancel.
- **What the classes buy.** A stranger cannot touch `session`: a person already signed in keeps
  deny and cancel.
- **Bounds.** It fails closed; pending requests expire (v1 after 24 h, v2 at their expiry). An
  empty bucket gives one try back 2.4 h after the attacker stops. Every counted code is logged with
  its address.
- **Recovery: `--clear-totp-lock <account>`**, a one-shot flag beside `--bootstrap-admin`. It runs
  after the non-root check, refuses a blank name, is exclusive with account bootstrap,
  `--init-signing-key` and both policy-maintenance flags, opens the existing database without
  creating or migrating it, and prints `totp lock cleared: account="<name>" buckets=<n>`. One
  `DELETE` under SQLite's lock, so it may run while the service runs. No HTTP route reaches it (a
  test pins `main` as its only caller): an admin session is itself the guessable thing.
  `--version` given with it prints the version and clears nothing.
- **Honest failures.** A server clock off by more than 90 s counts every operator's right codes.
  The log's `server_time` shows it; after fixing the clock, clear each account. The reference UI
  clears its code box after every answer except "busy — retry", so a stale code is not resent as a
  wrong one.

## 3. Step-up on cancel (L2, owner decision D2 = A)

- **Routes:** `POST /ui/request/{id}/cancel` (v1 rows) and `POST /ui/v2/request/{handle}/cancel`.
  There is no bulk path: hosted deny-all is v0.3, and the policy plane has no cancel.
- **Bodies** gain `step_up_totp` (v1 `{step_up_totp}`; v2 adds it, `omitempty`); decoding stays
  strict, so `{}` and the old v2 body still decode.
- **Only a cancel that would change state spends a code**, so every refusal comes first:
  - **v1:** role 403, body 400, row 404; a resolved row 409; an overdue row expires and answers 409.
    Only a pending row takes the step-up, then the unchanged `CancelLegacy`; a busy step-up
    answers 401, as v1 votes do.
  - **v2:** role 403, body or `plan_hash` 400, handle, no engine 503. Then a Clock-only transaction:
    a decided record 409 "request already resolved", busy 503 "busy — retry"; then a `plan_hash`
    unlike the header's 409 "view changed"; then the step-up (busy there: 503 "busy — retry",
    nothing spent); then AdminCancel, unchanged.
  - A row that resolves between these checks and the cancel answers 409, with the step spent and
    nothing cancelled.
- **The grace.** A verified cancel code opens a 5-minute cancel grace for that session: in memory,
  keyed by session ID, on the monotonic clock, per server instance (a restart drops it). Inside it a
  cancel needs no code and skips the per-minute limiter (its 12 a minute would cap the burst of
  cancels the grace exists for). It does not slide: a cancel inside it does not extend it. Only a
  cancel's own verified code opens it; vote and enroll codes do not, and it never covers a vote or
  an enrollment. Busy after a spent step answers "busy — retry", because the grace already opened
  and the retry needs no code.
- **Step-up off** (not the installer default): the old code path runs; no Clock pass, no plan check,
  no TOTP; `step_up_totp` is ignored, as on votes.
- **Reference UI.** Cancel sends the code box with the request; a 401 "step-up required" shows the
  box ("Step-up required: enter your 6-digit code and press Confirm cancel.") and keeps the control
  armed; a 429 shows the server's text with no redirect.
- **Spec.** `approval-lifecycle-spec.md` SA-1 rule 3.1's list of clock-based refusals gains the
  hosted cancel under step-up as its one exception to "AdminCancel and deny-all stay
  challenge-free", with its cost (a hosted cancel then depends on the server clock and the admin's
  `session` bucket, and a stolen session inside the 5 minutes can cancel without a code). The hosted
  cancel route line points to it. Built in L2.

## 4. Wire and schema

- **Migration 9** follows migration 8: an empty table, no backfill. An older binary refuses a v9
  database. The way back, with the service stopped: `DROP TABLE totp_lockout; DELETE FROM
  schema_migrations WHERE version = 9;` (in the CHANGELOG).
- **FROZEN-HOSTED, one named bump:** `sqlitestore/policy_migration_test.go` inserted 9 as its
  "future" version; it becomes 10, as at earlier migrations.
- **Unchanged:** every machine route and its frozen bytes; the no-HTTP account-writer scan; audit;
  the local signer and the MCP (neither links `pkg/signerkit/store` or `pkg/signerkit/hosted`).
- **Changed human answers:** 429 on the TOTP routes; v2 vote busy at the step-up is now "busy —
  retry"; the cancel bodies and answers.
- **Changed Go API in `pkg/signerkit`:** the `VerifyTOTP` signature, `store.Store` loses
  `ConsumeTOTPStep`, and the new `ErrTOTPLocked`, `TOTPLockedError` and `TOTPWrongCodeError`.
- **Flags:** the new one-shot `--clear-totp-lock`; the `--require-step-up` help names cancel and
  the 5-minute grace.

## 5. Tests and mutation proofs

Real path: the real `sqlitestore` (file-backed where durability or concurrency is the point), the
real mux and `VerifyTOTP`, codes generated at the fake clock. Each rule is proved by a recorded
`go test -overlay` run of the named mutant (see [docs/TESTING.md](../../TESTING.md) §13).

| Rule (commit) | Test | Mutants |
|---|---|---|
| BUCKET (L1a) | `TestTOTPBucketBound`: 10 counted at one instant (the 10th locks, `Until` +2.4 h), the 11th refused; one allowed at +2.4 h, not at +2.4 h − 1 s; ≤ 20 counted in 24 h | no empty check, fast refill, `full_at` not advanced, off-by-one boundary |
| CLASS (L1a) | `TestTOTPBucketClassesSeparate`: an empty `signin` leaves `session` full, and the reverse | class left out of the key |
| ATOMIC (L1a) | `TestAttemptTOTPConcurrentExact`: 64 goroutines, file DB, one instant: exactly 10 wrong codes counted; with one right step, exactly one `Accepted` | as BUCKET |
| ONE-TX (L1a) | `TestAttemptTOTPRollsBackTogether`: a fault after the consume leaves the last step and the bucket unchanged; a busy `BEGIN` writes nothing | consume outside the transaction |
| PROPERTY (L1a) | `TestAttemptTOTPInterleavingProperty`: random right, wrong and replayed codes over random clock advances | replays counted, matches counted |
| CLOCK (L1a, fix 1) | `TestTOTPBucketClockStepBack`, `TestTOTPBucketSlackBoundary` (15 s judged at `seen_at`, 16 s shifted) | shift not persisted, no shift, slack changed |
| MIGRATE (L1a) | `TestMigration9UpgradeCascadeWayBack`: from v8 the table and ledger row appear; deleting a user deletes its rows; the CHANGELOG statements restore v8 | no `ON DELETE CASCADE` |
| DURABLE (L1a, L1b) | `TestTOTPBucketSurvivesReopen`; `TestTOTPLockSurvivesServerRestart` | bucket not counted |
| WRITE-LOCK (L1a) | `TestLockedRefusalTakesNoWriteLock`: another connection holds the write lock; an empty bucket answers at once | skip the pre-read |
| CLEAR (L1a, L1c, fix 1) | `TestClearTOTPLockoutOneAccount`; `TestClearTOTPLockCommand`: one account's rows, the count printed; unknown name exit 1; root refused; exclusive flags; v8 and newer schemas refused; no HTTP caller | WHERE dropped, root allowed, blank allowed, not exclusive, opens a new DB, HTTP caller, newer schema |
| NOCHECK (L1b) | `TestVerifyTOTPLockedRefusesRightCode` | a lock ignored |
| FAILCLOSED (L1b) | `TestVerifyTOTPAttemptErrorFailsClosed` | continue on error |
| UNCOUNTED (L1b) | `TestStepUpEmptyCodeDoesNotLock`: 20 code-less vote POSTs, then a right code 200; malformed codes, replays and 30 successes change nothing | form check after the store call |
| COMPARE (fix 1) | `TestMatchTOTPStepComparesEveryStep`: 3 compares for current, previous, next and wrong codes | early break |
| CLASSMAP (L1b) | `TestTOTPClassPerRoute`: 10 wrong logins lock login and verify only; 10 wrong vote step-ups lock the `session` routes only | wrong class per site, helper dropped |
| ANSWER (L1b, fix 1) | `TestLoginLockedAnswers429` (exact body, `Retry-After` 8640); `TestTOTPRetryAfterRoundsUp` | rounds down, zero |
| LOG (L1b) | `TestTOTPWrongCodeLogged`: one line per counted code, `locked_until` on the 10th, none for replays, malformed codes or refusals; an ID with a newline stays one line | line dropped, unquoted, no `server_time` |
| BUSY (L1b) | `TestHumanVoteStepUpContention`: busy at the attempt answers "busy — retry", nothing spent | old text kept |
| PASSKEY (L1b) | `TestPasskeyLoginWhileSigninLocked`; 20 garbage assertions write no row | — |
| UI (L1b, L2) | reference UI tests: the box clears after every answer but "busy — retry"; login shows the 429 text; cancel 401 reveals the box, stays armed and posts the code | box kept, cancel sends no code, disarms, redirects |
| CANCEL-STEPUP (L2) | `TestCancelStepUpRequired` (v1, v2): no or wrong code 401, row unchanged; fresh code 200; the login's code reused 401 | guard removed per route |
| CANCEL-ORDER (L2) | `TestCancelChecksBeforeSpendingStep`: operator 403; v1 resolved or overdue 409; v2 decided, Clock-expired or stale plan 409; nothing spent | decided check dropped, plain read instead of Clock, plan check dropped |
| CANCEL-RACE (L2) | `TestCancelRowResolvesAfterStepUp`: 409, step spent, nothing cancelled | — (by construction) |
| CANCEL-BUSY (L2) | `TestCancelV2BusyAroundStepUp` | message not switched, grace not opened on verify |
| CANCEL-OFF (L2) | `TestCancelStepUpOffIsUnchanged`: one engine transaction per v2 cancel, no bucket row, `step_up_totp` ignored | Clock pass always |
| CANCEL-GRACE (L2) | `TestCancelGraceScope`: a second cancel within 5 min needs no code, at 5 min + 1 s it does; never a vote or enroll; another session and a restart start without it | covers votes, covers enroll, no expiry, slides, any session, wall clock |
| CLOSURE (L2) | `TestHumanMutationRoutesAllTakeStepUp`: every non-GET route in the package is tabled as machine, `signin`, passkey sign-in or `session` step-up; only `/auth/logout` and `/auth/webauthn/register/finish` change state on a session alone | an untabled route (source overlay) |
| SIGNED-IN LIMIT (fix 1) | `TestSignInFloodLeavesSignedInStepUps`: 2,048 stranger logins from distinct addresses fill the public table, then deny, policy vote, cancel, register-begin and enroll with a right code each answer 200; `TestSignedInLimitKeysTheAccount` | signed-in table shared, each site on the public table, keyed by address |

## 6. Commits as built, and step O

| Commit | What |
|---|---|
| L1a | `store/store.go` (`AttemptTOTP` and its types), migration 9, the bucket and `ClearTOTPLockout` in `sqlitestore`, the named frozen bump |
| L1b | `VerifyTOTP` classes, `totpRefused`, the log, the busy text; `ConsumeTOTPStep` removed; the reference UI's code box |
| L1c | `--clear-totp-lock`, the signer-server README's "Sign-in lockout" section, THREAT-MODEL residuals, CHANGELOG |
| L2 | step-up on both cancels, the grace, the spec amendment, the reference UI cancel, the help line |
| Fix round 1 | the signed-in limiter (R-L5b), the 15 s slack, the full step compare, the newer-schema refusal, `Retry-After` rounding, constants instead of package variables, CHANGELOG |

**Orchestrator step O.**
- Done: migration 9 in the store's migration ledger (L1a), reserved for this lane in the rulings
  file; the hosted-admin design's §9 item and residual R5 closed; the `BUILD-PLAN.md`
  release-gate line; the spec's busy texts for E7, E21 and A11 (a busy attempt spends nothing)
  and its mentions of `ConsumeTOTPStep`; the spec's cancel exception (L2); THREAT-MODEL and the
  signer-server README (L1c, L2); the CHANGELOG way back (`DROP TABLE totp_lockout; DELETE FROM
  schema_migrations WHERE version = 9;`, L1c).
- Open: `scripts/srcmut/sets/adml.json`, the source-mutant set for this lane's tests: the mutants
  named in §5's table, in the format of `scripts/srcmut/sets/adm.json`.

## 7. Rulings

**Orchestrator rulings** (from the design review):
- **ORCH-L-1** Two buckets per account, `signin` and `session`: strangers reach only `signin`, so a
  lock cannot touch a signed-in person's deny and cancel, and the per-class bound is unchanged.
- **ORCH-L-2** The bucket (10 tries, one back per 2.4 h) replaces a window, a streak and a pause:
  the same bound with less state, and the longest honest wait is 2.4 h instead of 24 h.
- **ORCH-L-3** One `BEGIN IMMEDIATE` per attempt, the step matched in memory, no refund; busy
  before a step is spent answers "busy — retry". A refund that could be dropped would count honest
  successes, and it cost three synced writes per success.
- **ORCH-L-4** Persist the clock shift on first sight, and test that a lock ends 2.4 h + 1 s later.
- **ORCH-L-5** `--clear-totp-lock` beside bootstrap, refusing root, with no HTTP route; the
  reference UI clears the code box except on "busy — retry"; the log carries `server_time`.
- **ORCH-L-6** Keep the 429; delete the claims that login hides whether a name exists; state the
  fact in THREAT-MODEL.
- **ORCH-L-7** Log every counted wrong code with account, count and address.
- **ORCH-L-8** `ON DELETE CASCADE`; migration 9 reserved for this lane; the way back in the
  CHANGELOG.
- **ORCH-L-9** The closure table covers every non-GET route, with `/auth/logout` and
  `/auth/webauthn/register/finish` as the named exceptions.
- **ORCH-L-10** The outer limiter's weakness (R-L5) is a named residual only.
- **ORCH-L-11** Every test gap the review listed is in §5 (ONE-TX, CLOCK, CANCEL-RACE, PROPERTY).
- **R-L5b (fix round 1).** Signed-in step-ups (votes, cancels, policy votes, enroll and
  register-begin) count in a per-minute table of their own, keyed by the account alone, that only a
  session can add to. A flood of stranger sign-in requests no longer reaches people already
  signed in (before, 2,048 such requests from distinct addresses made a signed-in Deny with a right
  code answer 429). Keying the signed-in table by address too would let one session sending from
  many addresses fill it. Cost: a signed-in person's step-ups are limited 12 a minute per account,
  no longer per address; each account's `session` bucket still bounds guessing.
- **Sequencing.** L1 was built before the owner answered; L2 after D2; L3 only if D1 were A.

**Design rulings** (reversible): a match leaves the bucket untouched; replays are not counted;
`ConsumeTOTPStep` leaves the store interface; a refusal on an empty bucket takes no write lock.

**Build rulings** (accepted at each commit): the 15 s slack for a racing attempt (§2.5); the form
check after the factor load (§2.4); a v1 busy step-up on cancel answers 401 as v1 votes do; only a
cancel's own code opens the grace, which skips the per-minute limiter and does not slide (§3); the
grace lives on the server instance (a `HumanAPI` field), not in a package variable, so a restart
drops it; the root check takes the effective uid as an argument (`runAs`) instead of a package
variable.

## 8. Owner decisions (2026-12-06)

- **D1 = B: no passkey-registration control in v0.2.** The README says plainly that nobody escapes
  a sign-in lock except through `--clear-totp-lock`. L3 (a "register passkey" control, about 235
  lines, that would give a sign-in a stranger cannot close) is not built. Cost: residual R-L1 stands
  at full strength.
- **D2 = A: a 5-minute cancel grace** (§3), with the spec amended to name hosted cancel under
  step-up as the exception to challenge-free cancels. The alternative was one code per cancel: a
  code works once per 30-second step across every purpose, so an admin could cancel at most two
  requests a minute. Cost: a stolen session inside those 5 minutes can cancel without a code
  (de-escalation only), and a hosted cancel depends on the clock and the admin's `session` bucket.

## 9. Residuals

- **R-L1, availability.** For 10 requests a day, anyone with a name (and the agent machine has
  them) keeps that person from signing in by code, so from approving, denying and cancelling unless
  already signed in. It is selective: an attacker can lock the careful approvers and leave the quick
  one. With D1 = B there is no way around it but the offline clear.
- **R-L2, step-up off** (not the installer default): a guessed admin session cancels and a guessed
  operator session votes, bounded only by §2.3.
- **R-L3, passkey holders** still step up by TOTP on `session`; passkey step-up is v0.3.
- **R-L4, names are not secret.** A real name answers 429 on its tenth wrong code; the first
  counted code's synced write and the 401 count before the 429 (with its `Retry-After`) also tell a
  real name from an unknown one, and a 429 shows the account has a TOTP factor. Stated in
  THREAT-MODEL.
- **R-L5, the outer limiter (pre-existing).** The public per-minute table keys the full address:
  one IPv6 /64 defeats it, and its 4,096 live keys refuse every new key, so about 2,048 stranger
  requests a minute block sign-in for everyone. R-L5b keeps that flood away from people already
  signed in. Keying IPv6 by /64 is left for when the public table is fixed.
- **R-L6, `session` is closed to strangers, not to a session thief.** Ten wrong step-ups on a
  stolen session empty the real person's `session` bucket: no vote, deny or cancel until 2.4 h after
  the thief stops (before, the block ended a minute after they stopped). The person's own typos do
  the same.

## 10. Open

- **Should a cancel record how it was authenticated, as a vote does?** Recommendation: no. It would
  change the frozen R1 and outbox evidence shapes for nothing: whether step-up was required is a
  deploy fact set by the flag.
- Key IPv6 by /64 in the public per-minute table (R-L5's own fix); the flood test would then need a
  /64 per address.
- Whether `--version` together with `--clear-totp-lock` should be refused instead of printing the
  version (today the version wins and nothing is cleared; the CHANGELOG says so).
- A half-closed connection can answer 500 after a right code was consumed (pre-existing).
- The bootstrap's `expectedOwnerUID` package variable follows the pattern this lane replaced with
  an argument; left as it is.
- The re-check's P3-1: no test pins the per-account per-minute limit at the vote, cancel and
  policy-vote step-ups (deleting any one `allowSignedIn` call survives the suite). Fix: one table
  test, 13 code-less requests per route, the 13th answers 429 "too many authentication attempts".
- The re-check's P3-2: the 5-minute cancel grace runs on the monotonic clock, which stops while
  the host is suspended, so a suspended host resumes with the remainder. The session's wall-clock
  expiry still bounds it. Fix: one clause in THREAT-MODEL, or end the grace when either clock says
  five minutes have passed.
- Step O's source-mutant set (§6).
