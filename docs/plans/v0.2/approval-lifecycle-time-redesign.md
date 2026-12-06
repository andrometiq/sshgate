# State redesign needed: the time model (SA-1 rule 3)

> **What this is:** the 2026-10-03 memo that found the r5.2 time model (SA-1 rule 3) structurally flawed (defects D1–D8, constraints C-a to C-g), and, in Appendix A, the time-model judge's ruling of the same day (scenarios S1–S15, seams X1–X5) that r5.3 adopted. Other documents cite them as `STATE-REDESIGN-NEEDED.md` and `TIME-MODEL-JUDGE.md`.
> **Amended by:** [approval-lifecycle-spec.md](approval-lifecycle-spec.md) from r5.3 on (§1.5 SA-1 rule 3 and its residuals R-1 to R-5, §12.8, Appendix L), which binds where this file differs.

- **Date:** 2026-10-03.
- **Against:** the build plan at r5.2 (its current revision is [approval-lifecycle-spec.md](approval-lifecycle-spec.md)), code at `4314626`.
- **Inputs:** two independent re-scorings of STATE-MODEL §5 ([approval-lifecycle-state-model.md](approval-lifecycle-state-model.md#5-cross-record-consistency-obligations): 41 obligations plus P-1 and P-2) against r5.2. Every gap and defect they claimed was checked here against the plan text, and the ownership-lock claims against `internal/securestate/store_linux.go`.
- **Outcome:** the stop rule (plan §4.4: after a third fix round on one subsystem, stop, write down how it actually works, and redesign) fires for the **time model only**. r5.2 is **not patched**, and no r5.3 is cut. What r5.2 actually does with time is now written down in plan **Appendix L**.

## 1. Verdict

- **The record architecture holds.** That means the three records, the write-once slots, one commit function and one reconciler per owner, the outbox rule, the ownership lock and the caller-fixed `submit_not_after`. Both re-scores agree, and the check here confirms it. No obligation needs a new record type, writer, intermediate state or cross-record precedence table. The non-time gaps that remain (§5) are single-site rules.
- **The time model is a structural flaw, and the finding holds up.** r5 made every time-derived state a pure view of `now` and removed lazy commits (STATE-MODEL G6). But wall time is neither monotone nor durable. So "an expiry, once shown, stays shown" (SA-11, SA-12 K12, C-39) rests on state held only in memory: the clock mark and, since r5.2, the executor's K16 floor.
  - That is STATE-MODEL G4 (memory-only capabilities shadow durable decisions) returning through time. STATE-MODEL §8 property 4 forbids it.
  - §8 property 1 asks the owner to *apply* clock events, not to have views anticipate them.
  - Every holder of that memory needs a rule for each event (a regression, a break, a reopen, a restart, a deletion), and each review round has found the next one.

## 2. Why this is a patch loop, not a defect list

This is the fourth consecutive round of findings on SA-1 rule 3:
1. r5.1 critique, §12.1 #6 and §12.2 #1;
2. review 4 #1;
3. the fold critique's items 1.2, 1.4 and 2.2;
4. this re-score.

Each round added a rule for one holder or event: the mark, the regression refusal, the break's materialization, the epoch kill, the carried mark, the per-record Startup floor, the K16 floor and `window_closed`. Each rule is correct for the case it was written for, and the next round found a case it missed.

## 3. Verified defects in r5.2's time rules (this round)

| # | Defect | Where in r5.2 | Effect |
|---|---|---|---|
| 1 | **The per-record Startup floor closes windows no view showed.** A record is created before a break, on the fast clock: its `created_at` and burst `started_at` are 14:00. It is approved after the correction, at 13:10, with a 60 s window. A reopen or restart at 13:10:30 sees S = 14:00, more than 5 min ahead, and runs Clock and Erase at `t = 14:00`. That writes mint `window_closed`, or erases bytes in the middle of a job, while the window is open until 13:11. §12.7 1.2's justification ("the commit that wrote S evaluated that record's View at `t` ≥ S") holds for that commit, not for the later decision. | SA-1 rule 3 (Startup floor); SA-8; SA-11; C-39; B2 | Fails closed, but contradicts SA-11 and C-39. Untested: B2's fold-critique case creates its record *after* the correction. |
| 2 | **The floor's documented cases cannot happen.** R1 writes no stamp after its decision: Claim, Report, card entries, `status_edits` and the final slot carry no time, and `revoked_at` exists only on grants, which die with the epoch. Every stamp on a pending record is earlier than `request_expires_at`, because votes and bursts are guarded on pending. So B2's cases ("past `request_expires_at` at its S", "window closed by its S") can only be built from hand-written files. The floor's one legitimate reachable effect is assist `unavailable`, which the tick already commits. SA-8 also lists "Clock and Erase" for R2, which has neither. | SA-1 rule 3; B2 tests | The fold-critique fix is dead code except where it is wrong (#1). |
| 3 | **The executor K16 floor's "at once" path skips an unsigned step.** Take `[signed w1 done, unsigned r2, signed w3]`. A break while the job is idle commits w3 `expired_unexecuted` while r2 has no result. | SA-1 rule 3 step 2; E29; E74; C-44 | It breaks E29's "at most one abort step, and it is the last step attempted". r2's status is undefined for JobView, `AggregateJobClass` and the report body. r2 never runs, although K16 does not bind an unsigned step. |
| 4 | **The K16 floor freezes time instead of measuring it.** While `t` is below the floor, K16 is judged at the old mark. A window still open at the break therefore passes K16 for up to the size of the step back after it really ends. The signer's own open windows stretch the same way, because it judges them at the reset `t`. | SA-1 rule 3 step 2 | The only bound is the gate's clock, and the gate has no future-timestamp check (§1.4 item 5). |
| 5 | **The MCP synchronous coordinator has no time rule.** It holds a claimed signature set for the whole batch and judges K16 (E10, the A13a runner) on its raw wall clock, with no mark and no floor. This is exactly the case §12.7 1.4 fixed for the executor. | SA-1 rule 3 names only the signer, hosted and the executor; A13a; A13b | A sync `run_batch` whose clock steps back during a long step 1 dispatches step 2 after its window has ended. |
| 6 | **A clock break manufactures `uncertain`.** Step 2 cancels and joins the notifier actors under a new epoch, so a burst or card in flight becomes `uncertain` and needs /renotify. | SA-1 rule 3 step 2 vs SA-6.3 and E50 ("only a crash or an uncertain store commit") | A third producer of `uncertain`. It recreates the pending, partial-parts, no-card state that r5.1 removed for live failures (K19). |
| 7 | **The 2 s to 5 min band refuses de-escalation.** Every stamping command answers `clock_regressed`: Revoke (`revoked_at`), AdminCancel and deny-all (`decided_at`), and Deny taps (vote `ts`). Meanwhile Claim keeps minting grant-decided records at the frozen `t`. | SA-1 rule 3 (regression refusal); SA-4 | For up to 5 min, authority can still be used but cannot be withdrawn. What `revoke_grant` returns when its v1 half succeeds and its v2 half is refused is unspecified. |
| 8 | **Deletion re-opens a submit window.** Delete removes the only evidence that an id's window has passed. Suppose both stores have deleted an id, and the clock later steps back into [`submit_not_after` − 3605 s, `submit_not_after`]. A replay of the exact bytes then becomes a new approval. | E73 ("no hop can turn an old request into a new approval"); SA-11 | Overclaim. Low severity: it needs a step back of at least about 24 h, plus a same-uid process holding the bytes, and that process could submit a fresh request anyway. |

Also found, as notes only:
- B1 serves reads lock-free from its cache. If a mark survives the redesign, a read must raise it before its answer leaves, and a command must read it under the store lock. The plan does not say this.
- The executor's in-memory signature sets have no stated drop point, and the K16 floor keeps one "for the rest of the job".

## 4. Scope and constraints for the redesign

**Scope.** Time only:
- SA-1 rule 3;
- every place that restates it: SA-4 Clock and Claim, SA-6.2, SA-8 Startup, SA-11, SA-12 K12, E59, E73, §1.3 item 30, A1b, A6, A10, A13a, A13b, B1, B2, C2 and C-39.

No finding points at a change to a record type, the slot set, a store or a reconciler. Run it as design → harden on that scope: proposals grounded in real `file:line`, a judge, then critique pass 1 against the code.

**Constraints the replacement must meet.** Both re-scores converge on these, and each was checked here.
- **C-a No future signature (keep).** Stamps never exceed the wall clock at their commit. Mint refuses when `decided_at` is more than wall + 5 s.
- **C-b A time-based refusal of authority, once given, is never contradicted.** This covers an expired request, a closed window, a dead grant and a failed K16 check.
  - The command that refuses commits the fact in its own single commit: Vote commits decision `expired`; Claim commits `window_closed`, or the Erase.
  - The tick keeps materializing the rest.
  - Reads may lag the tick by at most one tick. That residual is stated once, not compensated per holder.
- **C-c In-memory deadlines are monotonic from the moment they are acquired.**
  - Executor and sync-coordinator K16: `mono_now + (decided_at + TTL_k − t_at_claim)`.
  - The sync wait budget.
  - A candidate: grant expiry. A grant never outlives its epoch, so its liveness lives entirely in process memory already.
  - This replaces the K16 floor (#3, #4, #5), and possibly the grant kill at a break.
- **C-d No clock condition ever refuses de-escalation** (#7). Revoke, Cancel and Deny only narrow authority.
- **C-e No clock event produces `uncertain` or interrupts a notifier actor** (#6).
- **C-f No fact is written that no view showed** (#1, #2). Drop the per-record Startup floor unless a replacement proves this property.
- **C-g The residuals for a restart, for time that passed while the owner was down, and for deleted ids are stated once** (§1.3 item 30, SA-11, E73). If the owner wants them closed instead, a durable per-store floor does it, recording the largest deleted `submit_not_after + 24 h` and the largest stamp. Choosing between the two is a proposal-level decision.
- **The tension each proposal must resolve explicitly.** Stamps are at the wall clock, while guards run at a `t` above it. A lasting offset between the two closes new windows early, and r5.2 bounds that offset with the 5 min band and the break. Each proposal must say how `t` rejoins the wall clock without moving any shown fact backwards.

## 5. Non-time gaps to fold with the redesign (single-site, verified)

- **OA-5: local challenge validity has no revision check.** SA-6.1's local rule never compares the card entry's `rev` with the View's revision. Sequence: the card is at revision 0 (`{deny}`); the assist slot commits, or `assist_deadline` passes; the actor has not yet appended the edit entry; then a Deny tap on the revision-0 card is valid. The vote records `assist_bound` and the K8 decision digest for revision 1, an advisory the operator never saw. K15 binds a challenge to `assist_revision` and `assist_digest`. Hosted's MAC already checks the revision.
  - Fix: add `entry.rev == View revision`, so the tap gets "card updated — tap again". Or bind `assist_bound` to the challenge entry's revision.
  - Why it is a gap: E48's interval guarantee starts only once the edit entry is appended.
- **OD-3: `JobNext` has no row for definitive non-decision answers.** These come from:
  - a resubmit: `conflict`, `invalid_request`, `request_too_large`, `record_corrupt`;
  - Get or Wait after `signer_ack`: `not_found`, `record_corrupt`;
  - Claim: `invalid_claim`, `record_corrupt`, `not_found`.

  Such a job never becomes final and owes no report, so SA-9's deletion predicate never fires. It holds one of the 100 live slots and its reservation for ever. r5.2 split definitive from transient answers for Report only.
  - Fix: use one definitive/transient split for every signer answer `JobNext` consumes. A definitive answer gives outcome `error` and no report.
  - Why it is a gap: SA-5 steps 4–6 and C2 list only `submit_window_closed`, the decisions, `not_ready`, `expired`, `materialization_error`, `execution_reported`, `storage_uncertain` and `clock_regressed`.
- **OR-5 (note): the reservation lifecycle is unwritten.** State it: a live job counts at its reservation, a final job at its actual encoded size, and body removal releases that space. Read literally, SA-9 and E75 fill the 256 MiB budget at about 95 finished jobs. C2's tests do not pin which reading is meant.
- **SA-6.2 and SA-6.5 (note): the first window and the last window disagree.** With unequal per-step TTLs (E60), an unclaimed record whose first window has ended is closed by Claim and Clock, but SA-6.2 and SA-6.5 still use the *last* window, so it stays `live` until then. Fix: when `claim_count = 0`, use the first window end.

## 6. Owner items

- **OI-4 (§1.3 item 25).** If the MCP dies after `exec_submit`, the agent's retry creates a second request, and under a live grant both execute without a tap. This is listed only "for information" (§11.2). Recommendation: get the owner's explicit acceptance before review 5, or put a design for an agent-supplied idempotency key in front of the owner. **Ruling:** the owner accepted it on 2026-10-03 (plan §11.2).
- **§4.4.** This memo applies the stop rule in the scoped form the orchestrator ruled: time only, with the records kept.

## 7. Where the two re-scores disagreed

| Item | Resolution |
|---|---|
| OA-5 | **Gap** (§5). |
| OD-3 | **Gap** (§5). |
| OX-2 | **Gap**, caused by time: the K16 floor's "at once" path (§3 #3). |
| OS-2 | **Both claimed gaps hold:** the sync coordinator and the Startup-floor straddle (§3 #1, #2, #5), and the frozen floor (#4). |
| OR-1 and OI-1 | **Overclaim in E73 and SA-11, low severity** (§3 #8). It goes to C-g. |
| OI-4 | **Owner item** (§6). It is an accepted residual, not a closure. |
| ON-1 | **Defect**, caused by time (§3 #6). |
| OC-1 (new; time monotonicity) | **Accepted as the framing** of this memo. If the redesign keeps it, it is added to STATE-MODEL §5. |

Both re-scores agree on every other obligation: met by construction, or met by one rule.

## 8. Next

1. The owner sees this memo. Its §6 items are the owner's.
2. A time-model design pass, grounded at `4314626`: two or three proposals against constraints C-a to C-g, and a judge.
3. Fold that design, plus OA-5, OD-3 and the §5 notes, as the next revision.
4. Critique pass 1 against the code, then the independent re-review. A1a starts only after GO.

All four ran on 2026-10-03. Appendix A records the judge's ruling; r5.3 folded the design (plan §12.8), and review 5 and its fold followed (plan §12.9).

---

## Appendix A. The time-model judge's ruling (2026-10-03)

- **Against:** the build plan at r5.2, code at `4314626`; folded into the plan as r5.3 (§1.5 SA-1 rule 3, §12.8).
- **Status:** descriptive, not binding: plan §1.5 SA-1 rule 3 binds where they differ.
- **Scenario numbering.** The judge ran twelve scenarios: S1 to S6, S9 to S13 and S15 (A.2 below). S7, S8 and S14 were never defined; the numbers are gaps in the judge's own table, not lost scenarios. S1, S3, S4 and S5 are restated as A1b tests; S9, S10, S11 and S15 are cited in §12.8 and SA-1 rule 3's residuals.
- **What is here:** the judge's sections 1 to 3 (scores, attacks, winner and grafts), without technical edits. Its section 4 (replacement text for SA-1 rule 3) and section 5 (residuals) were folded into the plan as SA-1 rule 3 and its residuals R-1 to R-5. Its section 6 (plan sections to change) was applied by r5.3, and its owner items are in plan §11.2. The three full proposals (P1 "durable time", P2 "received time", P3 "edge-anchored") are not in the repository; A.3 names what was kept from each and what was rejected.

The judge checked everything below against the plan text and the code at `4314626` by reading only. Nothing was run, and darwin was not tested.

### A.1 Scores

| | P1 Durable time | P2 Received-time | P3 Edge-anchored |
|---|---|---|---|
| C-a no future signature | met | met | met (it also proposes a gate-side bound) |
| C-b refusals never contradicted | met | met within one process; two hosted processes contradict each other's windows (S10) | met |
| C-c in-memory deadlines measured from acquisition | met: BOOTTIME plus the wall clock, capped at nominal | met: mono only, and the signer supplies `remaining_ms` | met: Go's monotonic clock plus the wall clock, uncapped |
| C-d no clock refusal of de-escalation | met | met | met |
| C-e no clock-made `uncertain` | met | met | met |
| C-f no fact that no view showed | met | **fails.** Startup and a reopen close every open window and assist attempt (S1, S9). That is D1's harm, applied to every restart. | met |
| C-g residuals stated once | closes D8 with a durable floor F | D8 kept as a residual | D8 kept as a residual |
| D1–D7 | closed | D1 not closed (it gets worse) | closed |
| D8 | closed by F | residual | residual |
| Rules / holders | 5 rules, 4 holders, plus a new durable object in 3 stores | 5 rules plus a fact table, 4 holders, plus hosted MAC, plus a per-owner mono due index | 4 rules in this build, 4 holders |
| Wire or schema changes | migration-7 floor table; 2 store grammars | Claim gains `remaining_ms`; hosted MAC gains `expires_mono` | none; it only deletes `clock_regressed` |
| Build cost | medium-high | high | low (mostly deleting r5.1/r5.2 clock code) |
| Score /10 (correctness / simplicity / cost) | 8.5 / 6 / 5 | 4 / 4 / 3 | 8 / 9 / 9 |
| Synthesis (P3 + grafts) | | | **9 / 8.5 / 8.5** |

### A.2 Attacks

#### Scenarios run against all three

| # | Scenario | P1 | P2 | P3 |
|---|---|---|---|---|
| S1 | **D1 straddle.** Created at 14:00 on a fast clock, corrected to 13:00, approved 13:10 with TTL 60, restart at 13:10:30 | Window stays open; Claim at 13:10:40 returns signatures | **Fails.** No in-memory deadline after the restart, so Startup writes `window_closed` (it concedes the B2 test flips) | Same as P1 |
| S2 | **Review 4's grant.** Approved 12:00 for 1 h; at 13:01 the clock steps back to 12:54; a covered Submit arrives | Dead (E and wall) | Dead (mono) | Dead (latch and mono) |
| S3 | **Grant plus suspend.** 1 h grant, an 8 h suspend (sleep) that coincides with an 8 h step back (for example a dual-boot RTC kept in local time) | Dead (BOOTTIME) | Dead | **Lives 8 h longer**, because Go's monotonic clock stopped during the sleep (`runtime/sys_linux_amd64.s:270`, `time/time.go:54`) and the wall clock went back. Taking BOOTTIME closes this. |
| S4 | **D4 and D5.** Steps `[signed w1 running 90 s, signed w2 with TTL 60]`; a 7 min step back during w1, run by the executor or the sync coordinator | w2 `expired_unexecuted` | same | same |
| S5 | **D3.** Steps `[signed done, unsigned r2, signed w3]` | r2 runs, then w3 meets K16 | same | same |
| S6 | **D6 and D7.** A 3 min or 10 min step back during a Revoke, a Deny, or a burst in flight | Nothing refused; no new epoch | same | same |
| S9 | Signer restarts 20 s after a tap approves a 60 s write; the executor Claims at +25 s | Signatures returned | **`expired`.** The approved work is lost, and K11 bullet 2's resume fails whenever the signer was the one that restarted. | Signatures returned |
| S10 | Two hosted processes on one DB (the systemd unit runs one, but nothing enforces it) | Fine | **Each process closes the other's windows** | Fine |
| S11 | **D8.** A denial is deleted, the clock steps back 25 h, and the exact bytes are replayed | Refused by F | Accepted as a new request that needs a tap | Same as P2 |
| S12 | RTC reset to the year 2000 at boot, after deletions | F refuses every new id, including sync writes, until NTP syncs | Pending requests are re-fixed, capped at one validity | Pending requests stretch; in every proposal, signatures stamped in 2000 are refused by a correct gate |
| S13 | Clock runs 2 h fast for 5 min, then is corrected | Due closures commit (fails closed); sets minted while fast are refused on release; grants end | Durable deadlines untouched, but stamps still go fast (`clock_skew`) | Same as P1 |
| S15 | Executor restarts after a 50 s step back, 50 s after a TTL-60 decision | The signer releases the set, and K16 measures 59 s, so a correct gate refuses the step and it is reported `failed` (counted as executed) | Accurate, via `remaining_ms` (the only place P2 is more precise) | Same as P1 |

#### P1 only

- F refuses all new ids after any backward step of more than a day. It is a fourth durable artefact: a migration-7 table (high-stakes), a `floor` name in the B0/B1/C1 grammars, its own Startup and uncertain-commit paths, and a whole store that fails closed if `floor` cannot be read.
- All of that buys closure of D8, whose harm is nil: only a same-uid process holding the bytes can replay them, and it could submit a fresh request anyway.
- P1 does not say in what order Clock fills assist and the expiry. That leaves `assist_bound` undefined for an expiry Clock writes after downtime.

#### P2 only

- In-memory mono deadlines, rebuilt per process, decide durable facts. That is STATE-MODEL G4 coming back through time, which memo §1 names as the root defect.
- Two wire changes, for a precision that the gate (a third clock) makes moot.
- The darwin helper would be new code on an untested path: Go's darwin `nanotime1` uses `mach_absolute_time` (`runtime/sys_darwin.go:286`, `:605`), not `CLOCK_MONOTONIC`.

#### P3 only

- The S3 gap above.
- The pair is not capped at nominal.
- Go's monotonic reading is lost through `Round(0)`, JSON, or a time built from Unix seconds. `NowFunc` tests cannot see that. This is exactly how the shipped v1 suspend bug went unnoticed (`pkg/signerkit/daemon.go:856`, `:958`, `:1488`; `now()` at `:1641`).

#### Clock-first (P1 and P3) seams that must be written down

- **X1.** A Vote at T+5.1 s on a revision-0 card, after a 5 s assist deadline: Clock-first fills the assist slot (revision 1) inside the Vote's own commit. OA-5's revision check must therefore compare against the record after Clock. They must land together.
- **X2.** E7 step 3 (`now ≥ request_expires_at` → 409) is a deadline guard sitting outside Clock. For v2 it becomes: run Clock on the row in its own transaction, then refuse if resolved. It stays before the MAC and step-up checks, so a stale view still never spends a TOTP step.
- **X3.** Paths that never wrote before (an idempotent re-Submit, Claim answering `not_ready`) now commit when a fact is due. Each fact is written once, so the cost is bounded.
- **X4.** Views now trail deadlines instead of leading them. These tests invert: A6's "expiry as a view with the tick paused" and "preparing past its deadline shows unavailable", and E68's "whether or not Clock has committed it".
- **X5.** Live-cap counts can include a window that ended under a second ago. The fix is in rule 3.3: Submit runs due Clock passes before counting.

### A.3 Winner and grafts

**Base: Proposal 3**, rules T1–T4. It keeps the record architecture, adds no durable object and no wire field, and mostly deletes r5.1/r5.2 clock code.

**Grafted from P1:**
- `internal/elapsed`, using Linux `CLOCK_BOOTTIME` through `golang.org/x/sys/unix`. It is already in every closure: `go list -deps` shows it for sshgate-mcp, the signer, signer-server and securestate; `CLOCK_BOOTTIME` is at x/sys v0.45.0 `zerrors_linux.go:736`. Other platforms use Go's monotonic reading.
- `elapsed_end = E_acq + min(nominal, W − wall_acq)`, with both clocks read just before the Claim is sent.
- "Clock runs only at the `now` of its own commit."
- A1b's proof obligations: Apply is the command applied after Clock; Clock is idempotent; Clock never removes a slot.
- F kept as the documented way to close D8, if the owner wants it.

**Grafted from P2:**
- No rule compares two stamps.
- A static test: lifecycle, jobplan's runner and the executor read time only through the injected clock.
- Timers that confer no authority run on the elapsed clock.

**Kept from P3:**
- Clock's order (assist, then decision, then window).
- Delete as the one command that skips Clock.
- The latch, and acquire once per process.
- The drop point for held signature sets.
- The +5 s release check on repeat Claims too.
- The gate future-bound as §1.4 item 5's concrete fix.
- The v1 suspend finding (§1.4 item 6).
- K12 back to its ratified wording.

**New in the synthesis:** a Clock pass before live-cap counting (X5).

**Rejected:**
- P1's F (cost and new refusal mode against nil harm).
- P2's mono-only durable deadlines, closing windows at restart, `remaining_ms`, `expires_mono` and the capped re-fix at load.

**The tension.** Nothing departs from the wall clock. There is no `t`, so there is nothing to rejoin. A shown closure is always a committed write-once slot, or a held deadline already latched by its single driver. A clock step can only stretch deadlines nobody has judged yet.
