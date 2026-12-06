# v0.2 detailed plans

These files are the binding detail behind `docs/BUILD-PLAN.md` for the v0.2 release. Status
and the resume procedure are in [BUILD-PLAN.md § Release v0.2](../../BUILD-PLAN.md#release-v02-status-2026-12-06).

| File | What it is |
|---|---|
| [approval-lifecycle-spec.md](approval-lifecycle-spec.md) | The approval-lifecycle build specification (work item 2): rulings §1, the state core §1.5 (SA-1 to SA-9), errata E1 to E75, per-lane file and test lists, and the frozen-test selectors. It is binding wherever `BUILD-PLAN.md` does not override it. |
| [approval-lifecycle-base-spec-v5.md](approval-lifecycle-base-spec-v5.md) | The ratified design that the build specification amends (v5, 2026-07-19; the owner ratified K1–K20 unchanged on 2026-10-02): the K-rulings, data model §5, state machines §6, tool API §7, assist §8, surfaces §9, persistence §10 and the acceptance ledger §13. |
| [approval-lifecycle-state-model.md](approval-lifecycle-state-model.md) | STATE-MODEL (2026-10-03): how the r4.1 plan's durable state worked, its cross-record obligations (OI, OA, OS, OX, ON, OR, OD, OC, OT, OV) and the seven structural causes of the review findings. The r5 state redesign rests on it. |
| [approval-lifecycle-time-redesign.md](approval-lifecycle-time-redesign.md) | The 2026-10-03 time-model memo (cited as `STATE-REDESIGN-NEEDED.md`: defects D1–D8, constraints C-a to C-g) and the judge's ruling (cited as `TIME-MODEL-JUDGE.md`: scenarios S1–S15, seams X1–X5) behind r5.3's SA-1 rule 3. |
| [wave3-lanes.md](wave3-lanes.md) | The lane plan for the rest of work item 2: base strategy, the dependency graph (§2), one contract per lane (§3: base, owned files, commits, tests, acceptance), and dated rulings made during the build, appended at the end. Read those rulings before resuming. |
| [wave3-gap-rulings.md](wave3-gap-rulings.md) | The 2026-10-22 gap sweep of the remaining lanes: 43 items, each ruled by the orchestrator or sent to the owner as one of five questions (Q1-Q5, all answered; the Q3 and Q4 answers and ruling O14 are in "Rulings 2026-11-01" at the end). Every later lane ruling and owner decision of the 2026-12-06 build is in "Rulings 2026-12-06 — wind-up fold", grouped by lane. |
| [q3-tool-port-design.md](q3-tool-port-design.md) | The Q3 tool port (owner decision 2026-11-01: all six tools on the v2 path in v0.2): outcome tables for transfer, revoke and update, receipt grammars, the exact spec amendments (new E29a), executor admission and dispatch for every kind, the lane cut (A13c first, then A13b c5-c7 and C2f-C2i), and rulings O1-O17. Design GO, not built; folded 2026-12-06 into the spec, the gap rulings (Q3-O1 to Q3-O17) and the lane plan. |
| [phase-a-plan.md](phase-a-plan.md) | The earlier Phase A lane plan. Its §7 holds the prepared-legacy approval obligations that later lanes cite. |
| [store-recovery-model.md](store-recovery-model.md) | Who owns v2 store recovery: one approval runtime owns generations; a failed generation is joined before the store reopens. |
| [a10-audit-model.md](a10-audit-model.md) | Hosted audit delivery: one process-lifetime blocking stderr writer, framing and acknowledgement rules, the migration-8 legacy-expiry outbox, and what commit 7 must still wire. |
| [c4-install-model.md](c4-install-model.md) | How the executor's `systemd --user` install and uninstall scripts find the unit directory, and what they refuse. |
| [journey-e2e-plan.md](journey-e2e-plan.md) | The real-use journey test: a fake Telegram Bot API taps approve and deny, and the job runs in CI. |
| [hosted-admin-bootstrap.md](hosted-admin-bootstrap.md) | Re-enables `--bootstrap-admin`; owner-checked bootstrap artifacts (fixes a v0.1.5 flaw); the startup roster line; the installer variable. Built (lane ADM); §12 lists the departures. |
| [hosted-totp-lockout.md](hosted-totp-lockout.md) | Hosted TOTP lockout (two buckets per account in migration 9, `--clear-totp-lock`) and step-up on cancel with a 5-minute grace (owner decisions D1 = B, D2 = A). Built (lane ADM-L) and merged; step O's source-mutant set is open. |
| [executor-fault-hooks.md](executor-fault-hooks.md) | The executor's process fault cutpoints (gap ruling 41): ten cuts, the kill-and-restart harness, and the release proof that no cut ships. Built (`wi2/fh`) and merged. |
| [c2-body-files.md](c2-body-files.md) | Executor output bodies stored as files beside a facts-only job record, after C2's contention gate failed; the measured numbers, the written stop and the contention diagnosis (§13). Built (`wi2/fh`) and merged; the owner's lock-hold fallback is the next C2 step. |

How lanes share one machine (the test lock, frozen selectors, overlay-only mutants, the review
rhythm) is in [TESTING.md §13](../../TESTING.md#13-working-in-parallel-worktrees).

Some references point to working notes, review records or "the lane notes", which are kept in
gitignored local directories and are not in the repository. Each ruling they support is
restated in these files. The design, state model and time-model records that the build
specification amends are the three `approval-lifecycle-*` files listed above.
