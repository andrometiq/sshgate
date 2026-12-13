# SSHGate build plan

The committed build order for SSHGate: what is built next, in what order, and when each step
counts as done. Anyone picking up the repository, a developer or a coding agent, starts here.

## How to use this file

- **Work proceeds top to bottom.** Work item 1 comes before work item 2, and so on. Inside a work
  item, steps run in their numbered order unless a step's *Depends* line allows otherwise.
- **Every step has a definition of done.** Its *Acceptance* list says what must be true and
  which commands must pass. A step whose acceptance is not met is not done, however much code
  has landed.
- **Status.** Each step carries `Status: open`, `in progress`, `done` or `deferred`. The change
  that completes a step sets it to `done` in the same commit. A step that is split, reordered or
  dropped is changed here in the same commit as the code, with the reason in the commit message.
- **Not here:** ideas that are not scheduled. Those live in [ROADMAP.md](ROADMAP.md); deferred
  directions and known limitations live in [FUTURE.md](FUTURE.md). When a roadmap item is
  scheduled, its definition and steps move here and the roadmap entry becomes a pointer.
- **Testing rules** are in [TESTING.md](TESTING.md). The security posture each step changes is in
  [THREAT-MODEL.md](THREAT-MODEL.md); a step that changes what SSHGate claims updates that page in
  the same step.

**Rules for every step.**

- `make vet` and `make test` pass at every commit, plus the step's own acceptance commands.
- `make preflight` passes before anything is pushed.
- Each step's full diff is reviewed for correctness, conformance to this plan and security
  before the step is marked done. Every blocking finding is fixed and re-reviewed.
- Never edit `dist/gate/` by hand; only `make release-gate` writes it, as part of a release.
- Never weaken a golden or frozen test. A golden changes only where a step names the change.
- Wire formats, signed payloads, schemas, migrations and trust boundaries are high-stakes: they
  get a critique pass and an independent review before code, and again on the built code.
- After a third fix round on the same subsystem, stop patching, write down how the subsystem
  actually works, and redesign it.
- This repository is public. Docs, code, tests and commits carry no personal or customer names,
  private hostnames or addresses, internal paths or session identifiers.

---

## Current state

### Release v0.2: status 2026-12-06

This section is the current status of v0.2. It was written when the build was wound up on
2026-12-06, so that anyone can finish v0.2 from the repository alone. The step statuses further
down describe `main`; work on other branches is listed here and is marked `done` there only when
it reaches `main`. "Merged" below means merged into the integration branch
`feat/76-65-approval-lifecycle`, not into `main`. S:n cites a line of the spec as it stands at
the end of the wind-up.

**What works today.**
- `main` is v0.1.6 (`01d6d8d`, untagged, like v0.1.5): the shipped baseline and #22 Phases 1–2,
  plus two security fixes carried over from the integration branch. The hosted signer-server
  reads its API key and bootstrap files only if it owns them, and `golang.org/x/crypto` v0.55.0
  fixes an SSH client hang (a host that drops the connection after the session opens) and a crash
  (a malformed exit status). `dist/gate/` was rebuilt for it. Install from `main`.
- The integration branch holds almost all of work item 2, but **v0.2 is not release-complete**.
  The executor is not wired into production and does not yet run admin or transfer jobs
  (C2f–C2i), its contention gate is not met, and the release gate below has not been run. Don't
  install from it.
- Working and tested on the integration branch:
  - the v2 approval lifecycle in the local Telegram signer (durable store at `journal_root`) and in
    the hosted signer's human plane, with the hosted proxy (A12);
  - all six approval-using MCP tools on the v2 sync path (A13b, on A13c's shared `jobplan`);
  - Telegram `/pending`, `/deny_all` (up to 12 parts, one confirm button) and `/cancel` (D1a, D1b);
  - hosted admin setup again: `--bootstrap-admin` and the installer's
    `SIGNER_SERVER_BOOTSTRAP_ADMIN`, with owner-checked bootstrap files (ADM);
  - the hosted TOTP lockout, `--clear-totp-lock` and step-up on cancel with a 5-minute grace
    (ADM-L);
  - executor command jobs end to end in tests (C2 commits a–e), the executor's process fault
    cutpoints, and output bodies stored as files beside a facts-only job record (C2 body files);
  - #22 P4.0, and the signer and MCP sides of the per-read network permission: P4.3 (lane S) and
    P4.4 (lane M).

**Scope.** v0.2 is the rest of work item 1 (the read jail, #22 Phases 3–7), all of work item 2
(the approval lifecycle, #76 and #65) with **all six approval-using MCP tools on the v2 path**
(owner decision 2026-11-01, gap ruling R-Q3), and green CI including the journey job. Hosted
deny-all is v0.3 (R-Q4), and v0.2 takes no new cuts (W-1). Everything else waits for v0.3
([ROADMAP.md](ROADMAP.md)). Detailed plans: [plans/v0.2/](plans/v0.2/README.md).

**Where the plans are.**
- Spec: [approval-lifecycle-spec.md](plans/v0.2/approval-lifecycle-spec.md).
- Lane contracts and dated lane rulings: [wave3-lanes.md](plans/v0.2/wave3-lanes.md) (§2 graph,
  §3 contracts, §3.6 the Q3 port lanes, rulings at the end).
- Every ruling and owner decision:
  [wave3-gap-rulings.md](plans/v0.2/wave3-gap-rulings.md). The latest are in its last section,
  "Rulings 2026-12-06 — wind-up fold", grouped by lane.
- Designs: [q3-tool-port-design.md](plans/v0.2/q3-tool-port-design.md) (folded),
  [hosted-admin-bootstrap.md](plans/v0.2/hosted-admin-bootstrap.md) (built),
  [hosted-totp-lockout.md](plans/v0.2/hosted-totp-lockout.md),
  [c2-body-files.md](plans/v0.2/c2-body-files.md) and
  [executor-fault-hooks.md](plans/v0.2/executor-fault-hooks.md).
- How lanes share one machine (the test lock, frozen selectors, overlay-only mutants, the review
  rhythm): [TESTING.md §13](TESTING.md#13-working-in-parallel-worktrees).
- The #22 Phase 5 plan (`read-jail-p5-plan.md`, parked on owner questions O1–O5) and the Phases 6–7
  plan (`read-jail-p6-p7-plan.md`) are in `docs/plans/v0.2/` on `main`; they reach this branch
  when `main` is next merged in.

**Merged into the integration branch** (each lane: independent review, an end-of-lane check
against its full contract, race tests).
- Earlier waves: B0, A1a (with A1a-net, A1a-fr, A1a-oq1 and A1a-auth), A1b, A2, A3, A4, A5, A6
  (with A6E, A6R and A6P), A7, A8, A9, A10, A11, A12, A13a, B1s, B1f, B1w, basefix, B2, C1, C4, D2,
  #22 P4.0 and P4 lanes S (P4.3) and M (P4.4), merged in `db3c213`.
- C2 commits a–e: executor Submit, the `WaitMany` waiter, command-job `JobNext`/Claim/step/report,
  retention, and a command job through the hosted proxy under busy.
- 2026-12-06: the Q3 port fold (`6ca16d8`); two flaky-test fixes (`9e5e0e6`); ADM (`79ac7f4`);
  A13b c1–c4 with A13c and both review fix rounds (`f6e4f32`); the x/crypto bump and two SSH
  stream fixes (`b2e47f5`); D1a with D1b (`b66ce7e`).
- Later on 2026-12-06: ADM-L with its review fix round 1 (`007ccda`); A13b c5–c9 with the fix
  round for their review (`0bbdf01`); the C2 fault cutpoints and body files with both review fix
  rounds and the contention diagnosis (`8e2350b`). Both fix rounds were re-checked (GO); A13b's
  second fix round (`a870bfd`: a flake-free contention pin, wording, and the gate's transfer
  end-to-end test ported to the v2 path) is merged after them.
- The wind-up docs (`wi2/docs-windup`, this section) merge last.

**Half built.**
- **Executor (C2).** Commits a–e, the fault cutpoints, the body-file format, the Step 3 lock-hold
  fallback + N5 skip (1 s step-marker gate cleared on the real `(*commandActor).commit` path at
  ext4 p99 0.274–0.373 s), and C2f (executable scope for all admitted kinds) are built on
  `feat/v02-overnight`. C2g–C2i remain: admin and transfer dispatch, production wiring in
  `sshgate-executor`, and the goldens.
- **A13b.** c1–c9 and their fix rounds are built. The real-lifecycle sync cases (S:2038–2040) are
  not.
- **#22 Phase 3** (`feat/22-p3`): code complete; phase-end VM runs, the CI union and the merge to
  `main` are left.
- **#22 Phase 4.** Its three build lanes map to the steps below: lane G is P4.2 (the gate), lane S
  is P4.3 (the signer) and lane M is P4.4 (the MCP side). P4.3 and P4.4 are built and merged; they
  are marked `done` when lane G lands and Phase 4 closes, since P4.4's end-to-end acceptance needs
  the P4.2 gate. Lane G (`feat/22-p4-g-early`, parked) has its root and FUSE legs left.
- **The journey test** (`feat/journey-e2e`): the CI `journey` job ran green at the branch tip
  `bdabdcc` (the `tests` workflow, run 39911715671, 2026-10-23; `jail` and `verify-gate` passed
  there too). It still needs the v2 journey edits before it merges.

**Not started.** C2f–C2i; A13b-docs; C3 (the MCP's async client); C5 (the async integration
tests); A0b (the absolute gate check); D3 (the `status` surface with queue metrics, including B2's
future-dated startup count, the hosted log names, THREAT-MODEL additions and the docs); the
phase-end reviews for Phases A–D; and #22 Phases 5–7 (plans on `main`). Their contracts are in
[wave3-lanes.md](plans/v0.2/wave3-lanes.md) §3.

**Where the branches are.**
- `main`: v0.1.6. The integration branch must merge it before the v0.2 release (next steps).
- `feat/76-65-approval-lifecycle`: the integration branch; every v0.2 lane is merged here.
- `wi2/*`: lane branches; their work is in the integration branch. Kept for history; safe to
  delete after v0.2.
- `feat/22-p3`: #22 Phase 3 (P3.0–P3.2) with its phase-end review fixes. Needs the phase-end runs
  on fresh Debian 12, Ubuntu 24.04 and Arch VMs, the CI union, and the merge to `main`.
- `feat/22-p4-g-early`: lane G, that is P4.2 (G-1b, G-2, G-3, docs), on top of `feat/22-p3`. All
  non-root mutation cases are killed. It waits for a root jail test run,
  `sudo make test-jail-root`, for the root and FUSE legs. `feat/22-p4-g` is the older G-1a base;
  keep it.
- `feat/journey-e2e`: the real-use journey test (`make test-journey` on that branch), the CI
  `journey` job and a signer fix for an early tap. Its CI `journey` job ran green at `bdabdcc`
  (run 39911715671). It merges to `main` and then to integration ahead of C5; when it meets
  A13b's v2 tools it needs the journey edits in the Q3 port design §4.3a as amended by §8.
- `wip/a10-5`, `wip/a8-1` (remote copies): older interrupted work. The finished versions are
  merged; don't use these.
- `feat/v1.2-redactor`: a reference for a later port, not a merge. It lives only in the
  maintainer's clone (not on GitHub); keep it.

**Open owner decisions.** Work that needs one of these waits for it.
- **#22 Phase 5 questions O1–O5**, listed at the top of the Phase 5 plan on `main`.
- **Release scope and process** (proposed, on hold): gate commits only on serious review findings;
  merge Phase 3 sooner; move jail Phases 6–7 to a later release. These three points are the whole
  proposal. Until the owner decides, work follows this plan as written.
- **Tags.** v0.1.6 is untagged; a tag waits for the owner's word, as does v0.2's. (The darwin build
  fix it waited on landed at the wind-up.)
- **Two spec questions, only if the answer is yes:** retry a Telegram status edit after a 5xx or a
  transport error (D1b; needs an actor change and a spec amendment); make a received SSH exit
  status wait for the end of stdout (x/crypto follow-up).
- **Hands on machines.** The Phase 3 phase-end runs need fresh VMs, and lane G needs
  `sudo make test-jail-root` on a disposable machine.
- Decided on 2026-12-06, for reference: C2 body files (yes), then find the cause first, then
  build the named fallback in v0.2; ADM-L D1 = B and D2 = A; the wind-up, with v0.1.6 as the point
  release. Each is in the rulings file.

**Next steps, in order.**
1. (Done at the wind-up.) Every lane merged on 2026-12-06 finished its review loop, and the full
   race suite and `make test-integration` passed on the integration tip after the last merges. The
   suite caught one test outside the lanes' own packages (`TestXferE2E_GrepTheLogs`), ported in
   `a870bfd`: run the whole suite after every merge batch, not only the lane's packages.
2. (Merged on `feat/v02-overnight` @ `e998eb1`; host `make test` for jail/`srcmut`/`lifecycle` still
   owed before fast-forwarding `feat/76-65-approval-lifecycle`.) Merge `main` (v0.1.6) into the integration branch. A trial merge on 2026-12-06 conflicts in
   nine files: `CHANGELOG.md` (keep `main`'s `[0.1.6]` entry and this branch's `[Unreleased]`;
   both sides carry the same macOS-build Fixed line, so keep one), `Makefile` and `README.md`
   (keep this branch's side: it has the same macOS fix plus the executor and closure targets),
   `owner_file_test.go` in `src/signer-server/cmd/sshgate-signer-server` (keep this branch's
   side: its `bootstrapArtifact` has `Role` and `Account`), `docs/BUILD-PLAN.md` (keep this
   branch's v0.2 status; take `main`'s v0.1.6 facts), and four files in `docs/plans/v0.2/`
   (`README.md`, `approval-lifecycle-spec.md`, `wave3-gap-rulings.md`, `wave3-lanes.md`: keep this
   branch's side; `main` holds an older snapshot). The version sites follow `01d6d8d` on `main`
   (`make verify-dist` checks the manifests). Never hand-merge `dist/gate/`: it is only ever
   regenerated with `make release-gate`, at the v0.2 cut. Afterwards run `make vet`,
   `make verify-darwin-build` and the whole race suite.
3. (Built and measured on `feat/v02-overnight`.) C2: build the fallback. `Load`, `ApplyJobVerified`
   and `EncodeR2Stored` come off `Service.mu`, so only the record write is serialized (legacy locked
   branch deleted; single commit path across production and tests). Re-ran `TestExecutorContention`
   (build tag `sshgate_perf`, driving real `(*commandActor).commit`) three times on ext4 (p99
   0.355 s, 0.373 s, 0.274 s; max 0.279–0.490 s; tmpfs p99 0.188 s) and recorded the numbers in the
   spec's C2 contention item and in [c2-body-files.md](plans/v0.2/c2-body-files.md) §13. Also
   skipped the full `Load` in `retainLocked` for R26-held lost-body jobs (N5), pinned by a
   load-counter test.
4. (C2f built on `feat/v02-overnight`.) C2f → C2g → C2h → C2i ([wave3-lanes.md](plans/v0.2/wave3-lanes.md) §3.6), cut from the
   integration tip. Next: C2g → C2h → C2i.
5. A13b-docs after A13b; C3 after A13b-docs and C2i's goldens; then C5.
6. #22: Phase 3's phase-end runs and its merge to `main`; lane G's (P4.2's) root and FUSE legs,
   then P4.4's end-to-end acceptance against the P4.2 gate, which closes Phase 4 (P4.2–P4.4
   marked `done`); answer Phase 5's O1–O5 and revise its plan; then Phases 5–7.
7. Merge `feat/journey-e2e` with the v2 journey edits; then A0b, D3, the phase-end reviews and the
   release gate.

**Open items by lane.** One line each; P2 and P3 are review severities. Each belongs to the lane
named, or to whoever next edits that code.

*A13b (MCP tools).*
- A Claim on an approved transfer whose registry entry is gone (only after a signer restart, as
  there is no runtime removal) still answers `lifecycle_unavailable`
  (`pkg/signerkit/daemon_approvals.go`, reached from `lifecycle/mutations.go`); answer the typed
  stale-key error instead (P3).
- `AGENTS.md` and `skills/debugging-remote-servers/SKILL.md` quote the v1 refusal text "src/dest
  server not registered for transfer"; update them to the v2 text (A13b-docs, P3).
- `src/gate/cmd/sshgate-gate/genkeys_e2e_test.go` mints through the v1 daemon transfer handler; port
  it when that handler is removed.
- The real-lifecycle sync cases (S:2038–2040: `not_ready` with the flusher delayed 1 s and 6 s,
  the window-close cases, the jail report accepted). They need the MCP coordinator against
  `signerkit.Server` and the file store, sharing one fake elapsed clock with the engine. One idea:
  pause the flusher by failing a wrapped `Config.AuditWriter`, and add one test hook for Claim's
  2 s flush wait.
- Command jobs do not tie the Claim's `decided_at` and `request_id` to the approved summary, as
  `transfer` does (D51); add the same two checks at the top of `acceptSignatures`.
- Two tool texts restate `jobplan` with no drift test: the read-jail doctor command
  (`tools/run.go`) and `gateDenyNote`'s 65 and 77 notes.
- The receipt-parser tripwire misses split string literals and does not scan `src/mcp`; the
  class sweep does not cover `TransferStepOutcome`.
- C-61 is driven through `run` only; the spec also names `run_batch`.
- `invalid_request` at Submit becomes `signer_incompatible` for every non-command kind; the
  transfer text names both causes (D71), the `request_grant` text only the hosted one. A reveal
  through the hosted proxy gets no typed Denial.
- `transfer`'s no-key refusal carries no Denial; the other tools give `no_signer_configured`.
- `request_grant` reports success from `grant_id` and `grant_expires_at` alone, without the live
  class.
- T12 quotes the destination gate's whole stderr into the tool text and the server log; quote a
  bounded head.
- `transfer` dereferences `step.Receipt` without the nil check `update_gate` has.
- A Claim that answers an unexpected status reads as `signer_unreachable` with a stray-space
  message.
- `update_gate` reads the staged binary with no size cap and sends one unsigned version probe
  before Submit.
- `Runner.SyncWaitBudget`, `SSHStdin` and `Xfer` are unused in production (D55); remove them.
- `runHandler` drops the structured output when a v2 `run` ends with an error and no Denial.
- A definitive code on Wait (`record_corrupt`, `not_found`) maps to `signer_unreachable` while
  the request may still be pending.
- Claim's last backoff sleep is not capped, so a call can return up to 2 s after W (no Claim is
  sent after W).
- `revoke_server`: if another process removed the alias during the run, the tool reports a manual
  removal though nothing is left to remove (D47).
- `request_grant` needs `Runner.Phased` set, though a grant dials nothing.
- T1's annotation reaches neither the tool output nor the stored report (`StepReport` has no
  annotation field) (D54).
- A single `run` of a write whose command itself exits 65 gives `bad_signature` with retry
  advice while one step ran (E10 as written; a spec question).
- `run_batch` runs reads inside an approved batch through `RunPhasedTo` and all-read batches
  through `SSH.Run`: two read paths until C3 decides.
- The journey edits (Q3-O15) and `replayRefused`, which matches only v1 callback data, are owed
  at the journey merge.
- Two test comments cite a review finding by the reviewing AI model's name instead of a plain
  review label: the F10 comment in `src/mcp/tools/sync_batch_test.go` and the F9 comment in
  `src/mcp/tools/sync_endings_test.go`. Relabel them in the "review F10" style.

*A13b-docs (spec and design text the code now overrides).*
- D61: spec S:2026, S:2042 and S:2043 are stale against ruling 19 and OQ1 (sync drafts carry
  300 s and the wait runs to W, so the default-validity case no longer exists).
- D4: S:1993's read-jail sentence; D16: the `verdict_unknown` class summary.
- D48: the Q3 design's T1 rows (`:203`, `:932`) and Q3-O16 still say "no report" for the sync
  tools.
- A13c's table changes: receipt bounds (`rev=`, `bytes=`), revoke overflow at 65 and 77 is A2b,
  T11's class, exits outside 0..255, a SEND ended by the window is T9.
- §1.4: say `size=` and `bytes=` stop at int64, and state the mid-line prefix rule.
- `run_batch`'s "batch denied" header for batches never dispatched; whether a later-step 65
  needs a batch Denial class (D19).
- The spec's parity-table cite of `run_reveal_test.go` is stale.
- `wave3-lanes.md` §3.4 rows cite spec lines from older bases.

*A13c (jobplan).*
- (Verified in C2f on `feat/v02-overnight`.) A transfer Submit to an endpoint not registered for
  transfer now answers `invalid_request`, not `lifecycle_unavailable` (D71); pinned by
  `TestTransferUnenrolledEndpointEndsInvalidRequest`.
- `jobplan` does not check transfer legs against the Claim it holds; C2h binds them, as A13b c6
  does.
- `AdminOutcome`'s forced-failed path keeps the caller's message; set a failed-path message.

*C2 (executor).*
- (Done on `feat/v02-overnight`.) The fallback and the re-measure (next steps, step 3) plus the
  `retainLocked` R26 skip before `Load` (fix round 2 re-check's N5, pinned with a load counter).
- (Done in C2f on `feat/v02-overnight`.) C2f: `TestCommandJobMaximumCaptureAndReportAfterBodyRemoval`
  now uses a progress-resetting stall bound (effect-wait bound) instead of a flat 30 s wall-clock
  deadline.
- C2g: set `Dispatch.StreamedLen` to the exact streamed length on update dispatch, or every
  update reads `indeterminate`.
- C2h: transfer Claim already validates legs via `VerifyTransferLegs` (pinned by
  `TestTransferTamperedClaimLegEndsSignerIncompatible` in C2f); C2h wires dispatch:
  build the `TransferRunner` with a deadline and a `wake` timer, hold the large-buffer slot, and
  replace the ordinal shim with `OnRelease`; keep fault cut 5 reachable for transfer legs.
- C2i: wire `StartCommandJobs` into `sshgate-executor`; the fault harness may then build the real
  binary, if the fake SSH can still be injected.
- Fault-cutpoint review P3s: set `Pdeathsig` on fault children; the 60 s budget is a fixed clock;
  before-result and during-step cannot be told apart from the store alone; `errDuringStep`'s text
  may stay in release binaries.
- `internal/faultpoint` could gain `Selected(point)`, if another gated exit cut appears.
- R25: a hand-made record whose truncated results name more than the job may hold passes startup,
  then fails each transition (needs write access to both stores).

*ADM-L (hosted TOTP lockout).*
- Step O's last item: `scripts/srcmut/sets/adml.json`, the source-mutant set for the lane's tests
  ([hosted-totp-lockout.md](plans/v0.2/hosted-totp-lockout.md) §5, §6).
- Re-check P3: no test pins the per-account per-minute limit at the vote, cancel and policy-vote
  step-ups; add one table test (13 code-less requests per route, the 13th answers 429).
- Re-check P3: the 5-minute cancel grace runs on the monotonic clock, which stops while the host
  is suspended (the session's wall-clock expiry still bounds it). Say so in THREAT-MODEL, or end
  the grace when either clock reaches five minutes.
- Key IPv6 by /64 in the public per-minute table (residual R-L5's own fix).
- Decide whether `--version` with `--clear-totp-lock` should be refused instead of printing the
  version.
- A half-closed connection can answer 500 after a right code was consumed (pre-existing).

*ADM (hosted admin bootstrap).*
- The stubbed installer run as a committed test (one recorded run exists).
- Insert-if-absent for the bootstrap factor (R4); a hash of the secret for the resume path (N5).
- An injectable `lstat` to prove `O_NOFOLLOW` and the descriptor-owner check (N3), if wanted.
- Optional: refuse a non-operator in the policy vote handler before step-up, so no TOTP step is
  spent.
- No command removes an account or changes its role (design §9).

*D1b (Telegram queue commands).*
- Ruled, not built: an offer that starts after its snapshot's 5 minutes sends the refusal line
  instead of a dead button.
- Offers, reports and failure lines share the four notification workers and the policy lock; a
  dedicated queue for linked-chat bursts would stop a long 429 wait from stalling other replies.
- A confirm of 256 items holds the poller about 3 s on a fast disk; run it off the poller (needs
  a tap-ordering ruling) or batch the cancels' writes.
- `enqueueNotification` drops silently when its queue is full, so an unsent offer keeps its
  snapshot until it expires.
- `MarkIncomplete` makes one attempt with no 429 handling.
- `resolveRefusal` matches ambiguity on the error text; a typed error needs a lifecycle change.
- v1 cards and policy-review parts still send with link previews on.
- `/pending` shows hidden-span markers in a v2 reason as escapes (cosmetic).
- A status edit lost after its 60 s budget is logged but not counted.
- Move `chatLimit` into `TelegramBackend` (one line in `telegram.go`).

*x/crypto and the SSH client.*
- A received exit status does not mean stdout is complete; a cancel or a dropped connection in
  that gap returns the known exit with short stdout and no error.
- `bootstrapAuthMethod`'s agent branch never closes its agent socket; nothing in production
  reaches it.

*`main` and releases (from v0.1.6).*
- (Fixed at the wind-up, on `main` and here.) The darwin build of the signer-server, broken since
  `ff9e700`, now compiles with a non-Linux durable-sink stub that refuses at run time; `make build`
  skips the Linux-only gate off Linux; `make verify-darwin-build` (in `preflight` and CI) guards it.
  When `main` is merged in, both branches carry a near-identical `[Unreleased]` Fixed line in
  `CHANGELOG.md`: keep one.
- On a non-zero exit, output cut off by a dropped connection after the exit status comes back
  truncated with no error.
- ROADMAP's v0.2 bullet still lists "the host pin, labels".
- The Makefile comment's Go version is wrong.
- `gofmt` from newer Go flags existing files in `src/mcp/ssh`, `src/mcp/tools/status.go` and two
  `src/signer/backend` tests; CI has no `gofmt` step yet.
- Before a first tag: the "no tagged releases yet" lines, the release asset `server.json` names,
  and the registry namespace (see "How to cut v0.2", below the release gate).

*Cross-cutting (known risks).*
- `pkg/signerkit/lifecycle` is slow under `-race`: up to 52 minutes on a loaded machine against
  the 60-minute per-binary timeout; `TestAdmissionMatchesFullScanReference` alone took about 15
  minutes. Run its heavy iteration count only without `-race`, or split the package, before CI
  depends on it.
- Stray test directories: `filestore_acceptance_linux_test.go` calls `os.MkdirTemp(".", …)`, and
  the signer process tests can leave `signer-process-test-*` directories under the temp dir.
- Hosted `claimOnce` mints before its transaction, so a busy Claim discards one signature set. It
  is never returned.
- `pkg/signerkit/audit_sink.go` names only the legacy-expired outbox event (D3).
- `Servers.Remove` persists the process's cached registry without reloading, so a concurrent add
  can be lost (Q3 port design §6.3).
- CI `verify-gate` fails on this branch by design until `make release-gate` at the v0.2 cut.
- `make preflight`'s `gitleaks` step scans `origin/main..HEAD`, which on this branch includes
  about 3,600 findings in already-pushed test fixtures (mostly `pkg/signerkit/lifecycle`), so it
  fails here. Until those fixtures get a path-scoped allowlist (the way
  `src/executor/testdata/stored-form/` has one), the gitleaks check for a push or for the release
  gate is the push-delta scan, and it must be clean:
  `gitleaks detect -c .gitleaks.toml --log-opts="origin/<branch>..HEAD"`. Run the other preflight
  targets as usual. Adding that allowlist (and then the plain `make preflight`) is a v0.2 task.
- `TestHumanVoteOrdinaryWorkerLifecycle` can flake (401) under full `make test` load.
- The hosted v2 pending query does a full scan; an index waits for the next hosted migration (10).
- Callback taps from non-allowed members of a group-linked legacy chat are answered per tap
  (accepted limitation).
- Test-quality P3s: in `tests/hostedproxy`, an Add-after-Wait race is caught only under `-race`,
  legacy fixture labels, and a `t.Fatal` off the test goroutine in `replayAnswer`; B1w's test
  child processes have no parent-death signal; socket paths can exceed the length limit under a
  long `TMPDIR`; the A11 mutation-script selector.
- B2 review P3s: `/renotify` on a full burst set replies `notification_limit` rather than the
  spec's text; the limit path edits the live card twice; the ambiguous-ID refusal is not
  rate-limited like other authenticated refusals.

**Release gate for v0.2.**
- Every lane above merged, and `make vet && make test` green on the integration branch.
- `main` (v0.1.6) merged in; `dist/gate/` regenerated with `make release-gate`;
  `make verify-dist` and `make verify-repro` pass.
- The C2 contention gate: step-marker commit p99 of 1 s or less on three ext4 runs of the built
  code, with the fallback.
- Hosted login lockout and step-up on cancel (ADM-L, the admin design's §9 item): done, merged and
  reviewed on 2026-12-06. Its open items are listed above.
- `make verify-darwin-build` passes (the darwin build is fixed; keep it green).
- A PII audit of the repository and `make preflight`.
- `make vet && make test` on a stock Ubuntu 24.04 host.
- `make test-jail` on Debian 12 with an empty `GOMODCACHE`, and `sudo make test-jail-root`.
- The journey job green on CI.
- The phase-end reviews for Phases A–D.
- A cold install by an outside tester. It also sets `SIGNER_SERVER_BOOTSTRAP_ADMIN`, signs in as
  the admin, cancels one request, and finds the `account roster:` line in
  `journalctl -u sshgate-signer-server`.
- A final independent review of the full diff.
- The "before the first tag" items in "How to cut v0.2" below.
- Tag only on the owner's word.

**How to cut v0.2.** In this order. Steps 1–5 run on the integration branch.
1. Merge `main` into the integration branch first (next steps, step 2), so v0.2 carries v0.1.6 and
   every later `main` fix.
2. Set `VERSION` to `v0.2.0` and move every version site with it: `.claude-plugin/plugin.json`,
   `server.json` (its two `version` fields and the release download URL),
   `gemini-extension.json`, `packaging/mcpb/manifest.json`, and the current-version lines in
   `README.md`, `SECURITY.md`, `docs/ROADMAP.md`, `docs/redaction-architecture.md` and the install
   docs. The v0.1.6 release commit `01d6d8d` on `main` shows every site. `make verify-versions`
   checks that each built binary reports `VERSION`; `make verify-dist` checks the manifest sites.
3. Write the `CHANGELOG.md` entry: `[Unreleased]` becomes `[0.2.0]`.
4. Regenerate `dist/gate/` with `make release-gate` on the pinned toolchain. Never by hand.
5. Run the release gate above on the commit you will merge, including `make preflight`, `make e2e`
   and `make test-jail`. (`make preflight`'s `gitleaks` step also reports the already-pushed
   fixtures; see the gitleaks item under Cross-cutting.)
6. Merge the integration branch into `main`.
7. Tag on `main` only, and only on the owner's word. Any `v*` tag starts `release.yml` and
   `publish-mcp.yml` on the commit it names, so a tag on the integration branch would release and
   publish from it. Never tag the integration branch.

Before the first tag (v0.2's, or v0.1.6's if that is tagged first):
- Update the "no tagged releases yet" lines (`README.md`, `SECURITY.md`, the install docs,
  `CHANGELOG.md`).
- The release asset: `server.json`'s download URL must name the tag's `sshgate-mcp.mcpb`, and its
  `fileSha256` stays the all-zero placeholder. `publish-mcp.yml` builds the bundle, proves the
  asset `release.yml` attached is byte-identical, and writes the real sha256 in at publish time;
  it refuses to publish if the placeholder is missing. No tag has run this path yet, so watch the
  first run of both workflows.
- The registry namespace: `server.json` is named `io.github.karthikeyan5/sshgate`, and it and
  `.claude-plugin/plugin.json`, `packaging/mcpb/manifest.json` and the `verify-dist` target in the
  `Makefile` (its expected identifier) still point at `github.com/karthikeyan5/SSHGate`, while the
  repository is `andrometiq/sshgate`. `publish-mcp.yml` logs in to the MCP registry with GitHub
  OIDC from the repository, so the registry may refuse a name outside the `andrometiq` namespace
  (not yet checked against the registry). Settle the name and the URLs first.
- A darwin build check: `release.yml` builds `sshgate-mcp`, `sshgate-signer-telegram`,
  `sshgate-signer-server` and `sshgate` for macOS (amd64 and arm64); `make verify-darwin-build`
  cross-builds those four with `GOOS=darwin` and `CGO_ENABLED=0`, and must pass.

**How to resume.**
1. `git checkout feat/76-65-approval-lifecycle` (or a worktree of it). Read this section, then
   `wave3-lanes.md` §2–§3 and its closing rulings, `wave3-gap-rulings.md` (above all its last
   section) and the design of the lane you take.
2. `make vet && make test` to confirm the tip is green. Run nothing else heavy at the same time
   (see the lifecycle risk above).
3. Follow [TESTING.md §13](TESTING.md#13-working-in-parallel-worktrees): one shared test lock,
   the frozen selectors after every change, mutants only through `go test -overlay`, one commit
   then a review, a chunk review before each merge.
4. A lane's task lists every ruling that names the lane, from both rulings files and its design.
   Step back after a third fix round on the same subsystem.
5. Start at "Next steps, in order", step 2 (step 1 is done).

### Shipped baseline

The eleven-tool MCP surface (`run`, `run_batch`, `list_servers`, `status`, `ping`,
`revoke_server`, `request_grant`, `revoke_grant`, `list_grants`, `update_gate`, `transfer`),
human-only provisioning through the `sshgate` CLI, read-only (Tier-1) and signed-write (Tier-2)
servers, the local Telegram signer, standing grants, secret reveal, inline output redaction,
the verified gate-update channel, encrypted box-to-box transfer, and the hosted signer
foundation (Tier-3), whose remaining release gates are tracked in [ROADMAP.md](ROADMAP.md). See
[README.md](../README.md) and [design.md](design.md).

### The read jail (#22), Phase 1

The gate runs reads inside a kernel jail with one enforced profile, `ro-v1`. On a host that meets
the profile's floor (unprivileged user, mount and IPC namespaces, `mount_setattr`, Landlock ABI 1
or newer, seccomp, and a `/dev/shm` directory), every command the classifier calls a read runs in
the jail, including the fixed `systemctl`/`docker` read verbs, which run with their own narrower
rules and label. Other
hosts run reads classifier-only, as before. What Phase 1 built:

- **Namespaces.** The command runs in new user, mount and IPC namespaces. It stays in the host
  PID namespace, so `ps`, `top` and `pgrep` see host processes. Signalling, tracing and retuning
  processes outside the jail are blocked by Landlock's signal scope (ABI 6 and newer) or seccomp
  rules (below ABI 6), seccomp argument filters on the retune calls, and the cross-namespace
  ptrace rules. The command starts in its own session and process group.
- **A read-only view of `/`.** The whole view is recursively read-only, `nodev` and `nosuid`.
  Host `/proc`, `/tmp` and `/var/tmp` stay visible, read-only. The only writable mount is a
  private 64 MiB `/dev/shm`, discarded at exit. The jail covers with an empty read-only tmpfs
  every reachable mount whose filesystem type is not on a reviewed read-safe list (FUSE, network
  filesystems, `overlay`, unknown types), or whose backing block device is not directly attached
  (`loop`, `nbd`, `ublk`, network transports), wherever it can place the cover. Phase 1 runs
  non-strict: a mount it cannot cover (for example an `overlay` or ZFS root filesystem, or a
  mount below a directory the SSH user cannot enter whose parent cannot be covered either) is
  recorded as an unmet fact inside the jail, not refused, and stays visible, read-only. Strict
  runs that refuse such a read arrive with P2.1. The command's working directory is re-resolved
  inside the final view.
- **Credentials and filters.** Every capability is dropped (root SSH keeps only
  `CAP_DAC_READ_SEARCH`, inside the read's own user namespace), `no_new_privs` is set, Landlock is
  required, and seccomp runs a total syscall table whose default is `ENOSYS`, with allowlists
  for `socket`, `socketpair`, `fcntl` and `flock`, named `ioctl` blocks, and a locked
  `RLIMIT_CORE`.
- **Self-checks.** Before `execve`, the worker checks the kernel-reported state it built: the
  mount table, credentials and the Landlock ABI. A failed check aborts the read.
- **Status protocol.** The worker reports its setup result on fd 4: a setup failure with its
  stage and errno, or an `I` report followed by `X` just before `execve`. The shim then
  publishes the command's wait status. The gate can therefore tell a read that never started
  from one that ran, and never re-runs a read that reached `X`. Descendant cleanup and output
  delivery are best effort and bounded after cancellation.
- **Network.** Phase 1 left reads their TCP/UDP network access. P2.1 makes network a host
  permission (the `jail` pin); Phase 4 adds per-read signed grants.
- **Unchanged.** Signed writes and the admin verbs (`SSHGATE_REVOKE`, `SSHGATE_UPDATE`,
  `SSHGATE_XFER_*`) run exactly as before the jail; a jail problem never blocks them.
- **Test system.** Every Phase-1 protection has a registry ID, a hook that exists only in
  mutation builds, and tests that go red when the protection is removed (see *Test-system
  rules* below).

What Phase 1 does not do yet, and where it is done:

| Gap | Step |
|---|---|
| Network is a host setting only; there is no per-read signed network grant | P4.2–P4.4 |
| The MCP shows only the signer tier, not the host's `SSHGATE_JAIL` capability | P5.1 |
| No host is labelled kernel read-only; the label is compiled off | P7.1 |
| The MCP instructions and user docs do not yet explain network permissions, pins and labels | P5.2 |
| A read the jail refuses inside `run_batch` returns exit 77 and stderr but no structured `denial` object (`run` has one) | P5.1 |

---

## Work item 1: Read jail (#22), Phases 2–7

**Definition.** The kernel jail is the read-only wall. A read on a host labelled
`read-only (kernel)` cannot change files, contact local daemons, affect other processes, change
kernel settings, or open network sockets unless that network was approved. A host that cannot
meet the full guarantee on a given run is never given that label. Network is a permission,
denied by default, granted per command by a signed request or per host by the operator.

### Terms

- **Profile `ro-v1`.** The one jail recipe. A host passes all of it on a run or the jail does not
  apply on that run; there are no partial levels.
- **The `jail` pin.** Static operator config in the gate directory, same trust class as
  `gate.pub`: `profile=ro-v1`, `net=allow|deny`, optional `docker_socket=` and
  `accept_fs=network[,autofs]`. It is written only by `gate doctor --pin` or by a human-approved
  signed write; the command path never writes it. A pin that fails its checks is *damaged*.
- **Absent and Failed.** A jail setup failure is *Absent* when it comes from boot configuration,
  root-only sysctls or LSM policy (for example user namespaces disabled), and *Failed* otherwise.
  Nothing the agent controls can produce Absent.
- **Strict run.** A run in which any unmet label clause aborts before `X`. A run is strict on a
  pinned host and whenever the read requires confinement.
- **Requires confinement.** True for a read with a signed network grant, a read on a host pinned
  `net=allow`, and a read sent in the unsigned envelope `SSHGATE_READ1 confined[,net] <cmd>`
  (see P4.1). Such a read is never run outside the jail, whatever the failure class.
- **Daemon-read verbs.** The fixed allowlist of `systemctl` and `docker` read verbs that need a
  local daemon socket (`lane2` in the code). They carry their own label:
  `daemon read, limited verbs: <binary> (not kernel read-only)`. From P3.2 they run inside
  `ro-v1` with Unix stream sockets to their pinned daemon, `EXECUTE` only on the client and its
  interpreter, no `memfd`, and never network.
- **Protection IDs.** Each protection has an ID (`P-…`) in the registry
  (`src/gate/confine/protections_test.go`) and a hook (`jailmut.On("P-…")`) compiled only into
  mutation builds.

### Outcome of a read after P2.1

| | Absent | Failed |
|---|---|---|
| **Pinned** | denied, exit 77 | denied, exit 77 |
| **Unpinned** | runs classifier-only, audited `classifier`; denied 77 if the read requires confinement | denied, exit 77 |

### Labels (exact strings)

| Condition on this run | Label |
|---|---|
| Pinned `net=deny`, no effective network, the run reached `X` with no unmet clause | `read-only (kernel)` (until P7.1: `kernel-jailed (read-only label not enabled in this build)`) |
| Strict run with network from pin `net=allow` or a signed grant | `kernel-jailed, network open — not read-only` |
| Unpinned, no effective network, profile applied | `classifier-only (jail available; pin to claim)` |
| Daemon-read verb, any pin state | `daemon read, limited verbs: <binary> (not kernel read-only)` |
| Unpinned and Absent | `classifier-only` |
| Pinned with any failure, any Failed, a damaged pin, or an unmet clause on a strict run | `reads denied (jail unavailable)` |

All label strings come from one pure function, `confine.Label`, so every interface reports the
same contract.

### Test-system rules

These apply to every step in this work item. [TESTING.md](TESTING.md) has the commands and the
details.

- **Mutation-proof rule.** Every protection has a registry entry, a hook at its site, a direct
  leg, and an effect leg where an effect can be shown; otherwise an abort leg or a directly
  verified state leg with its control. Each protection has a mutation set in which removing it
  turns its leg red. A meta-test keeps registry IDs and hooks one-to-one. A protection is
  registered, hooked and mutation-proof in the step where its legs land, and is never claimed
  before then.
- **Leg shape.** Build the fixture outside the jail's scratch space. Run an unjailed control that
  must show the effect; a control that cannot show it fails the leg, it never skips. Then run the
  jailed attempt and assert both the absence of the effect and the errno class.
- **Multi-wall rule.** Where several walls stop the same effect, the effect is proven by
  removing all of them; removing one wall must trip its self-check (an abort) or leave the
  effect blocked by the others. Each set runs at the native Landlock ABI and at forced ABI 1.
- **Proof cases.** Each leg runs through the proof API (`newProof`/`RunCase`, `runJailed`,
  `Finish`) with a declared completion mode and evidence obligations (`control:`, `jailed:`,
  `observe:`). A finished case prints exactly one `PROOF-COMPLETE` line. Omissions use
  declared codes (`PROOF-OMITTED`); accepted residuals use `PROOF-RESIDUAL` and must name a
  documented residual. Observers are health-checked and their windows sealed before a verdict.
  The case manifest (`legCases`) lists every case the jail targets must produce.
- **Judging.** A mutation build passes a red leg and reports its markers; the judge accepts a
  case only if the leg and package pass, `go test` exits 0 and the marker set is exact. Any other
  failure is an infrastructure failure, never a detection.
- **Lanes.** Non-root (`make test-jail`) and root (`make test-jail-root`), each at native ABI and
  ABI 1. CI mode (`SSHGATE_JAIL_CI=1`) allows only lane omissions. The phase-end gate is the
  union of the non-root and root CI-mode mutation runs on a disposable runner or VM: every
  registered set red in at least one lane where its legs ran, every case complete, and no
  omission left in the union.
- **Release binaries carry no mutation hooks.** `TestDistGateHasNoMutationBuild` checks the
  committed gate, and the build check below checks a fresh one.
- **Fidelity.** `make test-fidelity-smoke` (and from P6.1 `make test-fidelity`) compares jailed
  and unjailed output of representative reads. Every difference must match a declared category
  in `tests/testdata/fidelity-expected*.txt`, and a declared difference that disappears also
  fails.

**Per-step acceptance (every P-step):** `make vet`, `make test`, `make test-jail`,
`make test-jail-root`, `make test-fidelity-smoke`, and
`make test-jail-mutate MUTATE=<IDs this step added or touched>`. A set reported `NOT-RUN` in a
per-step run (its red legs are root-only, non-root-only or CI-only) is named in the commit message and must be
red in the phase-end run.

**Phase-end acceptance (end of each phase):** the full mutation union above, the independent
review of the phase's code against this plan, and:

```sh
SSHGATE_JAIL_CI=1 make test-jail-mutate              # non-root lane, disposable runner
sudo env SSHGATE_JAIL_CI=1 make test-jail-mutate     # root lane, same runner
make selftest-testjail selftest-jailmut
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$TMP/gate" ./src/gate/cmd/sshgate-gate
file "$TMP/gate" | grep -q 'statically linked'
! go version -m "$TMP/gate" | grep -Eq 'jail_mutation|jailmut'
make verify-repro
```

Invariants that no step may break: one profile (an unknown `Spec` field or profile is rejected);
setup failures never run the command, and nothing that reached `X` is retried; signed writes and
admin verbs are untouched by any jail decision; the gate stays stateless; redaction stays at the
gate boundary; static pure-Go build (`CGO_ENABLED=0`, no new third-party module); no policy from
the environment; the signed wire stays v1 with only additive fields an older gate rejects;
`linux/amd64` only.

### Phase 2: gate wiring

**P2.1 — The `jail` pin, setup-failure classification, and network from the pin.**
Status: done.

- *Goal:* replace the interim probe and the `jail-floor` pin with "the attempt is the probe";
  make network a host permission for unsigned reads.
- *Deliverables:*
  - The `jail` pin parser: at most 4 KiB, `key=value` lines, `#` comments; `lstat` (no symlink),
    regular file, owned by the gate's uid, not group- or world-writable; an unknown or
    duplicate key, a missing required key or a bad value makes it damaged. A damaged pin denies
    reads (77) and never affects signed writes or admin verbs. A leftover `jail-floor` file
    (any content) with no `jail` pin also denies reads (77, `pin:legacy-floor`): its operator
    asked never to run reads outside the jail. Re-pinning or removing it clears the deny; under
    a valid `jail` pin it is ignored, with one note from doctor.
  - `confine.ReadHostFacts` and `confine.ClassifySetupFailure(stage, errno, facts)`: `clone`
    `EPERM`/`EINVAL` (or `ENOSPC` with `user.max_user_namespaces == 0`, or `EACCES` with
    Ubuntu's AppArmor userns restriction on, `kernel.apparmor_restrict_unprivileged_userns=1`,
    which is how stock Ubuntu 24.04 refuses the jail's clone), mount-stage `EPERM`/`EACCES`,
    `setattr` `ENOSYS`, missing `/dev/shm`, Landlock `ENOSYS`/`EOPNOTSUPP` and seccomp
    unavailability are Absent. Cover failures, `nsverify`, `selfcheck`, `report`,
    `exec`, `spec` and `cwd` failures, and any other errno are Failed.
  - `execRead` attempts the jail and applies the outcome table above. The requires-confinement
    flag is computed once and passed to both the plain and the daemon-read branch; in this step
    it comes from a pin with `net=allow` (and a test-only force).
  - `Spec.Strict = validPin || requiresConfinement`; `Spec.AcceptFS` comes only from the pin;
    `Spec.Net` comes from the pin. **Unsigned reads lose network unless the host is pinned
    `net=allow`.** When a jailed read without network fails and its command is a network tool
    (`curl`, `wget`, `dig`, `ssh`, `git`, …), the gate prints one hint line on stderr.
  - Audit fields on executed reads: `enforcement`, `profile`, `pinned`, `landlock_abi`, `net`,
    `accept_fs`, `requires_confinement`, `cwd_reset`, `label_clause_unmet` (the `fs-view:`
    clauses a kernel run left unmet; unpinned runs without required confinement only), and
    `jail_absent` (`<stage>[:<ERRNO>]` of the Absent jail a classifier-only run fell back
    from); denials record `deny_reason` (for example
    `jail:absent:setattr:ENOSYS`, `pin:damaged`, `confine:required`). The `rung` field goes.
  - Delete `rung.go`, `jail-floor`, `Detect` and its helpers, and the interim mapping; every
    deleted test is replaced by a test of the new code.
- *Acceptance:* protections `P-G-CONFINE-REQUIRED`, `P-G-STRICT` and `P-G-NET-STRICT` are
  registered and mutation-proof (`U-ExecReadConfineRequired`, `U-SpecStrictSources`, the forced
  network and forced-uncoverable unmet-FUSE legs with their no-network twins); the
  classification table has a unit test per row; `G-NSDROP-MNT`, `G-FAULT` and `G-FAULT-ABSENT`
  pass; a placement test forces the jail unavailable and shows that a signed write,
  `SSHGATE_REVOKE` and a valid signed `SSHGATE_UPDATE` still run; INET legs show no socket
  under `net=deny` and a connection under `net=allow`.
- *Depends:* Phase 1.
- *Release:* P2.1 and P2.2 ship in one release, with no tag between them: P2.1 retires
  `jail-floor` and the old `gate doctor --pin`, and operators can pin again only from P2.2.
- *Release note:* any release containing P2.1 states that unsigned reads lost network and how
  to restore it (P5.2 wording).

**P2.2 — `SSHGATE_JAIL`, `gate doctor`, and the label function.** Status: done.

- *Goal:* let operators and the MCP see host capability, and pin a host after a full rehearsal.
- *Deliverables:*
  - `SSHGATE_JAIL`: an unsigned, unaudited verb handled before the public-key load, so Tier-1
    hosts answer. It runs a jail attempt with `:` and prints one JSON line:
    `v`, `profile`, `enforcement` (`kernel|classifier|unavailable`, host capability only, never
    `lane2`), `pinned`, `net`, `landlock_abi`, `label`, `net_grants`, `reason`, `unmet`,
    `accept_fs`, `core_pattern`. No agent-controlled byte executes.
  - `gate doctor [--json] [--pin --net=allow|deny [--accept-fs=network[,autofs]]]`, rewritten:
    feature probes with their errnos; a rehearsal that runs the real jail through
    `__jailselftest` (which refuses to run unless `NoNewPrivs: 1` and seccomp mode 2) against
    doctor-made fixtures (canary file, FIFO, Unix and TCP listeners, a child process, a `/tmp`
    canary), with every effect checked from outside; a report with features, rehearsal,
    pin state, label, mounts and their classes, block-device chains, `core_pattern`, module
    facts (information only) and advice. `--pin` writes the pin atomically at `0600` only if
    every rehearsal check passed in strict mode, and is idempotent.
  - `ExecOpts.Seal` (`PR_SET_DUMPABLE(0)` immediately after the jailed child starts).
  - `confine.KernelLabelEnabled = false` and `confine.Label(state, effectiveNet, enabled)`.
    While the switch is off, `doctor --pin` still writes the pin and reports
    `kernel-jailed (read-only label not enabled in this build)`.
  - The exit-code header comment in the gate's `main.go`.
- *Acceptance:* `P-G-SELFTEST-JAILED`, `P-G-JAILVERB-NOEXEC`, `P-G-LABEL-SWITCH`,
  `P-G-PIN-REHEARSAL` (a pin is written only after a passed rehearsal), `P-G-SEAL` (the gate is
  non-dumpable while a jailed read runs; red in the non-root lane, since a capless root process
  cannot reach even an unsealed root gate) and `P-G-SEAL-GUARD` (a non-dumpable process starts no
  jail; red in the root lane, where its clone would succeed) registered and mutation-proof; the gate half of `U-LabelContract` asserts every label string at both switch
  values, that nothing emits `read-only (kernel)` while the switch is off, and that any non-empty
  `unmet` never yields it; `gate doctor --json` reports
  `classifier-only (jail available; pin to claim)` before `--pin`;
  `SSH_ORIGINAL_COMMAND=SSHGATE_JAIL gate` prints exactly one JSON line.
- *Depends:* P2.1.

### Phase 3: daemon-read verbs inside the jail

**P3.0 — Characterise the daemon-read verbs.** Status: done.

- *Goal:* evidence for the grammar and fidelity expectations before the verbs move.
- *Deliverables:* throwaway probes, kept out of the repository, on a development host and the
  matrix distros: the installed clients and retained verbs, including loader and NSS behaviour;
  `docker info` executing plugin candidates; every retained verb (`docker`
  `version`/`ps`/`inspect`/`logs`/`images`/`stats`/`top`, all `systemctl` verbs) producing the
  same output under a Landlock ruleset with `EXECUTE` only on the binary and its interpreter,
  while a plugin exec gets `EACCES`; loader, re-exec and `memfd` execution routes.
- *Acceptance:* findings recorded in the P3.1 commit message. A retained verb whose output
  changes is dropped or declared `L2-NOEXEC`. A `memfd_create`/`memfd_secret` deny for these
  verbs is adopted only if no retained verb calls them.
- *Findings:* every retained verb gives identical output with `EXECUTE` limited to the client
  and its interpreter, and none of the retained verbs (`docker` `version`, `ps`, `inspect`,
  `logs`, `images`, `stats --no-stream`, `top`; `systemctl` `status`, `is-active`,
  `is-failed`, `list-units`, `list-unit-files`, `show`, `cat`, `get-default`) executes another
  program after start, for native units and for an enabled SysV-only service; `docker info`
  executes its CLI plugins and is dropped; `systemctl is-enabled` executes
  `systemd-sysv-install` for a SysV-only service and is dropped (it takes the ordinary read
  path); no retained verb calls `memfd_create` or `memfd_secret`, so the deny is adopted;
  `memfd` execution and the interpreter used as a loader both get past narrow `EXECUTE`;
  Ubuntu's and Debian's `systemctl` carry an absolute, root-owned `RUNPATH`; the interpreter
  path is a symlink (on Debian 12 through a symlinked directory too). Recorded in the P3.1
  commit message.
- *Depends:* Phase 2.

**P3.1 — Grammar, canonical argv, identity checks and endpoint pinning.** Status: done.

- *Deliverables:* a typed grammar per verb (typed flags and positional counts, values at most
  128 bytes, never starting with `-`, each flag at most once) producing a canonical argv;
  `FuzzLane2Parse` (the parse is idempotent on its own output and accepts only grammar tokens);
  `docker info` and `systemctl is-enabled` removed; `argv[0]` is the fixed-directory name and
  the resolved path is executed; the client admitted only if it, every directory above it, its
  interpreter (`PT_INTERP`, every symlink resolved and the resolved inode pinned) and each
  `DT_RPATH`/`DT_RUNPATH` directory are owned by root and replaceable by no other user; a
  search-path entry that is empty, relative or carries `$ORIGIN` or another dynamic string
  token, a `DT_AUDIT`/`DT_DEPAUDIT` tag, or a `DT_NEEDED`/`DT_FILTER`/`DT_AUXILIARY` string with a
  `/` or a dynamic string token is refused; a socket endpoint's own mode bits are not checked
  (they grant `connect`), its owner and every directory above it are; ELF tags are read from
  the program headers; all of this is hygiene (the gate trusts the installed client's
  dependency closure and does not certify it); endpoint pinning: `docker` gets
  `--host=unix://<socket>` (`/run/docker.sock` owned by root, or the pin's `docker_socket` owned
  by the gate's uid; a resolved name that docker's `--host` parsing would rewrite, such as one
  ending in white space, is refused, so the client dials the admitted socket); `systemctl` gets `--no-pager --no-ask-password` and the system bus (plus
  `/run/systemd/private` for a root SSH user), each a root-owned socket, and an absent one must
  lie under a directory only root can write; `--user`, `--host`, `--machine`, `--root`,
  `--image`, `--global`, `--context` and `-c` are never accepted; a failed check refuses the
  read 77 (`lane2:admit:<check>`); the verbs run from `/` and still run unjailed in this step.
- *Acceptance:* `P-L2-GRAMMAR`, `P-L2-REDIRECT`, `P-L2-ADMIT` and `P-L2-INTERP` registered and
  mutation-proof with `U-Lane2Grammar`, `G-L2-GRAMMAR` and `G-L2-REDIRECT`;
  `U-Lane2ELFSearchTags`, the three `G-L2-ADMIT` fixtures (`-WRITABLE-DIR`, `-RUNPATH-ORIGIN`,
  `-RUNPATH-UNTRUSTED`) and the root-lane `G-L2-ADMIT-ENDPOINT`; `U-Lane2Interp` and
  `G-L2-INTERP-UNTRUSTED`; the fuzz target runs in `make test`.
- *Depends:* P3.0.

**P3.2 — Daemon-read verbs run inside `ro-v1`.** Status: done.

- *Deliverables:* `Spec.Lane2` (the admitted client's and interpreter's resolved paths and
  inodes, and the pinned sockets with their inodes) with the canonical argv on fd 3; a closed
  environment (`PATH=/usr/bin:/bin LANG=C SYSTEMD_COLORS=0 TERM=dumb TMPDIR=/dev/shm` plus the
  pinned empty docker config); `AF_UNIX` stream sockets allowed only in a daemon-read run, with
  Landlock `RESOLVE_UNIX` granted only on the pinned sockets from ABI 9; `EXECUTE` granted only on
  the two inodes the worker re-checked; a failure adding a daemon-read rule is Failed, never
  Absent; `memfd_create` and `memfd_secret` denied; network always off, whatever the pin (P4.2
  refuses explicit network requests); the router attempts the jail for a daemon read like any
  read and falls back to the unjailed exec only where a plain read falls back to
  classifier-only; the exact daemon-read label in every pin state; fidelity rows for
  `systemctl status <unit>` and `docker ps`; the mutation harness accepts named, documented
  residuals on any case kind, from one list.
- *Acceptance:* the residual list and per-host residual cases land first, with their own
  harness tests; `P-L2-EXEC-NARROW` (`G-LANE2-PLUGIN-NOEXEC`), `P-L2-MEMFD`
  (`G-L2-MEMFD-NOEXEC`), `P-L2-SOCK-SCOPE`, `P-L2-SOCK-PIN` (red at native ABI ≥ 9),
  `P-L2-NET-OFF` with `P-L2-SPEC-NET`, `P-L2-ENV`, and `P-L2-IDENTITY` (replacement of the
  client, its interpreter or a pinned socket between admission and the jail is refused)
  registered and mutation-proof; a pinned socket replaced after the jail opened it stays
  ungranted at ABI ≥ 9; `G-CONFINE-REQUIRED-LANE2` rewritten for the jailed route; the loader
  (`C-L2-LOADER`, recorded open and accepted), re-exec and `memfd_secret` characterisation legs
  record their outcomes; `make test-fidelity-smoke` includes the daemon-read rows; the suite and
  mutation runs pass on Debian 12 (Landlock ABI 2) and Ubuntu 24.04 (ABI 4) as recorded runs;
  the phase-end union passes twice, on the CI runner and on an ABI ≥ 9 VM, each judged on its
  own host.
- *Depends:* P3.1.

### Phase 4: the per-read network permission

**P4.1 — Wire review, no code.** Status: done 2026-10-15 (critique pass 1: GO with 14 findings;
independent review 2: NO-GO with 8 findings; independent review 3: NO-GO with 3 findings;
independent review 4: GO with one wording fix; all findings written into P4.1–P4.4 and P5.2
below).

- *Goal:* settle the two wire additions before any code: the signed `Net` field and the unsigned
  `SSHGATE_READ1` envelope.
- *Deliverables:* a critique pass and an independent review of: `SigPayload.Net`
  (`json:"net,omitempty"`, after `Reveal`; a payload with `net=false` is byte-identical to v1;
  an older gate rejects `net` through its strict decoder, exit 65; no protocol-version bump; the
  hosted signer refuses `Net` like reveal); and the envelope `SSHGATE_READ1 <flags> <cmd>`
  (flags from the closed set `{confined, net}`; `confined` is required; `net` grants nothing and
  means "the caller expects network from the pin": the gate refuses it 77
  (`gate: network not permitted on this host`) unless the pin is valid with `net=allow`, and
  `net` without `confined` is refused; a daemon-read verb accepts `confined` only, and `net` on
  one is refused 77; an empty, unknown or duplicate flag is refused 77; an
  older gate classifies the line as a write and denies it 77; unsigned only; it never grants
  network and never authorises a write). A command prefix such as `SSHGATE_NET` was rejected: an
  older gate would run it as a signed, unconfined write.
- *Critique pass 1 (2026-10-15), verified:* `net=false` marshals byte-identical to v1; every
  committed release gate decodes strictly and rejects `net` with 65; the gate verifies over the
  re-marshalled payload, so adding or stripping `net` (any letter case, `null`, duplicate keys,
  a trailing JSON value) cannot change what a signature authorises; no version bump is needed on
  the gate wire, the signer socket or the hosted wire; the hosted plane cannot mint `Net`; every
  committed release gate, on both tiers, denies the envelope 77 through the classifier.
- *Independent review 2 (2026-10-15), NO-GO, adopted:* every committed release gate's
  `VerifySigned` checks `now < Exp` and `Exp − TS ≤ 300 s` but never `now ≥ TS`, so a payload
  with a future `TS` is admitted until its `Exp` (fixed first, in P4.0); the envelope's network
  expectation must survive to execution against one pin snapshot; daemon reads cannot honour
  `net`; the MCP routing needed an explicit table; capability advertisement, the socket-wire
  omission rule, the remote-response command check and the P5.2 network wording were missing or
  wrong. The wire shapes stand.
- *Acceptance:* the review is GO, and any change it makes is written into P4.2–P4.4 here.
- *Depends:* Phase 3.

**P4.0 — The wire and the admission window, before the lanes.** Status: in progress (the
admission window is done).

- *Goal:* land everything P4.2, P4.3 and P4.4 share, so the three can be built in parallel and
  every commit and merge order fails closed.
- *Deliverables:*
  - **Admission window.** Every committed release gate admits a signed payload whose `TS` lies
    in the future (`VerifySigned` never checks `now ≥ TS`), so a signature can be admissible for
    longer than its validity window. Admission now requires `TS − 30 s ≤ now < Exp`, a fixed
    30-second clock-skew allowance, alongside the existing `Exp − TS ≤ 300 s`; a payload outside
    it is refused 65 (`ErrNotYetValid`). This applies to every signed command, not only network
    reads. A signature is therefore admissible for at most 330 s of gate time. Expiry limits
    admission only; it does not end a command that is already running.
  - `SigPayload.Net` (`json:"net,omitempty"`, after `Reveal`). `gate.Verify` returns
    `Verified{Cmd, Reveal, Net}`; `VerifySigned` keeps its signature and refuses a payload with
    `Net` (65, `ErrNetUnsupported`), so no caller can run a network-granted command while
    dropping the grant.
  - ``Net bool `json:"net,omitempty"` `` last on both socket-wire command structs (the MCP
    client's and the daemon's), so a request without network is byte-identical to today's and
    an older daemon still accepts it.
  - Interim refusals until the lanes land: the gate refuses `Net` through `VerifySigned` (65)
    and the daemon refuses a command with `net` before any approval or signing, with the error
    prefix `net_unsupported:`.
  - The fixed strings the gate, signer and MCP compare (envelope bytes, deny lines, refusal
    prefixes) live in `src/sigwire/net.go`.
  - A source-patch mutation tool for packages without a test hook.
- *Acceptance:* `TestVerifyAdmissionWindow` (signed write); `TestEncodeSigned_Golden`
  unchanged, `TestEncodeSigned_NetGolden`, `TestEncodeSigned_RevealNetGolden`,
  `TestNetFalseByteIdentical`, `TestDecodeV1RejectsNet`, `TestDecodeSignedNetVariants`,
  `TestNetWireConstants`; `TestVerifyReturnsNet`, `TestVerifySignedRefusesNet`,
  `TestVerifyNetTamper`; a golden shows a sign request without network is unchanged on the
  socket wire (`TestSignRequestWireNoNetGolden`); an old-daemon compatibility test shows an
  older daemon's strict decoder accepts a new MCP's request without network and rejects one with
  `net` (`TestOldDaemonStrictDecoder`); `TestSignNetInterimRefused`; the source-patch tool's
  self-tests.
- *Depends:* P4.1.

**P4.2 — Gate: signed network and the envelope.**
Status: done (root and FUSE legs owed at the Phase 4 phase-end).

- *Deliverables:*
  - The admission window moved to P4.0 (done there).
  - The gate's signed path calls `gate.Verify` and honours `Verified.Net`; the P4.0
    `VerifySigned` wrapper keeps refusing `Net` for every other caller.
  - A network grant on an admin verb, a write or an unknown command is denied 77
    (`gate: network grant covers reads only`), checked immediately after `gate.Verify`
    succeeds and before the `SSHGATE_REVOKE` / `SSHGATE_UPDATE` / `SSHGATE_XFER_*` dispatch;
    the inner-envelope check (a signed inner command starting with `SSHGATE_READ`, denied 77)
    sits at the same point (`gate: the read envelope is unsigned-only`).
  - Daemon-read verbs accept `confined` only. A signed `Net=true` grant or an envelope `net`
    flag on a daemon-read verb is refused 77 with the fixed line
    `gate: network is not available for daemon-read verbs`, whatever the pin and whether or not
    the jail is available; an envelope with `confined` alone on a daemon-read verb runs it in
    its P3.2 jail as usual (the envelope only requires confinement).
  - A network-granted read runs jailed and strict with network.
  - The envelope parser runs after `LoadPubKey` succeeds and before `IsSigned`, so Tier-1 (nil
    pubkey) and Tier-2 both handle it, and a damaged `gate.pub` exits 70 for envelope reads as
    for plain reads. A line starting with the bytes `SSHGATE_READ` is an envelope attempt and
    never reaches the classifier as a whole line. Grammar, byte-exact:
    `SSHGATE_READ1 SP flags SP cmd`, where `SP` is exactly one 0x20;
    `flags = flag *("," flag)`; `flag = "confined" / "net"`; `cmd` is the remaining bytes
    verbatim, not empty or whitespace-only. Refused 77 (`gate: bad envelope`): any other version
    digit, a missing field, a tab, CR, LF or NUL in the flags field, an empty, unknown or
    duplicate flag, a missing `confined`, or an empty or whitespace-only `cmd`. The `net` flag
    is refused 77 (`gate: network not permitted on this host`) unless the pin is valid with
    `net=allow`. The inner `cmd` goes only to `classify.Classify` and then to `execRead` or a
    77 deny (an inner write or unknown); it is never checked against `SSHGATE_VERSION`,
    `SSHGATE_JAIL`, the empty-line probe, `IsSigned` or the admin verbs.
  - The envelope sends an inner read to `execRead` with confinement required through a
    separate input: `execRead` takes `readFlags{netGrant, envelope, expectNet bool}`, where
    `expectNet` is the envelope's `net` flag and is carried separately from `netGrant`;
    `requiresConfinement(pin, netGrant || envelope)`; `spec.Net` comes only from
    `pin.Net || netGrant`, never from `envelope` or `expectNet`.
  - One pin snapshot per read. Read admission loads the pin once; that snapshot is the
    admission point, and it is used both for the `expectNet` check and for building the
    execution Spec. Nothing after admission reloads the pin, so a read admitted with
    `expectNet` runs with network or is refused, and never runs without network.
  - `SSHGATE_JAIL` reports `net_grants=true` (`netGrantsSupported` turns on in this step), and
    the capability test's expectation changes with it.
  - Audit: executed-read and denial records gain `net_grant` and `envelope` next to
    `requires_confinement`, so a pin-network read is told apart from a granted one.
- *Acceptance:* `TestEncodeSigned_Golden` unchanged, `TestEncodeSigned_NetGolden`,
  `TestDecodeV1RejectsNet`; `P-G-ENVELOPE` registered with `U-EnvelopeParse`, whose rows include
  a tab, a double space, CR/LF, a trailing comma, `confined,confined`, `net` without
  `confined`, `confined,net` on a `net=deny` and on an unpinned host, an empty cmd, and inner
  `SSHGATE_SIG:…`, `SSHGATE_JAIL` and `SSHGATE_VERSION`; `FuzzEnvelopeParse` in `make test`
  (the parse is total; a line the parser accepts reproduces exactly from its fields);
  protection `P-G-ENVELOPE-NO-NET` registered and mutation-proof: INET legs show no socket for
  an envelope read on an unpinned host and on a `net=deny` pinned host (mutation: the envelope
  sets `netGrant`); `TestNetGrantDeniedBeforeAdminDispatch`: signed `Net=true`
  `SSHGATE_REVOKE`, `SSHGATE_UPDATE <hash>` and `SSHGATE_XFER_SEND …` each exit 77 with the
  gate dir intact and no stdin consumed; `TestVerifyAdmissionWindow`: a payload with
  `TS = now + 31 s` is refused 65 and one with `TS = now + 30 s` is accepted, for a signed
  network read (the signed-write half is P4.0's); `TestEnvelopePinSnapshot`: with the jail available, the pin is
  removed, or replaced with `net=deny`, between parsing and admission and after admission, and a
  `confined,net` read is either refused 77 (`gate: network not permitted on this host`) or runs
  with network, never without; `TestDaemonReadNetRefused`: signed `Net=true` and envelope
  `confined,net` on `systemctl status <unit>` and `docker ps`, on a `net=allow` host with the jail
  available, each exit 77 with the fixed line and nothing runs; `SSHGATE_JAIL` reports
  `net_grants=true`; the `P-G-CONFINE-REQUIRED` effect leg through the
  real signed path; `G-NET-NO-FALLBACK`, `G-NET-LANE2-ABSENT`, `G-ENVELOPE-OLD-GATE`,
  `G-ENVELOPE-NEW-GATE`, `G-ENVELOPE-ABSENT`, `G-NET-UNMET` and `G-ENVELOPE-UNMET` with their
  unpinned no-network twins.
- *Depends:* P4.0 and Phase 3.

**P4.3 — Signer.** Status: open.

- *Deliverables:* `Net` in `CommandReq` (the socket-wire fields landed in P4.0), replacing the
  daemon's interim refusal; `signAll` copies it into the payload; `HandleSignRequest` rejects `Net` on admin verbs, and rejects a request where any
  command has `Net` unless it is the sole command, has a non-empty `Reason`, and is not an
  admin verb; it also rejects `Net` on a command `classify.Classify` calls a write; `matchGrant`
  never auto-signs a network read (`if c.Reveal || c.Net || isAdminVerb(c.Cmd)`); the hosted
  signer refuses `Net` before any HTTP call, with the fixed error prefix `net_unsupported:`; on
  the remote-signature path, `respond` decodes each envelope and refuses unless the decoded
  `Cmd`, `Host`, `Reveal` and `Net` equal the request's (the outer `Cmd` check alone does not
  prove which command the envelope signs); the Telegram card shows
  `🌐 READ WITH NETWORK on <alias>: may connect anywhere, including services on <alias> itself
  that can change state.` followed by the reason, and the approve button reads
  `✓ Approve READ WITH NETWORK`; reveal plus network shows both banners (reveal first) and the
  button `✓ Approve SECRET-REVEAL + NETWORK`; the reason line renders when `Reveal || Net`.
  `THREAT-MODEL.md` states: a network grant authorises the exact command on the bound host for
  its admission window (at most 330 s: 300 s of validity plus the 30 s skew allowance) and may
  run more than once in it; expiry limits admission and does not end a running command.
- *Acceptance:* `TestMatchGrantNeverAutoSignsNet`, `TestHostedRefusesNet`,
  `TestApprovalMessageNetBanner`, `TestApprovalMessageRevealNetBanner`,
  `TestSignRejectsNetInBatch` and `TestSignRejectsNetWithoutReason` pass (the socket-wire
  golden and the old-daemon compatibility test are P4.0's); `TestRemoteSignatureCmdMismatch`: a remote response with the right outer `Cmd`
  and a valid envelope for a different command is refused; the `matchGrant` guard
  and the hosted refusal have source-patch mutation legs.
- *Depends:* P4.0.

**P4.4 — MCP: the `network` request.** Status: open.

- *Deliverables:*
  - `run` gains `network` (one read only; a reason is required; `run_batch` refuses it). `run`
    without `network` does not promise no network: the result carries no network claim, and the
    P5.1 snapshot (enforcement and the pin's `net`) is what tells the user. `run` and
    `run_batch` refuse a `command` starting with `SSHGATE_READ` before classification.
  - A cached `SSHGATE_JAIL` capability per alias, invalidated by a successful `update_gate`, by
    any `network_*` refusal, and by a jail-unavailable refusal (`gate: read jail unavailable`)
    on a network-requested operation. That refusal maps to `network_requires_confinement`; the
    result keeps the gate's diagnostic line and any "may have started" warning, and the failed
    operation is never retried.
  - One routing table, checked top to bottom. The command, tier and gate-capability checks run
    locally, so their refusals happen before any sign request; the signer check cannot (the
    socket has no capability query), so it happens before any human prompt instead:

    | Request and host | Route |
    |---|---|
    | A write, or a daemon-read verb | refused `network_grant_read_only` |
    | Reveal plus network on a Tier-1 host (any pin, including `net=allow`) | refused with the existing read-only refusal |
    | Reveal plus network on a Tier-2 host | one signed request carrying `Reveal` and `Net` (signed-route conditions below) |
    | No reveal; capability `enforcement=kernel` and pinned `net=allow` | the `SSHGATE_READ1 confined,net` envelope, on either tier and whatever the signer's state (absent, older or hosted); no sign request |
    | No reveal; any other Tier-1 host | refused `network_not_permitted` |
    | No reveal; any other Tier-2 host | signed with `Net=true` (signed-route conditions below) |

    Every signed route requires a Tier-2 host, a capability with `net_grants=true` (otherwise,
    or with no capability, `network_unsupported_gate`) and `enforcement=kernel` (otherwise
    `network_requires_confinement`), all checked locally before any sign request; then exactly
    one real `Net=true` sign request establishes signer support. An older daemon (its strict
    decoder rejects `net`) or a hosted backend (`net_unsupported:`) rejects it before any human
    prompt, HTTP submission or signing, and the MCP returns `network_unsupported_signer` with no
    SSH execution and no retry.
  - New refusals: `network_needs_reason`, `network_not_permitted`,
    `network_unsupported_signer`, `network_unsupported_gate`, `network_grant_read_only`,
    `network_requires_confinement`.
  - Error identities are stable: the daemon's `net_unsupported:` prefix and an older signer's
    strict-decode error on `net` map to `network_unsupported_signer`; the gate's new deny lines
    are the fixed strings in P4.2 (the `net` flag's deny maps to `network_not_permitted`, the
    daemon-read deny to `network_grant_read_only`); an older gate's 65 on `net` and its 77
    write deny of the envelope map to `network_unsupported_gate`. The MCP never retries or
    re-routes a network read on any response (one attempt; a refusal only invalidates the
    cache), so forged command output can at most mislabel a refusal. No refusal falls back to
    an ordinary read.
- *Acceptance:* the full MCP → signer → gate path is tested with a stale capability cache and
  with the jail becoming unavailable between the capability probe and execution; the named
  cases `M-NET-CACHED-OLD-GATE` (against the committed release gate), `M-NET-PIN-REMOVED-ABSENT`
  and `M-NET-LANE2-ABSENT`, each with its mutation and its expect-green twin, and
  `P-M-REVEAL-NET` with its legs; every row of the routing table; the envelope route on a
  pinned `net=allow` host with an absent, an older and a hosted signer, each sending no sign
  request; on a signed route, an older and a hosted signer each receive exactly one `Net=true`
  sign request, reject it with no prompt, no HTTP submission and no signature, and the MCP
  returns `network_unsupported_signer` with no SSH execution and no retry; a jail-unavailable
  refusal on a network-requested read maps to `network_requires_confinement` with the gate's
  diagnostic kept, invalidates the cache, and the next independent network call refreshes the
  capability before any prompt; reveal plus network on a Tier-1 `net=allow` host refused before
  any prompt; routing
  tested against the real capability producer (a gate built from P4.2 answering
  `SSHGATE_JAIL`), not only fabricated responses. No network-requested command runs unconfined
  on any interleaving, and none runs without network without a `network_*` refusal.
- *Depends:* P4.0; the end-to-end acceptance (the `M-` cases, the real-producer routing test,
  the full path) also on P4.2 and P4.3.

### Phase 5: provisioning and docs

**P5.1 — Provisioning and capability reporting.** Status: open.

- *Deliverables:*
  - `sshgate add` runs `gate doctor --pin --net=<deny|allow> --json` on the fresh bootstrap
    connection, before the forced command is installed, for both tiers. On the idempotent path
    (the host is already gated) it uses `SSHGATE_JAIL` instead, because a `doctor` command sent
    through the forced command would be denied as an unsigned write.
  - `--read-only` on a host without the profile is refused unless `--accept-classifier-only`.
  - The registry's `enforcement` field becomes a capability snapshot
    `{enforcement, pinned, net, label, label_clause_unmet, probed_at}` copied from `SSHGATE_JAIL`,
    with `probed_at` in UTC RFC 3339. A missing or incomplete snapshot reads `unknown`; a label is
    never reconstructed from `enforcement`.
  - `status` and `ping` refresh the snapshot through `SSHGATE_JAIL`. `list_servers` and `status`
    show the stored label with `as of <probed_at>`, and state the signer tier separately as a
    write statement. A failed refresh keeps the old timestamp and reports the failure.
  - Every read's tool result reports `Enforcement: "unknown"`; `HostCapability` carries the
    snapshot, never presented as this command's enforcement.
- *Acceptance:* the MCP half of `U-LabelContract` across `status`, `ping` and `list_servers`;
  `U-RunEnforcementUnknown`; `P-M-ENFORCEMENT-UNKNOWN` registered; provisioning tests for both
  tiers and the idempotent path.
- *Depends:* Phase 4.

**P5.2 — Docs and instructions.** Status: open.

- *Deliverables:* rewrite the MCP server instructions: describe network through effective
  enforcement and pin or grant policy, not label prefixes. An ordinary jailed read has network
  when the host is pinned `net=allow` or the read carries a signed network grant; a read that
  runs unconfined (the classifier-only fallback on an unpinned host whose jail is unavailable)
  has network; every other ordinary jailed read has none, whatever its label
  (`kernel-jailed, network open — not read-only` has network, and either `classifier-only`
  label can describe a jailed run without it). Jailed daemon-read verbs have no network, even on
  a host pinned `net=allow`; their permitted unconfined fallback (unpinned host, jail absent,
  confinement not required) keeps it. An explicit network request for a daemon-read verb is
  refused. Gates older than
  this release keep network for every read, including inside their Phase-1 jail.
  `network=true` needs a reason; it needs a new approval except without reveal on a host pinned
  `net=allow`, where the pin-authorised envelope needs no tap (reveal plus network is always a
  signed, approved request). Say what each label means. Also: the read-jail lines in `AGENTS.md`,
  `README.md` and `ROADMAP.md`; the kernel-confinement section of `THREAT-MODEL.md`, which
  becomes the Phase-1/2 contract plus the residual list; `update_gate`'s result and hint, which
  say that the update turns off network for unsigned reads that run in the jail on a host not
  pinned `net=allow` (reads that fall back to classifier-only keep it), and how to restore it; the Ubuntu
  24.04 AppArmor user-namespace profile (documentation only). Everything stays generic: no hosts,
  names or paths.
- *Acceptance:* every statement about the jail matches the built code and the label table; the
  docs claim nothing the label switch does not yet allow.
- *Depends:* P5.1.

**P5.3 — Per-command enforcement result.** Status: deferred.

- Reporting how each individual read ran (a gate-written trailer requested through an envelope
  flag) is specified but out of scope for this work item. It needs its own critique and review
  before code, and no other step depends on it. Until then every read reports `unknown` and the
  authoritative per-command record is the gate's audit line.

### Phase 6: matrix and fidelity

**P6.0 — Remaining characterisation probes.** Status: open.

- *Deliverables:* throwaway probes on disposable VMs, results recorded in the commit message:
  block-device transport classification against a software iSCSI LUN and an NVMe/TCP namespace
  (both must classify `network` and be covered without `accept_fs=network`); an XFS
  external-log fixture with direct and loop/nbd/network `logdev=` variants and an outside
  backing-I/O observer; module autoload through binfmt on a kernel below 6.14 (information
  only); a socket `core_pattern` receiver on a kernel 6.17 or newer, recording that the full
  core reaches it (not covered by the label).
- *Acceptance:* each probe's verdict is recorded; a result that contradicts the read-safe list or
  the backing classifier changes the code first.
- *Depends:* Phase 5.

**P6.1 — Full fidelity.** Status: open.

- *Deliverables:* `make test-fidelity` and `tests/testdata/fidelity-expected.txt`, extending the
  smoke target (which stays a subset): the classifier corpus read rows plus the diagnostic set
  (`ps aux`, `top -bn1`, `ss`, `ip`, `df`, `journalctl`, `/tmp` reads, git in `/tmp`, `sqlite3`,
  `getent`, `id`, `who`, the daemon-read verbs), at native ABI and ABI 1, non-root and root.
- *Acceptance:* every difference matches a declared category; Go CLIs (`docker`, `kubectl`)
  are characterised below Landlock ABI 6, and the daemon-read verbs at ABI 5 and ABI 6.
- *Depends:* P6.0.

**P6.2 — VM matrix and CI lanes.** Status: open.

- *Deliverables:* runs on Ubuntu 22.04, Ubuntu 24.04 with and without the AppArmor user-namespace
  profile, Debian 12, RHEL 9 and Amazon Linux 2023. Capable configurations run `test-jail`,
  `test-jail-root`, `test-fidelity` and `doctor --json`. Configurations that intentionally lack
  the profile run a new `make test-jail-expect-absent` (doctor reports Absent with the expected
  reason, an unpinned read runs classifier-only, pinning is refused or a supplied pin denies
  reads, and network-requested reads are denied before `X`). Expected capability is declared per
  configuration and lane before the run. The jail CI workflow gains a root job, a mutation job
  (path-filtered on the jail and gate packages) and a fidelity job, all in CI mode.
- *Acceptance:* a recorded distro/configuration/lane → label table. No distro is documented as
  read-only before this step is done. The matrix includes an ABI-5 kernel (6.10/6.11), an ABI-6
  kernel (6.12–6.14) and an ABI ≥ 9 kernel; Debian 12 runs the daemon-read rows with `docker.io`
  installed; RHEL 9 and Amazon Linux 2023 record their `systemctl` `RUNPATH` and interpreter
  shapes against the admission rule.
- *Depends:* P6.1.

### Phase 7: turn the label on

**P7.1 — Enable `read-only (kernel)`.** Status: open.

- *Preconditions:* P6.2 green on every matrix configuration; the full mutation union green at
  native ABI and ABI 1, non-root and root; the review of every retained read-safe filesystem
  type for the positive no-delegation criterion is complete, and any type that fails has left
  the list; an independent review of the whole read path is GO, with the label contract, the
  residual list and the not-covered list as review targets.
- *Deliverables:* `confine.KernelLabelEnabled = true` (the only step that sets it); the full
  matrix re-run; `THREAT-MODEL.md`, `README.md` and the MCP instructions publish the contract
  below with its not-covered list.
- *Acceptance:* `U-LabelContract`'s enabled-state cases are the live ones and pass; the matrix
  is green after the switch.
- *Depends:* P6.2.

### The contract P7.1 publishes

A read on a host labelled `read-only (kernel)`:

- **Files:** cannot change file contents, metadata or directories on any reachable filesystem,
  except its private `/dev/shm`; cannot open device nodes other than the six re-bound ones, or
  write any of them except `/dev/null`; cannot write or resize an existing host FIFO. Mounts of
  filesystem types not on the reviewed read-safe list are hidden unless the pin's `accept_fs`
  opts network filesystems or `autofs` in.
- **Local daemons:** cannot contact them over sockets of any family or through filesystems that
  forward to a daemon; host System V/POSIX IPC and kernel keyrings are inaccessible.
- **Other processes:** cannot signal, trace or retune a process outside the jail, or read its
  memory, file descriptors or environment.
- **Kernel settings:** cannot change mounts, namespaces or sysctls, or use any capability in the
  initial user namespace.
- **Network:** cannot open an IPv4/IPv6 socket unless approved, and an approval removes the label.

Not covered, and stated on the same page: kernel bugs; module autoload; crash dumps to a socket
`core_pattern` handler; page cache and shared machine resources (including CPU-timer accounting
on other processes); shared file locks; FIFO drain by reading; filesystem housekeeping a read can
trigger; exposure of a hidden mount by something outside the read; root-registered fixed
`binfmt_misc` interpreters; abstract socket name squatting; automount with `accept_fs=autofs`;
driver-specific proc and sysfs side effects; notification events and kernel log lines; data the
SSH user can already read; declared fidelity losses; best-effort cleanup of descendants; audit
and output stalls on a stalled filesystem; the daemon-read verbs (own label); classifier-only and
unpinned hosts; signed writes, which run unconfined by design.

---

## Work item 2: Approval lifecycle (#76 approval-assist, #65 async approval)

**Definition.** Every write, and every reveal, grant request, server revoke, gate update and
transfer, carries a reason the agent supplies. The request becomes a durable approval record
held by the signer. The approver sees a review card: the exact commands with secrets
display-redacted (hidden-byte counts and the SHA-256 of the exact bytes shown), the route facts
labelled as requester-supplied, the reason, and an advisory AI assessment of whether the
commands match the reason. The assessment never changes what is signed, and a failed or late
assessment shows as unavailable. The signer signs when the approved request is claimed for
execution (sign-at-approval), so signatures stay short-lived while a pending request can live
longer. A synchronous call waits for the approval and returns `approval_pending`, having run
nothing, if it does not come in time. On Linux, an asynchronous call hands the job to a
user-level executor service and returns at once; the agent collects results with
`await_approvals` and `list_pending_approvals`. Operators can list and cancel pending requests,
and deny all pending requests on Telegram. The local Telegram signer and the hosted signer serve the same records.

**Decided behaviour that engineers must preserve:**

- A synchronous request is refused before any prompt above 32 steps, any command over 4 KiB,
  or 24 KiB in total (`request_too_large`).
- A synchronous write whose approval has not arrived after about 5 minutes returns
  `approval_pending`; approving the card later does not run it, and the card says so.
- Standing grants become per-uid and host-bound. A write approved under a grant is signed only
  when claimed; a grant revoked or expired before the claim stops it. Grants requested by older
  (v1) clients no longer auto-sign; every v1 sign request prompts.
- A command that cannot be displayed faithfully is refused (`request_unrenderable`), never shown
  fully hidden.
- Upgrade order: signer and hosted signer first, then the MCP. A new MCP in front of an older
  signer fails writes with `signer_incompatible`.
- Hosted admins can cancel requests one at a time (v1 and v2) but cannot approve or vote.
  Hosted deny-all moves to v0.3 (owner decision 2026-11-01, gap ruling R-Q4). Admins are created
  offline with `--bootstrap-admin` (or `SIGNER_SERVER_BOOTSTRAP_ADMIN`).
- One signer per approvals directory and one executor per job directory, each on a local
  filesystem.

**Acceptance for every sub-phase:**

```sh
make vet
go vet -tags integration ./...
make test
make build
make verify-no-sqlite-local verify-no-humanauth-local
make verify-gate-closure verify-mcp-closure verify-lifecycle-closure   # from A1a on
GOOS=darwin GOARCH=arm64 go build -o /dev/null ./src/mcp/cmd/sshgate-mcp
GOOS=darwin GOARCH=arm64 go build -o /dev/null ./src/signer/cmd/sshgate-signer-telegram
```

plus the frozen wire and golden selectors (local socket and envelope goldens, `sigwire`, the
hosted wire-frozen and ratchet tests, the MCP tool-registration and denial-shape tests), which
must stay unchanged except where a sub-phase names the change. The gate's bytes must not change:
no new package enters the gate's dependency closure, and each sub-phase's gate build has the same
sorted closure as its own base commit and an identical `.text` section and symbol table (names,
sizes, kinds) in unstripped builds. The stripped hash itself may move when a file is added to a
package in the closure (for example `src/redact`): the linker reorders its name table and file
index even though no new code is linked. Sub-phases that start before #22 merges compare against
A0a; A0b records the final baseline once it has merged. Tests are not concurrency-safe: run one test process at a time, and
only one runner owns the Docker-backed integration suite.

**Acceptance at the end of each phase:** the above, `make preflight`, and an independent review
of the phase. These sub-phases are high-stakes and get a focused review of their own: A1a,
A1b and A5 together (schema, state core, wire); A2 and A3 together (display fidelity); A6; A7;
A9; A10 and A11 together (the hosted trust boundary); B0; C2.

**Design rules.** Approval state is write-once facts with derived views: the process that owns
a store has one commit function and one reconciler for it, views are pure functions, time-based
closures (expiry, closed claim windows, erased signature material) are committed as facts before
any answer depends on them, and held authority ends at the earlier of a wall-clock and an
elapsed-time bound. A step that adds a durable record type, a second writer for a fact, or a
clock-held state needs a design change in this file first.

### Phase A: contract, engines and synchronous migration

Sub-phases, in dependency order. A sub-phase starts when everything in its *Depends* column is
merged; sub-phases with no dependency between them may run in parallel.

| ID | Deliverable | Depends |
|---|---|---|
| A0a | Re-ground on main before #22 Phase 2 merges; record that base's gate build hash and dependency closures | — |
| A0b | Re-ground on the merged #22 code; record the gate build hash and dependency closures as the final baseline | Work item 1, A0a |
| A1a | `src/approvalplan`: plan and draft types, validators, bounds, IDs and storage keys, canonical hashes, record schemas, reason validation; closure-check Makefile targets | A0a |
| A1b | The pure state core (`View`, `Apply`, `Next`, `Decide`, `EffectivePolicy`, `GrantLive`, `JobView`, `JobNext`, the claim answer, the notify planner) with its property and model test harness | A1a |
| A2 | `src/redact` span API; `RedactSpans(...).redacted == RedactString(...)` on every corpus | A0a |
| A3 | `src/approvalreview`: review snapshots, neutralized text, the Telegram part packer, the hosted view model | A1a, A2 |
| A4 | `pkg/signerkit/assist`: assessor interface, fail-closed provider input, deadline-bound runner, bounded pool, OpenAI-compatible provider | A1a, A2 |
| A5 | `src/approvalwire` and the MCP approval client: six local socket kinds and the hosted `/v2/approvals` routes, with a closed error-code set | A1a |
| A6 | The lifecycle engine over a memory store: single writer, reconciler, startup, orderly stop | A1b, A4 |
| A7 | The local signer: v2 kinds, peer credentials, legacy (v1) adapter, v2 grants; v1 sign never spends a grant | A5, A6 |
| A8 | The Telegram notifier reconciler: review cards, decision cards, challenges, startup order | A3, A4, A6, A7 |
| A9 | Hosted migration 7 and the v2 row store | A1a, A1b |
| A10 | Hosted v2 machine plane, engine, redactor, assist and worker | A1b, A3, A4, A5, A6, A9 |
| A11 | Hosted human plane and reference app: redacted rendering, session-bound vote challenges, eligibility | A3, A4, A10 |
| A12 | The local signer's stateless proxy to a hosted signer | A7, A8, A10, A11 |
| A13a | `src/mcp/jobplan`, phase-aware SSH execution, `registry.ReadCurrent` | A1a, A1b |
| A13b | MCP synchronous migration: every write path uses the approval client and carries a reason; nine new denial classes; docs and skills updated for the reason | A5, A7, A12, A13a |

*Phase A done when:* every write tool requires a reason and runs through v2 records with
sign-at-claim on both the local and hosted signer; the integration suite passes with a
scripted notifier; no signed command or signature appears in any error or log on any signed
path; the tool count is still eleven.

### Phase B: durable local store

| ID | Deliverable | Depends |
|---|---|---|
| B0 | `internal/securestate`: `ListNames`, `Remove`, `RemoveOrphanTemps` (additive) | A0a (may run during Phase A) |
| B1 | One securestate file per approval record; exclusive directory ownership lock; startup over the file store | Phase A, B0 |
| B2 | The restart matrix, shutdown that leaves records untouched, and the `/renotify <handle>` admin command | B1 |

*Phase B done when:* a pending record with a delivered card survives a signer restart and stays
votable through the same card; an interrupted send is resent only by `/renotify`; a second signer
on the same approvals directory refuses to start.

### Phase C: asynchronous execution

| ID | Deliverable | Depends |
|---|---|---|
| C1 | `src/executorwire` and the executor core: `exec_submit`/`get`/`await`/`list`, a socket restricted to the user's own uid, the job store, admission, the submit window | Phase B |
| C2 | The executor job engine (`JobNext`): one actor per job, claim before signed steps, step checks, reports, retention | C1 |
| C3 | MCP async: the `async: true` option (reads ignore it), the `await_approvals` and `list_pending_approvals` tools (thirteen tools), the executor probe in `status`, the `executor_unavailable` refusal, and the thirteen-tool docs sweep | C1; merges after C2 |
| C4 | Packaging: `sshgate-executor` as a systemd user unit, install and uninstall scripts run by the user, Linux-only release build, install docs | C1 |
| C5 | Async integration and end-to-end tests: approval leads to execution, await returns the stored result, killing the executor mid-run reports `indeterminate` | C2, C3 |

*Phase C done when:* an async call returns once its approval card is sent; the agent can collect
the result after approval; macOS and bundle installs without an executor get
`executor_unavailable`.

### Phase D: queue operations and finish

| ID | Deliverable | Depends |
|---|---|---|
| D1a | In-memory deny-all and cancel snapshots bound to the listed items (v2 records only, R-Q4); execution-report display states | Phase C |
| D1b | Telegram `/pending`, `/deny_all` (with confirmation) and `/cancel <handle>`, each restricted to the allowed user in a private chat | D1a |
| D2 | Hosted per-request admin cancel (v1 and v2), v2 pending pagination, client-reported execution views. Hosted deny-all moves to v0.3 (R-Q4). | Phase C |
| D3 | Retention and storage policy confirmed end to end; queue metrics in `status` and hosted logs; THREAT-MODEL additions (grants, client-reported results, requester-supplied route facts); design, testing and roadmap docs | D1b, D2 |

*Work item 2 done when:* D3 is done and the final review of the whole work item is GO.

---

## Release gate: the journey E2E

The v0.2 release is not done until a real user's journey passes end to end, automatically, on every
push and pull request. Status: in progress.

**What it is.** `make test-journey` and a required `journey` CI job drive the installed binaries
(`sshgate`, `sshgate-mcp`, the local Telegram signer as its systemd service, the gate on two SSH
targets) through a real MCP client over stdio. A fake Telegram Bot API process stands in for the
phone: it taps the rendered Approve or Deny button now, after the synchronous wait, or never. The
installation follows the README's commands as literally as a container allows. Nothing leaves the
runner: no real Telegram, no external model calls, no published ports.

**Journey.** Fresh install → useful read-only diagnosis (and a Tier-1 write refused) → approve
immediately → a two-command fix approved late in the window → deny → never, and a tap after expiry
→ signer restart while an approval is pending → two-server secret transfer. Each step asserts real
effects on the targets (file bytes, modes, service health), card edits, signer and gate audit lines,
and that no secret appears in any transcript. Work item 2 extends it: durable pending approvals
across a restart (Phase B), async submit, late approval and result collection, and the refusal of
`async` with `reveal` (Phase C).

**Rules.** Every scheduled scenario runs; none is skipped when infrastructure is missing (that is
a failure). No blind sleeps or automatic reruns. Failure artifacts exclude keys, tokens and secret
fixtures. The read jail is exercised in the dedicated jail workflow; the journey's targets assert the
classifier fallback honestly (`enforcement=classifier`) rather than claim a jail pass. The suite
never edits `dist/gate`; it tests the committed gate and the candidate gate separately.

**Steps.** J1 the fake Telegram service (`tests/journey/faketg`, `tests/journey/cmd/fake-telegram`);
J2 the disposable rig (controller container with systemd, two SSH targets on an internal network,
literal install, MCP transport); J3 the main-line scenarios; J4 the Makefile target, CI job and
testing docs; J5 the work item 2 extensions. J1 and J2 run in parallel; J3 needs both; J4 needs J3;
J5 lands with work item 2's Phases B and C.

**Acceptance.** `make test-journey` green twice in a row locally and in CI within a 20-minute test
budget; `make e2e` includes it; one outside tester also completes a cold install from the README by
hand before the release is tagged.

---

## Work item 3: Signature terminal (#81)

**Definition.** A transparent, gated SSH terminal. An operator, or any terminal-capable agent,
uses an ordinary SSH client with a gate-routed key. Reads run as they do through the MCP, inside
the read jail. A command that needs a signature does not run; the gate prints a challenge that
commits to the exact command and the host. The user signs the challenge with the signer, which
applies its normal approval, pastes the signature back, and the gate verifies it exactly as it
verifies any signed write before running the command. The terminal adds a new way to deliver a
signature, not a new trust path: the per-write signature verified on the host stays the boundary.

**Constraints from existing decisions.** The gate must never wrap a live `/bin/sh`: persistent
shell state, `eval`, history and interactive-program escapes would turn per-command gating into
an arms race (see #25 in ROADMAP). Today's forced-command line pins `no-pty` and that pin is
golden-tested, so terminal access needs its own key line or its own design for PTY handling.

**Build steps.**

**T0 — Design (first).** Status: open. Decide and write into this file: the session model (the
gate reads each line, parses it to argv and classifies it itself, as #25 describes, or another
model that preserves per-command gating); the challenge format and how it binds the command,
the host fingerprint and an expiry, reusing the existing signed payload rather than a new
signature scheme; how the user obtains the signature (a signer command or approval surface) and
how the pasted signature is accepted; the key-line and PTY policy; how the read-jail label is
shown in the session; and how this relates to #23 (interactive prompt forwarding) and #25. The
design gets a critique pass and an independent review. *Done when* the review is GO and T1–T5
below are rewritten as concrete steps.

**T1 — Gate session mode** (line reader, argv classification, reads through the jail, a write
answered with a challenge). **T2 — Challenge and signature exchange** in the gate, verified
through `VerifySigned`. **T3 — Signing surface** for a pasted challenge on the local and hosted
signer, with the normal approval. **T4 — Provisioning** of the terminal key line through the
human-only CLI. **T5 — Tests and docs**: a write without a valid signature never runs; a
signature for one command or host does not run another; reads in the session carry the same
jail guarantees as MCP reads; THREAT-MODEL and README describe the terminal. Status of each:
open.

*Depends:* Work item 2.

---

## Work item 4: Hosted signer as a remote MCP server

**Definition.** The hosted signer is reachable as a remote MCP server by any MCP client. For
clients that cannot hold keys, the server holds the SSH client key and runs SSH on their behalf.
The process that holds SSH keys and runs SSH, and the signer that holds the gate-signing key,
run as separate processes under separate users. Every target's gate still verifies every write:
the remote MCP never becomes a way around per-write signatures. Two ways of reaching targets
are supported:

- **Plain `authorized_keys`**, as today: the server's SSH key is pinned to the gate's forced
  command on each target.
- **OpenSSH certificates**: targets trust an SSH certificate authority (`TrustedUserCAKeys`
  with principals) and the certificate forces the gate as its command. The SSH CA key is a
  separate key from the gate-signing key. MCP clients receive short-lived read certificates;
  writes are still individually signed requests verified by the gate.

It is packaged so it can be published to MCP registries and installed as an MCP server.

**Build steps.**

**H0 — Key custody design (first).** Status: open. Decide and write into this file: where the
SSH client key, the SSH CA key and the gate-signing key live; which process and user holds each;
how each is generated, rotated and revoked; whether each is held behind a `crypto.Signer` that
can be backed by a KMS or HSM; how MCP clients authenticate to the server and how a client's
identity maps to SSH principals and to approval records; certificate lifetimes; and how
provisioning installs the CA trust and principals in the same human-only step that installs the
gate. Critique pass and independent review. *Done when* the review is GO and H1–H6 are rewritten
as concrete steps.

**H1 — Process and user split:** an SSH runner and the signer as separate services and users,
with a narrow interface between them. **H2 — Remote MCP transport** with client authentication,
exposing the agent tool surface (provisioning stays off it). **H3 — Server-held SSH key mode**
for clients that cannot hold keys. **H4 — Certificate mode:** CA key, short-lived read
certificates, provisioning of `TrustedUserCAKeys` and principals with the gate as the forced
command; plain `authorized_keys` keeps working. **H5 — Packaging and publication** as an MCP
server (`server.json`, registry metadata, install docs). **H6 — Tests and docs:** a write
through the remote MCP without an approved signature never runs; a read certificate never
authorises a write; a compromised MCP client cannot obtain the gate-signing key; THREAT-MODEL
and approval-architecture describe the new tier. Status of each: open.

*Depends:* Work item 3, and the hosted signer's release gates in ROADMAP.

---

## Work item 5: Secret injection

**Definition.** A command refers to a secret by name instead of by value. The gate looks the
secret up in an encrypted store on the target host, supplies the value to the command when it
executes, and redacts that value from the command's output. The agent never holds the value: it
does not appear in the request, the approval, the agent's output or the logs.

**Build steps.**

**S0 — Design (first).** Status: open. Decide and write into this file: the reference syntax and
how the classifier and the approval card show a reference; how the value reaches the command
(environment, file descriptor or file) and what other processes on the host can observe; which
commands may use secrets (signed writes only, or reads too) and how that interacts with the read
jail; how the on-host store is encrypted and where its key lives; how secrets are added, rotated
and removed (for example over the existing end-to-end encrypted `transfer`); exact-value
redaction of injected secrets in every output sink; and the audit record. README currently says
SSHGate is not a secret manager, so the design also states the new scope. Critique pass and
independent review. *Done when* the review is GO and S1–S4 are rewritten as concrete steps.

**S1 — On-host encrypted store** and its management verbs. **S2 — Injection at exec** in the
gate. **S3 — Redaction** of injected values across every sink. **S4 — Tests and docs:** an
injected value never reaches the agent through output, errors, approvals or logs; a reference
to a missing secret fails closed; THREAT-MODEL states what injection does and does not protect.
Status of each: open.

*Depends:* Work item 4.
