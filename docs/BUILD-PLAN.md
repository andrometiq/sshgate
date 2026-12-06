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

### Release v0.2: status 2026-11-01

This section is the current status of v0.2: what is merged, what is built but not merged, what is
designed but not built, what comes next, and how to resume. The step statuses further down
describe `main`; work on feature branches is listed here and is marked `done` there only when it
reaches `main`. "Merged" below means merged into the integration branch
`feat/76-65-approval-lifecycle`, not into `main`.

**What works today for a user.**
- `main` is the v0.1.x line (latest release v0.1.5): the shipped tool surface plus #22 Phases 1–2.
  The released gate binary is in `dist/gate/`. Install and use from `main`.
- The integration branch is green under `make test`, but **v0.2 is not release-complete**: the MCP
  client still uses the v1 approval paths (A13b and the Q3 port are not built), the executor is not
  wired into production, and the release gate below has not been run. Don't install from it.

**Scope.** v0.2 is the rest of work item 1 (the read jail, #22 Phases 3–7), all of work item 2
(the approval lifecycle, #76 and #65), with **all six approval-using MCP tools on the v2 path**
(owner decision 2026-11-01, gap ruling R-Q3), and green CI including the journey job. Hosted
deny-all moves to v0.3 (owner decision 2026-11-01, R-Q4). Everything else waits for v0.3
([ROADMAP.md](ROADMAP.md)). Detailed plans: [plans/v0.2/](plans/v0.2/README.md).

**Where the plans are.**
- Spec: [approval-lifecycle-spec.md](plans/v0.2/approval-lifecycle-spec.md).
- Lane contracts and dated lane rulings: [wave3-lanes.md](plans/v0.2/wave3-lanes.md) (§2 graph,
  §3 contracts, rulings at the end).
- Gap rulings and the owner questions Q1–Q5 (all answered):
  [wave3-gap-rulings.md](plans/v0.2/wave3-gap-rulings.md), with the 2026-11-01 answers at the end.
- The Q3 tool port: [q3-tool-port-design.md](plans/v0.2/q3-tool-port-design.md) (design GO, not
  built).
- The #22 Phase 5 plan (`read-jail-p5-plan.md`, parked on owner questions O1–O5) and the Phases 6–7
  plan (`read-jail-p6-p7-plan.md`) are in `docs/plans/v0.2/` on `main`; they reach this branch
  when `main` is next merged in.

**Merged into the integration branch** (each lane: independent review, an end-of-lane check
against its full contract, race tests).
- Earlier waves: B0, A1a (with A1a-net, A1a-fr and A1a-oq1), A1b, A2, A3, A4, A5, A6 (with A6E,
  A6R and A6P), A7, A9, A13a, B1s, C1, C4, #22 P4.0 and the signer and MCP sides of the per-read
  network permission (P4 lanes S and M).
- A10, all commits, including the approvals rate limiter (600/min in its own bucket) and the
  signer-server's refusal of admin bootstrap (lifted by ADM, below).
- A8, all six commits, the command-gate security fix and the lane close: the local Telegram signer
  always builds the lifecycle, with the new `[approvals]` config section.
- A11, all six commits and the redacted-display follow-up: the hosted signer's human plane.
- B1f (file-store fault seams and measurements) and basefix (requested validity frozen at
  submit; `Wait` answers decided records at once).
- A12, all four commits: the hosted v2 client, the forwarder runtime, the `main.go` wiring and
  `tests/hostedproxy` (end to end, older-server fixtures, contention harness).
- B1w: the signer opens the durable approval store at `journal_root` right after the socket lock;
  hosted mode never opens a store.
- A1a-auth: `Summary.auth_mode` on approved v2 summaries (gap ruling 16).
- D2: hosted per-request admin cancel for v1 and v2 rows, durable v1 cancel evidence (gap ruling
  31), client-reported execution views and the refapp cancel control. No hosted deny-all (R-Q4).
- C2 commits a–e: executor Submit with the bounded return, the `WaitMany` waiter, command-job
  `JobNext`/Claim/step/report, retention, and a command job through the hosted proxy under busy;
  plus a waiter test fix for `Wait`'s at-once answer on decided records. Production admission is
  unchanged, and `src/executor/cmd/sshgate-executor` does not yet start the job engine (C2i).
- Cleanup: 3,041 stray `pkg/signerkit/lifecycle/filestore-stress-*` test-output files removed and
  ignored in `.gitignore` (test data only).
- B2: `ResolveAdmin`/`Renotify` (`pkg/signerkit/lifecycle/admin.go`), Telegram `/renotify` with the
  E64 gate, restart cutpoints, the restart matrix and SIGTERM owner-stop tests. Merged with its
  two review fixes: the startup future-dated count follows SA-1 rule 3 (approved records with an
  open window and `decided_at` more than 5 s ahead; the 5-minute band is withdrawn), and the
  ambiguous-ID refusal is audited as `command_refused{ambiguous_id}` (gap ruling 4).
- `make test`'s race timeout raised from 30m to 60m (see "Known risks").
- ADM ([hosted-admin-bootstrap.md](plans/v0.2/hosted-admin-bootstrap.md)), C1–C3 and the review
  fixes: offline `--bootstrap-admin` and `SIGNER_SERVER_BOOTSTRAP_ADMIN` again (owner decision
  2026-12-05), owner-checked bootstrap artifacts (a v0.1.5 flaw), the startup roster line, no vote
  buttons for non-operators, an account-writer source scan, and an installer that checks its
  configuration before root and stops the service before any bootstrap. srcmut set `adm.json`.

**Built but not merged.**
- `feat/22-p3`: #22 Phase 3 (P3.0–P3.2) with its phase-end review fixes. Needs the phase-end runs
  on fresh Debian 12, Ubuntu 24.04 and Arch VMs, the CI union, and the merge to `main`.
- `feat/22-p4-g-early`: lane G (G-1b, G-2, G-3, docs) on top of `feat/22-p3`. All non-root mutation
  cases are killed. It waits for a root jail test run, `sudo make test-jail-root`, for the root and
  FUSE legs. `feat/22-p4-g` is the older G-1a base; keep it.
- `feat/journey-e2e`: the real-use journey test (`make test-journey` on that branch), the CI
  `journey` job and a signer fix for an early tap. Its first hosted CI run is pending. It merges to
  `main` and then to integration ahead of C5; when it meets A13b's v2 tools it needs the journey
  edits in the Q3 port design §4.3a as amended by §8.
- `wip/a10-5`, `wip/a8-1` (remote copies): older interrupted work. The finished versions are
  merged; don't use these.
- `feat/v1.2-redactor`: a reference for a later port, not a merge. It lives only in the
  maintainer's clone (not on GitHub); keep it.

**Designed but not built.**
- **The Q3 port lanes** ([q3-tool-port-design.md](plans/v0.2/q3-tool-port-design.md) §4): A13c (new:
  receipts, annotations, `AdminOutcome`, `TransferRunner`, the evidence buffer), A13b c1–c7 (the MCP
  sync migration of all six tools, scope grown in c2, c5, c6 and c7), C2f–C2i (executor runs every
  admitted kind, admin and transfer dispatch, production wiring and goldens), C3 (small) and
  A13b-docs. The spec and rulings fold in its §1.5, §5 and §8 is not yet applied.
- **D1a** (in-memory deny-all and cancel snapshots, v2 records only) and **D1b** (Telegram
  `/pending`, `/deny_all`, `/cancel`).
- **D3**: the `status` surface (queue metrics, including B2's future-dated startup count), the
  hosted log names, THREAT-MODEL additions and the design, testing and roadmap docs.
- Not designed further yet: the executor fault-hook commit (gap ruling 41; the Q3 design calls it
  C2e, but the merged "C2 commit e" is the hosted-proxy busy case), C5, A0b, and the phase-end
  reviews for Phases A–D. #22 Phases 5–7 have plans on `main` (see above).

**Lane order for what's next.**
1. Fold the Q3 port design's spec, rulings and lane-plan texts (§1.5, §5, and §8's corrections)
   into the spec, `wave3-gap-rulings.md` and `wave3-lanes.md` on the integration branch.
2. A13c, cut from the integration tip. In parallel: A13b c1–c4 (A12, A13a and A1a-auth are merged),
   D1a (after B2), and the executor fault-hook commit (ruling 41).
3. After A13c: merge it into A13b's branch, then A13b c5–c7. Merge integration with A13c into
   `wi2/c2`, then C2f → C2g → C2h (after the fault hooks) → C2i.
4. D1b after D1a. A13b-docs after A13b; C3 after A13b-docs and C2i's goldens.
5. #22: Phase 3 phase-end on the VMs and merge to `main`; lane G's root legs, then P4.3 and P4.4;
   answer Phase 5's O1–O5 and revise its plan; then Phases 5–7.
6. Merge `feat/journey-e2e` (with the §4.3a/§8 edits), then C5, A0b, D3, the phase-end reviews and
   the release gate.

**Release gate for v0.2.**
- All the lanes above merged, and `make vet && make test` green on the integration branch.
- A PII audit of the repository and `make preflight`.
- `make vet && make test` on a stock Ubuntu 24.04 host.
- `make test-jail` on Debian 12 with an empty `GOMODCACHE`, and `sudo make test-jail-root`.
- The journey job green on CI.
- The C2 contention gate passes, or the owner accepts a relaxed gate (below).
- A cold install by an outside tester. It also sets `SIGNER_SERVER_BOOTSTRAP_ADMIN`, signs in as
  the admin, cancels one request, and finds the `account roster:` line in
  `journalctl -u sshgate-signer-server`.
- Hosted login lockout and step-up on cancel (ADM design §9, R5) merged and reviewed. Until then
  an admin session, guessable from a known account name, can cancel pending requests without
  step-up. This is its own lane.
- A final independent review of the full diff.
- Tag only on the owner's word.

**Open owner questions.** Lanes blocked by one of these don't start until it is answered.
- **C2 contention gate and the durable job format.** With 100 concurrent submitters only 23 jobs
  were admitted, with step-marker commit p99 of 9.5 s against a 1 s gate, because each step marker
  rewrites the whole job file. The spec names a body-file variant
  (`plans/v0.2/approval-lifecycle-spec.md:2118`), and gap ruling 33 sends that durable-format
  design to the owner. The alternative is to accept or relax the gate for worst-case jobs.
  Re-run `TestExecutorContention` (build tag `sshgate_perf`) on the current C2 code first.
- **Test machines.** Fresh Debian 12, Ubuntu 24.04 and Arch VMs for the Phase 3 phase-end runs,
  and a root run of `sudo make test-jail-root` for lane G. Both need the owner's hands.
- **#22 Phase 5 questions O1–O5**, listed at the top of the Phase 5 plan on `main`.
- **Release scope and process.** An internal velocity review recommends, not yet decided: gate
  commits only on serious review findings; merge Phase 3 sooner; move jail Phases 6–7 to a later
  release. The owner has this on hold.

**Known risks and follow-ups.**
- `pkg/signerkit/lifecycle` takes 14–28 minutes under `-race`, against `make test`'s former 30m
  timeout. Under parallel load it timed out three times; run alone it passed (1102–1305 s). The
  timeout is now 60m. A per-package timeout or splitting the slow file-store tests (lane B1f's
  files) is still owed before CI depends on it.
- Stray test directories: `filestore_acceptance_linux_test.go:240` calls `os.MkdirTemp(".", …)`,
  which left `filestore-stress-*` directories in the package. They are now ignored in `.gitignore`;
  the test's base directory still needs fixing (B1f). The signer process tests can leave
  `signer-process-test-*` directories under the temp dir.
- Hosted `claimOnce` mints before its transaction
  (`pkg/signerkit/hosted/approvals_v2_engine.go:545` vs `:559`), so a busy Claim discards one
  signature set. It is never returned; the A10 owner checks it.
- `pkg/signerkit/audit_sink.go:66` names only the legacy-expired outbox event (D3).
- `Servers.Remove` persists the process's cached registry without reloading, so a concurrent add
  can be lost (pre-existing; Q3 port design §6.3).
- CI `verify-gate` fails on this branch, as expected: `dist/gate/` holds the v0.1.5 binary and the
  gate source has changed since. `make release-gate` at the v0.2 cut fixes it; don't hand-edit it.
- `make preflight`'s `gitleaks` step scans `origin/main..HEAD`. On this branch that includes
  already-pushed test fixtures (claim-token hashes, `EXAMPLEKEY` strings, the stray
  `filestore-stress-*` records), so it reports findings. Before a push, scan the push delta instead:
  `gitleaks detect -c .gitleaks.toml --log-opts="origin/<branch>..HEAD"`, then run the remaining
  preflight targets. The scan range or a path-scoped allowlist for those fixtures is a follow-up.
- `TestHumanVoteOrdinaryWorkerLifecycle` can flake (401) under full `make test` load.
- Two more load flakes seen once on 2026-11-01 under heavy machine load (each passed alone, 10/10
  and 3/3): `TestRestartAfterFastClockCorrectionKeepsWindow` (`src/signer/cmd/sshgate-signer-telegram`,
  compares raw record bytes 200 ms after restart, so a late flusher write fails it) and
  `TestMemStoreConformance/Grants/elapsed` (`pkg/signerkit/lifecycle/lifecycletest`, a bounded
  wait in `grants.go:29`). Both need event-anchored waits instead of fixed sleeps.
- The hosted v2 pending query does a full scan; an index waits for the next hosted migration.
- Callback taps from non-allowed members of a group-linked legacy chat are still answered per tap
  (accepted limitation).
- Test-quality P3s: in `tests/hostedproxy`, an Add-after-Wait race is caught only under `-race`,
  legacy fixture labels, and a `t.Fatal` off the test goroutine in `replayAnswer`; B1w's test child
  processes have no parent-death signal; socket paths can exceed the length limit under a long
  `TMPDIR`; the A11 mutation-script selector.
- ADM follow-ups (design §9): the stubbed installer run as a committed test (the lane recorded
  one run); insert-if-absent for the bootstrap factor (R4); a hash of the secret for the resume
  path (N5, closes the stale-artifact case once the row exists); an injectable `lstat` to prove
  `O_NOFOLLOW` and the descriptor-owner check (N3), if wanted. Lockout and step-up on cancel are
  in the release gate above.
- B2 review P3s: `/renotify` on a full burst set replies `notification_limit` rather than the spec's
  "notification limit reached; cancel and resubmit"; the limit path edits the live card twice; the
  ambiguous-ID refusal is not rate-limited like other authenticated refusals (A8 ruling).

**How to resume.**
1. `git checkout feat/76-65-approval-lifecycle` (or a worktree of it). Read this section, then
   `wave3-lanes.md` §2–§3 and its closing rulings, `wave3-gap-rulings.md` (including "Rulings
   2026-11-01") and `q3-tool-port-design.md`.
2. `make vet && make test` to confirm the tip is green. Run nothing else heavy at the same time
   (see the lifecycle timeout above).
3. Test runs share one lock file (spec §0.3). At every merge, run the frozen selectors from the
   spec's "Frozen selectors" block: FROZEN-LOCAL, FROZEN-HOSTED and FROZEN-MCP.
4. Mutation checks use `go test -overlay` and never edit files in place.
5. A lane's task lists every ruling that names the lane, from both rulings files and the Q3 port
   design. Each lane gets an independent review and an end-of-lane check against its full
   contract. Step back after a third fix round on the same subsystem.
6. Start at "Lane order for what's next", step 1.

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
the jail, except the fixed `systemctl`/`docker` read verbs, which still run outside it. Other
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
| The fixed `systemctl`/`docker` read verbs run outside the jail | P3.2 |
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
  `daemon read, limited verbs: <binary> (not kernel read-only)`.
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

**P3.0 — Characterise the daemon-read verbs.** Status: open.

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
- *Depends:* Phase 2.

**P3.1 — Grammar, canonical argv, identity checks and endpoint pinning.** Status: open.

- *Deliverables:* a typed grammar per verb (typed flags and positional counts, values at most 128
  bytes, never starting with `-`, each flag at most once) producing a canonical argv;
  `FuzzLane2Parse` (the parse is idempotent on its own output and accepts only grammar tokens);
  `docker info` removed; binary and interpreter (`PT_INTERP`) identity checks, path-component
  checks and a refusal of `DT_RPATH`/`DT_RUNPATH`, all as hygiene (the gate trusts the installed
  client's dependency closure and does not certify it); endpoint pinning: `docker` gets
  `--host=unix://<socket>` (`/run/docker.sock` owned by root, or the pin's `docker_socket` owned
  by the gate's uid); `systemctl` gets `--no-pager --no-ask-password` and the system bus (plus
  `/run/systemd/private` for a root SSH user), each a root-owned socket; `--user`, `--host`,
  `--machine`, `--root`, `--image`, `--global`, `--context` and `-c` are never accepted. The
  verbs still run unjailed in this step.
- *Acceptance:* `P-L2-INTERP` and `P-L2-ADMIT` registered and mutation-proof with
  `U-Lane2ELFSearchTags` and the three `G-L2-ADMIT` fixtures; the fuzz target runs in
  `make test`.
- *Depends:* P3.0.

**P3.2 — Daemon-read verbs run inside `ro-v1`.** Status: open.

- *Deliverables:* `Spec.Lane2` with the canonical argv on fd 3; a closed environment
  (`PATH=/usr/bin:/bin LANG=C SYSTEMD_COLORS=0 TERM=dumb TMPDIR=/dev/shm` plus the pinned empty
  docker config); Unix-socket access only to the pinned sockets (Landlock `RESOLVE_UNIX` from
  ABI 9); `EXECUTE` granted only on the checked binary and its interpreter; network off; the
  exact daemon-read label in every pin state; the `memfd` deny if P3.0 adopted it, with its own
  leg; fidelity rows for `systemctl status <unit>` and `docker ps`.
- *Acceptance:* `P-L2-EXEC-NARROW` (`G-LANE2-PLUGIN-NOEXEC`) registered and mutation-proof;
  loader, re-exec and `memfd` characterisation legs record their outcomes;
  `make test-fidelity-smoke` includes the daemon-read rows.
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

**P4.2 — Gate: signed network and the envelope.** Status: open.

- *Deliverables:*
  - The admission window moved to P4.0 (done there).
  - The gate's signed path calls `gate.Verify` and honours `Verified.Net`; the P4.0
    `VerifySigned` wrapper keeps refusing `Net` for every other caller.
  - A network grant on an admin verb, a write or an unknown command is denied 77
    (`gate: network grant covers reads only`), checked immediately after `VerifySigned`
    succeeds and before the `SSHGATE_REVOKE` / `SSHGATE_UPDATE` / `SSHGATE_XFER_*` dispatch;
    the inner-envelope check (a signed inner command starting with `SSHGATE_READ`, denied 77)
    sits at the same point.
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
    verbatim, at least one printable byte. Refused 77 (`gate: bad envelope`): any other version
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
- *Acceptance:* `P-G-ENVELOPE` registered with `U-EnvelopeParse`, whose rows include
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
  are characterised below Landlock ABI 6.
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
  read-only before this step is done.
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
