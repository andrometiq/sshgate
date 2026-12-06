# Executor process fault cutpoints (gap ruling 41)

**Status: built** on `wi2/fh` as `executor: process fault cutpoints and release proof (gap ruling
41)` (7bf9339), on top of `wi2/c2` @ 79388a2. Reviewed (GO). Merged into the integration branch
on 2026-12-06 (`8e2350b`) together with the C2 body-file commits
([c2-body-files.md](c2-body-files.md)) that sit on top of it on the same branch. The Q3 port design calls this commit "C2e"; it is not the merged "C2 commit e" (the
hosted-proxy busy case, 23992cd).

This is the plan as built. §8 lists where the build departed from the design, and why.

S is `approval-lifecycle-spec.md`, R is `wave3-gap-rulings.md`, Q is `q3-tool-port-design.md`.

## 1. What asks for it

- **Ruling 23** (R): the fault protocol is `internal/faultpoint`, live only under build tag
  `sshgate_faults` and selected by `SSHGATE_TEST_FAULT=<cutpoint>`. A cut either exits or returns
  an error. Release proof: no `faultpoint` symbols in the signer and executor binaries, and the
  closure checks stay green.
- **Ruling 41** (R): C2 owns the executor cutpoints and the executor's release-absence proof; C5
  only uses them. B1f is merged into C2's branch before this commit, so the commit passes on its
  own (B1f's 84c9e9a is an ancestor of `wi2/c2`).
- **S C1:** an uncertain commit exits the process non-zero (SA-8). C1 built this with the
  in-package `store.update` seam.
- **S C2:** R3.1's exact cut (a check fails `stale_target`, the result commits, the process is
  killed, the registry is restored, and the restart performs zero dispatches and reports); an
  orphan marker becomes `indeterminate` and is never re-dispatched; a kill right after the final
  result keeps `final_at` equal to that commit's `now`; and crash injection at each of these
  points: before Submit, after Submit with the answer lost, after approval before Claim, after a
  marker before `Start`, after `Start` before the result, after result k before marker k+1 (inside
  and after the window), after the final result before the report, and after the report before
  `report_result`.
- **S C5:** killing the executor mid-SSH gives `indeterminate`. C5 uses a fault hook in the real
  binary, enabled only by a test build tag.
- **Q (C2h):** a crash after the marker and during SEND recovers as `indeterminate`, with zero
  further dispatches, and the report is sent. So C2h waits for this commit.

## 2. What already existed

- `internal/faultpoint`: `Exit(point)` exits 86 when the point is selected; `Error(point, err)`
  returns `err`. Without the tag both are no-ops, and a cut with a constant name leaves nothing in
  the binary (checked by building the signer both ways).
- B1f's release proof builds the signer and the executor unstripped and checks `go tool nm` for
  `internal/faultpoint`. For the executor that check was vacuous: it had no cuts.
- The signer's process tests build the real signer with `-tags=sshgate_faults` once and expect
  exit 86 at each cut.
- Executor crash coverage ran in process only (a memory store, `Close` plus `NewService` as the
  "restart"). Nothing killed a process between two durable commits on the real `JobStore`.
  `Close` latches commits; a crash does not.

## 3. Cutpoints (production code, `src/executor` only)

Every name is a string literal, so a release build keeps no trace of it. A cut fires at its first
occurrence in the process; a test picks the job shape so that the first occurrence is the one it
wants. Exit cuts exit 86. The two uncertain cuts exit 1 through the existing fatal path (the
store is poisoned, `Serve` returns the error, `main` exits 1).

| # | Name | Placement | Simulates | Recovery the spec requires |
|---|---|---|---|---|
| 1 | `executor.before-submit` | `call`, Submit only, just before the signer Submit | job committed, never submitted | restart Submits; one signer record; runs once |
| 2 | `executor.before-ack` | `commit`, before storing a `SignerAck` | Submit landed, answer lost | idempotent resubmit, identical bytes; one record; runs once |
| 3 | `executor.before-claim` | `call`, just before `Claim` | approved, not claimed | restart Claims (first mint) and runs once |
| 4 | `executor.after-marker` | `commit`, after a `MarkStep` commit lands | marker durable, no `Start` | `indeterminate`, zero dispatches, report sent |
| 5 | `executor.during-step` | the actor's `RunPhasedTo` wrapper: in tagged builds the stdout writer is wrapped so its first byte exits | killed mid-command after `Start` | `indeterminate`, never re-dispatched |
| 6 | `executor.before-result` | `commit`, before storing a `RecordResult` | `Start` done, result lost | `indeterminate`, one dispatch |
| 7 | `executor.after-result` | `commit`, after a `RecordResult` lands (a runner result, a check failure, or a Claim-expired result) | after result k | finality first; resume k+1 under a repeat Claim, or expire it; never re-run 1..k |
| 8 | `executor.before-report-result` | `commit`, before storing a `SettleReport` | report acked, settlement lost | byte-identical resend, acked |
| 9 | `executor.marker-uncertain-landed` | `JobStore.Commit`, after the write succeeds: an injected `ErrCommitUncertain` poisons the store for real | uncertain marker commit that landed | exit; restart gives `indeterminate`, zero dispatches |
| 10 | `executor.marker-uncertain-unlanded` | `JobStore.Commit`, before the write; same error, nothing written | uncertain marker commit that did not land | exit; the restart's repeat Claim runs the step once |

- **Gated cuts leave no residue.** Cuts 5, 9 and 10 carry extra logic, so they use the error form
  as a gate (`if faultpoint.Error(name, …) != nil && pendingMarker(job) { … }`). In a release
  build `Error` inlines to `nil` and the whole branch, the marker check and the stdout wrapper type
  are dropped.
- **`pendingMarker(job)`** is true when some step has a marker and no result. It limits cuts 9 and
  10 to the marker commit; the job commit's and result commit's uncertain paths were already
  tested.
- **The `commit` cuts (2, 4, 6, 7, 8)** sit in one type switch on the command around
  `s.store.Commit(next)`. They run under the service lock, which is harmless because the process
  dies at once.
- **The legacy (non-actor) Submit path** gets no cuts: nothing reaches it once command workers
  start, and C2i always starts them.

## 4. The process harness (test-only)

- **The child** is `src/executor/testdata/faultexec/main.go`. It wires the executor the way C2i
  will wire the real binary (`OpenLocal`, `OpenJobStore`, the registry, `NewService` with the
  signer client, `StartCommandJobs`, `Serve`) and exits 1 when `Serve` fails, as `main` does. It
  uses only exported API.
  - Its fake SSH runs the guard, refuses with `guard_refused` like the hosted-proxy test, appends
    one fsynced line to `$EXECUTOR_FAULT_DISPATCH_LOG` (the command and the signed payload's `TS`),
    then writes `ok\n` and returns 0. The line is written before the first stdout byte, so cut 5
    always sees the dispatch logged.
  - A watcher reads the store and cancels the context (an owner stop, exit 0) once every job has a
    `ReportResult` or an outcome. That avoids racing a SIGTERM against `SettleReport`.
- **The parent** is `src/executor/faults_process_linux_test.go`.
  - It builds the child with `-tags=sshgate_faults` into the test's temporary directory.
  - The signer is the A12 hosted-proxy harness, reused as is: a real lifecycle behind the daemon
    socket, through test-only imports, so `verify-executor-closure` is unaffected.
  - Jobs go in as an `exec_submit` frame on the child's socket: a single `run` write, or a
    two-write `run_batch`.
  - **Epoch 1** runs with `SSHGATE_TEST_FAULT=<cut>` and must exit 86 (or 1 for cuts 9 and 10,
    with stderr naming the uncertain commit). The parent then opens the store itself (the flock
    died with the child), asserts the exact state at the cut and closes it.
  - **Epoch 2** runs with no fault until the child exits 0; the parent asserts the recovery.
  - Every wait is bounded at 60 s. The child runs on the real clock; only case 7b moves the hosted
    clock between epochs.

## 5. Cases (`TestExecutorFaultCuts`, subtests in sequence)

| Case | Cut | Job | Approve in epoch | Between epochs | State at the cut | Recovery (epoch 2) |
|---|---|---|---|---|---|---|
| 1 | before-submit | run | 2 | – | job committed, no `signer_ack`, no hosted row | one hosted row, one Submit body, `succeeded`, 1 dispatch, report acked |
| 2 | before-ack | run | 2 | – | no `signer_ack`; hosted row exists | ≥ 2 Submit bodies, byte-identical; one row; `succeeded`; 1 dispatch |
| 3 | before-claim | run | 1 | – | ack set, no marker, mint count 0 | first mint at restart; `succeeded`; 1 dispatch |
| 4 | after-marker | batch | 1 | – | step 1 marker, no result; 0 dispatches | `[indeterminate, not_run]`; 0 dispatches; report acked, `executed [1]` |
| 5 | during-step | batch | 1 | – | marker, no result; 1 dispatch | `[indeterminate, not_run]`; still 1 dispatch |
| 6 | before-result | batch | 1 | – | marker, no result; 1 dispatch | as case 5 |
| 7a | after-result | batch | 1 | – | step 1 `succeeded`; no step 2 marker | step 2 runs once (same signed `TS`: the repeat Claim's set); `succeeded` |
| 7b | after-result | batch | 1 | hosted clock past step 2's window | as 7a | step 2 `expired_unexecuted`, `partial`; 1 dispatch; report acked |
| 7c | after-result | run | 1 | – | final: result and `final_at` set, no `report_result` | report acked; `final_at` byte-equal to the cut's |
| 7d | after-result | run | 1 | `servers.json` entry changed after admission, restored before epoch 2 | `stale_target`, no marker, 0 dispatches | 0 dispatches; `stale_target` kept; negative report acked, empty executed |
| 8 | before-report-result | run | 1 | – | hosted row holds the report; no `report_result` | report resent byte-identical; `report_result` acked |
| 9 | marker-uncertain-landed | run | 1 | – | exit 1; marker, no result | `indeterminate`; 0 dispatches; report acked |
| 10 | marker-uncertain-unlanded | run | 1 | – | exit 1; no marker | 1 dispatch via the repeat Claim; `succeeded` |

C2h adds rows for a transfer job at cuts 4 and 5 (5 fires at SEND's first stdout byte); its fake
grows a second leg. The C2 body-file work added a lost-body row at the before-report-result cut
([c2-body-files.md](c2-body-files.md) §7).

C5 later builds the real binary with `-tags=sshgate_faults` (after C2i) and uses these names. It
adds no cuts.

## 6. Release-absence proof (`src/executor/faults_release_linux_test.go`, runs in `make test`)

1. **`TestFaultCutsAreLiteral`** parses every non-test `.go` file under `src/executor` (skipping
   `testdata`). Each `faultpoint.Exit` and `faultpoint.Error` call must have a string-literal
   name; the set of names must equal the process table's list, and each must appear in the
   executor README.
2. **`TestExecutorReleaseBuildCarriesNoCuts`** builds `./cmd/sshgate-executor` unstripped twice.
   The release build must have no `internal/faultpoint` symbol and no cut name or
   `SSHGATE_TEST_FAULT` in its bytes. The tagged build must hold every name, the variable and
   `faultpoint.Exit`: this positive control proves the cuts sit in the real binary's reachable
   code, so the negative check is not vacuous.

B1f's `nm` test stays green and is no longer vacuous for the executor. The Makefile is unchanged;
`make test` is already part of `make preflight`, and no recipe passes `sshgate_faults`.

## 7. Rulings

All six were orchestrator rulings; none needed the owner (every cut is test-only, compiled out of
release builds, proven absent, and reversible).

- **O1. The child is a testdata `main`, not the real binary, until C2i.** The real binary does not
  start command workers yet. C2i may switch the harness to the real binary if the fake SSH can
  still be injected; otherwise the testdata child stays.
- **O2. Reuse the A12 hosted-proxy harness as the signer** instead of writing a new daemon. It
  already serves the daemon socket with the real engine through test-only imports.
- **O3. Cut names are constants that fire at first occurrence;** no per-ordinal cuts. This keeps
  the exact-match protocol and zero release residue.
- **O4. The uncertain cuts target the marker commit only.** The spec names it; the job and result
  commits' uncertain paths were already covered.
- **O5. The release proof is a Go test, not a Makefile target.** The Makefile is not C2's, and
  `make test` already runs in `make preflight`.
- **O6. Cut 5 must survive C2h.** C2h keeps the transfer legs inside the actor's `PhasedRunner`
  wrapper, or moves the cut with them.

## 8. As built

**Departures from the design.**
- **D1. Cut 5 has two call sites with the same literal:** the gate (`faultpoint.Error`) in
  `RunPhasedTo` and the kill (`faultpoint.Exit`) in the stdout wrapper's `Write`.
  `internal/faultpoint` has no "is this cut selected?" query, and its API was not to change. So
  `faultpoint.` appears on 11 production lines naming exactly the 10 cuts, and
  `TestFaultCutsAreLiteral` compares the set.
- **D2. The child mirrors the production environment** (`XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`,
  `servers.json` under it, `SSHGATE_SIGNER_SOCK`) instead of the test-only roots helper, so a later
  switch to the real binary needs no change of environment.
- **D3. The child is built once per `TestExecutorFaultCuts` run** into its temporary directory; no
  `sync.Once` or `TestMain`, since only that test uses it.
- **D4. The after-cuts reuse the existing post-commit check** as one type switch, not two.

**Evidence.** All 13 subtests pass under `-race` (about 4-6 s each); the release and tagged builds
pass; the executor and executorwire packages pass under `-race`; `internal/faultpoint` passes with
and without the tag; the vet and closure targets pass; the diff touches only `src/executor/`.
Mutations, each restored and checked: with the cuts removed every subtest fails; removing the
after-marker exit, swapping before-result and after-result, swapping the landed and unlanded
uncertain cuts, wrapping stderr instead of stdout, and moving before-ack after the commit each fail
their case; a computed name fails `TestFaultCutsAreLiteral`.

**Size.** 51 production lines (`execute_linux.go`, `store_linux.go`); tests about 840 lines
(process test 550, release test 153, child 138); README +35.

## 9. Follow-ups

- **C2h** keeps cut 5 reachable for transfer legs (O6) and adds the two transfer rows.
- **C2i** may build the real binary for the harness (O1).
- **`internal/faultpoint`** could gain a `Selected(point) bool`, which would make cut 5 one call
  site. Only worth it if another gated exit cut appears.
- **Review notes (P3):** set `Pdeathsig` on fault children so a killed test leaves no child; the
  60 s budget is a fixed clock; the before-result and during-step states cannot be told apart from
  the store alone; the `errDuringStep` text may remain in release binaries (harmless text, not a
  cut name; unverified).
