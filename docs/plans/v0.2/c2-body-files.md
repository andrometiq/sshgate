# C2 body files: the executor job record without its output bodies

**Status: built and merged into the integration branch; fallback (§13) built and measured on `feat/v02-overnight`.** Built on
`wi2/fh` on top of the fault-cutpoint commit (see
[executor-fault-hooks.md](executor-fault-hooks.md)); merged as `8e2350b`.
- Committed: stop 1 `approvalplan, securestate: verified bodies, R2 stored form, batched removes
  (C2-bodyfile stop 1)`; stop 2 `executor: body files beside the job store, facts-only reads
  (C2-bodyfile stop 2)`; the stop-3 harness `executor: contention re-measure harness on the built
  code (C2-bodyfile stop 3)`; review fix round 1 `executor: the lost view is durable once a
  transition commits on it; review fixes (C2-bodyfile fix round 1)`; the diagnosis tool
  `executor: split the perf contention test's lock hold into its parts (stop-3 diagnosis)`; review
  fix round 2 `executor: hold a lost body view's record for a 7-day repair window; partial
  RemoveNames; spec r5.9 (C2 fix round 2)` (R26–R28, §12). The re-check of fix round 2 is GO; its doc points are fixed and its one open P3 (a pressured admission loads held bodies before R26's gate) is in BUILD-PLAN.
- **Stopped at the written latency stop** (§2.4): one of three ext4 runs of the built code missed
  the 1 s gate. Owner decision (2026-12-06): find the cause first, change no code. The diagnosis
  (§13) found queueing on the service lock.
- Owner decision (2026-12-06): build the named fallback in v0.2. `Load`, `ApplyJobVerified` and
  `EncodeR2Stored` come off `Service.mu`, so only the record write is serialized. It is the next C2
  step; the 1 s step-marker gate stays a v0.2 release item.
- The spec and doc text of §9 is applied (spec revision r5.9).

S is `approval-lifecycle-spec.md`. R2 is the executor job record (SA-3).

## 0. The decision

Gap ruling 33 says: if C2's contention test fails its latency gate, C2 stops and a separate
durable-format design goes to the owner, with no implicit schema change. The gate failed, so the
format change was not built until the owner answered. Owner decision (2026-12-06): yes to this
design as written (revision 2); its spec and doc amendments (§9) are licensed, and both open
questions (§11) take the recommended answer. C2f-C2i did not wait for it: they change nothing
outside R2's existing rules.

Three parts ship together:
- **(a) Body files.** Each step's stdout and stderr are written as their own files, in a second
  private store, before the result commit that names them by digest. The job record keeps every
  fact.
- **(b) Verified bodies.** approvalplan hashes each body once and hands back an opaque verified
  value. Transitions and the stored encoder compare bytes with it instead of hashing again.
- **(c) Facts-only reads.** Readers that hold the service lock (Get, List, admission, retention
  accounting, an await that does not return yet) load the record without its bodies.

None of this changes `JobNext`, the executor or signer wire, `R2Max`, any reservation,
`R2Version` or any frozen golden.

**What the owner gives up.**
- "One file per job" (SA-1 rule 1, E74) becomes "bodies are durable first, and the one record
  names them".
- Removing output is no longer atomic with the record. The record says `bodies_removed` first; the
  files follow, and a failed delete is retried and counted until it succeeds.
- A lost or damaged body file makes that step read `bodies_unstorable`, sizes and digests kept.
  Its report, Get and the rest of the job are unaffected. Body files decide nothing.

**Cost.** Designed as about 500 production and 700 test lines, one C2 sub-commit before C2g. Built
in three stops; the executor part alone came to about 780 added production lines (the lost set,
kept files and the startup verify and sweep account for most of the difference). It needed
ownership exceptions for `src/approvalplan` (`jobview.go`, `record.go`, the new `stored.go` and its
tests) and `internal/securestate` (one batched-remove method).

## 1. Why: what the failed run measured

The C2 contention test runs 100 concurrent submitters at production limits. Each admitted job
carries 8 MiB of output (eight 1 MiB bodies), so its record is about 11 MB with the bodies inline
(as base64).

**The failed run** (2026-12-06, quiet machine, load 1.4, store on tmpfs, so the best case):
step-marker commit p99 **4.92 s** against the 1 s gate, max 5.05 s; 23 of 100 jobs admitted
(256 MiB budget / 11.19 MB reservation each), admission p99 1.71 s; 15.7 GB written in 205 s.

**Component costs** on the development machine (4 threads, an i7-7500U without SHA extensions;
one job of the test's shape):

| per operation | today (record 11.35 MB, bodies inline) | stored form (record 166 KB) |
|---|---|---|
| `Load` (`DecodeR2`) | 77-88 ms | about 2.9 ms; facts only about 1 ms |
| `ApplyJob` (validates the result) | 25 ms (hashes 8 MiB again) | 1.4 ms |
| `JobStore.Commit`, tmpfs / ext4 | 48 / 65-70 ms | 2.4 / 5.7 ms |
| SHA-256 of 8 MiB; memcmp of 8 MiB | 23-24 ms; 0.85 ms | n/a |
| one 1 MiB raw body through `securestate.WriteFile`, ext4 | n/a | 6.0-6.4 ms |

Findings:
1. **The lock.** The test holds the service lock across Load → ApplyJob → Commit, as production
   does. A marker waits behind roughly one commit from each of the other 22 jobs; one cycle on a
   full record costs about 160 ms.
2. **CPU, not disk.** About two thirds of each cycle is decoding, re-marshalling and hashing bodies.
3. **Every earlier run was on tmpfs**, whatever `TMPDIR` said: the test helper `roots()` hard-coded
   `/tmp`. The built harness takes `EXECUTOR_TEST_CONFIG_PARENT` to move the config root.
4. **Body files alone do not pass on this CPU.** `ApplyJob` re-validates the whole record on every
   transition and hashes every retained body. Hence part (b).
5. **Awaiters cost a full Load.** Await polls every 100 ms and loads each job under the service
   lock. With 23 awaiters that alone pushes the tmpfs p99 to 0.93 s. Hence part (c).
6. **On ext4 a separate store does not isolate fsyncs:** both directories share one journal. It
   removes the wait on the job store's mutex, not the fsync wait.
7. **Admission does not change:** still 23 of 100 admitted.

## 2. Measurements

### 2.1 Prototype

A throwaway copy of the hot path with the stored form, staging in a second store, the
carried-result skip, facts-only await, distinct bodies and staging outside the lock. 23 jobs, 184
distinct 1 MiB bodies.

| Run | Marker p50 | Marker p99 | Max |
|---|---|---|---|
| tmpfs (3 runs) | 0.13-0.19 s | 0.25-0.37 s | 0.38 s |
| tmpfs, one awaiter per job, facts-only reads | 0.18 s | 0.29 s, 0.31 s | 0.34 s |
| tmpfs, one awaiter per job, full reads | 0.27 s | 0.93 s | 1.05 s |
| ext4 (2 runs; load 3.7 in the first) | 0.25-0.35 s | 0.41 s, 0.69 s | 0.80 s |
| ext4, awaiters, facts-only / full reads | 0.37 / 0.30 s | 0.41 / 0.43 s | 0.43 s |

Each run wrote 193 MB of bodies plus 258 MB of records, against 15.7 GB before. Admission p99 fell
from 1.71 s to 0.62-0.95 s (admission is not gated).

### 2.2 The re-measure as specified

`TestExecutorContention` under build tag `sshgate_perf`: each 1 MiB body is unique (job, ordinal
and stream are written into it); staging runs outside the service lock before each result commit;
transitions run as the actor runs them (full Load, `ApplyJobVerified`, Commit); one awaiter polls
each job; the test asserts 8 body files per job and about 23 × 8 MiB of bodies on disk, and logs
the load average and the filesystem type. Three runs on ext4 and one on tmpfs; the runtime root
stays in `/tmp` for the socket path's length. The gate stays 1 s.

### 2.3 The built code (stop 3)

Each run held the shared test lock alone; the binary was built outside the lock.

| Run | Load avg 1/5/15 | Marker p50 | Marker p99 | Marker max | Result p99 | Admission p99 |
|---|---|---|---|---|---|---|
| tmpfs | 1.95 2.10 1.83 | 0.180 s | 0.254 s | 0.284 s | 0.262 s | 0.72 s |
| ext4-1 | 2.59 2.25 1.95 | 0.389 s | 0.585 s | 0.650 s | 0.590 s | 0.79 s |
| ext4-2 | 3.10 3.58 2.89 | 0.450 s | 0.965 s | 1.029 s | 1.005 s | 1.15 s |
| ext4-3 | 0.47 0.29 0.57 | 0.457 s | **1.685 s** | 1.757 s | 0.849 s | 0.99 s |

Every run: 23 admitted, 77 refused, 736 marker commits, 184 body files, 192,937,984 body bytes,
258,118,696 record bytes. ext4-2 overlapped three test VMs booting on the same machine. ext4-3 ran
on a quiet machine with the disk 97% full (5.3 GB free).

### 2.4 The written stop

Written before the build: if any of the three ext4 runs of the built code exceeds 1 s, C2 stops
again and the numbers go back to the owner. The named next fallback is to move `ApplyJob` and the
stored encode off the service lock, so that only the record write is serialized. That fallback
does not speed up a serialized write, so the recommendation was to find the cause first.

ext4-3 hit the stop. Nothing was changed to make it pass and no run was repeated to replace it.
The owner chose to find the cause first, then to build the fallback in v0.2; §13 has the diagnosis
and the decision.

## 3. On-disk layout

**Job store: unchanged path.** `<configRoot>/executor/j-<52 base32>`. The file holds R2's *stored
form*: `approvalplan.Canonical(R2)` with every stdout and stderr body omitted (both are
`omitempty`). The record gains no field: it already keeps the produced counts, `truncated`, and
`stdout_sha256` / `stderr_sha256`, the digest of the stored body. The digest pins the exact bytes
and so the stored length.

**Body store: new.** A second securestate directory, `<configRoot>/executor-bodies/`, created 0700
and flocked next to the job directory by `OpenLocal`, opened with `securestate.OpenDirectory`. It
is a sibling, not a subdirectory (`ListNames` refuses a non-regular entry), so the job store's
name grammar and its 10,000-name bound stay as they are.

**File name and content.** `b-<the job key's 52 base32>-<ordinal, 2 digits>-<o|e>-<64 hex SHA-256 of
the body>`, 124 bytes. One file per (job, step, stream); no dedupe, so each file has one
reference. Raw bytes, not base64; securestate enforces 0600, a regular file, one link and the
owner's uid.

**Which streams have a file.** A retained body has exactly one file when its digest is not the
SHA-256 of the empty string. "Retained" means the job has no `bodies_removed` and the result is
not `bodies_unstorable`. Empty, removed and unstorable bodies have no file. approvalplan's
`StoredBodies` is the one place this rule lives.

**Bounds.** One file ≤ the draft's stream cap (≤ 1 MiB); a job's files together ≤
`PermittedOutputBytes` (≤ 8 MiB); a step is staged at most once, so at most 64 names a job and
640,000 in the body store.

## 4. Write order, durability and locks

Lock order: service lock → `JobStore.mu` → `JobStore.bodyMu` (guards the body index and the body
side's flags). Each store's securestate mutex and flock are taken only inside that store's own
transactions; in a drain the order is the body store's securestate mutex → `bodyMu`, and nothing
holds `bodyMu` or `JobStore.mu` while waiting for that mutex.

For step k with output:
1. `RunPhased` returns and the runner calls `AfterStep(k, result)`.
2. `AfterStep` checks the stop latch, then calls `StageBodies` **with no executor lock held**.
   `StageBodies` takes the caller's committed job (its ID, ordinal range and draft cap), not a store
   lookup, so it needs no `JobStore.mu`.
   - **Verify once.** For each non-empty stream, `VerifyBody` copies the bytes, hashes the copy
     and returns an opaque `VerifiedBody`. Only approvalplan can build one, and its `Bytes()`
     returns a copy, so nothing outside approvalplan reaches the private copy.
   - **Check.** The digest against the result's, the size against the draft's cap; under `bodyMu`,
     the body side's `closed` and `poisoned` flags.
   - **Pending name.** A name carries its digest, so a pending delete of the same name holds the
     same bytes. Staging takes the name off the pending list before writing and puts it back if
     the write is refused.
   - **Write.** `WriteFile` (O_EXCL temp, fsync, rename, directory fsync), then index the name and
     its `VerifiedBody` under `bodyMu` after re-checking both flags.
3. The result commit runs through the actor's single optimistic commit path: `snapshotForTransition`,
   `Load`, `ApplyJobVerified` and `EncodeR2Stored` run off `Service.mu`, then `Service.mu` serializes
   only the stop-latch check, per-job generation check, `before-result` cut and `commitPrepared`
   (retrying against a fresh snapshot on a concurrent generation bump). A stream equal in digest **and** bytes to an indexed
   `VerifiedBody` is not hashed again; any other body is hashed, so `ApplyJobVerified` refuses
   exactly what `ApplyJob` refuses. Plain `ApplyJob` is unchanged.
4. `Commit` accepts only bodies already committed or staged: `EncodeR2Stored` refuses any retained,
   non-empty body that has no `VerifiedBody`, and the served entry must name a file already
   indexed or staged by this commit (a digest match alone is not enough). A result path that
   forgets to stage fails its tests instead of committing a dangling reference.
5. `EncodeR2Stored(job, bodies, lost)` validates with the verified set and writes the record only.

**Failure classes for staging.**
- **Bodies-dropped fallback:** only ENOSPC or EDQUOT before the rename (not an uncertain commit), or
  a size refusal (`ErrTooLarge`, or `request_too_large` from `EncodeR2Stored`). The result commits
  once more without bodies (`bodies_unstorable`, sizes and digests kept). A stream already staged
  for that step goes on the pending list and the next drain unlinks it.
- **Fatal:** everything else (`ErrCommitUncertain`, `ErrUnsafe`, `ErrClosed`, EIO, EMFILE, anything
  unrecognised). The executor exits, and after the restart the step reads `indeterminate`, as for a
  failed record commit. A staged stream with no result yet stays until a later commit or the
  startup sweep.
- **Uncertain write or unlink:** poisons the whole store: `LoadFacts`, `Load`, `List` and `Commit`
  all return `ErrCommitUncertain` until the process exits.

**Owner stop.** After the latch, staging writes nothing. A staging already in flight finishes (≤ 2
MiB) and its result commit is refused; its files are unreferenced and the next start sweeps them.

## 5. Read path

**Bodies come from memory.** The store caches each job's stored-form bytes, the facts decoded from
them and its `VerifiedBody` set. Memory stays about as before (raw bodies instead of base64
records), within the 256 MiB budget. A runtime read never opens a body file.

**Two loads.**
- `Load` returns the full R2 (about 3 ms worst case). It is used by the actor's transitions, by
  retention transitions, and by an await answer that carries a **final** job's results. An await
  attaches bodies only to the answer it returns (complete, or at its deadline after one more facts
  snapshot); a poll that does not return loads none.
- `LoadFacts` returns R2 without bodies (about 1 ms for the worst draft). Used by Get, List, a
  non-final await, the submit lookup, admission, retention charges, `StartCommandJobs`, the
  waiter refresh, `delivered` and the notifier's reads. `TestReadersLoadFactsOnly` pins which
  readers use which.
- **Retention plans on facts.** `retainLocked` keeps each final job's facts and loads a job with
  body files in full only when `JobRetention`, planned on the facts with a one-byte stand-in per
  stored body, has a removal due. The stand-in view is never committed.
- Callers outside the store see the same R2 as before: `JobView`, the report (digests only), the
  await response and the runner's retained-bytes count.

**A lost or damaged body never withholds a result.**
- Startup (§6) puts the affected result in a memory-only lost set. Startup never rewrites a record.
- `Load` presents that result as `bodies_unstorable: true`, bodies empty, sizes and digests kept.
  The job keeps running and reporting, Get answers, and await shows `bodies_unstorable` (an
  existing wire field). If one of a result's two bodies is lost, both read as unavailable.
- **The loss becomes durable once a transition commits on that view (R17).** `EncodeR2Stored`
  writes a lost result as `bodies_unstorable`, so the record says what every decision on the view
  assumed; a later restart, a restored file, or a record grown by later output cannot change it.
  After that commit the job has no lost-set entry.
- **The surviving file** of a lost result (and a damaged referenced file) is kept and charged until
  that commit; then no record names it and it is unlinked like any unreferenced file.
- **When that commit happens (R26).** Retention never commits a job on its lost view before
  `final_at` + 7 days, the normal body-removal time; at that point it commits the view (recording
  the loss and freeing the kept files). So a start with `executor-bodies/` missing or half restored
  changes nothing on disk for 7 days, and restoring the directory in that window heals the job.
  Operators back up and restore `executor/` and `executor-bodies/` together. At `final_at` + 7
  days retention commits the view even when it plans nothing else (an unsettled report), so every
  loss is recorded and every kept file freed by then. The cost: within the window, pressure cannot
  reclaim such a job's bodies, so admission refuses with `executor_full` instead (fail closed). The
  gate is one check in `retainJobLocked` (`JobStore.LossUnrecorded`, R27); `jobnext.go` is
  unchanged.

## 6. Startup: load, verify, sweep

`OpenJobStore`, before any actor exists:
1. Remove orphan temp files in both stores.
2. In one job-store View, list and read every `j-` file. `DecodeR2Stored` checks each record: the
   canonical form, every R2 rule except the body bytes, no inline body, and the facts a body file
   must meet (an untruncated count within the cap and zero exactly when the digest is the empty
   body's; a truncated non-empty digest has a count of at least 1; the job's output bound over the
   untruncated counts). A record that fails is quarantined, as before. Without these fact checks a
   record could pass startup and then fail every transition.
3. In one body-store View, `ListNames` (an unsafe entry refuses startup). For each referenced body,
   `ReadFile` bounded by the cap, then `CheckStoredBody`. Missing, oversize, a digest mismatch or a
   count mismatch puts the result in the lost set, with one log line naming the body and the
   reason. Any other read error refuses startup. An oversize or mismatched file is kept and charged
   (not swept), as are a lost result's other file and every file of a quarantined job.
4. Every body file no loaded record names goes on the pending list, and the first drain removes
   them in one batch with one directory fsync. A definite failure stays pending (and retried); an
   uncertain one refuses startup.
5. There is no sweep at runtime, so the sweep never meets a live writer.

## 7. Crash and failure matrix

| # | Point | Durable state | Recovery | Test |
|---|---|---|---|---|
| 1 | During the step, before any body | marker, no file | `indeterminate`, never re-dispatched | `during-step` cut; asserts no `b-` file |
| 2 | Mid-staging | marker; a temp file or some bodies | temps removed, unreferenced files swept, `indeterminate` | as row 3 |
| 3 | Bodies durable, result not committed | marker; complete body files | swept; `indeterminate`; never served | `before-result` cut: a `b-<job>-01-o-*` file exists at the cut, none after the restart, one dispatch |
| 4 | Result committed | the record names the bodies | bodies verified; await byte-identical; report resent byte-identical | `after-result/final`: await after the restart returns `"ok\n"` |
| 5 | Body file deleted or damaged while the executor is down | as row 4 | step reads `bodies_unstorable`; report, Get and later steps unaffected | the `before-report-result` cut (the after-result cut fires before any report, so only this cut can show the byte-identical resend): remove the body between epochs; the restart resends the same report and await shows `bodies_unstorable` |
| 6 | Uncertain result commit | row 3 or row 4 | consistent either way: bodies were durable first | unit, store seam |
| 7 | Uncertain body write | store poisoned, exit 1 | as row 2 or 3 | unit, body-store seam |
| 8 | Uncertain marker commit | markers carry no bodies | unchanged | the marker-uncertain cuts |
| 9 | `bodies_removed` committed, files not yet unlinked | the record says removed | pending delete, or swept at restart; await answers as committed | unit |
| 10 | Uncertain body unlink | store poisoned, exit 1 | unreferenced, swept at restart | unit, body-store seam |
| 11 | Definite unlink failure (EIO, `ErrUnsafe`), anywhere in its batch | file remains; earlier unlinks in the batch are made durable | stays pending and charged; retried with backoff; counted; logged once; the rest of the batch goes on (R28) | unit |
| 12 | Job file deleted, body files left | no record | pending, or swept | unit |

No new fault cut is needed; the before-result row of the executor README reads "after a step ran
and its body files are durable, before its result commits".

## 8. Interactions

**Deletion runs off the service lock, with batched fsyncs.**
- `Transaction.RemoveNames(names)` (securestate) validates every name, checks for duplicates and
  stats each file before the first unlink, unlinks them all, then fsyncs the directory once. A
  definite unlink failure on the first name removes nothing. On a later name it fsyncs the
  directory for the names already unlinked and returns `*securestate.PartialRemoveError{Removed,
  Err}` (R28). Only an injected failure or a failed directory fsync is `ErrCommitUncertain`. An
  empty batch is a no-op.
- **Commit first, unlink later.** `RemoveBodies` commits the record under the service lock; the
  job's names then move to a memory-only pending list, and the retention goroutine unlinks them
  after releasing the service lock, holding only the body store's lock.
- **Age path:** due IDs are collected under the service lock, the lock is taken once per job, and
  the drain runs with no executor lock. **Pressure path:** admission's reclaim drains its own batch
  while still holding the lock, because it needs the space now (one fsync, a rare path).
- **A definite refusal** of a batch splits it in the same transaction (one bad name costs about
  log2(n) calls, not an fsync per file); a single name already gone counts as removed. A partial
  batch keeps its removed prefix: only the name that stopped it fails, and the rest go on in the
  same transaction (R28). A name that
  still fails stays pending with a backoff of 1, 2, 4 … drains, capped at 3,600 (an hour of 1 s
  ticks). Its first failure is logged; every failure is counted. So output, `signed_reveal`
  included, never quietly stays on disk.
- **A drain** re-checks its names under `bodyMu` inside its transaction, so it never unlinks a file
  a new record names.
- Files are never unlinked before the record says so. A restart re-derives pending deletes through
  the sweep.

**Budget (SA-9).** `R2EncodedSize(facts, lengths)` is the stored form's length plus 12 + 4⌈n/3⌉
for each non-empty body of n bytes; it does not validate, so the final-charge placeholder can use
it. It is pinned equal to `len(EncodeR2(job))`, so `R2FinalCharge(job, bodyLengths)` is unchanged
in value, and admission no longer marshals 11 MB per final job under the lock. Pending, kept and
leftover bytes count until unlinked, so the budget never under-counts the disk.

**Unchanged:** `R2Max`, `R2Reservation` and the two allowances; `EncodeR2Stored` refuses
`request_too_large` exactly where `EncodeR2` does (pinned at the reservation ±1, and exercised
under the `sshgate_sizefault` overlay); the 10,000 job-file limit; K16 (staging comes after the
step ran, and the marker commit gets about 20 times cheaper); `jobnext.go`; the
`approvalplan/testdata` and `executorwire` goldens. The stored-form golden (one job file plus its
body files) lives in `src/executor/testdata/stored-form/`.

**Authority stays in the record.** Every fact stays in the one record. A body file without a
reference is never read; a reference without a file makes only that output unavailable.

**Observability.** One log line each for a disk-refusal `bodies_unstorable`, a lost body at
startup and a failed or pending unlink; counts for each and for leftover bytes are kept beside the
quarantined count. How `status` shows them is C3's executor probe; this design adds no wire field.

## 9. Spec and doc text this amends

Licensed by the owner's yes, held back while the written stop was with the owner (the C2 rows
record the adopted design and its measured margin), and **applied in spec revision r5.9**
(2026-12-06, fix round 2, after the owner's latency decision). Each place carries an
"(r5.9, … C2-bodyfile)" tag:
- SA-1 rule 1 ("with its output bodies inline");
- SA-3 R2: the path gains the body store; the per-step bullet; the definite-refusal rule gains the
  exact staging set (ENOSPC or EDQUOT before the rename, and size refusals; everything else fatal);
- E56: bodies stored raw, one file per stream; bounds stay on the encoded size;
- E74: "one file per job" becomes "one record holds every fact; body files hold bytes only and are
  durable before the result that names them commits"; a lost or damaged body file is not a failed
  job file (that step reads `bodies_unstorable`, and the loss becomes durable at the job's next
  commit, R17);
- E75: the body store is part of the executor's storage, and pending deletes are counted;
- SA-8: startup's two Views, the sweep and the read-error classes; a body failure no longer
  quarantines; an unsafe entry in the body store refuses the open; the write-ahead states gain an
  unreferenced body file and a pending delete (with R20's backoff);
- SA-9: charges from the stored form plus body lengths; pending bytes counted; removal not atomic
  with the record;
- §1.3 owner-visible consequences: item 41, stating what §0 says the owner gives up (item 40 is
  the Q3 port's);
- the C2 section: the contention test (distinct bodies, one awaiter per job, ext4 and tmpfs, with
  the measured numbers and the owner's fallback decision), the Risk paragraph, the §10.3 row for
  R1.6, and the §12 row 16 status.

Already applied in stop 2 and fix round 1: the executor README (fault-table row, sizefault
paragraph, "every record change is durable; a body file is removed after its record says so, and a
failed removal is retried and counted", the manual step of §10, the recorded loss and the unlink
backoff) and `scripts/uninstall-executor.sh` (both directories kept, and removed together). The
README line "back up and restore both directories together", with the 7-day window, came with
R26 in fix round 2.

## 10. Migration and version

- **`R2Version` stays 1.** The stored form of a record with no retained body is byte-identical to
  `EncodeR2`'s output, and that golden is frozen with `"version":1`.
- **Never released.** `src/executor` is not on `main`, and production does not start command
  workers yet.
- **Mixed versions fail closed but are not supported.** A file with inline bodies is refused by
  `DecodeR2Stored`; a new file read by an older binary fails its digest check. Both are
  quarantined. On any development machine that ran command jobs, clear `executor/` and
  `executor-bodies/` together, and never run an older binary over a newer store (executor README).

## 11. Questions the owner's yes settled

1. **Where the stored form and the verified-body skip live:** in approvalplan, beside `EncodeR2`.
   Every R2 rule stays in one place and plain `ApplyJob` keeps its contract. (The alternative,
   `ApplyJob` outside the lock with an optimistic re-check and an executor-side codec, burns about
   25 ms of CPU per transition per 8 MiB job, duplicates R2 rules and reworks the actor's locking.)
2. **Where body files live:** the separate `executor-bodies/` store. Body writes never hold the job
   store's securestate mutex, which marker commits need under the service lock, and the job
   store's grammar, bound and quarantine rules stay untouched.

## 12. Rulings made while building

Lane rulings were accepted by the orchestrator at each stop; R17 and R26 are orchestrator rulings
from the reviews. Rules already folded into the text above are listed for reference.

- **R1** `VerifiedBody.Bytes()` returns a copy (§4).
- **R2** `ApplyJobVerified` and `EncodeR2Stored` take a list of `VerifiedBody`; approvalplan indexes
  them by the digest it computed itself, and "verified" means digest and bytes both match (§4).
- **R3** The lost set is a list of ordinals: `LostView(job, lost)` shows each as
  `bodies_unstorable` with both bodies empty. (Its first form wrote the flag back as not lost;
  superseded by R17.)
- **R4** `DecodeR2Stored` checks the body-file facts as well (§6 step 2).
- **R5** `StoredBodies`, `CheckStoredBody` and `AttachBodies` live in approvalplan, so the executor
  re-derives no R2 rule.
- **R6** `R2EncodedSize` does not validate (§8).
- **R7** `RemoveNames` returns only an error; every refusal comes before the first unlink (§8).
  Superseded in part by R28.
- **R8** `request_too_large` cannot happen for a valid record at the real reservation floor; the
  test probes the reservation at encoded −1, encoded and encoded +1 and requires both encoders to
  agree.
- **R9** `StageBodies` takes the caller's committed job, not a store lookup (§4).
- **R10** `Commit` accepts only bodies already committed or staged (§4).
- **R11** The failure classes and the whole-store poison (§4).
- **R12** Where a staged but uncommitted stream goes (§4).
- **R13** Startup keeps and charges oversize or mismatched referenced files (§6).
- **R14** Age path per job and off the lock; pressure path in place (§8).
- **R15** The retention projection reads body presence from `StoredBodies`, so facts-only and full
  records project the same due time.
- **R16, R22** The spec text waits for the latency decision (§9). Applied in r5.9.
- **R17 (orchestrator)** A lost view becomes durable once a transition commits on it (§5). It
  fixed a record that could grow past its reservation after a loss, and a restored file that
  quarantined a job whose token was already dropped.
- **R18** A lost result's surviving file is kept and charged until that commit, then unlinked (§5).
- **R19** A served entry must name a file already indexed or staged (§4).
- **R20** Pending deletes back off and split refused batches (§8).
- **R21** Staging and draining cannot unlink a name a new record uses (§4, §8).
- **R23** Await attaches bodies only to the answer it returns; retention plans on facts (§5).
- **R24** No parse cache for `LoadFacts`; facts are decoded per call.
- **R25** A hand-made record whose truncated results name more than the job may hold passes startup
  and then fails each transition. It needs write access to both stores; left as a note.
- **R26 (orchestrator)** Retention never commits a lost view before `final_at` + 7 days (§5). It
  also fixes the case where a kept file stays forever while the report is unsettled. Built in fix
  round 2, with a fix for a nil-map write after `Close` and the remaining small review items.
- **R27** The R26 gate is one check, in `retainJobLocked`. The later `BUILD-PLAN.md` step 2 work
  added the matching N5 skip in `retainLocked` (`src/executor/retention_linux.go`) so R26-held
  lost-body jobs skip the full `Load`, pinned by `TestRetainLockedSkipsFullLoadForR26HeldLostBody`.
- **R28** `RemoveNames` makes a partial batch durable and reports it as `PartialRemoveError`,
  instead of turning a definite failure after the first unlink into `ErrCommitUncertain`. Its only
  caller is the executor's drain, which keeps the removed prefix and goes on with the rest (§8).
- **Pending names after `Close`.** `StageBodies` puts a taken pending name back only while the body
  store is available: closed, the list is gone; poisoned, the next start sweeps the file (fix
  round 2).

## 13. Contention diagnosis (2026-12-06)

The owner asked why the step-marker p99 came close to the 1 s gate on ext4 before any code
change. This was diagnosis only: no production change, and the 1 s gate stays.

**Tool.** `src/executor/contention_linux_test.go`, built only under `//go:build linux &&
sshgate_perf`. It is a test file, so the `sshgate-executor` binary is byte-identical with and
without it. Through the job store's `update` seam it splits each marker commit's hold of
`Service.mu` into: waiting for the lock, `Load`, `ApplyJobVerified`, `Commit`'s pre-write
(`EncodeR2Stored`), the transaction open (directory fsync), and the write (temp write, fsync,
rename, directory fsync). It also records free disk, the filesystem, the load average and the ext4
journal commits per run. Each commit is one job-store transaction and three fsyncs. Setup: 4 CPUs,
23 worst-case jobs admitted.

| Run | Disk | Load avg | Marker p50 / p99 / max (s) | Hold p50 / p99 (ms) | Write p50 / p99 (ms) | Wait for lock p50 / p99 (ms) |
|---|---|---|---|---|---|---|
| tmpfs | tmpfs (root disk 98% full) | 2.03 | 0.187 / 0.228 / 0.237 | 6.8 / 11.4 | 0.1 / 0.2 | 179 / 217 |
| ext4-1 | ext4, 96% full | 3.13 | 0.370 / 0.563 / 0.584 | 14.5 / 31.1 | 7.6 / 19.9 | 355 / 541 |
| ext4-2 | ext4, 96% full | 3.13 | 0.416 / 0.934 / 0.948 | 16.7 / 48.9 | 7.4 / 21.9 | 400 / 896 |
| ext4-3 | ext4, 96% full | 4.10 | 0.322 / 0.479 / 0.579 | 13.5 / 27.7 | 5.8 / 16.1 | 309 / 461 |

All four runs pass the 1 s gate.

**Cause.**
- Marker latency is queueing on `Service.mu`. Waiting is 92–96% of it, and wait / hold is 23–26 in
  every run: the length of the closed-loop queue (23 jobs). So latency is about 24 × the mean lock
  hold.
- The hold is about 7 ms of CPU (`Load` ~1.9, `ApplyJobVerified` ~2.2 and `EncodeR2Stored` ~2.4 ms
  for a 175 KB record) plus the record write: 6–8 ms on ext4 (three fsyncs), 0.1 ms on tmpfs.
- The tail has two sources: body-file fsyncs on the same ext4 journal double the write (ext4-1,
  ext4-3), or CPU starvation inflates the CPU parts about 4× (ext4-2, load 3–4.5 on 4 CPUs).
- Stop 3's 1.685 s p99 did not repeat. It implies a mean hold of about 70 ms in its slow window
  (inferred, not measured then). The planned second set at about 93% disk use was not run.

**Decision.** Owner decision (2026-12-06): build the named fallback in v0.2. `Load`,
`ApplyJobVerified` and `EncodeR2Stored` move off `Service.mu`, so only the record write is
serialized. On the numbers above that leaves about half of today's hold on ext4 (an estimate, to
be measured). Then re-run `TestExecutorContention` (tag `sshgate_perf`) three times on ext4 with plenty of free disk.
The 1 s step-marker gate stays a v0.2 release item.

**Fallback built and measured (2026-12-06).** `commandActor.commit` now snapshots the job and its
staged bodies under `JobStore`'s read locks, releases all locks, and runs `Load`, `ApplyJobVerified`,
`validateStoredJob`, `EncodeR2Stored` and `servedEntry` completely off `Service.mu`. Under
`Service.mu` it verifies the job's generation matches the snapshot (retrying transparently if a
concurrent commit such as retention advanced it) and serializes only the disk write
(`commitPrepared`). `JobStore.Load` and `LoadFacts` also release `JobStore.mu` before JSON decoding
and body attachment because `storedJob` fields are immutable once installed. Measured with
`TestExecutorContention` (`-tags sshgate_perf`, 100 submitters, 23 worst-case jobs admitted, 4 CPUs):

| Run | Disk | Load avg | Marker p50 / p99 / max (s) | Hold p50 / p99 (ms) | Write p50 / p99 (ms) | Wait for lock p50 / p99 (ms) |
|---|---|---|---|---|---|---|
| tmpfs | tmpfs (71% full) | 1.25 | 0.094 / 0.208 / 0.356 | 0.7 / 19.1 | 0.3 / 3.9 | 76.4 / 136.6 |
| ext4-1 | ext4, 98% full (4.1 GiB free) | 1.83 | 0.153 / 0.311 / 0.402 | 5.7 / 13.6 | 5.5 / 13.5 | 135.5 / 291.2 |
| ext4-2 | ext4, 98% full (4.1 GiB free) | 2.02 | 0.149 / 0.389 / 0.496 | 4.5 / 26.2 | 4.4 / 22.9 | 132.3 / 329.5 |
| ext4-3 | ext4, 98% full (4.1 GiB free) | 2.16 | 0.154 / 0.324 / 0.342 | 5.5 / 24.5 | 5.4 / 19.4 | 136.6 / 279.2 |

Median lock hold on ext4 dropped from 13.5–16.7 ms to 4.5–5.7 ms (almost purely the disk write),
and all three ext4 runs cleared the 1 s marker-commit p99 gate at 0.311–0.389 s (max 0.342–0.496 s)
even at 98% disk utilization.

**Re-measured on the real `(*commandActor).commit` path (2026-12-13).** After removing the legacy
locked commit branch and replacing the test-only `commitOptimistic` helper so `TestExecutorContention`
drives `(*commandActor).commit` directly (timed via the nil-in-production `Service.commitStage` seam):

| Run | Disk | Load avg | Marker p50 / p99 / max (s) | Hold p50 / p99 (ms) | Write p50 / p99 (ms) | Wait for lock p50 / p99 (ms) |
|---|---|---|---|---|---|---|
| tmpfs | tmpfs (2% full) | 2.63 | 0.085 / 0.188 / 0.282 | 0.3 / 26.5 | 0.2 / 0.4 | 67.8 / 150.9 |
| ext4-1 | ext4, 99% full (2.3 GiB free) | 2.78 | 0.237 / 0.355 / 0.490 | 7.8 / 25.4 | 7.7 / 20.7 | 215.2 / 307.6 |
| ext4-2 | ext4, 99% full (2.3 GiB free) | 2.77 | 0.220 / 0.373 / 0.389 | 7.9 / 15.5 | 7.4 / 13.4 | 196.7 / 350.5 |
| ext4-3 | ext4, 99% full (2.3 GiB free) | 2.89 | 0.179 / 0.274 / 0.279 | 6.4 / 13.2 | 5.7 / 12.4 | 158.7 / 250.2 |

All three ext4 runs cleared the 1 s marker-commit p99 gate at 0.274–0.373 s (max 0.279–0.490 s;
tmpfs p99 0.188 s) even at 99% disk utilization, with median lock hold 6.4–7.9 ms matching the
record write (5.7–7.7 ms) while `Load`, `ApplyJobVerified`, and `EncodeR2Stored` stay off `Service.mu`.
