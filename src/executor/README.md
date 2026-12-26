# Command job workers

`StartCommandJobs` enables job execution and recovery on a service for every
admitted kind (`run`, `run_batch`, `revoke_server`, `update_gate`, and
`transfer`). `cmd/sshgate-executor` wires `StartCommandJobs` with the real
signer client (`src/mcp/sign.ApprovalClient`) and `RunPhased` SSH transport
(`src/mcp/ssh.Client`), sharing `sshgate-mcp`'s `ssh/sshgate_ed25519` and
`known_hosts` paths and refusing startup if either exists with mode looser than
`0600`. `revoke_server` runs through `jobplan.Runner` without editing
`servers.json` (succeeded revokes carry `jobplan.AnnRevokeRegistryKept`).
`update_gate` enforces a 64 MiB staged-binary bound at admission and shares a
2-slot large-buffer semaphore with `transfer` at dispatch; immediately before
`BeforeStep` an update re-reads and re-hashes the staged file and commits
`failed_not_started` (U7) with no marker if changed or unreadable, otherwise
streaming that exact buffer without writing binary bytes to the job store.
`transfer` verifies both Claim legs (`jobplan.VerifyTransferLegs`), runs
through `jobplan.TransferRunner` under a large-buffer slot, and releases
authority via `OnRelease` on RECV's pre-Start guard or any abort.

Each command job has one actor driven by `approvalplan.JobNext`. An unacknowledged
job keeps submitting after the notification response bound and after restart. A
lost Submit is reconciled by Get before an idempotent resend. Transient answers
back off; definitive answers become durable outcomes. Notification replies use
only evidence observed during that attempt, including the actor's Submit answer.

The actor uses `jobplan.Runner` for fresh route checks, bounded output, and the
pre-Start signature-window guard. A confirmed marker precedes Start. An orphan
marker becomes indeterminate without another dispatch. Signature envelopes stay
in memory and are released at the last signed Start, a window refusal, or finality.
An unsigned tail does not require another Claim.
An approval that was revoked before its first Claim ends the job as `canceled`.

Results and their completion time commit before the canonical final report.
A result's stdout and stderr are written first, each to its own file in
`executor-bodies/`, outside the service lock; the job record names them by
digest and keeps every fact. Only a definite refusal (a size refusal, or ENOSPC
or EDQUOT before a body's rename) retries the result without bodies; any other
staging error is fatal and the step reads indeterminate. At startup a missing
or damaged body file makes its step read `bodies_unstorable`, sizes and
digests kept, without rewriting the record; the job's next commit records the
loss, and the result's other file is then removed. Retention leaves such a
final job untouched until `final_at` + 7 days, even under pressure, then
commits it to record the loss. Unreferenced files are removed at startup. Lost
report acknowledgements resend the same report from retained digests. Successful
await writes queue a delivery fact for the actor; await reads do not write it.
Close latches out commits, cancels effects, and joins the workers. Interrupted
effects leave recovery to the next epoch.

With command workers enabled (including the production entry point), retention
runs at startup, on due timer wakes, and before admission. Timer wakes inspect
a commit-maintained due index and load only due records.
It uses `final_at` for ages: bodies expire after seven days; budget pressure can
remove them after delivery is at least 24 hours old. A settled report and absent
bodies allow token removal. File deletion additionally waits until
`submit_not_after + 24h` and either 30 days after finality or count pressure.
Pressure reclaims oldest final jobs first. Active actors and submission handlers
pin files; Get, admission, commits and deletion share the service lock. Actor
transitions prepare off the service lock (`Load`, `ApplyJobVerified`,
`EncodeR2Stored`) and re-check a monotonic per-job generation under the lock
before writing (`commitPrepared`). An await
response delivered after file deletion is ignored. Every record change is
durable; a body file is removed after its record says so, outside the service
lock except under admission pressure, and a failed removal is counted, logged
once, and retried with backoff. Restart uses the persisted finality, delivery,
removal and report slots.

Back up and restore `executor/` and `executor-bodies/` together. A start with
the job records but missing or damaged body files reads those outputs as
unavailable; putting the files back and restarting the executor heals them
(the lost set is computed only at start) until the loss is recorded (at
`final_at` + 7 days, or sooner when the job commits for another reason, such
as its report or first delivery). After that a restored file is removed.

The stored form is that of v0.2.0 and later: on a machine that ran command jobs
with a development build from before v0.2.0, clear `executor/` and `executor-bodies/` together, and
never run an older binary over a newer store (its records quarantine).

Wait answers remain wakeups: each actor's Get supplies the authoritative answer,
including `not_found` after acknowledgement. A batch containing a missing signer
record can therefore back off until its actor records the definitive Get answer.
A signer without Wait remains accepted for isolated command-worker adapters;
production's wire client implements Wait. Actors cache their committed record,
refresh it on commits, and let nudges shorten retry waits.

The `sshgate_sizefault` test uses the real JobStore, body staging and
EncodeR2Stored. Its test-only Go overlay changes `approvalplan.R2Reservation`'s
return expression from `len(b) + 4*int((maxOutputBytes+2)/3) + R2BodyOverhead`
to `len(b) + R2BodyOverhead`. This simulates an underestimated body reservation
without replacing the store or encoder, and proves `request_too_large` retries
without bodies while retaining result metadata, and that the staged body file
is then unlinked. Run it with
`flock "$LOCK" go test -timeout 30m -tags sshgate_sizefault -overlay <overlay.json> -run TestCommandJobRealStoreSizeRefusal ./src/executor`.
The normal reservation is deliberately too large for a valid record to trigger
that defensive path.

`TestCommandJobThroughHostedProxyBusy` drives one `run` job through an in-process
hosted server behind the local daemon socket (test-only imports). One SQLite busy
answer on each of Submit, Claim and Report is resent byte-identically, and the job
still runs once and ends `succeeded` with an accepted report.
The contention measurement remains behind `sshgate_perf` and is not part of
the race suite. Its stores go in `/tmp` unless `EXECUTOR_TEST_CONFIG_PARENT`
names another directory (the runtime root stays in `/tmp` for the socket path);
that is how it measures a disk filesystem.

## Fault cutpoints

Process crash cuts use `internal/faultpoint` and exist only in builds tagged
`sshgate_faults`; `SSHGATE_TEST_FAULT=<cut>` selects one. A cut fires at its
first occurrence in the process, so a test picks the job shape that makes the
first occurrence the one it wants. Exit cuts end the process with 86. The two
uncertain cuts poison the job store for real on the marker commit only;
`Serve` returns the error and the process exits 1.

| Cut | The process dies |
|---|---|
| `executor.before-submit` | just before the actor sends Submit |
| `executor.before-ack` | after Submit answered, before its `SignerAck` commits |
| `executor.before-claim` | after approval, just before Claim |
| `executor.after-marker` | after a step marker commits, before `Start` |
| `executor.during-step` | at a step's first stdout byte, after `Start`; every leg, transfers included, must stay behind the actor's `RunPhasedTo` wrapper that places it |
| `executor.before-result` | after a step ran and its body files are durable, before its result commits |
| `executor.after-result` | after any result commits: a run, a check failure, an expired Claim |
| `executor.before-report-result` | after the report was answered, before `report_result` commits |
| `executor.marker-uncertain-landed` | a marker commit writes, then reports uncertain |
| `executor.marker-uncertain-unlanded` | a marker commit reports uncertain without writing |

Cut names are string literals, never computed, so a release build keeps no
trace of them. Later tests use these names and add no cuts.
`TestExecutorFaultCuts` builds `testdata/faultexec` (the executor's startup
plus the command workers, with a fake SSH) with the tag, kills it at each cut
against the hosted-proxy signer, and restarts it on the same files without a
fault.
`TestFaultCutsAreLiteral` checks that the production cuts are this table's
literals. `TestExecutorReleaseBuildCarriesNoCuts` builds the executor binary
untagged, with no `faultpoint` symbol, cut name or `SSHGATE_TEST_FAULT`, and
tagged, carrying every one.
