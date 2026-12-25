# v0.4 slice 3, signer spec: the local and the hosted signer (steps L3, L4 and L6)

Status: built are L2b (section 1.1), L3 (section 2) and L4 (section 3), with their halves of 1.2, 1.3 and 4.2, and L6
(4.1, with the storage of reports in 2.1 and 3.1). Code read at `564741a`. The rules come from `server-list-plan.md`
("the plan"). Types, texts and rules come from `server-list-spec-core.md` ("core"). Short paths: `lifecycle/`,
`hosted/`, `sqlitestore/` and `store/` are in `pkg/signerkit/`. A file without a folder is in `pkg/signerkit/`
(sections 1, 2 and 4) or `hosted/` (3.2 to 3.4), or in the folder last given for it. `telegram_v2_*` is in
`src/signer/backend/`. `main.go` is the signer's own (`src/signer/cmd/…`, `src/signer-server/cmd/…`).

## 1. What both signers share
### 1.1 What step L2b leaves ready
L3 and L4 are built at the same time, so L2b builds everything that both need, and the cases of core 2.1 in
`pkg/signerkit`, in one commit (files: plan section 9). While the views are empty, the signers behave as today.
- `Freezer.Freeze` (`lifecycle/deps.go:27-29`) gets one more argument, `ServerView{List, Recent, Open}`, at both callers
  (`lifecycle/engine.go:213`, `hosted/approvals_v2_engine.go:324`; they pass an empty view), in both freezers
  (`daemon_approvals.go:528`, `hosted/config.go:288`) and in every test freezer.
- `FreezeServers`, one helper for both freezers, called right after `draft.Validate`. An enrollment goes to
  `serverlist.Enroll`, every other kind to `serverlist.Lookup`. Its tests run on hand-made views.

**L3 and L4 only fill the view.** The local engine reads the list under its lock, the hosted one in the submit
transaction, so the hosted freezer still queries nothing itself. The places are `Engine.serverViewLocked`
(`lifecycle/engine.go`) and `ApprovalV2Engine.Submit` (`hosted/approvals_v2_engine.go`), both right before `Freeze`. An
engine that keeps no list refuses an enrollment there (`ErrNoServerList`, on the wire `invalid_request` without a text,
as before L2b): else a person approves what nobody saves. L3 keeps that for a nil `Servers`. `Recent` and `Open` feed
two hints of an enrollment:
- `Recent`: approved v2 requests, newest first. Local: the records still held with their payload, at most 512
  (`src/approvalplan/bounds.go:111`). Hosted: from the newest 256 decided rows, read before the transaction
  (`EachRecentDecidedV2`; a row that can't be read is left out).
- `Open`: v2 records that are pending, or approved and not finished, without enrollments. Hosted reads them before the
  transaction too. Tests: `TestFreezeServers` (L2b); for each signer `TestFreezeChecksServers`,
  `TestTurnOnNamesApprovedOnly`, `TestEnrollCardSaysWhatEnds`.
**Ready besides these:** the refusal's text on the wire and its name in the local audit, enrollments through both
`command_job` gates (`CheckHostedDraft`), lists without enrollments, "not used for enrollment", the forwarding of
`server_lookup_v2` and `server_report_v2`, the lookup's answer (`AnswerServerLookup`), and the check on the cards of
older requests (`legacyServers`, a parameter of `Daemon.legacyApprove`; its four callers pass an empty one until L3).
A local signer without a list answers the two requests as an unknown kind, as one from before them does. A hosted one
from before L6 answers the report as an unknown route. The client reads both as `ErrSignerIncompatible`.
### 1.2 Ending what no longer holds
A **sweep** runs core's `Holds` over every open record and ends those that fail (`apply.go`: `src/approvalplan/`):
| Record | Ended by | What the client sees |
|---|---|---|
| pending | `AdminCancel` with reason `server_list_changed` (`apply.go:650-663`) | canceled |
| approved, not signed | `Revoke` (`apply.go:688-694`) | claim: `materialization_error`, `revoked` |
| approved, signatures held | `Revoke` erases them (`apply.go:695-700`) | repeat claim: `expired` (`claim.go:57-59`) |
| live grant | `Revoke` (`apply.go:675-682`) | jobs under it: no signature |
| enrollment | left alone; its own tap compares again (core 2.3) | |
- The operator of both commands is the one whose tap changed the list. Admin cancel refuses an empty one
  (`apply.go:651`), so the list stores `changed_by`: a sweep after a restart still has a name. Without a file there is
  none (2.1, repair): then the local signer writes `server-list`.
- The sweep tidies up; **the check before a signature leaves is what protects.** A claim that finds a record that no
  longer holds ends it in the same way first, then goes on.
- Signatures already handed out work until they end, at most 330 s (`src/sigwire/payload.go:20-25`). An unreadable list
  ends nothing, as it may be repaired. Until then a claim answers `lifecycle_unavailable`, which the clients retry (core
  2.6), so an async job isn't lost if the list is repaired before its pickup window (60 s) ends. Tests:
  `TestSweepEndsEachKind`, `TestSweepKeepsEnrollments`, `TestClaimEndsStaleFirst`, `TestUnusableListEndsNothing` (an
  async job waits and then runs).
### 1.3 Audit rows
| Event | Row |
|---|---|
| enrollment decided, applied, failed | the record's own events: decision, and `enroll` from core |
| a record ended by a change | `canceled` or `revoked` with the operator, as today |
| server removed | `approval-server_removed{web-1}`, with operator, account and fingerprints |
| removal with an unknown outcome (local) | `approval-server_removal_uncertain{web-1}`, with the same |
| refused at arrival | the refusal's name in place of the bare code: `refused{server_name_mismatch}` |
| older key registration, approved (local) | every host key saved, the list's name, the client's label if it differs |

A wrong name is what an attack looks like, so both signers write the refusal. The hosted signer writes it when it
answers: the refused request has no record whose outbox could carry it. There the row of a removed server has its
account in `reason` (`account deploy`), as the audit row has no field for one. Tests: `TestServerAuditRows`,
`TestRefusalAuditNamesReason` (every entry point of 2.4 and 3.3), `TestRegisterAuditSaysWhatIsSaved`.

## 2. Local signer (L3)
### 2.1 The file
`server-list.json` beside the signing key, mode 0600, found the way the transfer keys are (`main.go:460`):
```
{"version":1,"on":true,"last":{"plan_hash":"…","by":"telegram:1","at":"2026-01-02T03:04:05Z"},
"servers":[{"name":"web-1","account":"deploy","read_only":false,"host":"203.0.113.7","port":22,
"fingerprints":["SHA256:…"],"enrolled_by":"telegram:1","enrolled_at":"2026-01-02T03:04:05Z"}]}
```
- `last` is the last change. `plan_hash` is empty after a removal. An unchanged entry keeps its two `enrolled_` fields.
- **Version rule:** exactly 1. The transfer key file accepts any version (`xferregistry.go:98-100`); this one must not.
  **Load:** no symlink, a regular file, no group or other bits (as `LoadKey`, `keystore.go:30-74`), at most 4 MiB, no
  unknown field, nothing after the JSON, `on` is there (a file without it must not turn the rule off), and
  `List.Validate` passes. Then the folder is synced (see 2.3).
- **Missing file:** an empty list with the rule off, as for transfer keys (`xferregistry.go:79-83`). The log says so.
- **Anything else wrong:** the daemon starts and signs nothing. Submit, registration and enrollment are refused with
  `server_list_unusable`; the log has the cause.
- **Repair:** put a good copy back and restart. Without the file the rule is off (log and cards say so), every server is
  forgotten, and records with a `server_check` end. Tests: `TestServerListFileRoundTrip`, `TestServerListRefusesBadFile`
  (each case), `TestUnusableListRefusesEverySignature`, `TestMissingListIsOff`.
- **Reported key ids** go into their own file beside it, `server-reports.json`: clients cause those writes. Version 1,
  written and loaded by the same rules (`readStateFile`). Each report has `account`, `fingerprint`, `key_ids`,
  `reported_by`, `reported_at`, and the `enrolled_at` of the entry it was made for. It counts only while the entry has
  that same time, so a server that was removed, enrolled again or changed starts without one, whatever the clocks say.
  The next write drops the others. A bad file is logged and starts anew at the next report; until then `destroy-old`
  stops. Its lock is taken before the list's. Tests: `TestServerReportEndsWithItsEntry`, `TestServerReportsFileRules`.
### 2.2 In memory
- `ServerList` holds the list and one read-write lock. `main.go` loads it and passes it in `signerkit.Config`, next to
  `XferRegistry` (`main.go:461,485-494`). Nil means: no list, the rule is off, enrollment is refused. A daemon with the
  hosted backend gets nil: it only forwards (`daemon_approvals.go:676`).
- **Single writer:** the running daemon, held by its singleton lock (`main.go:386-395`). Every change runs under
  `Engine.mu`. A new engine is made only after the old one has stopped (`daemon_approvals.go:284-285`).
- **Lock order:** `Engine.mu`, `LegacyService.mu` (never calls the engine), the list, `XferRegistry.mu`, `custodyMu`.
  Tests: `TestForwarderKeepsNoList`, `TestServerListConcurrentUse` (with `-race`).
### 2.3 Writing, crashes and restarts
`Engine.Vote` (`lifecycle/mutations.go:15-30`) commits the deciding vote. For an approved enrollment it goes on under
the same lock: `Enroll` and `SameEffect`, transfer keys, list file, memory, `EnrollDone`, sweep. Only the deciding vote
does this. While the list can't be read, an approval of an enrollment is refused before it is saved
(`server_list_unusable`): nobody could carry it out, and another tap doesn't help. The answer is that of an older card:
`not recorded: the signer can't read its server list, see /servers`. A denial works. Test:
`TestEnrollTapWhileListUnusable`.
- The write is `atomicWrite` (`keystore.go:122-166`): temp file, fsync, rename, folder sync. A failure after the rename
  (`:157-164`) gets its own error type: the new file is in place but may not survive a power cut.
- **Failed before the rename:** memory stays as it was; outcome `failed`, `write_failed`.
- **Failed after the rename:** no outcome is certain. The list turns unusable in memory and the engine stops, as after
  any uncertain write (`lifecycle/close.go:48-57`). The runtime builds a new one, which reloads.
- **The list is saved, but its outcome can't be committed** (a full disk, say): the engine stops in the same way. Today
  only an uncertain write stops it (`lifecycle/filestore_linux.go:294-298`). Going on would let the next change
  overwrite `last.plan_hash`, and a restart would call this enrollment failed. The same for a `failed` outcome.
- **Transfer keys** are written once, for all lines and all fingerprints, by `XferRegistry.change`: it sets some pairs,
  removes others (core 2.7), and changes memory only after the write. The last comparison with the card and the write are
  one step under the registry's lock. If this write fails after the rename, the
  new keys are in place and in use, and the outcome is still `write_failed`: keys alone sign nothing.
- **The sweep after a saved change can't end everything** (a commit fails): the engine stops, and the next one sweeps
  before it serves anybody. The change itself stands, and the operator is told so (`ListChange.Unfinished`).
- **The approval is saved, its outcome is not** (the two cases above, and an uncertain list write): the vote fails with
  `ErrEnrollOutcomeUnknown`, and the tap is told `approved, outcome not known yet`, never that it was not recorded.
  Further taps are told `signer recovering — tap again` until the engine is back.
  While there is no outcome, the message says `Approval: approved. Not known yet whether the list was saved.` Tests:
  `TestEnrollTapWithoutOutcome` (through the Telegram adapter), `TestEnrollStatusStates`.
- **Another tap on a decided enrollment** answers `approved` only if it was applied. Else `approved, not applied`, or
  `approved, outcome not known yet` while the list can't be read.
- **A request that a change of the list ended before anybody decided** says so in its message, like an older card:
  `Approval: canceled. The server list changed: ask again.` This and the state without an outcome are display states of
  the Telegram message only; clients still read `canceled` and `approved`. Test: `TestListChangeCancelStatus`.

| Crash after | On disk | What a restart does |
|---|---|---|
| the vote commit | old list | outcome `failed`, `restart` |
| the transfer keys | new keys, old list | the same; the approved keys stay (core 2.3) |
| the list's rename | new list, no outcome | `plan_hash` matches: outcome `applied` |
| the outcome | some open records not ended | the sweep runs again |
| a removal's rename | entry gone, records not ended | the sweep runs again |
- **Startup** (`lifecycle/startup.go:11-66`) first reloads the file, and after its last loop settles enrollments without
  an outcome, then sweeps. It serves process start and reopen alike (`:10`), and runs before Telegram and the socket.
  While the list is unusable an enrollment keeps no outcome; the client reports no success (core 2.3).
- Tests: `TestEnrollCrashPoints` and `TestRemoveCrashPoints` (a fault at each step, then a new engine; also an outcome
  commit that fails cleanly), `TestUncertainListWriteStopsEngine`, `TestFailedListWriteKeepsOldList`,
  `TestXferRegistryFailureKeepsMemory`.
### 2.4 Where it checks
| Request | On arrival | Before signing |
|---|---|---|
| v2 job, grant, transfer | `Freeze`, before `freezeTransfer` (`daemon_approvals.go:544`) | `claimLocked` |
| v2 enrollment | the same | the vote (2.3) |
| `server_lookup_v2` | beside `signing_keys_v2`, no engine needed (`daemon_approvals.go:678`) | |
| older `sign` | before `daemon.go:635` | before `signAll` (`:740`) |
| older `transfer` | before the key lookups; rule on, or an account is known for a host key: refused | the tap, and before `signTransferLegs`, with the pairs |
| `register_xfer_key` | before the card; name and host keys from the list | the tap, and in one step with the write |
| older `request_grant` | not checked: it signs nothing | |
- **`claimLocked`** (`lifecycle/mutations.go:250`): `Holds` runs right after the record is loaded (`:254`), before the
  first commit (`:260`), because a repeat claim answers from there. For a job under a grant the grant is checked where
  it is loaded (`:269-281`); if it fails, it counts as not live. An unreadable list: `lifecycle_unavailable`.
  A grant that no longer holds isn't ended there; the sweep does that.
- **Older `sign`**, rule on: only network reads (core 1.3). **Older requests** keep the arrival check in memory.
  `ServerList.While` runs `Holds` and the signing under one read lock, so a change comes before both or after both. A
  failure answers `"status":"error"` with the refusal text.
- **An older card still open when the list changes** is ended too; otherwise a tap would show "approved" on a request
  that then signs nothing. `LegacyInstance` (`lifecycle/legacy_prepare.go:17-23`) gets a `Holds` function, and
  `LegacyService.EndStale` resolves each request that fails (`lifecycle/legacy.go:260`) with a new status. The client
  gets `server_list_changed` through a new `Result.Error` (`backend.go:259`), and the card says `Approval: canceled. The
  server list or the transfer keys changed: ask again.` `EditStatus` refuses unknown words today
  (`src/signer/backend/telegram_v2_legacy.go:233-237`), so it learns this one. `EndStale` passes over a card that isn't
  out yet, so `DeliverLegacy` asks `Holds` once more, and so does an approving tap. While the list can't be read, such a
  tap isn't recorded and the card stays open.
- **The card of a key registration** also ends when anything that it says has changed: the account, the host keys, the
  name, the pair that is replaced or the pairs that go. That is worked out again on the list and the keys in force: in
  `Holds`, so at an approving tap and after an applied enrollment, and once more at the save, together with the write
  under the registry's lock, as two registrations can be approved at once. It is the same with the rule off and
  without a list. The client gets `server_list_changed` too, with a text that names both reasons, as does the card of any older request. Tests: `TestRegisterCardOvertaken`,
  `TestRegisterHoldsBeforeSaving`, `TestRegisterTwiceAtOnce`, `TestXferRegistryLooksAndWritesInOneStep`,
  `TestRegisterOvertaken`.
- **Which transfer keys** a request uses, and when an older transfer or a registration ends because they changed:
  `transfer-keys-spec.md` 3 and 6. An older transfer that ends for its keys says so: `the transfer keys changed after this
  request was made. Nothing was signed. Ask again.` Test: `TestOlderTransferEndsWhenKeysChange`.
- Tests: `TestLocalCheckPoints` (each cell), `TestRepeatClaimAfterRemoval`, `TestJobUnderStaleGrantNotSigned`,
  `TestOlderSignHoldsBeforeSigning`, `TestOlderCardEndsOnListChange` (also an older transfer when the rule turns on),
  `TestRegisterRefusedAfterRemoval`, `TestRegisterWritesEveryFingerprint`.
### 2.5 `/servers` in Telegram
- A new entry in the command table (`src/signer/backend/telegram_v2_callback.go:55-62`). It passes the same gate as
  `/cancel`: the one allowed user, private chat, not forwarded, not redelivered (`telegram_v2_commands.go:91-129`).
- **`/servers`** says whether checks are on, or why the list can't be read (`Unusable`), then one line per server:
  `web-1 · deploy@203.0.113.7:22 · read-only`. It stops after 12 messages (`:467`) with `and 620 more`.
- **`/servers web-1`** shows that entry with every fingerprint, who enrolled it and when, and one button, `Remove
  web-1`. (A name may not fit into the 64 bytes of a button, `telegram_v2_callback.go:81`.) The message warns: `Its open
  requests and grants end. It gets no more signatures, except to remove its gate. If you enroll it again, the card says
  NEW, not DIFFERENT HOST KEY: check its host keys.`
- **Another account of the same machine stays on the list:** the message names it, because v1 signatures name no account
  and match by host key alone: `Note: the same machine stays on the list as web-1-root, so signatures that name no
  account still work for web-1 until its gate is removed.` At most ten names, then `and 30 more`.
- The button is `v:s:<snapshot>:<challenge>`, built like `v:x` (`telegram_v2_commands.go:492`). A third snapshot kind
  (`lifecycle/snapshots.go:114-119`) holds the entry that was shown. It lives 5 minutes, works once, and dies with its
  engine (`:20,137,323`). If the entry has changed since: `the list changed — send the command again`.
- The tap calls `Engine.RemoveServer`: file, memory, sweep, `EndStale`, then the audit row. If the engine isn't serving:
  `signer recovering — try again`, as for `/revoke`. A failed audit write is logged and doesn't undo the removal.
- With the rule off a removal ends nothing, and the message and the reply say that instead: `Server names are not
  checked, so this ends nothing, and it still gets signatures.`
- The reply: `Removed web-1. 3 open approvals ended. Signatures already handed out stop working by 12:34:56 UTC (at most
  330 s).` After an uncertain write: `Outcome unknown. Send /servers web-1 to see whether it is still listed.` After a
  write that failed for certain: `Not removed: the signer could not save it — send the command again`. The answer to a
  tap holds 200 characters, so with a long name it is cut to its first sentence; the message has all of it.
- Tests: `TestServersCommandGate`, `TestServersListParts`, `TestServersRemoveOnce`, `TestServersRemoveChangedEntry`,
  `TestServersRemoveWhileRecovering`, `TestServersRemovalQuestion`, `TestServersCallbackFits`.
### 2.6 Not Linux
The list file works the same, with the calls the transfer key file uses. Approval records are in memory only
(`lifecycle/filestore_other.go:13-38`), so a restart has nothing to settle or sweep: an enrollment that was approved but
not applied is gone, and the client reports no success. Test: `TestListSurvivesWithoutRecords`.

## 3. Hosted signer (L4)
### 3.1 Migration 13
Name `server_list`, added at the end of the list (`sqlitestore/migrations.go:212`), after migration 12 of the
per-machine credential. It only adds tables and an index, so it needs no callback.
```sql
CREATE TABLE IF NOT EXISTS server_list_state (
 id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
 revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0), changed_by TEXT, changed_at INTEGER,
 swept_revision INTEGER NOT NULL DEFAULT 0 CHECK (swept_revision BETWEEN 0 AND revision),
 CHECK ((revision = 0) = (changed_by IS NULL) AND (revision = 0) = (changed_at IS NULL)));
INSERT OR IGNORE INTO server_list_state(id) VALUES (1);
CREATE TABLE IF NOT EXISTS servers (
 name_key TEXT PRIMARY KEY CHECK (name_key = lower(name)), name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
 account TEXT NOT NULL CHECK (length(account) BETWEEN 1 AND 64), read_only INTEGER NOT NULL CHECK (read_only IN (0,1)),
 host TEXT NOT NULL CHECK (length(host) > 0), port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
 enrolled_by TEXT NOT NULL, enrolled_at INTEGER NOT NULL, UNIQUE (name_key, account));
CREATE TABLE IF NOT EXISTS server_host_keys (
 fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 50 AND fingerprint GLOB 'SHA256:*'),
 account TEXT NOT NULL, name_key TEXT NOT NULL, PRIMARY KEY (fingerprint, account),
 FOREIGN KEY (name_key, account) REFERENCES servers(name_key, account) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS idx_server_host_keys_name ON server_host_keys(name_key, account, fingerprint);
CREATE TABLE IF NOT EXISTS server_reports ( -- key_ids is a JSON list, reported_at Unix seconds
 fingerprint TEXT NOT NULL, account TEXT NOT NULL, key_ids TEXT NOT NULL,
 reported_by TEXT NOT NULL, reported_at INTEGER NOT NULL, PRIMARY KEY (fingerprint, account),
 FOREIGN KEY (fingerprint, account) REFERENCES server_host_keys(fingerprint, account) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS idx_approvals_v2_open ON approvals_v2(client_id)
 WHERE (decision_status IS NULL OR (decision_status='approved' AND class<>'settled' AND mint_state IN ('none','bytes') AND final_class IS NULL));
```
- Foreign keys are on (`sqlitestore/sqlite.go:200`). No table name starts with `policy_`: that check reads every such
  object (`policy_migration.go:989`). `List.Validate` runs on every read; a failure is `server_list_unusable`.
- The index on the names holds the fingerprint too. Without it SQLite builds its own index at every read, on the account
  alone, and a full list takes a second to read. Test: `TestFullServerListIsReadByIndex`.
- `idx_approvals_v2_open` isn't part of the list. Every new request counts the open ones, and without it reads all
  stored requests for that. Its condition must stay the text of `liveV2Predicate`. A database that a v0.4 test build
  brought to 13 lacks it, which costs time only. Test: `TestOpenRequestsQuotaPlan`.
- Three tests insert version 12 as "a future version": `policy_migration_test.go:171`, `totp_lockout_test.go:684` and
  `clear_totp_lock_test.go:213`. They must use the latest version + 1, not a number; step M does it. Tests:
  `TestMigration13FromEveryVersion`, `TestMigration13Twice`, `TestMigration13Constraints`.
### 3.2 Changing the list
- The list is read in each transaction, never kept in memory: processes may share a database (`store/store.go:224`).
- **Enrollment** is an ordinary v2 vote. In `transact`, between `Apply` and `PutV2` (`approvals_v2_engine.go:223-251`),
  a record that has just become an approved enrollment gets `Enroll`, `SameEffect`, the list rows, and `EnrollDone`. All
  of it commits with the vote, or none of it, also after an uncertain COMMIT (`:255-259`). So an approved enrollment
  always has an outcome, and `write_failed` and `restart` don't occur here.
- Only rows that differ are written: first the deletes, then the inserts, so a key can move between entries. A changed
  entry loses its reports, which is the safe side. Each change adds 1 to `revision`. The answer to the vote, the request
  page and the audit page get `enrollment` with state and reason, so no page shows "approved" alone
  (`TestAuditPageShowsEnrollmentOutcome`).
- **An approved enrollment is not open.** It has no mint and no report, so by its slots it would count against the 100
  open requests of its machine and the 1000 of all for good. Both counts leave out what is `settled` (`liveV2SQL`,
  `liveV2Predicate`). Test: `TestApprovedEnrollmentsAreNotOpen`.
- **The sweep** runs in the worker, which ticks every second (`approvals_v2_worker.go:82`), when `swept_revision` is
  behind `revision`. It ends one record per transaction, with `endRecord` of step M, and then sets `swept_revision`;
  after an error or a crash it starts again. A record that can't be decoded doesn't hold it up, also when that record is
  due and the worker reports it (`TestSweepPassesDamagedDueRecord`): it is logged and gets no signature. The sweep reads
  the state, then the records, then the list, and marks only the revision it read first, so a change in between is swept
  again. L4 gives `endRecord` a `reason` for `AdminCancel`: here `server_list_changed`, at M's caller empty. (One
  transaction for all would rewrite up to 1000 records under the write lock.) The checks in 3.3 cover the second in
  between. Tests: `TestHostedEnrollSameTransaction` (a fault at every statement), `TestHostedEnrollUncertainCommit`,
  `TestHostedSweepResumes`, `TestTwoProcessesOneList`.
### 3.3 Where it checks
| Step | Place | If it fails |
|---|---|---|
| v2 submit | `ordinaryFreezer.Freeze`, in the submit transaction | `invalid_request` with the text |
| v2 claim | before `Mint` (`approvals_v2_engine.go:605`), again in the transaction (`:625`) | ended first (1.2) |
| `POST /v1/sign` | rule on: refused, before the body is read | 400, `client_too_old`; no row |
| v1 vote | rule on: refused, before the step-up (`human_handlers.go:1394`) | 409 `server list changed` |
| `GET /v1/poll` | rule on, row pending or approved: after it is read (`handlers.go:290`) | `server_list_changed`, no signatures |
| `server_lookup_v2` | beside the signing keys (`approvals_v2_handlers.go:127`), a plain read | |
- **An unusable list has its own answers,** as a client must not take it for a decision: submit `invalid_request` with
  the text, claim `lifecycle_unavailable`, `/v1/sign`, the votes and the servers page 503 with the text, `/v1/poll` 200
  with status `error` and the text.
- `/v1/poll` holds back the status too, not only the signatures: `approved` without signatures says nothing useful. A
  row that is denied or expired keeps its own answer, as "ask again" would hide a person's denial. That goes for a
  pending row that the rule has ended, too: it reads `denied`. Test: `TestPollKeepsEndedRows`.
- The second claim check decides: the mint runs outside the transaction (`approvals_v2_engine.go:228`), so a removal can
  land in between. The fresh signature is then dropped, the record ended, and the claim tried once more. A list that
  can't be read answers `lifecycle_unavailable`.
- **Why `/v1/sign` is refused outright:** clients since v0.2.0 send only network reads there, and the local daemon
  refuses those before it asks (`pkg/signerkit/hosted.go:149-152`). So v1 rows and the v1 page know nothing of the list.
- **Pending v1 rows** end while the rule is on: the loop that already reads them every second
  (`approvals_v2_legacy.go:16-36`) calls `CancelLegacy` (`sqlitestore/legacy.go:32`) with `changed_by`, also for a row
  inserted a moment too late. **Approved ones** stay, also from a vote that was past its check: the poll holds back.
- The JSON fields of `/v1` don't change: `error` exists and was never set (`handlers.go:77`). If the list can't be read,
  all three refuse with `server_list_unusable`. Tests: `TestHostedCheckPoints` (each row),
  `TestHostedMintDroppedAfterRemoval`, `TestV1StaleInsertIsEnded`, `TestPollWhileOn` (row pending, approved before and
  after), `TestV1UnchangedWhileOff`.
### 3.4 The pages
- **Review page:** `renderV2Review` (`hosted/refapp/assets/app.js:368`) draws a fixed set of fields. It now prints
  `closing` last, after the model's text. Test in `hosted/refapp/test/approvals.test.js`: after the last effect.
- **Servers page:** `servers.html` and `servers.js` in the embedded pages (`hosted/refapp/refapp.go:18`), in the menu.
- `GET /ui/servers`: checks on or off, `revision`, every entry with fingerprints, who enrolled it and when; also
  `step_up` and `viewer_has_passkey`, so that the page asks for a proof only where one is needed. For operators and
  admins, as the other lists (`human_handlers.go:1920`). The machine credential can't reach `/ui`.
- `POST /ui/servers/{name}/remove` with `revision` and the step-up proof, behind the same session and origin check as
  revoke (`human_handlers.go:243`). If `revision` has moved: 409 `view changed`.
- **Who may enroll:** operators, by voting. Quorum, self-approval, deny veto and step-up apply. Admins never vote.
- **Who may remove:** operators and admins, as for revoke; the role is read again in the transaction
  (`human_handlers.go:1967-1980`).
- **Step-up:** with `--require-step-up`, a fresh proof for each removal, checked after `revision` so that a stale page
  spends no code. The 5-minute grace of cancel and revoke (`human_cancel.go:25-28`) doesn't count here, as for deny-all
  (`human_deny_all.go:387-390`): a removal stops a server for good and takes away the "different host key" warning.
- The audit row goes through the same outbox, key `server-removed:<revision>`, in the transaction of the removal. The
  page shows the warning of 2.5 and says that open approvals end within a second or so.
- **With the rule off** a removal ends nothing, and the question and the result say that instead.
- **Another listed account of the same machine** (a shared host key) stays, and signatures that name no account (core
  1.3) match by the host key alone. So the question names those entries and says that such signatures still work for the
  removed one. The page finds them by the fingerprints it has. Tests: `hosted/refapp/test/servers.test.js`.
- Tests: `TestServersPageRoles`, `TestServersRemoveNeedsFreshStepUp`, `TestServersRemoveStaleRevision`,
  `TestServersRemoveAuditInSameTransaction`, `TestMachineKeyCannotReachServers`.
### 3.5 Downgrade
- An older binary refuses a database with version 13 and doesn't start (`migrations.go:441-443`). The way back is a
  backup. It has no list, so the rule is off again.
- **Stop every old process before the new one starts.** The version is checked only when the database is opened
  (`sqlite.go:242-250`), so an old process that is still running would go on signing without any check.
- A local signer that is downgraded ignores the file and checks nothing; after the next upgrade the list is back. Test:
  `TestOldBinaryRefusesNewerVersion` (a ledger that ends one version earlier).

## 4. Both
### 4.1 `--rotate-key=destroy-old` reads the list
- It runs in its own process while the daemon may be running (local `main.go:371-384`, hosted `main.go:219-232`). The
  check runs under the lock of the key directory and before the first change to a file (`DestroyOldKey`), so nobody can
  switch keys in between. It runs only if an old private key other than the active one is still there.
- **Local:** it reads `server-list.json` and `server-reports.json` with the loader of 2.1, and writes nothing. A rename
  swaps the whole file, so it sees the old list or the new one.
- **Hosted:** it runs as root, and a `-wal` or `-shm` file of root's would shut the service out of its own database.
  SQLite makes these files whenever they are missing, also for a reader, so `OpenExisting` can't be used here, although
  it doesn't migrate. `ReadServerReports` (`sqlitestore/untouched.go`) makes no file and changes no content. As root,
  SQLite sets the owner of `-wal` and `-shm` to that of the database, which is the service. It holds a shared lock
  on the database, under which the service can't delete the two files. If they are there, it opens the `-shm` file
  read-only (`readonly_shm`). If there is no `-wal` file, the database file holds everything, and it is read as
  `immutable`; if a `-wal` file has appeared by the end, it reads again. A `-wal` without a `-shm` file, or a
  `-journal` file, stops it: start the service once. Then it checks the ledger the way `--clear-totp-lock` does
  (`operators.go:474-487`) and reads in one transaction. The path is `--db`.
- **How that is known without root:** the tests compare inode, owner, mode, size, content, modification and change time
  of every file, and watch the folder for new ones, with a service that runs, has stopped or was killed; and the read
  works in a folder and on files that the reader may not write. Tried once as real root beside the installed service (VM,
  24 Dec 2026): no file of root's, and the service went on writing. Tests: `TestReadServerReportsLeavesNoTrace`,
  `TestReadServerReportsNeedsNoWriting`, `TestReadServerReportsWhileServiceStartsOrStops`.
- **It lists** each entry that takes writes and has no report, made after the switch, with the key id of the active key
  (`sigwire.KeyID`, `src/sigwire/context.go:128`). The time of the switch is the modification time of `K.old.pub`, which
  is written just before the switch (`rotation_files.go:335-338`) and not again while `K.old` is there.
- **What counts** is the last report under any host key of the entry. Times are compared in whole seconds, as the hosted
  signer stores them: a report from the second of the switch doesn't count, nor does one from later than the clock here.
  Each line gives the cause: never reported, not since the switch, without the new key, or the clock.
- **Read-only entries:** the list can still have a server as read-only that was set up again to take writes, as a
  setting that differs sends no card by itself. Only a gate with signing keys is ever reported, so a read-only entry
  with a report is checked like the others. One without a report is passed over, and the output names it.
- **Who reported:** also when the check passes, the output says for each server who reported it last, and when. A report
  is only a client's word. To revoke a machine on the hosted signer empties the key ids of its reports:
  they confirm nothing any more, but still show that a server holds signing keys.
- **It stops** if that list isn't empty. It also stops with "nothing was checked" if the server list is empty, missing
  or unreadable, if no listed server takes writes, if the reports can't be read, if the database is missing or older
  than 13, or if `K.old.pub` is missing or not the public half of `K.old`. A new flag `--force`, valid
  only here, prints the same lines and goes on. The check is switched on in L6: without reports it would always stop.
  The lines go to stdout: the hosted log drops a write over 64 KiB. The advice to run `prune` everywhere stays.
- Tests: `TestDestroyOldListsUnreported`, `TestDestroyOldNothingChecked` (each case), `TestDestroyOldForce`,
  `TestDestroyOldChecksReportedReadOnly`, `TestDestroyOldTimeEdge`, `TestDestroyOldHoldsTheLock`,
  `TestDestroyOldNeverMigrates` (the folder of the database is
  byte-identical after), `TestDestroyOldWhileDaemonRuns` (for each signer).
### 4.2 Races, by name
One lock decides each of them. Local: `Engine.mu`, and the list lock for older requests. Hosted: SQLite's write lock.
- **Removal against claim.** Removal first: the record is ended and a signature made meanwhile is dropped. Claim first:
  the client has a signature that ends within 330 s; the signer's copy is erased, and a repeat claim gets nothing.
- **Enrollment against enrollment.** The second tap works its changes out again on the list the first one left. The same
  effects: applied. Others, for example both cards add `web-1`: `failed`, `list_changed`.
- **Turning on against a claim in flight.** Plans from before have no `server_check`, so once the rule is on they fail
  `Holds`: jobs, grants and older cards alike. The enrollment card counted what it ends (core 1.5). A claim that got the
  lock first keeps its signature. `/v1/poll` reads the list after the row, so a rule that is on always wins.
- **Removal against enrollment.** A card that changes `web-1` fails if `web-1` was removed first: it is `new` now.
- Tests: `TestRaceRemovalClaim`, `TestRaceEnrollEnroll`, `TestRaceTurnOnClaim`, `TestRaceRemovalEnroll`, each for both
  signers and in both orders, with a hook between mint and commit; `TestRacePollTurnOn`.

## 5. Open
- Only admins for removal on the hosted signer? Here also operators: an installation may have no admin account.
- Reading the database without a trace (4.1) was tested as an ordinary user, never as root against a service of another
  user. The end-to-end test should do that once.

## 6. Types and functions
```go
// pkg/signerkit/lifecycle. Servers is a field of Config; nil: no list, the rule is off
type ServerView struct { List serverlist.List; Recent []serverlist.Target; Open []serverlist.OpenRecord } // L2b
var ErrNoServerList error // L2b: refuses an enrollment at a signer without a list
var ErrEnrollOutcomeUnknown error // joins the error of a vote that is saved without an outcome (2.3)
// Freezer.Freeze takes the ServerView as its last argument (L2b)
// Server: the one to remove, also with an error. Unfinished: the next engine ends the rest. SignedUntil: zero, rule off
type ListChange struct { Server ap.ServerEntry; Ended int; Unfinished bool; SignedUntil time.Time }
type Servers interface {
	Reload()                          // startup only; a bad file makes List fail
	List() (serverlist.List, error)   // the error is an *ap.Refusal, server_list_unusable
	Unusable() error                  // why List fails, for the operator only
	Last() (planHash, by string)
	Enrolled(name string) (by string, at time.Time)
	Enroll(card ap.EnrollServers, planHash, by string, at time.Time) (ap.EnrollDone, error) // error: uncertain write
	Remove(shown ap.ServerEntry, by string, at time.Time) error // ErrServerChanged, storage_uncertain, or not removed
}
func (e *Engine) ServerList() (serverlist.List, error) // with ServerListUnusable and ServerEnrolled: for /servers
func (e *Engine) RemoveServer(shown ap.ServerEntry, by string) (ListChange, error)
func (s *Snapshots) RemoveServer(e *Engine, admin string, shown ap.ServerEntry) (id, challenge string, err error)
func (s *Snapshots) ConfirmRemoveServer(admin, id, challenge string) (ListChange, error)
func (e *LegacyService) EndStale() int // LegacyInstance gets Holds func() error
// pkg/signerkit. The first four come with L2b. Reports are serverlist.Report: aw.ServerReport with
// By and At. It is there because signerkit and sqlitestore may not import each other
func FreezeServers(d ap.ApprovalDraft, v lifecycle.ServerView, keys serverlist.Keys, in *ap.FreezeInputs) error
func AnswerServerLookup(l serverlist.List, keys serverlist.Keys, servers []aw.ServerQuery) aw.ServerLookup
func CheckHostedDraft(d ap.ApprovalDraft) error          // command jobs without a reveal, and enrollments
func RefusalMessage(code ap.Code, err error) string      // an *ap.Refusal's text, else only the code
func (r *XferRegistry) keys() serverlist.Keys            // L2b; nil without a registry
func LoadServerList(path string, keys *XferRegistry) *ServerList // implements lifecycle.Servers
func (l *ServerList) While(was *ap.ServerCheck, targets []serverlist.Target, sign func() error) error
func (l *ServerList) StoreReports(reports []aw.ServerReport, by string, at time.Time) (stored []bool, err error)
func ReadServerReports(listPath string) (serverlist.List, []serverlist.Report, error) // sqlitestore has the hosted one
func DestroyOldKey(keyPath, pubPath string, force bool, out io.Writer, // out gets the lines, also with force
	read func() (serverlist.List, []serverlist.Report, error)) (KeyFilesResult, error)
func CheckDestroyOld(l serverlist.List, reports []serverlist.Report, active ed25519.PublicKey, since, now time.Time) (unasked []string, err error)
// pkg/signerkit/sqlitestore. ListState has Revision, SweptRevision, ChangedBy, ChangedAt, and who enrolled each entry
// and when. A nil tx is a plain read. unreadable counts the rows that can't be decoded
func (s *DB) ServerList(ctx context.Context, tx *sql.Tx) (serverlist.List, ListState, error)
func (s *DB) SaveServerList(ctx context.Context, tx *sql.Tx, old, new serverlist.List, by string, at time.Time) error
// RemoveServer fails with store.ErrListChanged or store.ErrNotFound; check runs first, in the same transaction
func (s *DB) RemoveServer(ctx context.Context, name string, revision int64, by string, at time.Time,
	check func(*sql.Tx) error) (ap.ServerEntry, error)
func (s *DB) SaveServerReports(ctx context.Context, reports []serverlist.Report) (stored []bool, err error)
func ReadServerReports(ctx context.Context, path string) (serverlist.List, []serverlist.Report, error)
func (s *DB) MarkServerListSwept(ctx context.Context, revision int64) error
func (s *DB) EachOpenV2(ctx context.Context, each func(*V2Row)) (unreadable int, err error)
func (s *DB) EachRecentDecidedV2(ctx context.Context, limit int, each func(*V2Row)) (unreadable int, err error)
// pkg/signerkit/hosted: endRecord of step M gets the reason
func (e *ApprovalV2Engine) endRecord(ctx context.Context, key sqlitestore.V2Key, by, reason string) error
```
