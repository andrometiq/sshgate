# v0.4 slice 3, signer spec: the local and the hosted signer (steps L3 and L4)

Status: spec, no code yet. Code read at `564741a`. The rules come from `server-list-plan.md` ("the plan"). Types, texts
and rules come from `server-list-spec-core.md` ("core"). Where a rule can't work as written, see section 5. Short paths:
`lifecycle/`, `hosted/`, `sqlitestore/` and `store/` are in `pkg/signerkit/`. A file without a folder is in
`pkg/signerkit/` (sections 1, 2 and 4) or `hosted/` (3.2 to 3.4), or in the folder last given for it. `telegram_v2_*` is
in `src/signer/backend/`. `main.go` is the signer's own (`src/signer/cmd/…`, `src/signer-server/cmd/…`).

## 1. What both signers share
### 1.1 One view for the freezer
- `Freezer.Freeze` (`lifecycle/deps.go:27-29`) gets one more argument, `ServerView{List, Recent}`. The local engine
  reads it under its lock (`lifecycle/engine.go:213`), the hosted one in the submit transaction
  (`hosted/approvals_v2_engine.go:324`). So the hosted freezer still queries nothing itself (`:39-40`).
- Both freezers (`daemon_approvals.go:528`, `hosted/config.go:288`) call one helper, `freezeServers`, right after
  `draft.Validate`. An enrollment goes to `serverlist.Enroll`, every other kind to `serverlist.Lookup`.
- `Recent` feeds `stops_working`, a hint, and is read for a turn-on draft only. Local: the records still held with their
  payload, at most 512 (`src/approvalplan/bounds.go:111`). Hosted: before the transaction, the newest 256 decided v2
  rows (`sqlitestore/approvals_v2.go:230`) and the newest 256 v1 rows (`sqlitestore/sqlite.go:500`).
- Tests: `TestFreezeChecksServers` (both signers), `TestTurnOnNamesHostedV1Servers`.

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
  (`apply.go:651`), so the list stores `changed_by`: a sweep after a restart still has a name.
- The sweep tidies up; **the check before a signature leaves is what protects.** A claim that finds a record that no
  longer holds ends it in the same way first, then goes on. So there is no new claim answer.
- Signatures already handed out work until they end, at most 330 s (`src/sigwire/payload.go:20-25`). An unreadable list
  ends nothing, as it may be repaired; a claim then gets the refusal `server_list_unusable`.
- Tests: `TestSweepEndsEachKind`, `TestSweepKeepsEnrollments`, `TestClaimEndsStaleFirst`, `TestUnusableListEndsNothing`.

### 1.3 Audit rows
| Event | Row |
|---|---|
| enrollment decided, applied, failed | the record's own events: decision, and `enroll` from core |
| a record ended by a change | `canceled` or `revoked` with the operator, as today |
| server removed | `approval-server_removed{web-1}`, with operator, account and fingerprints |
| refused at arrival | the refusal's name in place of the bare code: `refused{server_name_mismatch}` |

A wrong name is what an attack looks like, so both signers write the refusal. Tests: `TestServerAuditRows`,
`TestRefusalAuditNamesReason` (every entry point of 2.4 and 3.3).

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
- **Load:** no symlink, a regular file, no group or other bits (as `LoadKey`, `keystore.go:30-74`), at most 4 MiB, no
  unknown field, nothing after the JSON, and `List.Validate` passes. Then the folder is synced (see 2.3).
- **Missing file:** an empty list with the rule off, as for transfer keys (`xferregistry.go:79-83`). The log says so.
- **Anything else wrong:** the daemon starts and refuses every signature, registration and enrollment with
  `server_list_unusable`; the log has the cause. Not starting would also stop `/live` and `/revoke`.
- **Repair:** put a good copy back and restart. Without the file the rule is off, every server is forgotten, and records
  with a `server_check` end. Reports go into their own file, `server-reports.json` (L6): clients cause those writes.
- Tests: `TestServerListFileRoundTrip`, `TestServerListRefusesBadFile` (each case),
  `TestUnusableListRefusesEverySignature`, `TestMissingListIsOff`.

### 2.2 In memory
- `ServerList` holds the list and one read-write lock. `main.go` loads it and passes it in `signerkit.Config`, next to
  `XferRegistry` (`main.go:461,485-494`). A nil one means: no list, the rule is off, enrollment is refused. A daemon
  with the hosted backend gets nil, because it only forwards (`daemon_approvals.go:676`).
- **Single writer:** the running daemon, held by its singleton lock (`main.go:386-395`). Every change runs under
  `Engine.mu`. A new engine is made only after the old one has stopped (`daemon_approvals.go:284-285`).
- **Lock order:** `Engine.mu`, `LegacyService.mu` (never calls the engine), the list, `XferRegistry.mu`, `custodyMu`.
- Tests: `TestForwarderKeepsNoList`, `TestServerListConcurrentUse` (with `-race`).

### 2.3 Writing, crashes and restarts
`Engine.Vote` (`lifecycle/mutations.go:15-30`) commits the deciding vote. For an approved enrollment it goes on under
the same lock: `Enroll` and `SameEffect`, transfer keys, list file, memory, `EnrollDone`, sweep.
- The write is `atomicWrite` (`keystore.go:122-166`): temp file, fsync, rename, folder sync. A failure after the rename
  (`:157-164`) gets its own error type: the new file is in place but may not survive a power cut.
- **Failed before the rename:** memory stays as it was; outcome `failed`, `write_failed`.
- **Failed after the rename:** no outcome is certain. The list turns unusable in memory and the engine stops, as after
  any uncertain write (`lifecycle/close.go:48-57`). The runtime builds a new one, which reloads.
- **Transfer keys** are written once for all lines by a new `RegisterAll`, which changes memory only after the write.
  `Register` will call it. Today it changes memory first (`xferregistry.go:159-165`), so an unsaved key stays in use.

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
- Tests: `TestEnrollCrashPoints` and `TestRemoveCrashPoints` (a fault at each step, then a new engine),
  `TestUncertainListWriteStopsEngine`, `TestFailedListWriteKeepsOldList`, `TestRegisterAllFailureKeepsMemory`.

### 2.4 Where it checks
| Request | On arrival | Before signing |
|---|---|---|
| v2 job, grant, transfer | `Freeze`, before `freezeTransfer` (`daemon_approvals.go:544`) | `claimLocked` |
| v2 enrollment | the same | the vote (2.3) |
| `server_lookup_v2` | beside `signing_keys_v2`, no engine needed (`daemon_approvals.go:678`) | |
| older `sign` | before `daemon.go:635` | before `signAll` (`:740`) |
| older `transfer` | before the key lookups (`:1183`) | before `signTransferLegs` (`:1250`) |
| `register_xfer_key` | before `:1399`; the label comes from the list | before `Register` (`:1434`) |
| older `request_grant` | not checked: it signs nothing | |
- **`claimLocked`** (`lifecycle/mutations.go:250`): `Holds` runs right after the record is loaded (`:254`), before the
  first commit (`:260`), because a repeat claim answers from there. For a job under a grant the grant is checked where
  it is loaded (`:269-281`); if it fails, it counts as not live. This only bites after a sweep that failed half way.
- **Older requests** keep the arrival check in memory. `ServerList.While` runs `Holds` and the signing under one read
  lock, so a change comes before both or after both. A failure answers `"status":"error"` with the plain refusal text.
- **An older card still open when the list changes** is ended too; otherwise a tap would show "approved" on a request
  that then signs nothing. `LegacyInstance` (`lifecycle/legacy_prepare.go:17-23`) gets a `Holds` function, and
  `LegacyService.EndStale` resolves each request that fails (`lifecycle/legacy.go:260`) with a new status. The client
  gets `server_list_changed`, and the card says `Approval: canceled. The server list changed: ask again.` `EditStatus`
  refuses unknown words today (`src/signer/backend/telegram_v2_legacy.go:233-237`), so it learns this one.
- Tests: `TestLocalCheckPoints` (each cell), `TestRepeatClaimAfterRemoval`, `TestJobUnderStaleGrantNotSigned`,
  `TestOlderSignHoldsBeforeSigning`, `TestOlderCardEndsOnListChange`, `TestRegisterRefusedAfterRemoval`.

### 2.5 `/servers` in Telegram
- A new entry in the command table (`src/signer/backend/telegram_v2_callback.go:55-62`). It passes the same gate as
  `/cancel`: the one allowed user, private chat, not forwarded, not redelivered (`telegram_v2_commands.go:91-129`).
- **`/servers`** says whether checks are on, or why the list can't be read, then one line per server: `web-1 ·
  deploy@203.0.113.7:22 · read-only`. It stops after 12 messages (`:467`) with `and 620 more`.
- **`/servers web-1`** shows that entry with every fingerprint, who enrolled it and when, and one button, `Remove
  web-1`. Buttons in the list can't work: a name may not fit into 64 bytes of callback data
  (`telegram_v2_callback.go:81`). The message warns: `Its open requests and grants end. It gets no more signatures,
  except to remove its gate. If you enroll it again, the card says NEW, not DIFFERENT HOST KEY: check its host keys.`
- The button is `v:s:<snapshot>:<challenge>`, built like `v:x` (`telegram_v2_commands.go:492`). A third snapshot kind
  (`lifecycle/snapshots.go:114-119`) holds the entry that was shown. It lives 5 minutes, works once, and dies with its
  engine (`:20,137,323`). If the entry has changed since: `the list changed — send the command again`.
- The tap calls `Engine.RemoveServer`: file, memory, sweep, `EndStale`, then the audit row. If the engine isn't serving:
  `signer recovering — try again`, as for `/revoke`. A failed audit write is logged and doesn't undo the removal.
- The reply: `Removed web-1. 3 open approvals ended. Signatures already handed out stop working by 12:34:56.` After an
  uncertain write: `Outcome unknown. Send /servers web-1 to see whether it is still listed.`
- Tests: `TestServersCommandGate`, `TestServersListParts`, `TestServersRemoveOnce`, `TestServersRemoveChangedEntry`,
  `TestServersRemoveWhileRecovering`, `TestServersCallbackFits`.

### 2.6 Not Linux
The list file works the same, with the calls the transfer key file uses. Approval records are in memory only
(`lifecycle/filestore_other.go:13-38`), so a restart has nothing to settle or sweep: an enrollment that was approved but
not applied is gone, and the client reports no success. Test: `TestListSurvivesWithoutRecords`.

## 3. Hosted signer (L4)
### 3.1 Migration 12
Name `server_list`, added at the end of the list (`sqlitestore/migrations.go:212`). A callback adds the two columns with
`tableHasColumn` (as `migration7.go:72-85`), then runs the rest. Tried in a scratch SQLite database: the rest runs
twice, and the name, key, reference and revision limits refuse what they should.
```sql
ALTER TABLE requests ADD COLUMN server_check TEXT; -- canonical JSON of ap.ServerCheck; NULL: rule was off
ALTER TABLE requests ADD COLUMN end_reason TEXT CHECK (end_reason IS NULL OR end_reason = 'server_list_changed');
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
CREATE INDEX IF NOT EXISTS idx_server_host_keys_name ON server_host_keys(name_key, account);
CREATE TABLE IF NOT EXISTS server_reports ( -- filled by L6
 fingerprint TEXT NOT NULL, account TEXT NOT NULL, report_json TEXT NOT NULL,
 reported_by TEXT NOT NULL, reported_at INTEGER NOT NULL, PRIMARY KEY (fingerprint, account),
 FOREIGN KEY (fingerprint, account) REFERENCES server_host_keys(fingerprint, account) ON DELETE CASCADE);
```
- **Why `end_reason`:** the CHECK on `terminal_reason` allows only `expired` and `canceled` (`migration7.go:74`), and
  SQLite can't change a CHECK without rebuilding the table. A read returns whichever of the two is set.
- Foreign keys are on (`sqlitestore/sqlite.go:200`). No name starts with `policy_`: that check reads every such object
  (`policy_migration.go:989`). `List.Validate` runs on every read; a failure is `server_list_unusable`.
- Three tests use 12 as "a future version" and must move to 13: `policy_migration_test.go:171`,
  `totp_lockout_test.go:684` and `clear_totp_lock_test.go:213`.
- Tests: `TestMigration12FromEveryVersion`, `TestMigration12Twice`, `TestMigration12Constraints`.

### 3.2 Changing the list
- **The list is read in each transaction, never kept in memory:** processes may share a database (`store/store.go:224`).
- **Enrollment** is an ordinary v2 vote. In `transact`, between `Apply` and `PutV2` (`approvals_v2_engine.go:223-251`),
  a record that has just become an approved enrollment gets `Enroll`, `SameEffect`, the list rows, and `EnrollDone`. All
  of it commits with the vote, or none of it, also after an uncertain COMMIT (`:255-259`). So an approved enrollment
  always has an outcome, and `write_failed` and `restart` don't occur here.
- Only rows that differ are written: first the deletes, then the inserts, so a key can move between entries. A changed
  entry loses its reports, which is the safe side. Each change adds 1 to `revision`.
- The answer to the vote gets `enrollment` with state and reason, so the page never shows "approved" alone.
- **The sweep** runs in the worker, which ticks every second (`approvals_v2_worker.go:82`), when `swept_revision` is
  behind `revision`. It ends one record per transaction and then sets `swept_revision`; after an error or a crash it
  starts again. One transaction for all would rewrite up to 1000 records (`approvals_v2_engine.go:360`) under the write
  lock, and `transact` takes one key (`:191-193`). The checks in 3.3 cover the second in between.
- Tests: `TestHostedEnrollSameTransaction` (a fault at every statement), `TestHostedEnrollUncertainCommit`,
  `TestHostedSweepResumes`, `TestTwoProcessesOneList`.

### 3.3 Where it checks
| Step | Place | If it fails |
|---|---|---|
| v2 submit | `ordinaryFreezer.Freeze`, in the submit transaction | `invalid_request` with the text |
| v2 claim | before `Mint` (`approvals_v2_engine.go:605`), again in the transaction (`:625`) | ended first (1.2) |
| `POST /v1/sign` | after the format checks (`hosted/handlers.go:185`), before the id | 400 with the text; no row |
| v1 vote | `handleVote`, before the step-up (`human_handlers.go:1394`) | row ended; 409 `server list changed` |
| v1 signing | `approve`, before `SignApproved` (`approval_engine.go:264`) | row ended; nothing signed |
| `GET /v1/poll` | after the row is read (`handlers.go:290`), before signatures (`:315`) | see below |
| `server_lookup_v2` | beside the signing keys (`approvals_v2_handlers.go:127`), a plain read | |
- The second claim check decides: the mint runs outside the transaction (`approvals_v2_engine.go:228`), so a removal can
  land in between. The fresh signature is then dropped, the record ended, and the claim tried once more.
- `/v1/sign` saves its check in `server_check`. The insert isn't in the check's transaction, so a stale row can appear
  after a sweep. The worker runs `Holds` on all pending v1 rows every second; it reads them already
  (`approvals_v2_legacy.go:16-36`).
- The v1 page shows the client's server name today (`human_handlers.go:848`). `uiCommand` gets the list names, the name
  the client used, and "names not checked", from the saved check.

| v1 row | How it ends | `/v1/poll` |
|---|---|---|
| pending | `status='error'`, `end_reason='server_list_changed'` | `"status":"error"`, the text in `error` |
| approved in the last 330 s | stays `approved`; signatures deleted, `end_reason` set | the same |
| approved earlier | unchanged: its signatures are dead | the same, while `Holds` fails |
- An approved row stays approved because it was. Both changes go through `resolveLegacy`
  (`sqlitestore/legacy.go:45-99`), so the audit evidence is in the same transaction, under a new key prefix
  `legacy-list:`. The flusher refuses unknown prefixes (`approvals_v2_legacy.go:78-82`), so it learns this one.
- A vote that has signed but not saved loses: `UpdateStatus` changes pending rows only (`sqlite.go:388-401`).
- The JSON fields of `/v1` don't change: `error` exists and was never set (`handlers.go:77`).
- Tests: `TestHostedCheckPoints` (each row), `TestHostedMintDroppedAfterRemoval`, `TestV1StaleInsertIsEnded`,
  `TestPollAfterRemovalBeforeAndAfterSweep`, `TestV1PageShowsListName`, `TestV1WireUnchangedWhileOff`.

### 3.4 The servers page
- `servers.html` and `servers.js` in the embedded pages (`hosted/refapp/refapp.go:18`), linked in the menu.
- `GET /ui/servers`: checks on or off, `revision`, every entry with fingerprints, who enrolled it and when. For
  operators and admins, as the other lists (`human_handlers.go:1920`). The machine credential can't reach `/ui`.
- `POST /ui/servers/{name}/remove` with `revision` and the step-up proof, behind the same session and origin check as
  revoke (`human_handlers.go:243`). If `revision` has moved: 409 `view changed`.
- **Who may enroll:** operators, by voting. Quorum, self-approval, deny veto and step-up apply. Admins never vote.
- **Who may remove:** operators and admins, as for revoke; the role is read again in the transaction
  (`human_handlers.go:1967-1980`). Admin only would lock out an installation that has no admin account.
- **Step-up:** with `--require-step-up`, a fresh proof for each removal, checked after `revision` so that a stale page
  spends no code. The 5-minute grace of cancel and revoke (`human_cancel.go:25-28`) doesn't count here, as for deny-all
  (`human_deny_all.go:387-390`): a removal stops a server for good and takes away the "different host key" warning.
- The audit row goes through the same outbox, key `server-removed:<revision>`, in the transaction of the removal. The
  page shows the warning of 2.5 and says that open approvals end within a second or so.
- Tests: `TestServersPageRoles`, `TestServersRemoveNeedsFreshStepUp`, `TestServersRemoveStaleRevision`,
  `TestServersRemoveAuditInSameTransaction`, `TestMachineKeyCannotReachServers`.

### 3.5 Downgrade
- An older binary refuses a database with version 12 and doesn't start (`migrations.go:441-443`). The way back is a
  backup from before the upgrade. It has no list, so after the next upgrade the rule is off again.
- **Stop every old process before the new one starts.** The version is checked only when the database is opened
  (`sqlite.go:242-250`), so an old process that is still running would go on signing without any check.
- A local signer that is downgraded ignores the file and checks nothing; after the next upgrade the list is back.
- Test: `TestOldBinaryRefusesVersion12` (a ledger that ends at 11).

## 4. Both
### 4.1 `--rotate-key=destroy-old` reads the list
- It runs in its own process while the daemon may be running (local `main.go:371-384`, hosted `main.go:219-232`). The
  check comes before `RotateKeyFiles`, and only if the old private key is still there.
- **Local:** it reads `server-list.json` and `server-reports.json` with the loader of 2.1, and writes nothing. A rename
  swaps the whole file, so it sees the old list or the new one.
- **Hosted:** `OpenExisting` neither creates nor migrates (`sqlitestore/sqlite.go:115-126`). It checks the ledger the
  way `--clear-totp-lock` does (`operators.go:474-487`), then reads in one transaction. The path is `--db`.
- **It lists** each entry that takes writes and has no report, made after the switch, that names the key id of the
  active key (`sigwire.KeyID`, `src/sigwire/context.go:128`). The time of the switch is the modification time of
  `K.old.pub`, which is written just before the switch (`rotation_files.go:335-338`).
- **It stops** if that list isn't empty. It also stops with "nothing was checked" if the server list is empty, missing
  or unreadable, if the database is missing or older than 12, or if `K.old.pub` is missing. A new flag `--force`, valid
  only here, prints the same lines and goes on. The check is switched on in L6: without reports it would always stop.
  The advice to run `prune` everywhere stays (`rotation_files.go:297`).
- Tests: `TestDestroyOldListsUnreported`, `TestDestroyOldNothingChecked` (each case), `TestDestroyOldForce`,
  `TestDestroyOldNeverMigrates` (the database file is byte-identical after), `TestDestroyOldWhileDaemonRuns`.

### 4.2 Races, by name
One lock decides each of them. Local: `Engine.mu`, and the list lock for older requests. Hosted: SQLite's write lock.
- **Removal against claim.** Removal first: the record is ended and a signature made meanwhile is dropped. Claim first:
  the client has a signature that ends within 330 s; the signer's copy is erased, and a repeat claim gets nothing.
  `/v1/poll` reads the list after the row, so a removal that was committed before that read always wins.
- **Enrollment against enrollment.** The second tap works its changes out again on the list the first one left. The same
  effects: applied. Others, for example both cards add `web-1`: `failed`, `list_changed`, and nothing of it is saved.
- **Turning on against a claim in flight.** Plans from before have no `server_check`, so once the rule is on they fail
  `Holds`: jobs, grants, older cards and v1 rows alike. A claim that got the lock first keeps its signature.
- **Removal against enrollment.** A card that changes `web-1` fails if `web-1` was removed first: it is `new` now.
- Tests: `TestRaceRemovalClaim`, `TestRaceEnrollEnroll`, `TestRaceTurnOnClaim`, `TestRaceRemovalEnroll`, each for both
  signers and in both orders, with a hook between mint and commit; `TestRacePollRemoval`.

## 5. Conflicts with the plan
1. **"Through the existing revoke"** (plan §3) reaches v2 records only. Older local requests and hosted v1 rows aren't
   records. They get their own end (2.4, 3.3); pending records end by admin cancel (core, conflict 3).
2. **"Temp file, fsync, rename, then memory"** (plan §2) and core's "a save that fails gives `write_failed`" miss one
   case: the rename worked, the folder sync failed. Then the engine restarts and reads the file (2.3).
3. **"Since the switch"** (plan §6): no signer stores that time. The modification time of `K.old.pub` stands in (4.1).
4. **Ending approvals** (plan §3) isn't part of the hosted list transaction. It follows within about a second. No
   signature leaves in between: every handout checks.
5. **A new reason on v1 rows** (core 2.6) can't go into `terminal_reason`. Hence `end_reason` (3.1).

## 6. Open
- Admins only for removal on the hosted signer? This spec says operators and admins.
- `--rotate-key` on the hosted signer runs as root (`main.go:218`), and until now root never opened the database (the
  other commands run after the root check, `:245`). L6 must show that the service can still open every file.
- Moving the local file away turns the rule off; only log and cards say so. Whoever can do that can read the key.

## 7. Types and functions
```go
// pkg/signerkit/lifecycle. Servers is a field of Config; nil: no list, the rule is off
type ServerView struct { List serverlist.List; Recent []serverlist.Target }
type ListChange struct { Ended int; SignedUntil time.Time }
type Servers interface {
	Reload()                          // startup only; a bad file makes List fail
	List() (serverlist.List, error)   // the error is an *ap.Refusal, server_list_unusable
	Last() (planHash, by string)
	Enroll(card ap.EnrollServers, planHash, by string, at time.Time) (ap.EnrollDone, error) // error: uncertain write
	Remove(shown ap.ServerEntry, by string, at time.Time) error // ErrServerChanged, or an uncertain write
}
func (e *Engine) RemoveServer(shown ap.ServerEntry, by string) (ListChange, error)
func (s *Snapshots) RemoveServer(e *Engine, admin string, shown ap.ServerEntry) (id, challenge string, err error)
func (s *Snapshots) ConfirmRemoveServer(admin, id, challenge string) (ListChange, error)
func (e *LegacyService) EndStale() int // LegacyInstance gets Holds func() error
// pkg/signerkit
func LoadServerList(path string, keys *XferRegistry) *ServerList // implements lifecycle.Servers
func (l *ServerList) While(was *ap.ServerCheck, targets []serverlist.Target, sign func() error) error
func (r *XferRegistry) RegisterAll(entries []XferEntry) error
func CheckDestroyOld(l serverlist.List, reports []StoredReport, active ed25519.PublicKey, since time.Time) error
// pkg/signerkit/sqlitestore. ListState has Revision, SweptRevision, ChangedBy, ChangedAt. A nil tx is a plain read
func (s *DB) ServerList(ctx context.Context, tx *sql.Tx) (serverlist.List, ListState, error)
func (s *DB) SaveServerList(ctx context.Context, tx *sql.Tx, old, new serverlist.List, by string, at time.Time) error
func (s *DB) EndLegacyForList(ctx context.Context, id string, now time.Time, by string) (changed bool, err error)
```
