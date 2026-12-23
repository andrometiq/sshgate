# v0.4 slice 3, machine credential spec: one key per machine on the hosted signer

Status: spec, no code yet. Code read at `564741a`. It works out section 7 of `server-list-plan.md`. It lands before the
server list and takes **migration 12**; the list takes 13. The local signer's rules don't change.
Short paths: `hosted/`, `sqlitestore/` and `store/` are in `pkg/signerkit/`, `approvalplan/` and `approvalwire/` in
`src/`. `main.go` is in `src/signer-server/cmd/sshgate-signer-server/`. `deploy.sh` and `README.md` are that program's.

## 1. What is wrong today, and what changes
All machines send one key. The signer compares it with its configured key and calls every caller by one configured
name (`hosted/server.go:349-366`). So:
- a stolen laptop can only be shut out by changing the key on every machine;
- the self-approval rule compares the voter with that one name (`approvalplan/decide.go:28-35,67`), so a second person
  can approve what their own machine asked for;
- `/v1/poll` answers for any request id, signatures included (`hosted/handlers.go:290,315-320`), and `/v1/audit` shows
  everybody's commands (`:331-352`);
- one busy machine uses up the limits of all (`hosted/server.go:143-146`, `hosted/approvals_v2_handlers.go:28,35`).

After this step the signer keeps a table of **clients**. A client is one machine: a name, the hash of its own key (the
**token**), and an **owner**, the operator whose machine it is.

## 2. The clients table
- One row per client, SQL in section 10. The name is part of every record's key (`approvalplan/ids.go:137-139`), so a
  client keeps its open requests when its token changes.
- **Rows are never deleted and a name is never used again.** Otherwise a new machine would inherit the old records.
- **Revoked is final.** Every update carries `revoked_at IS NULL`. A machine that comes back gets a new client.
- **Plain SHA-256 is enough.** Slow password hashes protect secrets that can be guessed. A token is 32 random bytes, so
  there is nothing to guess, and a slow hash would cost time on every request. The lookup goes by hash, so its timing
  tells a caller nothing about a stored token. The installer's first key is as random (`deploy.sh:157`). Start-up warns
  when a configured key is shorter than 32 characters, as somebody may have typed it.
- Tests: `TestMigration12` (fresh, from 11, run twice), `TestMachineClientConstraints`, `TestNamesAreNeverReused`.

## 3. The configured key becomes the first client
SQL can't know the key, so `hosted.New` does the import at each start, in one transaction. NAME is
`--machine-client-id`, KEY is the content of the key file.
| What it finds | What it does |
|---|---|
| no row NAME | adds it with the hash of KEY; the owner is the operator called NAME, or none |
| row NAME, KEY is the key it last took from the file | nothing, so a token made by `--rotate-client` stays |
| row NAME, KEY is a different one | KEY becomes the token: "replace the file, restart" works as today |
| row NAME is revoked | leaves it revoked, says so in the log, and starts |
| row NAME has no owner, and an operator NAME exists now | sets the owner |
| another client from the key file isn't revoked, or KEY belongs to another client | **refuses to start** |
- The refusal catches a changed `--machine-client-id`. Without it the old name would keep a working key. The text:
  `the key file was already taken as client "alice". Keep --machine-client-id alice, or revoke that client on the
  clients page, stop, and start with the new name and a new key.`
- **An import without an owner** happens only without `--ui`, where nobody can vote: with it, NAME must be an operator
  (`main.go:1006-1021`). The next start after that operator exists sets the owner.
- The operator is told by `--list-clients`, on the page, and in one line at each start:
  `machine clients: alice (owner alice, from the key file), build-1 (NO OWNER: any operator's approval counts)`.
- Start-up also warns when a client's owner leaves too few voters for `--required-approvals` (counted as in
  `sqlitestore/operators.go:89-107`). It doesn't refuse: one laptop must not stop the service.
- Tests: `TestImportFirstStart`, `TestImportKeepsRotatedToken`, `TestImportTakesReplacedKey`,
  `TestImportKeepsRevoked`, `TestImportRefusesSecondName`, `TestImportSetsOwnerLater`, `TestUpgradeKeepsOpenRecords`
  (pending, approved and claimed records of a version 11 database, v1 and v2, go on with the same key).

## 4. Who is asking
### 4.1 Every request
- `withAuth` hashes the bearer token and looks up a client that isn't revoked. Its name goes where the configured name
  goes today (`hosted/server.go:364`), so everything behind it works as it is. No cache, so a revocation counts at once.
  No client: 401, as today. A database error: 503, because a 401 tells people to change the key.
- **`/v1/sign`** stores the credential's name; today it stores the body's (`hosted/handlers.go:234`). The body's
  `client_id` stays required but is ignored: on a machine only the token changes, and no card or rule uses that name.
- **`/v1/poll`** gives another client's request the same 404 as an unknown id. A poll waits up to 30 seconds, so the
  token is looked up again after the wait, before signatures go out.
- **`/v1/audit`** gives the caller's own last 100 rows, and gets the poll limit (none today, `hosted/server.go:182`).
- `sub_principal` stays a part inside one client. Two machines with the same uid share one today, and then no longer.
- **Limits:** each client has its own, with today's numbers (v1: 120 submits, 600 polls a minute; v2: 600 calls), picked
  after the token check, so unknown callers can't create any. Caps on open requests exist: 100 per client, 1000 in all
  (`sqlitestore/sqlite.go:41-44`, `hosted/approvals_v2_engine.go:349-371`).
- Tests: `TestClientByToken`, `TestAuthStoreErrorIs503`, `TestSignStoresCredentialName`, `TestPollOwnRequestsOnly`,
  `TestPollChecksAgainAfterWait` (revoked, rotated), `TestAuditOwnRequestsOnly`, `TestSameUIDTwoClients`,
  `TestLimitsPerClient` (one client at its limit, the other still served), `TestPendingCapPerClient`.
### 4.2 Programs that embed `hosted`, and the policy plane
- `Config.MachineClients` is new. **Nil means exactly today's behaviour,** so an embedding program changes nothing, and
  `Config.APIKey` and `Config.MachineClientID` keep their meaning. The shipped program sets it to its database.
- Only the configured client may use `/v2/policy`; others get 404. The policy authority fixes its requester for good
  (`main.go:694-724`), and no shipped client sends policy requests. So the plane's self-approval rule needs no change:
  its voter list leaves out the requester's name (`sqlitestore/policy_begin.go:368,419-421`), and with `--ui` that
  client's owner is the operator of the same name.
- Tests: `TestNilMachineClientsUnchanged` and every `hosted` test that sets the two values by hand,
  `TestPolicyConfiguredClientOnly`, `TestPolicyVotersExcludeOwner`.

## 5. The owner and self-approval
- **An approval doesn't count when the voter is the client's owner.** Today's rule stays beside it: no vote of an
  operator who has the client's own name counts. `--allow-self-approve` lifts both, as today.
- **An owner's deny does count.** Dropping it would make the rule looser than today: with two operators, a deny by the
  machine's owner and an approval by the other would then approve. So the change only ever takes approvals away.
- **The owner is read at the vote, not written into the record.** The record format stays, and requests that were open
  at the upgrade are covered, v1 rows too, which have no field for it. Reading late is safe because an owner never
  changes: it is given with the client, or set once by the import. A wrong owner means: revoke, and add a new client.
- v2: both transactions of a vote read it (`hosted/human_handlers.go:1359,1426`), pass it in `VoteFlags`, and the count
  skips it (`approvalplan/decide.go:58-78`). v1: `SubmitVote` reads it just before it decides
  (`hosted/approval_engine.go:200-212`), and the count skips it (`hosted/approval.go:111-122,151-157`). A store that
  knows no owners gives none. An owner's approval is still recorded and shown, as a self-vote is today.
- Tests: `TestOwnerApprovalDoesNotCount` and `TestOwnerDenyCounts` (v1 and v2), `TestOwnerSecondMachine`,
  `TestOwnerAppliesToOpenRequest`, `TestLocalVotesUnchanged`, `TestOwnerNeverLoosens` (random votes: whatever is
  approved with an owner is approved without one).

## 6. Commands on the signer's machine
Beside `--clear-totp-lock` (`main.go:131,249-257`), run as the service account, safe while the service runs:
- `--add-client NAME --client-owner OPERATOR` and `--rotate-client NAME` print the new token, alone on one line.
- `--list-clients` prints name, owner, token date, open requests, and who revoked it and when.
- **The token appears once.** The table holds only the hash. It is never logged and never an argument. Everything else
  goes to stderr, so the output can go through SSH straight into the machine's key file. Lost it: rotate again.
- `--client-owner` is required. `-` means nobody, and prints what that costs; no operator can be called `-`
  (`main.go:759`). NAME follows the same pattern as operator names.
- Refused: root, a database older than migration 12 or newer than the program (as `sqlitestore/operators.go:473-487`), a
  used name, an unknown operator, a revoked client, and other maintenance flags beside it (`main.go:193-217`).
- **Rotation has no overlap.** The old token stops at once. An overlap needs a second hash, an end time and a rule for
  two rotations, to save the minute until the new file is in place. Open requests survive that minute: they belong to
  the name. For a stolen machine use revoke, which also ends its requests.
- No HTTP route adds or rotates. Whoever can run these can already read the signing key. If the signer's machine is
  itself under SSHGate, the commands need a tap; still run them by hand, as an agent would see the token.
- Tests: `TestClientCommands`, `TestClientCommandRefusals`, `TestTokenOnlyOnStdout` (in no log, audit row or database
  file), `TestRotateKeepsOpenRequests`, `TestAddRotateHaveNoHTTPCaller`.

## 7. Revoking
### 7.1 The page
- `clients.html`, linked in the menu. `GET /ui/clients` is for operators and admins, as the other lists
  (`hosted/human_handlers.go:1920-1932`): name, owner, dates, open requests, who revoked. A client from the key file
  also says: `If other machines still use the first key, give each its own, then rotate this one.`
- `POST /ui/clients/{id}/revoke` uses the checks of today's revoke: session and Origin (`:243`), the role read in the
  transaction (`:1967-1980`), step-up with the five-minute grace (`hosted/human_cancel.go:114-147`), and a first check
  so that a revoke that would do nothing spends no code. 404 unknown, 409 `already_revoked`.
- The confirm text: `Revoke bob-laptop? It is locked out at once and its 3 open requests end. This can't be undone.`
- The page can't add, rotate or un-revoke. A machine's token opens no `/ui` route: they need a session cookie.
- Tests: `TestUIClientsRoles`, `TestUIClientRevoke` (role, Origin, step-up, grace, twice), `TestPlaneSeparation`.
### 7.2 What ends, and when
1. **At once.** Submit and claim check inside their transactions (`hosted/approvals_v2_engine.go:313,625`), the v1
   insert in its one statement (`sqlitestore/sqlite.go:325-340`), the poll after its wait. The answer is 401, also for a
   request that passed `withAuth` a moment before. A claim that had just signed drops the signatures.
2. **Within a second or two.** The worker that runs each second (`hosted/approvals_v2_worker.go:142-161`) ends what is
   open, in the name of the person who revoked. v2 pending: `AdminCancel` (`approvalplan/apply.go:650-663`). v2 approved
   and unused, or with signatures held, and live grants: `Revoke` (`:665-707`). v1 pending: `CancelLegacy`
   (`sqlitestore/legacy.go:32-43`). v1 approved needs nothing: only the poll hands it out, and the poll is closed.
- The worker looks at the state, not at an event, so a restart in between loses nothing. Machines can't ask the hosted
  signer for grants today (`hosted/approvals_v2_handlers.go:157-160`); the rule covers them anyway.
- **Not undone:** signatures already handed out work until they end, at most 330 seconds
  (`src/sigwire/payload.go:20-25`). A job already running goes on, and its report is refused.
- Tests: `TestRevokedInsideSubmit`, `TestRevokedInsideClaim` (also between signing and commit), `TestSweepLeavesOthers`,
  `TestRevokedInsideV1Insert`, `TestSweepEndsRevokedClient` (each kind), `TestSweepAfterRestart`.

## 8. What people see
| Place | Today | After |
|---|---|---|
| v2 card, page, audit log | the credential's name (`src/approvalreview/snapshot.go:194-200`) | the machine's own name |
| v1 pages | the stored client (`hosted/human_handlers.go:862`) | the credential's name |
| live approvals | no client (`approvalplan/live.go:40-53`) | client |
| audit page, v2 rows | only `sub_principal` (`hosted/human_handlers.go:2238-2247`) | client too |
| audit log, v1 submit | no client (`hosted/handlers.go:211-222`) | `client_id` |
| audit log, clients | nothing | imported, added, rotated, owner set, revoked; the owner; who revoked, or `command` |
- No page or card shows a name the machine claims for itself. The metrics line stays totals only. The outside AI
  reviewer gets no requester today (`pkg/signerkit/assist/input.go:38-50`), and no machine name after this step.
- The client rows go through the outbox of v1 expiry (`hosted/approvals_v2_legacy.go:44-132`), key prefix
  `machine-client:`, in the transaction of the change. So the row of a command survives a stopped service.
- **On the machine:** a 401 on v2 looks like a restarting signer today (`approvalwire/hosted.go:356-363`,
  `pkg/signerkit/daemon_approvals.go:690-701`). Rotation makes 401 normal, so the local program logs, once a minute at
  most: `the hosted signer refused this machine's key (401): rotated or revoked. Put the new key in <file>, restart.`
- Tests: `TestCardNamesCredential`, `TestLiveAndAuditNameClient`, `TestClientAuditRows` (also with the service stopped),
  `TestAssistInputHasNoClient`, `TestRefusedKeyLogLine`.

## 9. Upgrade, more machines, downgrade
A machine still reads its token from `api_key_file` once, at start, mode 0600
(`src/signer/cmd/sshgate-signer-telegram/main.go:690,909`). A new token means new file content and a restart.
| Owner has | Commands on the signer | On the machines |
|---|---|---|
| one machine | 0 beyond the upgrade itself | nothing |
| three with one shared key, left as they are | 0 | nothing; they stay one client |
| the same three, separated | 3: add the second, add the third, **then** rotate the first | 3 key files, 3 restarts |
| a new machine later | 1: add | its key file |
- Rotate the first client last: until then the others still work, and after it the shared key is dead everywhere.
- Move a machine when it has nothing open: its open requests stay with the first client, out of its reach.
- **Stop every old process first,** as `deploy.sh:184-190` does. One still running would go on accepting the shared key.
- **Downgrade:** an older program refuses this database (`sqlitestore/migrations.go:441-443`). Stop the service, put
  back the copy made before the upgrade, start the old program. The other clients are gone, and the key in the file
  works again for everyone who has it: put a new one there first if the first client was rotated or revoked.
- **Any restored copy brings back revoked clients and old tokens.** List the clients and revoke or rotate again.
- Tests: `TestUpgradeOneMachine`, `TestSplitThreeMachines` (the steps above against a real server, with open requests).

## 10. SQL
Migration 12, `machine_clients`. Tried on SQLite 3.54.1 (not yet with the Go driver): it runs twice, the constraints
refused each bad row tried, and the queries below gave the right rows from an index each.
```sql
CREATE TABLE IF NOT EXISTS machine_clients (
  id TEXT PRIMARY KEY CHECK (id <> ''),
  token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64 AND token_sha256 NOT GLOB '*[^0-9a-f]*'),
  key_file_sha256 TEXT, -- the configured key last taken; NULL for a client added by command
  owner TEXT REFERENCES users(id),
  created_at INTEGER NOT NULL, token_at INTEGER NOT NULL,
  revoked_at INTEGER, revoked_by TEXT REFERENCES users(id),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)));
CREATE INDEX IF NOT EXISTS idx_requests_client ON requests(client_id, created_at); -- for /v1/audit
SELECT id FROM machine_clients WHERE token_sha256 = ? AND revoked_at IS NULL; -- at every request
SELECT a.client_id, a.sub_principal, a.request_id, c.revoked_by -- the worker: v2, pending
  FROM approvals_v2 a INDEXED BY idx_approvals_v2_pending CROSS JOIN machine_clients c ON c.id = a.client_id
 WHERE a.decision_status IS NULL AND c.revoked_at IS NOT NULL LIMIT 256;
```
The approved half uses `idx_approvals_v2_live` and `decision_status='approved' AND class='live'`. Submit, claim and the
v1 insert ask whether a **revoked** row exists. A name without a row passes, as embedding programs have none.

## 11. Go signatures
```go
// store/store.go; ClientOwners is optional, as LegacyResolver is
var ErrClientRevoked = errors.New("store: machine client revoked")
type ClientOwners interface { ClientOwner(ctx context.Context, clientID string) (string, error) }
// sqlitestore/machine_clients.go (new); *DB also implements ClientOwners. sum is the token's hash in lower-case hex
type MachineClient struct { ID, Owner, RevokedBy string; CreatedAt, TokenAt time.Time; RevokedAt *time.Time
	FromKeyFile bool; Open int }
type MachineClientImport struct { Added, KeyReplaced, OwnerSet, Revoked bool; Owner string }
type RevokedOpen struct { V2 V2Key; LegacyID, By string } // one of V2 and LegacyID is set
func NewMachineToken() (token, sum string, err error) // 32 random bytes, base64url, 43 characters
func (s *DB) ImportMachineClient(ctx context.Context, id, sum string, now time.Time) (MachineClientImport, error)
func (s *DB) AddMachineClient(ctx context.Context, id, sum, owner string, now time.Time) error
func (s *DB) RotateMachineClient(ctx context.Context, id, sum string, now time.Time) error
func (s *DB) RevokeMachineClient(ctx context.Context, id, by string, now time.Time, check func(*sql.Tx) error) error
func (s *DB) MachineClientByToken(ctx context.Context, sum string) (string, error)
func (s *DB) MachineClientStateTx(ctx context.Context, tx *sql.Tx, id string) (owner string, revoked bool, err error)
func (s *DB) ListMachineClients(ctx context.Context) ([]MachineClient, error)
func (s *DB) OpenOfRevokedClients(ctx context.Context, limit int) ([]RevokedOpen, error)
func (s *DB) RecentAuditByClient(ctx context.Context, client string, limit int) ([]*store.Request, error)
// new fields: ap.VoteFlags, ap.Policy, hosted.ApprovalPolicy; hosted.Config; signerkit.AuditCall; ap.Live (hosted only)
Owner string; MachineClients *sqlitestore.DB; ClientID string; Requester string // json client_id, requester; omitempty
func (l *clientRateLimiter) allow(client string, max int) bool // hosted, as the next two
func (e *ApprovalV2Engine) endRecord(ctx context.Context, key sqlitestore.V2Key, by string) error
func (e *ApprovalV2Engine) endRevokedClients(ctx context.Context) error
var ErrCredentialRefused = errors.New("approvalwire: hosted signer refused the credential") // wrapped with ErrTransport
```

## 12. Files, conflicts, questions
**Files.** New: `sqlitestore/{migration12,machine_clients}.go`, `hosted/{machine_clients,human_clients}.go`, and
`clients.{html,js}` in `hosted/refapp/assets/`. Changed: `sqlitestore/{migrations,sqlite}.go`, `store/store.go`,
`approvalplan/{decide,live}.go`, `approvalwire/{wire,hosted}.go`, `pkg/signerkit/audit_sink.go`,
`hosted/{config,server,handlers,approval,approval_engine,policy_runtime,human_handlers}.go`,
`hosted/approvals_v2_{engine,handlers,worker,legacy}.go`, `pending.js`, `audit.js` and the page menus, `main.go`,
`deploy.sh` (closing text), `README.md`, `docs/THREAT-MODEL.md`, the local signer's `main.go` (log line), and tests.
**Conflicts.**
- The plan's section 9 wants this step's edits to `approvalplan/` and `approvalwire/` first, in one commit: that is M1.
  The plan also names `apply.go`, which this step doesn't change.
- Three tests insert version 12 as "a future version" (`sqlitestore/policy_migration_test.go:171`,
  `sqlitestore/totp_lockout_test.go:684`, `clear_totp_lock_test.go:213`). They must insert `max(version)+1`.
- The server list ends records too. Its step L4 should use `endRecord`.
- `hosted/approvals_v2_handlers_test.go:198-203` calls the limiters without a client name.
- `README.md:216-221,255`: one shared key, matching `client_id`. Changing only `--machine-client-id` works until now.

**Questions for the owner.** None blocks the build.
1. Today an operator with the client's own name can't deny its requests: the deny is recorded and ignored
   (`approvalplan/decide.go:67`). That is the owner of the first machine. Recommended: let that deny count too, as a
   small change of its own, as it can only stop something. Until then they can revoke the machine.
2. Any operator or admin can revoke any machine, not only their own. Recommended: yes, as the person whose laptop is
   gone may be unable to sign in, and the log says who did it. The cost: one hostile operator can lock all machines out.

## 13. Build steps
1. **M1. Shared types.** `approvalplan/{decide,live}.go` with the owner rule of v2, `approvalwire/`. Its tests of 5.
2. **M2. Store.** Migration 12, `machine_clients.go`, the v1 insert, `max(version)+1` in three tests. Tests of 2.
3. **M3. Machine plane.** Import, token check, own requests only, limits, revocation checks, sweep, owner in the votes,
   audit rows, policy plane. Tests of 3, 4, 5, 7.2, audit rows of 8. It is the trust boundary: two fresh reviews.
4. **M4. Program.** The field, start-up lines, three commands, `deploy.sh`, `README.md`. Tests of 6.
5. **M5. Page and names.** `/ui/clients`, revoke, live and audit names. Tests of 7.1, and the rest of 8.
6. **M6. The machine's log line, the threat model, the tests of 9,** and one deliberate fault per rule: skip the check
   in submit, in claim, after the poll's wait; let the owner's approval count; let a second name import the key.
