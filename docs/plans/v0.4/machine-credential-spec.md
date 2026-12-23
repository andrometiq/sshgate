# v0.4 slice 3, machine credential spec: one key per machine on the hosted signer

Status: M1 to M6 built; code read at `d9d7143`. Section 7 of `server-list-plan.md` in detail. It
lands first and takes **migration 12**, the server list 13. The local signer's rules stay. Short paths: `hosted/`,
`sqlitestore/`, `policystore/`, `store/` are in `pkg/signerkit/`, `approvalplan/` and `approvalwire/` in `src/`;
`main.go` is in `src/signer-server/cmd/sshgate-signer-server/`; `deploy.sh` and `README.md` are that program's.

## 1. What is wrong today, and what changes
All machines send one key, and the signer calls every caller by one configured name (`hosted/server.go:349-366`). So:
- a stolen laptop can only be shut out by changing the key on every machine, and one busy machine uses up all limits;
- the self-approval rule knows only that name (`approvalplan/decide.go:67`), so others can approve their own requests;
- `/v1/poll` gives anyone's signatures (`hosted/handlers.go:290,315-320`), `/v1/audit` everybody's commands.
After this step a **client** is one machine: a name, the hash of its key (the **token**) and an **owner**, an operator.

## 2. The tables
- **`machine_clients`** has one row per client (SQL in section 10). The name is part of every record's key
  (`approvalplan/ids.go:137-139`), so a client keeps its open requests when its token changes.
- **Rows are never deleted and a name is never used again,** compared without case: a new machine would inherit the old
  records. **Revoked is final:** every update carries `revoked_at IS NULL`. A machine that comes back is a new client.
- **`machine_client_keys`** remembers every hash that was ever a token or a file key. Otherwise a retired shared key
  still in the key file could come back to life under a new name, for everyone who ever held it.
- **Plain SHA-256 is enough** for 32 random bytes. A typed key can be guessed from a copy of the database, so start-up
  warns when the file key isn't 32 bytes in base64: the 44 characters of `deploy.sh:157`, or a token's 43. The text is
  the store's `TypedKeyWarning`.
- Tests: `TestMigration12` (fresh, from 11, run twice), `TestMachineClientConstraints`, `TestTypedKeyWarning`.

## 3. The configured key becomes the first client
SQL can't know the key, so `hosted.New` does the import at each start, in one transaction. NAME is
`--machine-client-id`, KEY is the content of the key file. The first line that fits counts.
| What it finds | What it does |
|---|---|
| another client from the key file isn't revoked | **refuses to start**, text 1 |
| NAME is a client added by command, or differs from a client's name only in case | **refuses to start** |
| row NAME is revoked | leaves it revoked, stores nothing, says so in the log, and starts |
| KEY is the last key it took from the file for NAME | nothing, so a token made by `--rotate-client` stays |
| KEY is NAME's current token | notes KEY as the last file key, nothing else |
| KEY was used before, by any client | **refuses to start**, text 2 |
| no row NAME | adds it with the hash of KEY; the owner is the operator called NAME, or none |
| row NAME, and KEY is new | KEY becomes the token: "replace the file, restart" works as today |
- Text 1: `the key file was already taken as client "alice". Keep --machine-client-id alice, or revoke it on the clients
  page and start with a new name and a new key. With the policy plane, keep the name and use --add-client.` Text 2: `the
  key in the key file was used before, by client "alice". Put a new one there: openssl rand -base64 32.`
- No owner happens only without `--ui`, where nobody can vote: with it, NAME must be an operator (`main.go:1006-1021`).
  **Where an owner is shown,** it is the stored one, else the operator with the client's name, else `no owner`.
- Each start logs `machine clients: alice (owner alice, from the key file), ...`, the first 32 that aren't revoked and
  how many more. `hosted.New` writes this line, the text for a revoked NAME, the notice below (`FirstKeyNotice`) and
  the warning of section 2. While a token is the key in the key file, start-up, the page and `--list-clients` add:
  `alice uses the key in the key file. Other machines that have that key count as this client, and other people can
  approve their own requests. If any do, give each its own key, then rotate this one.`
- The program's start-up only warns if a client's owner leaves too few voters (`sqlitestore/operators.go:89-107`,
  minus the owner).
- Tests: `TestImport` (each line of the table and both texts; rotate, revoke, new name, same file; a rotation after line
  5), `TestFirstKeyNotice`, `TestUpgradeKeepsOpenRecords` (pending, approved and claimed, v1 and v2, from version 11).

## 4. Who is asking
### 4.1 Every request
- `withAuth` hashes the bearer token and looks up a client that isn't revoked. Its name **and the hash** go into the
  request context, where the configured name goes today (`hosted/server.go:364`). No cache, so a revocation counts at
  once. No client: 401, as today. A database error: 503, because a 401 tells people to change the key.
- **`/v1/sign`** stores the credential's name (`hosted/handlers.go:234`). The body's stays required but is ignored.
- **`/v1/poll`** reads the row first and answers another client's request with the 404 of an unknown id, **at once**; a
  delay would show that the id exists. Only then it waits, up to 30 seconds, and looks the token up again before
  signatures go out. **`/v2/approvals/wait`** also looks it up again after its wait.
- **`/v1/audit`** gives the caller's own last 100 rows, 600 calls a minute. `sub_principal` stays inside one client.
- **Rates:** today's numbers for each client, picked after the token check. The caps on open requests stay.
- Tests: `TestClientByToken` (and 503), `TestSignStoresCredentialName`, `TestPollOwnRequestsOnly` (at once),
  `TestWaitsCheckAgain`, `TestAuditOwnRequestsOnly`, `TestSameUIDTwoClients`, `TestLimitsPerClient`.
### 4.2 Programs that embed `hosted`, and the policy plane
- `Config.MachineClients` is new; the shipped program sets it to its database. **Nil means today's behaviour,** except
  that every deny counts and the page shows its hint (section 5) to the operator with the client's name. The two routes
  of 7.1 then answer 404. `APIKey` and `MachineClientID` keep their meaning.
- **It must be the database behind the rest,** as the checks inside the transactions look there. `hosted.New` refuses
  one that isn't the same `*DB` as `Store` (so also a wrapped store), `StartApprovals` one that isn't its `database`,
  `AttachApprovals` an engine that doesn't have the same one, and `AttachHuman` panics when the server has machine
  clients and the engine has none or another database: each with `ErrMachineClientsStore`.
- Only the configured client may use `/v2/policy`; others: 404. `POST /v2/policy/base-manifests` checks the caller again
  after the body is read and before anything is admitted, answering with the plain 401 if its key was rotated or the
  client revoked meanwhile. The authority fixes its requester for good
  (`main.go:694-724`), and its voter list leaves out that name (`sqlitestore/policy_begin.go:419`), the owner's.
- **Revoking that client ends `/v2/policy` here for good.** `PrepareVote` refuses votes on its open requests, in its
  transaction (`sqlitestore/policy_lifecycle.go:101`): 409 `requester_revoked` (`hosted/policy_human_handlers.go:338`).
- Tests: `TestNilMachineClientsUnchanged`, `TestMachineClientsMustBeStore` (each refusal),
  `TestPolicyConfiguredClientOnly`, `TestPolicyVotersExcludeOwner`, `TestPolicyVoteRefusedAfterRevoke`.
### 4.3 Each client's share of the rows
All share 4096 requests with details and 200,000 rows, so one stolen token could push out the others' details.
- **A client's share is each ceiling divided by the number of clients that aren't revoked,** rounded down, at least 1. A
  revoked client, or a name without a row, has no share. With one client everything is as today.
- **Submit** counts the client's own rows in `admit` (`hosted/approvals_v2_engine.go:363-369`). Under both shares it is
  always admitted, whatever the total; otherwise `queue_full`. So after an `--add-client` the total can pass a ceiling.
- **Making room** (`hosted/approvals_v2_worker.go:218-257`) sheds details, oldest first, never those of a client under
  its share. A client at its share sheds its own until it is under. One under its share sheds only while the total is
  at the ceiling, from clients at or over theirs. `reclaim` (`:185-202`) judges the row's client again in its
  transaction, and the total too, unless the row is the caller's own. A caller who is shut out by then sheds nothing.
- **No rows are deleted for a share.** Today's deletion under pressure, only with `--approval-max-age` above 0, picks
  rows by the same rule. The hourly warning (`:118-129`) names each client that has reached its share of all rows.
  `--add-client` also warns on stderr when adding a machine leaves any live client at its share of `--approval-max-rows`
  (`no share left`) or over its share of `--approval-max-full-rows`.
- Tests: `TestRowShare` (one at both ceilings, the other unharmed; after a revoke; alone), `TestShedRechecksShare`.

## 5. The owner and self-approval
- **No approval counts from the client's owner or the operator with its name.** `--allow-self-approve` lifts it.
- **Every deny counts,** also from these two. Today a deny by the operator with the client's name is ignored, so the
  owner would be the only one who can't stop it. One given before the upgrade counts at the next vote.
- **The owner is read at the vote, not written into the record,** so requests open at the upgrade are covered, v1 rows
  too. It never changes: it is given with the client. A wrong owner means: revoke, and add a new client.
- **It is read from `MachineClients` on both planes,** never through the store interface, where a missing method would
  switch the rule off silently. A failed read refuses the vote. A name without a row has no owner.
- v2: `setOwner` fills `VoteFlags` in each transaction (`hosted/human_handlers.go:1359,1426`, `ApprovalV2Engine.Vote`,
  `hosted/approvals_v2_engine.go:512-531`). `tally` skips approvals only (`decide.go:58-78`), and `firstDeny` (was
  `firstEligibleDeny`) returns the first deny of all (`approvalplan/apply.go:580-587`): otherwise that vote fails with an
  empty `decided_by`.
- **`VoteRoom` keeps two places free, not one, when the owner isn't the client's name:** turning self-approval off can
  then take away two approvals that counted, and the record must still hold the whole quorum.
- v1: `SubmitVote` reads it before `PrepareVote` (`hosted/approval_engine.go:145`), so a failed read records nothing.
  `Decide` skips approvals only (`hosted/approval.go:111-122`); `ApprovingOperators` also skips the owner (`:151-157`).
- **The page says it,** or they would spend their one vote. Both detail answers carry `viewer_approval_ignored` for
  these two, unless self-approval is allowed. `request.js` then disables Approve and says: `This is your own machine.
  Another operator must approve; you can deny.` While a row is pending, `buildTally` (`hosted/human_handlers.go:885-908`)
  counts approvals with `ApprovingOperators`, so "1 of 2" leaves such a vote out, in the list and on the page; the
  voters still show it. For a decided row it counts the votes as they counted at the decision (the names in
  `approved_by` on an approved row, else all approve votes), not by today's self-approval setting. When the owner can't
  be read for a pending request, the detail answers are 500 and the list shows no count.
- Tests: `TestVoteRoomWithOwner`, `TestOwnerApprovalDoesNotCount` and `TestOwnerDenyCounts` (v1 and v2, owner and same
  name, `decided_by`, a second machine, an old request), `TestOwnerReadFailureRefusesVote` (v1, v2, `Vote`),
  `TestOwnerNeverLoosens` (random votes), `TestLocalVotesUnchanged`, `TestOwnVoteHint` (v1, v2, both counts),
  `approvals.test.js`.

## 6. Commands on the signer's machine
Beside `--clear-totp-lock` (`main.go:131,249-257`), run as the service account, safe while the service runs:
- `--add-client NAME --client-owner OPERATOR` and `--rotate-client NAME` print the new token, alone on one line.
  `--list-clients` prints name, owner, token date, open requests, who revoked it and when, and the notice of section 3,
  on stdout. A name that doesn't fit the pattern is quoted there, and left out of the lines below (`NAME`).
- **The token appears once:** never logged, never an argument. Everything else goes to stderr. Lost it: rotate again.
- **Bringing it to the machine.** A redirect onto the key file empties it before the command runs. `README.md` and
  stderr give these lines for the machine, without `ssh -t`, which mixes both outputs:
  ```sh
  umask 077
  ssh SIGNER sudo -u sshgate-signer-server /usr/local/bin/sshgate-signer-server --db DB --rotate-client NAME > new.key
  test -s new.key && sudo install -m 0600 -o sshgatesigner -g sshgatesigner new.key KEYFILE.new &&
    sudo mv KEYFILE.new KEYFILE && rm new.key && sudo systemctl restart sshgate-signer-telegram
  ```
- `--client-owner` is required and must be an operator. A shared machine gets the person responsible for it.
- **NAME** follows the pattern of operator names (`main.go:759`). It is refused when it equals, without case, the id of
  an operator or admin, or any client's name, revoked ones too: that person's approval would be dropped. `CreateUser`
  likewise refuses a client's name, in its one statement, except the exact name of the client from the key file.
- Also refused: root, a database older than migration 12 or newer than the program (`sqlitestore/operators.go:473-487`),
  an unknown owner, a revoked client, other maintenance flags beside it.
- **Rotation has no overlap:** the old token stops at once. Open requests survive the minute until the new file is in
  place, as they belong to the name. For a stolen machine use revoke, which also ends its requests.
- No HTTP route adds or rotates. Run these by hand, not through SSHGate: an agent would see the token.
- Tests: `TestClientCommands`, `TestClientCommandRefusals` (each name rule, any case),
  `TestCreateUserRefusesClientName`, `TestTokenOnlyOnStdout`, `TestSafeLinesOnStderr`, `TestAddRotateHaveNoHTTPCaller`.

## 7. Revoking
### 7.1 The page
- `clients.html`, linked in the menu. `GET /ui/clients` is for operators and admins, as the other lists
  (`hosted/human_handlers.go:1920-1932`): name, owner, dates, open requests, who revoked, and the notice of section 3.
- `POST /ui/clients/{id}/revoke`: **any operator or admin may revoke any machine,** as its owner may be locked out.
  Session, Origin, rate by `withSessionAuthLimit`; the role read in the transaction (`:1967`). Else 404, 409
  `already_revoked`.
- **It always needs a fresh code or passkey** (`requireFactorStepUp`, `:332-362`), also without `--require-step-up`. A
  cancel's five-minute grace doesn't cover it: a stolen session could lock out every machine. Role and state come first,
  so a refusal by them spends no code, and are checked again in the transaction. A busy database answers 503, and the
  text says whether the code is spent, as for votes.
- The confirm text: `Revoke bob-laptop? It is locked out at once and its 3 open requests end. This can't be undone.` For
  the configured client, with the policy plane mounted: `Policy requests end for good: only this client can make them.`
- The page can't add, rotate or un-revoke. A machine's token opens no `/ui` route: they need a session cookie.
- Tests: `TestUIClientRevoke` (roles, Origin, no code, twice), `TestClientRevokeIgnoresGrace`, `TestPlaneSeparation`.
### 7.2 What ends, and when
1. **At once, and also after a rotation.** Submit, claim and report check first in their transactions
   (`hosted/approvals_v2_engine.go:313,536,625`), before a repeated answer, that the row still has the request's hash
   and isn't revoked. The v1 insert does so in its one statement (`sqlitestore/sqlite.go:325-340`). A claim that has
   just signed drops the signatures. The answer is the 401 of `withAuth`: both handlers test for `ErrClientRevoked`
   first (`hosted/approvals_v2_handlers.go:41-46`), and `Insert` before it reports a full queue (`sqlite.go:355-363`).
2. **Within a second or two.** The worker that runs each second (`hosted/approvals_v2_worker.go:142-161`) ends what is
   open, in the revoker's name. v2 pending: `AdminCancel` (`approvalplan/apply.go:650-663`). v2 approved and unused, or
   with signatures held, and live grants: `Revoke` (`:665-707`). v1 pending: `CancelLegacy`
   (`sqlitestore/legacy.go:32-43`). v1 approved: nothing, the poll is closed.
- **Not undone:** signatures already handed out work until they end, at most 330 seconds. A running job goes on.
- Tests: `TestCallerCheckedInside` (submit, repeated submit, claim, between signing and commit, report, v1 insert; each
  revoked and rotated, each a plain 401), `TestSweepEndsRevokedClient` (each kind, after a restart, others untouched).

## 8. What people see
- Cards, pages and logs show the stored client, now the machine. New: live approvals (`approvalplan/live.go:40`), v2
  rows on the audit page (`hosted/human_handlers.go:2238`), v1 submits in the audit log (`handlers.go:211`).
- No page or card shows a name the machine claims for itself. The outside AI reviewer still gets no name.
- **Client events** go through the outbox of v1 expiry (`hosted/approvals_v2_legacy.go:44-132`), in the transaction of
  the change. EVENT is `imported`, `added`, `key-replaced`, `rotated` or `revoked`. The key is
  `machine-client:EVENT:<sha256 of the name, hex>:<16 random hex>`; `request_id` is empty. The evidence is
  `{"event","client","owner","by"}`, `by` being `key file`, `command` or the person.
- The flusher gets a branch for this prefix: lifecycle `client-EVENT`, `MachineClient` filled, `LegacyExpiry` nil,
  `by` in `Operator` for a revoke, else in `Reason`. It deletes by the key it scanned (`:119`). Evidence that doesn't
  fit its key is sent all the same, with `evidence_malformed` as `Reason`.
- **On the machine** a 401 on v2 looks like a restarting signer (`approvalwire/hosted.go:356-363`). So the local program
  logs, once a minute at most: `the hosted signer refused this machine's key (401): put the new one in <file>, restart.`
- Tests: `TestClientNameShown` (each place, and not in the reviewer's input), `TestClientAuditRows` (each event, two
  rotations in one second, service stopped, never `legacy-expired`), `TestRefusedKeyLogLine`.

## 9. Upgrade, more machines, downgrade
- A machine still reads its token from `api_key_file` once, at start
  (`src/signer/cmd/sshgate-signer-telegram/main.go:690`). One machine needs no further command. Three on one shared key
  go on as one client, **so the others can approve their own requests**, until separated: add the second and the third,
  **then** rotate the first; 3 commands, 3 key files, 3 restarts. Open requests stay with the first client.
- **Stop every old process first,** as `deploy.sh:184-190` does. One still running would go on accepting the shared key.
- **Downgrade:** an older program refuses this database (`sqlitestore/migrations.go:441-443`). Stop the service, put
  back the copy from before the upgrade, start the old program. It knows only the file's key: if that was rotated out,
  put in a new one first.
- **Any restored copy brings back revoked clients and old tokens.** List the clients and revoke or rotate again.
- **A copy of the database is worth an operator's sign-in:** it holds the TOTP secrets and session ids as they are
  (`sqlitestore/migrations.go:108-124`). `README.md` and `docs/THREAT-MODEL.md` say: keep copies like the signing key;
  after a leak, end all sessions and replace every account's TOTP factor. Encrypting them is a later step.
- Tests: `TestUpgradeOneMachine`, `TestSplitThreeMachines` (the steps above against a real server, with open requests).

## 10. SQL
Migration 12, `machine_clients`. Tried with `sqlite3` and the Go driver: it runs twice, and bad rows are refused.
```sql
CREATE TABLE IF NOT EXISTS machine_client_keys (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'), client TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS machine_clients (
  id TEXT PRIMARY KEY CHECK (id <> ''),
  token_sha256 TEXT NOT NULL UNIQUE REFERENCES machine_client_keys(sha256),
  key_file_sha256 TEXT REFERENCES machine_client_keys(sha256), -- last taken from the file; NULL: added by command
  owner TEXT REFERENCES users(id), created_at INTEGER NOT NULL, token_at INTEGER NOT NULL,
  revoked_at INTEGER, revoked_by TEXT REFERENCES users(id),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)), CHECK (owner IS NOT NULL OR key_file_sha256 IS NOT NULL));
CREATE UNIQUE INDEX IF NOT EXISTS idx_machine_clients_name ON machine_clients(id COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_requests_client ON requests(client_id, created_at); -- for /v1/audit
SELECT count(*) FROM requests WHERE status='pending' AND +client_id=?; -- both quotas: the + keeps them off that index
SELECT id FROM machine_clients WHERE token_sha256 = ? AND revoked_at IS NULL; -- at every request
SELECT 1 FROM machine_clients WHERE id = ? AND (revoked_at IS NOT NULL OR token_sha256 <> ?); -- a row means 401
-- CreateUser: a row means refused
SELECT 1 FROM machine_clients WHERE id = ?1 COLLATE NOCASE AND NOT (id = ?1 AND key_file_sha256 IS NOT NULL);
SELECT a.client_id, a.sub_principal, a.request_id, c.revoked_by -- the worker: v2, pending
  FROM approvals_v2 a INDEXED BY idx_approvals_v2_pending CROSS JOIN machine_clients c ON c.id = a.client_id
 WHERE a.decision_status IS NULL AND c.revoked_at IS NOT NULL LIMIT 256;
WITH live(n) AS (SELECT max(1, count(*)) FROM machine_clients WHERE revoked_at IS NULL), -- what may be shed
 over(id) AS (SELECT a.client_id FROM approvals_v2 a LEFT JOIN machine_clients c ON c.id = a.client_id
   AND c.revoked_at IS NULL WHERE a.shed = 0 GROUP BY a.client_id
   HAVING c.id IS NULL OR count(*) >= max(1, :ceiling / (SELECT n FROM live)))
SELECT client_id, sub_principal, request_id FROM approvals_v2 WHERE decided_at IS NOT NULL AND shed = 0
  AND client_id IN (SELECT id FROM over) ORDER BY decided_at, client_id, sub_principal, request_id;
```
The worker's approved half uses `idx_approvals_v2_live` and `decision_status='approved' AND class='live'`. `CountV2`
and `ClientUseTx` count rows with details through `idx_approvals_v2_full` (`WHERE shed = 0`) and total rows through
covering indexes (`TestMachineClientQueryPlans`). A key's row
goes in before its client's. The v1 insert has the second query as `NOT EXISTS`: a name without a row passes.
Without the `+`, SQLite counts the open requests over the new index and reads the client's whole v1 history at each
insert and submit (`sqlite.go`, `hosted/approvals_v2_engine.go`; `TestMachineClientQueryPlans`,
`TestOpenRequestsQuotaPlan`).

## 11. Go signatures
Methods of `*DB` are in the new `sqlitestore/machine_clients.go`. They and the engine's take `ctx context.Context`
first, left out here. `sum` is a token's hash in lower-case hex.
```go
var ErrClientRevoked = errors.New("store: machine client revoked or its key replaced") // store/store.go
var ErrRequesterRevoked = errors.New("policy store: requester is revoked") // policystore/model.go
var ErrCredentialRefused = fmt.Errorf("%w: the hosted signer refused the credential", ErrTransport) // approvalwire
type MachineClient struct { ID, Owner, RevokedBy string; CreatedAt, TokenAt time.Time; RevokedAt *time.Time
	FromKeyFile, FirstKey bool; Open int } // Owner is the one to show
type MachineClientImport struct { Added, KeyReplaced, Revoked bool; Owner string }
type RevokedOpen struct { V2 V2Key; LegacyID, By string } // one of V2 and LegacyID is set
type ClientUse struct { Full, All, Clients int64; Live bool } // own rows; clients not revoked; is this one of them
func NewMachineToken() (token, sum string, err error) // 32 random bytes, base64url, 43 characters
func TypedKeyWarning(key string) string // "" for 32 bytes in base64
type MachineClientEvidence struct { Event, Client, Owner, By string } // section 8
const MachineClientEventPrefix = "machine-client:" // and one constant for each event
// methods of *DB
ImportMachineClient(id, sum string, now time.Time) (MachineClientImport, error)
AddMachineClient(id, sum, owner string, now time.Time) error; RotateMachineClient(id, sum string, now time.Time) error
RevokeMachineClient(id, by string, now time.Time, check func(*sql.Tx) error) error
MachineClientByToken(sum string) (string, error); ListMachineClients() ([]MachineClient, error)
CheckMachineTokenTx(tx *sql.Tx, id, sum string) error // ErrClientRevoked
MachineClientOwner(tx *sql.Tx, id string) (string, error) // the stored one; tx may be nil
ClientUseTx(tx *sql.Tx, id string) (ClientUse, error)
OpenOfRevokedClients(limit int) ([]RevokedOpen, error) // limit for each of v2 pending, v2 approved, v1 pending
OverShareV2(ceiling int64, full bool) ([]V2Key, error) // full: details; else all rows, for deletion
ClientsAtRowShare(maxRows int64) ([]string, error); ClientsOverFullShare(maxFullRows int64) ([]string, error)
RecentAuditByClient(client string, limit int) ([]*store.Request, error)
type MachineClientAudit struct { EventKey, ID, Owner string } // signerkit; json event_key, id, owner
type machineCaller struct { Client, TokenSHA256 string } // hosted, as the rest; the value in the request context
func (l *clientRateLimiter) allow(client string, max int) bool
// methods of *ApprovalV2Engine; checkCaller: no caller in ctx is ErrClientRevoked, nil MachineClients is nil
checkCaller(tx *sql.Tx) error; setOwner(tx *sql.Tx, client string, flags *ap.VoteFlags) error
endRecord(key sqlitestore.V2Key, by string) error; endRevokedClients() error
```
**Errors:** an unknown client is `store.ErrNotFound`, also from `MachineClientByToken`; one that is already revoked is
`ErrClientRevoked`; a name or key that was used, and `CreateUser` with a client's name, is `store.ErrDuplicate`. `check`
runs before the client is looked up. Add, rotate and list refuse an older or newer database themselves.

New fields: `Owner string` in `ap.VoteFlags`, `ap.Policy` and `hosted.ApprovalPolicy`; `MachineClients *sqlitestore.DB`
in `hosted.Config`, `ApprovalEngine` and `ApprovalV2Config`, passed on by `New` and `StartApprovals`; `ClientTokenSHA256
string` in `store.Request`, for `Insert`, never stored; `Requester` in `ap.Live` (`requester`, hosted only); `ClientID`
and `MachineClient *MachineClientAudit` in `signerkit.AuditCall` (`client_id`, `machine_client`), all with `omitempty`.

## 12. Files and conflicts
**New:** `sqlitestore/{migration12,machine_clients}.go`, `hosted/{machine_clients,human_clients}.go`,
`client_commands.go` beside `main.go` (section 6 and the start-up warning), and `clients.{html,js}` in
`hosted/refapp/assets/`. **Changed:** `sqlitestore/{migrations,sqlite,operators,policy_lifecycle}.go`, `store/store.go`,
`policystore/model.go`, `approvalplan/{decide,apply,live}.go`, `approvalwire/{wire,hosted}.go`,
`pkg/signerkit/audit_sink.go`,
`hosted/{config,server,handlers,approval,approval_engine,policy_runtime,policy_human_handlers,human_handlers}.go`,
`hosted/approvals_v2_{engine,handlers,worker,legacy}.go`, `{request,pending,audit}.js`, the page menus, `main.go`,
`deploy.sh` (closing text), `README.md`, `docs/THREAT-MODEL.md`, the local signer's `main.go` (log line).
- The plan's section 9 wants this step's edits to `approvalplan/` and `approvalwire/` first, in one commit: that is M1.
  In `apply.go` only `firstEligibleDeny` changes. M1's code stays inside those two packages, so v1's rule
  in `hosted/approval.go` comes with M3, and until then v1 still ignores the requester's deny. The server list's step L4
  uses `endRecord`.
- **Frozen tests that pin the ignored deny,** changed by name. In M1: `TestEffectivePolicy`
  (`approvalplan/decide_test.go:103-111`) and `TestApprovalV2EffectiveVotePolicy`
  (`hosted/approvals_v2_mutations_test.go:117-127`; its Clock check then needs a record of its own). In M3:
  `TestDecide_Matrix`, row "requester deny ignored under veto" (`hosted/approval_test.go:126-132`).
- **Tests that know the last migration,** changed in M2: three insert version 12 as "a future version" and must insert
  `max(version)+1` (`sqlitestore/policy_migration_test.go:171`, `sqlitestore/totp_lockout_test.go:684`, also in its
  text, `clear_totp_lock_test.go:213`). `TestMigration9UpgradeCascadeWayBack` (`sqlitestore/migration9_test.go:23`) must
  also drop both tables, `idx_requests_client` and ledger row 12.
- M3: `hosted/approvals_v2_handlers_test.go:198-203` calls the limiters without a client name. M5:
  `TestHumanMutationRoutesAllTakeStepUp` needs the revoke route with `guardStepUp` and a probe on a real client
  (`hosted/stepup_closure_test.go:41-64,263-275`), `hosted/refapp/refapp_test.go:13-18,115` the new files.
- `README.md:216-221,255` says: one shared key, matching `client_id`.

## 13. Build steps
1. **M1. Shared types.** `approvalplan/{decide,apply,live}.go`, `approvalwire/`: the owner and the counting deny in v2's
   `Decide`, `Requester` in `ap.Live`, `ErrCredentialRefused`, two of the frozen tests. The pure v2 tests of 5.
2. **M2. Store.** Migration 12, `machine_clients.go`, v1 insert, `CreateUser`, policy vote, migration tests. Tests of 2.
3. **M3. Machine plane.** Import, token check, own requests only, limits, shares, revocation checks, sweep, owner in the
   votes, v1's `Decide` (`hosted/approval.go`) with its frozen test, audit rows, policy plane. Tests of 3, 4, 5, 7.2,
   audit rows of 8. It is the trust boundary: two fresh reviews.
4. **M4. Program.** The field, the start-up warning about voters, three commands, `deploy.sh`, `README.md`. Tests of 6.
5. **M5. Page and names.** `/ui/clients`, revoke, the owner's hint, names. Tests of 7.1, the rest of 5 and 8.
6. **M6. The machine's log line, the threat model, the tests of 9,** and one deliberate fault per rule: skip the check
   in submit, claim, report or after a wait; compare only `revoked_at`; let the owner's approval count; ignore their
   deny; read no owner on v1; let a used key in; let the grace cover a revoke; shed below a share. The set is
   `scripts/srcmut/sets/v04-mcl.json`. It also breaks: whose request `/v1/poll` answers, the owner on v2, a restart
   that brings a rotated-out key back, and the machine's log line.
