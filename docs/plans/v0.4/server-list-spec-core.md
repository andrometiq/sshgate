# v0.4 slice 3, core spec: rules, wire and cards (steps L1 and L2)

Status: spec, no code yet. Code read at `564741a`. The rules come from `server-list-plan.md` ("the plan"). Where a rule
can't work as written, see section 5. "v0.3" means `2a3d823`, the last commit before slice 1. The signer and client
specs (storage, `/servers`, the servers page, the CLI) build on section 7.

## 1. The rules package
### 1.1 Place
- `src/serverlist`: pure, no clock, no files. It imports `approvalplan` and `sigwire`. Only the signers call it.
- Payload, check and outcome are types in `src/approvalplan/enroll.go`: plan, record and snapshot use one codec. What
  the signer works out goes in through `FreezeInputs`, as for transfer keys (`src/approvalplan/freeze.go:8-35`).

### 1.2 Entry and bounds
| Field | Bound |
|---|---|
| `name` | 1..64 bytes: letters, digits, `.` `_` `@` `-` `:`; starts with a letter or digit |
| `account` | the route rule, 1..64 bytes (`src/approvalplan/bounds.go:181`) |
| `host`, `port` | the route rules (`bounds.go:175-180`); shown, never compared |
| `fingerprints` | 1..8, sorted, no repeats, each exactly `SHA256:` and 43 base64 characters |
- **The name grammar** is `ValidOperatorID` (`src/approvalplan/ids.go:117-124`) with a 64-byte cap. An alias may also
  hold `,` `;` or `$` (`bounds.go:172,215-223`), but a list name is printed in lists and in a command that a person
  copies. A server with such an alias must be renamed first; the client lists it as not done.
- Names are compared in ASCII lower case and kept as enrolled. A fingerprint plus account is in one entry only. A card
  has 1..32 lines, a list up to 1024 entries. Requests keep the looser `ValidFingerprint` (`bounds.go:196-199`).
- **Look-alike:** two different names whose folded forms are equal. Folding: lower case; `0`→`o`; `1` `i`→`l`; `5`→`s`;
  `8`→`b`; `2`→`z`; `rn`→`m`; `vv`→`w`; `.` `_` `@` `:`→`-`. `web-1` and `web-2` don't warn. It never refuses.
- Tests: `TestServerEntryBounds`, `TestServerNameGrammar`, `TestListValidateUnique`, `TestLooksLike`.

### 1.3 Lookup
`Lookup` takes the list and the targets of one request. A target is a signed step, a grant, one end of a transfer, or a
key registration; never an unsigned read. While the rule is off it returns nothing, and the card says so.
1. **Matches:** entries with the same fingerprint and account. With `ByFingerprint`, any account.
2. The client's name belongs to an entry that is no match: `server_name_mismatch`. This wins over 3 and 4.
3. No match, and the command is exactly `SSHGATE_REVOKE`: allowed, with no names.
4. No match: `server_not_enrolled`. An empty fingerprint never matches.
5. Otherwise: the names of all matches, and the client's name if it is none of them.

One failure refuses the request; the refusal names every target that failed, mismatches first. `ByFingerprint` is set
when the signature will be v1 or names no account:
- a step without `mint_at_pickup`, and updates and removals on every path (`src/sigwire/context.go:165-179`);
- a grant without `resolved_user` (`src/approvalplan/plan.go:86-97`);
- the older `sign` (signed network reads use it, `src/mcp/tools/netroute.go:68`), `transfer` and `register_xfer_key`.

A key set step matches with the account, because its payload names it (`src/approvalreview/hosted.go:209-214`). Tests:
`TestLookupTable` (each row of plan §3), `TestLookupV1MatchesFingerprintAlone`, `TestLookupMismatchBeatsRemoval`,
`TestLookupNamesEveryFailure`, `TestTargets` (every kind and route).

### 1.4 What an enrollment changes
Every line is compared with the list as it is, never with another line. `byKey` is the entry that shares a fingerprint
and the account. `byName` is the entry with that name.

| `byKey` | `byName` | Change |
|---|---|---|
| none | none | `new` |
| same entry | same entry | `same`, or any of `host_keys`, `now_writes`, `now_read_only`, `address` |
| found | none | `renamed`, plus any of the row above |
| none | shares a fingerprint | `account`, plus any of the second row |
| none | shares none | `host_key`: the line takes the name and the old entry goes; plus any of the row above |
| found | another entry | card refused: the server is listed as X, and the name belongs to another server |
- `host_keys`: some fingerprints were added or removed. `host_key`: none is left. `was` holds the entry a line replaces.
  `shares_key_with`: a fingerprint is also under another account, on the list or on this card.
- **Suspicious:** `host_key`, `renamed`, `host_keys`, `shares_key_with`, `looks_like`.
- A clone with a listed machine's key and account looks like a rename. The signer can't tell, so the card says what to
  do. The client can: it leaves the line out if `servers.json` still has both names.
- **Conflicts between lines refuse the whole card** (`enroll_refused`, naming the lines): the same name twice; a shared
  fingerprint with the same account; two lines that touch one entry. Also refused: a line that matches two entries, a
  list over 1024, and a card that changes nothing and doesn't turn the rule on.
- Tests: `TestEnrollChanges` (each row), `TestEnrollLineConflicts`, `TestEnrollNothingToDo`, `TestEnrollClone`.

### 1.5 "The list still says what the card showed"
- While the rule is on, the plan carries `server_check`: per target the names shown, and one digest over each target's
  matching entries in order (name, account, `read_only`, fingerprints). It is SHA-256 over `sshgate-server-check-v1\0`
  and the canonical JSON. The address and the reported facts are left out: they allow nothing.
- `Holds` looks the targets up again. A refusal or another digest means that the approval no longer holds.
- A plan without `server_check` dates from when the rule was off. It holds only while it is off: turning it on ends it.
- After each change of the list the signer runs `Holds` over its open records. It ends those that fail: revoke if
  approved, admin cancel if pending, in the name of the operator whose tap changed the list. This is smaller than
  working out which servers a change touches. Enrollment cards are left alone (section 2.3).
- `Holds` runs again before every signature (`pkg/signerkit/daemon.go:740`, `lifecycle/mutations.go:250-323`) and before
  a stored one leaves (`hosted/handlers.go:315-320`). For a job under a grant, both plans must hold.
- Tests: `TestServerCheckDigestGolden`, `TestHoldsAfterEachChange`, `TestHoldsAddressChangeKeepsApproval`,
  `TestHoldsRuleTurnedOn`, `TestListChangeEndsPendingApprovedAndGrant`, `TestNoSignatureAfterRemoval`.

## 2. The wire
### 2.1 The kind `enroll_servers`
A fifth kind of the v2 draft and plan, not a new protocol: submit, cards, votes and audit exist. It needs a case in:

| Place | Why |
|---|---|
| `src/approvalplan/kinds.go:16`, `plan.go:219-226,264-273,307-319` | defaults: transfer (draft), register (plan) |
| `plan.go:254-260`, `freeze.go:50`, `record.go:560` | origin `trusted_human_cli`, "not authenticated as human" |
| `freeze.go:39-102` | copies the payload with the signer's fields, and `server_check` for the other kinds |
| `apply.go:480-498` | **without a case both sides are nil and any payload passes** |
| `record.go:578-660`, `view.go:12-44`, `src/approvalwire/wire.go:304-343` | no steps; the outcome slot; the summary |
| `notify.go:199-215`, `src/signer/backend/telegram_v2.go:529-556` | "approved" is not enough when nothing was applied |
| `src/approvalreview/snapshot.go:207-216`, `validate.go:32-112` | snapshot payload; the default is "bad" |
| `src/approvalreview/hosted.go:124-133,177-207,251-319` | items, headlines, button, summary |
| `pkg/signerkit/daemon_approvals.go:268`, `hosted/approvals_v2_handlers.go:158` | both let only `command_job` through |
| `pkg/signerkit/lifecycle/assist.go:14-23`, `hosted/approvals_v2_worker.go:592-601` | "not used for enrollment" |
- **The default is right** in the rest, pinned by `TestEnrollKindDefaults`: not executable (`kinds.go:24`), so no claim
  token (`plan.go:289-303`) and no pickup (`apply.go:450`); no validity buttons (`bounds.go:91-99`); never covered by a
  grant (`grant.go:37-40`); never live (`class.go:22`); never sent to a model (`pkg/signerkit/assist/input.go:143-144`).
- **No agent text on the card:** the reason must be `EnrollRationaleText`. `mint_at_pickup` is refused. No MCP tool
  builds this kind. Tests: `TestEnrollDraftRefusesFreeReason`, `TestNoToolSubmitsEnroll`, `TestEnrollAlwaysNeedsATap`.

### 2.2 Canonical JSON and digest
A draft, wrapped here for reading (one line on the wire):
```
{"version":1,"kind":"enroll_servers","request_id":"a2_AAAAAAAAAAAAAAAAAAAAAA",
"reason":"Server enrollment requested via sshgate CLI","submit_not_after":"2026-01-02T03:04:05Z",
"enroll_servers":{"servers":[{"name":"web-1","account":"deploy","read_only":false,"host":"203.0.113.7","port":22,
"fingerprints":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}],"turn_on":true}}
```
- `turn_on` turns the rule on. The client sets it on its last card, sent when the earlier ones are applied.
- The plan adds `effect` to each line, `checks` (`on`, `turns_on`, `stays_off`), and for a turn-on card `stops_working`
  (at most 10 names) and `stops_more`: servers of v2 records still held that are not on the list. A draft that sets one
  of them is refused. Test: `TestEnrollTurnOnNamesWhatStops`.
- `DraftHash` and `PlanHash` stay as they are (`src/approvalplan/canon.go:67-77`). New fields are `omitempty`, so every
  stored plan keeps its hash. Tests: `TestEnrollDraftGolden`, `TestOldPlanHashesUnchanged`.

### 2.3 From the tap to the outcome
1. The deciding vote commits, as for every kind.
2. Under the same lock (hosted: in the same transaction) the signer runs `Enroll` again on the current list and transfer
   keys, and compares the lines, their effects and `checks` with the card (`SameEffect`).
3. Different: nothing is applied, outcome `failed`, `list_changed`. Same: it saves the transfer keys, then the list,
   then commits `applied`. A save that fails gives `failed`, `write_failed`.
- `EnrollDone` is a core command like `AssistDone` (`src/approvalplan/apply.go:73-78`). It fills a write-once slot of an
  approved enrollment and emits one event; `outboxFixedEvents` (`record.go:57-62`) and the reserved size grow.
- **Restart:** the list stores the plan hash of the enrollment that last changed it. Before anything is served, an
  approved record without an outcome becomes `applied` if its hash is that one, else `failed`, `restart`.
- Keys go first: keys of an unlisted server sign nothing once the rule is on. If the list then can't be saved, the
  approved keys stay, and asking again repairs it. `stops_working` is a hint and is not compared.
- Tests: `TestEnrollAppliesOnce`, `TestEnrollOvertakenAppliesNothing`, `TestEnrollRestartOutcome`.

| Request | Answer for an enrollment |
|---|---|
| submit, get, wait | the summary; once decided it has `enrollment` with `state`, `reason` and `at` |
| list | **left out:** a v0.3 client refuses a whole page that holds an unknown kind (`wire.go:294-298,310`) |
| claim, report | `invalid_claim`, `invalid_report`, as for a grant (`src/approvalplan/claim.go:33-52,236-238`) |
- The filter runs before the page is cut (`daemon_approvals.go:773-787`); hosted reads on until the page is full.
- A client that sees "approved" without an outcome asks again and reports no success.
- Tests: `TestListOmitsEnrollments` (page size and cursor), `TestEnrollSummaryStates`, `TestEnrollClaimRefused`.

### 2.4 Asking about servers by name: `server_lookup_v2`
- 1..32 servers, each with name, account, `read_only` and fingerprints. Hosted: `POST /v2/approvals/server-lookup`.
- The answer: are checks on, does this signer keep transfer keys, and one state per server, in order. `listed`: an entry
  has one of the fingerprints and the account. `listed_as`: its name, if that differs. `name_taken`: the name belongs to
  another entry, and no more is said about it. `differs`: enrolling this server would change its entry. Example:
  `{"checks":true,"transfer_keys":true,"servers":[{"listed":true,"listed_as":"production"},{"listed":false}]}`
- It never says how many servers the list has. A name outside the grammar is `invalid_request`.
- Both new requests go where `signing_keys_v2` goes: `src/approvalwire/local.go:132-174`, `hosted.go:120-162`,
  `pkg/signerkit/daemon.go:515`, `hosted_v2_client.go:28-57` (forwards both), `hosted/approvals_v2_handlers.go:53-91`.
- An older signer reads as `ErrSignerIncompatible` (`signing_keys.go:54-59`, `local.go:201-241`). Tests:
  `TestServerLookupAnswers`, `TestServerLookupLeaksNothingElse`, `TestServerLookupOlderSigner`.

### 2.5 Gate facts: `server_report_v2`
- 1..32 reports. Hosted: `POST /v2/approvals/server-report`. Each names the server by account and fingerprint, and
  carries sequence, digest and key ids (`src/gate/cmd/sshgate-gate/keyset.go:154-167`), `sig_v2` (`capability.go:149`),
  the version (`update.go:272-274`) and the ledger's `home` and `fallback` (`src/gate/ledger.go:396-402`).
- The signer adds who sent it and when. The answer is one `stored` per report: `false` for an unlisted server, and
  nothing is kept for it. No request returns reports: `--rotate-key` reads the list on the signer's own machine.
- Tests: `TestServerReportStoredApart` (the check digest doesn't move), `TestServerReportUnlisted`.

### 2.6 Refusals
One line, at most 512 bytes (`wire.go:47,275`). Names come first and without quotes: the hosted older path shows only
the first 256 bytes of a JSON body (`pkg/signerkit/hosted.go:209-211,430-433`). The texts:
```
server_not_enrolled: db-2 is not on the signer's list. A person, not the agent, must run: sshgate servers enroll db-2
server_name_mismatch: staging is another server on the signer's list. A person must check it. Don't try other names.
server_list_changed: the signer's list changed after this request was made. Nothing was signed. Ask again.
server_list_unusable: the signer can't read its server list, so it signs nothing. A person must repair it there.
enroll_refused: web-1, web-2 have the same host key and account. Give one its own host keys, or enroll only one.
```
- Several: `db-2, db-3 are not on …`. Names that don't fit become `and 4 more`. A name outside the grammar: `command 2`.
- **v2:** code `invalid_request` with this text. Today both signers send the bare code and never a text
  (`daemon_approvals.go:699-700`, `approvals_v2_handlers.go:46`). The one exception is the type `Refusal`, written by
  the signer: its only request text is names in the list grammar.
- **Older `sign`, `transfer`, `register_xfer_key`:** `"status":"error"` with this text in `error`
  (`daemon.go:796,1328,1460`). It comes after the format checks, before a person is asked (`:635`, `:1183`, `:1399`).
- **Hosted `POST /v1/sign`:** 400 with this text in `error`. **`GET /v1/poll`:** `"status":"error"`,
  `server_list_changed` in `error`, and no signatures. The new local daemon passes it on, in a new `Result.Error`.
- **Approved, then the list changed:** claim answers `materialization_error`, `revoked`, as after every revoke
  (`apply.go:688-694`). A canceled record has the terminal reason `server_list_changed`.
- **Async jobs** keep the code only (`src/executor/execute_linux.go:335-340`). A new `JobOutcome.detail` keeps a
  refusal.
- Tests: `TestRefusalTexts` (golden, length, cut), `TestOnlyRefusalTextLeavesTheSigner`, `TestOlderSignRefusal`,
  `TestOlderTransferRefusal`, `TestHostedSignRefusal`, `TestHostedPollAfterListChange`, `TestAsyncJobKeepsRefusal`.

### 2.7 Transfer keys
- **With `sshgate add`** a line may carry `box_pub` and `id_pub`: both or none, and only if the server takes writes. The
  signer saves them under every fingerprint of the line, with the list name as label. The hosted signer keeps no
  transfer keys and refuses such a line; the client knows this from the lookup.
- **The older `register_xfer_key`** stays for `xfer-register` and `xfer-rotate`. The label comes from the list: the
  client's label if it is one of the matching names, else the first match. While the rule is off, today's label stays.
- Both cards say REPLACES when other keys are there. Today they are replaced without a word (`daemon.go:1432-1434`).
  Keys are stored by fingerprint alone (`pkg/signerkit/xferregistry.go:33-62`), so that line names every such server.
- Tests: `TestEnrollSavesKeysUnderEveryFingerprint`, `TestRegisterLabelFromList`, `TestRegisterSaysReplaces`.

## 3. Card texts
Telegram and hosted show the same `View` (`src/approvalreview/hosted.go:109-136`). These lines are its first headlines,
so they open the message with the buttons (`telegram.go:220-227`). The rest stays as today, but our own sentences use
the list name too (`hosted.go:184,187,406`, and the live list, `src/approvalplan/live.go:122-152`).
```
SERVER: production                                                   normal command or grant
SERVER: production, production-root                                  v1 signature: every name of that host key
SERVERS (3): production, db-1, web-2                                 several servers
FROM: production   TO: backup-1                                      transfer
⚠️ The requesting machine calls it "staging".                        second line, if the name differs
⚠️ The requesting machine calls production "staging".                the same with several servers, one line each
⚠️ NOT ON YOUR LIST. The requesting machine calls it "old-web".      gate removal, two lines
This only removes the SSHGate gate from that server.
SERVER NAMES NOT CHECKED. The requesting machine calls it "web-1".   rule off (several: calls them "web-1", "db-1")
```
In the parts, each step says `Server on your list: production`, or `Server name not checked (unsigned read)`. A signed
step on a read-only entry adds `Your list has production as read-only.`

**Enrollment.** One server shows its host keys on the card (first block). Several have them in the parts (second block):
```
ENROLL 1 SERVER on your signer's list:
NEW: web-1 · deploy@203.0.113.7:22
SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
ADDS transfer keys for web-1.
Check the host keys. On the server's own console, not over SSH, run:
cat /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
Every SHA256 above must be in its output. If one is missing, tap Deny.

ENROLL 4 SERVERS on your signer's list:
⚠️ DIFFERENT HOST KEY: production (deploy). It was reinstalled, or something is posing as it.
NEW: db-1 (root), web-1 (deploy, read-only)
NO CHANGE: cache-1
Check the host keys in the parts above. On each server's own console, not over SSH, run:
cat /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
Every SHA256 of that server must be in its output. If one is missing, tap Deny.
CHECKS TURN ON with this approval. After it, a server that is not on your list gets no signature.
⚠️ These will stop working until you enroll them: "old-db", "test" and 2 more.
```
The line for each change, suspicious ones first, in this order; then the other lines:
```
⚠️ DIFFERENT HOST KEY: web-1 (deploy). It was reinstalled, or something is posing as it.
⚠️ RENAMED: web-1 becomes front-1. If these are two machines, tap Deny: each needs its own host keys.
⚠️ HOST KEYS CHANGED: web-1. 1 added, 0 removed.
⚠️ SAME HOST KEY as production: web-1 (root). One machine, two accounts?
⚠️ LOOKS LIKE web-1: web-l (deploy). Check the spelling.
OTHER ACCOUNT: web-1 was deploy, becomes root.
NOW TAKES WRITES: web-1 (deploy) was read-only.
NOW READ-ONLY: web-1 (deploy) took writes.
NEW ADDRESS: web-1 is now at 203.0.113.9:22.
⚠️ REPLACES the transfer keys of web-1.
Checks stay OFF after this card.
```
- The older key registration card gets the SERVER line, and its headline (`hosted.go:49`) says REPLACES when it does.
- **Button:** `✅ Enroll 4 servers`, plus ` · DIFFERENT HOST KEY` and ` · CHECKS ON` when they apply. "Approve covers
  every displayed command" becomes "Approve covers every server line".
- **After the tap:** `Approval: approved. The server list is saved.` or `Approval: approved, but NOT applied. The list
  changed: ask again.` or `Approval: approved, but NOT applied. The signer could not save it: ask again.`
- **Fit:** a card stays under 3900 bytes (`telegram.go:13-26,250`). `NEW` and `NO CHANGE` names that don't fit become
  `and 7 more, in the parts above`. Other lines are never cut; if they don't fit: `request_too_large` (`:311-336`).
- Tests: `TestCardServerLine`, `TestCardNameDiffers`, `TestCardUnlistedRemoval`, `TestCardNamesNotChecked`,
  `TestCardUsesListNameEverywhere`, `TestEnrollCardGolden` (each text, both surfaces), `TestEnrollCardWorstCaseFits`.

## 4. Mixed versions
- **v0.3 client, new signer.** Rule off: only the card's first line changes. Rule on: listed servers work, matched by
  fingerprint alone, because its jobs end in v1. A refused command job and a refused `sign` print the text (v0.3
  `src/mcp/tools/sync.go:325`, `src/mcp/sign/client.go:279`). Its `sshgate add` adds the server and prints why the keys
  were not registered. It can't decode the claim reason `revoked` (v0.3 `wire.go:406-413`): it reports a bad answer and
  runs nothing, as after any revoke since slice 1. Test: `TestV03ClientFrames`, with recorded v0.3 frames.
- **New client, v0.3 signer.** The client sends `server_lookup_v2` before any enrollment. "Unsupported kind"
  (`daemon.go:532`) or `not_found` (hosted) means: print "upgrade the signer first" and send no enrollment. `sshgate
  add` then registers the transfer keys with the older request, as today. Test: `TestAddFallsBackOnOlderSigner`.
- **Stored records** decode unchanged and have no `server_check`: they work while the rule is off and end when it turns
  on. Their cards say "not checked", which is true. Test: `TestOldRecordsEndAtTurnOn`.
- **No downgrade:** an older signer can't read the new fields and ignores the list. Extend `CHANGELOG.md:131-134`.

## 5. Conflicts with the plan
1. **"A v0.3 client prints the reason, through v2 submit"** (§10) holds for command jobs only. For grants and transfers
   it prints just `invalid_request` and advice on transfer keys (v0.3 `sync.go:302-313`); async jobs keep only the code.
   The end-to-end test must use a command job. New clients print the text for every kind.
2. **"Names each server that failed"** (§3): the 512-byte limit can cut a long list to `and N more`.
3. **"Through the existing revoke"** (§3): revoke skips a pending record (`apply.go:670-672`). Admin cancel ends those.
4. **`/v1/poll`** (§10): no signature leaves, but a v0.3 local daemon shows only a timeout (`hosted.go:339-345`).
5. **"Servers of recent approvals"** (§4): the signer can read back v2 records only. A server used only through the
   older local `sign` can't be named on the turn-on card.
6. **The change list** (§5) has no word for host keys added or removed, nor for a new address. Both are added here.
7. **The first line on every card** (§3, §4) changes the cards of older requests too. Slice 1 kept those byte-identical
   (`CHANGELOG.md:25`). The plan wins; the frozen card goldens change once, by name.

## 6. Open
- The read-jail half of the plan's first check needs a real gate. The rest was run against this code: the command
  classifies as a read, and generated ed25519, ECDSA and RSA public keys pass the redactor unchanged.
- The plan has no way to turn the rule off again. A signed step on a read-only entry isn't refused, only noted.

## 7. Types and functions
JSON names are the field names in snake case, in this order (`IDPub` is `id_pub`). `o:` lists `omitempty`.
```go
// src/approvalplan/enroll.go
const KindEnrollServers Kind = "enroll_servers"
const EnrollRationaleText, EventEnroll = "Server enrollment requested via sshgate CLI", "enroll"
const MaxEnrollServers, MaxServerKeys = 32, 8
const RefusalNameMismatch, RefusalNotEnrolled = "server_name_mismatch", "server_not_enrolled"
const RefusalListChanged, RefusalListUnusable = "server_list_changed", "server_list_unusable"
const RefusalEnroll = "enroll_refused"
type ServerEntry struct { Name, Account string; ReadOnly bool; Host string; Port int; Fingerprints []string }
type EnrollServer struct { ServerEntry; BoxPub, IDPub string; Effect *EnrollEffect } // o: BoxPub, IDPub, Effect
type EnrollServers struct { // o: all but Servers. A field of ApprovalDraft, ApprovalPlanV1 and FreezeInputs (o)
	Servers []EnrollServer; TurnOn bool; Checks string; StopsWorking []string; StopsMore int }
type EnrollEffect struct { // o: all but Changes (values of 1.4, in card order). XferKeys: "adds", "replaces"
	Changes []string; Was *ServerEntry; SharesKeyWith, LooksLike []string; XferKeys string }
type CheckedServer struct { Step int; Names []string; CalledAs string; ReadOnly bool } // o: CalledAs, ReadOnly
type ServerCheck struct { Targets []CheckedServer; Digest string } // a field of ApprovalPlanV1 and FreezeInputs (o)
type EnrollOutcome struct { State, Reason string; At time.Time } // o: Reason. Enrollment in R1Header and Summary (o)
type EnrollDone struct { Applied bool; Reason string } // a core Command. AdminCancel gets an optional Reason
type Refusal struct { Name, Text string } // an error; unwraps to a *CodeError with invalid_request
func (e ServerEntry) Validate() error
func ValidServerName(s string) bool
func ParseRefusal(message string) (name string, ok bool)
// src/serverlist (ap is approvalplan). Every error is an *ap.Refusal
type List struct { On bool; Entries []ap.ServerEntry } // sorted by lower-case name
type Target struct { Step int; Name, Account, Fingerprint string; ByFingerprint, RemovesGate bool }
type Keys func(fingerprint string) (boxPub, idPub string, ok bool) // nil: this signer keeps no transfer keys
func (l List) Validate() error
func Targets(job *ap.CommandJob, grant *ap.StandingGrant, transfer *ap.Transfer, pickup bool) []Target
func SignTargets(in []ap.LegacySignInput) []Target
func TransferTargets(srcName, srcFP, destName, destFP string) []Target
func Lookup(l List, targets []Target) (*ap.ServerCheck, error) // nil, nil only while the rule is off
func Holds(l List, was *ap.ServerCheck, targets []Target) error
func Enroll(l List, req ap.EnrollServers, keys Keys, recent []Target) (card ap.EnrollServers, after List, err error)
func SameEffect(card, now ap.EnrollServers) bool
func Suspicious(e ap.EnrollEffect) bool
func Remove(l List, name string) (after List, found bool)
func LooksLike(a, b string) bool
// src/approvalwire/servers.go; Response gets ServerLookup and ServerReport (o)
const KindServerLookup, KindServerReport = "server_lookup_v2", "server_report_v2"
type ServerLookupRequest struct { ApprovalProto int; Kind string; Servers []ServerQuery }
type ServerQuery struct { Name, Account string; ReadOnly bool; Fingerprints []string }
type ServerLookup struct { Checks, TransferKeys bool; Servers []ServerState }
type ServerState struct { Listed bool; ListedAs string; NameTaken, Differs bool } // o: all but Listed
type ServerReportRequest struct { ApprovalProto int; Kind string; Reports []ServerReport }
type ServerReport struct { Account, Fingerprint string; Seq uint64; Digest string; Keys []ReportedKey // o: Digest
	SigV2 bool; Version, LedgerHome, LedgerFallback string }
type ReportedKey struct { Kid, Role string }
type ServerReportAnswer struct { Stored []bool }
// src/approvalreview: ReviewSnapshot gets Check *ap.ServerCheck and Enroll *ap.EnrollServers; LegacyRequest gets Check
// src/mcp/sign/approval_client.go (aw is approvalwire)
func (c *ApprovalClient) ServerLookup(ctx context.Context, servers []aw.ServerQuery) (aw.ServerLookup, error)
func (c *ApprovalClient) ServerReport(ctx context.Context, reports []aw.ServerReport) (stored []bool, err error)
```
