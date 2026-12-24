# v0.4 slice 3, core spec: rules, wire and cards (steps L1 and L2)

Status: built are step L1 (section 1, the pure rules of 2.7, their types) and L2a: the kind, its payload checks and
its outcome in `src/approvalplan` (2.1 to 2.3), the two requests of 2.4 and 2.5 on the wire and in the client, and the
card texts (section 3). L2b built what both signers share (signers 1.1), L3 and L4 the lists, the checks and the
answer to 2.4, and L6 the answer to 2.5. Code read at `564741a`. The rules come from `server-list-plan.md` ("the
plan"). "v0.3" means `2a3d823`, the last commit before slice 1. The signer and client specs (storage, `/servers`, the
servers page, the CLI) build on section 6. Plan section 9 says which step owns which file.

## 1. The rules package
`src/serverlist`: pure, no clock, no files. It imports `approvalplan` and `sigwire`. Only the signers call it. Payload,
check and outcome are types in `src/approvalplan/enroll.go`: plan, record and snapshot use one codec. What the signer
works out goes in through `FreezeInputs`, as for transfer keys (`src/approvalplan/freeze.go:8-35`).
### 1.2 Entry and bounds
| Field | Bound |
|---|---|
| `name` | 1..64 bytes: letters, digits, `.` `_` `@` `-` `:`; starts and ends with a letter or digit |
| `account`; `host`, `port` | the route rules (`src/approvalplan/bounds.go:175-182`); the address allows nothing |
| `fingerprints` | 1..8, sorted, no repeats, each exactly `SHA256:` and 43 base64 characters |
- **The name grammar** is `ValidOperatorID` (`src/approvalplan/ids.go:117-124`) with a 64-byte cap and the rule for the
  last character: `staging.` would read as `staging` at the end of a sentence. An alias may also hold `,` `;` or `$`
  (`bounds.go:172,215-223`), but a list name is part of a command that a person copies: such a server must be renamed
  first.
- Names are compared in ASCII lower case and kept as enrolled. A fingerprint plus account is in one entry only. A card
  has 1..32 lines, a list up to 1024 entries. Requests keep the looser `ValidFingerprint` (`bounds.go:196-199`).
- **Look-alike:** two different names whose folded forms are equal. Folding, in this order: lower case; drop `.` `_` `@`
  `-` `:`; `0`→`o`; `1` `i`→`l`; `5`→`s`; `8`→`b`; `2`→`z`; `rn`→`m`; `vv`→`w`. So `web1`, `web-1` and `web.1` warn,
  `web-1` and `web-2` don't. It never refuses. A line is compared with the names on the list and with the other lines:
  the first card is where most names enter the list.
- Tests: `TestServerEntryBounds`, `TestServerNameGrammar`, `TestListValidateUnique`, `TestLooksLike`.
### 1.3 Lookup
`Lookup` takes the list and the targets of one request. A target is a signed step, a grant, one end of a transfer, or a
key registration; never an unsigned read. While the rule is off it returns nothing, and the card says so.
1. **Matches:** entries with the same fingerprint and account. With `ByFingerprint`, any account.
2. The client's name belongs to an entry that is no match: `server_name_mismatch`. This wins over 3 and 4.
3. No match, and the command is exactly `SSHGATE_REVOKE`: allowed, with no names.
4. No match: `server_not_enrolled`. An empty fingerprint never matches.
5. Otherwise: the names of all matches, and the client's name (`CalledAs`) if it is none of them.
- The comparison uses the raw name. An older request can carry any bytes as a name, so in `CalledAs` each byte that an
  alias can't hold (`bounds.go:221-223`) becomes `?`, and it is cut to 64 bytes. A target without a name sets none.
- `ReadOnly` is set if any of the matches is read-only. A target's `Step` is the step's number, 1 and 2 for the ends of
  a transfer, 0 for a grant or a key registration.
- One failure refuses the request; the refusal names every target that failed, mismatches first. A request without any
  target is refused too: there is nothing to check.
- `ByFingerprint` is set when the signature will be v1 or names no account: a step without `mint_at_pickup`; updates and
  removals on every path (`src/sigwire/context.go:165-179`); a grant without `resolved_user`
  (`src/approvalplan/plan.go:86-97`); the older `sign` and `register_xfer_key`. A key set step matches with the account,
  because its payload names it (`src/approvalreview/hosted.go:209-214`).
- **Older requests while the rule is on.** `sign` takes only commands with `net`: no client since v0.2.0 sends anything
  else there (`src/mcp/tools/netroute.go:68`). Its other commands, the older `transfer` and all of the hosted `/v1/sign`
  (it has no `net` field) get `client_too_old`.
- Tests: `TestLookupTable` (each row of plan §3), `TestLookupV1MatchesFingerprintAlone`,
  `TestLookupMismatchBeatsRemoval`, `TestLookupNamesEveryFailure`, `TestTargets` (every kind),
  `TestOlderSignTakesNetOnly`.
### 1.4 What an enrollment changes
Every line is compared with the list as it is. Other lines count only for look-alikes, shared host keys and transfer
keys (2.7). `byKey` is the entry that shares a fingerprint and the account. `byName` is the entry with that name.
| `byKey` | `byName` | Change |
|---|---|---|
| none | none | `new` |
| same entry | same entry | `same`, or any of `host_keys`, `now_writes`, `now_read_only`, `address` |
| found | none | `renamed`, plus any of the row above |
| none | shares a fingerprint | `account`, plus any of the second row |
| none | shares none | `host_key`: the line takes the name and the old entry goes; plus any of the row above |
| found | another entry | card refused: the server is listed as X, and the name belongs to another server |
- `host_keys`: some fingerprints were added or removed. `host_key`: none is left. `was` is the replaced entry.
  `shares_key_with`: a fingerprint is also under another account, on the list or on this card.
- A line whose name is on the list in another case takes the list's spelling, so that is no change. `was` is left out if
  nothing in the entry changes.
- **Suspicious:** `host_key`, `renamed`, `host_keys`, `shares_key_with`, `looks_like`, and these effects on transfer
  keys (2.7): `replaces`, `drops`, `uses` under another label, any effect on a server that was on the list already, and
  any effect that reaches another server.
- A clone with a listed machine's key and account looks like a rename. The card says what to do; the client leaves such
  a line out if `servers.json` still has both names.
- **Conflicts between lines refuse the whole card** (`enroll_refused`, naming the lines): the same name twice; a shared
  fingerprint with the same account; two lines that touch one entry; two lines that leave different transfer keys under
  one fingerprint, or that both claim the pair stored there (2.7). Also refused: a card that splits the transfer keys of
  a server, on the card or not (2.7), a line that matches two entries, a list over 1024, and a card that changes nothing
  and doesn't turn the rule on. An effect on transfer keys (2.7) is a change too.
- Tests: `TestEnrollChanges` (each row), `TestEnrollLineConflicts`, `TestEnrollNothingToDo`, `TestEnrollClone`.
### 1.5 "The list still says what the card showed"
- While the rule is on, the plan carries `server_check`: per target the names shown, and one digest over each target's
  matching entries in order (name, account, `read_only`, fingerprints). It is SHA-256 over `sshgate-server-check-v1\0`
  and the canonical JSON: one array per target, of `{"name","account","read_only","fingerprints"}`. The address and the
  reported facts are left out: they allow nothing.
- `Holds` looks the targets up again. A refusal or another digest means that the approval no longer holds. A plan
  without `server_check` dates from when the rule was off. It holds only while it is off: turning it on ends it. So an
  approval also ends when the client's name for a server becomes another server's, or when an unlisted one is enrolled.
- After each change of the list the signer runs `Holds` over its open records. It ends those that fail: revoke if
  approved, admin cancel if pending, in the name of the operator whose tap changed the list.
- `Holds` runs again before every signature and before a stored one leaves again (`pkg/signerkit/daemon.go:740`,
  `lifecycle/mutations.go:250-323`; hosted: signers 3.3). For a job under a grant, both plans must hold.
- Tests: `TestServerCheckDigestGolden`, `TestHoldsAfterEachChange`, `TestHoldsAddressChangeKeepsApproval`,
  `TestHoldsRuleTurnedOn`, `TestListChangeEndsPendingApprovedAndGrant`, `TestNoSignatureAfterRemoval`.
- **What an enrollment ends** goes on its card: `Enroll` runs `Holds` with the new list over the open v2 records and
  counts the live grants and open requests that fail, and the servers whose names don't fit (`ends_more`). A hint, not
  compared at the tap. Tests: `TestEnrollSaysWhatEnds` (turn-on, change, none), `TestEnrollSaysWhatElseEnds`.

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
| `src/approvalplan/notify.go:199-215`, `src/signer/backend/telegram_v2.go:529-556` | shows the outcome state (2.3) |
| `pkg/signerkit/lifecycle/notify.go:480-488` | these states get no source label, or the edit fails |
| `src/signer/backend/telegram_v2_callback.go:373-389` | the tap's answer: `approved, not applied` if it failed |
| `src/approvalreview/snapshot.go:207-216`, `validate.go:32-112`, `hosted.go:124-133,177-319` | payload and texts |
| `pkg/signerkit/daemon_approvals.go:268`, `hosted/approvals_v2_handlers.go:158` | both let only `command_job` through |
| `pkg/signerkit/lifecycle/assist.go:14-23`, `hosted/approvals_v2_worker.go:592-601` | "not used for enrollment" |
- **The default is right** in the rest, pinned by `TestEnrollKindDefaults`: not executable (`kinds.go:24`), so no claim
  token (`plan.go:289-303`) and no pickup (`apply.go:450`); no validity buttons (`bounds.go:91-99`); never covered by a
  grant (`grant.go:37-40`); never live (`class.go:22`); never sent to a model (`pkg/signerkit/assist/input.go:143-144`).
- **No agent text on the card:** the reason must be `EnrollRationaleText`. `mint_at_pickup` is refused. No MCP tool
  builds this kind. Tests: `TestEnrollDraftRefusesFreeReason`, `TestNoToolSubmitsEnroll`, `TestEnrollAlwaysNeedsATap`.
### 2.2 Canonical JSON and digest
The payload in a draft, wrapped here for reading (one line on the wire):
```
"enroll_servers":{"servers":[{"name":"web-1","account":"deploy","read_only":false,"host":"203.0.113.7","port":22,
"fingerprints":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}],"turn_on":true}
```
- `turn_on` turns the rule on. The client sets it on its last card, sent when the earlier ones are applied.
- The plan adds `effect` to each line, `checks` (`on`, `turns_on`, `stays_off`) and what ends (1.5). A turn-on card gets
  `stops_working` (10 names at most) and `stops_more`: servers of recent **approved** v2 requests that are not on the
  list, newest first, one place per fingerprint and account. It also gets `misnamed` (10 at most) and `misnamed_more`:
  names in those requests that the new list has for another server. Such a request is refused from then on
  (`server_name_mismatch`), and enrolling doesn't help. A draft that sets one of the signer's fields is refused. Tests:
  `TestEnrollTurnOnNamesWhatStops` (no pending or denied record), `TestEnrollNamesWhatIsMisnamed`.
- The plan must hold the draft's lines, apart from what the signer works out: the case of a name (a listed server keeps
  its spelling) and transfer keys that are already stored. Test: `TestSubmitComparesEnrollment`.
- The other server names on one card, or in one `server_check`, are 256 at most in total (`MaxCardNames`), or the record
  would outgrow its reserved size: over that `request_too_large`. A `server_check` covers exactly the plan's signed
  targets, and only a gate removal may have no name there. Tests: `TestServerCheckBounds`, `TestRulesFreezeIntoPlans`
  (whatever `Enroll` and `Lookup` work out can be frozen).
- `DraftHash` and `PlanHash` stay as they are (`src/approvalplan/canon.go:67-77`). New fields are `omitempty`, so every
  stored plan keeps its hash. Tests: `TestEnrollDraftGolden`, `TestOldPlanHashesUnchanged`.
### 2.3 From the tap to the outcome
1. The deciding vote commits, as for every kind.
2. Under the same lock (hosted: in the same transaction) the signer runs `Enroll` again on the current list and transfer
   keys, and compares the lines, their effects and `checks` with the card (`SameEffect`).
3. Different: nothing is applied, outcome `failed`, `list_changed`. Same: it saves the transfer keys (2.7), then the
   list, then commits `applied`. A save that fails gives `failed`, `write_failed`. If the list is saved and the outcome
   can't be committed, the local engine stops (signers 2.3).
- `EnrollDone`, a core command like `AssistDone` (`src/approvalplan/apply.go:73-78`), fills a write-once slot and emits
  one event; `outboxFixedEvents` (`record.go:57-62`) and the reserved size grow. The answer to the deciding vote carries
  the outcome in `Answer.Enrollment`, never in `Reason`: a reason there means that the tap was refused. A second
  `EnrollDone` changes nothing (`already_resolved`), one before the approval neither (`not_approved`). It also works on
  a record whose plan was already dropped, so that a restart can always fill the slot.
- **Restart:** the list stores the plan hash of the enrollment that last changed it. At startup an approved record
  without an outcome becomes `applied` if its hash is that one, else `failed`, `restart`.
- Keys go first: alone they sign nothing. If the list then can't be saved, they stay, and asking again repairs it.
- **Display states:** `enroll_applied`, `enroll_list_changed`, `enroll_write_failed`, `enroll_restart`; before that
  `enroll_no_outcome`, as a bare `approved` would read as if the server were on the list. Only the Telegram message
  shows them.
- **Frozen tests that change once:** `bounds.txt`, its hash in `TestA1aGoldensUnchanged`
  (`src/approvalplan/network_test.go:174`) and the number in `TestOutboxMax` (`record_test.go:474-478`), for the new
  event; `CheckTransition` (`statetest/invariants.go:97-110`), `stripR1MutableHeader` and `grownR1`
  (`bounds.go:247,390`) learn the slot; the card goldens in `src/approvalreview/testdata/golden`; the cards and the
  hosted view in `src/approvalreview/testdata/shared-fixture.json`, not its plan; and the row of the Approve button. All
  other plan, record and draft goldens stay byte-identical.
- Tests: `TestEnrollAppliesOnce`, `TestEnrollOvertakenAppliesNothing`, `TestEnrollRestartOutcome`,
  `TestEnrollStatusStates` (each state, both label functions), `TestEnrollTapAnswer`.

| Request | Answer for an enrollment |
|---|---|
| submit, get, wait | the summary, with `enrollment` (`state`, `reason`, `at`) once there is an outcome |
| list | **left out:** a v0.3 client refuses a whole page that holds an unknown kind (`wire.go:294-298,310`) |
| claim, report | `invalid_claim`, `invalid_report`, as for a grant (`src/approvalplan/claim.go:33-52,236-238`) |
- The filter runs before the page is cut (`daemon_approvals.go:773-787`); hosted reads on until the page is full. Tests:
  `TestListOmitsEnrollments` (page size and cursor), `TestEnrollSummaryStates`, `TestEnrollClaimRefused`.
### 2.4 Asking about servers by name: `server_lookup_v2`
- 1..32 servers, each a whole entry of 1.2. Hosted: `POST /v2/approvals/server-lookup`.
- The answer: are checks on, does this signer keep transfer keys, and one state per server, in order. `listed`: an entry
  has one of the fingerprints and the account. `listed_as`: its name, if that differs. `name_taken`: the name belongs to
  another entry, and no more is said about it. `differs`: enrolling this server would give a change of 1.4, or an effect
  on transfer keys (2.7). Another address or read-only setting is only `details`: it allows nothing, and two logins that
  know one server differently would undo each other for ever. Both signers use `serverlist.Answer`. Example:
  `{"checks":true,"transfer_keys":true,"servers":[{"listed":true,"listed_as":"production"},{"listed":false}]}`
- It never says how many servers the list has. A name outside the grammar is `invalid_request`. Both new requests go
  where `signing_keys_v2` goes: `src/approvalwire/local.go:132-174`, `hosted.go:120-162`, `pkg/signerkit/daemon.go:515`,
  `hosted_v2_client.go:28-57` (forwards both), `hosted/approvals_v2_handlers.go:53-91`.
- The hosted bodies are `HostedServerLookupBody` and `HostedServerReportBody` in `src/approvalwire/servers.go`, with
  `requester_sub` like the others. An answer must have one value per server asked for, or the client refuses it: only
  the order tells them apart. The two routes are also new lines of
  `src/approvalwire/testdata/hosted/routes-and-queries.txt`, which lists the route of every kind.
- An older signer reads as `ErrSignerIncompatible` (`signing_keys.go:54-59`, `local.go:201-241`). Tests:
  `TestServerLookupAnswers` (also: `details` alone), `TestServerLookupLeaksNothingElse`, `TestServerLookupOlderSigner`,
  `TestLookupSeesTransferKeys` (rule off: enroll, then register keys under another label; it `differs`, and the card
  says `USES … registered earlier as`. Two accounts on one host key don't differ for ever).
### 2.5 Reported key ids: `server_report_v2`
- 1..32 reports. Hosted: `POST /v2/approvals/server-report`. Each names a server by account and fingerprint and carries
  the ids of the keys its gate accepts: 1..4 (`src/keyset/keyset.go:42`), 16 hex digits each
  (`src/sigwire/context.go:131-137`), without repeats, as `SSHGATE_KEYSET_STATUS` gives them.
- The signer adds who sent it and when. The answer is one `stored` per report: `false` for an unlisted server, and
  nothing is kept for it. No request returns reports: `--rotate-key` reads them on the signer's own machine.
- L2 built the types and the client call, L6 the storage and the answer (signers 2.1, 3.1). An unusable list refuses a
  report too, `server_list_unusable`. Tests: `TestServerReportBounds`, and for each signer `TestServerReportStoredApart`
  (the check digest doesn't move) and `TestServerReportUnlisted`.
### 2.6 Refusals
One line, at most 512 bytes (`wire.go:47,275`): a known name, a colon, the text. `ParseRefusal` accepts only a message
that starts that way, never one with something in front. The texts:
```
server_not_enrolled: db-2 is not on the signer's list. A person, not the agent, must run: sshgate servers enroll db-2
server_name_mismatch: staging is another server on the signer's list. A person must check it. Don't try other names.
server_list_changed: the signer's list changed after this request was made. Nothing was signed. Ask again.
server_list_unusable: the signer can't read its server list, so it signs nothing. A person must repair it there.
client_too_old: this client is too old for the signer's server list. Nothing was signed. A person must update it.
enroll_refused: web-1, web-2 have the same host key and account. Give one its own host keys, or enroll only one.
enroll_refused: web-1, web-2 have the same host key but different transfer keys. Enroll only one.
enroll_refused: web-1, web-2 have the same host key, and the signer can't tell whose transfer keys it has for it. Enroll only the one they belong to, then the other.
enroll_refused: web-1, web-2 share only some host keys, so web-2 would not have the same transfer keys under all of its own. One machine: enroll both together. Two machines: each needs its own host keys.
```
- The last one also says `…, so web-3 would get the transfer keys of a server with which it shares none.` or `…, so the
  signer can't tell whose transfer keys it has.` (2.7), with the same advice.
- Several: `db-2, db-3 are not on …`. Names that don't fit become `and 4 more`. A name outside the grammar: `command 2`,
  or `this server` for step 0. The command names every server, or none if one doesn't fit or is outside the grammar.
- Both kinds: `server_name_mismatch: staging is another server on the signer's list, db-2 is not on it. A person …`.
- **v2:** code `invalid_request` with this text. Today both signers send only the bare code
  (`daemon_approvals.go:699-700`, `approvals_v2_handlers.go:46`). Only the type `Refusal` adds a text, and its only
  request text is names in the list grammar.
- **Older `sign`, `transfer`, `register_xfer_key`:** `"status":"error"` with this text in `error`
  (`daemon.go:796,1328,1460`). It comes after the format checks, before a person is asked (`:635`, `:1183`, `:1399`).
- **Hosted `/v1`, rule on:** `POST /v1/sign` answers 400 with `client_too_old` in `error`; `GET /v1/poll` answers
  `"status":"error"` with `server_list_changed` in `error`, and no signatures. The local daemon needs no change for it.
- **Approved, then the list changed:** claim answers `materialization_error`, `revoked` (`apply.go:688-694`). A canceled
  record has the terminal reason `server_list_changed`.
- **A claim while the list can't be read** answers `lifecycle_unavailable`, which every client retries
  (`src/approvalplan/codes.go:53-59`). A definitive code would end an async job for good (`jobnext.go:228-230`). Submit
  and registration get the text.
- **Async jobs** keep the code only (`src/executor/execute_linux.go:335-340`); the executor's wire doesn't change, and
  the client explains the code (client 5). Tests: `TestRefusalTexts` (golden, length, cut), `TestParseRefusal` (nothing
  in front of the name), `TestOnlyRefusalTextLeavesTheSigner`, `TestOlderSignRefusal`,
  `TestOlderTransferRefusedWhileOn`.
### 2.7 Transfer keys
Today the signer keeps them by fingerprint, with a label that the client chose (`pkg/signerkit/xferregistry.go:33-62`).
**From now on, all fingerprints of an entry hold the same keys, under the list name.** Else a second host key could
carry somebody else's keys, or old ones.
- **With `sshgate add`** a line may carry `box_pub` and `id_pub`: both or none, and only if the server takes writes. The
  hosted signer keeps no transfer keys and refuses such a line; the client knows this from the lookup.
- **What the signer already has** under the fingerprints of a line comes in through `Keys`, with the label:

| The line brings keys | Already there | Effect, and what an approval saves |
|---|---|---|
| yes | none, or the same keys | `adds`: the line's keys, under every fingerprint, labelled with the line's name |
| yes | others | `replaces`: the same |
| no, but another line brings some for one of its fingerprints | any | nothing: that line says what it does |
| no | different pairs | `drops`: none is kept; `sshgate xfer-rotate` makes new ones |
| no | one pair, under the line's name, but the entry that it replaces has another account and shares a host key with it | `drops` with `xfer_old_account`: none is kept |
| no | one pair, of another account | nothing if every fingerprint has it, or gets it from another line; else `uses` with `xfer_from`: that pair under every fingerprint, labelled with the name in `xfer_from` |
| no | one pair, under every fingerprint, labelled as the line and maybe also as other accounts of its machine; the server is listed | nothing |
| no | one pair in any other case | `uses`: that pair under every fingerprint, labelled with the line's name |

- **`serverlist.SavedKeys(card)` is this table's last column:** per fingerprint, the keys and the label to save, or that
  the keys go. The signers save exactly that.
- **The labels** are compared with the list after the card, so a rename moves the label too. `xfer_label` is set only if a
  label isn't the line's name, in the form of `CalledAs`; an empty label becomes `?`.
- **One host key has one pair, but each account's gate has its own.** So a pair belongs to one account: the one that its
  label names. A line that `uses` a pair without `xfer_from` claims it, and a person checks it as that account. For any
  other account of the machine the pair is settled: its card neither shows it as its own nor asks to check it. Two lines
  can't claim one pair: the card is refused, and one of them goes first.
- **After an account change** the pair under the line's name is most likely the old account's, and the new account's gate
  has its own: a check there would fail each time. A registration names no account, so the signer can't tell. So the card
  drops the pair and says so. `sshgate xfer-rotate <name>` logs in as the account that `servers.json` has and registers
  its new keys, once the person has opened the plain key line there, which it asks for. A pair under a third name is still shown and checked.
- **A pair of an account that the signer doesn't know** is shown as the line's own, with the name that it was registered
  under. If that is another account of the machine, the check fails each time, so the card says to enroll that one first
  (3.2). If that account is gone (a revoke deletes no stored keys), it can't be enrolled: `sshgate xfer-rotate` for this
  server is the way out, and the card names it. The card says it of every name but the line's own old one: also of a server that is listed with other host keys,
  which enrolling again puts right.
- **The card says whose keys change.** For every entry of the new list, on the card or not, the pair under each host key
  is compared before and after. If it changes, the entry is named: by its own line's effect, or in `xfer_servers` of the
  line that changes it. `NO CHANGE` never stands for such a server.
- **No new split.** After an approval every server on the card has one pair under all its fingerprints, or none. So has
  every other server whose pair the card changes; one that had two pairs before and isn't touched stays as it is. A pair
  never moves on to a server that shares no host key with its owner, and nobody claims one that is labelled as another
  account of the machine, which the list has without that host key. Else the card is refused, and the text (2.6) says
  what to do.
- Tests: `TestPropertyListStaysValid` (these rules, over random lists, keys and cards, with the lines in any order),
  `TestPropertyOneMachineCanBeEnrolled` (all accounts of a machine on one card, or one after the other, also after an
  account change), `TestEnrollLineConflicts`, `TestEnrollNamesChangedXferKeys`, `TestEnrollOtherAccountDropsTheOldKeys`,
  `TestEnrollOtherAccountFirst`, `TestEnrollLeavesAThirdServerSettled`.
- **The older `register_xfer_key`** stays for `xfer-register` and `xfer-rotate`. While the rule is on, it saves the keys
  in one write under every fingerprint of the matching entries. The label is the client's if it is one of the matching
  names, else the first match. While the rule is off, it writes one fingerprint and the client's label, as today.
- That card says REPLACES when one of those fingerprints has other keys, and names every such server. Today nothing says
  so (`daemon.go:1432-1434`). If other servers lose their keys by the time of the tap or of the save, the card ends with
  `server_list_changed` (signers 2.4). Tests: `TestEnrollTransferKeyEffects`,
  `TestEnrollSavesKeysUnderEveryFingerprint`, `TestRegisterUnderSecondHostKeySaysReplaces`,
  `TestRotateLeavesNoOldKey`, `TestRegisterLabelFromList`.

## 3. Card texts
### 3.1 Every card
Telegram and hosted show the same `View` (`src/approvalreview/hosted.go:109-136`). These are its first headlines: they
open the message with the buttons (`telegram.go:220-227`). The older grant card has none: it signs nothing.
```
SERVER: production                                                   normal command or grant
SERVER: production, production-root                                  v1 signature: every name of that host key
SERVERS (3): production, db-1, web-2                                 several servers
FROM: production   TO: backup-1                                      transfer
⚠️ The requesting machine calls it "staging".                        second line, if the name differs
⚠️ The requesting machine calls production "staging".                the same with several servers, one line each
SERVER NAMES NOT CHECKED. The requesting machine calls it "web-1".   rule off (several: calls them "web-1", "db-1")
SERVER NAMES NOT CHECKED.                                            rule off, older transfer: it carries no name

⚠️ NOT ON YOUR LIST. The requesting machine calls it "old-web".      gate removal
This only removes the SSHGate gate from that server. Its host key:
SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
It may be a server on your list, under a key your list doesn't know. On old-web's own console, not over SSH, run:
grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
If this key is not in the output, tap Deny.
```
- **The list name everywhere.** Our own sentences use it: `hosted.go:184,187` (network, update), `:391,406` (grant
  heading and scope), `:424` (`key … (signer registry)`), and the live list, `src/approvalplan/live.go:122-152,219-228`.
  The client's name stays only in "calls it" and in the route note, whose label says whose it is.
- In the parts, each step says `Server on your list: production`, plus "calls it" if that differs, or `Server name not
  checked (unsigned read)`. A signed step on a read-only entry adds `Your list has production as read-only.`
- **Last lines.** On a phone the first line can be off the screen, and the model's text stands next to the buttons. So a
  new `View.Closing` repeats the SERVER line (names cut at 160 bytes, `and 27 more`) and its warnings below all else.
  Both surfaces print it after the model's text (hosted: signers 3.4).
- **Counting.** `SERVERS (n)` counts the names on the list, each once. A name outside the list's grammar never gets into
  our own sentence: the removal card then says "On that server's own console", and the live list shows `not on your
  list: old-web`, where only the name is ever cut. If a signature is good for several names, the parts say `Your list
  has one of them as read-only.`
- **Buttons.** Approve gets a row of its own, then Deny; today Deny shares it
  (`src/signer/backend/telegram_v2.go:235-238`, `telegram_v2_legacy.go:164`). With the rule on it names the server and
  keeps today's capability: `✓ Approve on production (GATE UPDATE)`, `✓ Approve on 3 servers`, `✓ Approve production →
  backup-1 (SECRET TRANSFER)`, `✓ NOT ON YOUR LIST: remove the gate`. Several accounts of one machine: `✓ Approve on
  production and 1 more`. Only names are cut, to 24 bytes with `…`. With the rule off, and in the rows for a shorter
  validity, the texts stay.
- **Fit** (under 3900 bytes, `telegram.go:13-26,250`): the SERVERS line stays whole. Then come at most three "calls X"
  lines, as many as fit, and `⚠️ and 29 more names differ, see the parts.` (if none fits: `⚠️ 32 names differ, see
  the parts.`). With the rule off the names are the client's, and those that don't fit become `and 7 more, see the
  parts`. A key set change of 32 servers must always fit, because `sshgate keyset` sends 32 at a time.
- **Room.** The freeze keeps 250 bytes free on every card for the lines that a surface adds (record, pickup). So that
  the new lines refuse no request that fitted before them, a whole review may have 130 KiB, not 128. An older request
  with one server name of more than 2565 bytes no longer fits its card.
- The older key registration card says REPLACES in its headline (`hosted.go:49`) when it does, with the names that lose
  them; with the rule off they are the client's and stand in quotes. Tests: `TestCardServerLine` (both snapshot
  builders), `TestCardNameDiffers` (also a newline, non-ASCII letters), `TestCardUnlistedRemoval`,
  `TestCardNamesNotChecked`, `TestCardUsesListNameEverywhere` (every kind, with a differing client name),
  `TestCardClosingLines`, `TestApproveNamesServer`, `TestApproveHasItsOwnRow`, `TestLargestKeysetJobFitsTheCard`
  (extended: 32 longest names that all differ, rule on and off).
### 3.2 Enrollment
One server shows its keys on the card (first block). Several have them in the parts (second block):
```
ENROLL 1 SERVER on your signer's list:
NEW: web-1 · deploy@203.0.113.7:22
SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Check the host keys. On the server's own console, not over SSH, run:
grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -
The output must show exactly this 1 key. If it is missing, or there is another one, tap Deny.
Lines marked (DSA) or CERT don't count, unless their key is above.
ADDS transfer keys for web-1:
sshgate-xfer-box-x25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
sshgate-xfer-id-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
On the same console, as deploy, run: ~/.sshgate-gate/gate genkeys
It must print exactly these two keys. If not, tap Deny.

ENROLL 4 SERVERS on your signer's list:
⚠️ DIFFERENT HOST KEY: production (deploy). It was reinstalled, or something is posing as it.
NEW: db-1 (root), web-1 (deploy, read-only)
NO CHANGE: cache-1
Check the keys in each server's part. On each server's own console, not over SSH, run:   (the same command)
The output must show exactly the keys in that server's part, no more and no fewer. If not, tap Deny.
CHECKS TURN ON with this approval. After it, a server that is not on your list gets no signature.
⚠️ These will stop working until you enroll them: "old-db", "test" and 2 more.
⚠️ Recent requests used these names for other servers than your list does. If a machine still does, rename them there, or its requests are refused: "db".
⚠️ ENDS 1 live grant and 2 open requests: web-1, db-1.
```
The line for each change, suspicious ones first, in this order; then the other lines:
```
⚠️ DIFFERENT HOST KEY: web-1 (deploy). It was reinstalled, or something is posing as it.
⚠️ RENAMED: web-1 becomes front-1. If these are two machines, tap Deny: each needs its own host keys.
⚠️ HOST KEYS CHANGED: web-1. 1 added, 1 removed.
⚠️ SAME HOST KEY as production: web-1 (root). One machine, two accounts?
⚠️ LOOKS LIKE web-1: web-l (deploy). Check the spelling.
⚠️ USES transfer keys registered earlier as "staging": web-1. If "staging" is another account of the same machine, tap Deny and enroll it first. If you no longer use it, tap Deny and run: sshgate xfer-rotate web-1
⚠️ USES transfer keys registered earlier as "web-1": front-1.                              (its own old name, after RENAMED)
⚠️ REPLACES the transfer keys of web-1.
⚠️ REPLACES the transfer keys of production. The new ones come from web-1.
⚠️ DROPS the transfer keys of web-1: its host keys had different ones. Then run: sshgate xfer-rotate web-1
⚠️ DROPS the transfer keys of production, web-1: the host keys of web-1 had different ones. Then run: sshgate xfer-rotate web-1
⚠️ DROPS the transfer keys of web-1: its account changes. Then run: sshgate xfer-rotate web-1
⚠️ DROPS the transfer keys of production, web-1: the account of web-1 changes. Then run: sshgate xfer-rotate web-1
⚠️ ADDS transfer keys for production. They come from web-1.
⚠️ ADDS transfer keys for web-1. They come from production, which now has them under all its host keys.
⚠️ ADDS transfer keys for web-1.
⚠️ USES the transfer keys registered earlier for web-1.
OTHER ACCOUNT: web-1 was deploy, becomes root.
NOW TAKES WRITES: web-1 (deploy) was read-only.
NOW READ-ONLY: web-1 (deploy) took writes.
NEW ADDRESS: web-1 is now at 203.0.113.9:22.
USES the transfer keys registered earlier for web-1.
Checks stay OFF after this card.
```
- **Details.** A line that is on the list already has `ENTRY:` before its address, or `NO CHANGE:` if nothing changes. A
  read-only one ends in ` · read-only`. `REPLACES` heads its keys with `New transfer keys for web-1:`, `USES` with `Transfer keys of web-1:`. With
  several servers, the card also has `ADDS transfer keys for web-1.`, and each part has the whole check of its server.
- **Transfer keys of other servers.** `REPLACES … of production` names the servers whose keys go, the line's own only if
  it was on the list too. The same lines stand in the parts of the servers that they name. `ADDS` and `USES` for one
  server have the ⚠️ if it was on the list already. A read-only server gets no `Then run`: it takes no new keys.
- **Quotes.** An account or host with a character other than letters, digits and `._-@:$%` stands in quotes, or
  `root),web-2(root` would read as two servers; so does a name in ENDS that no list could have. Names that ENDS has no
  room for are counted: `… and 2 more.` A transfer key must have its one canonical form, or the card is refused: a
  person compares it with a console.
- **The check goes both ways:** with a key that the list lacks but the gate accepts, somebody could ask for the removal
  of that gate, or enroll the server under another name. So HOST KEYS CHANGED also prints the removed keys, next to the
  others: `REMOVED. These must NOT be in the output. If one is, tap Deny:`.
- **Transfer keys are always shown with their check,** also when a line `uses` them as its own. If they come from
  another account of the machine, the card only names it (2.7). The server has them only in private
  files, `~/.sshgate-gate/xfer-box.key` and `xfer-id.key`; `gate genkeys` prints the public halves
  (`src/gate/cmd/sshgate-gate/genkeys.go:66-75,107-117`).
- **Button:** the warning first: `✓ DIFFERENT HOST KEY: enroll 4 servers`, `✓ CHECKS ON: enroll web-1`, or both with a
  comma; `CHECK THE WARNINGS` for any other suspicious line; else `✓ Enroll web-1`. `View.Closing` repeats the `ENROLL`
  line and as many suspicious lines as fit, then `⚠️ 3 more warnings at the top of this card.` "Approve covers every
  displayed command" becomes "every server line". **After the tap:** `Approval: approved. The server list is saved.` or
  `Approval: approved, but NOT applied.` with `The list changed: ask again.`, `The signer could not save it: ask again.`
  or `The signer restarted: ask again.` Until there is an outcome: `Approval: approved. Not known yet whether the list
  was saved.`
- **Fit:** `NEW` and `NO CHANGE` names that don't fit become `and 7 more, see the parts`, or `NEW: 30 servers, see the
  parts`. No text says that the parts are above: they come after these lines in the first part and on the hosted page.
  Before that, the last lines give up their warnings. Other lines are never cut; if they don't fit:
  `request_too_large` (`telegram.go:311-336`), and the client sends smaller cards. Tests: `TestEnrollCardGolden` (each
  text, both surfaces), `TestEnrollCardShowsTransferKeys`, `TestEnrollCardRemovedKeys`, `TestEnrollCardLimit` (the
  largest card that fits, and the refusal of the next).

## 4. Mixed versions
- **v0.3 client, new signer.** Rule off: only the first and last lines and the button row change. Rule on: listed
  servers work, matched by fingerprint alone, because its jobs end in v1. A refused command job and a refused `sign`
  print the text (v0.3 `src/mcp/tools/sync.go:325`, `src/mcp/sign/client.go:279`); a refused grant or transfer prints
  only `invalid_request` and advice on transfer keys (`sync.go:302-313`). Its `sshgate add` adds the server and prints
  why the keys were not registered. It can't decode the claim reason `revoked` (v0.3 `wire.go:406-413`) and reports a
  bad answer, as since slice 1. Test: `TestV03ClientFrames`, with recorded v0.3 frames.
- **New client, v0.3 signer.** The client sends `server_lookup_v2` before any enrollment. "Unsupported kind"
  (`daemon.go:532`) or `not_found` (hosted) means: no enrollment, "upgrade the signer first". `sshgate add` then
  registers the transfer keys as today. Test: `TestAddFallsBackOnOlderSigner`.
- **Stored records** decode unchanged and have no `server_check`: they work while the rule is off and end when it turns
  on. Test: `TestOldRecordsEndAtTurnOn`. **No downgrade:** an older signer can't read the new fields and ignores the
  list. Extend `CHANGELOG.md:131-134`.

## 5. Open
- Only moving the list away turns the rule off. Until it is on, transfer keys register under any name, as today.
- How a phone shows a full card and a long button, and the card sizes, are taken from the code, not from a test.

## 6. Types and functions
JSON names are the field names in snake case, in this order (`IDPub` is `id_pub`). `o:` lists `omitempty`.
```go
// src/approvalplan/enroll.go
const KindEnrollServers Kind = "enroll_servers" // also: MaxEnrollServers = 32, MaxServerKeys = 8
const EnrollRationaleText, EventEnroll = "Server enrollment requested via sshgate CLI", "enroll"
// Also constants for the names of 2.6 (RefusalNotEnrolled ...) and the states of 2.3 (StateEnrollApplied ...)
type ServerEntry struct { Name, Account string; ReadOnly bool; Host string; Port int; Fingerprints []string }
type EnrollServer struct { ServerEntry; BoxPub, IDPub string; Effect *EnrollEffect } // o: BoxPub, IDPub, Effect
type EnrollServers struct { // o: all but Servers. A field of ApprovalDraft, ApprovalPlanV1 and FreezeInputs (o)
	Servers []EnrollServer; TurnOn bool; Checks string; StopsWorking []string; StopsMore, EndsGrants, EndsRequests int
	EndsNames []string; EndsMore int; Misnamed []string; MisnamedMore int } // at most 10 names each, as StopsWorking
type EnrollEffect struct { // o: all but Changes (values of 1.4, in card order)
	Changes []string; Was *ServerEntry; SharesKeyWith, LooksLike []string
	XferKeys, XferLabel, XferFrom, UsesBoxPub, UsesIDPub string // XferKeys: "adds", "replaces", "uses", "drops" (2.7)
	XferServers []string // the other servers whose transfer keys the line changes
	XferOldAccount bool } // dropped because the server's account changes
type CheckedServer struct { Step int; Names []string; CalledAs string; ReadOnly bool } // o: CalledAs, ReadOnly
type ServerCheck struct { Targets []CheckedServer; Digest string } // a field of ApprovalPlanV1 and FreezeInputs (o)
type EnrollOutcome struct { State, Reason string; At time.Time } // o: Reason
// Enrollment *EnrollOutcome: a field of R1Header, Summary (o in both) and Answer
type EnrollDone struct { Applied bool; Reason string } // a core Command. AdminCancel gets an optional Reason
type Refusal struct { Name, Text string } // an error, "Name: Text"; unwraps to a *CodeError with invalid_request
func RefuseListChanged() *Refusal // also RefuseListUnusable and RefuseClientTooOld: the fixed texts of 2.6
func ValidServerName(s string) bool // ServerEntry, EnrollServer (with its keys) and List get Validate() error
func CalledAs(raw string) string // the client's name in the form of 1.3
func (e *EnrollServers) ValidateCard() error // with the signer's fields. Both: for a stored card snapshot
func (c *ServerCheck) Validate(steps []int, removes bool) error
func ParseRefusal(message string) (name string, ok bool)
// src/serverlist (ap is approvalplan). Every error is an *ap.Refusal, except that of List.Validate (for the log)
type List struct { On bool; Entries []ap.ServerEntry } // sorted by lower-case name
type Target struct { Step int; Name, Account, Fingerprint string; ByFingerprint, RemovesGate bool }
type XferKeys struct { Label, BoxPub, IDPub string }
type Keys func(fingerprint string) (XferKeys, bool) // nil: this signer keeps no transfer keys
type OpenRecord struct { Grant bool; Check *ap.ServerCheck; Targets []Target }
func Targets(job *ap.CommandJob, grant *ap.StandingGrant, transfer *ap.Transfer, pickup bool) []Target
func SignTargets(l List, in []ap.LegacySignInput) ([]Target, error) // rule on: may be client_too_old (1.3)
func Lookup(l List, targets []Target) (*ap.ServerCheck, error) // nil, nil only while the rule is off
func Holds(l List, was *ap.ServerCheck, targets []Target) error
func Enroll(l List, req ap.EnrollServers, keys Keys, recent []Target, open []OpenRecord) (
	card ap.EnrollServers, after List, err error) // recent: approved only, newest first. Reads the client's fields of req
func Answer(l List, keys Keys, e ap.ServerEntry) (listed bool, listedAs string, nameTaken, differs, details bool) // 2.4
func Fingerprints(l List, fingerprint string) []string // all those of the entries that have it (2.7)
func SavedKeys(card ap.EnrollServers) map[string]XferKeys // by fingerprint; a zero value: the keys go (2.7)
func SameEffect(card, now ap.EnrollServers) bool // also: func Suspicious(e ap.EnrollEffect) bool
func Remove(l List, name string) (after List, found bool)
// src/approvalwire/servers.go: ServerLookupRequest and ServerReportRequest (ApprovalProto, Kind, Servers or Reports)
const KindServerLookup, KindServerReport = "server_lookup_v2", "server_report_v2"
type ServerQuery struct { Name, Account string; ReadOnly bool; Host string; Port int; Fingerprints []string }
type ServerLookup struct { Checks, TransferKeys bool; Servers []ServerState } // o in Response, as the report's answer
type ServerState struct { Listed bool; ListedAs string; NameTaken, Differs, Details bool } // o: all but Listed
type ServerReport struct { Account, Fingerprint string; KeyIDs []string } // answer: ServerReportAnswer{Stored []bool}
// src/approvalreview: ReviewSnapshot gets Check, Enroll, Replaces []string (o); LegacyRequest: Check, Replaces; View:
// Closing []string; BuildPreparedSignSnapshot: a parameter, as LegacyMeta is stored (daemon_approvals.go:996)
// src/mcp/sign/approval_client.go (aw is approvalwire)
func (c *ApprovalClient) ServerLookup(ctx context.Context, servers []aw.ServerQuery) (aw.ServerLookup, error)
func (c *ApprovalClient) ServerReport(ctx context.Context, reports []aw.ServerReport) ([]bool, error)
```
