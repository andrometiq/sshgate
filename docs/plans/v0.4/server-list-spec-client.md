# v0.4 slice 3, client spec: enrolling, denials and reported key ids (steps L5 and L6)

Status: built and shipped in v0.4.0 (steps L5, L6, and L7 are all built, matching `server-list-plan.md`). Code read at `564741a`. The rules
come from `server-list-plan.md` ("the plan"), types and wire texts from `server-list-spec-core.md` ("core"), the
signer side from `server-list-spec-signers.md`. Short paths: `tools/`, `sign/`, `jobplan/` and `ssh/` are in
`src/mcp/`, `cli/` is `src/cli/cmd/sshgate/`, `gate/` is `src/gate/cmd/sshgate-gate/`.

## 1. Can the client read a server's host keys through the gate? Yes
The command is `grep -h . /etc/ssh/ssh_host_*.pub`, one unsigned read per server.

**Proven by running,** as an ordinary user on one Linux machine with four host keys, without any server:
- The gate built from this tree and the shipped v0.2.0 gate (`dist/gate`) both ran it as a read in the kernel jail: exit
  0, output byte-identical to a direct read, no redaction marker. The new gate did so with a pinned jail and no network
  too. The older gate matters: people enroll before they update their gates (section 7).
- `ssh-keygen -lf` and a loop over the files are writes for the classifier. So the client works out the fingerprints.
- The redactor changed none of 100,000 ed25519, 90,000 ECDSA and 60,000 RSA lines (up to 4096 bits, mostly random
  numbers of that size), whole or split in two. **It cut 2,999 of 3,000 RSA-8192 lines:** it looks back only 1024 bytes
  for the key type (`src/redact/scanner_generic.go:180-198`).

**Only read in the code:** `cat` and `grep` are reads (`src/classify/classifier.go:447,465`); the jail allows reading
below `/` (`src/gate/confine/landlock_linux.go:52-56`). The gate accepts a signature for any key that parses in the same
files and skips the others (`src/hostkey/load.go:10-14,30-34`), so this read shows the set that counts.

**The alternative: ask the SSH handshake for each key type** (not run). It proves that the server holds the private
keys; the read doesn't. But it needs one connection per type, the client refuses a second type as a changed host key
(`ssh/known_hosts.go:55-58`, `ssh/client.go:94-99`), and it misses keys that sshd doesn't offer but the gate accepts.
**Chosen: the read.** So a hostile server can print another's key. **Who a server is, only its stored host key says,**
the one that the handshake has verified. The other keys go on the card for the person to compare, and never decide that
a server is listed, under which name it is sent, or that a name is free (2.2).

**From the output to `fingerprints`:**
- At most 64 KiB, 30 seconds, 8 servers at a time, as for the key set check (`tools/keyset_ceremony.go:35-38,266-300`).
- Each line that parses gives one fingerprint, by the gate's own function (`src/hostkey/fingerprint.go:40`). Other lines
  are skipped. A non-zero exit is fine if a key came: one unreadable file must not hide the rest.
- **Left out:** host certificates (`ssh-keygen` prints another fingerprint for them than the gate uses) and `ssh-dss` (a
  new `ssh-keygen` skips it), unless the DSA key is the stored one. Also types that `x/crypto` can't parse: OpenSSH 10.6
  adds an `ssh-mldsa44-ed25519` host key, which `ssh-keygen` prints (seen in the VM, 24 Dec 2026). A request with such a fingerprint is refused, which
  is the safe side. The card says that such lines don't count (core 3.2).
- The stored fingerprint (`src/mcp/registry/servers.go:71-73`) must be among them. If the redactor cut a line, the
  stored one is added, because the handshake has shown it.
- Tests: `TestHostKeyReadIsARead` (classifier and redactor, each key type), `TestHostKeysFromOutput` (garbage,
  certificate, DSA, cut line, too long, exit 2), and a read through a real gate in the end-to-end test.

## 2. `sshgate servers`
### 2.1 Place
`sshgate servers enroll [name...]` and `sshgate servers check [name...]`. Names are aliases in `servers.json`; an
unknown one gives exit 1 before anything is asked: `unknown server "x": it is not in <path>`. So does an empty
`servers.json`: `No server is registered in <path>. If you expected some, check that path.` `cli/servers.go` calls
`tools.ServersCommand` (as `cli/keyset.go:20-65`) in `tools/server_enroll.go`.
### 2.2 `enroll`: what goes on a card
1. Read the host keys of the chosen servers: the named ones, or all, read-only ones too.
2. Ask `server_lookup_v2` about them, each a whole entry with its address and always under its own alias, 32 at a time,
   but never about a name outside the list's grammar: that refuses the whole question (core 2.4). An older signer: `The
   signer is older than v0.4 and keeps no server list. Update the signer, then run this command again.` If the hosted
   server behind the forwarder is the older one, both places say `signer server`. Other errors: as `signingKeysRefusal`
   (`tools/keyset_ceremony.go:164-184`), a named refusal in the signer's words, and for the rest `The signer did not say
   which servers are on its list: <cause>. Check the signer, then run this command again.` No card, exit 1. If a server
   shows several keys and they aren't exactly those of one entry, a second question asks about each key alone. `listed`,
   `listed_as` and `name_taken` then come from the answer about the stored key.
3. Sort by alias and check each line alone first, so that a bad one doesn't refuse the others (as `:700-707`).

| Lookup says | Without names | Named |
|---|---|---|
| `listed`, nothing differs | done | done |
| `listed`, only `details` | done: they allow nothing | sent; the card says what is new |
| not listed, or `listed` and `differs` | sent | sent |
| `listed_as` another name | done: `on the list as production` | sent; the card says RENAMED |
| `listed_as` another name and `differs` | sent under the listed name: no rename | sent; the card says RENAMED |
| not listed, `name_taken` | **not done** | sent; the card says DIFFERENT HOST KEY or OTHER ACCOUNT |
| `listed`, `name_taken` | not done: the signer refuses the card (core 1.4) | not done |
| not listed, but another key that it shows is in one entry | **not done** | sent; RENAMED or HOST KEYS CHANGED |
| the same, and `name_taken` by a third server | not done: the signer refuses the card | not done |
| the keys that it shows are in two or more entries | not done: the signer refuses the card | not done |

The last row that fits counts. **Why a taken name must be named:** a second login may use it for another machine, and
its whole-file run must not take the name from the first. **Why a server that shows a listed server's key must be
named:** it may be posing as that one. In the honest case the list knows the server by a key that this machine doesn't
use. The card for it replaces the listed entry, and says so: `RENAMED` if the name is another one, and `HOST KEYS
CHANGED` with the stored key as added. `sshgate add` counts as naming only for a taken name, and only for the server that it adds.
**Not done, with the text after the name:**
```
unreachable: "dial tcp: i/o timeout"
it showed no host key (exit 2)
no host key is stored for it. Remove it from servers.json, then run: sshgate add
it doesn't show the host key that this machine knows it by. Signed commands fail there too. If its sshd uses a HostKey from another folder, copy that .pub file to /etc/ssh/ssh_host_extra_key.pub on its own console
it is known here by a host certificate, which can't be compared on a card
it has more than 8 host keys
its name can't be on the list: only letters, digits and . _ @ - : with a letter or digit at both ends. Rename it
web-1 and web-old have the same host key and account. One server: remove one name. Two: each needs its own host keys
the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll web-1. If not, give this one another name in servers.json, then run: sshgate servers enroll <the new name>
it is still on the list as web, and the name can't be changed now: unreachable: <cause>
it shows the host key that this machine knows web-1 by. One server: remove one name. Two: this one may be posing as web-1
web-1 and web-2 show the same host key, but this machine knows neither by it. One server: remove one name. Two: each needs its own host keys
Web-1 and web-1 would be one name on the list. Rename one of them
its entry in servers.json can't be used: account must be 1..64 plain ASCII bytes
it is on the list as front-1, and the list has another server as web-1. Rename one of them
it shows a host key that the list has for db-1, but this machine knows it by another one. It may be posing as db-1. Only if the two are one server, run this, and compare the card with db-1's own console: sshgate servers enroll web-1
it shows a host key that the list has for db-1, and the list has another server as web-1. It may be posing as db-1. If the two are one server, call it db-1 in servers.json too
it shows host keys that the list has for db-1 and web-1. It may be posing as one of them. If all are one server, take all but one off the list: /servers in Telegram, or the servers page
it was on a card of this run already, and the list has changed since
```
- **To send:** `to enroll, 3 host keys`, or `to enroll under its name on the list, production, 3 host keys`. If it was
  named and shows a listed server's key: `to enroll, 3 host keys. The list has production with some of them: the card
  changes that server and renames it`, without the last three words if the name stays. **Done:** the texts of 2.6.
- **A server that can't be read** is asked about with its stored fingerprint. If the list has it, it is done: `on the
  list, but not compared: <cause>`. The person must hear which servers would get no signature, and this one does.
- **No stored fingerprint** (old entries): signed steps are refused today as well (`src/approvalplan/plan.go:409-412`).
- **Two names for one key and account** are looked for in all of `servers.json`, before it is cut into cards: on two
  cards the second would look like a rename. Both are left out if they have the same stored key, if each shows the
  other's stored key, or if both show a key that is stored for neither. A server that alone shows the other's stored key
  is left out alone: else it could keep the other one off the list.
- Two names that differ only in the case of A to Z are left out too. A name that the list can't have takes none.
- Tests: `TestEnrollPicksServers` (the first seven table rows, both columns), `TestPrintedKeysDecideNothing` (the other
  rows, `check` and `add`, with the card's warnings), `TestPrintedKeyBlocksNobodyElse`, `TestEnrollLeavesOut` (each text
  about one server), `TestEnrollDuplicateAcrossCards`, `TestEnrollNamesFoldLikeTheList`, `TestEnrollOlderSigner`.
### 2.3 Cards, and when the rule turns on
- **One loop, for `servers enroll` and `sshgate add` alike:** read `servers.json`, and the host keys that this run
  doesn't have yet, until none is missing; ask the list about every server of the run; place them all from scratch
  (2.2); send one card; start again. It ends when nothing is left to send, or when a card is not saved. A card can be
  open for an hour, and other logins enroll meanwhile, so nothing worked out before a card counts after it. Only this is
  kept: the host keys that were read, which servers were on a saved card, which are too large, how many fit on a card,
  and what was said.
- **Each server goes on one saved card of a run at most.** At most one more card only turns checks on; it carries no
  transfer keys. A server that another login takes off the list or changes after its card is not asked for again.
- **What a person was told and is no longer so gets a new line,** under `This has changed:`, with the texts of 2.2. So
  do servers that are new in `servers.json`; for one that is gone the text is `no longer in servers.json`.
  ```
  This has changed:
    db-9: on the list
    web-3: to enroll, 1 host key
  ```
- 32 servers to a card (`MaxEnrollServers`), one card at a time. If the signer answers `request_too_large`, nobody has
  seen the card: the next one holds half as many, and the command says once `The signer can't show so many servers on one
  card. Asking for fewer at a time.` After a saved card the number doubles again. One server that is too large alone is
  not done, with the signer's text, and the next card holds 32 again. A card that only turns checks on tries the next
  listed server then. `card 1 of 3` counts the cards that a person was
  asked about, and those still to come if nothing changes.
- **If `servers.json` can't be read during a run,** no further card goes out: it can't be known which servers would lose
  their signatures. The text is `servers.json can't be used: <why>`.
- **Without names, the last card always carries `turn_on`** if checks are off. If no server needs a line, one that
  is on the list under this name and could be read carries it; so a run after a lost last card finishes the job. If no
  server can go on a card, checks stay off: `No server can go on a card.` A run that leaves checks off ends with `Checks
  are still off. To go on: sshgate servers enroll`.
- **With names, the rule stays as it is.** If it is off, the command ends with `Checks are still off. To enroll the rest
  and turn them on: sshgate servers enroll`.
- **Before the first card that leads to turning on,** the terminal names every server in `servers.json` that takes
  writes and is not covered: neither on a card of this run, nor on the list under a usable name in an entry that no card
  of this run takes away. It says so again if that has changed. `This turns checks on. After it these get no signature
  until you enroll them: db-9`, or only `This turns checks on.` Read-only servers get none anyway. The card names only
  what the signer has seen.
- **Validity: one hour** (the bounds allow it, `src/approvalplan/bounds.go:23-25`). Other synchronous requests ask for
  300 seconds (`tools/sync.go:27`), too short to open 32 consoles. A signer may shorten it.
- Tests: `TestEnrollBatches` (1, 32, 33, 65), `TestEachCardIsPlannedAnew` (what others do while a card is open, for both
  commands), `TestEnrollHalvesLargeCard`, `TestTooLargeServerSplitsLittle`, `TestTurnOnOnlyOnLastCard`,
  `TestTurnOnNamesUncovered`, `TestTurnOnWithoutLines`, `TestEnrollAccountsOfOneMachine`,
  `TestUnusableServersFileStopsTheRun`, `TestDeclinedKeysAreNotDone`, `TestTurnOnIsSaidOnlyWithItsCard`, `TestNamesLeaveRuleAlone`, `TestEnrollValidity`.
### 2.4 Waiting, and what the answers mean
- It uses `newSyncJob`, `submit` and `wait` (`tools/sync.go:68,236,353`), but not `execute` (`:189`), which stops after
  310 seconds. Claim token and coordinator are emptied, as for grants (`tools/request_grant.go:105-109`). It waits until
  the request expires. After "approved" it asks again for up to 30 seconds until `enrollment` is there.
- **After every card, however it ended, it asks the lookup about all servers of the run,** as a card can also take an
  entry from another server. **That answer is the result;** the ending only gives the reason, as in `changeKeysets`
  (`tools/keyset_ceremony.go:689-694`).
- **What the list says is told only as it was read after the last card.** If that question got no answer, or Ctrl-C came
  first, the command says nothing about checks or missing servers, but: `The signer's list was not read after the last
  card. To see what it says now: sshgate servers check`, exit 1.
- `On the signer's list now:` names the servers of the card, one with another name there as `web-1 as production`.
- **Every ending but `applied` stops the command.** Servers from earlier cards stay enrolled, and the same command goes
  on from there. It never sends a new card by itself: a person who declined must not be asked again.
- **The text** is `Nothing from this card was saved:` and then: `it was declined.` · `it expired before anyone approved
  it.` · `the signer's list changed after the card was made.` (`list_changed`) · `the signer could not save the list.`
  (`write_failed`) · `the signer restarted.` (`restart`) · `it was canceled.` · `the signer could not ask anyone for
  it.` · for `enroll_refused` the signer's own text, without its name.
- **If the end isn't known** (lost answer, no outcome, signer gone) it makes no such claim: `The signer's answer did not
  arrive. If the card is still open, it can still be approved, and then it counts.` The same holds after Ctrl-C. If the
  signer says `applied` and its list doesn't show it: `The signer says that it saved this card, but its list does not
  show that. To see what it says: sshgate servers check`. If no card could be made: `No approval was asked for: <cause>`.
- Tests: `TestEnrollEndings` (each text), `TestEnrollLostAnswer`, `TestStateIsReadAfterTheLastCard`,
  `TestEnrollApprovedWithoutOutcome`, `TestEnrollStopsAfterDeclinedCard`, `TestEnrollRunAgainGoesOn`.
### 2.5 Output and exit codes
```
Reading the host keys of 3 servers...
  db-1: to enroll, 3 host keys
  db-9: not done: unreachable: "dial tcp: i/o timeout"
  web-2: to enroll, 3 host keys
This turns checks on. After it these get no signature until you enroll them: db-9
Asking for approval, card 1 of 1: db-1, web-2
Before you approve, compare the host keys on the card with each server's own console. Waiting until 15:04.
You can stop this command: the card stays open, and an approval still counts.
On the signer's list now: db-1, web-2
Checks are on: a server that is not on the list gets no signature. Not enrolled yet: db-9
Run "sshgate servers enroll" on every other machine and login that uses this signer.
```
- **The fingerprints are not printed.** Terminal and card come from the same machine, so comparing them proves nothing.
  Of what a server wrote, only an SSH error is printed, quoted (as `tools/keyset_ceremony.go:302-304`).
- **Exit 0:** nothing is left to do for any chosen server and, without names, checks are on; for `check` every one must
  also have been compared. **Exit 2:** wrong arguments. **Exit 1:** the rest, as above for db-9.
- Tests: `TestServersOutputGolden`, `TestServersExitCodes`, `TestServersPrintsNoFingerprint`.
### 2.6 `check`
It reads the host keys, asks the lookup and sends the key ids (4.2). It asks for no approval. Per server: `on the list`,
`on the list as production`, `on the list, with another address or read-only setting`, `NOT on the list`, `on the list,
but changed`, `on the list as production, but changed`, or a text of 2.2. Then whether checks are on (`Checks are off:
the signer signs for any server name.`), and the command: `To enroll what is missing or changed: sshgate servers enroll
web-1`, with the names that need it (not for `details`). Without names if one of them has another name on the list,
because naming it would rename it. If checks are off and no server was named: `To enroll every server and turn checks
on: sshgate servers enroll`. It can't say what changed (core 2.4); the card does. Test: `TestServersCheck` (each text;
no draft is submitted).
### 2.7 Several logins on one signer
Each login has its own `servers.json` and runs `enroll` once. Servers that are already listed need no card, also under
another name. **The first login turns the rule on, and servers that only the others use then get no signature until they
are enrolled.** So the upgrade steps say: all logins in one sitting. A login that reaches a server by another address
needs no card either. Test: `TestSecondLogin` (listed, other name, taken name, new server, other address).

## 3. `sshgate add`, transfer keys and revoke
### 3.1 The end of `sshgate add`
All three ways to register a server end in the same step: fresh (`tools/provision.go:519`), recovery of a live gate
(`:603`) and repair (`:715`). `runAdd` calls it after `Provision` has returned (`cli/main.go:242-300`), so no lock is
held on the server while a person decides. Only a fresh add of a server that takes writes has keys (`:205-210`).

| The signer | What happens | Cards |
|---|---|---|
| any, and the server was added with `--read-only` | asks for nothing; prints `sshgate servers enroll web-1` | 0 |
| can't be reached | `The signer's list was not read: <cause>`, and the command for later | 0 |
| older | transfer keys go out with a registration that names no account | 0 or 1 |
| checks off | the whole `servers.json` as in 2.2, the new server first, with its keys | 1 per 32 |
| checks on | this server and its transfer keys, as if it was named | 1 |
| already has it, also under another name | not on a card, no rename; new keys go out with a registration | 0 or 1 |
| has another server with a host key that this one shows | not on a card, with the text of 2.2 | 0 or 1 |
- **With checks off,** the last card carries `turn_on` only if, when it is sent, every server that takes writes is on
  the list as the card leaves it, or on this card (2.3). So it is worked out again before each card. Otherwise `add`
  names the servers that are not on the list by then and says: `Checks stay off. To turn them on, run: sshgate servers
  enroll`. Adding one server must not stop another. They are named so: `Not on the signer's list: db-9`. If the new
  server can't go on a card, no other one is asked for.
- **The transfer keys go out once,** on the card that enrolls the server. Newer ones may have come since.
- **The texts:** `Not on the signer's list: <cause>`, `The signer's list was not read: <cause>`, or for a listed server
  that no card can hold `No card goes out for web-1: <cause>`. Then `To enroll it later: sshgate servers enroll web-1`,
  without the name if it has another one on the list, as naming it would rename it. The line is left out if the cause
  ends with this command, or if the list can't have the name or the entry. · `A read-only server needs no signature. To
  put it on the signer's list too: sshgate servers enroll web-1` · `web-1 is already on the signer's list`, or `… as
  production`. If the list has it with other host keys, it goes on a card under its listed name. · `web-1 is no longer
  in <path>`.
- **If the list could not be read after the last card,** `add` ends with the text of 2.4 instead of all this. The cause
  comes first, without "run this command again", which would add the server twice: `The signer did not say which servers
  are on its list: <cause>`.
- **If a server can't go on a card** and the signer takes its keys all the same (checks are off, or it is listed by
  another name), they go out with a registration (3.2).
- **Exit 0 whatever becomes of the card,** as today (`cli/main.go:302-323`): the server is added. If the card didn't go
  through, it prints the line for later, and for new transfer keys `The server is added; to enable transfers, run (it
  enrolls the server too, if the signer needs that):` with today's `xfer-register` line. While checks are on, the line for
  later names that command instead of `servers enroll`: a server that is added again after a revoke can still have its
  old transfer keys on the signer, and the card of `servers enroll` would show those.
- A signer without transfer keys (hosted, `transfer_keys: false`): they stay out of the line, and the command says
  `This signer keeps no transfer keys, so no transfers with web-1 are possible.`
- **Cost:** a server that takes writes stays at one tap, a read-only one at none.
- Tests: `TestAddEndings` (each row, all three ways), `TestAddReadOnlyAsksNothing`, `TestAddTurnsOnOnlyIfAllCovered`,
  `TestAddLeavesNoServerBehind` (every way to lose one between two cards), `TestAddNamesTheRightCommand`,
  `TestAddSendsTransferKeysOnce` (also after they were rotated), `TestEachCardIsPlannedAnew`,
  `TestAddHostedSecondQuestionFails`, `TestAddFirstEnrollmentCoversAll` (the seventh server of plan §10),
  `TestAddCardLostKeepsServer`, `TestAddFallsBackOnOlderSigner`, `TestAddHostedKeepsKeysOut`, `TestAddedAgainAfterRevokeWithALapsedCard`.
### 3.2 `xfer-register` and `xfer-rotate`
Rules and tests are in `transfer-keys-spec.md` 6 and 9. In short: `PlanXferKeys` (`tools/xfer_enroll.go`) asks the
lookup before anything changes on the server, and ends the command if the signer would refuse the keys. Else it says how
they go out: with a registration that names the account, with one that names none (older signer), or on the enrollment
card of a server that the list lacks. If the server leaves the list after that, `describeSignerError` prints the signer's
sentence without its prefix, and `xfer-rotate` names the command that finishes. Test: `TestXferNotEnrolled` (both).
### 3.3 Revoke: the entry stays on the signer's list
- `sshgate revoke` only prints (`tools/deprovision.go:49-51`). It gets a step before the tier note (`:121`): `STEP 3: if
  the signer has a server list, take the server off it: /servers in Telegram, or the servers page. Leave it there if you
  will add the server again: then the card tells you if its host key is different.`
- `revoke_server` works for an unlisted server (core 1.3) and adds a sentence to `message`
  (`tools/revoke_server.go:77`): `The server may still be on the signer's list; the user can remove it there:
  /servers in Telegram, or the servers page.` No new field, no agent path to the removal. A read-only server stays refused on the client (`:60-63`).
- Tests: `TestRevokeGuideNamesList`, `TestRevokeServerMessageNamesList`, `TestRevokeUnlistedServer`.

## 4. `sshgate keyset`, and the reported key ids
### 4.1 Unlisted servers stay out of the batches
- `changeKeysets` already drops servers it can't ask for and notes why (`tools/keyset_ceremony.go:700-707`). Then comes
  one question to the lookup, with the stored fingerprints. If checks are on, a server is dropped if it is not `listed`,
  or its name is taken or outside the grammar: `not asked for: it is not on the signer's list`, or a text of 2.2. It
  shows under `Not done` with this reason: exit 1. A server that needs no change stays done.
- If the lookup can be asked about none of them because of their names, it is asked about another server of the file:
  the answer also says if checks are on. So such names don't stop the servers after them.
- The closing text gets `Enroll these first: sshgate servers enroll db-2 web-4`, each name whole, as this command takes
  it. Older signer or checks off: as today.
  Any other lookup error: `No approval was asked for: …`, exit 1. If the list changes after the lookup, the refusal ends
  the run, as a declined card does today (`:730-733`). Tests: `TestKeysetLeavesUnlistedOut` (init and prune, 33
  servers), `TestKeysetUnlistedButDone`, `TestKeysetTakenName`, `TestKeysetUnaskableServersAlone`,
  `TestKeysetNamesLongServersWhole`, `TestKeysetOlderSignerNoList`, `TestKeysetLookupFails`.
### 4.2 Reported key ids (L6)
- `SSHGATE_KEYSET_STATUS` already gives the ids of the keys that a gate accepts (`tools/keyset_ceremony.go:307-317`).
  They are sent with the account and the stored fingerprint, and nothing else. There are no other probes.
- **When:** at the end of every `sshgate keyset` command that got as far as checking the servers, from the last check of
  each server, and in `sshgate servers check`. Only for servers that take writes. `servers check` asks only those that
  it reached and that are on the list, after its lines about them. A gate names its keys by id only, so `check` gets
  the signer's keys to check the digest. 32 reports go in one request.
- No report if the answer isn't usable: a gate before v0.4 (exit 77, `:323`), another account, a digest that doesn't
  fit. Then `--rotate-key=destroy-old` lists the server, which is the safe side.
- Output: `Key ids reported to the signer: 5 of 6 servers.` or `The signer took no key ids: <cause>.`; nothing for an
  older signer. With no key id to send, nobody asks the signer, so then an older one gets the first line too. The exit
  code never changes. The second number is every server of the command that takes writes; the first is what the signer
  stored, so an unlisted server is only in the second. If a later request fails, both lines are printed.
- `prune --force-prune` with servers left over prints `--rotate-key=destroy-old --force` (`:651-667`). The instruction
  to run `prune` on every other machine and login stays (`:663`). Tests: `TestKeyReportFields`,
  `TestKeyReportAfterLastCheck`, `TestKeyReportNeverChangesExit`, `TestForcePrunePrintsForce`,
  `TestServersCheckReportsKeys`.

## 5. The two denials
```
server_not_enrolled    escalate_to_human, not retryable
The signer only signs for servers on its own list, and a server in this request is not on it. Nothing was signed.
1. Ask the user to run `sshgate servers enroll <alias>` in their own terminal and to compare the host keys on the
   card with the server's console. Do not run it yourself, also not from a shell.
2. Do not try another alias or another way to this server. Plain reads still work.
3. When the user says that it is done, send the request again.
server_name_mismatch   escalate_to_human, not retryable
On the signer's list this name belongs to another server or account. Nothing was signed.
1. Stop and tell the user: servers.json may be out of date, the server may be reinstalled, or this may be an attack.
2. Ask them to compare servers.json with /servers in Telegram, or with the servers page. Only they can put it right.
3. Do not rename, add or enroll anything, and do not try other names.
```
`server_list_changed` maps to the class `approval_canceled`, `server_list_unusable` to `signer_unreachable`,
`client_too_old` to `signer_incompatible`. One helper, `refusalDenial`, does this everywhere. The error text is the
signer's sentence, which names the servers. It comes before any tap, so no lookup is needed first.
- **`run`, `run_batch`, `transfer`, `request_grant`, `update_gate`, `revoke_server`:** v2 submit answers
  `invalid_request` with the text. `refused` tries `ParseRefusal` before its three `invalid_request` cases
  (`tools/sync.go:312,319,324`), whose advice is about transfer keys and old signers. `run_batch` keeps its form:
  `denied: true` and the text in `reason` (`tools/run_batch.go:294-297`).
- **A card that was open when the list changed:** canceled. `wait` (`tools/sync.go:430`) says `was canceled because the
  signer's server list changed`. **Approved, not signed yet:** claim answers `revoked`; it maps to
  `approval_canceled`, and the text (`:503-504`) becomes `a person revoked it or changed the signer's server list`.
- **Network reads:** the older `sign` answers `"error"`. `sign.Client` returns it as an `*approvalplan.Refusal`
  (`sign/client.go:256,279`), and `denialForSignErr` learns it (`tools/run.go:620-638`). `tools/netroute.go:74` stays.
- **Async jobs** end with the bare code `invalid_request` (core 2.6). The tool can't ask the lookup: the executor's
  answer names no servers (`src/executorwire/response.go`), and the signer has no record of a refused job. So
  `renderExecutorJob` fills the empty `hint` (`tools/await_approvals.go:58,312-315`): `The signer refused this request
  and nothing ran. A server in it may be missing from the signer's list. Ask the user to run: sshgate servers check`. The
  text of `await_approvals` shows a hint whatever the job's status is: such a job has no `result_status`.
- Tests: `TestRefusalDenial`, `TestRefusalEveryTool` (each name), `TestRefusalBeatsTransferAdvice`,
  `TestNetworkReadRefusal`, `TestAsyncRefusalHint`, `TestAwaitApprovalsTextHasTheRefusalHint`,
  `TestCanceledByListChange`, `TestRevokedTextNamesList`.

## 6. What stays, and the guard
- **The 13 tools, their inputs and their output fields stay.** `list_servers` reads only the local registry
  (`tools/list_servers.go:45-70`). `status` shows nothing of the list: the denial says it when it matters. Tests:
  `TestServe_RegistersExactlyAgentTools` (`src/mcp/server_test.go:196`), and new `TestListServersAsksNoSigner`.
- **No tool can enroll.** `TestNoToolSubmitsEnroll` (core 2.1) goes beside `TestNoMCPToolReachesKeyset` and uses its
  helpers (`tools/keyset_unreachable_test.go:25-52`): no served tool speaks of enrolling, and nothing that the server
  uses reaches `ServersCommand`, `EnrollAddedServer`, `ServersCeremony`, `BuildEnrollServers` or `KindEnrollServers`,
  while `runServers` and `runAdd` do. The search goes by name, so nothing else may have these names, and `execute` and
  `wait` must not mention the kind (one more reason for 2.4). `Lookup` and `Report` are functions in the ceremony
  structs, like `SigningKeys` (`tools/keyset_ceremony.go:56-61`), not in the `ApprovalClient` interface of the server.
- The guard covers the tools only. An agent with a shell under the same login can run the command; there the tap is the
  control (plan §5), and the documents tell agents not to run it.

## 7. Documents and upgrade
- `docs/install-step-by-step.md`: a new step between the account names and the gate updates (`:860-877`); "Going back";
  enrolling before a key change; what `destroy-old` checks (`:1029`).
- `docs/THREAT-MODEL.md`: `:794-800` says that no signer can check the alias, true only while checks are off;
  `:743-747`, `destroy-old` now names servers that `prune` missed; new: what a wrongly approved enrollment does, and
  that a client can propose a wrong key.
- `AGENTS.md`: `sshgate servers` is for people only (`:123-130`), the denials (`:154-162`), transfers (`:200-203`).
  `skills/debugging-remote-servers/SKILL.md:387-419`: two rows. `commands/`: `run.md:170-173`, `run_batch.md:192-195`,
  `revoke.md`, `setup.md:571-586`.
- `README.md:253-256`, `INSTALL.md:277-284`, `docs/design.md:459-462`, `src/signer-server/README.md:223`: what `sshgate
  add` asks for; its `:231`: `/v1/sign` while checks are on. `docs/approval-architecture.md:115-117`, `CHANGELOG.md`:
  order, downgrade.

**Upgrade to v0.4:** signer, client programs and account names as in slice 2; **new: `sshgate servers enroll`, one
command per login and one tap per 32 servers;** then the gate updates, one tap each, as in slice 2.
- One login with six servers: **one command and one tap more** than without the list. A second login with the same
  servers: one command, no tap. A read-only server has no tap at `add` and one line on the next card. No stored
  fingerprint: one edit and one `sshgate add` more.
- Without it nothing breaks: cards say `SERVER NAMES NOT CHECKED`, and the next `sshgate add` starts it. It comes before
  the gate updates, so that their cards show the names of the list. Open requests and grants end; the card counts them
  (`ENDS`).

## 8. Open
- Done: a server whose sshd offers a host certificate is now stored by the key inside it (`ssh/known_hosts.go`,
  `HostKey`), so it can be enrolled. Only an old `servers.json` entry with a certificate's fingerprint still can't (2.2).
- The read was run on one machine. The end-to-end test should repeat it on every distribution it uses.

## 9. Types and functions
```go
// src/mcp/tools/server_enroll.go and denial.go (ap is approvalplan, aw is approvalwire)
type ServersCeremony struct { Runner *Runner; Out io.Writer // Lookup and Report: KeysetCeremony gets them too
	Lookup func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error)
	SigningKeys func(context.Context) (SigningKeys, error) // for check; nil, or a nil Report: nothing is reported
	Report func(context.Context, []aw.ServerReport) (stored []bool, err error) }
func ServersCommand(ctx context.Context, c ServersCeremony, verb string, names []string) int
type AddedServer struct { Alias, BoxPub, IDPub string }
type AddedEnding int // AddedDone, AddedRegisterKeys (the CLI registers the keys), AddedNotDone
func EnrollAddedServer(ctx context.Context, c ServersCeremony, added AddedServer) AddedEnding
const VerdictServerNotEnrolled, VerdictServerNameMismatch = ap.RefusalNotEnrolled, ap.RefusalNameMismatch
func refusalDenial(message string) *Denial // nil if the message is no refusal
// src/mcp/jobplan/enroll.go and src/cli/cmd/sshgate/servers.go
func BuildEnrollServers(options DraftOptions, servers []ap.EnrollServer, turnOn bool) (ap.ApprovalDraft, error)
func runServers(args []string) int // seams: serversCommandFn, enrollAddedFn
```
