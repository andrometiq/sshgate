# v0.4 slice 3, client spec: enrolling, denials and reported facts (steps L5 and L6)

Status: spec, no code yet. Code read at `564741a`. The rules come from `server-list-plan.md` ("the plan"), types and
wire texts from `server-list-spec-core.md` ("core"), the signer side from `server-list-spec-signers.md`. Where a rule
can't work as written, see section 8. Short paths: `tools/`, `sign/`, `jobplan/` and `ssh/` are in `src/mcp/`, `cli/` is
`src/cli/cmd/sshgate/`, `gate/` is `src/gate/cmd/sshgate-gate/`.

## 1. Can the client read a server's host keys through the gate? Yes
The command is `grep -h . /etc/ssh/ssh_host_*.pub`, one unsigned read per server. This answers a point of core 6.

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
(`ssh/known_hosts.go:55-58`, `ssh/client.go:94-99`), newer sshd versions penalise connections without a login (its
manual), and it misses keys that sshd doesn't offer but the gate accepts. **Chosen: the read.** If a hostile server
prints another server's key, the signer refuses the card or marks the line `SAME HOST KEY` (core 1.4).

**From the output to `fingerprints`:**
- At most 64 KiB, 30 seconds, 8 servers at a time, as for the key set check (`tools/keyset_ceremony.go:35-38,266-300`).
- Each line that parses gives one fingerprint, by the gate's own function (`src/hostkey/fingerprint.go:40`). Other lines
  are skipped. A non-zero exit is fine if a key came: one unreadable file must not hide the rest.
- **Left out,** because on a card they would look missing: host certificates (`ssh-keygen` prints another fingerprint
  for them than the gate uses) and `ssh-dss` (a new `ssh-keygen` skips it), unless the DSA key is the stored one.
- The stored fingerprint (`src/mcp/registry/servers.go:71-73`) must be among them. If the redactor cut a line, the
  stored one is added, because the handshake has shown it.
- Tests: `TestHostKeyReadIsARead` (classifier and redactor, each key type), `TestHostKeysFromOutput` (garbage,
  certificate, DSA, cut line, too long, exit 2), and a read through a real gate in the end-to-end test.

## 2. `sshgate servers`
### 2.1 Place
`sshgate servers enroll [--turn-on] [name...]` and `sshgate servers check [name...]`. Names are aliases in
`servers.json`; an unknown one gives exit 1 before anything is asked. `cli/servers.go` calls `tools.ServersCommand` (as
`cli/keyset.go:20-65`), which is in `tools/server_enroll.go`.
### 2.2 `enroll`: what goes on a card
1. Read the host keys of the chosen servers: the named ones, or all, read-only ones too.
2. Ask `server_lookup_v2` about them, 32 at a time, but never about a name outside the list's grammar: that refuses the
   whole question (core 2.4). An older signer: `The signer is older than v0.4 and keeps no server list. Update the
   signer, then run this command again.` Other errors: as `signingKeysRefusal` (`tools/keyset_ceremony.go:164-184`). No
   card, exit 1.
3. Sort by alias and check each line alone first, so that a bad one doesn't refuse the others (as `:700-707`).

| Lookup says | Without names | Named |
|---|---|---|
| `listed`, nothing differs | done | done |
| not listed, or `listed` and `differs` | sent | sent |
| `listed_as` another name | done: `on the list as production` | sent; the card says RENAMED |
| not listed, `name_taken` | **not done** | sent; the card says DIFFERENT HOST KEY or OTHER ACCOUNT |
| `listed`, `name_taken` | not done: the signer refuses the card (core 1.4) | not done |

The last row that fits counts. **Why a taken name must be named:** a second login may use it for another machine, and
its whole-file run must not take the name from the first. **Not done, with the text after the name:**
```
unreachable: "dial tcp: i/o timeout"
it showed no host key (exit 2)
no host key is stored for it. Remove it from servers.json, then run: sshgate add
it doesn't show the host key that this machine knows it by. Signed commands fail there too
it is known here by a host certificate, which can't be compared on a card
it has more than 8 host keys
its name can't be on the list: only letters, digits and . _ @ - : are allowed. Rename it in servers.json
web-1 and web-old have the same host key and account. One server: remove one name. Two: each needs its own host keys
the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll web-1
it is on the list as front-1, and the list has another server as web-1. Rename one of them
```
- **No stored fingerprint** (old entries): signed steps are refused today as well (`src/approvalplan/plan.go:409-412`).
- **Two names for one key and account** are looked for in all of `servers.json`, before it is cut into cards: on two
  cards the second would look like a rename. Two names that differ only in case are left out too.
- Tests: `TestEnrollPicksServers` (each table row, both columns), `TestEnrollLeavesOut` (each text),
  `TestEnrollDuplicateAcrossCards`, `TestEnrollOlderSigner`.
### 2.3 Cards, and when the rule turns on
- 32 servers to a card (`MaxEnrollServers`), one card at a time. The next goes out only after `applied`.
- **`turn_on` is set on the last card** if checks are off and every server in `servers.json` that takes writes is then
  covered: on the list under a usable name, or on a card of this run. For servers that weren't chosen, the lookup gets
  the stored fingerprint. Read-only servers get no signature anyway and don't count. If only the last card was lost, a
  new run sends one unchanged server with `turn_on`.
- **If one is not covered, the rule stays off** and the command names it. Otherwise a server that is down today would be
  refused when it comes back. `--turn-on` turns the rule on all the same. It is a flag, like `--force-prune`, because
  naming one server must not stop all the others.
- **Validity: one hour** (the bounds allow it, `src/approvalplan/bounds.go:23-25`). Other synchronous requests ask for
  300 seconds (`tools/sync.go:27`), too short to open 32 consoles. A signer may shorten it.
- Tests: `TestEnrollBatches` (1, 32, 33, 65), `TestTurnOnOnlyOnLastCard`, `TestTurnOnNeedsEveryWritableServer`,
  `TestTurnOnFlag`, `TestTurnOnAfterLostLastCard`, `TestEnrollValidity`.
### 2.4 Waiting, and what the answers mean
- It uses `newSyncJob`, `submit` and `wait` (`tools/sync.go:68,236,353`), but not `execute` (`:189`), which stops after
  310 seconds. Claim token and coordinator are emptied, as for grants (`tools/request_grant.go:105-109`). It waits until
  the request expires. After "approved" it asks again for up to 30 seconds until `enrollment` is there.
- **After every card, however it ended, it asks the lookup about that card's servers. That answer is the result;** the
  ending only gives the reason, as in `changeKeysets` (`tools/keyset_ceremony.go:689-694`).
- **Every ending but `applied` stops the command.** Servers from earlier cards stay enrolled, and the same command goes
  on from there. It never sends a new card by itself: a person who declined must not be asked again.
- **The text** is `Nothing from this card was saved:` and then: `it was declined.` · `it expired before anyone approved
  it.` · `the signer's list changed after the card was made.` (`list_changed`) · `the signer could not save the list.`
  (`write_failed`) · `the signer restarted.` (`restart`) · for `enroll_refused` the signer's own text, without its name.
- **If the end isn't known** (lost answer, no outcome, signer gone) it makes no such claim: `The signer's answer did not
  arrive. If the card is still open, it can still be approved, and then it counts.` The same holds after Ctrl-C.
- Tests: `TestEnrollEndings` (each text), `TestEnrollLostAnswer`, `TestEnrollApprovedWithoutOutcome`,
  `TestEnrollStopsAfterDeclinedCard`, `TestEnrollRunAgainGoesOn`.
### 2.5 Output and exit codes
```
Reading the host keys of 3 servers...
  db-1: to enroll, 3 host keys
  db-9: not done: unreachable: "dial tcp: i/o timeout"
  web-2: to enroll, 3 host keys
Asking for approval, card 1 of 1: db-1, web-2
Before you approve, compare the host keys on the card with each server's own console. Waiting until 15:04.
You can stop this command: the card stays open, and an approval still counts.
On the signer's list now: db-1, web-2
Checks stay off, because db-9 takes writes and is not on the list. When it is back, run: sshgate servers enroll
To turn checks on without it: sshgate servers enroll --turn-on. It then gets no signature until you enroll it.
```
- When checks turned on: `Checks are on: a server that is not on the list gets no signature. Run "sshgate servers
  enroll" on every other machine and login that uses this signer.`
- **The fingerprints are not printed.** Terminal and card come from the same machine, so comparing them proves nothing.
  Of what a server wrote, only an SSH error is printed, quoted (as `tools/keyset_ceremony.go:302-304`).
- **Exit 0:** every chosen server is on the list, and checks are on. `enroll` with names and without `--turn-on` ignores
  the second; for `check` nothing may differ either. **Exit 2:** wrong arguments. **Exit 1:** the rest.
- Tests: `TestServersOutputGolden`, `TestServersExitCodes`, `TestServersPrintsNoFingerprint`.
### 2.6 `check`
It reads the host keys, asks the lookup and sends the gate facts (4.2). It asks for no approval. Per server: `on the
list`, `on the list as production`, `NOT on the list`, `on the list, but changed`, or a text of 2.2. Then whether checks
are on, and the `enroll` command with the names that need it. It can't say what changed (core 2.4); the card does. Test:
`TestServersCheck` (each text; no draft is submitted).
### 2.7 Several logins on one signer
Each login has its own `servers.json` and runs `enroll` once. Servers that are already listed need no card, also under
another name. **The first login turns the rule on, and servers that only the others use then get no signature until they
are enrolled.** The card names recent ones (core 2.2); the signer can't know the rest. So the upgrade steps say: all
logins in one sitting. Test: `TestSecondLogin` (listed, other name, taken name, new server).

## 3. `sshgate add`, transfer keys and revoke
### 3.1 The end of `sshgate add`
All three ways to register a server end in the same step: fresh (`tools/provision.go:519`), recovery of a live gate
(`:603`) and repair (`:715`). `runAdd` calls it after `Provision` has returned (`cli/main.go:242-300`), so no lock is
held on the server while a person decides. Only a fresh add of a server that takes writes has keys (`:205-210`).

| The signer | What happens | Cards |
|---|---|---|
| none, and the server is read-only | nothing, no text | 0 |
| can't be reached | `Not on the signer's list: <cause>`, and the command for later | 0 |
| older | transfer keys go out with the older request, as today (`cli/main.go:307-325`) | 0 or 1 |
| checks off | the whole `servers.json` as in 2.2, the new server first, with its keys | 1 per 32 |
| checks on | this server and its transfer keys, as if it was named | 1 |
| already has it, also under another name | not on a card, no rename; new keys go out with the older request | 0 or 1 |
- **Exit 0 whatever becomes of the card,** as today (`cli/main.go:302-323`): the server is added. If the card didn't go
  through, it prints `sshgate servers enroll web-1`, and for new transfer keys today's `xfer-register` line.
- A signer without transfer keys (hosted, `transfer_keys: false`): they stay out of the line, and the command says that
  no transfers are possible.
- **Cost:** a server that takes writes stays at one tap. A read-only one now needs one too, if there is a signer.
- Tests: `TestAddEndings` (each row, all three ways), `TestAddFirstEnrollmentCoversAll` (the seventh server of plan
  §10), `TestAddCardLostKeepsServer`, `TestAddFallsBackOnOlderSigner`, `TestAddHostedKeepsKeysOut`.
### 3.2 `xfer-register` and `xfer-rotate`
They keep the older request. For an unlisted server `describeSignerError` (`cli/xfer.go:105-119`) prints the signer's
sentence without its prefix. `xfer-rotate` has changed the server's keys by then, so it names both commands to finish:
`servers enroll`, then `xfer-register`. Test: `TestXferNotEnrolled` (both).
### 3.3 Revoke: the entry stays on the signer's list
- `sshgate revoke` only prints (`tools/deprovision.go:49-51`). It gets a step before the tier note (`:121`): `STEP 3: if
  the signer has a server list, take the server off it: /servers in Telegram, or the servers page. Leave it there if you
  will add the server again: then the card tells you if its host key is different.`
- `revoke_server` works for an unlisted server (core 1.3) and adds a sentence to `message`
  (`tools/revoke_server.go:77`): `The server may still be on the signer's list; the user can remove it there with
  /servers.` No new field, no agent path to the removal. A read-only server stays refused on the client (`:60-63`).
- Tests: `TestRevokeGuideNamesList`, `TestRevokeServerMessageNamesList`, `TestRevokeUnlistedServer`.

## 4. `sshgate keyset`, and the reported facts
### 4.1 Unlisted servers stay out of the batches
- `changeKeysets` already drops servers it can't ask for and notes why (`tools/keyset_ceremony.go:700-707`). Then comes
  one question to the lookup, with the stored fingerprints. If checks are on, a server is dropped if it is not `listed`,
  or its name is taken or outside the grammar: `not asked for: it is not on the signer's list`, or a text of 2.2. It
  shows under `Not done` with this reason: exit 1. A server that needs no change stays done.
- The closing text gets `Enroll these first: sshgate servers enroll db-2 web-4`. Older signer or checks off: as today.
  Any other lookup error: `No approval was asked for: …`, exit 1. If the list changes after the lookup, the refusal ends
  the run, as a declined card does today (`:730-733`).
- Tests: `TestKeysetLeavesUnlistedOut` (init and prune, 33 servers), `TestKeysetUnlistedButDone`, `TestKeysetTakenName`,
  `TestKeysetOlderSignerNoList`, `TestKeysetLookupFails`.
### 4.2 Gate facts
- **Three unsigned probes per server:** `SSHGATE_KEYSET_STATUS` gives sequence, digest, key ids with roles, and the
  ledger's `home` and `fallback` (`gate/keyset.go:154-167`); `SSHGATE_JAIL` gives `sig_v2`
  (`gate/capability.go:140-155`); `SSHGATE_VERSION` gives the value after `rev=` (`gate/update.go:272-274`). These are
  sent with the account and the stored fingerprint, and nothing else.
- **Who and when:** servers that take writes; at the end of every `sshgate keyset` command that got as far as checking
  the servers, and in `sshgate servers check`.
- **All or nothing per server:** no report if a probe has no usable answer (a gate before v0.4 refuses the first with
  exit 77, `tools/keyset_ceremony.go:323`), or if the gate names another account. That is the safe side:
  `--rotate-key=destroy-old` then lists the server.
- Output: `Gate facts reported to the signer: 5 of 6 servers.` or `The signer took no gate facts: <cause>.`; nothing for
  an older signer. The exit code never changes. Unlisted servers aren't stored and don't count.
- `prune --force-prune` with servers left over prints `--rotate-key=destroy-old --force` (`:651-667`), because the
  signer stops without it. The instruction to run `prune` on every other machine and login stays (`:663`).
- Tests: `TestGateReportFields`, `TestGateReportAllOrNothing`, `TestGateReportAfterLastProbe`,
  `TestGateReportNeverChangesExit`, `TestForcePrunePrintsForce`.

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
`server_list_changed` maps to the class `approval_canceled`, `server_list_unusable` to `signer_unreachable`. One helper,
`refusalDenial`, does this everywhere. The error text is the signer's sentence, which names the servers. The refusal
comes before any tap, so the client doesn't ask the lookup first.
- **`run`, `run_batch`, `transfer`, `request_grant`, `update_gate`, `revoke_server`:** v2 submit answers
  `invalid_request` with the text. `refused` tries `ParseRefusal` before its three `invalid_request` cases
  (`tools/sync.go:312,319,324`), whose advice is about transfer keys and old signers. `run_batch` keeps its form:
  `denied: true` and the text in `reason` (`tools/run_batch.go:294-297`).
- **A card that was open when the list changed:** canceled. `wait` (`tools/sync.go:430`) says `was canceled because the
  signer's server list changed`. **Approved, not signed yet:** claim answers `revoked`; the text (`:503-504`) becomes `a
  person revoked it or changed the signer's server list`.
- **Network reads:** the older `sign` answers `"error"`. `sign.Client` returns it as an `*approvalplan.Refusal`
  (`sign/client.go:256,279`), and `denialForSignErr` learns it (`tools/run.go:620-638`). `tools/netroute.go:74` stays.
- **Executor jobs:** `renderExecutorJob` reads the new detail of `JobOutcome` (core 2.6;
  `tools/await_approvals.go:312-315`). The executor must carry it there: today it keeps only the code
  (`src/executor/execute_linux.go:335-340`).
- Tests: `TestRefusalDenial` (each name), `TestRefusalEveryTool` (both names), `TestRefusalBeatsTransferAdvice`,
  `TestNetworkReadRefusal`, `TestAsyncRefusal`, `TestCanceledByListChange`, `TestRevokedTextNamesList`.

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
  `:743-747`, `destroy-old` now names servers that `prune` missed; new: what a wrongly approved enrollment does.
- `AGENTS.md`: `sshgate servers` is for people only (`:123-130`), the denials (`:154-162`), transfers (`:200-203`).
  `skills/debugging-remote-servers/SKILL.md:387-419`: two rows. `commands/`: `run.md:170-173`, `run_batch.md:192-195`,
  `revoke.md`, `setup.md:571-586`.
- `README.md:253-256`, `INSTALL.md:277-284`, `docs/design.md:459-462`, `src/signer-server/README.md:223`: what `sshgate
  add` asks for. `docs/approval-architecture.md:115-117`, `CHANGELOG.md`: order, downgrade.

**Upgrade to v0.4:** signer, client programs and account names as in slice 2; **new: `sshgate servers enroll`, one
command per login and one tap per 32 servers;** then the gate updates, one tap each, as in slice 2.
- One login with six servers: **one command and one tap more** than without the list. A second login with the same
  servers: one command, no tap. No signer: nothing. No stored fingerprint: one edit and one `sshgate add` more.
- Without it nothing breaks: cards say `SERVER NAMES NOT CHECKED`, and the next `sshgate add` starts it. It comes before
  the gate updates, so that their cards show the names of the list. The step warns that open requests and grants end.

## 8. Conflicts with the plan and with core
1. **The console command** (plan §5; core 3): `cat /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -` lost a key in a test when
   the file before it had no newline at its end, and the card then tells the person to deny a good server.
   `grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -` printed every key. **Core should change the text.**
2. **"All host key fingerprints of the server"** (plan §2): certificates and DSA keys are left out (section 1). A
   request with such a fingerprint is refused, which is the safe side.
3. **"The rule turns on with the last card"** (plan §4): not if a server that takes writes is left out. Then it needs
   `--turn-on`, or a server that was down during the run would stop working.
4. **"Any first enrolment sends the whole `servers.json`"** (plan §4): not if names were given, because naming keeps a
   bad line out (plan §5). "First" means "checks are off": the signer doesn't tell whether its list is empty.
5. **"One card covers the server and its transfer keys"** (plan §5): a server that is already listed gets the older key
   card instead. Still one tap.

## 9. Open
- A server whose sshd offers a host certificate can't be enrolled (2.2). From reading, `x/crypto` prefers certificates,
  so the stored fingerprint would be the certificate's. Not tried.
- The read was run on one machine. The end-to-end test should repeat it on every distribution it uses.

## 10. Types and functions
```go
// src/mcp/tools/server_enroll.go and denial.go (ap is approvalplan, aw is approvalwire)
type ServersCeremony struct { Runner *Runner; Out io.Writer // Lookup and Report: KeysetCeremony gets them too
	Lookup func(context.Context, []aw.ServerQuery) (aw.ServerLookup, error)
	Report func(context.Context, []aw.ServerReport) ([]bool, error) }
func ServersCommand(ctx context.Context, c ServersCeremony, verb string, names []string, turnOn bool) int
type AddedServer struct { Alias, BoxPub, IDPub string }
type AddedEnding int // AddedDone, AddedRegisterKeys (the CLI sends the older request), AddedNotDone
func EnrollAddedServer(ctx context.Context, c ServersCeremony, added AddedServer) AddedEnding
const VerdictServerNotEnrolled, VerdictServerNameMismatch = ap.RefusalNotEnrolled, ap.RefusalNameMismatch
func refusalDenial(message string) *Denial // nil if the message is no refusal
// src/mcp/jobplan/enroll.go and src/cli/cmd/sshgate/servers.go
func BuildEnrollServers(options DraftOptions, servers []ap.EnrollServer, turnOn bool) (ap.ApprovalDraft, error)
func runServers(args []string) int // seams: serversCommandFn, enrollAddedFn
```
