# v0.4 slice 3: transfer keys per login

Status: built in v0.4.0. It holds the rules and texts for transfer keys: `server-list-spec-core.md` 2.7 and 3.2,
`server-list-spec-signers.md` 2.4 and `server-list-spec-client.md` 3.2 point here. Only the local signer keeps transfer
keys, so the hosted one and the gate don't change.

## 1. The problem
The signer keeps one pair of transfer keys per host key. But each account of a machine has its own gate, and each gate
has its own pair. With two accounts on one machine the signer can't tell whose pair it holds. That took special rules
(whose label is it, who may claim it, what an account change does), five texts on the card, and refusals that ask the
person to enroll in a certain order. It also means that only one account of a machine can send or receive files.

**Now a pair belongs to a host key and an account.** What was registered before has no account. It keeps working as it
does today while checks are off, and enrolling gives it one. Two rules hold everywhere:
- **The signer never guesses an account.** A request that names none is refused as soon as an account is known.
- **A card, a registration or a transfer never touches or uses the pair of another account than the one it shows.**

## 2. What the signer keeps
- `xfer-registry.json` gets a second list, `accounts`: `fingerprint`, `account`, `label`, `box_pub`, `id_pub`, `added_at`.
  `servers` stays as it is and holds only pairs without an account. `version` stays 1.
- A repeated fingerprint and account, an account that `ValidServerAccount` refuses, or a bad key stops the start, as a bad
  key does today. Mode, size and the way of writing don't change. Both lists are saved in one write.
- `label` is the name at the time of saving. No rule reads it for a pair with an account.
- **How a transfer card names a key,** with checks on or off:

| The pair | Text |
|---|---|
| has an account, and an entry has that host key and account | `key web-1 (signer registry)`, the name of the entry |
| has an account, and no entry has both | `key of account root, not on your list, registered as "web-1"` |
| has no account, and the list has entries | `key registered as "web-1", for no account` |
| has no account, and the list is empty | `key web-1 (signer registry)`, as today |

  So a stored label never reads as the signer's word for a listed server. In the plan and the snapshot, `key_note` of a
  transfer's end says which row it is: `not_listed`, `no_account`, or nothing. The client can't send it.
- `serverlist.Keys` becomes `func(fingerprint, account string) (XferKeys, bool)`. An empty account asks for the pair
  without one.
- **Going back to v0.3:** that signer reads `servers` only, and drops `accounts` at its next save. Servers with a moved
  pair are refused until the keys are registered again. A pair that is left without an account is used for every account
  of its machine, as v0.3 always did. So after going back, run `sshgate xfer-rotate` for each server that sends or
  receives files.

## 3. Which pair a transfer uses
| Request | Checks on | Checks off |
|---|---|---|
| names the account (v2) | the pair of that host key and account | the same, else the pair without an account |
| names none (older `transfer`) | refused already | the pairs without an account; refused with `client_too_old` if an account is known for one of the host keys |

- **An account is known** for a host key if a list entry has both, or a pair is stored for both.
- **While checks are on, each end's account must be listed.** An older client's transfer has no `mint_at_pickup`, so its
  signatures name no account and the list compares only the host key. That is not enough to pick a key: the client could
  name an account that was taken off the list and still has a pair, and the card would call it by the listed name. So
  one of the entries found must have the account that the request names. If not: `server_name_mismatch` if the name
  belongs to an entry, else `server_not_enrolled`. `Holds` checks the same. The key line of the card names that one entry, not all accounts of the host key.
- "Checks on" is `server_check` in the plan. One function picks the pair for the freeze, the digests and the claim, from
  the plan. A change of the switch ends the request anyway (`Holds`).
- The digest of a pair without an account doesn't change, so requests that are open during the upgrade stay valid. It
  doesn't cover the note on the card. So a transfer that is open while the first enrollment names another machine
  `web-1` still runs, although its card calls the key `web-1`. The keys stay right: they belong to the host key. The
  digest of a pair with one covers the account, and the name that the card shows instead of the stored label. So a rename
  ends an open transfer, as today.
- A server without keys is refused as today, with the client's advice to run `sshgate xfer-rotate`.
- An older transfer goes through these rules again at the tap and before it signs. It ends if it would be refused now, or
  if one of its two pairs is another. Until now
  it kept the keys of its arrival, so a key that was replaced meanwhile was still used. Its text: `the transfer keys
  changed after this request was made. Nothing was signed. Ask again.`, with the name `server_list_changed`.

## 4. What an enrollment does
For a line with account A that takes writes:
- **own**: the pairs of its host keys with account A.
- **earlier**: the pairs of its host keys without an account that are this server's. If the list before the card has an
  entry with that host key and the label as its name, the pair is that entry's, and it is this line's if the line replaces
  that entry with the same account. Otherwise it is this line's if the label is the line's name. Case doesn't count.
- It takes own if there is any, else earlier.

| The line brings keys | It takes | Effect | An approval saves for A, under every host key of the line |
|---|---|---|---|
| yes | nothing, or the same pair | `adds` | the new pair |
| yes | any other pair | `replaces` | the new pair |
| no | nothing | none | nothing |
| no | own, one pair under every host key, and the entry is listed with the same account, took writes and shares a host key | none | nothing |
| no | one pair, otherwise | `uses`: the card shows it, a person checks it | that pair |
| no | different pairs | `drops` | none: they go |

- **A read-only line takes no pair:** no effect, no hint, no check, and it deletes nothing. It neither sends nor receives
  files, and `genkeys` there would only make new keys. When it takes writes again, its stored pair is shown and checked.
- **`xfer_forgets`**: the host keys of the line whose pair without an account goes. These are its *earlier* pairs, also if
  it took own ones or brings some, and those of the entry that it replaces with another account. `SavedKeys(card)` reads
  them from there: it stays the one place that says what is saved, as a map by fingerprint and account. Alone it
  is no reason for a card, but a server that has it never stands under `NO CHANGE`. `xfer_forgets_label` is there if one
  of these pairs is neither the one that stays nor covered by `replaces` or `drops`: the label for the text of section 5.
- **`xfer_unused`** is a hint: the label of a pair without an account that is there for one of the host keys and is
  nobody's: no listed entry with that host key and no line of the card has the label as its name. The first host key in
  list order counts. It is set only if the server has no pair after the approval. An empty or unreadable label becomes
  `?`, in the form of `CalledAs`. `SameEffect` leaves it out.
- A hint is no change. A listed server without keys is `on the list` for `servers enroll` and `servers check`, and a card
  with nothing else is refused as today.
- `xfer_from`, `xfer_servers` and `xfer_old_account` go, and so do the refusals about whose keys they are.
- An account that leaves the list, or a gate that is removed, keeps its pair. If the server comes back, the card shows
  the pair as `uses` and asks for the check, as today.

## 5. Card texts
| Case | Text |
|---|---|
| `adds`, `replaces`, `uses` | as today, always about the line's own server |
| the check of a `uses` line | `It must print exactly these two keys. If not, tap Deny and run: sshgate xfer-rotate web-1` |
| `drops` | `⚠️ DROPS the transfer keys of web-1: the signer has different pairs for it. Then run: sshgate xfer-rotate web-1` |
| a pair goes that no other text of the line covers | `Other transfer keys, registered earlier as "web-1" without an account, are deleted.` |
| `xfer_unused` | `web-1 gets no transfer keys from this card: those registered earlier as "old" are not taken over. To send files to or from it, run: sshgate xfer-rotate web-1` |

- `uses` keeps `xfer_label` for one case: the server is renamed by this card, and the pair has the old name.
- With several labels, a text shows that of the first host key in list order.
- The last two have no warning sign and aren't suspicious. With several servers they stand only in the server's part.
- `drops` with an account change doesn't occur any more: `OTHER ACCOUNT` stands there, and the new account has no pair.

## 6. `register_xfer_key`
- **The request may name the account** (`account`, checked by `ValidServerAccount`). v0.4 clients always send it. It is
  **the account that the command logged in as**, where `genkeys` ran: `xfer-rotate web-1 root@host` sends `root`, whatever
  `servers.json` says, so `RotateOutput` carries it. `xfer-register` sends the account of `servers.json`.
- **With an account:** the listed entry with that host key and account gets the pair under all its host keys, under its
  list name, with checks on or off. No such entry: refused while checks are on, else saved for the one host key and that
  account, with the client's label.
- **Without an account** (older clients): refused with `client_too_old` while checks are on, or if an account is known for
  the host key. Else it is saved without an account, as today.
- An approval with an account also deletes the *earlier* pairs of that server, as in section 4.
- The card shows the account: `Account: deploy`, or `Account: not named by the request`. What it says of the keys is what
  section 4 says of a line that brings them: `adds` or `replaces`, and pairs that go. It has the check of an enrollment:
  `genkeys` on the console, as that account, or `as the account that ran the command`. So it shows both public keys
  whole, not their SHA-256. With checks off and another name on the list, it says `Your list has this server as web-1. The
  keys are saved under that name.` A read-only setting of the entry doesn't matter: the client asked the server's gate.
- At the tap and at the save the signer goes through all these rules again. The card ends if the request would be refused
  now, or if the account, the host keys, the name, the pair that is replaced or the pairs that go differ.
- **If the signer can't register the keys because checks are on and the list doesn't have this host key and account,**
  `xfer-register` and `xfer-rotate` ask for an enrollment card with the new keys on the line. The person has named the
  server, so this follows the rules of `sshgate servers enroll <name>`, not those of `sshgate add`: also a server that the
  list knows by another host key or another name gets its card (`HOST KEYS CHANGED`, `RENAMED`, `REPLACES`). So a server
  whose stored pair is old can always be enrolled. `sshgate add` keeps its rules; its last line names `xfer-register`.
- **The client asks the lookup first,** `xfer-rotate` before it changes keys on the server. Only a signer that doesn't know
  the lookup (`ErrSignerIncompatible`) gets the request without an account. Any other error ends the command. So does an
  answer after which the signer would refuse both the registration and the card. And so does a login account that isn't
  the one in `servers.json`, unless the list has it with this host key: `add root's login under its own name first`. All
  this comes before any key changes. An older signer gets no keys of another login either: it has one pair for a host key.
- **If the last step fails,** the command prints how to finish: `xfer-register` with the new keys. That sends the account
  of `servers.json`, so after a login as another account it names the entry that has that account. If there is none, it
  is `xfer-rotate` with the same `user@host`. If the gate is locked again by then, the text about opening it names the
  account and its `authorized_keys`: to open the file of the wrong account would leave a full shell open.
- **The label:** for a server on the list the signer uses the list's name. The commands print that one, and say so if
  `--label` was given.

## 7. The laptop command
All accounts of a machine shared a card because the signer had one pair for them. That reason is gone: `oneMachine`,
`split` and their part of `cut` go, with their lines in the client spec.

## 8. What a person has to do
Nothing new. `sshgate servers enroll` moves each earlier pair to its account, after the check that the card asks for. A
second account of a machine that wants to send files needs one `sshgate xfer-rotate`, which it needed before too, only
that it then took the keys from the first one. Clients of before v0.4 can't register keys for an enrolled server: the
upgrade order (signer, clients, enroll) already puts them first.

## 9. Tests
- `TestEnrollTransferKeyEffects`: each row and each bullet of section 4.
- `TestPropertyListStaysValid`: after an approval each line's server has one pair under all its host keys, or none, or it
  is read-only; no pair of another account or of nobody changes, except the earlier ones of an entry that the card
  replaces with another account; the card names each pair that goes or changes; right
  after it, the lookup says of each line that it doesn't differ.
- `TestPropertyOneMachineCanBeEnrolled`: all accounts of a machine on one card, or in any order one after the other,
  without a refusal, and the same own pairs at the end. `TestEnrollAccountsOfOneMachine`: the same from the laptop.
- `TestPropertyNobodyGetsStuck`: from random states, also where a login knows the server by a host key that the list lacks,
  an honest person who uses only `servers enroll`, `xfer-rotate` and `xfer-register`, and denies each wrong check, gets
  each server on the list, and one `xfer-rotate` gives it the pair of its gate. Excepted are the two cases whose text
  asks for something else: rename one, or take all but one off the list.
- `TestTransferPicksPairOfAccount`: each row of section 3, freeze and claim; an older client that names an account that
  isn't listed but has a pair; two listed accounts, and the card names the right one.
- `TestTransferCardNameAfterRename`: names swapped by three cards, then a transfer with checks off; a rename while a
  transfer is open; an account change with checks off, then a transfer that names the old account.
- `TestOlderTransferEndsWhenKeysChange`; `TestRegisterWithAccount`, `TestRegisterWithoutAccount`, `TestRegisterOvertaken`
  (each compared field).
- `TestXferRegistryBothLists`: round trip, each refused file, a file of v0.3 unchanged in meaning, one write.
- `TestTransferDigestUnchanged`: the digest of a pair without an account is that of v0.3.
- Client: `TestPlanXferKeys` (each answer of the lookup), `TestXferRotateSendsLoginAccount` (with `user@host`),
  `TestXferRegisterOlderSigner`, `TestXferRotateLookupFirst`, `TestXferRegisterUnlistedEnrolls` (also with a host key
  that the list lacks, and under another name, from start to end). The test signer keeps pairs per account.
