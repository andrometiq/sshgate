# v0.4 slice 3: transfer keys per login

Status: design, nothing built. Base `7584278`. It replaces section 2.7 of `server-list-spec-core.md` and the transfer key
texts of its 3.2, and the passages on older registrations in `server-list-spec-signers.md` 2.4. Only the local signer
keeps transfer keys, so the hosted one doesn't change, and neither does the gate.

## 1. The problem
The signer keeps one pair of transfer keys per host key. But each account of a machine has its own gate, and each gate
has its own pair. With two accounts on one machine the signer can't tell whose pair it holds. That took special rules
(whose label is it, who may claim it, what an account change does), five texts on the card, and refusals that ask the
person to enroll in a certain order. It also means that only one account of a machine can send or receive files.

**Now a pair belongs to a host key and an account.** What was registered before has no account. It keeps working as it
does today while checks are off, and enrolling gives it one.

## 2. What the signer keeps
- `xfer-registry.json` gets a second list, `accounts`: `fingerprint`, `account`, `label`, `box_pub`, `id_pub`, `added_at`.
  `servers` stays as it is and holds only pairs without an account. `version` stays 1.
- A repeated fingerprint and account, an account that `ValidAccount` refuses, or a bad key stops the start, as a bad key
  does today. Mode, size and the way of writing don't change. Both lists are saved in one write.
- `label` is the name at the time of saving. No rule reads it for a pair with an account.
- **Going back to v0.3:** that signer reads `servers` only, and drops `accounts` at its next save. Then transfers are
  refused until `sshgate xfer-rotate` or `xfer-register`. Nothing is sent to a wrong key.
- `serverlist.Keys` becomes `func(fingerprint, account string) (XferKeys, bool)`. An empty account asks for the pair
  without one.

## 3. Which pair a transfer uses
| Request | Checks on | Checks off |
|---|---|---|
| names the account (v2) | the pair of that host key and account, else refused | the same, else the pair without an account |
| names none (older `transfer`) | refused already (`client_too_old`) | the pair without an account, else that of the only account that has one; with several, refused |

- "Checks on" is `server_check` in the plan. The freeze and the claim read the same field, so they pick by the same rule,
  and a change of the switch ends the request anyway (`Holds`).
- The digest of a pair without an account doesn't change, so requests that are open during the upgrade stay valid. The
  digest of a pair with one also covers the account.
- The refusal is the one of today for a server without keys. The client's advice (`sshgate xfer-rotate <name>`) stays.
- An older transfer looks its two pairs up again at the tap and before it signs, and ends if one is another. Until now
  it kept the keys of its arrival, so a key that was replaced meanwhile was still used.

## 4. What an enrollment does
For a line with account A and its host keys:
- **own**: the pairs of its host keys with account A.
- **earlier**: the pairs of its host keys without an account that are this server's. The label decides: if the list
  before the card has an entry with that host key and that name, the pair is that entry's, and it is this line's only if
  the line replaces that entry with the same account. Otherwise it is this line's if the label is the line's name.
  Upper and lower case count as the same.
- It takes own if there is any, else earlier.

| The line brings keys | It takes | Effect | An approval saves for A, under every host key of the line |
|---|---|---|---|
| yes | nothing, or the same pair | `adds` | the new pair |
| yes | another pair | `replaces` | the new pair |
| no | nothing | none | nothing |
| no | own, one pair under every host key, and the entry is listed with the same account and shares a host key | none | nothing |
| no | one pair, otherwise | `uses`: the card shows it, a person checks it | that pair |
| no | different pairs | `drops` | none: they go |

- An approval of a line with an effect also deletes its *earlier* pairs. All other pairs stay.
- **`xfer_unused`** is a hint, not an effect: the label of a pair that is there for one of the host keys but isn't used
  for this server. It is set only if the server takes writes and has no pair after the approval, and only for a pair
  without an account that is nobody's by the rule above (no listed entry and no line of the card has it), or for the pair
  of the account that this line replaces. An empty or unreadable label becomes `?`, in the form of `CalledAs`.
- A hint is no change. A listed server without keys is `on the list` for `servers enroll` and `servers check`, and a card
  with nothing else is refused as today. So nobody gets stuck, and no order is asked for.
- **No line can change the keys of another server.** `xfer_from`, `xfer_servers` and `xfer_old_account` go, and so do the
  refusals about whose keys they are. `SavedKeys(card)` stays the one place that says what is saved: a map by
  fingerprint and account, with the pairs without an account that go as zero values.
- An account that leaves the list, or a gate that is removed, keeps its pair. If the server comes back, the card shows
  the pair as `uses` and asks for the check, as today.

## 5. Card texts
| Case | Text |
|---|---|
| `adds`, `replaces`, `uses` | as today, always about the line's own server |
| `drops` | `⚠️ DROPS the transfer keys of web-1: the signer has two different pairs for it. Then run: sshgate xfer-rotate web-1.` |
| `xfer_unused` | `No transfer keys for web-1 yet. Those registered earlier as "old" are not used for it. To send files to or from web-1, run: sshgate xfer-rotate web-1.` |

`uses` keeps `xfer_label` for one case: the server is renamed by this card, and the pair has the old name. The hint has
no warning sign and isn't suspicious: nothing gets keys that it didn't have.

## 6. `register_xfer_key`
- **The request may name the account** (`account`, checked like `resolved_user`). v0.4 clients always send it:
  `xfer-register`, `xfer-rotate`, and `sshgate add` where it registers this way. They ask the lookup first; a signer that
  doesn't know the lookup gets the request without an account, as an older one would refuse the field.
- **With an account:** while checks are on, the listed entry with that host key and account gets the pair under all its
  host keys, and no other. While they are off, the entry too if there is one, else the one host key.
- **Without an account** (older clients) the signer looks for the account: the listed entries with that host key, and the
  accounts that have a pair for it. The one whose name or label is the request's label; else, while checks are on, the
  only one. Else, while checks are on, it refuses: `web-1 and web-root share this host key. Upgrade sshgate on this
  machine, then run it again.` While they are off, it saves the pair without an account, as today.
- An approval also deletes the pairs without an account that the server had (*earlier* of section 4).
- The card shows the account, or `any account (the request names none)`. It says REPLACES only of the server whose pair
  changes. What is shown is worked out again at the tap and at the save, as today.

## 7. What a person has to do
Nothing new. `sshgate servers enroll` moves each earlier pair to its account, after the check that the card asks for. A
second account of a machine that wants to send files needs one `sshgate xfer-rotate`, which it needed before too, only
that it then took the keys from the first one.

## 8. Tests
- `TestEnrollTransferKeyEffects`: each row of section 4; `TestPropertyListStaysValid`: after an approval each server on
  the card has one pair under all its host keys, or none; no pair of any other account changes; the card names each pair
  that changes.
- `TestPropertyOneMachineCanBeEnrolled`: all accounts of a machine on one card, or in any order one after the other,
  without a refusal, and the same pairs at the end.
- `TestTransferPicksPairOfAccount`: two accounts of one machine, each row of section 3, freeze and claim.
- `TestOlderTransferEndsWhenKeysChange`; `TestRegisterWithAccount`, `TestRegisterWithoutAccount` (each case of 6).
- `TestXferRegistryBothLists`: round trip, each refused file, a file of v0.3 unchanged in meaning, one write.
- `TestTransferDigestUnchanged`: the digest of an earlier pair is that of v0.3.
- Client: `TestXferRegisterSendsAccount`, `TestXferRegisterOlderSigner`. The test signer keeps pairs per account.
