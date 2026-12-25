# SSHGate v0.4, slice 2b: replacing the signing key on every host

**Status:** R1 to R14 are built (2026-12-23), not released. This is plan r2 (2026-12-22): r1 was chosen from two
independent proposals; r2 folds in a code review and a security review. §7 has the reasons. Where the build differs, the
text was corrected or §13 says so.

**Base:** branch `feat/v0.4-key-rotation` at `68b9a83`, on top of slices 1 and 2. All `file:line` citations are at
that commit.

**Builder:** this is for an agent that has not seen the design discussion. This file and the files it cites are
the whole brief.
- First read `AGENTS.md`, `docs/BUILD-PLAN.md` "Rules for every step", and `docs/TESTING.md` §3.2, §4 and §13.
- Then read `docs/plans/v0.4/gate-nonces-keyset-plan.md` §3.1, §3.3, §3.4 and §9 ("GNK" below), and
  `docs/plans/v0.4/signer-live-control-plan.md` §3.1 (sign at pickup).

## Owner questions

None open. Three facts the owner should know:
- Destroying the old key is always a separate command that a human types.
- The switch needs a signer restart, and a restart ends live standing grants.
- A stolen current key still needs a race or out-of-band work (GNK §8 T6). This slice doesn't change that.

## r1 → r2 change list

**The shape changed in one place** (C = code review, S = security review). Destroying a key now keeps its public
half (`K.old.pub`), so the signer can still take a destroyed key off a host that comes back late (S-M3, C-m7).
Giving up a new key is then `--rotate-key=destroy-next` and a plain `prune`, and `prune --abandon` is gone.

**Accepted:** all other majors and minors, among them:
- C-M1, S-m2, C-m8: owner before name, no second name, no leftover copy (§3.2).
- C-M2, S-M1: `sshgate add` can register the account names that §3.9 asks for.
- S-M2: back up the new key before the first host drops the old one (§3.7).
- S-M4: the requester can still choose v1, which has no account. §6 and the card now say so.
- S-m1, S-m3, S-m4 (r1's follow-up F1), C-m1 to C-m6, C-m9; and the cut of the matching-host rule.

**Rejected, or done in another way**
- **C-M1, "repair the owner in every action":** the owner is set before the rename, so only a copy made by hand
  can be wrong. The flag refuses such a file and names it.
- **C, "keep `--abandon`":** the kept public half does its work.
- **C-m1:** only the second line of the local literal is pinned. The rule stands (§8).
- **S-M1, "allow the backslash, or refuse at the gate update":** the backslash breaks the rule that no route field
  needs escaping (`src/approvalplan/bounds.go:213-222`). A check at the update needs one more probe for a rare
  name; the upgrade guide has it instead, and v1 still reaches such a host.
- **S-M4, the words "Old client":** signed network reads of a current client are v1 too. The line says what is
  true for both.

**Found while folding:** r1's exit-65 text said "Nothing ran", which the stderr of a signed step never proves
(`src/mcp/jobplan/outcome.go:75-82`). And the output capture keeps only gate texts that it knows (§8 R3).

## 1. Goal, scope, non-scope

An operator replaces signing key A with key B on every host. At any point a crash, a lost answer, an unreachable
host or a declined approval leaves a state from which **the same command goes on**.

**In scope**
- `--rotate-key` on both signer binaries, and the key files behind it.
- The approval operation `keyset_update`, for the local and the hosted signer.
- `sshgate keyset init | switch | prune`, for humans only.
- `sshgate add`: account names such as `user@domain`, and a refusal of a staged key that isn't active.
- The account in envelope v2 and in the key set update (closes T2(i) for v2).
- Refusing low-order public keys in key sets.
- Closing the race between an old gate binary and a first key set (T5).

**Out of scope**
- An offline recovery key, KMS custody, the signer-side host inventory (slice 3), read leases (slice 4).
- `dist/gate`, `VERSION` and the marker `SSHGATE_GATE_CAPS{keyset1}`: they do not change.
- Rotating SSH login keys, transfer keys, API keys or the hosted policy pin.

**Compatibility.** No v0.4 gate or signer is released, so envelope v2 and the gate change in place, with no layer
between v2 variants. v0.2 and v0.3 gates and signers keep working as GNK §3.4 says: no v1 byte changes.

## 2. Current behaviour

### 2.1 What exists

| Fact | Where |
|---|---|
| The gate verifies `SSHGATE_KEYSET` under `gate.pub.lock` and replaces `gate.pub` atomically | `src/gate/cmd/sshgate-gate/keyset.go:32-88` |
| Any valid signature by a kept `sign` key is the authority; every added key must sign too; every signature on the line must verify | `src/keyset/update.go:280-336` |
| Building and encoding an update | `src/keyset/update.go:377-429`, `:433-468` |
| Signing with the active key, then with each added key. Nothing calls it | `pkg/signerkit/keyset_sign.go:24-52` |
| `RotateTo` changes the key in memory only | `pkg/signerkit/custody.go:364-387` |
| The status probe reports kids and roles in file order, `seq` and `digest`, never keys | `src/gate/cmd/sshgate-gate/keyset.go:124-150` |
| The digest depends on the key order | `src/keyset/keyset.go:286-315` |

### 2.2 The approval path

- A `signed_admin` step accepts only `SSHGATE_REVOKE` or `SSHGATE_UPDATE <hash>`
  (`src/approvalplan/verbs.go:32-47`), and must be its job's only step (`src/approvalplan/plan.go:339`).
- A standing grant covers no `SSHGATE_` command and no `signed_admin` step (`src/approvalplan/grant.go:31-54`;
  entries: `verbs.go:51-56`).
- Three places accept only `command_job`: the forwarder (`pkg/signerkit/daemon_approvals.go:268`), the hosted
  submit (`pkg/signerkit/hosted/approvals_v2_handlers.go:144`) and the hosted minter
  (`pkg/signerkit/hosted/approvals_v2_engine.go:664`).
- An `in_process_sync` record can be claimed for 310 s (`src/approvalplan/bounds.go:37-39`). A repeated Claim
  returns the stored bytes (`src/approvalplan/claim.go:72-85`).
- Under stop policy `never`, a failed step doesn't end a batch, but an abort status (indeterminate, not started,
  stale target, expired) always does (`src/approvalplan/jobview.go:61-85`, `viewtypes.go:114-121`).
- A refusal carries only its code, never a reason (`daemon_approvals.go:692-693`). So the CLI has to work out
  reasons itself.
- **Display redaction hides public keys.** The generic high-entropy rule matches random base64. Measured on this
  tree with `redact.RedactSpans` and `rules.Combined()`: it hid bytes in 1430 of 3000 random 44-character keys,
  and in 2592 of 3000 commands of the form in §3.4.

### 2.3 Signer keys and restarts

- Local: `paths.key` and `paths.pubkey` (`src/signer/cmd/sshgate-signer-telegram/main.go:79-80`), loaded at
  `:392`. The directory belongs to the service user.
- Hosted: `--signing-key-file` (`src/signer-server/cmd/sshgate-signer-server/main.go:120`). The directory is
  `root:<service>` 0750 (`src/signer-server/install/deploy.sh:150`), so the service can read it and not write it.
  `--init-signing-key` is handled before the non-root check (`:208-220`).
- `scripts/install.sh:216-223` runs `--init` when `keys/gate.key` is missing, and `:371-400` stages
  `keys/gate.pub` for the invoking user on every run. `deploy.sh:192-196` fails when one half of the key pair is
  missing.
- In `pkg/signerkit/keystore.go`, `LoadKey` (`:27-68`) checks neither the seed against the public half nor the
  owner. `GenerateKeyPair` (`:84-110`) refuses when either file exists. `atomicWriteNoReplace` (`:165-211`) takes
  no owner, and between its link and its remove the key file has two names.
- A standing grant is live only in the signer epoch that approved it (`src/approvalplan/grant.go:14-19`).

### 2.4 The account

- `SigPayload` has no account (`src/sigwire/payload.go:30-81`), nor has `UpdatePayload`
  (`src/keyset/update.go:40-50`). A signature for one host runs once on **each** account there that trusts the key
  (`docs/THREAT-MODEL.md:668-671`).
- Every plan has the account: `RouteSnapshot.ResolvedUser` (`src/approvalplan/plan.go:47`), 1 to 64 printable
  bytes without space, quote, backslash, `<`, `>` or `&` (`bounds.go:178`). JSON therefore never escapes it. The
  card shows it (`src/approvalreview/snapshot.go:402`).
- `sshgate add` splits its target at the **first** `@` (`src/cli/cmd/sshgate/main.go:322-328`) and accepts only
  `^[a-z_][a-z0-9_-]{0,31}$` as user (`src/mcp/tools/add_server.go:144`, `:172-181`). So it can't register
  `user@domain`.

### 2.5 The race between an old gate and a first key set

`handleUpdate` reads `gate.pub` without its lock, then writes `gate.bak`, then replaces the binary
(`src/gate/cmd/sshgate-gate/update.go:155-190`). A first key set applied in between leaves a host whose gate can't
read its `gate.pub` (T5, `docs/THREAT-MODEL.md:680-689`).

## 3. Design

### 3.1 In short

1. **State is in two places only:** the signer's key directory and each host's `gate.pub`. The CLI stores no
   progress. Every command reads both and does what is missing.
2. **Creating, switching and destroying a key** are commands on the signer's machine. **Changing hosts** needs a
   human approval.
3. **The signer signs only changes made of its own two keys, and only if its active key stays in the set.** So no
   approval, mistaken or malicious, takes a host away from the active key.
4. **A is destroyed by hand,** after `prune` has confirmed every host. Its public half stays, so that a host that
   comes back later can still drop it.

"A" is the key before the rotation and "B" the new one. "Active" is the key the running signer signs with, "Other"
the second key it has.

### 3.2 Key files and signer states

All files are in the directory of the signing key `K`. Each private file has a public one: `K.next` and
`K.next.pub`, `K.old` and `K.old.pub`. The active public half stays where it is today.

| State | `K` | `K.next` | `K.old` | `K.old.pub` | Meaning |
|---|---|---|---|---|---|
| S0 | A | - | - | - | no rotation |
| S1 | A | B | - | - | B exists; A signs |
| S1' | A | B | A (hard link) | A | crash inside the switch; reads as S1 |
| S2 | B | - | A | A | switched; B signs |
| S3 | B | - | - | A | A destroyed; its public half is kept |

**Two rules for reading them**
- **Duplicates.** A sibling file, private or public, whose key equals the key in `K` counts as absent. Every
  `--rotate-key` action removes duplicates first. That turns S1' into S1.
- **`next` wins.** If slot `next` has a key, `K.old.pub` alone counts as absent. Only a crash inside `new` or
  `destroy-next` leaves both.

**The flag**, the same on both binaries: `--rotate-key=new|use-next|use-old|destroy-old|destroy-next`. It acts,
prints and exits. It takes the same path settings as the daemon, plus `K.pub` from `paths.pubkey` or
`--signing-public-key-file` (hosted default: the key file's path plus `.pub`).

| Action | Steps, in this order | Already done, or refused |
|---|---|---|
| `new` | write `K.next`, then `K.next.pub`; remove `K.old.pub` | `K.next` exists: load it and do the remaining steps, same key. Refused if `K.old` exists, or if `K.next` is damaged, or is gone while its `.pub` exists ("run `destroy-next`, then `sshgate keyset prune`") |
| `use-next` | load `K.next` and check it; write and sync `K.pub.tmp`; write `K.old.pub`; `link(K, K.old)`; sync the directory; **`rename(K.next, K)`**; sync; rename `K.pub.tmp` to `K.pub`; remove `K.next.pub`; sync | no `K.next` but `K.old`: "already switched". Neither: refused, "run `new` first" |
| `use-old` | the same with `.old` and `.next` exchanged | the mirror image. Refused if `K.old` is destroyed |
| `destroy-old` | write `K.old.pub` if it is missing; unlink `K.old`; sync | no `K.old`: exit 0 |
| `destroy-next` | write `K.old.pub` with B, from `K.next.pub` or else from `K.next`; unlink `K.next`, then `K.next.pub`; sync | nothing in slot `next`: exit 0. No readable public key: only unlink |

- **Every action ends by printing** both full keys it finds and which of them signs after a restart.
- **`rename` is the only commit point.** Before it A signs, after it B signs. Link plus rename needs no
  `RENAME_EXCHANGE`, so it also works for the darwin build of the local signer.
- **Every action first rewrites `K.pub` if it isn't the key in `K`,** so a crash after the rename heals with any
  action. Only a missing `K.pub` without siblings stays missing: a running `--init` removes `K` if it appears.
- **A failed file operation** is reported with the key that signs after a restart, and whether the switch is done.
- **`destroy-*` refuses a key file with a second hard link** and names it (a killed `--init` leaves `K.tmp-*`). It
  doesn't remove that name, because an `--init` that still runs would then remove `K`.
- **Check before use.** Every load in this code derives the public key from the 32-byte seed and compares it with
  the stored half. `use-next` refuses a key that fails.
- **Writing a file.** Create `<name>.tmp` with `O_EXCL` and 0600; write; set owner and group of `K` and the mode
  (private 0600, public 0644) **on the descriptor**; sync; `rename`; sync the directory. So no file ever has its
  name while the service can't read it. Every action first removes the `.tmp` files of these names, so no copy of
  a private key is forgotten.
- **A sibling with another owner than `K`,** or a private one with group or other bits, is refused with its path
  and both owners. Only a copy made by hand can cause that.
- **Two administrators:** each action holds `flock(LOCK_EX)` on the directory itself, no lock file. Under it,
  checking that `K.next` is absent is enough against overwriting it.
- **Reuse** `LoadKey`, but not `atomicWrite`, `atomicWriteNoReplace` or `GenerateKeyPair`: they know no owner.
- **Who runs it.**
  - Local: the service user; root is refused, as for the daemon. The flag runs after `assertNonRoot` and
    `loadConfig` and **before** `flockOrFail` (the local `main.go:339`, `:356`, `:366`), because the daemon is
    running.
  - Hosted: root, so the flag is handled next to `--init-signing-key`, before `assertNonRoot`.
  - With `backend = "hosted"` the local daemon's own key signs no command, so there the flag refuses and names the
    signer server.
- **`destroy-*` never names `K`.** The code builds the path from the slot, not from an argument.

**When it takes effect:** at the next restart. A running signer keeps signing with the key it loaded. `RotateTo`
stays unused.

### 3.3 Both keys in the running signer

`signerkit.Config` gains `SigningKeyPath string`. Empty means that rotation is off, for embedders with their own
`crypto.Signer`. One method reads the sibling files **at each use** and caches nothing:

```go
// SigningKeys is what the CLI needs to plan a rotation. All of it is public.
type SigningKeys struct {
	Active       string `json:"active"`                  // standard base64, 32 bytes
	Other        string `json:"other,omitempty"`         // absent in S0; in S3 the destroyed key
	OtherSlot    string `json:"other_slot,omitempty"`    // "next" or "old"
	OtherPrivate bool   `json:"other_private,omitempty"` // Other can sign, so a set may include it
	Restart      bool   `json:"restart,omitempty"`       // K on disk is another good key
	Unusable     bool   `json:"unusable,omitempty"`      // K on disk is missing or bad
}
```

- `Active` is the key of the running process. `Restart` is true when `K` on disk is another key that a
  restart would load. `Unusable` is true when `K` is missing, damaged or refused by the loader that the start uses:
  after a restart the signer could not sign. With either one, `Other` is left out and key set requests are refused.
- If a sibling's private file is damaged, unreadable or gone, `Other` comes from its `.pub`, with `OtherPrivate`
  false. That key can be removed from hosts, not added. S3 is the normal case of this.
- A bad sibling never stops the signer or an ordinary signature. It logs one line at startup: `signing key <kid>
  active; <kid> in slot next`.
- B's private half is in memory only while an update is signed.

**Request.** One new kind in the `approval_*_v2` wire family, `signing_keys_v2`:
- Local frame: `{"approval_proto":1,"kind":"signing_keys_v2"}`.
- Hosted: `GET /v2/approvals/signing-keys?requester_sub=…`, with `HostedGetQuery` as it is.
- The answer uses `Response` with one new field, `signing_keys`.
- `handleApproval` answers it in its own case, **after** the peer-uid check and the forwarder case and before
  `Current()` (`pkg/signerkit/daemon_approvals.go:667-680`), so it needs no lifecycle engine. The hosted server
  keeps its bearer key check. No MCP tool calls it.
- Places that list the kinds: `Kinds` and `validateResponse` (`src/approvalwire/wire.go:32`, `:211-253`; a refusal
  must not carry `signing_keys`), `isLocalRequest` and `DecodeLocalRequest` (`local.go:133-172`), `HostedRoute`
  (`hosted.go:118-142`), `approvalRoute` (`pkg/signerkit/hosted/approvals_v2_handlers.go:53`), the hosted client
  (`pkg/signerkit/hosted_v2_client.go:65`), `daemon.go:507-508`, and the test
  `src/approvalwire/hosted_test.go:90`.
- An older local daemon answers `unsupported kind`, which the client maps to `signer_incompatible`
  (`src/approvalwire/local.go:197-236`). An older hosted server answers `not_found`.

### 3.4 The approval record

**`keyset_update` is a `signed_admin` step of the existing `command_job` record.** There is no fifth
`approvalplan.Kind`. The ruled properties hold as they are: a grant can't cover it (§2.2), the async executor
doesn't dispatch it (`src/executor/execute_linux.go:86-95`), and the MCP gets no builder.

One step per host. Exact command:

```
SSHGATE_KEYSET seq=<current> from=<pub>[,<pub>] to=<pub>[,<pub>]
```

- `<pub>` is a full 32-byte key in canonical standard base64. The plan hash thus covers full keys.
- `seq` is the host's current sequence number, decimal, no leading zero, 0 to 2^53 − 1. A legacy `gate.pub` is 0.
- `from` is the host's current set in file order and `to` is the next set. Each has 1 to 4 keys, none twice. All
  are `sign` keys.
- `seq=0` needs exactly one key in `from`: a legacy file holds one.
- `to` is `from` with **one key added at the end**, or **one key removed** and the order kept.
- The command holds no time, nonce or digest. The signer computes those at pickup.

```go
// src/approvalplan/keyset.go (stdlib only)
type KeysetChange struct {
	Seq      uint64
	From, To []ed25519.PublicKey
}
func ParseKeysetChange(command string) (KeysetChange, bool) // true only if String() gives command back
func (c KeysetChange) String() string
func (c KeysetChange) Changed() (key ed25519.PublicKey, added bool)
```

**Job rules**, in the draft's and the plan's validation. A `signed_admin` step stays alone in its job, with one
exception: a job may have 2 to 32 steps if **all** are key set steps. Every job with a key set step needs:
- the same key added or removed, and the same `to`, in every step;
- coordinator `in_process_sync`, stop policy `never`, `mint_at_pickup` true;
- a signature lifetime of at most 300 s (`MaxStepTTL` gets a case).

So a batch shows one decision, and nothing hides beside it.

**Signature form.** The minted string is the complete gate line:

```
SSHGATE_KEYSET <b64url(payload)> <kid>:<b64url(sig)>[ <kid>:<b64url(sig)>]
```

- Today `src/approvalplan/record.go:874-878` allows no space and `src/approvalwire/wire.go:453-459` only
  `SSHGATE_SIG:`. Both now accept this form too, with single spaces: `record.go` only for a key set step,
  `wire.go`, which doesn't know the step, always.
- `maxSignatureLen` (`record.go:505-508`) stays. Its bound for such a step is about 2,150 bytes and the longest
  line is about 940. The new `user` field also fits: v2 fields take at most 156 bytes of the 256 spare ones,
  `user` at most 74.

### 3.5 What the signer checks and signs

**The checks** run at Submit, so that a bad request never reaches a human, and again at pickup, because the files
may have changed:
1. `SigningKeyPath` is set and `Restart` and `Unusable` are false;
2. every key in `from` and `to` is `Active` or `Other`;
3. `Active` is in `to`;
4. if `Other` is in `to`, its private half is here (it must sign, as authority or as the added key);
5. a key in slot `old` is never added, and a key in slot `next` is never removed.

A failure is `invalid_request`. What remains is exactly this:

| Signer | Host has | Change | Used by |
|---|---|---|---|
| S1 | A | add B | `init` |
| S1 after `use-old` | B | add A | `init` |
| S2 | A | add B | `init` (a host that missed it) |
| S2, S3 | A and B | remove A | `prune` |
| S3 after `destroy-next` | A and B | remove B (A signs) | `prune` |

**Signing.** One function in the signer core serves both signers:

```go
func (d *Daemon) signKeysetChange(cmd, host, user string, at, ttl int64) (line string, err error)
```

1. Parse the command and repeat the checks.
2. Build the current set: `FromLegacyPubKey` for `seq` 0, otherwise `Keyset{Seq, Keys}`; take its digest.
3. `BuildUpdatePayload` with host, user, `seq + 1`, `ts = at`, `exp = at + ttl` and a fresh nonce.
4. `SignKeysetUpdate(payload, other)`. `Other` signs only if it is in `to`; `Active` always signs. This one rule
   covers every row above: whichever of the two the host already has is the authority, and the added one proves
   possession.
5. `EncodeUpdateLine`, then `ParseUpdateLine` and `keyset.VerifyUpdate` against the current set. A line that the
   gate would refuse for its content never leaves the signer.

**Where it is called.** At the top of `signAtV` (`pkg/signerkit/daemon.go:1508`) and `signApproved`
(`pkg/signerkit/hosted_sign.go:66`), when `pickup` is true and the commands are key set changes. `signApproved`
holds `custodyMu` for the whole batch (`:101-102`) and `SignKeysetUpdate` takes it again, so branch **before**
that lock: a second `RLock` can deadlock behind a waiting writer.

**Every other path refuses the verb:** both functions with `pickup` false, and the legacy socket `sign` request,
next to the transfer refusal (`daemon.go:582-585`). Without that, `signAtV` would sign the command as an ordinary
v1 envelope, which no gate accepts.

**Freezers.** `approvalFreezer` (`daemon_approvals.go:522-548`) and `ordinaryFreezer`
(`pkg/signerkit/hosted/config.go:282-296`) call `(*Service).CheckKeysetJob(job)`. `StartApprovals` has the service
at hand (`config.go:243`). The hosted submit, minter and forwarder need no new branch.

### 3.6 The card

The same card and buttons, on Telegram and on the hosted page (`src/approvalreview`):

```
⚠️ SIGNING KEY CHANGE — approving this makes 12 server(s) ACCEPT a new signing key. Only approve a rotation you started.
ADD key: <44 characters>
It must be one of the two keys that --rotate-key printed on the signer's machine.
After this they accept signatures by: <44 characters> and <44 characters>
...
Command 1/12 [signed_admin] ttl=300s sha256=…
Route (requester's registry; signer-unverified)
web1 → deploy@192.0.2.10:22 fp=SHA256:…
Exact command (no hidden bytes)
SSHGATE_KEYSET seq=0 from=… to=…
[Approve all displayed commands (SIGNING KEY CHANGE)]  [Deny]
```

For a removal: `approving this makes 12 server(s) STOP accepting a signing key`, then `REMOVE key:` and the
resulting set, with the same comparison line.

- **The command of a key set step is shown whole, without display redaction,** because redaction hides about half
  of all public keys (§2.2). This is safe: `ParseKeysetChange` proves that every byte is fixed grammar, a decimal
  or a 32-byte public key. The code takes the unredacted path only when it returns true. Every other command is
  displayed as today.
- The headline lines come from the parsed command bytes of the snapshot, as a gate update's hash does. They are on
  part 1 and on the decision card.
- `Step` gains `KeysetChange bool` (`json:"keyset_change,omitempty"`). `validate.go` refuses a snapshot whose
  flagged command doesn't parse.
- The advisory model gets its own redacted copy, unchanged.
- **An approval that yields v1 envelopes says so:** `Not bound to one account: the signature is valid for every
  account of this server that trusts this signer.` It stands
  - on a Telegram card of a command or transfer record without `mint_at_pickup`, in the place of the pickup line
    (`src/signer/backend/telegram_v2.go:136-138`);
  - in `headlines` for a legacy snapshot of those kinds (`src/approvalreview/hosted.go:169`);
  - on the hosted page, for the same two cases (`v2PickupText` and `renderCommand` in
    `pkg/signerkit/hosted/refapp/assets/app.js:101-115`, `:317-337`).
- The label "agent's reason" stays: the signer can't tell the CLI from an agent, because both have the operator's
  uid (`daemon_approvals.go:636-645`).

### 3.7 The CLI

`sshgate keyset init | switch | prune [--force-prune]`, in `src/cli/cmd/sshgate/keyset.go`. The work is in
`src/mcp/tools/keyset_ceremony.go`, which no MCP tool calls.

**Every command starts the same way:**
1. **Ask the signer** (`signing_keys_v2`). With `Restart`, stop: `The signer has a new key on disk but still signs
   with the old one. Restart it, then run this command again.`
2. **Probe every Tier-2 host** in the registry with `SSHGATE_KEYSET_STATUS`: 8 at a time, 30 s each. Read-only
   hosts are counted and skipped.
3. **Classify.** Map each reported kid to `Active` or `Other`, rebuild the set **in the reported order** with the
   full keys, and compare the digest. A matching kid alone is not enough.
4. **Refresh the staged key** (below). Then print one line per host and the totals, and act.

The first row that matches is the class:

| Class | Condition | Printed |
|---|---|---|
| unreachable | no answer, or one that no other row covers | `unreachable: <SSH error>` |
| old gate | exit 77 | `gate is older than v0.4: update it first (sshgate.update_gate)` |
| broken | exit 70, or format `absent` | `its gate.pub is missing or cannot be read: repair it by hand` |
| foreign | an unknown kid, a `lease` key or a wrong digest | `holds a key this signer does not know. If you did not put it there, treat this server as compromised` |
| account | `account` differs from the registry's `user`, or is missing | §3.9 text |
| both | Active and Other | `accepts both keys` |
| active | only Active | `accepts only the active key` |
| other | only Other | `does not accept the active key`; if Other has no private half: `accepts only a key that no longer exists: re-key it by hand` |

**What each command does:**

| | `init` | `switch` | `prune` |
|---|---|---|---|
| Works in | S1, S2 | every state | S2, S3 |
| Changes hosts | S1: *active* and *other* get the missing key. S2: *other* gets B | none | *both*: remove the key in slot `old` |
| Taps | 1 per 32 hosts and per direction | 0 | 1 per 32 hosts |
| Exit 0 when | S1: all *both*, and B's private half is usable. S2: all *both* or *active* | not S1, and all *both* or *active* | all *active* |

Otherwise exit 1 with the list of what is left and why. Usage errors exit 2. In a state where a command doesn't
work, it says so, prints the command that comes next, and exits 1. The approver sees a fixed reason: `sshgate
keyset init: add a signing key`, or `sshgate keyset prune: remove a signing key`.

**Next-step texts.** The CLI prints the local and the hosted form, since it doesn't know which signer answers:

```
On the signer's machine, create the new key:
  local signer:   sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram --config <config> --rotate-key=new
  signer server:  sudo /usr/local/bin/sshgate-signer-server --signing-key-file <key file> --rotate-key=new
Then run: sshgate keyset init
```

- **`init`, S0 and S3:** the text above. In S3, if a host is *both*, *other* or unreachable, first: `These servers
  may still accept the retired key. Run "sshgate keyset prune" first: after --rotate-key=new this signer can no
  longer remove it.` In S3 always, before `new`: run `prune` on every other machine and login that uses this signer.
- **`init`, all ready:** `Next: sshgate keyset switch`. If B's private half is damaged or gone, the text for
  giving up the new key (below), and exit 1: the rotation can't go on with B.
- **`switch`, S1:** the hosts that are not *both*, then `--rotate-key=use-next`, the restart command and `sshgate
  keyset switch`. It prints them even when hosts are missing, so that one dead machine can't block a rotation, and
  says what the missing ones lose:
  - v0.4 gate: `refuses writes after the switch until "sshgate keyset init" reaches it`;
  - older gate: `UPDATE THIS GATE FIRST: after the switch it refuses its own update too`;
  - *account*: `register it again first, or it refuses writes, updates and its own removal after the switch`;
  - always: `The restart ends live standing grants.`
- **`switch`, S0, S2, S3:** `The signer signs with <key>.`, then the hosts that don't accept it. In S2 also the
  backup text, then `Next: sshgate keyset prune`.
- **The backup text:** `Back up the signer's key directory now. prune makes servers accept only the new key, and a
  backup from before the rotation does not hold it.` `--rotate-key=use-next` prints it, `switch` in S2 prints it,
  and `prune` prints it once more before its first request in S2.
- **`prune`, S1:** `The new key does not sign yet.` To go on: `sshgate keyset switch`. To give up the new key:
  `--rotate-key=destroy-next`, then `sshgate keyset prune`. While B's private half exists, the text first asks for
  `init` on every other machine and login: a host there that accepts only B is lost with it. If a host here accepts
  only the new key, that second text is replaced by `Run "sshgate keyset init" first: <aliases> accept only the new
  key`; with `--force-prune` it is printed all the same, with the hosts that will need re-keying by hand.
  Unreachable hosts are named too.
- **`prune`, S2, all done:** `checked: <N> servers in <registry path>: <aliases>. Run "sshgate keyset prune" on
  every other machine and login that uses this signer first. Then destroy the old key:` and the `--rotate-key=destroy-old`
  commands. Then: `After that, take a new backup of the signer's state and delete older ones: they still hold the
  old key.` In S3: `None of them accepts the retired key. If its private key file is still on the signer's
  machine, --rotate-key=destroy-old there removes it.` A private half that the signer can't read counts as S3.
- **`prune --force-prune`, S2:** first a normal prune. Then the same text, although hosts are missing, under two
  lists. The flag changes only what is printed. The CLI never deletes a key.
  - *other*: `These servers will need re-keying by hand once the old key is gone: over your own admin access,
    replace ~/.sshgate-gate/gate.pub with <staged gate.pub>`.
  - every other host that isn't *active*: `Not confirmed. Those that accept both keys need only "sshgate keyset
    prune" once they are back. Those that turn out to accept only the old key need re-keying by hand.`

**The staged key.** `pubkey-distrib/gate.pub` decides which key `sshgate add` installs.
- Each command rewrites it to `Active` if it differs. On a second client machine, `sshgate keyset switch` does
  that without a tap.
- `sshgate add` asks the signer when it is about to upload that file (`src/mcp/tools/provision.go:398-408`; not
  when it only registers a server that has a gate). If the signer answers with another active key, `add` releases
  its lock and refuses: `The staged signing key is not the one the signer uses. Run "sshgate keyset switch", then
  add the server again.` If the signer doesn't answer, `add` goes on as today. This needs one function field in
  `provisionCfg`.

Nothing else is stored, and `servers.json` is never written.

### 3.8 Sending an update

The existing synchronous coordinator (`src/mcp/tools/sync.go:185-219`), with these changes:
- `jobplan.BuildKeysetChange(options, targets, changes)` builds the draft with one target per step.
  `buildCommands` takes one target for all (`src/mcp/jobplan/draft.go:82`), so it is a sibling.
- `acceptSignatures` (`sync.go:687`) parses the line for a key set step and compares host, user, `seq`, previous
  digest, new keys and time window with the draft. The gate checks the signatures.
- **The line is sent as it is.** For other steps the client appends the command (`sync.go:565`). Here that would
  break the gate's parser.
- `runner.go:194` accepts the `SSHGATE_KEYSET ` prefix for a key set step only. `RunPhasedTo` refuses that prefix
  too when there is no pre-start guard (`src/mcp/ssh/phased.go:44`).
- `stepKind` (`runner.go:311-319`) gets `AdminKeyset`. Today everything but a revoke counts as a gate update.
  Three places list the admin kinds: `admin` at `runner.go:215` (output limit and evidence), the early return at
  `postcond.go:25` (without it a missing receipt counts as success), and `adminExitAnnotation`
  (`postcond.go:71-95`).
- **Success** is exit 0 and `SSHGATE_KEYSET_OK seq=<n> digest=<hex>` with the expected values. Exit 65, 70 or 77
  is `failed`, and the batch goes on. A missing or wrong receipt is `indeterminate`.
- Each approval has an overall limit of 610 s (310 s to claim, 300 s of signature), so a hanging host can't hold
  the CLI for ever.

**After each approval the CLI probes all hosts of the batch again, and that answer is what it reports.** Exit
codes only add the reason. This is the lost-answer rule of GNK §3.3: at the target, it is applied; at the old
state, the next run asks for a fresh update; anything else is reported.

An abort status ends the batch (§2.2). The same run then names the host that ended it and asks once more for the
hosts after it that the new probe still finds ready. The host that ended the batch is not asked for again in that run,
so each approval settles at least one host. Otherwise a host that answers the probe and drops the change would keep
its whole batch from it, on every run. A declined or expired approval still ends the command.

### 3.9 The account in envelope v2

**Field.** `SigPayload` gains, after `Kid`:

```go
User string `json:"user,omitempty"` // the account on Host; v2 only
```

- v2 requires it: 1 to 64 bytes with the alphabet of `ResolvedUser`. v1 must not carry it. The check is in
  `validatePayload` (`src/sigwire/context.go:208-235`).
- **Producers** take it from `Target.ResolvedUser`: `approvalMinter.Mint` through `signRequestCmd`, one value per
  leg through `signTransferLegsAtV` (each leg logs in as its endpoint's user), and `ApprovalV2Minter.Mint` through
  `HostedSignCommand`. `signRequestCmd` is also the legacy socket's JSON type (`daemon.go:253-278`), so its field
  is `json:"-"`. Otherwise the strict decode would accept a new member.
- **Clients** compare it before dispatch: `sync.go:711-712`, `src/executor/execute_linux.go:468`,
  `src/mcp/jobplan/transfer.go:99-120`. For v1 they require it to be empty.
- `UpdatePayload` gains a required `user`, after `host`. Without it, two accounts of one host that both hold A at
  `seq` 0 would accept the same line, because their digests are equal. Today that is harmless (both keys are the
  signer's), but slice 4 puts a `lease` key in the same payload.

**The gate's side.** `gate.VerifyKeyset` and `keyset.VerifyUpdate` take the gate's account as a parameter and
compare it last, next to the host.
- Source: `LOGNAME`, read once by `accountFn` in the gate's `main.go`. ssh(1) documents that the server sets it to
  the login name.
- A v2 envelope with another account, or an empty `LOGNAME`, is refused: exit 65, `ErrAccountMismatch`, `signed
  payload account does not match this gate's account`. This is before the nonce ledger, so nothing is used up.
- v1 is unaffected, so `update_gate` and `revoke_server` still work on a host with this problem.
- **`LOGNAME` can only refuse, never allow.** It must match a value inside a signature that a human approved.
  Whoever can set it for an account already controls that account or its SSH server. The rule that the environment
  never picks the trust anchor (`src/gate/cmd/sshgate-gate/main.go:758-768`) stands.

**No wasted tap, no lockout by an alias.** A server may know the account under another spelling (`user`,
`user@domain`). So the probes report it: `SSHGATE_JAIL` and `SSHGATE_KEYSET_STATUS` gain `"account":"<LOGNAME>"`,
always present. `requireSigV2` (`src/mcp/tools/netcap.go:82`) already asks the gate before each Submit. It now
refuses there in two cases:
- `sig_v2` true but no `account`: a development gate from slice 2. Denial `gate_update_required`.
- `account` differs from the registry's `user`: new denial `account_mismatch`, `ActionEscalateToHuman`, not
  retryable: `The server calls this account "<account>", but SSHGate has it registered as "<user>". Nothing was
  submitted. Ask the user to remove <alias> from servers.json and run "sshgate add <alias>
  <account>@<host>:<port>". The gate on the server stays as it is.` That works because `add` on a server with a
  live gate only registers it (`src/mcp/tools/provision.go:305-309`).

**`sshgate add` must accept what that text prints.**
- `parseUserHostPort` splits at the **last** `@`; a host never holds one.
- `validateUser` accepts `^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`. This stays inside the `ResolvedUser` alphabet and
  holds no shell character, because `RevokeGuide` prints the name in `~<user>` paths
  (`src/mcp/tools/deprovision.go:63-64`).

**Not supported: an account whose login name is outside that pattern,** such as `DOMAIN\user`.
- The name comes from a remote host, so one that doesn't match isn't shown: `The server calls this account by a
  name that SSHGate can't register. v0.4 can't run writes there: use another account.`
- Reads go on, and `update_gate` and `revoke_server` (v1) work until the switch, so there is time to use another
  account. `switch` lists such a host. The upgrade guide says to compare `id -un` (a read, also on an old gate)
  with the registered user **before** the gate update.

### 3.10 Low-order keys

`validateKeys` (`src/keyset/keyset.go:428-466`) refuses a public key that, with the top bit of byte 31 cleared, is
one of these seven encodings (little endian, computed for this plan):

| Encoding | Order |
|---|---|
| `00` × 32 | 4 |
| `01`, then `00` × 31 | 1 |
| `ec`, `ff` × 30, `7f` | 2 |
| `ed`, `ff` × 30, `7f` (y = p, not canonical) | 4 |
| `ee`, `ff` × 30, `7f` (y = p + 1, not canonical) | 1 |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05` | 8 |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a` | 8 |

A fixed table, no new dependency. `validateKeys` runs for key set documents, for updates and for digests. A legacy
`gate.pub` with such a key still loads for commands, as today, but its status probe and every update fail.

### 3.11 An old gate binary and a first key set

Both sides decide under `gate.pub.lock`, so whichever comes second is refused:
- **`handleUpdate`**, only for a binary **without** the marker, takes the lock before it reads `gate.pub` and
  holds it until the binary is replaced. If the lock fails: exit 70, nothing changed.
- **`handleKeysetUpdate`**, under the lock it already holds and only when the current set is legacy, reads the
  installed gate binary (path from `gateDirFn`). No marker: exit 65. Unreadable: exit 70.

Updates to v0.4 or later never take the lock, so a filesystem without locks blocks none of them.

**Residual (T5):** an old gate process that is still receiving an old binary when a v0.4 gate update and a first
key set both finish. That old process has neither check.

## 4. Where it can stop, repeat or race

The named command goes on from there. Only rows 20, 24 and 25, and giving up B while
a host accepts only B, can need work by hand; each has a warning before it.

| # | Event | What survives | Then |
|---|---|---|---|
| 1 | Crash in `new`, or `new` run twice | the first B, or only a `.tmp` file | `new` again: same key, `.pub` repaired; a `.tmp` key was never shown and is removed |
| 2 | `K.next` damaged or lost after `init` | A signs; hosts accept both | `destroy-next`, `prune`, `new`, `init` |
| 3 | Declined, expired, or the CLI killed while waiting | hosts unchanged | the same command. A late tap runs nothing: only the dead CLI had the claim token |
| 4 | The Claim answer is lost | the record holds the lines | the existing Claim loop gets the same bytes |
| 5 | The line is sent, its answer lost | the host is before or after, never between | the probe after the batch decides; else the same command |
| 6 | Host unreachable | its old set | listed; the same command later |
| 7 | Batch applied in part, or the approver shortened the validity | each host before or after | the same command, one more tap |
| 8 | Two operators run `init` at once, or two aliases name one gate | the first update per host wins; `prev_seq` refuses the second | the probe shows the target; both report success |
| 9 | Two accounts on one host | separate `gate.pub` files and locks | two steps; `user` keeps each update to its own |
| 10 | Crash in `use-next` before the rename | S1' | `use-next` again; meanwhile A signs |
| 11 | Crash in `use-next` after the rename | S2 with stale public files | `use-next` again repairs them; the signer reads only `K` |
| 12 | Switched on disk, not restarted | A signs; ordinary writes go on | key set requests are refused; the CLI says "restart". Any restart completes the switch, but only while `K` is a good key: with `Unusable` (§3.3), repair `K` before a restart |
| 13 | Switched while a v0.4 host has only A | it refuses new writes; reads work | `init`: A is in slot `old` and gives the authority |
| 14 | Switched while a host has a pre-v0.4 gate | it knows only A and has no key set verb | `use-old`, restart, update the gate, `init`, `use-next`, restart |
| 15 | Signed by A just before the restart | valid at most 300 s | runs where A is still accepted; refused after a prune |
| 16 | Approved before the restart, claimed after | signed by B | runs on every prepared host |
| 17 | Host added during the rotation | it has the staged key | `init` again |
| 18 | `prune` interrupted | hosts accept both, or only B | `prune` again |
| 19 | `use-old` after a prune began | hosts with only B refuse A | `init` adds A again. `use-old` prints this warning |
| 20 | A destroyed too early | hosts with both: B works | `prune`: B alone can remove A. Hosts with only A: re-key by hand; `--force-prune` listed them |
| 21 | B given up while hosts accept both | A works | `prune`: A alone can remove B |
| 22 | Old gate binary and first key set on one host | - | the second one is refused (§3.11) |
| 23 | Crash in `destroy-old` or `destroy-next` | before the unlink: as before it. After it: the public half | the same action again |
| 24 | `new` while a late host still accepts A (S3) | the signer forgets A; the host shows as *foreign* | re-key by hand. `init` warns before it prints `new` |
| 25 | The signer is restored from a backup | from S1: A signs, B is in `next`. From before `new`: only A | S1: `use-next`. Before `new`, after a prune: re-key by hand; the backup text of §3.7 prevents it |

**Invariants to test**
- I1. The active key is in every set the signer signs.
- I2. No action except `destroy-*` removes the last copy of a private key, and after `destroy-*` no name in the
  directory leads to that key.
- I3. A host changes only by one update that names its exact previous set, or not at all.
- I4. From every state in rows 1 to 23 the commands reach the end, but for a host with only a destroyed key.

## 5. Generations

| Signer | Client | Gate | Result |
|---|---|---|---|
| this slice | this slice | this slice | v2 with `user`; key set commands work |
| this slice | this slice | slice 2 development gate | writes refused before Submit (`gate_update_required`); `update_gate` (v1) works |
| this slice | this slice | v0.2 | as GNK §3.4; `init` lists the host as an old gate |
| this slice | v0.3 | any | v1, byte-identical. Since §14 this gate refuses it for writes, reveals and transfers |
| v0.3 | this slice | any | Submit refused, as GNK §3.4; `sshgate keyset` says "upgrade the signer first" |
| slice 2 development signer | this slice | any | the envelope has no `user`: refused `signer_incompatible`, nothing sent |

After the switch, a v0.4 gate that has only A refuses every signature. What it says differs:
- **v2:** `unknown signing key id` (`src/gate/errors.go:55`). The note becomes: `The gate says it does not accept
  the signer's current key. Do not retry: ask the user to run "sshgate keyset init".` `ErrAccountMismatch` gets
  the text of §3.9.
- **v1** (`update_gate`, `revoke_server`, signed network reads, v0.3 clients): `signature verification failed`
  (`src/gate/verify_keyset.go:93-106`), which also fits a damaged signature. The generic exit-65 texts gain: `If
  this happens again, the server may not accept the signer's current key: ask the user to run "sshgate keyset
  init".`, and say "retry once" where they said "retry".

No text says that nothing ran: a signed step's stderr is not evidence for that.

## 6. Threats

- **An agent on the client machine** has the operator's uid.
  - It can submit a `keyset_update`, which a human must approve. The worst result of a wrong approval is a row of
    the table in §3.5: the active key stays, no foreign key enters.
  - It can remove an alias from `servers.json`, so that `prune` misses that host. Destroying A then costs that
    host its writes, not its integrity. That is why the last text names every alias it checked.
  - It can replace the staged `gate.pub`. That residual exists today.
- **A compromised host** can lie about its own state. That affects only itself. It can also answer the probe and then
  drop the change, which ends the batch: that costs one more approval for the hosts after it, and keeps none of them
  from the change (§3.8).
- **A compromised hosted server** holds the active key, which every host trusts. Its key report can stage a
  foreign key on the client, and new servers would then trust that one. This gives it nothing it lacks. After a
  rotation away from it, such a server shows as *foreign*.
- **A stolen signer machine or key copy:** T6 stands. The thief can rotate hosts too. A host the thief changed
  shows as *foreign*, and no update includes it.
- **T2(i) shrinks to v1, and the requester can still choose v1.** No v1 envelope carries an account.
  - That covers gate updates, revokes and signed network reads.
  - It also covers **ordinary writes, reveals and transfers** from a draft without `mint_at_pickup`
    (`src/approvalplan/plan.go:150`, `src/sigwire/context.go:146-149`) or through the legacy socket request. v0.3
    clients need these paths, so this slice can't close them.
  - An agent can thus still get an approval for `deploy` and also run it as `root` on the same host, if both
    accounts trust the signer. The card says so (§3.6). A grant that names an account no longer auto-signs a v1
    write: a human is asked. A grant from an older client still does. Retiring v1 (F2 of GNK §11) closes both.
  - **Changed by §14:** a v0.4 gate now refuses v1 for ordinary writes, reveals and transfers.
  - In v2 the account is the one the requester's registry names. No signer can check it, so a human must see it: the
    card of a write shows it, and so does the card of a grant. A grant covers only writes with its registry entry
    and its account, so after an edit of `servers.json` a human is asked again. A grant from an older client names no
    account. Its card says so, and that its signatures may be valid for every account. Only the digest binds it.
- **Backups** from before the switch bring A back as the active key. Those from before `new` don't hold B.

## 7. Ruled calls

- **D1. The CLI keeps no state.** A progress file could disagree with the hosts.
- **D2. The switch is a file operation and a restart, not an approval and `RotateTo`.** `RotateTo` is lost at the
  next restart, and the hosted service can't write its key directory. Whoever can write that directory can already
  replace the key.
- **D3. `keyset_update` is a `signed_admin` step, not a fifth kind.** It has every ruled property, and avoids new
  cases in every kind switch, several of which default silently (`plan.go:215-223`, `:260-269`).
- **D4. One approval for up to 32 hosts.** Identical cards teach people to tap without reading.
- **D5. Full keys in the command.** The plan hash then binds keys, not 64-bit ids. The signer computes
  `prev_digest`, so the card shows the previous set and not a hash.
- **D6. `Active` in every set and never a retired key added:** this makes a mistaken approval harmless.
- **D7. Two keys at most, though a set holds four.** The signer has two; more has no user.
- **D8. The key set command is shown unredacted.** Redaction would hide about half of all keys.
- **D9. A new read request for the signer's keys.** Hosts report only kids, and only the running process knows
  which key it signs with. Key order comes from the status probe.
- **D10. `switch` doesn't block on unready hosts.** One dead machine must not stop a rotation.
- **D11. `LOGNAME` only, no passwd lookup.** The gate has no cgo, so directory accounts would not resolve and
  would need `LOGNAME` anyway. With one source, probe and check can't disagree.
- **D12. The account is checked before the tap,** or a spelling difference costs one approval per write.
- **D13. Destroying A is never automatic.** The signer can't know the last host, and it can't be undone.
- **D14. `use-old` stays:** it is the only in-band way out of row 14.
- **D15. A destroyed key keeps its public half until the next `new`.** It can sign nothing, and it is all that a
  late host needs to drop the key. One slot is enough: `init` warns before it is reused.
- **D16. `prune` prints the backup text and asks nothing.** The approval that follows is the pause.

**Rejected:** a two-key document for new hosts during a rotation (an older staged gate would refuse every
command); merging aliases with one fingerprint (cloned machines share fingerprints).

## 8. Build

Every step is one commit with `make vet` and `make test` green. Every test name below is new unless marked. Run
each check with `-count=1`. Two rules for every step:
- **Pinned mutants.** The sets in `scripts/srcmut/sets/` pin source lines: `v04-gnk`, `v04-slc`, `p43`, `p44`,
  `p51-registry`, `p51-sdk` and `adm` touch files that this slice edits. Before each commit, each pinned `old`
  text in an edited file must still match as often as before. `make test` doesn't check it.
- **Callers behind a tag.** `make vet` and `make test` skip `tests/integration`. A step that changes a function
  signature also runs `go vet -tags=integration ./tests/integration/...`.

**R1. `user` in envelope v2, optional.** `src/sigwire`, `pkg/signerkit`, `pkg/signerkit/hosted`, `src/mcp`,
`src/executor`.
- Add the field; v1 refuses it; v2 accepts it. All three producers fill it, all three clients compare it with the
  step. Test fakes that mint v2 envelopes fill it too.
- Tests: `TestV1RefusesUser`, `TestV1GoldensUnchanged` (existing, untouched), `TestPickupEnvelopeNamesTheAccount`
  (local, hosted, both transfer legs), `TestLegacySignRequestRefusesUserMember`, `TestClientRefusesAnotherAccount`
  (sync, executor, transfer).
- `v04-slc.json` pins `HostedSignCommand` at `approvals_v2_engine.go:682`: update the pin here.
- Check: `go test ./src/sigwire ./pkg/signerkit/... ./src/mcp/... ./src/executor/... -run 'User|Account'`

**R2. The gate requires and checks the account.** `src/sigwire`, `src/gate`, its command.
- `validatePayload` requires `user` on v2. `VerifyKeyset` takes the account. `accountFn` reads `LOGNAME`. Both
  probes report `account`.
- Goldens that move, here only: the v2 payload, envelope and signing bytes in `src/sigwire/context_test.go:31-59`.
  `TestJailVerbOneJSONLine` gains the field. No v1 golden changes.
- Tests that start a gate with their own environment need `LOGNAME` (`tests/integration/gnk_test.go:44-46`,
  `src/gate/cmd/sshgate-gate/generations_e2e_test.go:158`).
- Other tests that call `VerifyKeyset`: `pkg/signerkit`, `pkg/signerkit/hosted` (two files), `src/mcp/tools`,
  `src/executor/cmd/sshgate-executor` and `tests/integration/slc_pickup_test.go`.
- Tests: `TestV2RequiresUser`, `TestAccountMismatchRefusedBeforeLedger` (same signature then runs on the right
  account), `TestEmptyLognameRefusesV2`, `TestV1IgnoresAccount`, `TestProbesReportTheAccount`.
- Check: `go test ./src/sigwire ./src/gate/... ./pkg/signerkit/... ./src/mcp/... ./src/executor/...`, `make
  verify-gate-closure` and the integration vet

**R3. Refuse before the tap, register such accounts, and stop saying "retry".** `src/mcp`, `src/cli`.
- `capability.ParseSigV2` returns the account too. `requireSigV2` applies §3.9. Both new verdicts go into
  `denial.go` and its two table tests.
- `parseUserHostPort` and `validateUser` as in §3.9. In `TestValidateUser` the cases "starts with digit",
  "contains uppercase", "contains dot" and "33 chars" change sides.
- One `jobplan` function next to `SignatureReuseNote` (`outcome.go:77`) recognises the two v2 refusals.
  `StepOutcome` calls it right after the reuse check (`:155`), so it covers writes, reveals **and both transfer
  legs**. The step is `failed`, not retryable, with a fixed annotation, a verdict (`signer_key_not_accepted`, new,
  `ActionEscalateToHuman`; or `account_mismatch`) and the note of §5.
  - The two texts become constants in `src/sigwire/net.go`, like `GateDenyReplay`. `capture.Write` and
    `outcomeBytes` (`capture.go:53-108`) must know them, or a transfer's send leg and a cut output lose them. The
    early returns at `transfer.go:172` and `:210` must cover the new verdicts, or the transfer texts overwrite
    them.
  - Users of it: `run.go:520`, `run_batch.go:377`, `server.go:706-723`, and `await_approvals.go:270`, which has
    only the annotation.
- The generic v1 texts of §5: `gateDenyNote` (`run.go:671`, also used at `netroute.go:125`), `server.go:723`,
  `outcome.go:161-172`, `updateExitNote` (`:219`), the revoke text (`:174-179`), and the `bad_signature` entry in
  `denial.go:176-187`.
- Tests: `TestAccountMismatchSpendsNoTap` (all six callers), `TestMissingAccountAsksForGateUpdate`,
  `TestForeignAccountTextIsNotEchoed`, `TestAccountRemedyParses` (feeds the printed `<account>@<host>` back
  through `sshgate add`'s parser and validator, with and without a port), `TestUnknownKeyNoteNeverSaysRetry`
  (write, reveal, send, receive, async, a cut output), `TestV1BadSignatureNamesTheKey` (update, revoke, network
  read), `TestRefusalNeverSaysNothingRan`.
- Check: `go test ./src/mcp/... ./src/cli/...`

**R4. Key set payload and low-order keys.** `src/keyset`, `pkg/signerkit/keyset_sign_test.go`.
- `UpdatePayload.User` is required, and `VerifyUpdate` takes the account. Add the table of §3.10 to
  `validateKeys`. The key set payload golden (`context_test.go:63-69`) moves here.
- Tests: `TestUpdateForAnotherAccountRefused`, `TestUpdatePayloadRequiresUser`, `TestLowOrderKeysRefused` (14
  encodings, in a document, an update and a digest). The table proves itself: for each key, `ed25519.Verify`
  accepts the signature R = identity, S = 0 for some message among 1000.
- Check: `go test ./src/keyset ./src/gate/... ./pkg/signerkit -run 'Update|LowOrder|Keyset'` and the integration
  vet

**R5. Old gate and first key set.** `src/gate/cmd/sshgate-gate/update.go`, `keyset.go`.
- Both halves of §3.11. Tests that apply a first key set need a gate file with the marker beside `gate.pub`; add
  that to the test helper.
- Tests: `TestOldBinaryAndFirstKeysetNeverMeet` (stop each side after its check, run the other, both orders),
  `TestOldBinaryWaitsForKeysetLock`, `TestMarkedBinaryTakesNoLock`, `TestFirstKeysetNeedsMarkedGate`,
  `TestLaterKeysetSkipsTheBinaryCheck`.
- Check: `go test ./src/gate/cmd/sshgate-gate -run 'Keyset|OldBinary|MarkedBinary'`

**R6. Key files.** New `pkg/signerkit/rotation_files.go`.
- `RotateKeyFiles(keyPath, pubPath, action) (KeyFilesResult, error)` and the sibling reader of §3.3. A hook runs
  before every file operation, for the kill tests. Setting the owner goes through a seam, so that a test without
  root sees the call and its place.
- Tests: `TestRotateKeyKillPoints` (for each action stop before every operation: the signer still starts, I2
  holds, no `.tmp` file survives the next action, and the same action then finishes), `TestNewNeverOverwrites`,
  `TestUseNextChecksTheSeed`, `TestDuplicateSiblingIsAbsent`, `TestDestroyNeverTouchesActive`,
  `TestDestroyKeepsPublicHalf` (both slots), `TestNewForgetsRetiredKey`, `TestOwnerSetBeforePublish`,
  `TestForeignOwnerSiblingRefused`, `TestSymlinkSiblingRefused`.
- Check: `go test ./pkg/signerkit -run 'RotateKey|UseNext|Sibling|Destroy|OwnerSet|NewNever|NewForgets'`

**R7. `--rotate-key` on both binaries.** The two `main.go` files.
- Output of every action: both full keys and which one signs after a restart. `new` adds `Compare these with the
  approval card.`, `use-*` the restart command and that grants end, `use-next` the backup text.
- Tests: `TestRotateKeyFlagRefusesHostedBackend`, `TestRotateKeyFlagRunsBeforeNonRootCheck` (hosted),
  `TestRotateKeyFlagWhileDaemonRuns` (local), `TestRotateKeyFlagExcludesOtherActions`,
  `TestRotateKeyFlagPrintsBothKeys`.
- Check: `go test ./src/signer/... ./src/signer-server/... -run RotateKey`

**R8. Record form and card.** `src/approvalplan`, `src/approvalwire`, `src/approvalreview`, `src/signer/backend`,
`pkg/signerkit/...`.
- §3.4 and §3.6. In the same commit every signing path refuses the verb (`signAtV`, `signApproved`, the legacy
  `sign` request), so no commit can approve something the signer would sign wrongly. R9 opens the two pickup
  paths.
- The account line of §3.6 changes the goldens of legacy sign cards and `approvals.test.js`.
- Tests: `TestKeysetChangeRoundTrip` (and a fuzz target), `TestKeysetJobRules` (mixed with a write, mixed
  directions, different `to`, executor coordinator, other stop policy, no pickup, 33 steps: all refused),
  `TestGrantNeverCoversKeyset`, `TestKeysetSignatureFormOnlyOnKeysetStep`, `TestKeysetCardShowsFullKeys` (200
  random keys, no hidden byte), `TestOnlyParsedKeysetIsUnredacted`, `TestLargestKeysetJobFitsTheCard` (32 hosts,
  longest names), `TestKeysetCard_Golden` (add, remove), `TestLegacySignRefusesKeyset`,
  `TestHostedV1NeverSignsKeyset`, `TestV1CardNamesTheAccountGap` (record without pickup, legacy request; absent on
  a pickup record).
- Check: `go test ./src/approvalplan ./src/approvalwire ./src/approvalreview ./src/signer/backend
  ./pkg/signerkit/... -run 'Keyset|Card|Golden|Grant'` and `make test-refapp-js`

**R9. Checks and signing in the core, local signer.** `pkg/signerkit`.
- `Config.SigningKeyPath`, `SigningKeys`, `CheckKeysetJob`, `signKeysetChange`, the two branches, the local
  freezer, the startup log line. The local `main.go` passes the path.
- Tests: `TestKeysetSignsOnlyLegalChanges` (every signer state × every `from` and `to` over {A, B, foreign}:
  exactly the rows of §3.5 pass), `TestKeysetCheckedAgainAtPickup`, `TestKeysetRefusedWhileRestartPending`,
  `TestRetiredKeyNeverAdded`, `TestDamagedSiblingRemovableNotAddable`, `TestDestroyedKeyStillRemovable` (S3, both
  slots), `TestLockedSignerSignsNoKeyset`, `TestKeysetLineVerifiesAtTheGate`.
- Check: `go test -race ./pkg/signerkit -run 'Keyset|Sibling|SigningKeys|Retired'`

**R10. Hosted signer and the key request.** `src/approvalwire`, `pkg/signerkit`, `pkg/signerkit/hosted`,
`src/mcp/sign`, hosted `main.go`.
- `signing_keys_v2` end to end: local answer, forwarder, HTTP route, client method. All places are listed in §3.3.
  `StartApprovals` passes the core to `ordinaryFreezer` and to the new route, because `AttachApprovals` gets only
  the engine (`approvals_v2_handlers.go:22`).
- Tests: `TestSigningKeysLocalAndForwarded`, `TestSigningKeysHoldNoPrivateByte`, `TestSigningKeysNeedsAllowedUID`,
  `TestSigningKeysOldSigner` (both answers of §3.3), `TestSigningKeysWithoutEngine`,
  `TestHostedKeysetApprovalMintsGateLine`, `TestHostedKeysetNeedsQuorum`.
- Check: `go test -race ./src/approvalwire ./pkg/signerkit/... ./src/mcp/sign -run 'SigningKeys|Keyset'`

**R11. Send and confirm.** `src/mcp/jobplan`, `src/mcp/tools/sync.go`, `src/mcp/ssh/phased.go`.
- §3.8: builder, `AdminKeyset`, receipt, annotations `AnnKeysetRefused`, `AnnKeysetReplaceFailed`,
  `AnnKeysetUnconfirmed`, `acceptSignatures`, the line sent as it is.
- Tests: `TestKeysetLineSentUnchanged`, `TestKeysetLineForAnotherStepRefused` (each compared field),
  `TestKeysetFailureDoesNotEndBatch`, `TestKeysetWrongReceiptIsIndeterminate`, `TestKeysetOutputIsBounded`,
  `TestKeysetLineNeedsGuard`, `TestExecutorHoldsKeysetStep`.
- Check: `go test ./src/mcp/jobplan ./src/mcp/tools ./src/mcp/ssh ./src/executor -run Keyset`

**R12. The CLI.** `src/mcp/tools/keyset_ceremony.go`, `src/cli/cmd/sshgate`.
- §3.7, with the check in `sshgate add`. Tests: `TestKeysetClassify` (each class and their order, both key orders,
  right kid with wrong digest), `TestKeysetCommandsPerState` (each command in each signer state: exit code, text,
  no approval where none is due), `TestStagedKeyFollowsTheSigner`, `TestAddRefusesRetiredStagedKey` (also: signer
  silent, and a server with a live gate: no refusal), `TestPruneWarnsAboutBackupFirst`,
  `TestGiveUpTextNeedsActiveEverywhere`, `TestReportComesFromTheProbe`, `TestForcePruneOnlyPrints`,
  `TestKeysetSplitsAt32`, `TestNoMCPToolReachesKeyset` (tool list and call graph).
- Check: `go test ./src/mcp/... ./src/cli/...` and `make verify-mcp-closure`

**R13. The whole ceremony with real gates.** `tests/integration/key_rotation_test.go`, without Docker, on the
pattern of `gnk_test.go`.
- `TestRotationResumesFromEveryStop`: three hosts, two of them accounts of one host. For every pair of signer
  state and host states, and every stop in §4 that a test can cause, the same command reaches the end. After each
  stop check I1 to I4 and that a signed write runs on every prepared host. Include a host that returns after
  `destroy-old`, and B given up after `init`.
- `TestRotationHosted`: once through with the hosted signer behind the forwarder.
- `TestSSHDSetsLogname`: a real unprivileged `sshd` on a loopback port, with its own config, host key and
  `authorized_keys` in a temporary directory, `AcceptEnv LOGNAME`, and a client that sends another `LOGNAME`. The
  forced command must see the login name. **The account check rests on this and it has not been run yet:** if it
  fails, stop and return to §3.9. Without an `sshd` it skips, except in the strict integration run.
- Check: `go test -race -tags=integration ./tests/integration -run 'Rotation|Logname'`

**R14. Mutants and documents.**
- `scripts/srcmut/sets/v04-rot.json` (§10) and the documents (§11).
- Check: `make selftest-srcmut`, `make test-srcmut` with the new set and those of the rule above, `make preflight`

**Review.** R2 to R6 and R8 to R10 touch wire formats, keys or trust boundaries: they get the independent review
that `docs/BUILD-PLAN.md` asks for.

## 9. Line budget, non-test

"Added" is what `git diff --numstat` counts from `bcc7b9e` to `95c0cc2`, comments and blank lines included, without
tests and `statetest`.

| Package | Lines | Added |
|---|---|---|
| `src/sigwire`, `src/keyset` | 80 | 89 |
| `src/gate` and its command | 75 | 96 |
| `src/approvalplan` | 120 | 215 |
| `src/approvalreview`, `src/signer/backend`, `src/approvalwire` | 145 | 200 |
| `pkg/signerkit` | 335 | 882 |
| `pkg/signerkit/hosted`, its page included | 60 | 36 |
| signer and signer-server commands | 80 | 58 |
| `src/mcp/jobplan`, `src/mcp/ssh` | 110 | 244 |
| `src/mcp/tools`, `sign`, `capability`, `server.go` | 280 | 943 |
| `src/executor`, `src/cli/cmd/sshgate` | 155 | 87 |
| **Total** | **1440** | **2850** |

Six rows are more than 20 % over:
- **`pkg/signerkit`:** the key files (R6) alone take 510. The rules on owner, mode, symlinks, duplicates and crashes
  are most of it. R9 took about 280.
- **`src/mcp/tools`:** the CLI's work is 759 lines, and about half of them are the printed texts and their order.
- **`src/mcp/jobplan`:** R3's refusal notes took 98 of the 110 lines before R11 began.
- **`src/approvalplan`:** the parser of the exact command (75), and the line form that two packages share.
- **`src/approvalwire`, `src/approvalreview`:** the answer about the keys (59) has a type and checks of its own, and the
  hosted page and the snapshot each check the headline.
- **`src/gate`:** 96 added, 27 removed. About a third of R5 is comments.

r1 said 1350. The 90 more: account names and the staged key check in `sshgate add`, the account line on v1 cards,
the refusal notes for transfers and v1, and the code places that r1 had missed. More than 20 % over in one
package: stop and say why before going on.

## 10. Mutants that must die

| Mutant | Killed by |
|---|---|
| gate skips the account check, or does it after the ledger | `TestAccountMismatchRefusedBeforeLedger` |
| `VerifyUpdate` ignores `user`; account not compared before the tap | `TestUpdateForAnotherAccountRefused`, `TestAccountMismatchSpendsNoTap` |
| one low-order row missing; sign bit not cleared | `TestLowOrderKeysRefused` |
| `handleUpdate` without the lock, or released before the replace; `handleKeysetUpdate` without the marker check | `TestOldBinaryAndFirstKeysetNeverMeet` |
| `use-next` renames before it links; seed not compared; owner set after the rename | `TestRotateKeyKillPoints`, `TestUseNextChecksTheSeed`, `TestOwnerSetBeforePublish` |
| `destroy-*` removes the public half; duplicate sibling not ignored, or `K.old.pub` read before slot `next` | `TestDestroyKeepsPublicHalf`, `TestDuplicateSiblingIsAbsent` |
| `Active` not required in `to`; slot `old` addable; `Restart` ignored | `TestKeysetSignsOnlyLegalChanges`, `TestRetiredKeyNeverAdded`, `TestKeysetRefusedWhileRestartPending` |
| no second check at pickup | `TestKeysetCheckedAgainAtPickup` |
| a mixed batch, or two values of `to`, accepted | `TestKeysetJobRules` |
| any `SSHGATE_KEYSET` command displayed unredacted, parsed or not | `TestOnlyParsedKeysetIsUnredacted` |
| classification by kid without digest | `TestKeysetClassify` |
| `sshgate add` uploads a staged key that isn't active | `TestAddRefusesRetiredStagedKey` |
| target split at the first `@`; the unknown-key refusal stays retryable | `TestAccountRemedyParses`, `TestUnknownKeyNoteNeverSaysRetry` |
| `AdminKeyset` missing from the early return in `postcond.go` | `TestKeysetWrongReceiptIsIndeterminate` |
| backup text after the first request | `TestPruneWarnsAboutBackupFirst` |
| result taken from the exit code, not the probe; command text appended to the key set line | `TestReportComesFromTheProbe`, `TestKeysetLineSentUnchanged` |

## 11. Documents

- **`docs/THREAT-MODEL.md`:** T2(i) shrinks to v1 (`:668-671`), with the full list of §6 and that the requester
  chooses v1. T5 becomes the residual of §3.11 and loses "Never send those two" (`:680-689`). T6 names the
  ceremony. The intro (`:29-32`) adds the account to what a v2 signature binds. New: the residuals of §6.
- **`docs/design.md`:** the envelope and update fields, `account` in both probes, the low-order rule, the guard's
  lock (`:186-227`).
- **`docs/install-step-by-step.md`:** a new section "Replace the signing key" with the nine steps (`new`, `init`,
  `use-next`, restart, `switch`, **back up the key directory**, `prune`, `destroy-old`, **new backup, delete older
  ones**), the recovery rows 2, 14, 20, 21, 24 and 25, and "run `sshgate keyset switch` on every client machine".
  In the upgrade section: compare `id -un` with the registered user before `update_gate` (§3.9). Fix `:878-883`,
  which says that no command creates a key set and warns against sending both.
- **`src/signer-server/README.md`:** the same for the hosted signer, plus the pinned policy key: replace
  `policy_pubkey_file` on each client and restart its daemon after the switch.
- **`AGENTS.md`, `skills/debugging-remote-servers/SKILL.md`, `commands/run.md:162`, `commands/run_batch.md:182`:**
  the denials `account_mismatch` and `signer_key_not_accepted`, and the second cause of a repeated exit 65. An
  agent never runs `sshgate keyset`, it asks the user.
- **`docs/ROADMAP.md:416-421`:** remove the item "Gate-side dual-key rotation".
- **`docs/BUILD-PLAN.md`, slice 2b:** status, a pointer to this file, and drop "not the gate binary": this slice
  does change the gate, still before its one release.
- **`gate-nonces-keyset-plan.md`:** a pointer at §8 T2(i), T5 and §11. **`docs/TESTING.md`:** `ErrAccountMismatch`
  in the exit-code table. **`CHANGELOG.md`:** Unreleased.

## 12. Follow-ups, not in this slice

- **F1.** Admin verbs and signed network reads move to v2, and the rest of v1 is retired (§14 did the commands). Only then does every signature carry
  the account (GNK F2).
- **F2.** Local policy heads signed by A answer `policy_key_transition_required` after the switch
  (`src/policyauthority/authority.go:115-117`). No shipped client submits policy manifests yet; the transition
  must exist before one does.
- **F3.** Closed: slice 4 enrols no `lease` key in a key set. Its keys are in `lease.pub`
  ([`read-lease-spec.md`](read-lease-spec.md) §4).
- **F4.** Slice 3's inventory replaces "run it on every other machine that uses this signer".

## 13. Builder notes

(Filled during the build.)

- **Before R1, the base of §3.9 was tried once by hand:** an unprivileged OpenSSH 10.6 `sshd` with `AcceptEnv
  LOGNAME USER` and `UsePAM no`, and a client that sent `LOGNAME=root`. The forced command saw the real login name,
  while a control variable from the same client arrived. `TestSSHDSetsLogname` (R13) makes this permanent.
- **R2, one more golden.** The "v2 digest" of `src/gate/ledger_test.go` is the hash of a v2 payload, so it moves with
  the goldens that R2 names. The new value was computed outside Go. No v1 golden changed.
- **R3, the send leg's status.** A send leg that the gate refuses for its key or account is stored as
  `failed_not_started`, not as `failed`. That is the status of every refused send leg, because RECV was never
  dispatched, and the job record refuses a `failed` step without an exit code. Class, note and denial are as planned.
- **R3, one more v1 text.** `otherStepsRanNote` and its copy in `server.go` are exit-65 texts too, so they carry the
  sentence of §5. They still forbid a resubmission.
- **R3, an account without a name.** A gate whose `LOGNAME` is empty gets its own text, because the server gave no name:
  `The server doesn't tell its gate which account this is (LOGNAME is empty)`. The denial is `account_mismatch` too.
- **R3, a limit of the remedy.** With `SetEnv LOGNAME=x` in the server's sshd configuration, the denial tells the user to
  register the account as `x`, which is not a login name there. It adds that the setting must be removed in that case.
- **R5, the order in the gate.** The marker check of a first key set comes after the signature check, so an unauthorised
  line keeps its own refusal.
- **R6, where `destroy-*` takes the key from:** from the private file if that passes the seed check, else from `.pub`. The
  table of §3.2 has the order for `destroy-next` the other way round. The result differs only if the two disagree, and
  then this keeps the key that hosts accept. Without a readable public key, `destroy-old` only unlinks, too.
- **R6, two more refusals.** Every action refuses if `K.next` and `K.old` both hold a private key, and if the public key
  path collides with `K`, a sibling or a `.tmp` name. With `paths.pubkey` set to `K`, `use-next` would overwrite `K`.
- **R7, usage.** An empty or unknown value of `--rotate-key` is a usage error, exit 2, and never starts the signer. The
  local flag needs `paths.pubkey`, which the daemon itself doesn't.
- **R8, stricter than §3.4 and §3.6.** The record refuses an `SSHGATE_SIG` envelope on a key set step. A snapshot is
  valid only if all its steps are key set steps to the same keys in the same direction, because the headline describes
  the first one. The signing paths refuse everything that starts with `SSHGATE_KEYSET`, malformed forms included.
- **R8, "N server(s)" on the card counts steps.** Two accounts of one server count as two.
- **R8, no early refusal on the hosted v1 route.** A key set verb there is refused at the approving vote, not at submit.
  Nothing is signed or stored.
- **R8, the account line also stands on gate updates and revokes.** They are v1 even at a pickup, which §3.6 missed.
- **Grants (review finding, after R8).** A grant compared only alias and fingerprint, so after an edit of `servers.json`
  a grant for `deploy` signed v2 envelopes for `root`. Now:
  - every signed step must have the grant's registry entry digest, and the account if the grant names one
    (`resolved_user`). The digest also covers the tier and the time of adding, so a server that is added again needs a
    new grant. `list_grants` still shows the useless one;
  - a grant that names an account covers only drafts with `mint_at_pickup`. A grant from an older client names none and
    stays as it was;
  - an older signer refuses the new field with `invalid_request`: signer first, no fallback.
- **R9, a damaged key in slot `next` can't be removed from hosts at once.** §3.3 says that it can, but rule 5 of §3.5
  removes only a key in slot `old`. `destroy-next` moves it there; then `prune` works, as in row 2 of §4.
- **R9, more in the answer about the keys.** With `Restart` or `Unusable`, no `Other` is named, because the second key on
  disk can be the running one. A locked signer still answers and checks; only the signature is refused.
- **R9, low-order keys are refused before a human is asked.** The check at Submit also builds each host's payload, which
  applies the rule of §3.10. The parser of the command doesn't know that rule.
- **R6 and R9 (review finding).** A missing or damaged `K` was reported as `Restart`, and a restart would have lost the last
  copy of the key. It is `Unusable` now. `LoadKey` also refuses a key whose halves don't match, so no signer starts with it.
- **R10, what an older side answers.** Behind a forwarder, the `not_found` of an older hosted server becomes
  `signer_incompatible`. So `not_found` means only that this account may not ask (`allowed_uids`).
- **R11, what ends a batch.** An unreachable host, a lost answer or a wrong receipt does, and the hosts after it get
  one more approval in the same run (§3.8). Every other exit than 0 is `failed`, not only 65, 70 and 77, and the batch goes on.
- **R11, the client checks the signatures too.** §3.8 left that to the gate. The client runs `keyset.VerifyUpdate` on each
  line before anything is sent.
- **R11, the 610 s start just before Submit,** so a slow Submit shortens the time that is left for the hosts.
- **R12, where the CLI is stricter than §3.7:**
  - `prune` in S2 with no Tier-2 server in the registry exits 1 and prints no `destroy-old`, but for `--force-prune`. A
    wrong configuration path would otherwise look like "all done".
  - In S2, if a host has only the old key, `switch` and `prune` name `init` as the next command.
  - If B's private half is lost, `init` asks for no approval and `switch` prints the text for giving up the new key.
  - The S3 warning of `init` names every host that isn't *active* or *broken*, also *old gate*, *account* and *foreign*.
  - An approval that was declined or expired ends the command. No second request follows.
  - If the staged key can't be written, the command stops before any approval.
- **R12 (review findings):**
  - `init` exits 1 when B's private half is damaged or gone.
  - The answer to the status check is cut off after 8192 bytes, on stdout and on stderr.
  - When an approval's window ends in a batch, the text names the server whose turn it was as the one that ended it.
- **R12, an answer that no gate can give** (no key, a key twice, too long) is *unreachable*, not *foreign*.
- **R13, `TestSSHDSetsLogname` passes** with OpenSSH 10.6 and `UsePAM no`. `UsePAM yes` was tried by hand on 24 Dec 2026, same result. An sshd with
  `SetEnv LOGNAME` has its v2 writes refused.
- **R13, what is not real.** The network, the human's tap, and crashes inside an action on the key files, which the test
  makes by hand in the order of §3.2. `sshgate add` is not run, and the race of row 22 is tested only as an order of processes.
- **R14, where the set differs from §10.** The mutant for the early return of `AdminKeyset` is caught by
  `TestKeysetExitAnnotations`. `TestKeysetJobRules` got a case for two values of `to` that add the same key.
- **Final review:**
  - A host that holds an `@` can't be shown on a card (`request_unrenderable`): `root` on `corp@h` would read like
    `root@corp` on `h`. The rule is in the renderer, not in `ValidateRouteSnapshot`, which also checks stored records.
  - `destroy-next`, and `new` after a finished rotation, are printed with what to run first on every other machine and
    login. `TestGiveUpWithTwoMachines` walks two of them.

## 14. Added after the slice: the gate refuses v1 for commands

Decided by the owner on 2026-12-23. It closes the part of T2(i) that a requester could choose.

- **Rule** (`src/gate/verify_keyset.go`, `v1Allowed`): after the signature, time and host checks, a v1 envelope passes only
  if its command is an admin verb or it is a network grant. `run` already refuses a grant on anything but a read. All
  else is `ErrOldEnvelope`, exit 65, before the ledger. That includes a command to which `ContextFor` gives no context,
  such as `SSHGATE_X=1 reboot`: it would otherwise be a way around the rule.
- **The gate's text holds the remedy,** because the client that gets it is a v0.3 one. That client
  drops the text for the send leg of a transfer and shows only its own note for exit 65; the upgrade guide says so.
- **The signer and the v0.4 clients don't change.** The signer still signs v1 for v0.3 clients, whose gates may be old too.
  A v0.4 client always asks for v2. An async command requested before the client's upgrade can still run after it; the gate
  refuses it, and its text says to ask again, which is right: the new request gets v2.
- **Cost:** a v0.3 client can't write to a server with a v0.4 gate. Every computer upgrades before the gates.
