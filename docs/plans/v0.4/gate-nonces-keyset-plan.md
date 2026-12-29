# SSHGate v0.4, slice 2: gate nonce ledger, versioned key set, signing contexts

**Status:** built and shipped in v0.4.0. (Originally plan r3.1, 2026-12-22; r2 folded in two spec checks and the
orchestrator's 20 rulings, r3 replaced the nonce ledger (§3.2) after measurements on full
filesystems, and r3.1 folded in the re-check's fixes.)

**Base:** branch `feat/v0.4-gate-nonces`, stacked on slice 1 (`feat/v0.4-signer-live-control`
at `b5ae9ca`).

**Builder:** this is for an agent that has not seen the design discussion. This file and the
files it cites are the whole brief.
- Before anything else, read `AGENTS.md`, `docs/BUILD-PLAN.md` "Rules for every step", and
  `docs/TESTING.md` §3.2, §4 and §13.
- Read `docs/plans/v0.4/signer-live-control-plan.md` §3.1 and §12 (slice 1: `MintAtPickup`,
  `MintSpec`, the minters, the S11 test fakes and the S12 `MUTATION-EFFECT` rule). This slice
  builds on them.

## Owner questions

None open. Two sequencing rules the owner should know (one line each, not questions):
- **Slice 1 is not tagged without this slice** (§9 R3).
- **v0.4 is not released without slice 2b**, the rotation ceremony, which comes right after this
  slice and before the read lease (§9 R9).

## r3 → r3.1 change list (the re-check fixes)

- **Rebuild order:** the floor header is written and synced before any slot is zeroed. Two
  kill-point rows, two tests and a mutant cover it.
- **Damaged files of ours:**
  - an F that is ours but unusable may hold records, so its ctime is a floor;
  - only a foreign or non-regular F is ignored;
  - an H whose rebuild is refused takes the damaged path instead of exit 70.
- **Damage floors are persisted once,** as `min(ctime, now)` in the other file's header with a
  damage stamp. A header floor ahead of `now` is rewritten to `now`. So every floor heals within
  330 s, even after a backward clock step.
- **Open and lock errors classified:**
  - `EROFS`, `EPERM` and `EACCES` on open → read-only H;
  - `ENOLCK` → F, with NFS-shared homes named as T2h.
- **"Usable" tightened:** `O_RDWR|O_NONBLOCK`, `nlink == 1`, and F's inode different from H's.
  `now` is sampled under the lock.
- **Residuals:**
  - T2c also covers F removed while H is unusable;
  - T2e adds copy-on-write after creation;
  - the root lane adds a btrfs snapshot case.
- **MCP:**
  - a cached `sig_v2:false` is re-probed once before refusing;
  - `gateDenyNoteFor` joins the replay mapping;
  - a boot-floor refusal tells the user to wait 30 s after boot, and stays not retryable.
- **Bumps placed by step:**
  - B2 also covers `runWith` and `runWithStdin` (`fallbackRootFn`);
  - B4 adds `main_linux_test.go:583` (G9);
  - B5 adds `transfer_test.go:274` and an `ed25519.Verify(` grep (G10);
  - new B7: `TestJailVerbOneJSONLine` (G8).
- **Placement:** early creation sits inside `run()`, plus doctor's 0 exits. `test-ledger-root`
  belongs to G6 only.

## r2 → r3 change list (ledger only; everything else in r2 was accepted)

- **The ledger is now one preallocated slot file per location** (`<gateDir>/nonces.ledger`, and
  `/tmp/.sshgate-ledger-<uid>`). It replaces r2's directory of one file per signature. Measured
  on filesystems filled to zero free bytes:
  - creating empty files failed after 13 admissions on ext4 and on the first on xfs, and
    `mkdir` failed on both;
  - in-place 64-byte overwrites of a preallocated file succeeded 4096 of 4096 times on ext4,
    on xfs, and on btrfs with NOCOW.
- **Dropped:**
  - per-signature files, `O_CREAT|O_EXCL`, directory `fsync`;
  - mtime pruning and the prune cap;
  - the "unwritable directory" error class;
  - the lock on the fallback whenever it merely exists.
- **Added:**
  - early best-effort creation of the home file;
  - creation by temp file and `link`;
  - a post-lock inode check;
  - an in-place rebuild of a corrupt file, with a stored header floor;
  - `ErrLedgerFull` (exit 70) at 11.3 admissions/s sustained;
  - a fallback used when the home file is absent and cannot be created, with an absence
    re-check.
- **Fixed:** a fallback file that is not ours is now ignored in home mode, so another local
  user can no longer block signed commands.
- **Tests:** a root-only full-filesystem test target on ext4, xfs and btrfs images.

## r1 → r2 change list

- **Ledger redesigned** (superseded by r3): computed boot and damage floors replaced r1's floor
  files and quarantine. The floor gained the 30 s clock allowance. `now < exp` is re-checked
  after recording. Transient errors exit 70.
- **Admit placement:** after the signed-envelope and net-grant refusals (`main.go:285-295`) and
  before any dispatch, so `netgrant_run_test.go` stays unchanged.
- **Keyset updates are not ledgered.** Seq, prev_seq and prev_digest already make them
  single-use. The update path:
  - uses `gate.AtomicReplace`;
  - reloads `gate.pub` under the lock;
  - parses strictly, with canonical base64 and nothing after the JSON.

  A lost answer is resolved with the status probe. Offline catch-up is by freshly signed
  per-host updates, not by replay.
- **Clients and tools accept a keyset `gate.pub`** (`validGatePubKeyBytes`).
- **Downgrade guard:** on a keyset host, `handleUpdate` refuses a binary without the keyset
  capability marker.
- **`SignKeysetUpdate` is a `Daemon` method:** it parses before signing and respects `Lock`.
- **Envelope:**
  - `ExpectedEnvelope` returns `V 0` for v1.
  - `gate.Verify` refuses `V != 0`.
  - Signed network reads stay v1 on the legacy sign path.
  - §3.4 corrected.
- **MCP:**
  - A host whose gate lacks v2 is refused before Submit (`gate_update_required`), with no tap
    spent.
  - A replay or floor refusal maps to a new non-retryable `signature_already_used`, never to
    the retryable `bad_signature`.
  - These are two named denial bumps.
- **Tests:** §6 lists every existing test that breaks at G7, G9 and G10. `freshPayload` gets a
  unique nonce per call.
- **Scope:**
  - The ceremony is slice 2b inside v0.4, scheduled in BUILD-PLAN.
  - The threat model states R4 (admin verbs stay v1) plainly.

---

## 1. Goal

Three gate-side protections, shipped in one gate release so the fleet takes a single gate
update:

1. **Single-use signatures (B2).** Every signature the gate admits is recorded before anything
   runs. A second presentation of the same signed message is refused, under any interleaving,
   kill, power loss, reboot or forward clock step. A full, read-only or damaged home ledger never
   locks the operator out.
2. **Versioned key set (C1/C2).** `gate.pub` can hold a versioned key set: up to 4 keys, each
   with a derived `kid` and a `role`, plus a monotonic `seq`.
   - The legacy single-key `gate.pub` still loads.
   - The set changes only through a keyset update, signed by a current key that stays in the
     set and by every added key.
   - A lower, equal or skipped `seq` is refused.
3. **Domain-separated signing contexts.** Envelope v2 signs over `domain(context) ‖ payload`. A
   signature made for one purpose cannot verify as another. The contexts are exec, admin, xfer
   and keyset, plus lease and manifest, which are reserved.

Mismatched signer, client and gate generations fail closed. A write never spends a tap on a host
whose gate is known to be too old (§3.4).

Out of scope:
- **The rotation ceremony: slice 2b**, next in BUILD-PLAN (§9 R9). It covers the signer approval
  kind, the card, the `sshgate keyset` CLI and per-host catch-up. This slice ships the gate
  verb, the status probe and the signerkit primitives 2b will call.
- **Read-lease verification (slice 4).** This slice only reserves the `lease` role and context.
- **The signer server inventory and per-client credentials (slice 3).**
- **Any change to the 13-tool agent surface.**

## 2. Current behaviour (with citations)

- **Payload.** `sigwire.SigPayload{cmd, ts, exp, nonce, host, reveal, net}`
  (`src/sigwire/payload.go:30-80`). `DecodeSigned` decodes with `DisallowUnknownFields`
  (`:144-146`), so an older gate refuses a payload with an unknown field (exit 65). That is how
  `net` was introduced (`OldStrictDecodeNet`, `src/sigwire/net.go:42`).
- **Signed bytes are the raw JSON,** with no domain tag:
  - signer `signAt` (`pkg/signerkit/daemon.go:1500-1540`);
  - signer `signTransferLegsAt` (`:1276-1310`);
  - hosted `signApproved` (`pkg/signerkit/hosted_sign.go:62-110`);
  - the gate re-marshals and verifies (`src/gate/verify.go:70-79`).

  Policy manifests already use their own tags (`src/policy/sign.go:15-20`, `signingBytes`
  `:172`), which start with `sshgate-policy\0`.
- **Nonce and replay.**
  - Signers set a nonce of 16 random bytes, URL-safe base64 (`newNonce`, `daemon.go:1614`).
    The gate never reads it.
  - **There is no ledger.** `TestRunReplayWithinWindow`
    (`src/gate/cmd/sshgate-gate/run_test.go:680`) pins that the same envelope runs twice.
    `docs/TESTING.md` §4.4 and `docs/THREAT-MODEL.md:27-33,239-241` document the residual.
  - The test helper `freshPayload` (`run_test.go:90`) uses the fixed nonce `nonce-run-test`.
- **Admission.** `gate.Verify` (`verify.go:59-130`) checks, in order:
  - the signature;
  - `ts − 30 s ≤ now < exp` (`:97`);
  - `exp − ts ≤ 300 s`;
  - the host binding.

  The binary calls it once (`main.go:273`). After it, `main.go` refuses a signed read envelope
  (`:285-289`) and a net grant on a non-read (`:290-294`). Only then does it dispatch the admin
  verbs and `SSHGATE_XFER_*` (`:298-335`) and classify.
- **Key.** `gate.LoadPubKey` (`src/gate/keystore.go:30`) reads one Ed25519 key, raw 32 bytes or
  PEM, and refuses a group- or world-writable file. An absent file means Tier-1.
  - The key loads before every non-probe route (`main.go:205-215`), so a corrupt `gate.pub`
    exits 70 even for reads.
  - `gateTier` (`update.go:258-266`) also uses it.
- **Client-side `gate.pub` check.** `validGatePubKeyBytes`
  (`src/mcp/tools/provision_jail.go:641`, used at `:842`) accepts only raw or PEM bytes. It
  gates provisioning repair, tier detection and `xfer-rotate` (`src/mcp/tools/provision.go:336,
  651, 994`).
- **Update.** `handleUpdate` (`update.go:87-180`) installs any ELF with the approved hash. The
  version marker is UX-only (`src/gatever`, package doc).
- **Atomic write.** `gate.AtomicReplace` (`src/gate/replace.go:19`): temp file, fsync, rename,
  directory fsync.
- **Locks.** `doctor --pin` takes a non-blocking flock on the gate directory itself
  (`pinwrite.go:35-63`).
- **Frozen consumers of the v1 verifier.**
  - `TestEnvelopeGolden_*` (`pkg/signerkit/envelope_golden_test.go`, FROZEN-LOCAL) call
    `gate.VerifySigned`.
  - The `oldgate` fixture (`src/mcp/tools/testdata/oldgate/main.go:53`) calls
    `gate.LoadPubKey`.
  - Slice-1 tests verify pickup envelopes as v1 (§6 B4).
- **Client shape checks (no crypto):**
  - MCP sync, `src/mcp/tools/sync.go:707-713`;
  - executor, `src/executor/execute_linux.go:464-470`;
  - transfer, `src/mcp/jobplan/transfer.go:99-120`;
  - `approvalwire.validSignatureEnvelope` (`src/approvalwire/wire.go:453`) checks only the
    prefix, the 86-character signature and the base64url payload.
- **Signed network reads** use the legacy socket `Sign` (`src/mcp/tools/netroute.go:67`, reached
  from `run.go:340-345`), not the v2 approval path.
- **Gate capability probe.** The MCP refuses a network read before signing when the gate's
  `SSHGATE_JAIL` reply lacks `net_grants`.
  - Refusal: `netroute.go:44-52`.
  - Report shape: `jailVerbReport`, `capability.go:136-149`.
  - Lenient parse: `src/mcp/capability/capability.go:356-380`.
  - The result is cached per alias and invalidated by `update_gate` (`update_gate.go:139`).
- **Exit 65 mapping.** Exit 65 becomes the retryable `bad_signature` in three places:
  `run.go:624-633`, `run.go:655-660` and `src/mcp/jobplan/outcome.go:103-114`. For admin and
  xfer steps it becomes "refused, nothing happened" annotations (`postcond.go:70-95`).
- **Pinned denials.** `TestNewDenial_ShapePinned` (`src/mcp/tools/denial_shape_test.go:16`,
  27 classes, FROZEN-MCP) and `TestNewDenial_A13bTextsPinned` (`denial_text_test.go:12`).
- **Signer custody.** The custody layer has a `crypto.Signer` seam, `RotateTo` and `Lock`.
  `resolveSignerLocked` refuses while locked (`pkg/signerkit/custody.go:70-80,274`).
- **Old gates on record.**
  - `dist/gate` is the v0.2.0 build (`fe8272cd…`, commit
    `f09a7ecd89a9b59e17e6c44cf2be22505e27317e`).
  - `tests/testdata/gate-legacy/` holds v0.1.6.
  - Release bytes are written only by `make release-gate` (`Makefile:111`).
- **Gate closure.** `Makefile:466-471` forbids approval, signerkit, executor and MCP packages.

## 3. Design

### 3.1 Envelope v2 and signing contexts

**Wire.** The prefix stays `SSHGATE_SIG:<sig>:<payload>`. `SigPayload` gains three fields,
appended after `Net` and all `omitempty`, so every legacy encoding and golden stays
byte-identical:

```go
V   int    `json:"v,omitempty"`   // 0 = legacy (v1); 2 = this slice
Ctx string `json:"ctx,omitempty"` // v2 only
Kid string `json:"kid,omitempty"` // v2 only
```

- **v1 (legacy):** `V == 0`, `Ctx == ""`, `Kid == ""`. Signed bytes = `json.Marshal(payload)`.
- **v2:**
  - `V == 2`, `Ctx` from the context table, `Kid` = 16 lowercase hex characters, and `Nonce`
    exactly 22 URL-safe base64 characters (16 bytes).
  - Signed bytes = `"sshgate-sig\x00" ‖ ctx ‖ "-v2\x00" ‖ u64be(len(p)) ‖ p`, where
    `p = json.Marshal(payload)` includes `v`, `ctx` and `kid`.
  - The three message families are disjoint by their first bytes: v2 starts with `s`, v1 with
    `{`, and policy messages with `sshgate-policy\x00`.
- **Refused shapes.** `DecodeSigned` refuses any other combination as a format error: `V` other
  than 0 or 2, or a v1 payload carrying `ctx` or `kid`.
- **One function owns the bytes:** `sigwire.SigningBytes(p SigPayload) ([]byte, error)`. The
  signer, the gate and the keyset code all call it.
- **`gate.Verify` and `gate.VerifySigned` stay v1-only and keep their signatures.** They refuse
  `V != 0` explicitly, as `ErrBadFormat`, before any crypto.

**Context table** (`sigwire.Context`):

| Context | Carried in | Inner command | Key role |
|---|---|---|---|
| `exec` | v2 SSHGATE_SIG | anything not starting `SSHGATE_` | `sign` |
| `admin` | v2 SSHGATE_SIG | exactly `SSHGATE_REVOKE`, or the `SSHGATE_UPDATE ` prefix | `sign` |
| `xfer` | v2 SSHGATE_SIG | `SSHGATE_XFER_` | `sign` |
| `keyset` | `SSHGATE_KEYSET` verb only (§3.3) | n/a | `sign` for authority, any role for possession |
| `lease` | reserved; this gate refuses it | n/a | `lease` |
| `manifest` | reserved; this gate refuses it | n/a | `sign` |

- **`sigwire.ContextFor(cmd) (Context, bool)`** derives `exec`, `admin` or `xfer` from the inner
  command.
  - `sigwire` cannot import `xferwire`, which imports `xfer`. So the literal `SSHGATE_XFER_` is
    duplicated in `sigwire`, and a test pins it equal to `xferwire.VerbPrefix`.
  - Any other `SSHGATE_` prefix gets `ok == false` and is refused in a v2 envelope.
- **The gate requires `payload.Ctx == ContextFor(payload.Cmd)`** and verifies under that
  context. It refuses `keyset`, `lease` or `manifest` inside an SSHGATE_SIG envelope.

**Key id.** `sigwire.KeyID(pub) = hex(sha256("sshgate-sig\x00kid-v1\x00" ‖ pub))[:16]`. The kid
is derived, never chosen: the gate recomputes it from the key it holds.

**Which path emits which envelope.** `sigwire.ExpectedEnvelope(cmd string, pickup bool)
(v int, ctx Context)` is shared by the signer and the clients:
- **A pickup record's exec and xfer steps → v2**: `(2, exec)` or `(2, xfer)`. A pickup record is
  one with `plan.MintAtPickup` (slice 1).
- **Admin verbs stay v1 on every path**: `SSHGATE_UPDATE` and `SSHGATE_REVOKE` give `(0, "")`.
  - This lets any gate generation be updated or revoked in band (§9 R4).
  - The `admin` context already exists in the gate, so a later signer can switch without
    another gate release (F2).
- **Everything legacy gives `(0, "")`, byte-identical (§9 R14):**
  - non-pickup records;
  - the legacy socket `sign` and `transfer` requests, which include signed network reads.

  The socket and envelope goldens are untouched.

### 3.2 Nonce ledger (B2)

**Invariant.** Once an admission has started a signature's command, no presentation of the same
signed message starts again before its expiry.
- This holds under any interleaving, process kill, power loss, reboot or forward clock step,
  except the residuals named in §8 T2.
- An ordinary failure never locks the operator out. That covers a full disk, a quota, a
  read-only home, and a damaged or corrupt ledger. A refusal caused by any of these heals within
  330 s.
- A transient error refuses only the one command.

**Admission bound used throughout.** `gate.Verify` admits at gate time `t` only if
`ts − 30 ≤ t < exp` and `exp − ts ≤ 300`. So a signature admitted at `t` has `ts ≤ t + 30` and
`exp ≤ t + 330`.

**Why a preallocated file (§9 R15, with the measurements).** The ledger never allocates disk
space after it has been created:
- an admission overwrites a slot in place;
- creation happens early (below), before the disk can fill.

**Objects.**

| Object | Where | Why |
|---|---|---|
| Home ledger **H** | `<gateDir>/nonces.ledger`, regular file, mode 0600, owned by the gate uid | the durable record |
| Fallback ledger **F** | `/tmp/.sshgate-ledger-<uid>`, same format, same code. The path is fixed and never taken from `TMPDIR` (`TESTING.md` §2.3); tests override it only through the `fallbackRootFn` seam. | keeps signed commands working while H is read-only, damaged, unlockable, or absent and cannot be created |
| Boot floor **B** | computed: `time.Now() − CLOCK_BOOTTIME` | covers every record lost to a kernel restart: F wiped from tmpfs, or a write the device acknowledged but lost |
| Damage floor | `min(ctime, now)` of a **damaged** file (below), persisted once into the other file's header floor | covers records in a file that can no longer be used |
| Header floor | stored in H's or F's header | covers the records erased by a rebuild, and any persisted damage floor |

**File format** (all integers big-endian):
- **Header**, 64 bytes:
  - magic `SSHGATE-NONCE-LEDGER-1\0` (24 bytes);
  - slot count `uint32` = 4096;
  - slot size `uint32` = 64;
  - floor `int64` (0 = none);
  - damage stamp: `uint64` inode and `int64` ctime (nanoseconds) of the damaged file whose
    floor was last persisted here (0 = none);
  - checksum: the first 8 bytes of `sha256("sshgate-ledger-hdr-v1\0" ‖ bytes[0:56])`.
- **Slots**: 4096 slots of 64 bytes each, 64-byte aligned. Total size 262 208 bytes.
- **A record**:
  - `digest` (32 bytes) = `sha256("sshgate-ledger-v1\x00" ‖ SigningBytes(payload))`;
  - `admitted_at` (`int64`, unix seconds);
  - reserved zeros;
  - checksum (last 8 bytes) = the first 8 bytes of
    `sha256("sshgate-ledger-slot-v1\0" ‖ u32be(index) ‖ bytes[0:56])`.
- **An empty slot** is 64 zero bytes.
- **Any other slot is corrupt**: not all zero, with a bad checksum.
- **A record is live** while `|now − admitted_at| < 360`. Otherwise it is expired and its slot
  is free.
  - A record dated more than 360 s in the future can only exist after the clock has stepped
    back. Its signature is not admissible again until the clock catches up (`A < ts + 300`).
  - Freeing that record keeps a large backward step from filling the file and locking the
    operator out. The cost is that §8 T2a extends to it.

The digest covers the full signed message, not the bare nonce. So every distinct signature is
single-use, and two legitimate messages cannot collide (§9 R6). The ledger applies to v1 and v2
envelopes. It does not apply to unsigned reads, `SSHGATE_READ1` envelopes, (later) read leases
or keyset updates (§3.3).

**What sits at a ledger path.** Every open uses `O_RDWR|O_NOFOLLOW|O_NONBLOCK`; `O_NONBLOCK`
keeps a FIFO from blocking the gate. The object is then exactly one of:
- **Usable:**
  - a regular file owned by the euid, mode 0600, `nlink == 1`;
  - exactly the right size, with a valid header;
  - for F, an inode different from H's;
  - still the inode at its path after the flock (`fstat` against `fstatat`). On a mismatch,
    close and retry, at most 3 times.
- **Read-only:** the open fails with `EROFS`, `EPERM` or `EACCES`. Reopen it `O_RDONLY`; if it
  then passes the usable checks, it can be locked and scanned but not written.
- **Damaged:** a regular file owned by the euid that is not usable. That covers the wrong size,
  mode or link count; a corrupt header or slot that the filesystem refuses to rebuild; and F
  with H's inode. It may hold records, so its damage floor applies.
- **Not ours:** owned by another uid, a symlink (`ELOOP`), a directory, a FIFO, a socket or a
  device. It cannot hold our records. At F's path it is ignored. At H's path it counts as
  damaged, because only the account can place it there (T2b).
  - At F's path, all of this is decided before the open, and a mount there is not ours either
    (§12, Final review).
  - At F's path, a file of ours whose mode is not 0600 is also not ours, decided before the
    lock. The gate never creates such an F, but another local user can move one of our files
    there and hold its lock (§12, G6).
- **Absent.**

**Persisting a damage floor.** When a file is damaged, the other file's header records:
- `floor = max(floor, min(ctime, now))`;
- the damaged file's inode and ctime, as the damage stamp.

This is done once per damaged state: a header whose stamp already matches is left alone. If the
filesystem refuses the persisting write, that file is treated as unwritable (step 5's rule). If
the damaged file changes, its ctime moves and the floor is persisted again. A ctime ahead of
`now`, after a backward clock step, is persisted as `now`. So the floor never sits ahead of the
clock that reads it.

**Creation (`ensure`)** happens only when the path is absent:
1. Create `.<name>.<rand>.tmp` in the same directory, mode 0600.
2. Try `FS_IOC_SETFLAGS FS_NOCOW_FL` while the file is empty. Ignore a failure.
3. Write the header and real zeros for every slot (not `fallocate`), then `fsync`.
4. `link(tmp, path)`, then unlink the temp, then `fsync` the directory. `EEXIST` means another
   process won: unlink our temp and use theirs. Where `link` is not supported, use
   `renameat2(RENAME_NOREPLACE)`, which has the same no-replace property. If neither works,
   creation has failed.

`ensure` never creates the directory the file lives in.

`link` never replaces an existing file, so no process ever swaps the ledger under another
process's lock. A creator killed midway leaves only a temp file. `ensure` removes stale temps
older than one hour.

**When H is created:**
- At the start of `Admit`, when H is absent.
- **Early, best effort**, inside `run()` just before it returns 0, when H is absent and the
  gate dir exists. That covers unsigned probes, reads, `doctor`, `doctor --pin` (which
  provisioning runs) and the `SSHGATE_VERSION` probe the MCP sends after `update_gate`.
  - It runs only after the command's output has been flushed.
  - A failure is ignored, and it never changes the exit code. So a read is never failed or
    delayed by it.
  - It never runs after `SSHGATE_REVOKE`, which has removed the gate dir.
  - Refusals and usage errors (non-zero exits) write nothing. That keeps today's "a refusal
    leaves the gate dir unchanged" pins (`netgrant_run_test.go:57-80`, `TestDoctorGrammar`)
    true without edits.
  - The cost is one 256 KiB write, once per host.

**Floor rewrite.** On every header read under the lock, a header floor greater than `now` is
rewritten to `now`, then the header is synced. That only shortens a refusal that a backward
clock step would otherwise stretch. A failed rewrite still uses `now` for this admission. If the
file cannot be written at all (read-only, unlockable, or refused as in step 5), `now` is stored
once in the other file, like a damage floor, so the refusal still ends within 330 s.

**`Admit(payload)`** runs after verification (placement in G7). Every `now` it uses is sampled
under the lock, except the boot floor's.

1. **Boot floor.** If `ts ≤ B + 30` → `ErrLedgerFloor{boot}`.
2. **Open H.**
   - Absent: run `ensure` for H. If `ensure` fails, go to step 6 (absent mode).
   - Damaged or not ours: go to step 7.
   - Read-only: continue in read-only mode, which goes to step 6 after the scan.
   - A transient error (`EMFILE`, `ENFILE`, `EIO`, `ENOMEM`, `EINTR`) →
     `ErrLedgerUnavailable`.
3. **Lock.** Take `flock(H, LOCK_EX)`, waiting at most 5 s, then run the inode check.
   - `ENOLCK`, which NFS without a lock manager returns: release nothing and go to step 6 in
     read-only mode. H is scanned without its lock (§8 T2h).
   - A lock wait over 5 s → `ErrLedgerUnavailable`.
   - Then classify F: usable → also `flock(F)`, in the order H before F; damaged → persist its
     damage floor into H; not ours or absent → ignore.
4. **Scan.** Sample `now`. Read H whole, and F too if it is locked.
   - **Rebuild a corrupt file** (a bad header or any corrupt slot), in this order:
     1. write a valid header with `floor = now`, then `fsync`;
     2. zero every slot, then `fsync`.

     The floor is durable before any record is erased. If the filesystem refuses either write,
     the file is damaged: for H, go to step 7; for F, persist its damage floor into H. A
     read-only H is never rebuilt: it is damaged when corrupt.
   - Apply the floor rewrite above.
   - If either header floor is set and `ts ≤ floor + 30` → `ErrLedgerFloor{ledger}`.
   - If any record (live or expired) in H or F has this digest → `ErrReplay`.
5. **Record.** Write the record, with `admitted_at = now`, into the first free slot of H with
   one aligned 64-byte `pwrite`, then `fdatasync(H)`.
   - No free slot → `ErrLedgerFull`, exit 70.
   - If the write or the sync is refused as **unwritable** (`EROFS`, `ENOSPC`, `EDQUOT` or
     `EPERM`), go to step 6, keeping H's lock. Being readable, H was already scanned in step 4.
   - Any other failure → `ErrLedgerUnavailable`. A record whose sync failed is not trusted;
     nothing runs.
6. **Fallback: H read-only, unwritable, unlockable or absent.**
   - Run `ensure` for F, open it and lock it. F must be usable, else `ErrLedgerUnavailable`.
   - If H was absent, check that H is still absent. If it now exists, release F and restart at
     step 2.
   - Scan F as in step 4, then record in F as in step 5. A refused write, or no free slot →
     `ErrLedgerUnavailable`.
7. **Fallback: H damaged or not ours.**
   - Run `ensure` for F, lock F, and persist H's damage floor into F's header.
   - Scan F as in step 4; its header floor now covers H's lost records.
   - Record in F.
8. **Re-check expiry.** Take a fresh `now`. If `now ≥ exp` → `ErrExpired`. The record stays and
   nothing runs.

There is no pruning and no growth: a slot whose record has expired is simply reused.

**Why the numbers hold.**
- **Slot reuse.** A record written at `A` belongs to a signature with `exp ≤ A + 330`. Its slot
  is reused only once `now ≥ A + 360`, which is past expiry plus the clock allowance, or once
  `A ≥ now + 360`, which needs a backward clock step (T2a).
- **Stalls.** Step 8 catches a process that stalls between verify and record. Whatever runs has
  `now < exp` at a moment after its record is durable.
- **Floors cover.** Take any floor `F₀`.
  - A record lost or erased at `F₀` was written at some `A ≤ F₀`. Its signature has
    `ts ≤ A + 30 ≤ F₀ + 30`, so refusing `ts ≤ F₀ + 30` covers it.
  - A damage floor is the damaged file's ctime. Every write into a file moves its ctime, so its
    records all have `A ≤ ctime`. When the ctime is ahead of `now`, every record has
    `A ≤ now` too, so `min(ctime, now)` still covers them.
- **Floors heal within 330 s.** Every floor in force is at most the `now` at which it is read:
  - B is in the past by construction;
  - a header floor ahead of `now` is rewritten to `now`;
  - a damage floor is persisted as at most `now`.

  Once `now ≥ F₀ + 330`, every admissible signature has `ts > now − 300 ≥ F₀ + 30`. So any
  refusal ends within 330 s of the floor's value, by the clock in force.
- **Capacity.** 4096 slots, each held for 360 s, sustain 11.3 admissions per second per host,
  with bursts of up to 4096. Beyond that, `ErrLedgerFull` (exit 70) refuses only the excess. It
  heals as slots expire.

**Corrupt slots never hide an admission that ran.** A record is corrupt only in two cases:
- **Torn by power loss during step 5.** The signature being recorded had not passed its sync, so
  it never ran. Every complete record from before the loss is covered by the boot floor anyway.
- **Altered some other way** (media corruption, or a write from inside the account). The
  rebuild makes `floor = now` durable before it erases anything. Every record the file held
  was written at some `A ≤ now`, so the floor refuses its signature.

A corrupt header is handled the same way. A file that cannot be rebuilt is damaged, and its
damage floor applies.

**Kill points** (S = the signature being admitted):

| Killed or power lost after | State left | Why S cannot run twice |
|---|---|---|
| verify, before step 2 | nothing changed | S never ran |
| creator wrote the temp, before `link` | stale temp; path absent or another creator's complete file | path never shows a partial file; S never ran |
| `link`, before the directory `fsync` (power loss) | the link may be lost | S never ran; any later file starts empty, and the boot floor covers the reboot |
| lock taken | kernel drops the lock with the process | S never ran |
| rebuild, after the header write, before zeroing | header with the new floor, old slots (some corrupt) | the next process rebuilds again with a newer floor; S never ran |
| rebuild, during or after zeroing, before its sync | the floor is durable; slots partly zeroed | every erased record is under the durable floor; the next process sees corrupt or empty slots and is still under it; S never ran |
| rebuild header write refused | old header and slots | the file is damaged; its ctime floor applies; S never ran |
| damage-floor persist, before its sync | old header | the next process persists again (the stamp does not match); S never ran |
| record `pwrite`, before the sync (process kill) | record in page cache | S never ran; the record blocks it (burned) |
| record `pwrite`, before the sync (power loss) | record lost or torn | S never ran; after boot, `ts ≤ B + 30` → floor |
| sync done, before step 8 | durable record | S never ran (burned) |
| step 8 passed, command running | durable record | S ran once; the record blocks it; after a reboot the boot floor does too |
| F wiped by a reboot | F empty | `ts ≤ B + 30` → floor |

**Concurrent steps:**

| Pair | Why no double admission |
|---|---|
| two admits of S, same ledger | `flock` serialises; the second scan finds the digest |
| two creators | `link` lets exactly one in; the other uses the winner's file |
| admit vs creator | the file appears complete, or not at all |
| admit vs rebuild | the same lock; the rebuild's floor is durable before anything is erased |
| path replaced while another process holds the old inode's lock | our code never replaces an existing file (`link`, in-place rebuild); the post-lock inode check retries on a mismatch; a replacement by another process between that check and the write is T2b |
| home vs unwritable or read-only fallback | both hold H's lock, then F's; each scans both files |
| home vs absent fallback | the fallback re-checks that H is absent while holding F's lock. A home process that created H before that check is seen and the fallback restarts. A home process that creates H after it scans F under F's lock and sees the fallback's record |
| home vs damaged fallback | possible only if another process changes H while admissions are in flight (T2b); a sequential repair is covered because home mode scans F |
| home vs unlockable fallback | on one host both reach F's lock: the home process takes it after H's, and scans F |
| home with a damaged F | the home process persists F's damage floor into H before scanning, so a record stranded in F is covered |
| admit vs `doctor --pin` | different locks (gate dir vs ledger files) |
| admit vs `SSHGATE_KEYSET` | the keyset verb uses `gate.pub.lock`; an admission verifies against the set it loaded |

**Exit codes and stderr.** sigwire constants shared by the gate and the MCP:
`GateDenyReplay = "signature already used"` and
`GateDenyFloor = "signature predates a ledger reset"`.
- `ErrReplay` → 65, stderr `gate: signature already used`.
- `ErrLedgerFloor` → 65, stderr `gate: signature predates a ledger reset (boot|ledger) at <utc>`.
  The `boot` form adds `; wait until the host has been up 30 s, then resubmit`.
- `ErrLedgerFull` and `ErrLedgerUnavailable` → 70, stderr `gate: nonce ledger full` or
  `gate: nonce ledger unavailable`.

Each refusal is audited as `denied`, with the outer line. A floor refusal can hide an earlier
run, so the MCP treats both 65 markers as "may already have run" (§3.5).

### 3.3 Versioned key set (C1/C2)

**File format.** `gate.pub` is one of:
- **legacy raw 32 bytes, or legacy PEM**, unchanged and read as `seq 0` with one `sign` key;
- **a keyset document** in strict JSON: `DisallowUnknownFields`, no trailing data, at most
  4096 bytes.

```json
{"format":"sshgate-keyset-v1","seq":3,"keys":[{"kid":"0123456789abcdef","role":"sign","pub":"<canonical std base64, 32 bytes>"}]}
```

`keyset.Load(path)` (in `src/keyset`) detects the format in this order:
1. the mode check, as today;
2. PEM;
3. exactly 32 bytes;
4. keyset JSON.

Anything else is an error (exit 70). An absent file stays Tier-1.

**Validity rules.** A violation is exit 70 on load and exit 65 in an update.
- **Keys:** 1 to 4, with at least one `sign` key.
- **Roles:** `sign` and `lease` only. An unknown role makes the whole set invalid.
- **Each key:**
  - `pub` must re-encode to the same canonical std base64 and decode to 32 bytes;
  - `kid` must equal `sigwire.KeyID(pub)`;
  - no pub or kid may appear twice.
- **Seq:** `1 ≤ seq ≤ 2^53`.
- **`lease` keys verify nothing in this slice.** A set carrying one loads and works, so slice 4
  can install its lease key before gates verify leases.

**Digest.** `keyset.Digest(ks) = hex(sha256("sshgate-keyset\x00digest-v1\x00" ‖ canonical(ks)))`.
`canonical` is `json.Marshal` of the document, with the keys in file order. A legacy key's
canonical form is `{"format":"sshgate-keyset-v1","seq":0,"keys":[{kid,"sign",pub}]}`.

**Verification against a set.** `gate.VerifyKeyset(line, ks, now, selfFPs) (Verified, error)`:
- **v2:**
  - look up the `kid`; an unknown kid → `ErrUnknownKid`;
  - require the key's role to allow the context (`ErrContext`);
  - verify `SigningBytes`;
  - then run the time and host checks, in the same order as `Verify`.
- **v1:** try each `sign` key (at most 4) over the raw JSON. `lease` keys are never tried.

**Keyset update verb.** It is one line. `main.go` dispatches it after the key set loads and
before the signed/unsigned split:

```
SSHGATE_KEYSET <b64url(update payload)> <kid>:<b64url(sig)>[ <kid>:<b64url(sig)>]...
```

The update payload is strict JSON with no trailing data:

```json
{"v":1,"host":"SHA256:…","prev_seq":2,"prev_digest":"<64 hex>","seq":3,"ts":…,"exp":…,
 "nonce":"<22 chars>","keys":[…new set, same shape as the file…]}
```

Each signature is over `sigwire.KeysetSigningBytes(payload)`, the `keyset` context. The gate
holds `flock(<gateDir>/gate.pub.lock)` for the whole sequence:
1. **Tier-1 is refused.** With no `gate.pub`, exit 77. The verb never creates a first key, so
   there is no in-place tier flip (ROADMAP #17).
2. **Reload `gate.pub` under the lock.** The copy loaded at process start is never used here.
3. **Parse strictly.** At most 8192 bytes and 8 signatures, and no kid twice.
4. **Check the payload:**
   - `host` is one of this gate's fingerprints;
   - `prev_seq == current.seq`;
   - `prev_digest == Digest(current)`;
   - `seq == prev_seq + 1`;
   - the new set is valid;
   - the time window is the same as for a signature: `ts − 30 ≤ now < exp` and
     `exp − ts ≤ 300`.
5. **Roles are fixed.** A key present in both sets keeps its role.
6. **Check the signatures.** Every signature must verify against a key in `current ∪ new`, and
   both of these must hold:
   - **authority:** at least one valid signature from a `sign` key present in both sets;
   - **possession:** a valid signature from every key in the new set that is not in the current
     set.

   So a rotation `{old} → {old,new}` needs both old and new, and a prune `{old,new} → {new}`
   needs new. A key cannot authorise a set it is not in.
7. **Write and report.**
   - Write with `gate.AtomicReplace(<gateDir>/gate.pub, canonical(new), 0644)`.
   - Audit `SSHGATE_KEYSET seq=<n> kids=<kid:role,…>` as a signed write.
   - Print `SSHGATE_KEYSET_OK seq=<n> digest=<hex>` and exit 0.

A refusal exits 65 and writes nothing. An I/O failure exits 70 and leaves the old file intact.

**Not ledgered (§9 R7).** The `prev_seq`, `prev_digest` and `seq + 1` binding already makes an
update single-use: once it applies, the current state no longer matches it. Ledgering first
would burn the update on a crash before the write.

**Lost answer.** The caller runs `SSHGATE_KEYSET_STATUS` and acts on what it reports:
- `seq` and `digest` equal the update's target: it applied; done.
- They equal the update's `prev_*`: resend the same line while it is unexpired; otherwise ask
  for a freshly signed one.
- Anything else: stop and report.

**Offline catch-up (§9 R8).** An update expires in 300 s, so an old update can never be
replayed to a host that missed it.
- A host that is behind gets freshly signed per-host updates, built from its own reported
  `(seq, digest)`, one `+1` step at a time.
- The old key is needed as the authority until every host has passed the prune. Slice 2b keeps
  it until the inventory confirms that.

**Status probe.** `SSHGATE_KEYSET_STATUS` is unsigned and not audited. It is recognised like
`SSHGATE_JAIL`, before the main key load, and prints one JSON line:
`{"format":"absent|legacy|keyset","seq":N,"digest":"…","keys":[{"kid","role"}],"ledger":{"home":"ok|absent|read-only|unlockable|damaged|not-ours|corrupt","fallback":"none|ok|damaged|not-ours","live_records":N,"floor":<unix>|null}}`.
`live_records` counts live records in both files; `floor` is the latest boot, damage or header
floor still active.
On a load error it prints `{"error":"…"}` and exits 70. The `SSHGATE_VERSION` reply does not
change.

**Capability report.** `SSHGATE_JAIL`'s `jailVerbReport` gains `"sig_v2":true`, reported whether
or not a jail exists. The MCP parser reads it as optional, so an absent field means false, and
old MCPs ignore it. This is the netroute precedent (`net_grants`).

**Downgrade guard (§9 R10).** A v0.4 gate binary carries the capability marker
`SSHGATE_GATE_CAPS{keyset1}`.
- It follows `gatever`'s safe-scan rules: the prefix is built at run time, the scan covers every
  occurrence, and the charset is strict.
- While `gate.pub` is in keyset format, `handleUpdate` refuses bytes without the marker: exit 65,
  annotation `AnnUpdateRefused`, and the old gate unchanged.
- On a legacy `gate.pub`, any approved binary still installs.

### 3.4 Generations and mismatches

| Signer | Client | Gate | Result |
|---|---|---|---|
| v0.4 | v0.4 (pickup) | v0.4 | v2 for exec and xfer, v1 for admin; every signature single-use |
| v0.4 | v0.4 | v0.2.0 / v0.1.6 | Writes, reveals and transfers are refused **before Submit**, because the `sig_v2` probe answered false; no tap is spent. If the probe could not run, the gate refuses the v2 envelope with exit 65 (`unknown field "v"`) and nothing runs. `update_gate` and `revoke_server` (v1) still work. Signed network reads (v1) run as today and are not single-use on that gate. |
| v0.4 | v0.3 (legacy drafts) | any | v1 envelopes, byte-identical. Changed: a v0.4 gate refuses them for commands and transfers ([`key-rotation-plan.md`](key-rotation-plan.md) §14) |
| v0.3 | v0.4 | any | Submit refused (slice 1's signer-first rule) |
| slice-1-only (never released, R3) | v0.4 | any | Submit accepted, v1 minted at Claim; the client refuses `signer_incompatible` at Claim, after the tap |
| v0.4 | v0.4 receives v1 for a pickup exec step, or v2 for a legacy or admin step | any | client refuses `signer_incompatible`; nothing is sent |
| any | `update_gate` of a pre-v0.4 binary onto a keyset host | v0.4 | refused, exit 65; the old gate is unchanged |
| any | any | pre-v0.4 binary on a keyset host (installed out of band) | exit 70 on every command except the probes: fail closed (§8 T5) |
| any | any | v0.4, full filesystem | signed commands keep running through the `nonces.ledger` that the first successful run created early; exit 70 only in the §8 T2e cases. Reads are unaffected. |
| any | any | v0.4 replaced by an older gate (legacy host, out of band) | the old gate ignores `nonces.ledger`; a later v0.4 gate finds its records still in force |

### 3.5 MCP behaviour

- **Before Submit.** The check applies to:
  - `run` writes and reveals;
  - `run_batch` with a write, sync or async;
  - each endpoint of `transfer`;
  - writes under a standing grant.

  The tool calls `fetchCap`. If the probe *answered* (exit 0 with JSON, or exit 77 from a
  pre-JAIL gate) and `sig_v2` is false, it returns the new denial `gate_update_required`.
  - The cache keeps a false answer until invalidation (`netcap.go:11-40`). So before refusing,
    a false that came from the cache is re-probed once: `invalidateCap`, then `fetchCap`. A
    gate updated by another MCP process or by hand is then seen without a restart. Only a
    fresh false refuses.
  - If the probe could not run (SSH error), the call proceeds as today, and the gate still fails
    closed.
  - `update_gate` and `revoke_server` are not checked: they are v1.
  - Signed network reads are not checked: they are v1 (§9 R14).
- **After the gate refuses a reuse.** Exit 65 with `GateDenyReplay` or `GateDenyFloor` in stderr
  maps to the new denial `signature_already_used`, never to `bad_signature`. Where:
  - `denialForGateExit` and `gateDenyNote` in `run.go`, which now take the stderr;
  - `run_batch.go:368`;
  - `gateDenyNoteFor` (`src/mcp/server.go:707-725`): a new first branch for exit 65 with either
    marker returns the do-not-retry note, ahead of the `othersExecuted` and generic 65
    branches, whose "retry" text would otherwise reach the agent;
  - `jobplan.StepOutcome`, as status `StepIndeterminate`, class `signature_already_used`, not
    retryable;
  - the admin and xfer annotations in `postcond.go`, via four new annotations:
    `AnnUpdateReused`, `AnnRevokeReused`, `AnnXferSendReused` and `AnnXferRecvReused`. Each says
    "the gate refused a reused signature; this step may already have run; check the host before
    anything else".

  A child process that prints the marker and exits 65 has run anyway, so this mapping errs on
  the safe side.
- **New denial classes:**
  - `gate_update_required`: `ActionEscalateToHuman`, not retryable. HowTo: "This server's gate
    is older than v0.4 and cannot run this signed request. Ask the user to approve
    `sshgate.update_gate(alias, reason)`, then retry."
  - `signature_already_used`: `ActionStopDoNotRetry`, not retryable. HowTo: "The gate refused a
    signature it had already seen; the command may already have run. Check the host state with
    a read and ask the user before submitting again."
    - When the stderr is the `boot` floor form, the note adds the gate's own words: the host
      rebooted less than 30 s before the signature; wait until it has been up 30 s, then
      resubmit. The class stays not retryable: a resubmission is a new approval, never an
      automatic retry.

## 4. Persistence

- **Gate:**
  - `nonces.ledger` (new): a 262 208-byte slot file, created early and never grown;
  - `.nonces.ledger.*.tmp`: temp files left by a creator that was killed; removed after an hour;
  - `gate.pub`, which may become a keyset document;
  - `gate.pub.lock`, an empty flock file created by the keyset verb;
  - `/tmp/.sshgate-ledger-<uid>`, the same format, created only on fallback.
- **Signer, records, migrations: no change.** v2 selection reads the existing
  `plan.MintAtPickup`. No draft or plan field is added, so `R1Reservation` and `bounds.txt` are
  untouched (§9 R3).

## 5. Spec amendments (folded in G1, marked "(v0.4 GNK-n)")

1. **GNK-1, `docs/design.md`** (gate state, lines 108-122). The gate now keeps one piece of
   mutable state, the ledger. It has a preallocated home slot file, a fallback slot file in
   `/tmp`, the boot floor, the damage floor and the header floor; early creation is part of
   it. `gate.pub` may be a keyset document. Also document
   `SSHGATE_KEYSET`, `SSHGATE_KEYSET_STATUS`, `sig_v2` in `SSHGATE_JAIL`, the capability marker,
   envelope v2 and the context table.
2. **GNK-2, approval-lifecycle-spec, A5 client acceptance rule.**
   - Every signature must match `ExpectedEnvelope(cmd, plan.MintAtPickup)`.
   - A v2 signature must carry a well-formed kid.
   - Anything else is `signer_incompatible`.
3. **GNK-3, E21 / minting.** The minter signs through `ExpectedEnvelope`. The legacy socket
   paths are unchanged.
4. **GNK-4, `docs/THREAT-MODEL.md`.**
   - Replace the replay residual (`:27-33`, `:239-241`) with single-use admission, and add the
     §8 residuals.
   - State R4 plainly: on a pre-v0.4 gate, v1 admin signatures stay replayable inside their
     window, as today. That ends for a host once its gate is updated.
5. **GNK-5, `docs/TESTING.md`.**
   - §4.4: replay is refused; name `TestRunReplayRefused` and the ledger tests.
   - §4.2 exit table: add 65 for replay and floor, 70 for an unavailable or full ledger, and
     the keyset verb.
   - §3.2: the v2 golden.
6. **GNK-6, MCP denial catalogue** (the E11/A13b list in the spec): add `gate_update_required`
   and `signature_already_used`.

## 6. Frozen and pinned tests

**Must not change.** Run each by name after every step that can reach it:
- **FROZEN-LOCAL:**
  - `./src/sigwire/...`, with every existing golden: `wantGolden`, net, reveal, host;
  - `TestEnvelopeGolden_*` and `TestSignerSeam_*`;
  - `TestSocketGolden_*` and `TestDaemon_`;
  - `TestOrdinaryAuditEventJSONRemainsByteFrozen` and `TestBaseManifest*`.
- **FROZEN-HOSTED:** the whole selector.
- **FROZEN-MCP:** `TestServe_RegistersExactlyAgentTools` and
  `TestSignTimeoutOutlastsSignerHandler`. The denial tests change only under B3.
- **Other pinned tests:**
  - `bounds.txt` and `TestA1aGoldensUnchanged`;
  - `TestLegacyGateFixtureDigest` and `TestLegacyGateFixtureRejectsNetworkWire`;
  - the `oldgate` tests in `src/mcp/tools`;
  - `TestNetGrantDeniedBeforeAdminDispatch` and the rest of `netgrant_run_test.go`, which the G7
    placement keeps unchanged;
  - `TestDoctorGrammar` (`doctor_test.go:132`), whose empty-dir check holds because early
    creation follows only exit 0 (§3.2).

New tests may be added to these packages. Existing ones keep their bytes.

**Named bumps (the only ones allowed):**
- **B1. `TestRunReplayWithinWindow`** (`run_test.go:680`) becomes `TestRunReplayRefused`.
  - The first run exits 0. The second exits 65 with `signature already used`.
  - The child output appears once.
  - Reason: the test pins the absence of the ledger, which B2 removes.
- **B2. Gate test helpers, at G7.** No assertion changes; these are helpers, not goldens.
  - `freshPayload` (`run_test.go:90`) gets a unique nonce per call (a counter plus the test
    name) instead of `nonce-run-test`.
  - `runWith` (`run_test.go:162`) and `runWithStdin` (`update_test.go:17`) point
    `fallbackRootFn` at `t.TempDir()`, so no test touches the real `/tmp` ledger.
- **B3. The denial pins** (FROZEN-MCP):
  - `TestNewDenial_ShapePinned` goes from 27 to 29 classes, adding `gate_update_required` and
    `signature_already_used`;
  - `TestNewDenial_A13bTextsPinned` pins both new texts.

  The precedent is the "named bump 20 -> 21" line in the test. No existing text, class or shape
  changes.
- **B4. Slice-1 tests that verify a pickup envelope as v1** move to the v2 verifier. Their
  assertions, their `MUTATION-EFFECT` markers and their `v04-slc.json` `red` entries stay.
  - `pkg/signerkit/daemon_approvals_slc_test.go:215`, `verifySignedEnvelope`: the raw-JSON
    `ed25519.Verify` becomes `sigwire.SigningBytes`.
  - `pkg/signerkit/hosted/slc_hosted_test.go:195,251`: `gate.VerifySigned` becomes
    `gate.VerifyKeyset`.
  - `tests/integration/slc_pickup_test.go:540,604`: `gate.Verify` becomes `gate.VerifyKeyset`.
  - `src/executor/cmd/sshgate-executor/main_linux_test.go:583`
    (`TestExecutorProcessRunsJobsToFinal`): its fake gate checks the real signer's command
    envelope with a raw-JSON `ed25519.Verify`. Command jobs are `MintAtPickup`
    (`jobplan/draft.go:152`), so from G9 the run leg is v2 and the check becomes
    `gate.VerifyKeyset`; the revoke leg stays v1.
- **B5. Test fakes that emulate a v0.4 signer for pickup drafts** emit v2, with the right `ctx`,
  a kid and a 22-character nonce:
  - `src/mcp/jobplan/slc_clients_test.go:188` (`r.sign`);
  - `src/executor/slc_clients_linux_test.go:60,373` (nonce `n1`);
  - `src/mcp/tools/slc_sync_test.go:161` (`slcSignStep`);
  - `src/gate/cmd/sshgate-gate/xfer_e2e_test.go:346` (32-character hex nonce, `e2eSigner.Claim`);
  - the slice-1 S11 fakes in `src/mcp/livelog_hook_test.go`, `src/mcp/tools/parity_v2_test.go`,
    `src/executor/execute_linux_test.go` and `src/executor/execute_lifecycle_linux_test.go`;
  - `pkg/signerkit/daemon_approvals_minter_test.go`, wherever it asserts a pickup envelope;
  - `src/mcp/tools/transfer_test.go:274` (`xferWorld.verified`): its raw-JSON
    `ed25519.Verify` checks what the `parity_v2_test.go` fake approvals sign, so it moves to
    `gate.VerifyKeyset` in the same commit as that fake.

  These all break at G10, when clients require v2 on pickup steps, and change in G10. The
  builder re-runs both `grep -rln 'sigwire.SigPayload{' --include='*_test.go'` and
  `grep -rln 'ed25519.Verify(' --include='*_test.go'` over `src`, `pkg` and `tests`, and the
  commit lists every file touched with its reason. A fake for a legacy or admin step stays v1.
- **B6. `dist/gate/sshgate-gate-linux-amd64` and its `.sha256`** are rewritten only by
  `make release-gate`, in G13.
- **B7. `TestJailVerbOneJSONLine`, at G8** (`capability_test.go:51-67,143-146`). The verb line
  gains `sig_v2`, so `decodeVerbLine`'s "twelve keys" becomes thirteen (comment and failure
  text), and the `want` report gains `SigV2: true`. The one-line, fixed-order, no-audit
  assertions stay. `TestReleaseGateLabelContract` (`make test-jail`) reads the same line from
  `dist/gate`, so until G13 it accepts a gate without the capability marker only without `sig_v2`.

No other golden, fixture or frozen test changes. If a builder finds one that must, stop and
report it: that is a plan defect.

## 7. Commit-by-commit build

**For every commit:**
- run its own check;
- run STD: `make vet` and `go test -race -count=1` on the packages it touches;
- run the frozen selectors it can reach (`docs/TESTING.md:906-915`);
- when imports change, run `make verify-gate-closure verify-mcp-closure verify-executor-closure`;
- change no golden that the step does not name;
- carry the agent trailers.

**Mutants** go into `scripts/srcmut/sets/v04-gnk.json` in G12, in `adml.json` format. Each one's
`red` test is a leaf test that emits a `MUTATION-EFFECT <marker>` line.

**G1 — spec amendments and schedule (docs only).**
- Files:
  - `docs/design.md` (GNK-1);
  - `docs/plans/v0.2/approval-lifecycle-spec.md` (GNK-2, GNK-3, GNK-6);
  - `docs/THREAT-MODEL.md` (GNK-4);
  - `docs/TESTING.md` (GNK-5);
  - `docs/BUILD-PLAN.md`:
    - slice 2 `open`;
    - slice 2b, the rotation ceremony (§11), `open`, after slice 2 and before slice 4;
    - slice 1 is not tagged alone;
    - v0.4 is not released without 2b.
- Check: `make vet`.

**G2 — keep the v0.2.0 gate as an immutable fixture, before anything touches `dist/`.**
- Files:
  - `tests/testdata/gate-v020/sshgate-gate-linux-amd64`: the bytes from
    `git show HEAD:dist/gate/sshgate-gate-linux-amd64`;
  - `metadata.json`: schema `sshgate.gate-legacy-fixture.v1`, version v0.2.0, `origin_commit`
    `f09a7ecd89a9b59e17e6c44cf2be22505e27317e`, sha256 `fe8272cd…`;
  - `TestV020GateFixtureDigest`, next to `legacy_gate_fixture_test.go` and reusing its metadata
    loader.
- Tests: the digest matches, and `origin_commit` is 40 lowercase hex characters.
- Check: `go test -count=1 -run TestV020GateFixtureDigest ./src/gate/cmd/sshgate-gate/`.

**G3 — sigwire: v2 fields, contexts, signing bytes, key id.**
- Files:
  - `src/sigwire/payload.go`: the new fields, and the version check inside `DecodeSigned`;
  - new `src/sigwire/context.go`: `Context` and its constants, `SigningBytes`,
    `KeysetSigningBytes`, `KeyID`, `ContextFor` and `ExpectedEnvelope`;
  - `src/sigwire/net.go`: `OldStrictDecodeV2 = "unknown field \"v\""`, `GateDenyReplay` and
    `GateDenyFloor`;
  - new `src/sigwire/context_test.go`.
- Tests (all new):
  - **Goldens.** Hand-computed literals, with no update flag (like `wantGolden`), for one v2 exec
    envelope and one keyset signing-byte string. Every existing golden re-encodes identically.
  - **Signing bytes.**
    - `SigningBytes` of a v1 payload equals `json.Marshal`.
    - `SigningBytes` of a v2 payload starts with the domain.
    - A v2 message signed for `exec` fails `ed25519.Verify` over the `xfer`, `admin` and
      `keyset` bytes.
  - **Decode refusals.** `v:1`; `v:3`; a v1 payload with `ctx` or `kid`; a v2 payload with a bad
    kid, a bad context, or a nonce that is not 22 base64url characters.
  - **`ContextFor` table**, including `SSHGATE_UPDATEX` and `SSHGATE_FOO` (both `ok == false`).
    It also pins `SSHGATE_XFER_` equal to `xferwire.VerbPrefix`, through a test-only import.
  - **`ExpectedEnvelope` table:**
    - pickup exec → (2, exec);
    - pickup xfer → (2, xfer);
    - pickup update and revoke → (0, "");
    - legacy → (0, "").
  - **Old decoder.** The strict v1 decoder (the existing test type `v1SigPayload`) refuses a v2
    payload with `OldStrictDecodeV2`.
- Mutants:
  - `SigningBytes` ignores ctx (killed by the cross-context test);
  - `omitempty` dropped on `v` (killed by golden-unchanged);
  - `ExpectedEnvelope` returns 2 for update, or 1 for legacy (killed by the table).
- Check: the FROZEN-LOCAL sigwire line, then `go test -race -count=1 ./src/sigwire/...`.

**G4 — `src/keyset`: document, load, digest, update verification (pure).**
- Files: new `src/keyset/keyset.go`, `update.go`, `keyset_test.go` and `update_test.go`.
  - They import only stdlib and `sigwire`.
  - The package is allowed in the gate, MCP and executor closures.
- API:
  - `Load(path) (*Keyset, Format, error)`, which returns nil for an absent file;
  - `Parse([]byte)`, `Canonical()`, `Digest`, `Lookup(kid)` and `SignKeys()`;
  - `ParseUpdateLine` and `ParseUpdatePayload`;
  - `VerifyUpdate(cur *Keyset, u Update, now time.Time, selfFPs []string) (next *Keyset, err
    error)`;
  - `BuildUpdatePayload` and `EncodeUpdateLine`, for slice 2b.
- Tests:
  - **Load and validity.** Every §3.3 rule:
    - legacy raw, PEM, keyset;
    - 0 keys and 5 keys;
    - no sign key, an unknown role, a kid mismatch, a duplicate pub;
    - non-canonical base64 (trailing bits, padding variants);
    - trailing data after the JSON;
    - an insecure mode;
    - an absent file.
  - **Digest golden** for a legacy key.
  - **Valid updates:** init, prune and lease-add.
  - **Every refusal:**
    - seq lower, equal, or +2;
    - wrong `prev_digest`, wrong host;
    - expired, or a window over 300 s;
    - missing authority, or authority only from a key that is not kept;
    - missing possession of an added key;
    - a role change;
    - a signature by an unknown kid, or a duplicate kid;
    - 9 signatures, or an oversize line;
    - a signature over the `exec` context instead of `keyset`.
- Mutants:
  - authority accepts a key that is not in the new set;
  - the possession check is skipped;
  - `seq == prev+1` relaxed to `>`;
  - the digest binding dropped;
  - the role-change check dropped;
  - the canonical base64 check dropped.
- Check: `go test -race -count=1 ./src/keyset/...`.

**G5 — gate library: verify against a key set.**
- Files:
  - `src/gate/verify_keyset.go`: `VerifyKeyset`;
  - `src/gate/verify.go`: only the `V != 0` guard;
  - `src/gate/errors.go`: `ErrUnknownKid`, `ErrContext`, `ErrReplay`, `ErrLedgerFloor`,
    `ErrLedgerFull` and `ErrLedgerUnavailable`;
  - `keystore.go` is unchanged.
- Tests:
  - **v1:** accepted by any sign key of a 3-key set, never by a lease key.
  - **v2:** accepted by kid only. A lease-role kid on exec → `ErrContext`.
  - **Context/command mismatch → `ErrContext`:** exec ctx on `SSHGATE_UPDATE`, admin ctx on `ls`,
    xfer ctx on `SSHGATE_REVOKE`. Also a lease, manifest or keyset ctx in an envelope.
  - **Old verifier:** a v2 line given to `gate.Verify` → `ErrBadFormat`.
  - **Order:** the host check is still last.
  - **Failures:** every failure returns the zero `Verified`.
- Mutants:
  - the role check dropped;
  - the context-vs-command check dropped;
  - the v1 path tries lease keys;
  - `Verify`'s `V != 0` guard dropped.
- Check: `go test -race -count=1 ./src/gate/`, then FROZEN-LOCAL (`TestEnvelopeGolden_` must still
  compile and pass).

**G6 — gate library: the ledger (§3.2).**
- Files: new `src/gate/ledger.go`, `ledger_test.go` and `ledger_linux_test.go`, plus a
  root-only `src/gate/ledger_fs_root_test.go` (build tag `ledgerroot`), the `Makefile` target
  and its `docs/TESTING.md` row.
  - Seams: `bootTimeFn`, `nowFn`, `fallbackRootFn` and an errno seam over open, `pwrite`, sync,
    `link`, `flock` and the rebuild's two writes (each can fail or stop the process). In production `fallbackRootFn` is fixed to `/tmp`; tests point it at a
    temp dir.
  - A new Makefile target, `make test-ledger-root`, sits beside `make test-jail-root`. It is
    root-only and meant for a disposable host. It loop-mounts ext4, xfs and btrfs images, and
    btrfs twice: once with NOCOW and once with NOCOW refused. G6 owns the target and its
    `docs/TESTING.md` row; no other step touches them.
- Tests:
  - **Format.**
    - A header golden and a slot golden, written as hand-computed literals.
    - A new file is exactly 262 208 bytes, mode 0600, valid, and all slots are empty.
  - **Replay.** The first admit records the message; the same message again → `ErrReplay`, and
    so does a record that has already expired.
  - **Races.** 32 goroutines and 4 subprocesses admit one message; exactly one succeeds.
  - **Creation.**
    - Two subprocesses creating at once end with one file, and both admit through it.
    - A creator killed after writing its temp, before `link`, leaves the path absent or complete,
      never partial.
    - Stale temps older than an hour are removed.
  - **No directory.** `ensure` in a missing gate dir creates nothing, not even the directory.
  - **No link support** (via the seam): creation uses `RENAME_NOREPLACE` and never replaces an
    existing file.
  - **Inode check.** If H is replaced between open and lock, the process retries and records
    into the file now at the path, never into the old one.
  - **Slot reuse.** A record is reused at exactly `admitted_at + 360` and not a second earlier.
    A record dated 359 s in the future stays live; one dated 360 s ahead is free.
  - **Full.**
    - With 4096 live records, the next admit → `ErrLedgerFull`.
    - After 360 s of seam time, slots free up again.
  - **Corrupt file.**
    - A corrupt slot, or a corrupt header, makes the next admit rebuild in place with
      `floor = now`. That admit refuses any `ts ≤ now + 30`.
    - After `now + 330` nothing is refused.
    - **Rebuild order.** A rebuild stopped (via the seam) after the header write and before
      zeroing leaves the floor durable, and the next process rebuilds again. A rebuild whose
      zeroing fails, or is stopped midway, leaves the floor in force; a replay of a record it
      erased is refused.
    - **Header write refused.** A rebuild whose header write fails leaves the old bytes. H
      then takes the damaged path: an admit goes to F, H's damage floor is persisted into F,
      and a signature with `ts ≤ ctime(H) + 30` is refused.
  - **Unwritable H** (`EROFS` or `ENOSPC` on `pwrite` via the seam):
    - the admit goes to F, and a message already in H is refused;
    - when H is writable again, a message admitted in F is refused;
    - no floor applies.
  - **Absent H that cannot be created.**
    - The admit goes to F.
    - If H appears between F's lock and the absence re-check, the admit restarts in home mode.
    - A property test over that race never admits a message twice.
  - **Damaged or not-ours H** (a directory, a symlink, a FIFO, mode 0644, wrong size,
    `nlink 2`, or a foreign owner via the seam):
    - the admit goes to F, and F's header floor becomes `min(ctime(H), now)` once, with H's stamp;
    - `ts ≤ ctime(H) + 30` is refused and `ts > ctime(H) + 30` is admitted.
  - **F not ours.** An F with a foreign owner, a mode other than 0600, a symlink, a directory or
    a FIFO:
    - is ignored in home mode, so a write to a healthy H succeeds, and a FIFO never blocks the
      open;
    - gives `ErrLedgerUnavailable` only when F is needed;
    - F never comes from `TMPDIR`.
  - **F ours but damaged** (wrong size, `nlink 2`, H's inode, or corrupt with its
    rebuild refused), holding a record of message M:
    - in home mode, F's damage floor is persisted into H once, so M is refused (floor), and a
      second admit does not rewrite H's header again;
    - a signature with `ts > ctime(F) + 30` is admitted into H;
    - when F changes again, the floor is persisted again.
  - **Read-only H** (open fails `EROFS`, `EPERM` or `EACCES` via the seam): H is reopened
    read-only, locked and scanned; a message recorded in H is refused, and a new one is recorded
    in F.
  - **Unlockable H** (`ENOLCK` via the seam): H is scanned without the lock, and the admit
    records in F; a message in H is still refused.
  - **Clock steps back.**
    - A header floor ahead of `now` is rewritten to `now`; a signature with `ts > now + 30` is
      admitted, and the refusal ends at `now + 330`.
    - A damaged H whose ctime is ahead of `now` persists `now` into F, not the ctime, and
      refusals end within 330 s by the stepped clock.
    - Property: for any sequence of clock steps, every floor in force is ≤ `now`.
  - **Boot floor.**
    - `ts ≤ B + 30` is refused and `ts > B + 30` is admitted.
    - Wiping F and moving `B` forward (a simulated reboot) refuses a message that was admitted
      in F before the wipe.
  - **Transient errors.** `EMFILE`, `EIO` and a lock wait over 5 s → `ErrLedgerUnavailable`. No
    F is created.
  - **Sync failure** → `ErrLedgerUnavailable`; nothing runs.
  - **Stall.** A stall past `exp` between verify and record → `ErrExpired`.
  - **Properties.**
    - Over random interleavings of the §3.2 concurrency rows, no message is ever admitted twice.
    - For every floor `F₀` and every `ts` admissible at `now ≥ F₀ + 300`, the floor refuses
      nothing.
  - **Full filesystem, root lane** (`ledgerroot`, run by `make test-ledger-root`). Also, on
    btrfs, a snapshot of the subvolume after H is created, then a fill: the first admission
    fails `ENOSPC` and falls back as T2e predicts.
    - Fill each image to zero free bytes after creating H. Then 4096 admissions succeed on ext4,
      xfs and btrfs-NOCOW, and the rebuild works there.
    - On btrfs without NOCOW, the first admission falls back to an F on a separate tmpfs. With F
      on the same full btrfs, it gives `ErrLedgerUnavailable`; that is residual T2e.
    - A read-only remount of H's image routes admissions to F.
- Mutants:
  - the scan skips expired records (kills the expired-replay case);
  - the reuse horizon becomes 330 instead of 360 (kills the boundary case);
  - the floor's `+ 30` is dropped (kills the clock-allowance case);
  - a corrupt slot is treated as empty without a rebuild floor (kills the corrupt-file case);
  - the rebuild zeroes before it writes the header (kills the rebuild-order case);
  - a refused rebuild exits 70 instead of taking the damaged path (kills the header-refused
    case);
  - a damaged F that is ours is ignored like a foreign one (kills the F-damaged case);
  - a header floor ahead of `now` is kept (kills the clock-back case);
  - the damage floor uses the raw ctime, not `min(ctime, now)` (kills the clock-back case);
  - `O_NONBLOCK` dropped (kills the FIFO case by timeout);
  - home mode skips F (kills the way-back case);
  - the unwritable fallback skips H (kills that case);
  - the absent fallback drops the re-check (kills the race property);
  - the inode check is dropped (kills the replace case);
  - a foreign F fails home mode instead of being ignored (kills the F-not-ours case);
  - the expiry re-check is dropped (kills the stall case);
  - transient errors are routed to the fallback (kills the transient case).
- Check: `go test -race -count=1 ./src/gate/`. On a disposable root host, also
  `sudo make test-ledger-root`.

**G7 — gate binary: key set, verify and ledger wiring.**
- Files:
  - `src/gate/cmd/sshgate-gate/main.go`:
    - load the key set with `keyset.Load` (nil means Tier-1);
    - verify with `VerifyKeyset`;
    - call `Ledger.Admit` right after the net-grant refusal (`:290-294`) and before the admin,
      xfer and classify dispatch;
    - map errors to exits and audit rows;
    - early creation of H **inside `run()`** (`main.go:142`), as a deferred step over its named
      result that acts only when the result is 0 and the command was not `SSHGATE_REVOKE`.
      It runs after the output is flushed and never changes the result. Being inside `run()`,
      every `runWith` test exercises it;
    - the same call on the 0 exits of `doctor` and `doctor --pin`, which run through
      `runLocalSubcommand` (`main.go:136`), not `run()`.
  - `update.go`: `gateTier` uses `keyset.Load`; a keyset file is Tier-2.
  - `run_test.go` and `update_test.go`: bumps B1 and B2.
  - new `ledger_run_test.go`.
- Tests:
  - **B1:** `TestRunReplayRefused`.
  - **Every signed kind is single-use.** Replay is refused for a signed read, a reveal read, a
    net read, a write, `SSHGATE_UPDATE`, `SSHGATE_REVOKE` and each xfer leg. Each runs in a
    fresh gate dir, and the child or handler runs exactly once.
  - **Placement.** A signed read envelope, and a net grant on a write, keep today's exit codes,
    and H holds no record afterwards.
  - **Early creation.**
    - After an unsigned read, the post-install probe, `SSHGATE_VERSION` and `doctor`, H exists.
    - A read's output and exit code are byte-identical to the run without creation.
    - A creation failure, from a read-only gate dir or `ENOSPC` via the seam, leaves the read's
      result unchanged.
    - A refused run (a net read refused with 77, a doctor usage error) creates nothing, and
      `SSHGATE_REVOKE` leaves no gate dir behind.
  - **Ledger refusals.**
    - The boot floor, and a damaged ledger's floor, refuse an old envelope with exit 65 and the
      floor marker; nothing runs. The boot form's stderr carries the "wait until the host has
      been up 30 s, then resubmit" text.
    - An unavailable or full ledger gives exit 70; nothing runs, and unsigned reads are
      unaffected.
  - **Key formats.** v1 and v2 envelopes both run against a legacy `gate.pub` and against a
    2-key keyset.
  - **Bad keyset.** A keyset `gate.pub` with an unknown role → exit 70 for a read and for a
    write. Tier-1 is unchanged (`TestRunReadOnlyMode` untouched).
  - **Audit.** Replay, floor, full and unavailable refusals are audited `denied` with the outer
    line.
- Mutants:
  - admit moved after the admin dispatch (kills the update and revoke replay rows);
  - admit skipped for reads (kills the reveal-read row);
  - admit moved before the net-grant refusal (kills the placement test);
  - early creation moved before the read's execution (kills the byte-identical test);
  - exit mapping 65 → 0.
- **Named bumps:** B1, B2.
- Check: `go test -race -count=1 ./src/gate/...`, then `make verify-gate-closure`.

**G8 — gate binary: `SSHGATE_KEYSET`, the status probe, `sig_v2` and the downgrade guard.**
- Files:
  - new `src/gate/cmd/sshgate-gate/keyset.go` and `keyset_test.go`;
  - `main.go`: the dispatch, and the exit-code header comment (`:6-45`);
  - `capability.go`: `SigV2` in `jailVerbReport`;
  - `capability_test.go`: bump B7;
  - new `caps.go`: the capability marker and its safe scan;
  - `update.go`: the guard in `handleUpdate`, after the ELF check and before any write.
- Tests:
  - **Rotation end to end** through `run()` with real keys:
    - legacy → seq 1 `{old,new}`, signed by old and new;
    - seq 1 → seq 2 `{new}`, signed by new;
    - after seq 2, an old-key envelope (v2 or v1) → 65, and a new-key one runs.
  - **No ledger needed.** Resending the applied seq-1 line → 65 on seq and digest, with no
    ledger record involved.
  - **Refusals.**
    - Every G4 refusal reaches exit 65, with `gate.pub` byte-unchanged.
    - Tier-1 → 77, and no `gate.pub` is created.
    - A write failure (read-only dir) → 70, with the old file intact.
  - **Concurrency.** Two concurrent updates from seq 0: exactly one wins, and the loser is refused
    on the reloaded `prev_seq`.
  - **Lost answer.** The status probe after an applied update reports the target `seq` and
    `digest`.
  - **Status probe outputs.**
    - The `format` values: absent, legacy, keyset.
    - The `ledger.home` values: ok, absent, read-only, unlockable, damaged, not-ours, corrupt.
    - The `ledger.fallback` values: none, ok, damaged, not-ours.
    - `live_records` and `floor` are reported.
    - A corrupt `gate.pub` → 70. The probe needs no signature and is not audited.
  - **Capability.** `SSHGATE_JAIL` reports `sig_v2:true`, on a jail-less host too.
  - **Downgrade guard.**
    - On a keyset host, an update to the v0.2.0 fixture bytes → 65, and the binary is unchanged.
    - On a legacy host the same bytes install.
    - A dev build of this tree carries the marker and installs on a keyset host.
- Mutants:
  - the lock not taken, or no reload under the lock (both killed by the concurrency test);
  - the Tier-1 check dropped (killed by the 77 case);
  - the guard dropped (killed by the downgrade test);
  - `sig_v2` hard-coded false (killed by the capability test).
- Check: `go test -race -count=1 ./src/gate/cmd/sshgate-gate/`.

**G9 — signerkit: v2 on pickup records; keyset signing.**
- Files:
  - `pkg/signerkit/daemon.go`: new `signAtV(cmds, now, pickup)` and
    `signTransferLegsAtV(…, pickup)`. The existing `signAt`, `signAll` and `signTransferLegsAt`
    keep their signatures and still emit v1.
  - `pkg/signerkit/hosted_sign.go`: new `Service.SignApprovedV(cmds, at, pickup)`.
    `SignApproved` is unchanged.
  - **The minters pass `plan.MintAtPickup`:** the local one in
    `pkg/signerkit/daemon_approvals.go`, and the hosted `ApprovalV2Minter.Mint` in
    `pkg/signerkit/hosted/approvals_v2_engine.go`.
    - The `kid` comes from the resolved signer's public key, inside the custody lock, so
      `RotateTo` switches it.
    - The envelope version and context come from `ExpectedEnvelope`.
  - **New `pkg/signerkit/keyset_sign.go`:**
    `(d *Daemon) SignKeysetUpdate(payload []byte, added ...crypto.Signer) ([]KeysetSig, error)`.
    - It parses the payload with `keyset.ParseUpdatePayload` before signing anything.
    - The authority signature comes from `resolveSignerLocked`, so a locked daemon signs
      nothing.
    - The possession signatures come from `added`.
    - Every signature goes through `signWithResolved` over `KeysetSigningBytes`.
  - **B4**.
- Tests:
  - **Pickup minting.** A pickup command, a reveal and a transfer each mint v2 with the right
    ctx and kid, and verify with `gate.VerifyKeyset`.
  - **v1 minting.**
    - A pickup update or revoke mints v1.
    - A legacy record mints v1, byte-identical to today.
  - **Custody.**
    - After `RotateTo`, the kid changes.
    - A locked signer mints nothing and signs no keyset update.
  - **Hosted.** The same matrix on the hosted signer.
  - **`SignKeysetUpdate`.** Malformed payload bytes are refused unsigned, and its output passes
    `keyset.VerifyUpdate`.
- Mutants:
  - the minter ignores `MintAtPickup` (kills the v2 row);
  - the kid is taken from the configured key instead of the resolved signer (kills the
    `RotateTo` test);
  - `SignKeysetUpdate` skips the parse (kills the malformed row).
- Check:
  - FROZEN-LOCAL and FROZEN-HOSTED;
  - `go test -race -count=1 ./pkg/signerkit/...`;
  - `make verify-gate-closure verify-mcp-closure verify-executor-closure`.

**G10 — clients: exact envelope acceptance, pre-Submit gate check, replay denial, keyset
`gate.pub`.**
- Files:
  - **Envelope checks** in `src/mcp/tools/sync.go:707-713`,
    `src/executor/execute_linux.go:464-470` and `src/mcp/jobplan/transfer.go:99-120`:
    - add `p.V` and `p.Ctx` checks against
      `sigwire.ExpectedEnvelope(step cmd, draft.MintAtPickup)`;
    - for v2, require a well-formed `Kid`;
    - a mismatch takes the existing `signer_incompatible`/mismatch path.
  - **Pre-Submit check:**
    - `src/mcp/capability/capability.go`: an optional `SigV2` in `Routing`;
    - `src/mcp/tools/netcap.go`: a typed probe result that tells "answered" apart from "could
      not run";
    - the §3.5 check sites: `run.go`, `run_batch.go`, the async submit path and `transfer.go`.
  - **Replay denials:**
    - `src/mcp/tools/denial.go`: the two new classes (B3);
    - `run.go`: `denialForGateExit` and `gateDenyNote` take the stderr;
    - `run_batch.go:368`;
    - `src/mcp/server.go`: `gateDenyNoteFor` gains the marker branch first (§3.5);
    - `src/mcp/jobplan/outcome.go`, `postcond.go` and `annotations.go`: the replay mapping and
      the four new annotations.

    Existing annotation strings are unchanged.
  - **Keyset `gate.pub`:** `validGatePubKeyBytes` in `src/mcp/tools/provision_jail.go:641` also
    accepts `keyset.Parse`.
  - **B3, B5.**
- Audit item (record the result in §12): confirm that no client path sends one envelope twice.
  Check executor resume, sync re-Claim after a lost answer, and transfer.
  - Repeat Claims return the same envelopes. A resend after an admitted run now gets 65
    `signature_already_used`, which is correct.
  - A path that resends after a transport error must stay a single send.
- Tests:
  - **Envelope acceptance.** Each client refuses:
    - v1 for a pickup exec step;
    - v2 for a legacy step;
    - v2 with the wrong ctx (exec on an xfer leg);
    - v2 for an update step.

    It accepts the correct shapes.
  - **Pre-Submit check.**
    - A host whose probe answers without `sig_v2` gets `gate_update_required` for a write,
      `run_batch`, an async write and a transfer, with **zero Submit calls** on the fake signer.
    - A probe SSH error lets Submit proceed.
    - `update_gate` and `revoke_server` are never blocked.
    - After `update_gate`, the cached capability is invalidated.
    - **Re-probe.** With a cached `sig_v2:false` and a fake gate that now answers true, a write
      proceeds after exactly one extra probe. With the gate still false, it is refused after
      that one probe, with zero Submit calls.
  - **Replay mapping.** Exit 65 with either marker → `signature_already_used`, not retryable, on
    `run`, `run_batch`, a v2 job step, update, revoke and both xfer legs. Exit 65 without a
    marker keeps today's `bad_signature`.
    - `gateDenyNoteFor` with either marker returns the do-not-retry note, with
      `othersExecuted` true and false; without a marker, its existing outputs are
      byte-unchanged (`format_internal_test.go`, `outcome_drift_internal_test.go` untouched).
    - The `boot` floor form carries the "wait until the host has been up 30 s" text and stays
      not retryable.
  - **Provisioning.** Repair, tier detection and `xfer-rotate` treat a keyset `gate.pub` as
    `valid_rw`, and a corrupt keyset as `unsafe`.
- Mutants:
  - the ctx check dropped, in each of the three clients;
  - the pre-Submit check ignores `sig_v2`;
  - the replay marker maps to `bad_signature`;
  - `gateDenyNoteFor` checks the marker after the generic 65 branch (kills the note test);
  - the cached false is trusted without a re-probe (kills the re-probe test);
  - `validGatePubKeyBytes` without the keyset branch.
- Check: FROZEN-MCP (with B3), then `go test -race -count=1 ./src/mcp/... ./src/executor/...`.

**G11 — mismatch matrix and end to end.**
- Files:
  - new `src/gate/cmd/sshgate-gate/generations_e2e_test.go`, which runs the fixture binaries the
    way `legacy_gate_fixture_test.go` does;
  - new `tests/integration/gnk_test.go`, untagged like `slc_pickup_test.go`.
- Tests (the §3.4 rows):
  - **v2 to old gates.** A v2 exec envelope sent to the v0.2.0 and v0.1.6 fixtures → exit 65 with
    `unknown field`, and the marker file is absent.
  - **v1 update to an old gate.** A v1 `SSHGATE_UPDATE` from the v0.4 signer, sent to the v0.2.0
    fixture, is refused only on the hash. That proves the envelope was accepted.
  - **Old probe.** The v0.2.0 fixture's `SSHGATE_JAIL` reply parses with `sig_v2 == false`.
  - **Old gate, keyset `gate.pub`.** The v0.2.0 fixture exits 70 for a read.
  - **Replay end to end.**
    - A v0.4 signer, a v0.4 client and the dev-built gate (the `SSHGATE_GATE_BIN` precedent) run
      a pickup write once.
    - The captured envelope, replayed by hand, → 65 `signature already used`.
    - The MCP maps that to `signature_already_used`.
  - **Legacy drafts.** A v0.3-style legacy draft runs on both gates.
- Check: `go test -count=1 ./src/gate/cmd/sshgate-gate/ ./tests/integration/...`.

**G12 — docs, upgrade notes, mutation set.**
- Files:
  - `docs/THREAT-MODEL.md`: the §8 residuals and the R4 statement;
  - `docs/TESTING.md`: §4.2, §4.4 and §3.2 (the `test-ledger-root` row landed in G6);
  - `AGENTS.md` and any `skills/` text that repeats the exit-65 rule:
    - exit 65 with "signature already used" means the command may have run, so do not retry;
    - add `gate_update_required`;
  - `docs/install-step-by-step.md`, the upgrade order:
    - upgrade the signer and the clients together, then run `update_gate` on every host;
    - until a host is updated, writes to its old gate are refused before any tap;
    - a pre-v0.4 gate cannot be installed on a keyset host;
  - `CHANGELOG.md`;
  - the `docs/BUILD-PLAN.md` status;
  - `scripts/srcmut/sets/v04-gnk.json`.
- Check: `make test-srcmut SRCMUT=<all P-GNK ids>`, then PHASE-END: STD, the three selectors and
  `make preflight`.

**G13 — gate release artifact (at the v0.4 release cut, after slice 2b and the VERSION bump).**
- Run only `make release-gate`, `make verify-dist`, `make verify-repro` and `make preflight`.
  `dist/gate` is never edited by hand (B6). The VERSION bump and the release itself need the
  owner's word.
- **Hazard until G13 lands.** `install-local` stages the committed `dist/gate` (v0.2.0). With
  G10 in place, that host refuses writes before any tap: safe, but it blocks work. Do not
  install this branch on real hosts before G13. Tests use the dev-built gate.
- Check: `sha256sum -c dist/gate/sshgate-gate-linux-amd64.sha256`, then the G11 matrix against
  the new dist bytes (`GATE_TEST_MODE=candidate`).

## 8. Trust-boundary analysis

- **T1. The agent still cannot approve.** Nothing here adds an agent-reachable signing path.
  - The keyset verb needs signatures from keys the agent never holds.
  - `run` already refuses the `SSHGATE_` prefix (`run_reserved_prefix_test.go`).
  - `SSHGATE_KEYSET_STATUS` and `sig_v2` reveal only public keys and capabilities.
- **T2. Replay is closed, with these named residuals:**
  - (a) **The gate's clock steps backward** more than 30 s. A signature whose record has been
    reused can then be re-admitted inside its original window. This includes a record freed
    because it is dated over 360 s ahead. It is the same class as the existing wall-clock
    residual (`THREAT-MODEL.md:705-715`). Forward steps are safe, because a reused slot's
    signature has already expired.
  - (b) **Another process in the account deletes, replaces or rewrites `nonces.ledger`.** That
    takes an approved signed write or access to the account.
    - Deletion yields a fresh ledger with no floor.
    - A rewrite with valid checksums can erase records; the checksums detect accidents, not
      an attacker.
    - A replacement between our inode check and our write can split two admissions across two
      files.
    - The same actor could already rewrite `gate.pub` or the gate binary.
  - (c) **F is removed without a kernel restart**, within 360 s of a fallback admission, either
    after H has recovered or while H is still read-only, unlockable or damaged (the new F starts
    empty, and a re-persisted H damage floor covers only H's records). Examples: a hand-run
    `/tmp` cleaner, an sshd `PrivateTmp` restart, or a container recreated with a persistent
    home.
  - (d) **The host or its disk is restored from a snapshot.**
  - (e) **No ledger can be written.** Signed commands then exit 70 while reads keep working.
    This needs one of:
    - H absent or damaged, and `/tmp` read-only or full with no F of ours already in place;
    - H on btrfs where NOCOW was refused, with `/tmp` on the same full filesystem (measured:
      the first copy-on-write overwrite fails `ENOSPC`);
    - a fully read-only root with `/tmp` on it;
    - copy-on-write after creation on a full filesystem: a btrfs snapshot or reflink copy makes
      the next write to a NOCOW extent copy it once, and ZFS copies on every write. H then
      fails `ENOSPC` and, with `/tmp` on the same filesystem, so does F.

    An H created before the disk filled keeps working on a full ext4, xfs or NOCOW btrfs.
    Early creation makes that the normal case.
  - (f) **Another local user pre-creates `/tmp/.sshgate-ledger-<uid>`.** That user can then
    refuse signed commands (exit 70), but only while H is unwritable, damaged or uncreatable.
    In home mode a foreign F is ignored. This is denial of service, not replay.
  - (g) **More than 4096 admissions in 360 s** exit 70 (`nonce ledger full`) until slots expire.
    This is a rate limit of 11.3 per second, not a lockout.
  - (h) **A home directory shared between hosts over NFS.** Without a lock manager, `flock`
    fails `ENOLCK`: H is scanned unlocked and admissions go to each host's own F, so a signature
    valid for two hosts is not single-use across them. A signature binds one host (`host`), so
    this needs a host-key fingerprint shared between them. Where `flock` does work over NFS,
    the ledger is shared and the invariant holds.
  - (i) **Several accounts of one host trust the same signing key.** One envelope can run once on
    each of them. Slice 2b closes this for v2, which now names the account; v1 keeps it. See
    [`key-rotation-plan.md`](key-rotation-plan.md) §3.9 and §6.
- **T3. Cross-purpose reuse is closed.**
  - v1, v2 and policy messages are byte-disjoint by their first bytes.
  - v2 contexts are disjoint by tag.
  - Keyset updates verify only under `keyset`.
  - A lease key can sign nothing the gate admits.
- **T4. v1 stays accepted on v0.4 gates, and is single-use there.** v1 signatures carry no
  context, but they were only ever command payloads, and no new signed object can be read as v1.
  Retiring v1 is F2. Changed: for commands and transfers v0.4 gates refuse v1
  ([`key-rotation-plan.md`](key-rotation-plan.md) §14).
- **T5. A pre-v0.4 binary on a keyset host bricks it to the probes** (exit 70) until it is
  re-provisioned by hand. The in-band `update_gate` path refuses such a binary (§3.3 guard).
  An old gate and a first key set that arrive together could still pass each other here. Slice 2b
  closes that, but for one residual: [`key-rotation-plan.md`](key-rotation-plan.md) §3.11.
- **T6. A stolen current key.** The thief can authorise a rotation that keeps the stolen key (as
  authority) and adds the thief's own key (with possession). In-band recovery from a stolen key
  still needs C4's recovery key (deferred) or out-of-band re-provisioning, as before.
- **T7. Admin verbs stay v1 (R4).**
  - **On a pre-v0.4 gate:** a v1 admin signature stays replayable inside its window, exactly as
    today. A replay can only re-install the approved hash or repeat an uninstall.
  - **This ends for a host once its gate is updated,** because a v0.4 gate ledgers v1 too.
  - **Signed network reads (v1)** are in the same position until F2.
  - **D2** (raw signatures leaving the signer) must wait until the slice-3 inventory shows every
    host runs a v0.4 gate.

## 9. Ruled calls

- **R1. The prefix stays `SSHGATE_SIG:`; v2 adds payload fields.** Old gates then answer exit 65,
  which already means "refused, nothing ran". A new prefix would reach the old gates' classifier
  and come back 77, "missing signature". Precedent: `net` (`net.go:40-42`).
- **R2. The context is in the payload and in the domain, and must match the command.** The payload
  field makes it readable, the domain makes it cryptographic, and matching the command stops a
  mislabelled signature.
- **R3. v2 is keyed to slice 1's `MintAtPickup`; there is no new draft field.**
  - A pickup draft is built only by a v0.4 client, which parses v2. v0.3 clients keep v1.
  - There is no record or plan schema change, so `R1Reservation` needs no bump.
  - The cost: slice 1 must not ship alone. Neither slice is tagged yet, and `VERSION` is v0.2.0.
- **R4. Admin verbs stay v1** (orchestrator ruling 20). After the signer upgrades, `update_gate`
  must still reach old gates, or every host would need hand re-provisioning. This is today's
  behaviour on old gates, and it ends per host at its update (T7).
- **R5. An absent home ledger is fresh, with no floor.** A floor on first use would refuse the
  first write after every install and every gate update. Deleting the ledger needs powers that
  already own the trust anchor (T2b). The boot floor still applies.
  - A new file and a rebuilt file differ on purpose. A new file starts with header floor 0. A
    rebuild of a corrupt file sets the floor to `now`, because it erases records that existed.
- **R6. The ledger key is the digest of the signed message, not the bare nonce.**
  - Every distinct signature is single-use, and two legitimate messages cannot collide.
  - Go's Ed25519 rejects non-canonical signatures, so a message has only one valid signature
    per key.
- **R7. Keyset updates are not ledgered** (orchestrator ruling 7). An update binds the previous
  state, so it is single-use by construction, and ledgering it would burn it on a crash before
  the write. The lost-answer rule is in §3.3.
- **R8. Keyset updates are host-bound, sequenced `+1` and chained by digest.** These are TUF's
  lightweight invariants (R003).
  - An update expires in 300 s. A host that missed one is caught up with freshly signed per-host
    updates, never by replay.
  - The old key is kept until every host has passed the prune (slice 2b).
- **R9. The rotation ceremony is slice 2b, inside v0.4** (orchestrator ruling 19).
  - It is scheduled in BUILD-PLAN right after this slice and before slice 4, which needs a lease
    key enrolled.
  - v0.4 is not released without it.
  - 2b touches the approval record schema and the cards, but not the gate. So the gate rules all
    land here, and the fleet takes one gate update.
- **R10. The downgrade guard uses a capability marker, not a version compare.** This changes
  ruling 10's wording; the goal is the same.
  - The version marker is documented as UX-only.
  - A dev build reports `dev`, so a version compare would refuse every dev build or accept every
    one.
  - The capability marker says exactly "this binary reads a keyset `gate.pub`".
  - The binary is still human-approved by hash, so forging the marker needs an approved hostile
    binary, which already owns the host.
- **R11. `gate.Verify`, `VerifySigned` and `LoadPubKey` keep their v1 behaviour.** The frozen
  signer goldens and the `oldgate` fixture call them. `Verify` refuses `V != 0` explicitly. The
  binary moves to `VerifyKeyset` and `keyset.Load`.
- **R12. Status and capability come from the probes, not from `SSHGATE_VERSION`.** This changes
  ruling 16's "version probe"; the goal is the same, with no new probe.
  - `SSHGATE_KEYSET_STATUS` carries the key set and the ledger state.
  - `sig_v2` goes in `SSHGATE_JAIL`, which the MCP already probes and caches for routing. This is
    the netroute `net_grants` precedent.
  - The `SSHGATE_VERSION` reply format is parsed and pinned, and a version string cannot identify
    a v2-capable dev build.
- **R13. A key never changes role.** A2 says the read-credential key is never the write key, so a
  key may not move between `sign` and `lease`.
- **R14. Signed network reads stay v1 in this slice** (orchestrator ruling 14). They take the
  legacy socket `Sign`. That is no worse than today on old gates, and they are single-use on new
  ones. Moving them to v2 is part of F2.
- **R15. The ledger design** (B2's properties kept, its mechanism changed). B2 named "one
  `O_CREAT|O_EXCL` file per nonce". r3 replaces that mechanism with one preallocated slot file
  per location. The ruled properties all stay: atomic admission, a damaged ledger rejects old
  signatures, refusals heal within 330 s, and there is never a lockout.
  - **Measurements** on loop images filled to zero free bytes, as a non-root user:
    - creating an empty file plus a directory `fsync`: ext4 failed after 13 admissions, xfs on
      the first;
    - `mkdir` failed on both;
    - with a 256 KiB file written with real zeros before the disk filled, a 64-byte in-place
      `pwrite` plus `fsync` succeeded 4096 of 4096 times on ext4, on xfs, and on btrfs with
      `FS_NOCOW_FL` set while the file was empty;
    - on btrfs without NOCOW, the first write failed `ENOSPC`.

    So a per-signature file locks out on the common full disk, and so does a cleanup `rm` that
    is refused. A preallocated file does not.
  - **Real zeros, not `fallocate`.** Unwritten extents may need metadata space on their first
    write.
  - **Creation by temp file plus `link`.** A partial file is never visible, and an existing file
    is never replaced, so no admission can hold the lock of a file that has been swapped out.
    The post-lock inode check covers a swap by anyone else (T2b).
  - **A corrupt slot rebuilds the file with a floor.** It does not skip the slot or refuse
    service. A skip could hide an altered record; a refusal would lock the operator out. The
    floor covers every record the rebuild erases (§3.2 proof).
  - **What r3 drops:**
    - pruning and the prune cap: expired slots are reused;
    - `O_EXCL`: the scan under the lock is the uniqueness check;
    - the per-admission directory `fsync`: an in-place `fdatasync` replaces it;
    - the separate "unwritable directory" class: an unwritable H is detected on the record
      write.
  - **What r3 keeps:**
    - F, for a read-only, unlockable, damaged or uncreatable home;
    - the boot floor, for records lost in a kernel restart;
    - the damage floor, for a file of ours that is unusable and so cannot carry its own header
      floor. It is persisted once into the other file's header as `min(ctime, now)`. Computing
      it afresh on every admission would refuse forever after a backward clock step, since
      `min(ctime, now)` would track `now`.
  - **F lives in `/tmp`, not `/dev/shm` or `/run/user`.** On systemd hosts, logind removes a
    user's `/dev/shm` objects (`RemoveIPC`) and `/run/user/<uid>` when the user's last session
    ends, which happens after every gate invocation.
  - **The locks are on the ledger files, not the gate dir.** `doctor --pin` holds a non-blocking
    flock on the gate dir and would report busy.
  - **Capacity.** 4096 slots give 11.3 admissions per second sustained per host, far above an
    approval-tapped workload. The file is 256 KiB.
- **R16. A replay or floor refusal means "may have run", and is not retryable** (orchestrator
  ruling 17). A floor refusal can hide an earlier admission, just as a replay does.

## 10. Owner questions

None.

## 11. Follow-ups

- **Slice 2b (inside v0.4): the rotation ceremony.** Its plan is
  [`key-rotation-plan.md`](key-rotation-plan.md), which wins over this list where they differ.
  - A signer approval kind `keyset_update`, human-approved and never grant-signed.
  - Telegram and hosted cards.
  - The human-only CLI `sshgate keyset init|switch|prune`.
  - Per-host updates built from `SSHGATE_KEYSET_STATUS`, with the lost-answer rule.
  - The old key is kept until every host has passed the prune.
  - `--force-prune` lists the hosts that will need re-keying.
- **F1.** The signer inventory (slice 3) records each host's `keyset_seq`, kids, `sig_v2` and
  ledger state.
- **F2.** Once the inventory shows no pre-v0.4 gate:
  - switch admin verbs and signed network reads to v2;
  - retire v1 acceptance.
- **F3.** Closed: the read lease (slice 4, [`read-lease-spec.md`](read-lease-spec.md)) uses the `lease`
  context, with its keys in `lease.pub`. The `lease` role is not used.
- **F4.** If KMS custody lands: pre-hash the signing input to stay under the 4096-byte RAW cap
  (C5).

## 12. Builder notes

- **G2 — shared fixture metadata loader & v0.2.0 helpers:** Parameterized
  `loadLegacyGateMetadata` and `readVerifiedLegacyGateBytes` in
  `src/gate/cmd/sshgate-gate/legacy_gate_fixture_test.go` via shared
  `loadGateFixtureMetadata(t, dir)` and `readVerifiedGateFixtureBytes(t, dir)` helpers
  (adding 40-char lowercase hex validation on `origin_commit` and 64-char lowercase hex
  validation on `sha256`), leaving the two pinned legacy tests (`TestLegacyGateFixtureDigest`
  and `TestLegacyGateFixtureRejectsNetworkWire`) byte-unchanged. Placed
  `TestV020GateFixtureDigest` alongside `loadV020GateMetadata` and `readVerifiedV020GateBytes`
  (reusable by G8 and G11) in sibling `src/gate/cmd/sshgate-gate/v020_gate_fixture_test.go`.
- **G3 — `sigwire` API shapes and `DecodeSigned` context scope:**
  - Exported `Context` constants as `ContextExec`, `ContextAdmin`, `ContextXfer`, `ContextKeyset`,
    `ContextLease`, and `ContextManifest` (with `(Context).Valid()`), version constants
    `EnvelopeV1 = 0` / `EnvelopeV2 = 2`, and `ValidKeyID` / `ValidNonce` validators for G4/G5/G10.
  - `KeyID(pub ed25519.PublicKey) string` returns `""` if `len(pub) != ed25519.PublicKeySize`
    (fail-closed); `KeysetSigningBytes(payload []byte) []byte` is infallible over the `keyset`
    domain framing (`"sshgate-sig\x00keyset-v2\x00" ‖ u64be(len(payload)) ‖ payload`);
    `ContextFor("")` returns `("", false)`.
  - `DecodeSigned` and `SigningBytes` accept any `Ctx` in the 6-entry context table (refusing
    empty/unknown contexts as format errors) so G5's `gate.VerifyKeyset` can refuse `keyset`,
    `lease`, and `manifest` inside `SSHGATE_SIG` with `ErrContext` rather than `ErrBadFormat`.
  - `ValidNonce` requires exactly 22 bytes from `[A-Za-z0-9_-]` (always 16 bytes under
    `RawURLEncoding`) without enforcing zero unused trailing bits, because nonces are signed and
    ledgered as JSON strings rather than decoded to raw bytes (unlike `keyset` `pub` in §3.3).
- **G4 — `src/keyset` exported API shapes and validation boundary:**
  - Exported `Format` (`FormatAbsent`, `FormatLegacy`, `FormatKeyset`), `Role` (`RoleSign`,
    `RoleLease`), `Key{Kid, Role, Pub}` (constructor `NewKey(role, pub)`), and `Keyset{Seq, Keys}`
    (constructor `FromLegacyPubKey(pub)`). `Load(path)` returns `(nil, FormatAbsent, nil)` on
    `os.ErrNotExist`, checks regular-file + `0o022` permissions on stat and fstat (preventing
    FIFO hangs and TOCTOU), and delegates to `Parse(data) (*Keyset, Format, error)`.
  - `Canonical() ([]byte, error)` and `Digest(ks *Keyset) (string, error)` (plus method
    `(ks *Keyset) Digest() (string, error)`) validate `ks` and fail closed on nil/invalid sets;
    `Lookup(kid) (Key, bool)` and `SignKeys() []Key` return defensive copies of key entries.
  - `ParseUpdatePayload(raw []byte)` enforces strict JSON (no unknown, duplicate, or
    case-folded keys; no trailing data) and structural/range validity (`v == 1`, non-empty `host`,
    `prev_seq <= MaxSeq`, 64 lowercase hex `prev_digest`, `1 <= seq <= MaxSeq`, positive `ts`/`exp`,
    valid v2 `nonce`, valid `keys`), leaving state-relative checks (`prev_seq == cur.Seq`,
    `prev_digest == Digest(cur)`, `seq == prev_seq+1`, time window, fixed roles, signatures, and
    host binding) to `VerifyUpdate`. `VerifyUpdate` re-parses `u.RawPayload` and checks it matches
    `u.Payload`, verifies all signatures over `sigwire.KeysetSigningBytes(u.RawPayload)` against
    `cur ∪ new`, checks fixed roles, retained-`sign` authority, added-key possession, state/window
    bounds, and host binding last.
  - `BuildUpdatePayload(p)` defaults `V == 0` to `UpdatePayloadVersion` (`1`) and validates all
    fields (including `seq == prev_seq+1` and `exp - ts <= 300`); `EncodeUpdateLine(rawPayload,
    sigs)` validates both payload and signatures before emitting the `SSHGATE_KEYSET` line.
- **G5 — `VerifyKeyset` error sentinels, `Verified` shape, and v2 check order:**
  - `Verified` remains `{Cmd, Reveal, Net}` unchanged (keeping `TestVerifyReturnsNet` and
    `verify.go` untouched aside from the `V != 0` guard); G7 can decode the verified line's
    `sigwire.SigPayload` directly for `Ledger.Admit`.
  - All six new errors in `src/gate/errors.go` (`ErrUnknownKid`, `ErrContext`, `ErrReplay`,
    `ErrLedgerFloor`, `ErrLedgerFull`, `ErrLedgerUnavailable`) are exported sentinel `var`s
    (`ErrReplay` uses `sigwire.GateDenyReplay`, `ErrLedgerFloor` uses `sigwire.GateDenyFloor`,
    and `ErrLedgerFull`/`ErrLedgerUnavailable` use `"nonce ledger full"` / `"nonce ledger
    unavailable"`), so G6 can wrap `ErrLedgerFloor` with `(boot|ledger)` and timestamp detail
    while callers match with `errors.Is(err, gate.ErrLedgerFloor)`.
  - `VerifyKeyset` defensively refuses an in-memory `*keyset.Keyset` exceeding `keyset.MaxKeys`
    or carrying a mismatched `Kid`/`Pub` as `ErrBadFormat`, checks v2 in order
    `DecodeSigned` → `ks.Lookup(kid)` (`ErrUnknownKid`) → key role & allowed `SSHGATE_SIG`
    context (`ErrContext`) → `sigwire.ContextFor(cmd)` match (`ErrContext`) →
    `ed25519.Verify` over `sigwire.SigningBytes(payload)` (`ErrBadSig`) → time bounds →
    host-key binding last (`ErrHostMismatch`), and returns zero `Verified` on every failure.
- **G6 — ledger API, additions to §3.2, and readings of it:**
  - **API.** `NewLedger(gateDir)` returns a `Ledger` with exported `FallbackRoot` (fixed to
    `/tmp`), `Now` and `BootTime`, so G7's `fallbackRootFn` and clock seams in package `main` set
    fields instead of package variables. `Admit(payload)` and `EnsureHome()` (early creation) are
    the only methods. A floor refusal's `Error()` is already the stderr text after `gate: `.
    `ErrLedgerUnavailable` carries its cause, so G7 prints the sentinel, not the error.
  - **For G8:** no status function exists yet. The probe must not use `load`, which rebuilds; and
    the library folds "unlockable" into its read-only state, so the probe needs its own check.
  - **Added: a second look at an absent F.** The §3.2 row "home vs unlockable fallback" says both
    reach F's lock. That is false while F does not exist: the home process ignores the absent F,
    the unlockable one creates it, and both admit. `TestLedgerInterleavings` finds this at once.
    So a home admission that found F absent checks F again after its record is durable.
  - **Added: the creator holds the new file's lock from `link` to `unlink`,** and the mode, link
    count and size are judged after the lock. Otherwise an opener sees `nlink == 2` for a moment,
    calls H damaged and refuses for up to 330 s. So whoever gets the lock and still sees two links
    knows the creator is dead, and removes the temp name with the same inode at once.
  - **Added: a refused rebuild does not raise its own floor.** A full copy-on-write filesystem can
    move the ctime before it refuses the write, so every attempt would be new damage and nothing
    would heal. The floor is the ctime before the attempt; the stamp is the ctime after it.
  - **Any rebuild error means damaged,** `EIO` included. The ctime floor covers the records, and a
    permanent media error would otherwise exit 70 for ever.
  - **A failed or short read means damaged too,** for the same reason, and the file is not rebuilt.
    Only `ENOMEM` and `EINTR` stay transient: they say nothing about the file. When H was read
    without its lock, the floor is its ctime after the read, not at the open.
  - **An F that can be neither opened nor examined** (§3.2 does not name it) is not ours when the
    error is `EACCES`, `EPERM` or `ENOTDIR`, or when F is a mount point. Another user's FUSE mount
    gives `EACCES`, and `EIO` once that user breaks the mount's root inode; `statfs` still tells
    it from our own F with a media error, which refuses. If root closes `/tmp` within 360 s of a
    fallback admission, that is F removed (T2c).
  - **Ruled after the G6 review: an F of ours that is not 0600 is ignored in home mode.** Before,
    it was damaged. Another local user who can write to a directory holding a file of ours could
    move that file to F's path and hold its lock, or keep changing its ctime, and so refuse every
    signed command while H was healthy. They cannot open a 0600 file. The cost: if root or the
    account itself changes our F's mode within 360 s of a fallback admission, that is F removed
    (T2c).
  - **Ruled after the G6 review: a floor ahead of `now` in a file that cannot be written moves to
    the other file once.** Using `now` for each admission, as §3.2 said, refused for as long as
    the clock step.
  - **A ctime with a fraction rounds up** to the next second (still capped at `now`). The kernel's
    file clock can lag the clock that dated the records by a tick.
  - **`EBADF` from `flock` on a read-only descriptor counts as `ENOLCK`:** NFS returns it for an
    exclusive lock on a file opened read-only.
  - **An F that is read-only or unlockable** is still scanned in home mode; it only cannot be the
    fallback.
  - **The magic** is 23 bytes with its NUL; the 24-byte field is padded with a second NUL.
  - **The FIFO case** makes the `O_RDWR` open fail `EACCES`: on Linux only the `O_RDONLY` reopen of
    a FIFO blocks.
  - **The floor property** is tested from `F₀ + 330`, as the §3.2 proof says; §7's `F₀ + 300` is a
    slip (`ts = F₀ + 1` is still admissible then, and under the floor).
- **G7 — wiring choices and test seams:**
  - **Seams.** `fallbackRootFn` and `ledgerBootTimeFn` are nil in production, which keeps
    `NewLedger`'s own values. `createHomeLedger` is `(*gate.Ledger).EnsureHome`; tests replace it
    for the `ENOSPC` case and for the run without creation. There is no seam for `Now`: no test
    needs one.
  - **Tests cannot reach the real fallback.** `ledger_run_test.go` sets `fallbackRootFn` in an
    `init` to a path that cannot exist. That also covers the tests that call `run()` without
    `runWith`, and the re-exec'd test gates. A test that needs a working fallback names its own.
  - **`freshPayload` has no `t`,** so its nonce is a process-wide counter without the test name.
  - **Added: no early creation in another user's gate dir.** `sudo gate doctor` exits 0 and would
    leave a root-owned `nonces.ledger` that the gate's own user can neither open nor replace: H
    would be "not ours" for good, and every signed command would depend on F. So early creation is
    skipped unless the gate dir belongs to the running uid. `Admit` still creates H on first use.
  - **The revoke replay row uses a revoke that fails.** One that succeeds removes `gate.pub` and H
    with the gate dir, so its replay meets a Tier-1 gate (exit 77) and never reaches the ledger.
  - **An `ErrExpired` from `Admit` (§3.2 step 8)** exits 65 with `gate: signature expired`, like an
    expiry found by the verifier. The record stays.
  - **Audit rows hold the outer line as the log redacts it,** as they already do for a signature
    that does not verify.
- **G8 — the probe, the update verb and the guard:**
  - **`(*gate.Ledger).Status()`** returns the `ledger` part of the probe. It shares the opening step
    with an admission (`openUnlocked`, split out of `openAndLock` unchanged) and none of the repairs.
    It only asks whether a file can be locked and holds no lock while it reads, so a stream of probes
    cannot keep an admission out. A damaged or corrupt finding must last through three more looks, 5 ms
    apart, because an unlocked read can meet a write in progress.
  - **What the probe says is what the next admission would find:**
    - `corrupt` is a home ledger that an admission would rebuild, and its floor is `now`. One that is
      also read-only or unlockable is `damaged`, as in §3.2.
    - A file that cannot be examined (`EIO` at the open, say) is `damaged`. The probe does not fail for
      it: a caller must still learn `seq` and `digest`.
    - `fallback` has no word for corrupt, read-only or unlockable, so these are `damaged` too. Their
      floor and live records still count.
    - `floor` is null once every floor is 330 s old.
  - **The probe creates no ledger, but the `run()` around it does:** like every exit 0, it creates an
    absent H afterwards (§3.2, early creation). The line printed is the state before that.
  - **The error line has one fixed text,** `gate.pub cannot be loaded`, and nothing goes to stderr,
    because the cause names host paths.
  - **The Tier-1 check runs twice in the update verb,** before the lock too, so that an unsigned line
    creates no `gate.pub.lock` on a read-only host.
  - **`lockFile` waits without a limit.** The holder does only a few file operations, and the verb has
    the default SIGTERM disposition, like the other admin verbs. A home whose locks do not work (NFS
    without a lock manager) refuses key set updates with exit 70.
  - **A failed write is audited as signed with exit 70,** like a failed `SSHGATE_UPDATE`. Every other
    refusal is audited as denied, with the outer line.
  - **The marker scan looks for the whole marker,** `SSHGATE_GATE_CAPS{keyset1}`, anywhere in the
    bytes. That is `gatever`'s rule set without a separate prefix: the only copy in the binary is the
    marker itself. So a later gate must keep these exact bytes and give a new capability its own
    marker.
  - **The guard reads `gate.pub` again once the binary has arrived,** since a rotation can land during
    the upload. If it cannot be read, the update exits 70.
  - **Residual, not closed here:** an approved pre-v0.4 binary and an approved first key set update
    that run within the same few milliseconds can both pass (the guard saw a legacy key, the update
    started on the old gate). The host is then in the state of T5. Slice 2b must not send both to one
    host at once.
  - **Tests.** The read-only and unlockable rows run the gate in its own process under a seccomp filter
    that answers `EROFS` or `ENOLCK`, so they need no root.
- **G9 — where the envelope is chosen, and what the signer does not check:**
  - **One function sets `v`, `ctx` and `kid`:** `(*Daemon).signEnvelopeLocked`, called with custody held
    and the resolved signer, for local and hosted alike. The v1 envelopes of the local paths still go
    through `signBytes`, as before.
  - **The lock scope of each path is unchanged.** A hosted approval is signed under one hold of the
    lock. A local approval takes it per signature, so a `RotateTo` between two steps gives them
    different kids; each kid still names the key that signed.
  - **`HostedCore` does not grow.** `ApprovalV2Minter` asks the core for `SignApprovedV` only for a
    pickup record. A core without it fails closed with `lifecycle_unavailable`, and is never asked to
    sign that record as v1. A legacy record still calls `SignApproved`.
  - **A signer whose `Public()` is not an Ed25519 key** cannot mint v2 (`ErrInvalidSignerPublicKey`,
    nothing signed). It still mints v1, which never needed the public key.
  - **`KeysetSig` is an alias of `keyset.UpdateSig`,** so the result goes straight into
    `keyset.EncodeUpdateLine`. The authority comes first, then the added keys in order.
  - **`SignKeysetUpdate` does not know the host's current set,** so it signs any well-formed payload:
    also one that drops the authority's own key, or whose `seq` or time window the gate will refuse. The
    gate checks these (`VerifyUpdate`). Nothing calls it yet. The approval that must stand in front of
    it is slice 2b's.
  - **The hosted matrix** has no v2 reveal or transfer row, because the hosted signer mints neither. The
    test pins that a pickup reveal and a pickup transfer are refused unsigned.
- **G10 — resend audit, and where the client texts live:**
  - **Audit: no client path sends one envelope twice.** Each path was read from the Claim to the SSH
    call.
    - *SSH transport:* `ssh.Client.RunPhasedTo` and `Run` dial once and start one command. Neither
      retries.
    - *Sync:* the Claim loop asks again only until it gets an answer, before any dispatch. Then the
      call runs once: `jobplan.Runner` refuses an ordinal it already attempted, `TransferRunner` a
      second `Run`, and both close at an abort. After a dispatch only the report is resent.
    - *Executor:* the step marker is committed before the command starts. After a restart, `JobNext`
      records a marked step without a result as indeterminate and never dispatches it, so a repeated
      Claim (which returns the same envelopes) reaches only unmarked steps. Transfers use the same
      marker, for both legs.
    - *Async submit:* the retry after a lost response resends the submission, never an envelope.
    - *Network reads:* `execNetwork` sends once.
  - **`denialForGateExit(exit)` and `gateDenyNote(exit)` keep their one argument** (§3.5 gives them the
    stderr), because existing tests call them that way. One function, `jobplan.SignatureReuseNote(exit,
    stderr)`, recognises the refusal, and every caller asks it first.
  - **A reuse stores no exit code in the durable result.** The step is indeterminate, and the executor's
    store refuses an indeterminate result that has one (Q3-O14). The sync tools show 65 themselves.
  - **A reused SEND leg is indeterminate too,** although this call never sent RECV: whoever used the leg
    first may have finished the transfer.
  - **The runner looks for the line in the whole stderr stream,** not in the capped body, so a small
    output cap cannot turn a reuse back into a retryable `bad_signature`.
  - **What counts as an answered probe:** exit 77, or exit 0 with one line of JSON. Anything
    else (SSH error, another exit, other text) means the probe could not run. That failure is not
    cached, so a later network read asks again. The check waits at most 30 s.
  - **The gate is asked before every Submit; no cached answer counts** (final review; replaces §3.5's
    one re-probe of a cached false). A remembered true let a gate that was replaced by an older one
    cost a tap for each write, answered as a retryable `bad_signature`. `request_grant` asks too:
    every write under a grant needs v2.
  - **Two more places use the new denial:** signed network reads, whose replay the ledger refuses too,
    and `await_approvals`, which recognises the durable annotations.
  - **The kid's form is checked by `DecodeSigned`,** which every client calls first, so no client repeats
    it. A dropped version check alone is caught only in the transfer client, by its field name:
    `DecodeSigned` pairs v1 with an empty context, so the context check covers the version.
  - **Tests outside B3 and B5 that had to change:** `TestHostedProxyOlderServerThroughMCPTools` listed
    every unsigned SSH call before Submit, and now lists the `SSHGATE_JAIL` probes too; `batchSSH`
    answers that probe as a v0.4 gate and keeps it out of its call list; the gate in
    `TestReadEnforcementUnknownSDK` reports `sig_v2`; `TestAnnotationsValidate`, which is exhaustive,
    has four more rows. None is on §6's frozen list, and no existing expectation was loosened.
- **G11 — which parts are real, and what a real gate needs:**
  - **The gate is always a real binary; the signer and the clients run in the test process.** The
    generation rows mint through the signer's own `ApprovalFreezer` and `ApprovalMinter` from
    `jobplan` drafts. A v0.3-style draft is the same draft without `mint_at_pickup`. The replay rows
    add the real approval lifecycle, socket and MCP tools (the slice-1 pickup rig).
  - **"This tree" follows `GATE_TEST_MODE`** in both files, as G13's check needs, and not
    `SSHGATE_GATE_BIN`: a leftover variable in a developer's shell must not choose the tested gate.
  - **Host keys come from `/etc/ssh`,** because a real gate has no seam for them. Without any, the
    rows that need a signature skip, as `TestAdminVerbsDieOfSIGTERM` does.
  - **`/tmp/.sshgate-ledger-<uid>` stays unused.** Each gate has a usable home ledger in a directory of
    its own and a temporary `HOME`; each test fails if it leaves that file where there was none.
  - **Both old gates answer `SSHGATE_JAIL` with JSON,** so no fixture covers the exit 77 of a gate
    without the verb. G10's fakes do.
  - **Added to the rows:** the update that v0.2.0 and v0.1.6 refuse on the hash installs when the same
    envelope comes with the approved bytes, and the updated gate then runs a v2 envelope.
  - **The replay runs twice:** in a second gate process while the approved write still runs, and again
    after it. For the MCP's answer, the captured line is used between Claim and dispatch, so the tools
    meet the real gate's refusal.
- **G12 — docs, upgrade notes and mutation set:**
  - **Files beyond §7's list:** `commands/run.md` and `commands/run_batch.md` told the agent to retry
    every exit 65 once and named one cause for exit 70. A reused signature must not be retried, so
    both now say so.
  - **The upgrade guide says v0.4 is not released,** at the top and in its v0.4 section, because this
    tree's `make install-local` stages the v0.2.0 gate next to a v0.4 MCP. Before `update_gate` it has
    the operator look for the `SSHGATE_GATE_CAPS{keyset1}` marker in the staged file and compare its
    hash. The 0.1.x section checks out `v0.2.0` instead of pulling `main`.
  - **T5's extra case is documented, not closed:** the downgrade guard reads `gate.pub` without its
    lock, so an old gate and a first key set must never be sent to one host together.
  - **Test edits for the mutation set:** effect markers in existing failure messages, with no
    assertion changed. `ledger-open-blocks-on-fifo` became `ledger-admission-blocked`, since dropping
    the fallback mode rule fails the same way.
  - **Added a directed test for the second look at an absent F.** The mutant survived: the 60 seeds of
    `TestLedgerInterleavings/home_vs_unlockable_home` no longer reach that order (the first of 3000
    seeds to do so is 306). `TestLedgerUnlockableHome/fallback_created_while_home_is_written` forces it.
  - **Not in the set:** the marker's absence from a built gate, because the runner's overlay does not
    reach a test's own `go build`; and a dropped version check alone in the executor and sync clients,
    which changes nothing (see G10).
- **Final review — rulings on the ledger, and notes for slice 2b:**
  - **F is classified before it is opened.** Another user could make our open of that user's own file
    fail (`EAGAIN` on a leased file, `ETXTBSY` on a running program) and so refuse every signed
    command while H was healthy. A FUSE mount with `allow_other` could also pass for our F, or never
    answer. So F's root is opened with `O_PATH|O_DIRECTORY`, F under it by `openat2` with
    `O_PATH|O_NOFOLLOW` and `RESOLVE_NO_XDEV`, and that descriptor is examined with `fstat`. `EXDEV`,
    `EACCES`, `EPERM` and `ENOTDIR` mean not ours; so does a file that is not regular, not of this uid
    or not 0600. Only what passes is opened, as before. This replaces G6's `statfs` rule for an F that
    can be neither opened nor examined.
  - **The file that is opened must be the one that was examined.** Otherwise the open starts again, at
    most 3 times, like a file replaced while it was being locked.
  - **Without `openat2`** (`ENOSYS`, or `EPERM` or `EACCES` from a container profile) F is opened with
    `openat` and `O_PATH|O_NOFOLLOW`, which asks a mounted filesystem nothing. Then the `mnt_id` of
    F's and of its directory's descriptor are read from `/proc/self/fdinfo`, and only if they are equal
    is F examined. A real `EACCES` comes back from `openat` and still means not ours.
    - Both descriptors stay open during both reads, so neither the descriptor numbers nor the mount
      ids can be reused in between. The ids are compared as numbers from complete lines.
    - This replaces a search of `/proc/self/mountinfo`, which was wrong in both directions. It missed
      a mount that was renamed away in time, and the blocked gate then kept H's lock. It also found a
      mount hidden under a private `/tmp`, so our own F was ignored and a used signature ran again.
  - **If a `mnt_id` cannot be read,** an absent F stays absent and H works as usual. Any file at the
    path refuses the command with exit 70: it may be our F with the message in it, so ignoring it could
    admit twice, and it may be a mount, so examining it could hang. This lasts until the file is
    removed. A host without `/proc` loses nothing by it: there the gate cannot find its own directory
    either. Linux before 3.15 does lose by it: `fdinfo` has no `mnt_id` there, so any local user can
    refuse signed commands with a file at the path (T2f).
  - **The gate creates no F that it could not examine.** Before the temp file gets F's name, it is
    examined in the same way. Otherwise one `ENOSPC` on H would leave an F that refuses every later
    command. The command that needed F exits 70, and H works again as soon as it can be written.
  - **Temp names are examined in the same way,** and so is the path before a creation: a mount that
    never answers can sit there too. The names are only listed, never looked up one by one by the
    directory reader, which does that on filesystems without file types.
  - **In the gate directory an unknown `mnt_id` does not refuse.** Only the account can mount anything
    there, so a missing `fdinfo` stops neither the creation of H nor the recovery from a killed
    creator. A mount that is known to be there counts as an existing file.
  - **The second look at F also happens when F was not ours at the first look.** Then too there was no
    shared lock: the other user can remove the file, and an admission that cannot lock H creates F.
  - **Named in T2, not changed in code:** floors without a clock allowance (a), a lasting `EIO` on H
    (e), a private file of the account moved to F's path (f), and one envelope on several accounts of
    a host (i).
  - **`gnk-ledger-blocking-open` is now caught by `TestLedgerStatusIsNotBlockedByAFIFO`,** at H's path:
    a FIFO at F's path is no longer opened at all.
  - **For slice 2b:**
    - refuse low-order public keys in key sets: for such a key a signature that nobody made can verify,
      so its possession proof means nothing;
    - show the full key or the key set digest on the approval card, not only the 64-bit kid, for which
      one party can make two keys that share it;
    - bind the account in envelope v2.
