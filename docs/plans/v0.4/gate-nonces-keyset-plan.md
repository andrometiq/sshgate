# SSHGate v0.4, slice 2: gate nonce ledger, versioned key set, signing contexts

**Status:** plan r1 (2026-12-22), before any code.

**Base:** branch `feat/v0.4-gate-nonces`, stacked on slice 1 (`feat/v0.4-signer-live-control`
at `b5ae9ca`).

**Builder:** this is for an agent that has not seen the design discussion. This file and the
files it cites are the whole brief.
- Before anything else, read `AGENTS.md`, `docs/BUILD-PLAN.md` "Rules for every step", and
  `docs/TESTING.md` §3.2, §4 and §13.
- Read `docs/plans/v0.4/signer-live-control-plan.md` §3.1 and §12 (slice 1: `MintAtPickup`,
  `MintSpec` and the minters). This slice builds on them.

## Owner questions

None open. Every design call below is ruled in §9 with its basis. One release-sequencing rule
the owner should know (one line, not a question): **slice 1 must not be tagged without this
slice** (G1, §9 R3). It is reversible and follows slice 1's signer-first precedent.

---

## 1. Goal

Three gate-side protections, shipped in one gate release so the fleet takes a single gate
update:

1. **Single-use signatures (B2).** Every signature the gate admits is recorded atomically. A
   second presentation of the same signed message is refused. A damaged ledger fails closed,
   only for signatures that could predate the damage, and heals itself in at most 330 s.
2. **Versioned key set (C1/C2).** `gate.pub` can hold a versioned key set: up to 4 keys, each
   with a derived `kid` and a `role`, plus a monotonic `seq`. The legacy single-key `gate.pub`
   still loads. The set changes only through a keyset update signed by a current key and by
   every key it adds. A lower or equal `seq` is refused.
3. **Domain-separated signing contexts.** A new envelope version (v2) signs over
   `domain(context) ‖ payload`. A signature made for one purpose (exec, admin, xfer, keyset,
   and the reserved lease and manifest) cannot verify as another.

Mismatched signer and gate generations fail closed (§3.4).

Out of scope:
- the operator ceremony for rotation (signer approval kind, Telegram card, `sshgate` CLI verbs,
  per-host update history). This slice ships the gate verb and the signerkit primitives; the
  ceremony is follow-up F1. Basis in §9 R9;
- read-lease verification (slice 4). This slice only reserves the `lease` role and context;
- the signer server inventory and per-client credentials (slice 3);
- any change to the 13-tool agent surface or to MCP denial texts.

## 2. Current behaviour (with citations)

- **Payload.** `sigwire.SigPayload{cmd, ts, exp, nonce, host, reveal, net}`
  (`src/sigwire/payload.go:30-80`). `DecodeSigned` decodes with `DisallowUnknownFields`
  (`:144-146`), so an older gate refuses a payload with an unknown field (exit 65). That is how
  `net` was introduced (`OldStrictDecodeNet`, `src/sigwire/net.go:42`).
- **Signed bytes are the raw JSON** of the payload: signer `signAt`
  (`pkg/signerkit/daemon.go:1500-1540`), `signTransferLegsAt` (`:1276-1310`), hosted
  `signApproved` (`pkg/signerkit/hosted_sign.go:62-110`); the gate re-marshals and verifies
  (`src/gate/verify.go:70-79`). There is no domain tag. Policy manifests already use their own
  tags (`src/policy/sign.go:15-20`, `signingBytes` `:172`), which start with `sshgate-policy\0`
  and never with `{`.
- **Nonce.** Signers set 16 random bytes, URL-safe base64 (`newNonce`, `daemon.go:1611`). The
  gate never reads it. **There is no ledger:** `TestRunReplayWithinWindow`
  (`src/gate/cmd/sshgate-gate/run_test.go:680`) pins that the same envelope runs twice;
  `docs/TESTING.md` §4.4 and `docs/THREAT-MODEL.md:27-33` document the residual.
- **Admission** (`gate.Verify`, `verify.go:59-130`): signature, then `ts − 30 s ≤ now < exp`,
  `exp − ts ≤ 300 s`, then host binding. The binary calls it once (`main.go:273`), then
  dispatches admin verbs `SSHGATE_REVOKE` / `SSHGATE_UPDATE ` and `SSHGATE_XFER_*`
  (`main.go:300-335`) before classify.
- **Key.** `gate.LoadPubKey` (`src/gate/keystore.go:30`) reads one Ed25519 key, raw 32 bytes or
  PEM, refuses group/world-writable files; absent file = Tier-1. Loaded before every non-probe
  route (`main.go:205-215`), so a corrupt `gate.pub` is exit 70 even for reads. `gateTier`
  (`update.go:258-266`) also uses it.
- **Frozen consumers of `gate.Verify`/`VerifySigned`:** `TestEnvelopeGolden_*`
  (`pkg/signerkit/envelope_golden_test.go`, FROZEN-LOCAL) call `gate.VerifySigned(line, pub,
  now, fps)`. The `oldgate` fixture (`src/mcp/tools/testdata/oldgate/main.go:53`) calls
  `gate.LoadPubKey`.
- **Client shape checks** (no crypto): MCP sync `src/mcp/tools/sync.go:707-713`, executor
  `src/executor/execute_linux.go:464-470`, transfer `src/mcp/jobplan/transfer.go:99-120`.
  `approvalwire.validSignatureEnvelope` (`src/approvalwire/wire.go:453`) checks only prefix,
  86-char signature and base64url payload.
- **Signer custody.** `crypto.Signer` seam, `RotateTo`, `Lock` (`pkg/signerkit/custody.go`).
  The signer can already switch identity at run time; the gate cannot trust two keys.
- **Old gates on record:** `dist/gate` is the v0.2.0 build (`fe8272cd…`, `f09a7ec`);
  `tests/testdata/gate-legacy/` holds v0.1.6. Release bytes are written only by
  `make release-gate` (`Makefile:111`).
- **Gate closure** (`Makefile:466-471`) forbids approval, signerkit, executor and MCP packages.

## 3. Design

### 3.1 Envelope v2 and signing contexts

**Wire.** Same prefix `SSHGATE_SIG:<sig>:<payload>`. `SigPayload` gains three fields, appended
after `Net`, all `omitempty`, so every legacy encoding and golden stays byte-identical:

```go
V   int    `json:"v,omitempty"`   // 0 = legacy (v1); 2 = this slice
Ctx string `json:"ctx,omitempty"` // v2 only
Kid string `json:"kid,omitempty"` // v2 only
```

- **v1 (legacy):** `V == 0`, `Ctx == ""`, `Kid == ""`. Signed bytes = `json.Marshal(payload)`.
- **v2:** `V == 2`, `Ctx` in the context table, `Kid` = 16 lowercase hex, `Nonce` exactly 22
  URL-safe base64 characters (16 bytes). Signed bytes =
  `"sshgate-sig\x00" ‖ ctx ‖ "-v2\x00" ‖ u64be(len(p)) ‖ p` with `p = json.Marshal(payload)`
  (the payload includes `v`, `ctx` and `kid`). A v2 message starts with `s`, a v1 message with
  `{`, a policy message with `sshgate-policy\x00`: the three are disjoint.
- Any other combination (`V` not 0 or 2, a v1 payload with `ctx`/`kid`) is `ErrBadFormat`.
- One function owns the bytes: `sigwire.SigningBytes(p SigPayload) ([]byte, error)`. The
  signer, the gate and the keyset code call only it.

**Context table** (`sigwire.Context`):

| Context | Carried in | Inner command | Key role |
|---|---|---|---|
| `exec` | v2 SSHGATE_SIG | anything not starting `SSHGATE_` | `sign` |
| `admin` | v2 SSHGATE_SIG | exactly `SSHGATE_REVOKE`, or `SSHGATE_UPDATE ` prefix | `sign` |
| `xfer` | v2 SSHGATE_SIG | `xferwire.VerbPrefix` (`SSHGATE_XFER_`) | `sign` |
| `keyset` | `SSHGATE_KEYSET` verb only (§3.3) | n/a | `sign` (authority), any (possession) |
| `lease` | reserved, refused by this gate | n/a | `lease` |
| `manifest` | reserved, refused by this gate | n/a | `sign` |

- `sigwire.ContextFor(cmd) Context` derives `exec`/`admin`/`xfer` from the inner command (the
  `SSHGATE_XFER_` literal is duplicated in `sigwire` with a test that pins it equal to
  `xferwire.VerbPrefix`; `xferwire` imports `xfer`, so `sigwire` must not import it). Any other
  `SSHGATE_` prefix in a v2 envelope is refused.
- The gate requires `payload.Ctx == ContextFor(payload.Cmd)` and verifies under that context. A
  `keyset`, `lease` or `manifest` context inside an SSHGATE_SIG envelope is refused.

**Key id.** `sigwire.KeyID(pub) = hex(sha256("sshgate-sig\x00kid-v1\x00" ‖ pub))[:16]`. Derived,
never chosen: the gate recomputes it from the key it holds.

**Which signer emits what** (`sigwire.ExpectedEnvelope(cmd string, pickup bool) (v int, ctx
Context)`, shared by the signer and both clients):
- a pickup record (`plan.MintAtPickup`, slice 1) gets **v2** for `exec` and `xfer` steps;
- **admin verbs (`SSHGATE_UPDATE`, `SSHGATE_REVOKE`) stay v1 on every path**, so any gate
  generation can be updated or revoked in band (§9 R4). The `admin` context exists in the gate
  now so a later signer can switch without another gate release (F3);
- a legacy (non-pickup) record, and the legacy v1 socket `sign`/`transfer` requests, stay v1
  byte-identical (socket and envelope goldens untouched).

### 3.2 Nonce ledger (B2)

**Where:** `~/.sshgate-gate/nonces/` (resolved through `gateDirFn`), mode 0700, owned by the
gate user. `doRevoke` already removes the whole gate dir (`src/gate/revoke.go:97`).

**Key:** one empty file per admitted signature, named
`hex(sha256("sshgate-ledger-v1\x00" ‖ SigningBytes(payload)))`. Keyed on the full signed
message, not the bare nonce, so two legitimate messages never collide and every distinct
signature is single-use (§9 R6). Applies to v1 and v2 envelopes and to keyset updates. Not to
unsigned reads, `SSHGATE_READ1` envelopes or (later) read leases, which are reusable by design.

**Admit** (`gate.Ledger.Admit(key string, ts int64, now time.Time) error`), called after full
verification (signature, time, context, host) and **before** any dispatch, including admin
verbs, xfer and keyset:
1. `Lstat` the dir. ENOENT → `Mkdir(0700)` (EEXIST is fine): a fresh ledger with no floor.
2. Check: a real directory, not a symlink, owned by `geteuid`, no group/world write.
3. If `.floor` exists, read it (decimal unix seconds); if `ts ≤ floor` → `ErrLedgerReset`.
4. `open(name, O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW, 0600)`, close, `fsync` the dir.
   EEXIST → `ErrReplay`.
5. Any failure in 2–4 other than EEXIST/`ErrLedgerReset` = **damaged** → recover once:
   - build `nonces.new.<rand>/` with `.floor = now` (write, fsync), then
   - rename `nonces` → `nonces.damaged.<unix>.<rand>` (ENOENT means another process won;
     re-read state), then rename `nonces.new.<rand>` → `nonces` (EEXIST/ENOTEMPTY: another
     process won; remove ours, use theirs);
   - re-run steps 3–4 once. A second failure → `ErrLedgerUnavailable`.
   - keep the two newest `nonces.damaged.*`, remove older ones.
6. After a successful admit, prune best effort (errors logged, never returned): remove entries
   whose mtime ≤ `now − 360 s` (at most 1024 removals per call), and `.floor` once
   `now ≥ floor + 330`. Entries with a future mtime stay.

**Why these numbers.** An entry is created at admission time A, and `ts ≤ A + 30`,
`exp ≤ ts + 300`, so `exp ≤ A + 330`; pruning at `A + 360` is past expiry plus the 30 s skew,
with no need to store `exp`. After a reset at F, any signature with `ts ≤ F` is refused; once
`now ≥ F + 300` every admissible signature has `ts > now − 300 ≥ F`, so the floor refuses
nothing: it heals in ≤ 330 s and never locks out.

**Exit codes.** `ErrReplay` and `ErrLedgerReset` → 65 (nothing ran; stderr
`gate: signature already used` / `gate: nonce ledger was reset at <utc>; signatures issued at or
before it are refused`). `ErrLedgerUnavailable` → 70. All are audited `denied` with the outer
line, like today's verify failures. MCP denial texts do not change (frozen); the stderr line
passes through.

### 3.3 Versioned key set (C1/C2)

**File format.** `gate.pub` is one of:
- legacy raw 32 bytes, or legacy PEM (unchanged; read as `seq 0`, one `sign` key);
- a keyset document, strict JSON (`DisallowUnknownFields`, ≤ 4096 bytes):

```json
{"format":"sshgate-keyset-v1","seq":3,"keys":[{"kid":"0123456789abcdef","role":"sign","pub":"<std base64, 32 bytes>"}]}
```

Detection order in the new `keyset.Load(path)` (`src/keyset`): mode check as today → PEM →
exactly 32 bytes → keyset JSON → else error (exit 70). Absent file stays Tier-1.

**Validity rules** (a violation is exit 70 on load, exit 65 in an update):
- 1 to 4 keys; at least one `sign` key; roles `sign` and `lease` only (an unknown role makes the
  whole set invalid); each `kid` equals `sigwire.KeyID(pub)`; no duplicate pub or kid;
  `1 ≤ seq ≤ 2^53`;
- `lease` keys verify nothing in this slice. A set carrying one loads and works, so a later
  slice can install its lease key before gates verify leases.

**Digest.** `keyset.Digest(ks) = hex(sha256("sshgate-keyset\x00digest-v1\x00" ‖ canonical(ks)))`,
canonical = `json.Marshal` of the document with keys in file order. A legacy key's canonical
form is `{"format":"sshgate-keyset-v1","seq":0,"keys":[{kid,"sign",pub}]}`.

**Verification against a set** (`gate.VerifyKeyset(line, ks, now, selfFPs) (Verified, error)`):
- v2: look up `kid` (unknown → `ErrUnknownKid`), require the key's role to allow the context
  (`ErrContext`), verify `SigningBytes`, then the existing time and host checks.
- v1: try each `sign` key (≤ 4) over the raw JSON. `lease` keys are never tried.
- `gate.Verify` and `gate.VerifySigned` keep their signatures and v1-only behaviour, so the
  frozen `TestEnvelopeGolden_*` callers compile and pass unchanged. A v2 line given to them is
  `ErrBadSig`.

**Keyset update verb.** One line, dispatched in `main.go` after the key set loads and before
the signed/unsigned split:

```
SSHGATE_KEYSET <b64url(update payload)> <kid>:<b64url(sig)>[ <kid>:<b64url(sig)>]...
```

Update payload (strict JSON):

```json
{"v":1,"host":"SHA256:…","prev_seq":2,"prev_digest":"<64 hex>","seq":3,"ts":…,"exp":…,
 "nonce":"<22 chars>","keys":[…new set, same shape as the file…]}
```

Each signature is over `SigningBytes`-style bytes with context `keyset`
(`"sshgate-sig\x00keyset-v2\x00" ‖ u64be(len) ‖ payload`). The gate, holding a flock on
`gate.pub.lock` for the whole read-verify-write:
1. Tier-1 (no `gate.pub`) → exit 77. The verb never creates a first key (no in-place tier flip,
   ROADMAP #17).
2. Parse strictly; ≤ 8192 bytes; ≤ 8 signatures; no duplicate kid.
3. `host` ∈ self fingerprints; `prev_seq == current.seq`; `prev_digest == Digest(current)`;
   `seq == prev_seq + 1` (so a lower, equal or skipped seq is refused); the new set valid; the
   same time window as a signature (`ts − 30 ≤ now < exp`, `exp − ts ≤ 300`).
4. A key present in both sets keeps its role (a role change is refused).
5. Every signature must verify against a key in `current ∪ new`, and:
   - **authority:** at least one valid signature from a `sign` key present in both sets;
   - **possession:** a valid signature from every key in the new set that is not in the current
     set.

   So a rotation `{old} → {old,new}` needs old and new, and a prune `{old,new} → {new}` needs
   new. A key cannot authorize a set it is not in.
6. Ledger admit (§3.2) on the payload bytes.
7. Write `gate.pub` atomically (temp in the gate dir, mode 0644, fsync, rename, fsync dir; reuse
   `atomicWriteFile`, `src/gate/revoke.go:195`), audit
   `SSHGATE_KEYSET seq=<n> kids=<kid:role,…>` as a signed write, print
   `SSHGATE_KEYSET_OK seq=<n>`, exit 0.

Refusals are exit 65 (nothing written); I/O failure is exit 70 (old file intact).

**Status probe.** `SSHGATE_KEYSET_STATUS` (unsigned, not audited, recognised like
`SSHGATE_JAIL` before the main key load) prints one JSON line:
`{"format":"absent|legacy|keyset","seq":N,"digest":"…","keys":[{"kid","role"}],"ledger":"absent|ok|floor|damaged"}`.
On a load error it prints `{"error":"…"}` and exits 70. The `SSHGATE_VERSION` reply does not
change (its parsers are pinned).

### 3.4 Generations and mismatches

| Signer | Client | Gate | Result |
|---|---|---|---|
| v0.4 | v0.4 (pickup) | v0.4 | v2 exec/xfer, v1 admin; all single-use |
| v0.4 | v0.4 | v0.2.0 / v0.1.6 | exec, reveal, net and xfer **exit 65** (`unknown field "v"`), nothing runs; `update_gate` and `revoke_server` still work (v1), so the gate can be updated in band |
| v0.4 | v0.3 (legacy drafts) | any | v1 envelopes, byte-identical; single-use on a v0.4 gate |
| v0.3 or slice-1-only | v0.4 | any | Submit refused (slice 1's signer-first rule) |
| v0.4 | v0.4 gets v1 for a pickup exec step, or v2 for a legacy step | any | client refuses `signer_incompatible`, nothing sent |
| any | any | v0.2.0 gate with a keyset `gate.pub` (downgrade after a keyset update) | exit 70 on every command except probes: fail closed (documented residual, §8 T5) |

## 4. Persistence

- Gate: `nonces/` (new), `nonces.damaged.*` (≤ 2), `gate.pub` (may become a keyset document),
  `gate.pub.lock` (empty flock file). Nothing else.
- Signer, records, migrations: **no change.** v2 selection reads the existing
  `plan.MintAtPickup`; no new draft or plan field, so `R1Reservation`/`bounds.txt` are untouched
  (§9 R3).

## 5. Spec amendments (folded in G1, marked "(v0.4 GNK-n)")

1. **GNK-1, `docs/design.md`** (§"gate.pub", line 108-122): the gate keeps one piece of mutable
   state, the nonce ledger; `gate.pub` may be a keyset document; `SSHGATE_KEYSET` and
   `SSHGATE_KEYSET_STATUS`; the envelope v2 and context table.
2. **GNK-2, approval-lifecycle-spec A5 client acceptance rule:** a pickup record's exec/xfer
   signatures are v2 with `ctx = ContextFor(cmd)` and the signer's `kid`; admin steps and
   legacy records are v1; anything else is `signer_incompatible`.
3. **GNK-3, E21 / minting:** the minter signs through `ExpectedEnvelope`. The v1 socket paths
   are unchanged.
4. **GNK-4, `docs/THREAT-MODEL.md`:** replace the replay residual (`:27-33`, `:239-241`) with
   single-use admission and the §8 residuals.
5. **GNK-5, `docs/TESTING.md` §4.4:** replay is refused; name `TestRunReplayRefused` and the
   ledger tests. §4.2 exit table: add 65 replay/reset and 70 ledger unavailable, keyset verb.

## 6. Frozen and pinned tests

**Must not change** (run by name after every step that can reach them):
- FROZEN-LOCAL: `./src/sigwire/...` (all existing goldens: `wantGolden`, net, reveal, host),
  `TestEnvelopeGolden_*`, `TestSignerSeam_*`, `TestSocketGolden_*`, `TestDaemon_`,
  `TestOrdinaryAuditEventJSONRemainsByteFrozen`, `TestBaseManifest*`;
- FROZEN-HOSTED: `TestWireFrozen_`, `TestMigrationLedger`, and the rest of the selector;
- FROZEN-MCP: all three; MCP denial texts (`TestNewDenial_A13bTextsPinned`);
- `bounds.txt`, `TestA1aGoldensUnchanged`, `TestLegacyGateFixtureDigest`,
  `TestLegacyGateFixtureRejectsNetworkWire`, `TestOldGate*` in `src/mcp/tools`.

New tests may be added to these packages; existing ones keep their bytes.

**Named bumps (the only ones allowed):**
- **B1. `TestRunReplayWithinWindow`** (`run_test.go:680`) is renamed `TestRunReplayRefused`:
  first run exit 0, second run exit 65 with `signature already used`, child output only once.
  Reason: it pins the absence of the ledger, which B2 removes. G7's commit names it and B2.
- **B2. Gate-binary tests that present the identical signed line twice in one gate dir.**
  `freshPayload` (`run_test.go:90`) uses a fixed nonce and second-granularity `ts`, so two runs
  of the same command in the same second are now one message. G7 lists every such test found
  (grep `runWith`/`run(` loops and repeated `signedLine` reuse in `src/gate/cmd/sshgate-gate`),
  and the only allowed edit is to give the repeated call a distinct nonce
  (`freshPayloadN(cmd, n)`), never to weaken an assertion. Each test is named in the commit.
- **B3. `dist/gate/sshgate-gate-linux-amd64` and `.sha256`**, rewritten only by
  `make release-gate` in G13.

No other golden, fixture or frozen test changes. If a builder finds one that must, stop and
report: it is a plan defect.

## 7. Commit-by-commit build

**For every commit:** its own check, plus STD (`make vet`, `go test -race -count=1` on touched
packages), the frozen selectors it can reach (`docs/TESTING.md:906-915`),
`make verify-gate-closure` when the gate's imports change, no unnamed golden change, and the
agent trailers. **Mutants** go into `scripts/srcmut/sets/v04-gnk.json` in G12, `adml.json`
format; the named test is the `red` and emits a `MUTATION-EFFECT <marker>` line (slice 1 S12
note).

**G1 — spec amendments (docs only).**
- Files: `docs/design.md` (GNK-1), `docs/plans/v0.2/approval-lifecycle-spec.md` (GNK-2, GNK-3),
  `docs/THREAT-MODEL.md` (GNK-4), `docs/TESTING.md` (GNK-5), `docs/BUILD-PLAN.md` (slice 2
  entry, `open`; the rule that slice 1 is not tagged alone).
- Check: `make vet`.

**G2 — preserve the v0.2.0 gate as an immutable fixture (before anything touches `dist/`).**
- Files: `tests/testdata/gate-v020/sshgate-gate-linux-amd64` (bytes from
  `git show HEAD:dist/gate/sshgate-gate-linux-amd64`), `metadata.json` (schema
  `sshgate.gate-legacy-fixture.v1`, version v0.2.0, origin commit `f09a7ec`, sha256
  `fe8272cd…`), and a digest test `TestV020GateFixtureDigest` beside
  `legacy_gate_fixture_test.go`.
- Tests: the digest matches; the file is not `dist/gate` (path check).
- Check: `go test -count=1 -run TestV020GateFixtureDigest ./src/gate/cmd/sshgate-gate/`.

**G3 — sigwire: v2 fields, contexts, signing bytes, key id.**
- Files: `src/sigwire/payload.go` (fields, `validateVersion` inside `DecodeSigned`),
  new `src/sigwire/context.go` (`Context`, constants, `SigningBytes`, `KeyID`, `ContextFor`,
  `ExpectedEnvelope`, `KeysetSigningBytes`), new `src/sigwire/context_test.go`,
  `src/sigwire/net.go` (`OldStrictDecodeV2 = "unknown field \"v\""` beside the net constant).
- Tests (all new):
  - hand-computed golden for one v2 exec envelope and one keyset signing-byte string (literal,
    no update flag, like `wantGolden`);
  - every existing golden re-encodes identically (`V == 0` path);
  - `SigningBytes(v1) == json.Marshal`; `SigningBytes(v2)` starts with the domain; a v2 message
    signed for `exec` fails `ed25519.Verify` over the `xfer`, `admin` and `keyset` bytes;
  - decode refuses `v:1`, `v:3`, v1 with `ctx` or `kid`, v2 with a bad kid, a bad context or a
    nonce that is not 22 chars of base64url;
  - `ContextFor` table, including `SSHGATE_UPDATEX`, `SSHGATE_FOO` (refused) and the pinned
    `SSHGATE_XFER_` equality with `xferwire.VerbPrefix` (test-only import);
  - `ExpectedEnvelope` table: pickup exec → (2, exec); pickup xfer → (2, xfer); pickup update
    and revoke → (1, ""); legacy → (1, "");
  - a v1 strict decoder (the existing test type `v1SigPayload`) refuses a v2 payload with
    `OldStrictDecodeV2`.
- Mutants: `SigningBytes` ignores ctx (kills cross-context test); `omitempty` dropped on `v`
  (kills golden-unchanged); `ExpectedEnvelope` returns v2 for update (kills table).
- Check: FROZEN-LOCAL sigwire line, `go test -race -count=1 ./src/sigwire/...`.

**G4 — `src/keyset`: document, load, digest, update verification (pure).**
- Files: new `src/keyset/keyset.go`, `update.go`, `keyset_test.go`, `update_test.go`. Imports
  only stdlib and `sigwire`. Add nothing to the gate-closure deny list; it is allowed.
- API: `Load(path) (*Keyset, Format, error)` (nil for absent), `Parse([]byte)`,
  `(Keyset).Canonical()`, `Digest`, `(Keyset).Lookup(kid)`, `SignKeys()`,
  `ParseUpdateLine(string) (Update, error)`,
  `VerifyUpdate(cur *Keyset, u Update, now time.Time, selfFPs []string) (next *Keyset,
  ledgerKey string, err error)`, plus builders for the signer side:
  `BuildUpdate(...)`, `EncodeUpdateLine(payload, sigs)`.
- Tests: every §3.3 load and validity rule (legacy raw, PEM, keyset, 0 and 5 keys, no sign key,
  unknown role, kid mismatch, duplicate pub, insecure mode, absent); digest golden for a legacy
  key; update: valid init/prune/lease-add; each refusal (seq lower, equal, +2; wrong
  `prev_digest`; wrong host; expired; window > 300 s; missing authority; authority only by a
  key not kept; missing possession of an added key; role change; signature by an unknown kid;
  duplicate kid; 9 signatures; oversize; a signature made over the `exec` context instead of
  `keyset`).
- Mutants: authority check accepts a key not in the new set; possession check skipped;
  `seq == prev+1` relaxed to `>`; digest binding dropped; role-change check dropped.
- Check: `go test -race -count=1 ./src/keyset/...`.

**G5 — gate library: verify against a key set.**
- Files: `src/gate/verify_keyset.go` (`VerifyKeyset`), `src/gate/errors.go` (`ErrUnknownKid`,
  `ErrContext`, `ErrReplay`, `ErrLedgerReset`, `ErrLedgerUnavailable`). `verify.go` and
  `keystore.go` unchanged.
- Tests: v1 accepted by any sign key of a 3-key set, never by a lease key; v2 by kid only; v2
  with a lease-role kid on exec → `ErrContext`; ctx/cmd mismatch (exec ctx on `SSHGATE_UPDATE`,
  admin ctx on `ls`, xfer ctx on `SSHGATE_REVOKE`) → `ErrContext`; lease/manifest/keyset ctx in
  an envelope → `ErrContext`; a v2 line passed to the old `Verify` → `ErrBadSig`; host and time
  checks still last-but-ordered as in `Verify` (unauthenticated callers cannot probe the host
  set); zero `Verified` on every failure.
- Mutants: role check dropped; ctx-vs-cmd check dropped; v1 path tries lease keys.
- Check: `go test -race -count=1 ./src/gate/` and FROZEN-LOCAL (`TestEnvelopeGolden_` still
  compiles and passes).

**G6 — gate library: the ledger.**
- Files: new `src/gate/ledger.go`, `ledger_test.go`, `ledger_linux_test.go` (ownership).
- Tests:
  - first admit creates the dir 0700 and the entry; the same key again → `ErrReplay`;
  - 32 goroutines and 4 subprocesses admitting one key: exactly one success;
  - damage cases each recover with a floor and refuse `ts ≤ floor`, admit `ts > floor`: dir is a
    file, a symlink, mode 0777, unreadable (`chmod 000`, skipped as root), `.floor` garbage;
  - a second failure after recovery (read-only parent) → `ErrLedgerUnavailable`;
  - concurrent recovery by two processes leaves one `nonces` with one floor;
  - prune removes entries at mtime ≤ now − 360 and keeps newer and future-dated ones; `.floor`
    removed at floor + 330; at most 1024 removals per call; at most 2 quarantines kept;
  - heal bound property: for floor F and every `ts` admissible at `now ≥ F + 300`, the floor
    refuses nothing.
- Mutants: `O_EXCL` dropped (kills replay); floor compare `<` instead of `≤`; prune horizon 330
  instead of 360 (kills the boundary test); recovery skips the floor.
- Check: `go test -race -count=1 ./src/gate/`.

**G7 — gate binary: key set, verify and ledger wiring.**
- Files: `src/gate/cmd/sshgate-gate/main.go` (load via `keyset.Load`; Tier-1 when nil;
  `VerifyKeyset`; `Ledger.Admit` right after verify and before the envelope/net/admin/xfer
  branches; error → exit mapping and audit), `update.go` (`gateTier` via `keyset.Load`; a
  keyset file is Tier-2), `run_test.go` (B1, B2), new `ledger_run_test.go`.
- Tests:
  - B1 `TestRunReplayRefused`;
  - replay refused for a signed read, a reveal read, a net read, a write, `SSHGATE_UPDATE`,
    `SSHGATE_REVOKE` and each xfer leg (each in a fresh gate dir; the child or handler runs
    once);
  - a damaged ledger refuses an envelope with `ts ≤ floor` (exit 65, nothing ran) and admits a
    fresh one; unrecoverable ledger → exit 70, nothing ran, reads unaffected;
  - v1 and v2 envelopes both run against a legacy `gate.pub` and against a 2-key keyset;
  - a keyset `gate.pub` with an unknown role → exit 70 for a read and a write (fail closed like
    a corrupt key); Tier-1 unchanged (`TestRunReadOnlyMode` untouched);
  - audit rows for replay/reset/unavailable are `denied` with the outer line.
- Mutants: admit moved after admin dispatch (kills the update/revoke replay rows); admit skipped
  for reads (kills reveal-read row); exit mapping 65→0.
- **Named bumps:** B1, B2 (list each test).
- Check: `go test -race -count=1 ./src/gate/...`, `make verify-gate-closure`.

**G8 — gate binary: `SSHGATE_KEYSET` and `SSHGATE_KEYSET_STATUS`.**
- Files: new `src/gate/cmd/sshgate-gate/keyset.go`, `keyset_test.go`; `main.go` dispatch;
  exit-code header comment (`main.go:6-45`).
- Tests: end to end through `run()` with real keys: legacy → seq 1 `{old,new}` (old+new
  signed) → seq 2 `{new}` (new signed); after seq 2 an old-key v2 and v1 envelope → 65 and a
  new-key one runs; replay of the seq-1 line → 65 (ledger and seq); every G4 refusal reaches
  exit 65 with `gate.pub` byte-unchanged; Tier-1 → 77 and no `gate.pub` created; write failure
  (read-only dir) → 70 with the old file intact; two concurrent updates from seq 0 → exactly
  one wins; status probe output for absent, legacy, keyset, floor; status on a corrupt file →
  70; status needs no signature and is not audited.
- Mutants: lock not taken (kills concurrency); Tier-1 check dropped (kills 77 row); write before
  ledger admit (kills replay row).
- Check: `go test -race -count=1 ./src/gate/cmd/sshgate-gate/`.

**G9 — signerkit: emit v2 on pickup records; keyset primitives.**
- Files: `pkg/signerkit/daemon.go` (new `signAtV(cmds, now, pickup)` and
  `signTransferLegsAtV(…, pickup)`; the existing `signAt`, `signAll`, `signTransferLegsAt`
  keep their signatures and emit v1), `pkg/signerkit/hosted_sign.go` (new
  `Service.SignApprovedV(cmds, at, pickup)`; `SignApproved` unchanged), the local minter in
  `pkg/signerkit/daemon_approvals.go` and the hosted `ApprovalV2Minter.Mint`
  (`pkg/signerkit/hosted/approvals_v2_engine.go`) pass `plan.MintAtPickup`; `kid` comes from
  the resolved signer's public key inside the custody lock (so `RotateTo` switches it). New
  `pkg/signerkit/keyset_sign.go`: `SignKeysetUpdate(payload []byte, signers ...crypto.Signer)`
  over the keyset context, through `signWithResolved`, for the ceremony slice and tests.
- Tests: a pickup command, reveal and transfer mint v2 with the right ctx and kid and verify
  with `gate.VerifyKeyset`; a pickup update/revoke mints v1; a legacy record mints v1
  byte-identical to today; after `RotateTo` the kid changes; a locked signer mints nothing;
  hosted same matrix; `SignKeysetUpdate` output passes `keyset.VerifyUpdate`.
- Mutants: minter ignores `MintAtPickup` (kills v2 row); kid from the configured key instead of
  the resolved signer (kills RotateTo row).
- Check: FROZEN-LOCAL, FROZEN-HOSTED, `go test -race -count=1 ./pkg/signerkit/...`,
  `make verify-gate-closure verify-mcp-closure verify-executor-closure`.

**G10 — clients: accept exactly the expected envelope.**
- Files: `src/mcp/tools/sync.go:707-713`, `src/executor/execute_linux.go:464-470`,
  `src/mcp/jobplan/transfer.go:99-120`: add `p.V`, `p.Ctx` checks against
  `sigwire.ExpectedEnvelope(step cmd, draft.MintAtPickup)` and a non-empty well-formed `Kid`
  for v2; mismatch → the existing `signer_incompatible`/mismatch path (no new denial text).
  Test doubles that emulate a v0.4 signer (slice 1 S11 list: `hookApprovals.Claim`,
  `fakeApprovals.Claim`, `commandClaim`, `commandLifecycleAdapter`/`commandMinter`,
  `e2eSigner.Claim` in `xfer_e2e_test.go`) emit v2 for pickup exec/xfer steps; these are test
  fakes, not frozen.
- Audit item (record the result in §12): confirm no client path ever sends one envelope twice
  (executor resume, sync re-Claim after a lost answer, transfer). Repeat Claims return the same
  envelopes; a resend after an admitted run now gets 65, which is correct, but a path that
  resends after a transport error before the gate read the line must stay a single send.
- Tests: each client refuses v1 for a pickup exec step, v2 for a legacy step, v2 with the wrong
  ctx (exec on an xfer leg), v2 for an update step, and accepts the correct shapes.
- Mutants: the ctx check dropped in each client (three entries).
- Check: FROZEN-MCP, `go test -race -count=1 ./src/mcp/... ./src/executor/...`.

**G11 — mismatch matrix and end to end.**
- Files: new `src/gate/cmd/sshgate-gate/generations_e2e_test.go` (runs the fixture binaries
  like `legacy_gate_fixture_test.go`), new `tests/integration/gnk_test.go` (untagged, like
  `slc_pickup_test.go`).
- Tests (§3.4 rows): a v2 exec envelope to the v0.2.0 and v0.1.6 fixtures → exit 65 with
  `unknown field`, marker file absent; a v1 `SSHGATE_UPDATE` from the v0.4 signer to the v0.2.0
  fixture is admitted (update to a scratch hash refused only on the hash, proving the envelope
  passed); a keyset `gate.pub` under the v0.2.0 fixture → exit 70 for a read; a v0.4 signer +
  v0.4 client + dev-built gate (`SSHGATE_GATE_BIN` precedent) run a pickup write once and the
  captured envelope replayed by hand → 65; a v0.3-style legacy draft runs on both gates.
- Check: `go test -count=1 ./src/gate/cmd/sshgate-gate/ ./tests/integration/...`.

**G12 — docs, upgrade notes, mutation set.**
- Files: `docs/THREAT-MODEL.md` (§8 residuals), `docs/TESTING.md` (§4.2, §4.4, §3.2 v2 golden),
  `AGENTS.md` (exit 65 now also means "signature already used"; do not retry a replay),
  `skills/` text that repeats the exit-65 rule, `docs/install-step-by-step.md` (upgrade: signer
  and clients together, then `update_gate` every host; old gates refuse v0.4 writes until
  updated; never downgrade a gate below v0.4 after a keyset update), `CHANGELOG.md`,
  `docs/BUILD-PLAN.md` status, `scripts/srcmut/sets/v04-gnk.json`.
- Check: `make test-srcmut SRCMUT=<all P-GNK ids>`, then PHASE-END: STD, the three selectors,
  `make preflight`.

**G13 — gate release artifact (at the v0.4 release cut, after the VERSION bump).**
- Run only `make release-gate`, `make verify-dist`, `make verify-repro`, `make preflight`.
  `dist/gate` is never hand-edited (B3). The VERSION bump and the release itself need the
  owner's word.
- **Hazard until G13 lands:** `install-local` stages the committed `dist/gate` (v0.2.0), which
  refuses every v2 write. Do not install this branch on real hosts before G13; tests use the
  dev-built gate.
- Check: `sha256sum -c dist/gate/sshgate-gate-linux-amd64.sha256` and the G11 matrix against
  the new dist bytes (`GATE_TEST_MODE=candidate`).

## 8. Trust-boundary analysis

- **T1. The agent still cannot approve.** Nothing here adds an agent-reachable signing path.
  The keyset verb needs signatures from keys the agent never holds; `run` already refuses the
  `SSHGATE_` prefix (`run_reserved_prefix_test.go`).
- **T2. Replay closed, with residuals:** (a) a backward step of the gate's clock by more than
  30 s after an entry is pruned can re-admit that signature inside its original window (same
  class as the existing wall-clock residual, `THREAT-MODEL.md:705-715`); (b) whoever can delete
  `nonces/` (an approved signed write, or the account) can reset it with no floor, but the same
  actor can already rewrite `gate.pub` or the gate binary; (c) a full or read-only filesystem
  stops signed commands (exit 70) while reads keep working.
- **T3. Cross-purpose reuse.** v1, v2 and policy messages are byte-disjoint by their first
  bytes; v2 contexts are disjoint by tag; keyset updates verify only under `keyset`; a lease key
  can sign nothing the gate admits.
- **T4. v1 stays accepted on v0.4 gates** (single-use). Old v1 signatures carry no context, but
  they were only ever command payloads, and no new signed object can be read as v1. Retiring v1
  is F3.
- **T5. Downgrade after a keyset update** bricks the host to probes (exit 70) until re-provisioned
  by hand. Fail closed by design; the upgrade notes say so.
- **T6. Stolen current key.** The thief can authorize a rotation that keeps the stolen key
  (authority) and adds its own (possession). In-band recovery from a stolen key still needs C4's
  recovery key (deferred) or out-of-band re-provisioning, as before.
- **T7. Single-use only on v0.4 gates.** D2 (raw signatures leaving the signer) must wait until
  the signer inventory (slice 3) can show every host runs a v0.4 gate; v1 admin envelopes
  remain replayable on older gates, but they only re-install the approved hash or re-uninstall.

## 9. Ruled calls

- **R1. Same `SSHGATE_SIG:` prefix with new payload fields, not a new prefix.** Old gates then
  answer exit 65 "bad signature", the code that already means "refused, nothing ran"; a new
  prefix would reach old gates' classifier and come back 77 "missing signature". Precedent:
  `net` (`net.go:40-42`).
- **R2. Context is in the payload and in the domain, and must match the command.** Belt and
  braces: the payload makes it readable, the domain makes it cryptographic, and deriving it from
  the command stops a mislabelled signature.
- **R3. v2 is keyed to slice 1's `MintAtPickup`, no new draft field.** A pickup draft is only
  ever built by a v0.4 client, which parses v2; v0.3 clients keep v1. No record or plan schema
  change, so no `R1Reservation` bump. Cost: slice 1 must not ship alone (neither is tagged;
  `VERSION` is v0.2.0).
- **R4. Admin verbs stay v1.** After the signer upgrades, `update_gate` must still reach old
  gates, or every host would need hand re-provisioning. A v1 admin replay on an old gate only
  re-installs the approved hash or repeats an uninstall.
- **R5. Absent ledger = fresh, no floor.** A floor on first use would refuse the first write
  after every install and every gate update. Deleting the ledger needs powers that already own
  the trust anchor (T2b).
- **R6. Ledger key = digest of the signed message, not the bare nonce.** Every distinct
  signature is single-use; two legitimate messages cannot collide; existing gate tests with a
  fixed nonce stay valid unless they repeat the identical message (B2). Go's Ed25519 rejects
  non-canonical signatures, so one message has one valid signature per key.
- **R7. Prune by mtime at 360 s,** derived from the admission bounds (§3.2), so no expiry is
  stored and a damaged entry never needs parsing.
- **R8. Keyset updates are host-bound, `+1`-sequenced and digest-chained** (TUF's lightweight
  invariants, R003). An offline host is caught up by replaying its chain in order (F1 keeps the
  history). Host binding matches every other signature the gate admits.
- **R9. The rotation ceremony is follow-up F1, not this slice.** It needs a new approval kind,
  card and CLI (approval record schema, frozen goldens); none of it touches the gate. Landing
  every gate-side rule now means the fleet takes one gate update. This is sequencing within
  v0.4, not a dropped feature.
- **R10. `lease` role accepted but inert; `recovery` role not defined.** Leaves room for slice 4
  without bricking slice-2 gates; C4 is deferred and off by default, so an unknown role stays
  fail closed.
- **R11. `gate.Verify`/`VerifySigned`/`LoadPubKey` keep their v1 behaviour.** Frozen signer
  goldens and the `oldgate` fixture call them; the binary moves to `VerifyKeyset`/`keyset.Load`.
- **R12. A separate `SSHGATE_KEYSET_STATUS` probe** instead of extending `SSHGATE_VERSION`,
  whose reply format is parsed and pinned.
- **R13. Every key in an update must not change role.** A2: the read credential key is never the
  write key, so a key may not move between `sign` and `lease`.

## 10. Owner questions

None.

## 11. Follow-ups

- **F1.** Rotation ceremony: signer approval kind `keyset_update` (human-approved, never
  grant-signed), Telegram/hosted card, `sshgate keyset init|switch|prune` (human-only CLI),
  per-host update history and catch-up, `--force-prune` listing hosts that will need re-keying.
- **F2.** Record each host's `keyset_seq`, kids and gate generation in the signer inventory
  (slice 3), from `SSHGATE_KEYSET_STATUS`.
- **F3.** Switch admin verbs to v2 and retire v1 acceptance once the inventory shows no
  pre-v0.4 gate.
- **F4.** Read-lease verification on the reserved `lease` role and context (slice 4).
- **F5.** KMS: pre-hash signing input under the 4096-byte RAW cap (C5), if KMS custody lands.

## 12. Builder notes

(Filled in by the builder, one entry per step, as in slice 1.)
