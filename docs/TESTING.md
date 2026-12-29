# SSHGate — Developer Testing Guide

This is a part-by-part guide to testing SSHGate. The standing invariant is:

> `go test ./...` stays green at every commit **with no sudo, Docker, network,
> systemd or CGO**.

Four groups of tests sit outside that unit gate, each behind a build tag or a
make target:

- **Docker integration** — the red-team live test under `internal/redteam` and
  the suite under `tests/integration` (see §11).
- **Installed user journey** — `tests/journey`, tagged `journey`, runs the real
  installer, systemd signer and MCP against two SSH targets on a disposable
  privileged Docker host (see §11.1).
- **The kernel read jail** — the jail's acceptance matrix and mutation proof need
  a Linux host with unprivileged user namespaces and Landlock, and some lanes need
  root on a disposable machine (see §12).
- **Release checks** — `make release-gate` and `make verify-dist` (see the table
  below).

File and function names below are exact; line numbers are approximate and drift
as the code changes. If you change the code, re-derive them.

---

## 0. Quickstart

Everyday commands (no special host needed):

```sh
go test ./...            # full unit suite — no sudo/Docker/network/systemd/CGO
go test -count=1 ./...   # same, but defeat the build/test cache when verifying
make test                # go test -race ./... (needs CGO; run before merge, see §10)
make vet
make preflight           # before every push
```

All the make targets that run tests or checks:

| Target | What it does | Needs | When |
| --- | --- | --- | --- |
| `make test` | `go test -race ./...`, the unit gate | a C toolchain (for `-race`) | every commit |
| `make vet` | `go vet` | — | every commit |
| `make preflight` | `vet test test-refapp-js gitleaks build verify-darwin-build verify-dist verify-versions verify-repro verify-no-sqlite-local verify-no-humanauth-local verify-gate-closure verify-mcp-closure verify-lifecycle-closure verify-executor-closure` | Node.js; gitleaks (skipped with a warning if missing) | before every push |
| `make verify-darwin-build` | cross-compiles the laptop binaries (`sshgate-mcp`, `sshgate`, `sshgate-signer-telegram`) and `sshgate-signer-server` for `darwin/amd64` and `darwin/arm64` | — | part of `preflight` |
| `make verify-no-sqlite-local`, `verify-no-humanauth-local` | import-graph checks proving the local Telegram signer never links `modernc.org/sqlite`, `go-webauthn`, or `pquerna/otp` | — | part of `preflight` |
| `make verify-gate-closure`, `verify-mcp-closure`, `verify-lifecycle-closure`, `verify-executor-closure` | WI2 import-graph checks keeping approval lifecycle, `signerkit`, SQLite, and human-auth packages out of binaries that must not link them | — | part of `preflight` |
| `make verify-dist` | checks that the committed `dist/gate/` binary matches its `.sha256`, and that `VERSION`, the plugin manifest and `server.json` agree (part of `preflight`) | — | before every push |
| `make release-gate` | the **only** target that writes `dist/gate/`: a reproducible gate build with the pinned toolchain, checked to contain no test hooks | network access the first time (Go downloads the pinned toolchain) | at release only |
| `make test-integration` | the Docker suites (§11), including `tests/integration/async_e2e_test.go` (real executor, dual MCP, v2 signer, fault cuts). The signer's server list is tested there without Docker, with every program built from the tree and both signers (`tests/integration/README.md`) | Docker; user namespaces for the server list | exercising real `sshd`; changes to the server list |
| `make test-integration-strict INTEGRATION_FIXTURE=<path>` | strict JSON-judged Docker integration (`scripts/strictint`): forbids skips on pinned Phase-3/signed-write tests, enforces pre-declared capability (`capable`/`absent`) against live container probe, checks real producer exit status | Docker + fixture descriptor | Phase-5+ strict integration gate |
| `make selftest-integration-strict` | runs `TestIntegrationStrictJudge` verifying rejection of missing/skipped tests, parent-only passes, malformed JSON, build failures, and masked nonzero producer exits | — | when changing `scripts/strictint` |
| `make test-provision-jail PROVISION_CASE=capable\|absent\|apparmor PROVISION_FIXTURE=<path>` | strict JSON-judged real-SSH provisioning acceptance (`scripts/provjail` + `tests/provision_jail`): validates exact leaf manifests (21 capable, 4 absent, 3 Ubuntu 24.04 AppArmor incl. reboot persistence) | disposable SSH host/VM | Phase-5 provisioning & AppArmor acceptance |
| `make smoke` | `scripts/smoke-fresh-install.sh` (keyless first-run startup) | — | fresh-user regression |
| `make test-journey` | `scripts/test-journey.sh` (§11.1) | disposable amd64 Linux host, Docker Compose, cgroup v2; explicit privileged opt-in | every PR / push and release |
| `make e2e` | `preflight test-integration smoke test-journey` | same disposable host as journey | after a large build / before release |
| `make test-jail` | the read jail's acceptance matrix, non-root lane (§12) | Linux with unprivileged user namespaces that can mount, Landlock, FUSE | any change to the jail or the gate's read path |
| `make test-jail-root` | the same matrix as root | root on a **disposable** machine | same |
| `make test-ledger-root` | the nonce ledger (§4.4) on loop-mounted ext4, xfs and btrfs images filled until a 4 KiB write fails, on btrfs where an overwrite needs space (NOCOW refused, and a snapshot), and on a read-only remount | root on a **disposable** machine with loop devices, `mkfs.ext4`, `mkfs.xfs`, `mkfs.btrfs` and `btrfs` (a missing tool fails) | any change to `src/gate/ledger.go` |
| `make test-jail-mutate MUTATE=<IDs>` | the mutation proof: removes protections and checks a named test catches each (§12) | as `test-jail` (root lane: run it as root) | when you add or touch a jail protection |
| `make test-srcmut SRCMUT=<IDs>`, `make selftest-srcmut` | overlay-based source-mutation runner and self-tests (`scripts/srcmut/sets/`) | clean HEAD | when adding/changing guarded rules (§13.3) |
| `make test-fidelity-smoke` | compares jailed and unjailed output of `ps`, `top`, `pgrep`, `ss` | as `test-jail`, plus a reachable Docker daemon and the `sqlite3` and `git` CLIs (a missing tool fails as `SETUP:`) | jail changes |
| `make test-fidelity`, `selftest-fidelity` | full read-jail fidelity suite (`internal/fidelity`) covering core tools, daemons, Go CLIs, and 50 MiB streams; `selftest-fidelity` validates the runner/judge | as `test-jail` plus full fidelity tooling (`kubectl`, `docker`, `sqlite3`, `git`, `dig`, etc.) | jail / matrix changes |
| `make test-jail-expect-absent` | proves stock Absent hosts (e.g. Ubuntu 24.04 with AppArmor `clamp=1` and no profile) run classifier-only unpinned and fail closed pinned/networked across all 7 leaves | Absent Linux host | matrix / Absent changes |
| `make test-jail-matrix`, `selftest-jailmatrix` | orchestrated distro-matrix jail runner (`scripts/jailmatrix`) and its contract self-tests | target distro VM/host | release / matrix verification |
| `make check-readsafe-closure` | verifies the 23-filesystem positive no-delegation read-safe inventory closure against `src/gate/confine` | — | read-safe FS changes |
| `make test-install-smoke` | headless cold-install smoke for installer scripts | — | installer changes |
| `make selftest-testjail`, `make selftest-jailmut` | self-tests of the jail test runner and the mutation harness | — | when you change the jail test tooling |

The standing gates are also listed in `docs/E2E-TEST-STRATEGY.md`. The rule of
thumb: a green `make preflight` is the bar to push; a green `make e2e` is the bar
to call an install or feature "works end to end"; a change to the jail or the
gate's read path also needs `make test-jail` (and the lanes in §12) green.

> Note on `make test`: the Makefile's `test:` target is `go test -race ./...`,
> which **does** require CGO (the race detector needs it). The *no-CGO
> invariant* is about plain `go test ./...`, which stays green with
> `CGO_ENABLED=0`. If you are on a machine without a C toolchain, run plain
> `go test ./...` directly.

### Executor stored-result consistency

On Linux, `TestJobStoreResultConsistency` in
`src/executor/store_result_linux_test.go` checks both Commit and reopening a real
store: inconsistent status/exit-code pairs return `report_auth_lost`, and reopening
quarantines the record without rewriting it. Success requires exit 0; failure
requires a positive exit; `failed_not_started` permits no exit or exit 77 (unsigned
read jail refusal). Indeterminate, expired-unexecuted and stale-target results
require no exit. Other statuses are not stored results.

`TestStoredResultProducerDrift` drives the real jobplan runner through success,
failure, jail refusal, missing exit and phased errors, and checks that the store
accepts its results. It also covers `NoOutputResult` recovery/refusal records.
These checks supplement the frozen record schema and the store's lifecycle checks.

---

## 1. The no-sudo mandate & why

Five things are **never** required to run the unit suite, and here is how each
is structurally avoided:

| Never required | How it's avoided |
| --- | --- |
| **sudo / root** | Permission assertions run as the ordinary test user; tests that depend on unix perms being *enforced* skip when `os.Geteuid() == 0` (root bypasses mode bits — see §10). Components that refuse to run as root are tested via `assertNonRoot()`, not by actually being root. |
| **Docker** | Docker-backed tests are integration-tagged under `internal/redteam` and `tests/integration`, and journey-tagged under `tests/journey`, so plain `go test ./...` excludes them. |
| **network** | Every "socket" is a Unix-domain socket on `t.TempDir()` or a loopback `127.0.0.1:0` listener. The three HTTP collaborators (Telegram Bot API, OpenAI-compatible LLM, hosted v2 signer) are faked with `httptest.Server` on loopback. The MCP server uses the SDK **in-memory** transport — no TCP at all. |
| **systemd** | Nothing under test talks to systemd. The signer's single-instance guarantee is a `flock` on a lockfile in `t.TempDir()` (`TestFlockOrFail_SecondLockBlocks`), not a unit. |
| **CGO** | `sqlite` is pure-Go: `modernc.org/sqlite` in `go.mod` (no `mattn/go-sqlite3`). Plain `go test ./...` passes with `CGO_ENABLED=0`. CGO is only pulled in by `-race`. |

---

## 2. The fake / seam catalogue

### 2.1 Collaborator → fake map

| Real collaborator | Fake / stand-in | Module(s) served | Where it lives |
| --- | --- | --- | --- |
| Unix socket to the signer daemon | `startFakeSigner` (unix listener on `t.TempDir()/sock`) | `src/mcp/sign` | `sign/client_test.go:28` |
| …raw-bytes control of that socket | `startRawSigner` (write fragments, no `\n`, drive EOF) | `src/mcp/sign` | `sign/rawsigner_test.go:28` |
| `net.Dialer.DialContext("unix", …)` | `dialWithCtx` package-var override (inject `net.Conn`, e.g. `writeFailConn`) | `src/mcp/sign` | `sign/client.go` `var dialWithCtx` (prod), `sign/client_internal_test.go:56` (swap) |
| Telegram Bot API (HTTPS) | `newFakeTelegram` → `httptest.Server` | `src/signer/backend` | `backend/telegram_test.go:79` |
| OpenAI-compatible LLM (`/v1/chat/completions`) | `newFakeChat` → `httptest.Server` | `src/signer/backend` | `backend/explainer_test.go:43` |
| Hosted v2 signer server (`/v1/sign`, `/v1/poll/<id>`) | `newFakeServerBackend` → `httptest.Server` | `src/signer/backend` | `backend/hosted_test.go:191` |
| Approval channel (any) | `MockBackend` (drive Approve/Deny/Timeout) / `StubBackend` (always deny) | `src/signer`, cmd | `backend/mock.go:19`, `backend/stub.go:15` |
| Signer client + SSH runner (for tools) | `fakeSign` + `fakeSSH` | `src/mcp/tools` | `tools/run_test.go:21`, `tools/run_test.go:40` |
| Remote sshd for the gate-deploy path | `fakeBootstrapSession` via `newBootstrapSession` seam | `src/mcp/tools` | `tools/add_server_bootstrap_test.go` (fake), `tools/add_server.go` `var newBootstrapSession` (seam) |
| `ssh-agent` unix socket | `dialAgentSock` package-var override (`net.Pipe()`) | `src/mcp/tools` | `tools/add_server.go` (`var dialAgentSock`) |
| `ssh.ParsePrivateKey` | `parsePrivateKey` package-var override | `src/mcp/tools` | `tools/add_server.go` (`var parsePrivateKey`) |
| Entropy / nonce RNG | `randRead` package-var (`= rand.Read`) | `pkg/signerkit` | `pkg/signerkit/daemon.go` `var randRead` |
| Real sshd (in-process, for the ssh client pkg) | `testServer` — minimal SSH server on `127.0.0.1:0` | `src/mcp/ssh` | `ssh/client_test.go:36` |
| MCP transport | SDK in-memory transport `mcpsdk.NewInMemoryTransports()` | `src/mcp` | `server_test.go:61` |
| Audit log sink | `NewMemAuditLog` (os.Pipe, drained by goroutine) | `src/signer` | `signer/audit.go:75` |
| Persisted chat-id store | `MemChatStore` (in-mem) / `FileChatStore` on `t.TempDir()` | `src/signer/backend` | `backend/chatstore.go` |
| Wall clock | `Daemon.NowFunc` fixed to `time.Unix(1000,0)` | `src/signer` | set in `daemon_test.go` newDaemon helper |
| Time/registry FS | `t.TempDir()` everywhere | all | — |

### 2.2 The two seam **patterns**

**Pattern A — package-var function/var override.** A production identifier is a
`var` set to the real implementation, swapped only inside `_test.go` (save
original → assign → restore via `defer`/`t.Cleanup`). Used for narrow,
single-call indirections:

- `gateDirFn` / `homeDirFn` — `src/gate/cmd/sshgate-gate/main.go` (`var gateDirFn`, `var homeDirFn`)
- `executeCommand` (`main.go`) and the read router's seams in
  `src/gate/cmd/sshgate-gate/readjail.go`: `readSpecHook` (forces a Landlock ABI or a setup failure),
  `hostFactsFn`, `pinUIDFn`, `jailPinFn`, `sealFn` (the seal of a jailed read) and
  `resetVerbEnv` (the `SSHGATE_JAIL` environment reset); the in-process test binary
  records the last two instead of sealing itself or clearing its environment. The
  rehearsal's seams are `selftestBinaryFn` (tests point it at a non-race build of the
  gate made with `jailmut.BuildFlags()`, so the mutation hooks stay live and no
  race-built binary runs under the jail's seccomp filter), `rehearsalSpecHook` and
  `rehearsalObserveHook`. Doctor's are `fixturesFn` (the fixtures and the rehearsal behind the
  `rehearser` interface), `mountOfFn` and `describeMountsFn`. The gate legs that need the gate in its own process
  set the same seams through the test binary's `SSHGATE_TEST_GATE` mode (`jail_testmain_test.go`);
  the gate itself never reads them from the environment. `testGateConfig.HostFPs` supplies
  host fingerprints through `hostKeyFPsFn` for real signed grants; `Absent` forces Landlock
  unavailable (and takes precedence over `ABI`). The old `forceNetGrant` seam is gone. `envelopeParsedHook` runs
  between parsing and admission; `readAdmittedHook` runs after the one pin snapshot, so tests
  can change the pin on either side of admission and check the network decision.
- The daemon-read seams in `src/gate/cmd/sshgate-gate/lane2.go` and `lane2admit.go`:
  `lane2BinDirs` (where the client is looked up), `lane2TrustedUIDs` (the owners admission
  trusts, `{0}` in production) and `lane2SystemEndpoints` (the default daemon sockets).
  `withLane2Seams` sets all three for a test (the test's binary directory, root plus the test
  user, and test-owned listening sockets) and restores them. `lane2AfterAdmitHook` (in
  `readjail.go`, nil in production) lets an identity leg replace an admitted object between
  admission and the jail. These are trust decisions, so `TestLane2TrustDefaults` checks their
  initialisers in the source and fails on any assignment, in-place change or address-taking of
  them outside `_test.go` files.
  Subprocess tests pass `testGateConfig.Lane2` (binary directory, trusted owners and daemon
  sockets) from the test-only `__jailtest_lane2fixtures` sentinel. `Lane2IsolationDir`
  excludes host clients in the negative control; the fixture's `ps-connect` mode sends a
  nonce to the parent-owned listener to prove the client reached the fake daemon.
- `dialWithCtx` — `src/mcp/sign/client.go` (`var dialWithCtx`)
- `randRead` — `pkg/signerkit/daemon.go` (`var randRead`)
- `dialAgentSock`, `parsePrivateKey` — `src/mcp/tools/add_server.go` (package vars)

**Pattern B — interface + factory `var`.** When the thing being faked is a
*session* with several methods (a whole pipeline, not one call), define an
interface plus a factory `var`, and let the fake implement the interface. Used
for the gate-deploy path:

- `bootstrapSession` interface — `src/mcp/tools/add_server.go`
  (`Run` / `Upload` / `Close`)
- `var newBootstrapSession` factory — `src/mcp/tools/add_server.go`
- fake: `fakeBootstrapSession` — `tools/add_server_bootstrap_test.go`,
  installed via `installFakeBootstrapSession` — `tools/add_server_bootstrap_test.go`

Use Pattern A for a single seam point; Pattern B when you need to fake a
multi-step remote conversation in memory rather than against a real sshd.

### 2.3 Security rule: trust anchors are never env-overridable

These are **package-var** seams, not env vars, and that is deliberate. The
clearest case: `gateDirFn` resolves where the gate reads `gate.pub` (the
signature-verification trust anchor), and also its other static operator files
(the `jail` pin, `audit-level`, `audit-path`). If that location were `$ENV`-overridable,
an attacker who controlled the environment could point the gate at a `gate.pub`
they own and **forge signatures** — every "signed" admin command would verify.
So the seam exists *only* so in-package tests can point resolution at a
`t.TempDir()` without re-exec'ing the test binary; production always uses
`defaultGateDir` (`os.Executable()`-relative). The comment on
`var gateDirFn` in `src/gate/cmd/sshgate-gate/main.go` documents this. Same rationale for any
future trust-anchor location: test seam yes, env override never.

---

## 3. Pure modules: `classify` and `sigwire`

Both are pure functions over strings/bytes — fastest, most deterministic tests
in the tree.

### 3.1 `src/classify` — command read/write classification

- Entry point: `func Classify(cmd string) Kind` (`classifier.go`), returning
  `KindUnknown` / `KindRead` / `KindWrite`.
- The corpus test `TestClassify_Corpus` (`classifier_test.go`) is **table-driven
  from a file**: `tests/testdata/classifier-corpus.txt`. Each non-blank,
  non-`#` line is `<EXPECTED>\t<cmd>` where `EXPECTED` is `READ` or `WRITE`;
  `loadCorpus()` parses it and creates one subtest per row.

**Adding a corpus row:** append a line to
`tests/testdata/classifier-corpus.txt`, e.g.

```
WRITE	tee -a /etc/hosts
```

No code change — the next run picks it up as a new subtest. Keep the spec's
"Command Classification" table as the source of truth for the corpus.

**The two read-only-gate bypasses, now fixed and pinned**
(`classifier_bypass_test.go`, `TestClassify_ReadOnlyBypassRegressions`):

1. *Newline command separator* — `"ls\nrm -rf /tmp/x"` used to classify as
   `KindRead` because a bare `\n` was not treated as a top-level separator, so
   the second segment ran unclassified. Now classifies `KindWrite`. (Fixed in
   `parseShell`.)
2. *Bundled `sed` in-place flag* — `sed -ni …` (the `i` bundled with other short
   flags) was missed by the old `arg[1]=='i'` check and classified `KindRead`.
   The `sed` rule now scans the whole short-flag bundle for `i`, stopping at
   flags that consume an argument (`-e`/`-f`/`-l`). Now classifies `KindWrite`.

`classifier_asymmetry_test.go` pins the deliberate fail-*closed* asymmetry
(unknown → treated as write).

### 3.2 `src/sigwire` — the canonical wire-form golden lock

- Encoder: `func EncodeSigned(sig []byte, payload SigPayload) (string, error)`
  (`payload.go`), producing `SSHGATE_SIG:<sigB64url>:<payloadB64url>`.
- `MaxSigValidity = 5 * time.Minute` (`payload.go`) — the `exp - ts <= 300 s`
  upper bound, enforced by the gate (§4).

**The golden is a hand-verified literal, not a regenerated file.**
`payload_golden_test.go` defines `const wantGolden = "SSHGATE_SIG:" + …` (a
fixed sig of 64 bytes `b[i]=byte(i*7)` and the canonical
`{"cmd":…,"ts":…,"exp":…,"nonce":…}` payload, both URL-safe base64, no `=`
padding). The test asserts `EncodeSigned(...) == wantGolden`. This locks: JSON
field order (`cmd,ts,exp,nonce`), URL-safe alphabet (no `+`/`/`), no padding,
and the `SSHGATE_SIG:<sig>:<payload>` envelope shape.

**There is no `-update` flag and no `UPDATE_GOLDEN` env** — that is the point.
If the canonical form legitimately changes, you must hand-recompute the
envelope, re-verify it against the spec, and edit the `wantGolden` constant.
Any drift in the encoder breaks this test, which is the intended canary.

**Envelope v2 and keyset goldens (v0.4).** `src/sigwire/context_test.go`
adds hand-computed literal goldens (with the same no-update discipline) for:

- one v2 `exec` envelope (`v: 2`, `ctx: "exec"`, 16-char lowercase hex `kid`,
  22-char base64url `nonce`, `user`, with `v`/`ctx`/`kid`/`user` `omitempty` so every existing
  v1 golden in `payload_golden_test.go` re-encodes byte-identically); and
- one `keyset` signing-byte string (`KeysetSigningBytes`).

It also pins `SigningBytes` domain separation
(`"sshgate-sig\x00" ‖ ctx ‖ "-v2\x00" ‖ u64be(len(p)) ‖ p`), cross-context
verification failures (`exec` signature rejected under `xfer`/`admin`/`keyset`),
strict `DecodeSigned` refusals, `ContextFor` and `ExpectedEnvelope` tables, and
refusal of v2 payloads by the strict v1 decoder (`TestOldStrictDecoderRejectsV2`).

---

## 4. The gate (library + command halves)

`src/gate` (library) + `src/gate/cmd/sshgate-gate` (the binary deployed to the
remote). Tested entirely unprivileged.

### 4.1 The `gateDirFn` / `homeDirFn` seam

`var gateDirFn = defaultGateDir` and `var homeDirFn = os.UserHomeDir`
(`main.go`). `run_test.go` helpers `withGateDir(t, dir)` and
`withHomeDir(t, dir)` repoint them at a `t.TempDir()` so `run()` / `doRevoke()`
can be exercised (incl. their exit-code mapping) without re-exec'ing the test
binary. See §2.3 for why this is a package var, not an env var.

### 4.2 Exit-code mapping

Constants in `main.go` (sysexits-style); each asserted by a named test in
`src/gate/cmd/sshgate-gate`:

| Code | Constant | Meaning | Example assertion |
| --- | --- | --- | --- |
| 0 | `exitOK` | success; empty `SSH_ORIGINAL_COMMAND` prints `SSHGATE_OK` (post-install probe); **(v0.4)** `SSHGATE_KEYSET` prints `SSHGATE_KEYSET_OK seq=<n> digest=<hex>`; `SSHGATE_KEYSET_STATUS` prints one JSON status line | `TestRunProbeWithKeyPresent`; `TestRunVerifiedPaths` (valid signed read); `TestKeysetRotationMovesAuthorityToTheNewKey`; `TestKeysetStatusReportsTheKeySet` |
| 1 | `exitGeneric` | generic runtime failure / empty inner command | `TestRunSignedWritePassthrough` (empty inner) |
| 65 | `exitDataErr` (EX_DATAERR) | bad signature, bad envelope, expired sig, validity window too long; **(v0.4)** signature replay (`gate: signature already used`), ledger floor refusal (`gate: signature predates a ledger reset (boot\|ledger) at <utc>`), unknown `kid` (`gate: unknown signing key id`) or context/role mismatch, `ErrAccountMismatch` (a v2 envelope for another account, or an empty `LOGNAME`: `gate: signed payload account does not match this gate's account`), `ErrOldEnvelope` (a v1 signature on a command, reveal or transfer: `gate: this gate no longer accepts old-style signatures for commands and transfers: …`), `SSHGATE_KEYSET` validation/signature refusal (another host or account, or a first key set beside a gate without `SSHGATE_GATE_CAPS{keyset1}`; leaves `gate.pub` unchanged), or `SSHGATE_UPDATE` downgrade-guard refusal (missing `SSHGATE_GATE_CAPS{keyset1}` on a keyset host) | `TestRunVerifiedPaths` (bad signature / tampered cmd / expired); `TestRunReplayRefused`; `TestEverySignedKindIsSingleUse`; `TestLedgerFloorsRefuseOldSignatures`; `TestAccountMismatchRefusedBeforeLedger`; `TestEmptyLognameRefusesV2`; `TestV1RefusedForCommandsAndTransfers`; `TestRefusedKeysetUpdateLeavesTheKeySetUnchanged`; `TestFirstKeysetNeedsMarkedGate`; `TestUpdateRefusesAGateThatCannotReadTheKeySet` |
| 70 | `exitSoftware` (EX_SOFTWARE) | `gate.pub` unreadable / corrupt / insecure mode; **(v0.4)** corrupt/invalid keyset `gate.pub` (including `SSHGATE_KEYSET_STATUS` load error), `SSHGATE_KEYSET` I/O failure (old file intact) or an installed gate binary that can't be read when a first key set arrives, a failed key set lock before an update to a gate without the marker, or nonce ledger full (`gate: nonce ledger full`) / unavailable (`gate: nonce ledger unavailable`) | `TestRunPubkeyFailures` (corrupt / insecure-mode); `TestInvalidKeysetRefusesEveryCommand`; `TestKeysetStatusLoadErrorNamesNoPath`; `TestFailedKeysetWriteKeepsTheOldKeySet`; `TestLedgerThatCannotAdmitRefusesOnlySignedCommands` |
| 77 | `exitNoPermVal` (EX_NOPERM) | write command without a verified `SSHGATE_SIG` prefix; **(v0.4)** `SSHGATE_KEYSET` on a Tier-1 host (absent `gate.pub`, never creates a first key); also a read the read jail refuses (stderr says `read jail unavailable`): a damaged pin or a 0.1.x `jail-floor` with no pin, a Failed jail, an Absent jail on a pinned host, or a read that must run confined | `TestRunWriteDenial` (unsigned write); `TestRunReadOnlyMode` (write in read-only); `TestKeysetUpdateNeverCreatesTheFirstKey`; `TestRunReadDeniedDamagedPin`, `TestRunReadLegacyFloorDenies`, `TestRunReadFailedSetupDenies`, `TestRunReadAbsentPinnedDenies`; `TestRunReadJailSetupFailureDenies` (live jail, run by `make test-jail`) |
| 77 | `exitNoPermVal` | **(v0.4)** on a server with `lease.pub`: an unsigned read without a good read lease (`gate: read lease refused: …`; nothing ran), or one that was ended with its lease (`gate: read stopped: its lease ended; …` as the last line; it ran, and its output so far arrived) | `TestWhatNeedsALease`; `TestLeasePubFile`; `TestLeaseCut`; `TestReadEndsWithItsLease` |
| 143 | `exitCancelled` | a signed admin verb, a `SSHGATE_KEYSET` update, or a read whose jail never started, cancelled before it ran (read deny_reason `cancelled`) | `TestRunReadCancelledBeforeFallback` |
| 0–255 | passthrough | child's own exit code passed straight through | `TestRunSignedWritePassthrough` (child exits 42 → 42) |
| 128+signum | passthrough | child killed by signal → `128+signal` | `TestRunSignedWritePassthrough` (SIGTERM → 143) |

For a jailed read, the gate returns the command's real exit code or signal
whenever the jail reports it, also when the read was cancelled or the client went
away. Only if that status is unavailable does it return 143 on cancellation, or
otherwise the jail shim's own status (`confinedExit` in
`src/gate/confined_execution.go`).

### 4.3 The unsigned-admin-command guard

`TestRunAdminCommands` ("unsigned admin verb is not honored") pins that an
**unsigned** `SSHGATE_REVOKE` / `SSHGATE_UPDATE` is denied with `exitNoPermVal`
(77), **not** dispatched to `doRevoke()` / the update stub. In production the
admin-verb dispatch lives *inside* the `if signed { … }` block (`main.go`), so
unsigned admin verbs classify as write and hit the write-denial branch first.
The test carries a "SECURITY REGRESSION PIN" comment — do not move admin
dispatch out of the signed branch.

### 4.4 Replay semantics

Replay is **refused** on v0.4+ gates through the preallocated nonce ledger
(`src/gate/ledger.go`: `<gateDir>/nonces.ledger`, fallback
`/tmp/.sshgate-ledger-<uid>`, plus boot, damage, and header floors). Because
fresh CI machines are typically up for less than 330 s (within the boot-floor
window), any test asserting the gate's ledger `floor` or full
`SSHGATE_KEYSET_STATUS` JSON must stub boot time (`withBootTime`) so it does
not depend on host uptime. The
gate's own tests stay off the real `/tmp` path: `runWith` and `runWithStdin`
point `fallbackRootFn` at a temp dir, and an `init` in `ledger_run_test.go` gives
every other test in the package a root that cannot exist. Only a test that runs a
built gate binary, which has no such seam, sees the real path. Every admitted v1 and
v2 signature is recorded by digest of `sigwire.SigningBytes(payload)` before
execution, and `now < exp` is re-checked after the record is durable (exit 65,
`gate: signature expired`). A second
presentation exits 65 with `gate: signature already used`; a signature predating
a boot, damage, or rebuild floor exits 65 with `gate: signature predates a
ledger reset (boot|ledger) at <utc>`; a full or unavailable ledger exits 70.
`verify.go` and `verify_keyset.go` also reject `validity > sigwire.MaxSigValidity`
with `ErrValidityTooLong` and `now < ts − 30 s` with `ErrNotYetValid` (exit 65).

- `TestRunReplayRefused` (`src/gate/cmd/sshgate-gate/run_test.go`) proves that a
  valid signed envelope runs once (exit 0), its second presentation exits 65 with
  `signature already used`, and child output appears only once.
- `generations_e2e_test.go` (same package) and `tests/integration/gnk_test.go`
  replay against real gate binaries, and run this tree's signer and MCP against
  the v0.1.6 and v0.2.0 gates, which refuse v2 envelopes.
- `tests/integration/key_rotation_test.go` replaces the signing key with this tree's
  CLI, signer and gate binaries. It stops at each point of the rotation plan and goes
  on with only what the command prints. SSH and the human's tap are stand-ins.
- The ledger test suites — `src/gate/ledger_test.go`,
  `src/gate/ledger_linux_test.go`, `src/gate/ledger_fallback_test.go`,
  `src/gate/ledger_status_test.go`, and
  `src/gate/cmd/sshgate-gate/ledger_run_test.go` — cover format goldens (header
  and slot), replay (including expired records), concurrent goroutine and
  subprocess races, atomic creation and post-lock inode checks, slot reuse at
  360 s, full-ledger exit 70, corrupt-file rebuild ordering (floor synced before
  zeroing), read-only/unwritable/unlockable/absent/damaged home fallbacks,
  fallback files that are foreign or not mode `0600`, fallback files that cannot be
  opened (leased, or a running program), mounts at the fallback path and at its temp
  names (in a user namespace, skipped where the kernel gives none), each with and
  without `openat2`, `/proc/self/fdinfo` without a usable `mnt_id`,
  backward clock steps, boot floor, transient errors, stall past expiry, early best-effort creation, single-use admission
  across every signed kind, and the read-only `SSHGATE_KEYSET_STATUS` report.
- `make test-ledger-root` (§0) adds real full and read-only filesystems. It also runs
  the gate as an ordinary account beside a `lease.pub` that belongs to root.
- `scripts/srcmut/sets/v04-gnk.json` breaks these rules one at a time, together
  with the envelope, key set, signer and client rules of v0.4
  (`make test-srcmut SRCMUT=P-GNK-LEDGER,P-GNK-GATE`; §13.3).
- `scripts/srcmut/sets/v04-rot.json` does the same for the replacement of the signing
  key, the account in a signature, and grants (`SRCMUT=P-ROT-GATE` and the like).
- `scripts/srcmut/sets/v04-mcl.json` does it for one key per machine on the hosted
  signer (`SRCMUT=P-MCL-CALLER,P-MCL-OWNER,P-MCL-KEY,P-MCL-REVOKE,P-MCL-SHARE,P-MCL-LOG`).
- `scripts/srcmut/sets/v04-list.json` does it for the signer's own server list
  (`SRCMUT=P-LST-RULES,P-LST-ENROLL,P-LST-CARD,P-LST-KEYS,P-LST-LOCAL,P-LST-HOSTED,P-LST-CLIENT,P-LST-REPORT`).
- `scripts/srcmut/sets/v04-old-hosted.json` does it for a key replacement with a hosted
  signer, and for that signer under load, with damaged records and with a busy audit log
  (`SRCMUT=P-OLH-ROTATION,P-OLH-AUDIT,P-OLH-DAMAGED,P-OLH-LOAD`).
- `scripts/srcmut/sets/v04-old-client.json` does it for host certificates, a server's host keys
  and commands that exit 65 (`SRCMUT=P-OLD-CERT,P-OLD-HOSTKEY,P-OLD-EXIT65`).
- `scripts/srcmut/sets/v04-lease.json` does it for the read lease
  (`SRCMUT=P-LEASE-GATE,P-LEASE-CUT,P-LEASE-WIRE,P-LEASE-SIGNER,P-LEASE-CLIENT,P-LEASE-EXECUTOR`).
- `scripts/srcmut/sets/v04-old-signer.json` does it for transfers of older clients, revoked
  async requests, and what the key rotation asks and says (`SRCMUT=P-OLD-XFER,P-OLD-ASYNC,P-OLD-ROT`).
- the `scripts/srcmut/sets/v04-ask*.json` sets do it for the requests of an agent that asks the
  signer itself (IDs `P-ASK-*`)
- `scripts/srcmut/sets/v04-hidden-code.json` does it for what a display may hide of a command
  or a path (`SRCMUT=P-HID`). The commands are in `src/redact/testdata/commands.json`, for the
  tests of every card; `TestHiddenValueNeverRuns` runs random accepted commands in a real shell
  and checks that no hidden word of them ran as a program.
- the `scripts/srcmut/sets/v04-check*.json` sets do it for the AI check of standing grants and the
  advice on cards (IDs `P-CHK-*`): `v04-check.json` for the rules (`P-CHK-CORE`),
  `v04-check-ai.json` for what the provider gets and how its answer is read (`P-CHK-AI`),
  `v04-check-cards.json` for the cards (`P-CHK-CARD`), `v04-check-signer.json` for the local
  signer (`P-CHK-SIGNER`), `v04-check-client.json` for what the agent is told (`P-CHK-CLIENT`). No test asks a real model. A change of the
  prompt (`pkg/signerkit/assist/openai.go`) needs a new trial by hand with made-up samples, never
  with real requests: at most 1 harmless one of 20 may be stopped.
- `src/signer-server/cmd/sshgate-signer-server/upgrade_test.go` runs the real signer
  as its own process, takes its database back to the version before one key per
  machine, and upgrades it with open requests: one machine, and three on a shared key.

### 4.5 Executor caveat: real `/bin/sh` + coreutils

Without a jail spec, `executor.go` runs `exec.CommandContext(ctx, "/bin/sh",
"-c", cmd)` — a real shell. With a jail spec (a read on a jail-capable host), the
gate re-executes itself to build the jail, and the jailed worker then runs
`/bin/sh` (`src/gate/confine/doc.go`); those paths are tested in §12, not here.
The fixed `systemctl`/`docker` read verbs run shell-free: in their own jail
(the worker execs the admitted client with the argv from fd 3), or, as the
unconfined fallback, through `ExecArgvWithRedaction`. Their jail legs use the C
client `src/gate/cmd/sshgate-gate/testdata/lane2client`, never the race-built
test binary, whose modes (`sg-<mode>.<nonce>`) report argv and env, run a
plugin, a memfd copy or the loader, and connect to sockets the leg lists. `executor_test.go` genuinely shells out and depends on
coreutils being present: `TestExec` runs `echo hello` and asserts stdout
`"hello\n"`; a large-output case runs `yes x | head -c 65536`; a timeout case
runs `sleep 10`. This is the one place the unit suite assumes a POSIX `/bin/sh`
and `echo`/`yes`/`head`/`sleep` on `PATH` — still no sudo/Docker/network, just
the base userland. (On a stripped container without coreutils these would fail;
that is a documented environmental assumption, not a privilege requirement.)

---

## 5. The signer daemon + cmd (`src/signer`, `src/signer/cmd/sshgate-signer-telegram`)

### 5.1 Daemon test doubles

- `memConn` (`daemon_test.go:26`) — in-memory full-duplex conn (`bytes.Reader`
  in, `bytes.Buffer` out); the request/response transport without a socket.
- `MockBackend` / `NewMockBackend()` (`backend/mock.go:19`) — drive an approval
  outcome programmatically: `Approve` / `ApproveWithSignatures` / `Deny` /
  `Timeout`.
- `StubBackend` (`backend/stub.go:15`) — always denies immediately.
- `NewMemAuditLog()` (`audit.go:75`) — audit sink backed by `os.Pipe`, drained
  by a goroutine; no file needed.
- Fixed clock: the test daemon sets `NowFunc: func() time.Time { return
  time.Unix(1000, 0) }`, so signed payloads have deterministic `ts` (asserted
  e.g. `payload.TS == 1000`).
- `randRead` seam (`var randRead` in `daemon.go`): `TestSignAll_NonceFailure`
  (`daemon_internal_test.go:25`, *not* parallel — mutates a package var) swaps
  it for a reader that returns an error, exercising the nonce-failure path
  (surfaces as a `sign: nonce` error, not a panic).
- goleak: `TestMain` in `src/signer/main_test.go` runs `goleak.VerifyTestMain`
  across the whole signer suite.

### 5.2 Request-validation table

`TestDaemon_RejectsBadRequests` (`daemon_reject_test.go:28`) is table-driven and
validates, per row: `kind == "sign"`; non-empty `request_id`; non-empty
`commands`; non-empty per-command `cmd`; `0 < ttl_seconds ≤ 300`
(`MaxSigValidity`); and **no unknown JSON fields** (`dec.DisallowUnknownFields()`).
Each row asserts the response is `status:"error"` and the audit record matches.

### 5.3 The cmd layer — fully unprivileged

`src/signer/cmd/sshgate-signer-telegram/main_test.go` (+ `init_test.go`):

- `TestLoadConfig_ValidAndEachMissingField` — writes a temp TOML via a
  `writeTOML(t, …) → t.TempDir()` helper; asserts valid config loads and each
  missing field (`paths.key`, `paths.pubkey`, `paths.audit_log`, `paths.socket`,
  `backend.type`) produces a named error.
- `TestDoInitFlow_DevHappyPath` — `doInitFlow(configPath, /*dev*/ true)` against
  a temp path; asserts on-disk modes (keys 0600/0644, config world-bits off,
  audit dir created) and a `loadConfig` round-trip. `TestDoInitFlow_RefusesExistingConfig`
  pins that a second `--init` refuses to overwrite.
- `TestFlockOrFail_SecondLockBlocks` — first `flockOrFail` succeeds, second
  fails ("another signer instance is running"), release re-allows; lockfile
  carries the PID. This is the single-instance guarantee — a `flock`, not
  systemd.
- `TestBuildBackend_StubAndUnknown` — `buildBackend` returns `StubBackend` for
  type `"stub"` and an `"unknown backend type"` error otherwise.
- `TestAssertNonRoot` — `assertNonRoot()` returns nil when not root and a
  refusal when root (this is how root-refusal is tested *without* being root;
  the four `os.Geteuid()==0` skips here are for perm-enforcement cases).

---

## 6. The approval backends (`src/signer/backend`)

All three HTTP collaborators are faked with `httptest.Server` on loopback — no
network egress:

| Collaborator | Fake | Stand-up func |
| --- | --- | --- |
| Telegram Bot API (`getMe`, `getUpdates`, `sendMessage`, `editMessageText`, `answerCallbackQuery`, …) | `fakeTelegram` | `newFakeTelegram` (`telegram_test.go:79`) |
| OpenAI-compatible LLM (`/v1/chat/completions`) | `fakeChatCompletions` | `newFakeChat` (`explainer_test.go:43`) |
| Hosted v2 signer (`/v1/sign`, `/v1/poll/<id>`) | `fakeServer` | `newFakeServerBackend` (`hosted_test.go:191`) |

Chat-id persistence: `MemChatStore` (in-mem, zero value usable) and
`FileChatStore` on `t.TempDir()` (`chatstore.go`). File tests pin mode 0600 and
atomic write (`TestFileChatStore_SaveSetsMode0600`,
`TestFileChatStore_AtomicWrite_NoTempLeak`).

**Security tests:**

- *`allowed_user_id` pinning* — `TestTelegram_StartFromWrongUserDoesNotCapture`
  (`telegram_test.go:657`): a `/start` from a non-allowed user must NOT capture
  their chat_id (`store.Load()` stays `(0, false)`). The matching positive case
  is `TestTelegram_StartFromAllowedUserCapturesChatID`, and
  `TestTelegram_WrongUserCallbackIgnored` covers approval callbacks from the
  wrong user.
- *Credential redaction* — `sanitiseExplainerErr` (`telegram.go`), tested by
  `TestSanitiseExplainerErr` (`internal_test.go:29`): errors containing bearer
  tokens or `http(s)://…` URLs collapse to `"upstream error"`, so signer-side
  credentials never reach a Telegram DM; plain messages pass through.
- *Explainer fail-open + panic recovery* — the LLM explainer is best-effort:
  `TestTelegram_ExplainerErrorFallsBackToFooter` (an explainer error still
  renders commands + a footer), and `TestRunExplainerRecoversPanic`
  (`internal_test.go:118`) — a `panicExplainer` is caught, `PanicsTotal`
  increments, and an error (not nil) is returned so rendering proceeds. The
  explainer can never take down an approval.
- *`maskUserID`* (`telegram.go`), tested by `TestMaskUserID`
  (`internal_test.go:80`): ≤4 digits fully masked, longer IDs show first-2 +
  stars + last-2 (`12345 → 12*45`); the full id never appears verbatim.

goleak: `TestMain` in `backend/main_test.go` runs `goleak.VerifyTestMain` for
the whole backend suite (the telegram-bot-api shutdown channel is benign).

---

## 7. The MCP sign-client (`src/mcp/sign`)

- `startFakeSigner(t, respond)` (`client_test.go:28`) stands up a Unix listener
  at `t.TempDir()/sock`, reads one JSON request line per connection, calls
  `respond(req)` for the wire response (an empty return → write nothing,
  simulating a hung server), and returns a buffered channel of captured
  requests. Tests assert wire-body fidelity by decoding `req["commands"]` and
  checking the per-command fields.
- `startRawSigner` (`rawsigner_test.go:28`) gives the handler raw byte control
  (write a partial line, no trailing `\n`, then close) to drive the client's
  `bufio.ReadBytes('\n')` EOF path deterministically
  (`TestSign_ReadSideEOF_PartialLine_MalformedResponse`).
- `dialWithCtx` seam (`var dialWithCtx` in `client.go`) lets internal tests inject a
  `writeFailConn` etc. to exercise write-side failures with no real socket.
- Error classification (`client.go`): `var ErrUnreachable` vs
  `var ErrSignerPermission`.
  - `TestSign_UnreachableMissingSocket` — missing socket file →
    `errors.Is(err, sign.ErrUnreachable)`.
  - `TestSign_PermissionDenied_MapsToSignerPermission`
    (`client_permission_test.go:24`) — socket chmod `0000` →
    `errors.Is(err, sign.ErrSignerPermission)`. Guarded by
    `if os.Geteuid() == 0 { t.Skip("running as root bypasses unix-socket permission checks") }`
    because root ignores socket perms.

---

## 8. The MCP tools (`src/mcp/tools`)

### 8.1 Fakes and the real registry

- `fakeSign` (`run_test.go`) implements the `Sign(ctx, requestID, []CmdReq)`
  SignClient surface, recording whether it was called and with what.
- `fakeSSH` (`run_test.go`) implements the `Run(ctx, host, user, port, cmd)`
  SSHRunner surface, returning canned stdout/stderr/exit and recording a
  `callHistory` (used to assert "no dial happened" in pre-flight tests).
- Real registry on `t.TempDir()`: provisioning tests build their paths with
  `provisionMaterials(t)` (`provision_test.go`) and open the registry with
  `registry.New(cfg.ServersPath)` to assert what was registered. Registry
  persistence (atomic write, mode 0600, reload) is itself tested in
  `registry/servers_test.go` (§9).

### 8.2 The `bootstrapSession` seam (gate deploy / provisioning)

Provisioning is the human-only `sshgate add` CLI; there is no `add_server` MCP
tool. The CLI's pipeline is `Provision` in `provision.go`, and the SSH plumbing
it uses still lives in `add_server.go`.

This is the **Pattern B** (interface + factory) seam for the gate-deploy path —
use it as the template for testing any future "do a multi-step thing over SSH"
code:

- Interface `bootstrapSession` (`add_server.go`): `Run` / `Upload` / `Close`.
- Factory `var newBootstrapSession` (`add_server.go`): prod default dials,
  wraps `*ssh.Client` in `sshBootstrapSession`, returns `(session, fingerprint,
  nil)`.
- Fake `fakeBootstrapSession` (`add_server_bootstrap_test.go`): records every
  `Run`/`Upload` in order, can be configured to fail on a command substring or
  upload path, models remote `authorized_keys` so idempotency probes work, and
  captures the rewritten `authorized_keys` bytes for assertion. Installed via
  `installFakeBootstrapSession(t, sess, fp)`, which also captures the
  dial params so tests assert the `ssh.ClientConfig` was correct;
  `installFailingBootstrapDial` makes the dial itself fail.
- `TestProvision_WriteHappyPath` and `TestProvision_ReadOnlyHappyPath`
  (`provision_test.go`) drive the whole Tier-2 and Tier-1 pipelines in memory
  (dial, upload the gate and, for Tier 2 only, `gate.pub`, rewrite the pasted
  plain key line into the forced-command line, verify, register) and assert the
  registry entry's tier and the fingerprint. The Tier-1 test points `gate.pub` at
  a missing file to prove Tier 1 never reads it. Companion sub-seams:
  `dialAgentSock` (`add_server.go`, fake `$SSH_AUTH_SOCK` via `net.Pipe`) and
  `parsePrivateKey` (`add_server.go`, inject a failing parser).

### 8.3 The pre-flight guards

These prove a guard fires before anything is uploaded or registered:

| Test | Guard |
| --- | --- |
| `TestProvision_BadAlias` | invalid alias rejected |
| `TestProvision_AlreadyRegistered` | duplicate alias → "already registered" |
| `TestProvision_WriteRequiresGatePub` | Tier 2 without a staged `gate.pub` fails before any upload |
| `TestBootstrapAuthMethod_EmptyAgentSocket` (`add_server_white_test.go`) | empty `$SSH_AUTH_SOCK` |
| `TestBootstrapAuthMethod_InsecureKeyMode` | bootstrap key with a group/world-readable mode rejected |
| `TestBootstrapAuthMethod_MissingKeyFile` | bootstrap key file missing |
| `TestProvision_VerifyFailureRollsBack` | a failed post-install verify restores the original `authorized_keys` |

### 8.4 Status: permission vs unreachable

`status_permission_test.go` `TestProbeSignerSocket_PermissionDenied`: real
listener at a temp socket, `chmod 0o000`, then `probeSignerSocket` →
`Configured=true`, `Reachable=false`, `Permission=true` (EACCES detected, not
mistaken for a dead daemon). Skip-if-root guarded. The render side of this
distinction is pinned in `src/mcp/format_status_permission_test.go` (§9).

---

## 9. The MCP server / registry / ssh (`src/mcp`, `src/mcp/registry`, `src/mcp/ssh`)

### 9.1 Server wiring — SDK in-memory transport (no TCP)

`connectInProcess` (`server_test.go:58`) wires the server over
`mcpsdk.NewInMemoryTransports()` (line 61) — channel-based JSON-RPC, no socket.
`connectAllTools` (`server_alltools_test.go:38`) exercises the non-`run`/`run_batch`
tools through the SDK using local shim handlers: the thirteen agent tools are
`list_servers`, `status`, `ping`, `revoke_server`, `run`, `run_batch`,
`request_grant`, `revoke_grant`, `list_grants`, `update_gate`, `transfer`,
`await_approvals`, `list_pending_approvals` (`mcp.ToolName*`). Provisioning is
the human-only `sshgate` CLI and is deliberately not an agent tool. The
authoritative "exactly these tools are registered" guard drives the real
`Serve()`: `TestServe_RegistersExactlyAgentTools` (`server_test.go`). goleak runs
via `TestMain` in `server_test.go:26` (the server spawns goroutines, so the
helper waits for counts to settle).

### 9.2 White-box format tests

In `package mcp` (not `mcp_test`) so they reach unexported helpers directly —
no production seam added:

- `format_internal_test.go` `TestFormatStatusSummary_Branches` — the three
  mutually-exclusive signer branches: reachable / not-configured (Tier 1) /
  configured-but-unreachable (Tier 2 down).
- `format_status_permission_test.go` `TestFormatStatusSummary_Permission` — a
  permission-denied socket renders the actionable "sshgatesigner group /
  relaunch / NOT a dead daemon" guidance and must **not** say `UNREACHABLE`.

### 9.3 SSH client — real in-process sshd on loopback

`src/mcp/ssh/client_test.go` uses a real SSH protocol exchange against an
in-process server: `testServer` (`client_test.go:36`) listens on
`127.0.0.1:0` (TCP loopback), accepts pubkey auth against a supplied key, and
runs commands via a handler. This is loopback, not network — still in the unit
gate. goleak via `TestMain` (`client_test.go:28`). known_hosts tests
(`known_hosts_test.go`, `_edge_test.go`) use real files on `t.TempDir()` —
`TestTOFU_FirstContactAppends` writes via `TOFU(khPath)` and asserts mode 0600;
the edge file has an `os.Geteuid()==0` skip for a perm case.

### 9.4 Registry

`registry/servers_test.go` (+ `_edge_test.go`) exercises `registry.New` on
`t.TempDir()/servers.json`: missing file → empty, JSON round-trip, atomic
persist at mode 0600, reload-after-`Add`. The edge test has an
`os.Geteuid()==0` skip for an unwritable-dir case.

---

## 10. Running & CI conventions

- **`-count=1`** — defeat the test cache when you actually want to re-run (the
  cache will report `(cached)` otherwise). Use it whenever you are verifying a
  change.
- **`-race`** — run before merge. It needs CGO (a C toolchain). This is the
  Makefile `test:` target and is part of `make preflight`. Plain `go test ./...`
  stays CGO-free for machines without a C toolchain.
- **skip-if-root** — permission-rollback / perm-enforcement tests can't assert
  anything meaningful as root (root bypasses unix mode bits), so they
  `if os.Geteuid() == 0 { t.Skip(...) }`. Present in: `sign/client_permission_test.go`,
  `tools/status_permission_test.go`, `tools/run_batch_guards_test.go`,
  `signer/cmd/.../main_test.go` (×4), `backend/chatstore_extra_test.go`,
  `mcp/cmd/.../main_known_hosts_test.go`, `registry/servers_edge_test.go`,
  `ssh/known_hosts_edge_test.go`. Run the suite as a non-root user to actually
  exercise these.
- **goleak** — `TestMain` runs `goleak.VerifyTestMain(m)` for the packages that
  spawn goroutines: `src/signer` (`main_test.go`), `src/signer/backend`
  (`main_test.go`), `src/mcp` (`server_test.go`), `src/mcp/ssh`
  (`client_test.go`). If you add goroutine-spawning code to one of these
  packages, expect goleak to catch leaks.

**Keeping a new package no-sudo** (checklist):

1. All filesystem under `t.TempDir()` — never a fixed path, never `$HOME`.
2. All sockets Unix-domain on `t.TempDir()`, or loopback `127.0.0.1:0`.
3. Any HTTP collaborator → `httptest.Server`; any in-process RPC → SDK in-memory
   transport.
4. Indirection you must control → a package-var seam (Pattern A) or interface +
   factory (Pattern B), swapped only in `_test.go`. **Never** make a trust-anchor
   location env-overridable (§2.3).
5. Perm-enforcement assertions → guard with `os.Geteuid()==0` skip.
6. Need to refuse-as-root? Test the refusal function (`assertNonRoot`-style),
   don't become root.
7. No `sqlite3` cgo driver — use `modernc.org/sqlite`.
8. Verify with `CGO_ENABLED=0 go test -count=1 ./yourpkg/...`.

---

## 11. The integration / e2e boundary

Docker-backed tests live in `internal/redteam/tripwire_live_test.go` and
`tests/integration`, behind `//go:build integration` (e.g. `e2e_test.go`,
`phase2/3/4_test.go`, `async_e2e_test.go`, `helpers_test.go`, `setup_test.go`).
`async_e2e_test.go` (C5a) exercises real `sshgate-executor` (untagged and
`-tags=sshgate_faults`), dual `sshgate-mcp` stdio processes, a real v2 signer
daemon, and real `sshd` across E70 isolation, OQ2 refusals, SIGKILL
`indeterminate` recovery, all four fault cuts, drop-once retry idempotency, and
SIGTERM mid-notification. Run `go vet -tags integration ./...` in addition to
`make vet` (E58) because plain `go vet` skips integration-tagged files.

What the `tests/integration` suite needs and proves (per
`tests/integration/README.md`): a throwaway
`linuxserver/openssh-server` container (rootless, pubkey auth, host port 2222),
that a real `ssh` client connects to, so SSHGate is exercised end-to-end —
deploy the gate over real SSH, run a read, and confirm write-denial against live
`sshd`. Keys are generated into `fixtures/keys/` (empty-but-`.gitkeep` in git)
at setup and deleted at tear-down.

The red-team live test drives its own disposable target on that same default
host port and verifies the filesystem write tripwire. The two package groups
therefore run serially and uncached in the release gate.

The end-to-end tests of the server list, the read lease, the AI check and an agent's own requests in
`tests/integration` (`serverlist_linux_test.go`, `servers_command_linux_test.go`,
`read_lease_linux_test.go`, `ai_check_linux_test.go`, `ask_linux_test.go`) need unprivileged user namespaces so each
test host gets its own `/etc/ssh`; the last three also need `sshd` and `ssh`, which they run
without root, and `ask_linux_test.go` needs `ssh-agent`, `curl` and `jq`. That one runs the
ssh configuration and the commands of `docs/install-step-by-step.md` as they stand there. They skip themselves when user namespaces are
restricted (as on stock Ubuntu 24.04, where the `integration` CI job runs). The
`server-list` CI job switches the restriction off on its runner, runs them, and
fails if one is missing from the results or was skipped. By hand, on a Linux host
with unprivileged user namespaces:

```sh
go test -tags=integration -race -count=1 -v ./tests/integration -run 'TestServerList|TestServersEnroll|TestServersLease|TestAdd|TestReadLease|TestAsk|TestAICheck'
```

The pages of the hosted signer have a test in a real browser,
`hosted_browser_linux_test.go`: sign-in with a code and with a passkey, enrolling a
server, approve, deny, deny all, revoke, two approvals, and the sign-ins and requests
that must fail. It fails on a browser error, a CSP violation, or a page that is wider
than a phone. It needs Chromium, Docker and about seven minutes, so it runs only when
asked for, and no CI job runs it. Run it before a release and after a change to
`pkg/signerkit/hosted/refapp`:

```sh
SSHGATE_BROWSER=1 go test -tags=integration -count=1 -timeout 20m -v ./tests/integration -run TestHostedBrowser
```

The full list of make targets is the table in §0.

---

### 11.1 Installed user journey

Run `JOURNEY_ALLOW_PRIVILEGED=1 make test-journey` only on a disposable amd64
Linux VM with Docker Compose and cgroup v2, without host secrets. The privileged
controller can access host disks. Commit the candidate before acceptance: the
installer uses bundled HEAD, not uncommitted production changes. The same opt-in
is needed for `make e2e`, which now includes this target.

Preparation uses the network; execution uses only an internal Docker network
and fake Telegram on controller loopback. The journey covers installation,
Tier-1 refusal, v2 durable approvals (mandatory `reason`, handle-addressed
cards, `client-reported` terminal card edits), immediate and >300s late async
approval via `sshgate-executor` (`dbus-user-session` user service), OQ2
`async+reveal` rejection, denial, expiry/post-expiry taps, durable signer and
MCP restarts, and secret transfer. It asserts classifier fallback, not kernel
jail coverage. Missing infrastructure fails rather than skips. Verify syntax
locally without running privileged Docker via `go vet -tags=journey ./tests/journey/...`
and `go test -race ./tests/journey/faketg/... ./tests/journey/...`.

The `journey` CI job runs every PR and push on Ubuntu 24.04, with a 28-minute
combined preparation/test step inside a 40-minute job. The suite's own go test
timeout is 20 minutes, so it fires before the step limit and its stack dump
reaches the log. Checkout and Go setup are capped at 2 and 3 minutes, teardown
at 3, and artifact upload at 1. Evidence is written incrementally, so a killed
run still leaves it. The script stages modules,
the toolchain and fake API binary, then builds the image before running tests;
its temporary state and cleanup trap span both phases. Require it in branch protection. Only Go modules
and build results are cached by OS/arch/toolchain/`go.sum`, never installed state.
`JOURNEY_ARTIFACT_DIR/main-evidence.json` and `main-evidence.jsonl` hold bounded
(8 MiB), redacted evidence; CI uploads only these files on failure, with
seven-day retention. No keys, tokens,
secret fixtures or raw journals are uploaded. Evidence is collected before
teardown; the runner traps exits and CI always attempts leftover cleanup.

See [E2E-TEST-STRATEGY.md](E2E-TEST-STRATEGY.md#installed-user-journey-disposable-runner-only)
and [the fixture guide](../tests/journey/fixtures/README.md) for the full contract.

---

## 12. The kernel read jail test system

The read jail (`src/gate/confine/`, see [THREAT-MODEL.md](THREAT-MODEL.md)) is
tested outside the unit gate, because its tests build real namespaces, mounts,
Landlock rulesets and seccomp filters. They are tagged `jail_e2e` and run only
through the make targets below. The rules every jail test follows are in
[BUILD-PLAN.md](BUILD-PLAN.md) §"Test-system rules"; this section is how to run
them.

### 12.1 What you need

- **Non-root lane (`make test-jail`):** Linux on amd64 with unprivileged user
  namespaces that can mount (on Ubuntu 24.04 that means
  `kernel.apparmor_restrict_unprivileged_userns=0` or an AppArmor profile for the
  test binaries), Landlock, seccomp, `/dev/fuse` and `fusermount3`, at least two
  CPUs, a live system bus at `/run/dbus/system_bus_socket`, both `dash` and
  `bash`, and a C compiler (`cc`): the daemon-read legs build
  their test clients from `src/gate/cmd/sshgate-gate/testdata/lane2client`. The
  `docker` client at `/usr/bin/docker` (no daemon needed) for
  `TestLane2DockerHostContact`, which checks it dials exactly the admitted socket. The
  CI workflow `.github/workflows/jail.yml` shows a complete runner setup.
- **Root lane (`make test-jail-root`):** everything above, run as root, plus
  systemd, `systemd-mount`, loop devices, `losetup`, `mkfs.ext4`, `binfmt_misc`,
  `useradd` and `userdel`, and host `CAP_SYS_NICE`. **Use a disposable VM or
  runner, never a production host:** the fixtures create users, mounts and loop
  devices.
- **Crash legs** need a hard core-size limit of unlimited and a `core_pattern`
  that names a file in the working directory (for example `core.%p`) or a pipe
  handler. Socket handlers are outside these legs.

The targets fail rather than skip: any `--- SKIP`, a missing test, a missing
`PASS` line for a required test, or a missing fixture prerequisite (reported as
`SETUP:`) fails the run. Outside CI, a missing optional observer (for example no
FUSE) is reported `NOT-APPLICABLE`; with `SSHGATE_JAIL_CI=1` it fails.

### 12.2 Running it

```sh
make test-jail                         # acceptance matrix, non-root lane
sudo make test-jail-root               # same, root lane (disposable host)
make test-fidelity-smoke               # jailed vs unjailed ps/top/pgrep/ss
make test-jail-mutate MUTATE=P-LL-FS   # mutation proof for one protection
make test-jail-mutate                  # every mutation set (slow)
```

`make test-jail` runs three groups and requires each to pass: the jail matrix in
`src/gate/confine` (with the untagged registry and table tests), the executor's
real-effect tests in `src/gate` (`TestExecWithRedactionConfine*`), and the gate
binary's read-path tests in `src/gate/cmd/sshgate-gate` (for example
`TestGateBinaryJailedRead`, which drives a forced-command read through the real
gate binary and checks that an unpinned jailed read gets no INET socket), the
read router's decision tables (`TestPhase2Tables`) and its gate legs
(`TestJailMatrixPhase2`, `TestGateBinaryNetworkPin`), the in-process read's
recorded seal (`TestInProcessReadLeavesDumpable`), the `SSHGATE_JAIL` verb through
the real binary (`TestGateBinaryJailVerb`), and the real binary's `gate doctor`
rehearsal and `--pin` on the host (`TestDoctorRehearsalRealHost`), the seal's
documented residual (a same-uid process outside the jail still reaches the jailed
command, `TestSealResidualJailedCommandReachable`), and the jailed
daemon-read rows that need a working jail (`TestLane2HeldFDsClosedJailed`,
`TestLane2DockerHostContact`). The two tests that prove
classifier-only reads on a host with Ubuntu's AppArmor userns restriction
(`TestRunReadClampHostRunsClassifierOnly`, `TestGateBinaryClampHostClassifierOnly`) are not
in this target, which needs a working jail; `make test` runs them, and CI requires them to pass
on `ubuntu-latest`. It
then checks the combined log against the case manifest (see 12.4).

Phase-4 decision legs run under `TestPhase4Tables/{native,abi1}` and effect legs under
`TestJailMatrixPhase4/{native,abi1}`. Their manifest is `proof_cases_phase4_test.go` and
protections are in `phase4_registry_test.go`, both in `src/gate/confine`. The renamed
`G-NET-NO-FALLBACK` and `G-NET-UNMET` legs remain under `TestJailMatrixPhase2/{native,abi1}`;
they now use real signed grants. `TestGateBinaryNetGrant` uses the production gate and
host-key loader: unjailed controls can change a file and connect to loopback; jailed grant
and envelope reads cannot change the file, and only the grant connects on an unpinned host.
The runner requires PASS lines for both Phase-4 roots and this binary test. Both non-root and root Phase-4/6/7 lanes and FUSE legs are verified across the VM matrix.

Some fast checks need no jail at all:

```sh
go test -race -count=1 ./src/gate/confine/... -run 'Registry|Phase1|Harness|Judge|Smoke|Projection'
go test -race -count=1 ./src/gate/confine/testdata/fuseioctl   # the test FUSE daemon's protocol
go test -race ./src/gate/confine/testdata/probe                # io_uring completion tests
make selftest-testjail selftest-jailmut
```

The `testdata` packages are not discovered by `go test ./...`, so run them
explicitly when you change them.

### 12.3 The mutation proof

Every protection in the jail (a mount flag, a Landlock right, a seccomp rule, a
self-check, a cleanup step) has an ID such as `P-LL-FS` in the registry
(`src/gate/confine/protections_test.go`; 222 protections today) and a hook,
`jailmut.On("P-LL-FS")`, at the exact line that applies it. In a normal build the
hook is a constant `false` and does nothing. `make test-jail-mutate
MUTATE=P-LL-FS` rebuilds the tests with the `jail_mutation` build tag and that ID
switched on, which removes exactly that protection, then runs the tests
registered for it, once at the host's native Landlock ABI and once forced down to
ABI 1. With no `MUTATE`, it runs every registered set.

A protection counts as proved only if removing it makes a named test observe the
effect it was there to stop. For example, with `P-LL-FS` removed, the
`L-FIFO-WRITE` leg writes into a named pipe from inside the jail and a reader
outside must report the byte as `delivered`; with the protection in place the
same write gets `EACCES` and zero bytes. The judge accepts a run only if the test
passes, `go test` exits 0 and the reported markers are exactly the expected ones;
anything else (a crash, a `SETUP:` or `UNEXPECTED:` line, a missing marker) is a
failure, never a detection. Where several walls stop the same effect, the set
removes all of them together, and removing one alone must either trip a
self-check or leave the effect blocked by the others. Release binaries must
carry no hooks: `make release-gate` refuses a binary built with the mutation tag,
and `TestDistGateHasNoMutationBuild` checks the committed one.

### 12.4 Lanes, CI mode and the phase-end gate

- **Local runs omit what they cannot show.** Root-only legs are declared
  omissions in the non-root lane, and non-root-only legs (`G-GATE-SEAL`: a capless
  root process cannot reach even an unsealed root gate) in the root lane. Some controls (among them the socket-family
  sweeps, the module-autoload control, the crash legs and some cover fixtures)
  run only with `SSHGATE_JAIL_CI=1`. In a mutation run, a set with no remaining red
  leg prints `NOT-RUN`; a step's commit names those sets, and they must be red in
  the phase-end run.
- **Proof records.** Each test case declares what it must show (an unjailed
  control, the jailed attempt, the outside observation) and prints exactly one
  `PROOF-COMPLETE` line when it finishes. `PROOF-OMITTED` needs a declared reason
  (CI accepts only lane reasons) and `PROOF-RESIDUAL` must name an accepted
  residual from `harness.DocumentedResiduals` (each tied to THREAT-MODEL). A
  case's `ResidualABIs` fixes, on the host that judges it, which lanes report a
  residual instead of completing: for example the daemon-read socket pin is a
  residual in the ABI-1 lane and natively below Landlock ABI 9. A residual in any
  other lane, a completion in a residual lane, or a residual where a mutation
  was expected to show its effect fails the run. `make test-jail` and `make test-jail-root` check their logs against
  the case manifest, so free-text omissions give no coverage.
- **Phase-end gate.** On a disposable runner, run both lanes in CI mode and keep
  their evidence:

  ```sh
  SSHGATE_JAIL_CI=1 make test-jail JAIL_BASELINE=/tmp/jail.json
  SSHGATE_JAIL_CI=1 make test-jail-mutate JAIL_PROOF_LOG=/tmp/jail.json MUTATION_REPORT=/tmp/nonroot.json
  # same two commands as root, with test-jail-root and /tmp/root.json
  make test-jail-mutate MUTATION_UNION=/tmp/nonroot.json,/tmp/root.json
  ```

  `JAIL_BASELINE` is written only when every invocation and proof check passed,
  with a `.status` companion; the importer rejects plain verbose logs. The union
  passes only if every registered leg has its expected outcome in every lane
  where it is eligible, every protection is red at each ABI in at least one of
  its sets, every manifest case completed (or is an accepted residual), and no
  omission is left. A single lane's `NOT-RUN` lines are expected: some sets stay
  green on purpose because another protection still blocks the effect.

Notes on specific legs:

- **`L-RETUNE`** needs at least two allowed CPUs; `L-RETUNE-SETPARAM` needs host
  `CAP_SYS_NICE`. The root lane uses disposable users for the retune and process
  limit controls.
- **Lifecycle.** `L-LIFECYCLE` and `TestExecWithRedactionConfineLifecycle` cover
  detached children, nested subreapers, repeated forking during teardown, shim
  `SIGTERM`/`SIGKILL`, cancellation and inherited output pipes. Cleanup is best
  effort (five-second retry, then one `gate-jail: cleanup: <reason>` stderr line
  and the audit's `cleanup_error` field); the command's exit status is kept.
- **Fidelity.** `make test-fidelity-smoke` repeats each jailed `ps aux`,
  `top -bn1` and `pgrep` observer 20 times per ABI against an owned, uniquely
  named process. `pidof` by executable path is expected to fail in the jail
  (`PIDOF-EXE-DENIED`: the user namespace denies `/proc/<pid>/exe`); matching by
  name must still find the process. Listening and bound sockets in `ss` must match
  the unjailed controls.
- **The shim-seal mutations** are expected to stay green on their own (each
  leaves the other wall intact), so the runner prints `NOT-RUN` for them; the
  union gate checks their green outcomes.
- **Logs.** Human-readable logs are rendered from `go test -json`; the JSON events
  stay the authority for pass/fail.

---

## 13. Working in parallel worktrees

v0.2 was built by several lanes at once, each in its own git worktree on its own
branch, with one person reviewing, committing and merging. These habits kept
that safe. They apply to anyone who runs tests from more than one worktree.

### 13.1 One test run at a time: the shared lock

Some tests are not safe to run side by side on one machine: integration and e2e
own host port 2222, several tests are timing-sensitive under load, and a full
`-race` run uses every CPU. So every `go test`, `make test*`, `make preflight`
and `make test-integration` runs under `flock` on one lock file that every
worktree sees. The approval spec (§0.3) calls it `$LOCK`. All worktrees of a
clone share the git common directory, so that is a good place for it:

```sh
LOCK="$(git rev-parse --path-format=absolute --git-common-dir)/sshgate-test.lock"
flock "$LOCK" go test -race -count=1 -timeout 30m ./src/mcp/...
```

- **Hold it briefly.** At most about 15 minutes per run. Split a slow package
  with `-run` (for example by the first letter of the test name) and give each
  run `-timeout 30m`. Some packages take far longer under `-race` on a loaded
  machine; `make test`'s per-binary timeout is 60 minutes.
- **Never time out the wait.** Don't put a timeout on getting the lock and don't
  cancel a queued run: a long wait is normal on a busy machine, and a run that
  skips the lock spoils everyone else's results.
- **Build outside the lock.** `go vet`, `go build` and `go test -c` need no lock.
  Point every worktree at one `GOCACHE` so each does not rebuild everything.
- **No artificial load** (busy loops to reproduce a flake) while others are
  testing.

### 13.2 Frozen selectors

Some tests pin bytes that other programs depend on: socket and envelope
goldens, the audit event JSON, the hosted wire, the migration ledger and the MCP
tool list. They may change only where the spec names the change, and the commit
then names the test and the ruling behind it. Run them by name after every
change that could reach them, so a reviewer sees the proof:

```sh
# FROZEN-LOCAL
flock "$LOCK" go test -count=1 -run 'TestSocketGolden_|TestEnvelopeGolden_|TestSignerSeam_|TestOrdinaryAuditEventJSONRemainsByteFrozen|TestBaseManifest' ./pkg/signerkit/ \
  && flock "$LOCK" go test -count=1 -run 'TestDaemon_' ./src/signer/ \
  && flock "$LOCK" go test -count=1 ./src/sigwire/...
# FROZEN-HOSTED
flock "$LOCK" go test -count=1 -run 'TestWireFrozen_|TestUnit3WireRatchet|TestDirtyPolicyPaths|TestOrdinaryDirtyPath|TestPolicyMachine|TestMigrationLedger' \
  ./pkg/signerkit/hosted/ ./pkg/signerkit/sqlitestore/
# FROZEN-MCP
flock "$LOCK" go test -count=1 -run 'TestServe_RegistersExactlyAgentTools|TestNewDenial_ShapePinned|TestSignTimeoutOutlastsSignerHandler' ./src/mcp/...
```

The list is owned by
[approval-lifecycle-spec.md](plans/v0.2/approval-lifecycle-spec.md) §0.8,
together with the STD set run on every change and the PHASE-END set (STD, the
three selectors, then `make preflight`). If they ever differ, the spec wins.

### 13.3 Mutation proofs: overlays only

A test that guards a rule is proven by breaking the rule and watching that test
fail. Never edit a source file in place to do it: a forgotten edit gets
committed, and other worktrees' runs can pick up the mutant. Write the mutated
file somewhere else and hand Go an overlay that maps the real path to it:

```sh
# $M is a scratch directory outside the repo
cp src/x/file.go "$M/file.go"            # then break one rule in $M/file.go
printf '{"Replace":{"%s":"%s"}}\n' "$PWD/src/x/file.go" "$M/file.go" > "$M/overlay.json"
go vet -overlay "$M/overlay.json" ./src/x/                      # the mutant must build
flock "$LOCK" go test -count=1 -overlay "$M/overlay.json" -run 'TestTheGuard' ./src/x/
```

- A mutant counts as caught only when the named test fails on the assertion it
  exists for. A build error or an unrelated failure is not a catch.
- An overlay changes what Go compiles, `//go:embed` files included, but not a
  file a test reads at run time. A test that scans source at run time must take
  the overlay too (`SSHGATE_TEST_SOURCE_OVERLAY` in
  `src/signer-server/cmd/sshgate-signer-server/diagnostic_closure_test.go`).
- **Re-runnable sets.** `scripts/srcmut` re-runs declared mutants
  (`make test-srcmut SRCMUT=<IDs>`; sets in `scripts/srcmut/sets/`;
  `make selftest-srcmut` checks the harness). It refuses a patch target that
  differs from HEAD, so it cannot run on uncommitted work: commit first, or run
  it in a scratch clone with the work committed there. It patches only `.go`
  files that are in the test binary, so anything else stays a recorded overlay
  run. A lane proves its rules with recorded overlay runs; the durable srcmut
  set is added when the lane merges.
- `scripts/srcmut/sets/v04-hidden-code.json` holds the mutants of what a display may hide of a
  command or a path (`SRCMUT=P-HID`). The commands are in `src/redact/testdata/commands.json`,
  for the tests of every card; `TestHiddenValueNeverRuns` runs random accepted commands in a
  real shell and checks that no hidden word of them ran as a program.
- The kernel jail has its own mutation harness (§12.3).

### 13.4 The lane rhythm: one commit, then stop

- A lane's plan is cut into small commits, each green on its own.
- After each commit's worth of change the lane runs its gates: build, vet, the
  `-race` tests of the packages it touched, the frozen selectors that apply, and
  its mutants. Then it **stops** and reports: the files changed, what each step
  became, the exact commands with pass or fail, and every departure from the
  spec or the lane contract with its reason.
- The reviewer reads the diff, re-runs the gates, and only then commits. A
  departure is accepted or overruled at that stop. One that changes a contract
  is recorded in [wave3-gap-rulings.md](plans/v0.2/wave3-gap-rulings.md); one
  that does not goes in the commit message.
- The next commit starts only after that. A lane never commits, merges or
  rebases on its own.

### 13.5 Chunk reviews before merge

- After a chunk of a lane's commits (for example c1-c4), a fresh review reads
  the whole chunk against the spec before it merges. A chunk on a trust boundary
  (approvals, sign-in, signatures) gets two independent reviews.
- Findings come back as one fix round, its own commit, and the fix round is
  checked again.
- Lanes merge into the integration branch one batch at a time. After each batch,
  the full `-race` suite runs once over every package (one package per lock
  hold), with the frozen selectors.
- Review reports stay out of the repo, which is public. What they decided goes
  in: rulings in `wave3-gap-rulings.md`, design changes in the plan they change.

---

## Section index

0. Quickstart — everyday commands and every make target
1. The no-sudo mandate & why
2. The fake / seam catalogue (collaborator map, the two seam patterns, the
   trust-anchor env-override rule)
3. Pure modules — `classify` (corpus + the two fixed bypasses) and `sigwire`
   (the golden lock)
4. The gate — `gateDirFn`/`homeDirFn` seam, exit-code mapping, unsigned-admin
   guard, replay semantics, the `/bin/sh`+coreutils caveat
5. The signer daemon + cmd — doubles, validation table, unprivileged cmd layer
6. The approval backends — the 3 httptest fakes, chat stores, security tests
7. The MCP sign-client — fake/raw signers, `dialWithCtx`, error classification
8. The MCP tools — fakes + real registry, the `bootstrapSession` seam, pre-flight
   guards, status permission-vs-unreachable
9. The MCP server / registry / ssh — SDK in-memory transport, white-box format
   tests, real loopback sshd
10. Running & CI conventions
11. The integration / e2e boundary
12. The kernel read jail test system — requirements, targets, the mutation proof,
    lanes and the phase-end gate
13. Working in parallel worktrees — the shared test lock, frozen selectors,
    overlay-only mutants, the one-commit-then-stop rhythm, chunk reviews
