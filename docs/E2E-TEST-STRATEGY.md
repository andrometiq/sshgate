# SSHGate end-to-end test strategy

This is the standing verification strategy for SSHGate. Run it as a gate, not
as an afterthought:

| When | Command | Needs |
| --- | --- | --- |
| **Before every push** | `make preflight` | nothing special |
| **After a large build / before a release** | `make e2e` | disposable amd64 Linux host, Docker Compose, cgroup v2 |
| **After any change to the gate's read path or the jail** | `make test-jail` (+ the jail checks below) | a Linux host with unprivileged user namespaces and Landlock |

All three are real gates. A green `preflight` is the bar for pushing; a green `e2e`
is the bar for declaring a build done or cutting a release; a change that
touches the kernel read jail also needs the jail checks, because neither
`preflight` nor `e2e` runs them. Don't push on a red
preflight, and don't claim an install/feature works end-to-end without an `e2e`
run (the Docker layer is where "deploy the gate and run a command over real SSH"
is actually proven).

## `make preflight` — before every push (fast, no Docker)

The current target requires all of these checks:

1. `make vet` — `go vet ./...`.
2. `make test` — `go test -race ./...` (the full unit + in-process suite,
   including the in-process MCP-client tests that prove the tool surface
   actually serves).
3. `make test-refapp-js` — Node's test runner over the hosted WebAuthn browser
   adapter. Node is required for this gate.
4. `make gitleaks` — scans the commits about to be pushed (`origin/main..HEAD`)
   for secrets. Scanning the push delta (not full history) keeps intentional
   fake-secret test fixtures on other branches from failing an unrelated push.
   Install gitleaks before pushing; the target warns loudly if it is absent.
5. `make build` — a clean `go build` of every binary.
6. `make verify-darwin-build` — cross-compiles the laptop binaries and
   `sshgate-signer-server` for `darwin/amd64` and `darwin/arm64` so Linux-only
   symbols cannot silently break macOS installs.
7. `make verify-dist` — the fast verified-release-channel checks: the committed
   `dist/gate` binary still matches its published `.sha256`, and `VERSION` is a
   single clean line. (The reproducible source↔binary rebuild is CI's job —
   `verify-gate.yml`.)
8. `make verify-versions` — builds the MCP, local Telegram signer, and hosted
   signer (plus the Linux executor) with their release stamps and confirms each
   `--version` equals `VERSION`.
9. `make verify-repro` — builds the gate twice with the shared flag set into
   throwaway paths and fails if the two hashes differ, catching flag-set
   nondeterminism regressions before push.
10. `make verify-no-sqlite-local` and `make verify-no-humanauth-local` — confirm
    the local Telegram signer does not link the hosted SQLite or WebAuthn/TOTP
    stacks.
11. `make verify-gate-closure`, `make verify-mcp-closure`,
    `make verify-lifecycle-closure`, and `make verify-executor-closure` — TCB
    import-graph checks keeping approval lifecycle, `signerkit`, SQLite, and
    human-auth packages out of binaries that must not link them.

## `make e2e` — after a large build / before a release (needs Docker)

Runs everything in `preflight`, then:

12. `make test-integration` — `go test -count=1 -p=1 -race -tags=integration
    ./internal/redteam ./tests/integration/... -timeout=1200s -v`. It runs
    uncached and serially because both package groups own host port 2222; they
    cannot safely run in parallel. It boots a real `linuxserver/openssh-server`
    container and exercises the full
    path: the provisioning logic (`tools.Provision`, the shared core the human
    `sshgate` CLI drives) deploys the gate over SSH, a read command streams back,
    a write is denied at the gate (read-only / Tier-1), and the signed/Tier-2
    paths where present. This is the load-bearing "it actually works" layer.
    It does **not** prove the kernel read jail: the container is not set up to
    give the gate unprivileged user namespaces, so reads there may run
    unconfined. The jail has its own checks, below.
13. `make smoke` — `scripts/smoke-fresh-install.sh`. The headless fresh-user
    regression: spawns `sshgate-mcp` with an empty `HOME` (no config, no key)
    and asserts it reaches `ready` instead of hard-exiting. Guards the
    chicken-and-egg bug where the server refused to start before `/sshgate:setup`
    created the key, leaving a fresh read-only user with a dead tool surface.
14. `make test-journey` — `scripts/test-journey.sh`, the installed user journey
    described below. Missing infrastructure or a scheduled scenario is a failure.

## Installed user journey (disposable runner only)

On an amd64 Linux VM with Docker Compose and cgroup v2, commit the candidate first:
installation uses a bundle of HEAD, while host tests use the working tree. Run:

```sh
JOURNEY_ALLOW_PRIVILEGED=1 make test-journey
# The full release gate needs the same disposable host and explicit opt-in:
JOURNEY_ALLOW_PRIVILEGED=1 make e2e
```

The controller runs privileged Docker and passwordless sudo; it can access host
disks. Use a disposable machine with no secrets, never a persistent developer
host. Preparation downloads the pinned Ubuntu image, Go toolchain and modules;
execution uses an internal Docker network, no published ports and offline Go.
The real systemd signer talks only to a loopback fake Telegram API. No real
Telegram account or external assessment provider is used.

The journey covers fresh installation, candidate Tier-1 diagnosis and unsigned-write
refusal before signer installation, immediate approval, late batch approval,
denial/replay, expiry and rejected post-expiry taps,
signer restart and two-server secret transfer. It checks target effects, cards,
audits and secret non-disclosure. Published and candidate gate hashes are checked
separately; `dist/gate` is never rewritten. Targets deliberately report
`enforcement=classifier`; this does not prove the kernel jail.

The `journey` job in `tests.yml` runs on every PR and push (including main), with
no path filters, read-only permissions and no secrets, on `ubuntu-24.04`.
Configure branch protection to require `journey`; workflow YAML alone cannot
make a status check required. The job explicitly opts into the privileged rig,
allows 28 minutes for preparation plus tests in `make test-journey` within a
40-minute job; the suite's own go test timeout is 20 minutes, so it fires first.
Checkout, Go setup, teardown and upload have explicit caps. Evidence is written
incrementally as JSON lines, so a killed run still leaves it. Sensitive field
values are redacted with their key context, including nested objects. Each
serialized record is limited to 1 MiB both before and after scrubbing. Transfer
results reject extra top-level metadata, and leak checks include integer byte
arrays. It never reruns a failure automatically. Go module/build caches are keyed by OS,
architecture, toolchain and `go.sum`; installed state is never cached.

Set `JOURNEY_ARTIFACT_DIR` to retain the collector's redacted, at-most-8-MiB
`main-evidence.json` and `main-evidence.jsonl` before teardown. CI uploads only
these files on failure for seven days, excluding keys, tokens, secret fixtures
and raw journals. An early
setup failure may have no evidence file. Shell traps remove containers, volumes
and the per-run image; an always-run CI step also removes leftover journey
resources after interruption. Runner disposal remains the final boundary if the
job is forcibly terminated before cleanup can finish.

Release acceptance requires two consecutive green local and CI runs within the
20-minute budget, plus an outside tester's cold install from the README.
See [the fixture guide](../tests/journey/fixtures/README.md) for prerequisites
and [the journey contract](../tests/journey/README.md) for the fake API.

## Kernel read jail checks (Linux host with user namespaces + Landlock)

The read jail (`src/gate/confine/`) can only be proven on a host that can
build it. These targets fail on any skipped test, so a host without the
features reports failure, not a false green.

- `make test-jail` — the jail's acceptance matrix, plus the gate tests that
  run a real forced-command read through the jail and check that a jail
  setup failure denies the read. CI runs it in its own job
  (`.github/workflows/jail.yml`), which first probes that the runner can
  create and mount in a user namespace and fails if any leg was skipped.
- `make test-jail-root` — the same matrix run as root (run it with `sudo`),
  for a server whose SSH user is root.
- `make test-jail-mutate MUTATE=<ids>` — mutation proof: each ID removes one
  jail protection (222 in all) and a named test must catch the change. Run
  the IDs a change touches.
- `make test-fidelity-smoke` — runs common read commands (`ps`, `ss`, `df`,
  `git`, `journalctl`, …) inside the jail and checks each one either behaves
  as on the host or differs only in the recorded, expected way
  (`tests/testdata/fidelity-expected-smoke.txt`).
- `make release-gate` then `make verify-dist` — `release-gate` is the only
  target that rebuilds the committed `dist/gate/` binary (with the pinned
  toolchain, and it checks the binary carries no mutation hooks);
  `verify-dist` confirms the committed binary matches its `.sha256`.

## What can't be headless — the manual fresh-user install check

The journey drives the installer and human provisioning CLI in its disposable
fixture. The real Claude Code plugin + slash-command layer (`/plugin install`,
`/sshgate:setup`) still needs a manual client check. After changes to the install
flow, the binaries, or the MCP startup,
do one real fresh-user pass on a clean machine (or a throwaway user / container)
and confirm the **Tier-1 read-only** path end-to-end:

1. `go version` ≥ 1.26 (the first build downloads the go1.26.12 toolchain
   pinned in `go.mod` if needed); `git clone`; `make install-local`; confirm
   `command -v sshgate-mcp` resolves on `$PATH`.
2. `/plugin marketplace add <clone>`, `/plugin install sshgate@sshgate`, then
   **fully quit and relaunch Claude Code** — `/reload-plugins` activates the
   slash commands but does NOT spawn the stdio MCP server; only a fresh start
   does. After relaunch, run `/mcp` and confirm the `sshgate` server is
   connected and its tools appear (the MCP server must come up even though no
   key exists yet — this is what `make smoke` guards headlessly).
3. `/sshgate:setup` → Tier 1. Then provision a server by hand against a
   reachable Linux box: `sshgate pubkey`, paste the line into the target's
   `~/.ssh/authorized_keys`, then `sshgate add <alias> <user@host> --read-only`
   — confirm it deploys and a read (`run df -h`) streams back while a write is
   denied.
4. `/sshgate:status` shows the signer as not configured (read-only / Tier 1)
   — that's healthy, not an error.
5. On the server, run `~/.sshgate-gate/gate doctor` and record its `reads:`
   line (`kernel-jailed, …` or `classifier-only …`), so the result says which read path
   was tested.

## Manual pre-release exercises — required before any registry upload

`make e2e` is necessary but cannot exercise real client installations or the
human approval boundary. Before uploading an extension/plugin to any registry,
the maintainer cutting the release must record this manual matrix against a
fresh client profile or disposable user. These are maintainer and
external-resource gates: CI and an
agent cannot provide the Telegram account, approval device, DNS/TLS host, or
registry credentials.

1. **Fresh Claude Code client:** install the release candidate with the current
   `/plugin marketplace add` and `/plugin install sshgate@sshgate` flow; fully
   quit/relaunch; confirm `/mcp` reports `sshgate` connected; then complete the
   Tier-1 read, write-denied, and status checks above.
2. **Fresh Codex client:** install the same candidate using the documented
   `codex plugin marketplace add …` and `codex plugin add sshgate@sshgate`
   flow (or the documented bare `codex mcp add` fallback); start a fresh Codex
   session and prove MCP connection, one Tier-1 read, and one write denial.
3. **Fresh Gemini CLI client:** install the same candidate with the documented
   `gemini extensions install …` flow; start a fresh Gemini CLI session and
   prove MCP connection, one Tier-1 read, and one write denial. Do not infer
   extension success merely from installation output.
4. **Tier 2, maintainer-operated:** on a disposable or expressly approved local
   systemd host, run the one-pass installer, confirm the daemon is active and
   the caller has activated the `sshgatesigner` group, send `/start` to the
   dedicated Telegram bot, approve one harmless write, deny one harmless
   write, and retain the resulting audit-log evidence. Existing Tier-1 aliases
   must be manually de-provisioned and re-added (`sshgate revoke <alias>`
   prints the steps); staging `gate.pub` alone does not upgrade them.
5. **Tier 3, maintainer-operated:** deploy
   `sshgate-signer-server` on a separate approved system using
   `src/signer-server/README.md`; complete its DNS/TLS, operator-factor, backup,
   and secure credential-distribution requirements; configure one approved
   laptop for the hosted backend; then approve and deny harmless writes through
   the hosted UI, sign in and approve once with a real passkey, and preserve the
   audit evidence. `TestHostedBrowserWalk` (`docs/TESTING.md` §11) does the same on
   one machine, with a real browser and a virtual passkey: run it first, so that only
   the real server, its certificate and a real passkey are new. The local setup
   command does not perform this deployment.

   LIVE-TEST-RESULT (v0.4.0): not run yet.

For each row, record the exact candidate revision, client version, operating
system, observed MCP connection state, read/write result, and the maintainer
who performed the external action. A failed or skipped row is a release blocker
unless the maintainers explicitly narrow the release scope; no agent should
silently waive it.

CI exercises the **Tier-2** signer with synthetic credentials and fake Telegram,
and the `server-list` CI job covers end-to-end server-list enrollment and
read-lease enforcement with user namespaces enabled. Separately, run
`TestHostedBrowser*` by hand before a release (not in CI) via
`SSHGATE_BROWSER=1 go test -tags=integration -count=1 -timeout 20m -v ./tests/integration -run TestHostedBrowser`
to exercise the hosted web UI and passkey flow in a real browser.
The real Telegram bot and phone-tap boundary still require the live checklist.

The Tier-2 install is a single interactive `scripts/install.sh` pass: one run
prompts for the Telegram user_id and the bot token, appends the
`[backend.telegram]` block, flips the backend type, and stages `gate.pub` —
idempotently. When re-walking the manual Tier-2 check
([install-step-by-step.md](install-step-by-step.md), "Manual path — Tier 2",
or [`commands/setup.md`](../commands/setup.md) T2.2), confirm ONE
`sudo ./scripts/install.sh` reaches both the `user_id` and the `token` prompts
and the daemon comes up `active` afterward.

## Executor packaging checks (no live units)

Run `make verify-executor-closure verify-versions`; preflight includes both.
The executor closure excludes signerkit, SQLite and human-auth implementations.
The integration setup-script tests lint both executor scripts with `bash -n`
and shellcheck when installed. Both scripts refuse root and support `--dry-run`.
Render a unit without installing it, using the built executor:

```bash
scratch=$(mktemp -d)
scripts/install-executor.sh --dry-run --binary "$PWD/bin/sshgate-executor" > "$scratch/sshgate-executor.service"
systemd-analyze --user verify "$scratch/sshgate-executor.service"
rm -r -- "$scratch"
```

Verification requires a working systemd user-manager environment. Never enable,
start, stop or restart live units during these checks. The unit has no syscall
filter; if one is added, retain `@default` and verify `clock_gettime` is allowed
with `systemd-analyze syscall-filter`. Its stop timeout must remain at least 90 s.
Async end-to-end tests use temporary `XDG_RUNTIME_DIR` and `XDG_CONFIG_HOME`, never
the operator's socket, lock or job store.

`TestExecutorInstallerFlow` checks script arguments, command order, error
propagation and rollback using canned systemctl responses. It does not model
systemd. Upgrade means re-running install: every successful install restarts.
The scripts obtain their unit directory from the manager and refuse missing
persistent directories and conflicting loaded paths; install also refuses a
symlink destination. The name `sshgate-executor.service` is reserved for SSHGate.

The separate real-systemd smoke uses a pinned Ubuntu container with systemd as
PID 1 and a lingering non-root user manager:

```bash
INSTALL_SMOKE_ALLOW_PRIVILEGED=1 make test-install-smoke
```

It refuses without that opt-in and is not part of `make test`. It builds the
executor with `-buildvcs=false` and prints PASS/FAIL for install, re-install
(with a changed invocation ID), uninstall, uninstall after manual unit deletion,
and conflict refusal. It checks process exit, enablement removal and retention
of the binary and job records, then removes its container on exit. Run only on
a disposable host authorized for privileged Docker containers.
