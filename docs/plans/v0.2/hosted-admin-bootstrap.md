# Hosted admin bootstrap: re-enable design (2026-12-06)

Built on `wi2/adm`: C1 ba573f8, C2 4100cf8, C3 cf9b11e and the review fixes a20b9c4. Base: the
integration tip 313da4f. The owner decided on 2026-12-05 to re-enable hosted admin setup in v0.2.
This page says how, and what each protection is. An independent review (NO-GO: 2 P1, 6 P2, 6 P3)
is folded in; §11 maps each finding to its change. The text below has been corrected to match
what was built; §12 lists each departure and correction.

**In five lines.**
1. Re-enable the offline `--bootstrap-admin` that A10 built and then refused. It reuses
   `bootstrapAccount` (`src/signer-server/cmd/sshgate-signer-server/main.go:702-780`). The refusal
   waited for A11's role check, which is merged.
2. No secret ever goes in. The TOTP secret is generated inside the process and leaves only through
   a 0600 file. The reader of that file now also checks its owner, which fixes a flaw that has
   shipped for operators since v0.1.5 (§1.5).
3. There is no HTTP path to create an account or a first factor. A source-scan test now pins that
   across the whole module, store layer included.
4. Sixteen rules (`P-ADM-*`) are each pinned by a test that fails without them. The lane proves
   each by a recorded `go test -overlay` run; thirteen also go into a re-runnable `scripts/srcmut`
   set that the orchestrator adds at merge.
5. The installer accepts one optional admin name again, checked before it needs root, and stops
   the old service before any bootstrap. Every start logs the account roster to the journal.

## 1. History

### 1.1 The original flow (aa0918c, 2026-10-22 18:22)
A10 commit 7 added `--bootstrap-admin <name>`. It mapped to the shared `bootstrapAccount` with role
`admin` (`main.go:179-182`), was mutually exclusive with `--bootstrap-operator` (`main.go:175-178`),
and refused an existing account of the other role (`main.go:727-729`). The installer took an
optional `SIGNER_SERVER_BOOTSTRAP_ADMIN`. It checked the name's grammar and that it was not in the
operator roster, ran the binary as the service account after the operator loop, and printed the
artifact path. The spec asked for exactly this: admins are separate accounts "created by a new
offline `--bootstrap-admin` that mirrors `--bootstrap-operator`"
(`approval-lifecycle-spec.md:252`, E6).

### 1.2 The refusal (2289747, same day, 19:35; merged as dd3fb28)
The commit message gives the one reason: "A legacy v1 vote handler accepts any authenticated role,
so an admin created at bootstrap could count toward v1 quorum (pre-existing; A11's E7 role check is
the real fix)." It added:
- `main.go:171-174`, which refuses any non-empty value. It tests the untrimmed string, so `" "` is
  refused too.
- `deploy.sh:70`, which refuses the variable before any external command runs.
- `README.md:230-237`, which says why.
- Two tests that pin the refusal and that nothing is written:
  `approvals_v2_startup_test.go:83` and `install/deploy_test.go:14`.

`docs/BUILD-PLAN.md:80-81` records it. `:161-167` sent re-enabling to the owner as a trust-boundary
call.

### 1.3 What has changed since
- **A11 commit 3 (e5e0342, 2026-10-23)** checks the role on both planes before any body parse or
  step-up (`pkg/signerkit/hosted/human_handlers.go:1059-1062`). v2 rechecks it inside the vote
  transaction (`:1134-1138`; gap ruling 9, `wave3-gap-rulings.md:271-274`). The v1 engine's
  `SubmitVote` is reached only after `:1059` (`:1181`). The lane killed the "role", "final-role" and
  "resolved-role" mutations.
- **D2 (2a20b5b, 2026-11-01)** gave admins their only power: per-request cancel for v1 and v2, with
  durable admin-attributed v1 evidence (`human_cancel.go`; gap ruling 31). Before D2, an admin had
  nothing to do.
- Admin bootstrap never shipped. `origin/main` (7f4f676) has no `--bootstrap-admin`, so no deployed
  database holds admin rows. Its `human_handlers.go` also has no role check at all; §3.7 covers
  the upgrade window this opens.

### 1.4 What the original flow lacked
1. The v1 role barrier. That is now closed (1.3).
2. An owner check on the artifact it reads back (1.5). There was also no test of the resume path,
   of planted artifacts, or that secret material never reaches stdout or stderr.
3. Any proof that no HTTP path can create an account. This is the classic "first visitor becomes
   admin" hole. The code is safe today, but nothing pins it.
4. Any record of who was bootstrapped, outside the database.
5. An end-to-end proof with an admin made by the real bootstrap path. Every hosted test inserts
   admin rows directly (for example `human_handlers_vote_test.go:146`).
6. A guard for blank names. Without the refusal, `--bootstrap-admin " "` would trim to empty and
   fall through to serving mode.
7. Installer checks that run before root. In aa0918c they ran after `need_sudo`, so no test could
   reach them.

### 1.5 Pre-existing flaw: the artifact reader trusts any owner
- **What.** The resume path (`main.go:735-748`) stores whatever secret a readable artifact holds,
  for an account that has no factor yet. `readOwnerFile` (`main.go:868-903`) refuses a symlink, a
  non-regular file and group or world mode bits (`:895`). It never checks the owner. It reads the
  mode with `f.Stat()` (`:881`) after `os.Open` (`:876`), so a file whose mode flips between 0644
  and 0600 can be opened in one state and pass the mode check in the other. The review measured
  4.6% and 9.0% acceptance over two runs of 20,000 tries on a one-uid emulation.
- **Since when.** `readOwnerFile` and the resume path came in c19e89f (2026-07-19). They are on
  `main` and in v0.1.5, serving `--bootstrap-operator`, where the account can approve.
- **Who is exposed.** Only a manual bootstrap run whose `--bootstrap-output-file` sits in a
  directory other local users can write, such as `/tmp`. A local user who sees the path in `ps`
  can plant the file first. Bootstrap then exits 0, and the account's only factor is the
  attacker's. The installer path is safe: its artifacts go in `STATE_DIR`, which is 0750 and owned
  by the service account (`deploy.sh:123`), so nobody else can create a file there.
- **Docs.** No README, help text or plan suggests a shared directory. The only example uses the
  state directory (`src/signer-server/README.md:57`). C1 still adds one clause to the flag's help
  text (`main.go:121`): keep the file in a directory only the service account can write.
- **Fix.** P-ADM-ARTIFACT-OWNER and the fresh-account rule in P-ADM-ARTIFACT, both in C1 (§4.2).
  The CHANGELOG's Security line tells anyone who bootstrapped by hand into a shared directory how
  to check the factor (its code still signs in; no passkey row they did not register), then to
  rotate it from a signed-in session. A factor already taken needs manual database work (R2).

## 2. Current code

### 2.1 Accounts, roles, factors, sessions
- **Accounts.** `users(id PK, username UNIQUE, role, created_at)`
  (`pkg/signerkit/sqlitestore/migrations.go:85-90`). Bootstrap sets `id = username` (`main.go:719`).
  Migration 7 limits `role` to `operator` or `admin` with insert and update triggers
  (`sqlitestore/migration7.go:8-20`).
- **Factors.** One TOTP secret per user, plus passkeys. `SetTOTP` replaces the secret and clears its
  replay watermark in one transaction (`sqlitestore/operators.go:207-234`). `VerifyTOTP` accepts ±1
  step, and each step is one-use across login and step-up (`hosted/auth.go:277-323`). A user with
  no secret gets `ErrTOTPNotEnrolled` (`auth.go:283-287`).
- **Sessions.** Each session is a server-side row with a 256-bit random ID and a `--session-ttl`
  lifetime (1 h by default, `main.go:149`). It rides in an HttpOnly, SameSite=Strict cookie that is
  Secure by default (`human_handlers.go:1320-1339`). `withSession` reads only the cookie
  (`:134-149`). Every mutation needs the exact Origin and a JSON body (`allowMutation`, `:1356`).
- **Routes.** Login, TOTP verify and passkey login are public, behind IP and per-principal limits
  (`:182-192`, `:214-217`, `:1480-1522`). TOTP enrollment and passkey registration need a session
  and a current TOTP proof (`:293-320`, `:361-372`). Nothing creates a user or a first factor over
  HTTP (`:280-283`; README `:63`).
- **Writers.** Only four store functions write the account tables:
  - `CreateUser` (`sqlitestore/operators.go:59`);
  - `AddCredential` (`:144`) and `UpdateCredential` (`:195`);
  - `SetTOTP` (`:222`).

  Their only callers are:
  - bootstrap (`main.go:720`, `:746`, `:776`);
  - `EnrollTOTP` (`auth.go:251`);
  - `FinishRegistration` (`auth.go:421`);
  - `FinishLogin`'s sign-count update (`auth.go:500`).
- **Creation.** Only `bootstrapAccount` creates accounts. It runs offline, refuses root
  (`main.go:199`, `:942-947`) and needs the RP flags (`:215`). Its steps:
  1. Create the row (`:718-726`).
  2. Read any artifact; resume from it or confirm it (`:735-750`).
  3. If enrolled and no artifact is left, do nothing (`:754-757`).
  4. Otherwise generate a secret (`:765`), write the artifact (`:769`), then store the secret
     (`:776`).

### 2.2 Every place an admin is created, checked or used

| Where | What it does with `admin` |
|---|---|
| `main.go:119`, `:171-174`; `deploy.sh:56`, `:70` | Flag and variable exist; both are refused today |
| `main.go:179-182`, `:727-729` | Maps the flag to role `admin`; refuses a role change |
| `human_handlers.go:1059-1062` | 403 "operator role required" for any non-operator vote, both planes |
| `human_handlers.go:1134-1138`; `approvals_v2_engine.go:465-469` | v2 role recheck inside the transaction |
| `human_handlers.go:1042` | Only operators get the audited "already resolved" line |
| `human_cancel.go:25-39`, `:52-94`, `:99-158` | `requireAdmin`; v1 `CancelLegacy`; v2 `AdminCancel` with an in-transaction role check (`:129-133`) |
| `human_cancel.go:43-46`; `human_handlers.go:790`, `:899` | `viewer_can_cancel` display hint |
| `human_handlers.go:784`, `:888-892` | Admins still get a vote challenge allowing approve and deny (the refapp shows live buttons that then fail 403) |
| `human_handlers.go:1535-1547` | Operators and admins can read pending, detail and audit |
| `sqlitestore/policy_begin.go:419-421`; `policy_lifecycle.go:732-751`, `:886-888`; `policystore/config.go:75` | Policy voters are frozen and rechecked as role `operator` only |
| `main.go:905-925`; `sqlitestore/operators.go:86-108` | Startup refuses an admin machine client (`:916`) and counts only operators toward N (`:919`) |
| `deploy.sh:91-110` | The installer counts only the operator roster toward N |

The hosted policy design (Unit 3, built on `main` in `ff9e700` to `e164047`; the design document is not in the repository) says the same in rulings D7, D11 and R51, which the code cited above implements:
- policy voters are exactly role `operator`, frozen per request;
- identities are at most 128 bytes;
- roster changes made by other processes are picked up at startup and in the 30-second sweep.

An admin row changes no operator's eligibility, so an offline admin bootstrap changes no policy
request's attainability.

## 3. Threat model

### 3.1 Who can become the first admin
Anyone who can run the binary as the service account against `state.db`. In practice that is root
(through `runuser` or `sudo -u`) and the service account. The database is 0600, owned by the service
account, inside a 0750 directory (`deploy.sh:123`, `:188`). The same parties can already insert a
`users` row with any SQLite client, so the command grants no new power. Bootstrap refuses root, so
root-owned files never land in the state directory. No network path can create an account (3.9).

### 3.2 One-time use, idempotence, a second bootstrap
"One-time" means a sequential rerun never issues an account a second secret.
- **Same name and role, run again:** once enrolled, nothing happens. If the artifact is still there
  it must match the stored secret (`main.go:740-745`). If it is gone, the run is a no-op
  (`:754-757`). Rotation is a logged-in action that needs a current TOTP (`human_handlers.go:293-320`).
- **Same name, other role:** refused, and nothing changes (`:727-729`). Bootstrap never promotes or
  demotes.
- **A different admin name:** creates a second admin. This is allowed (ORCH-2). It crosses the same
  boundary as the first. Operators work the same way.
- **Idempotence comes from three things:** the unique username, one factor row per user, and the
  `O_EXCL` artifact (`:815`).
- **Concurrent runs are not covered.** Bootstrap checks for a factor, then sets it (`:731`, `:746`,
  `:776`), and `SetTOTP` is an upsert. Two concurrent runs for one name with *different* artifact
  paths can both succeed. The second replaces the first's factor and leaves a dead artifact. With
  the same path, the loser fails on `O_EXCL` or the unique key. Only root or the service account
  can do this, and it fails visibly: codes from the dead artifact are refused at login. This is
  residual R4, with a follow-up in §9.

### 3.3 How the secret reaches the admin
- **Inputs are public.** These are the account name, the artifact and database paths, and the RP
  flags. They show in `ps`, in `/proc/<pid>/cmdline`, in shell history and in sudo's log of
  `sudo env SIGNER_SERVER_BOOTSTRAP_ADMIN=… ./install/deploy.sh`. None of them is a secret.
- **The secret is born in the process**, from `totp.Generate`'s crypto randomness (`main.go:765`).
  No flag, environment variable or stdin carries secret material in.
- **It leaves only through the artifact.** The file is opened with `O_CREATE|O_EXCL` and mode 0600,
  written in full, synced, and its directory synced (`:814-850`). Only then is the secret stored
  (`:776`). Errors name the path, never the secret (`:777`). Nothing goes to stdout.
- **The person collects it as root.** They read the file (for example `sudo cat <path>`: only the
  path is on the command line), load it into an authenticator, then delete it. The installer
  prints only the path (`deploy.sh:265-269`).

### 3.4 Replay and planted artifacts
- **Rerunning bootstrap:** see 3.2.
- **Today a planted artifact can be accepted** (1.5). Two rules close this:
  - P-ADM-ARTIFACT-OWNER: the file must be owned by the effective uid, checked on the opened
    descriptor.
  - P-ADM-ARTIFACT: an artifact that exists before its account is refused.

  After both, an entry at the path is refused while the account does not exist; the run stops
  before it writes anything and names the path. Once the row exists (a crash after `CreateUser`),
  the resume path takes a regular file with no group or world bits, owned by the running uid,
  that names the account and its role.
- **A stale artifact after the database is recreated** (formerly residual R1) is refused only
  while its account does not exist. Once the row exists, the resume path cannot tell such a file
  from one this account's own run left. The secret-hash follow-up (§9) closes the rest.
- **TOTP codes:** each step is one-use (`auth.go:277-323`). Bootstrap never clears an enrolled
  account's replay watermark in a sequential run, because its `SetTOTP` calls run only when no
  factor exists.
- **Sessions** are untouched by this work.

### 3.5 Crash mid-bootstrap

| Crash after | State left | Can it sign in? | The next run |
|---|---|---|---|
| `CreateUser` (`:720`) | Row only | No. TOTP is "not enrolled" and passkey login needs a credential (`auth.go:431-441`) | Generates, writes and stores (`:758-779`) |
| Part of the artifact write | Row and a partial artifact | No | Refuses "incomplete" (`:808-810`) until the file is removed, then generates. Fails closed |
| Artifact write (`:769`) | Row and artifact | No | Stores the artifact's secret: "resumed" (`:746-748`) |
| `SetTOTP` (`:776`) | Row, artifact, equal factor | Yes, with that secret | No-op (`:740-745`) |
| Artifact deleted by hand | Row and factor | Yes | No-op, no new secret (`:754-757`) |

A store failure at `:776` (busy, disk full) returns an error naming the kept artifact, and the next
run resumes. The artifact-first order is deliberate (`:773-775`). Every installer step is
idempotent, so rerunning `deploy.sh` converges too. The partial-artifact case gets a README line.

### 3.6 Audit record
- **Today** there is none. The `users` row carries `created_at` in seconds, and that is all.
- **Why not an audit event.** The ordinary audit event is keyed by request
  (`pkg/signerkit/audit.go:39-51`), and so is the legacy outbox (`sqlitestore/legacy.go:105-107`).
  An account event fits neither. A new event kind would change the frozen hosted audit wire for
  little gain.
- **The deciding fact.** The only parties who can bootstrap can also rewrite `state.db`. A record
  inside the database proves nothing against them. A journal entry is better: once written, the
  service account cannot change or remove it. The unit sends stderr to the journal
  (`install/sshgate-signer-server.service`, `StandardError=journal`).
- **The design has two lines.**
  1. Each bootstrap run prints one outcome line (`created`, `resumed` or `unchanged`). Whoever ran
     it sees the line.
  2. Each `--ui` start logs the account roster: the count and IDs of operators and admins. The
     installer restarts the service right after bootstrapping (`:242-245`), so every installer
     bootstrap is followed by a journal line.
- **Limits, stated plainly.**
  - The roster line is written by the service itself, at start. It records the roster at that
    moment, so a row added and removed between two starts is never seen.
  - It is not a tamper-proof log. Any local process can write journal lines; the roster line only
    cannot be removed afterwards.
  - IDs added by direct database writes never passed the name grammar, so each is printed quoted
    (`%q`). The log stream also carries the JSON audit frames (`main.go:101-106`,
    `approvals_v2_audit.go:126-146`), and an ID holding a newline must not forge a line there.
  - The log path drops lines when 64 are queued (`approvals_v2_audit.go:132`) and counts the drop.
    At start the queue is empty.

### 3.7 Installer
- **Today** it refuses any non-empty `SIGNER_SERVER_BOOTSTRAP_ADMIN` before any external command
  runs (`deploy.sh:70`).
- **Re-enabled,** it takes one optional name and checks it before root and before any external
  command. The name must match the operator grammar as given (no whitespace stripping, unlike the
  roster at `:97`). It must not be in the operator roster. The machine client must be in that
  roster (`:105`), so the admin can never be the machine client.
- **It stops the old service first.** Today `deploy.sh` builds at `:147-157`, bootstraps at
  `:198-212`, and restarts only at `:244`. On an upgrade from `main`, the old process keeps serving
  in between, and it has no role check (1.3). That is the exact condition the refusal was for. If
  the script failed between an admin bootstrap and the restart, an admin could vote on v1 rows
  through the old process. So when the unit exists, the installer stops it at the start of step 5,
  before any bootstrap. Step 6 starts it again. This also ends the old binary seeing a database
  migrated under it. If the run fails or is interrupted after the stop, an exit trap starts the
  service again, on the new binary step 4 installed, so no old binary serves while accounts are
  made; the service is down only for the length of the run (ORCH-11). A unit that was not active
  before the run stays stopped.
- **Names are checked in the C locale.** The script sets `LC_ALL=C` first, because bash's
  bracket ranges follow the locale's collation: under a UTF-8 locale (which `sudo` keeps),
  `[A-Za-z0-9]` matched letters such as `é`, which the binary refuses after the stop.
- **It then runs bootstrap** as the service account, after the operator loop (`:198-212`). The
  artifact goes to `${STATE_DIR}/bootstrap-<name>.txt` after `refuse_symlink`. The grammar has no
  `/`, so the path cannot leave the state directory. Only the path is printed.
- **Unsetting the variable** on a later run removes nothing. No account removal exists (R2).
- **For manual runs,** the README's "Add an admin" says: upgrade and restart the service first.

### 3.8 A local attacker without root
- **They can see** the names and paths on the command line, and that a bootstrap ran.
- **They cannot:**
  - read the state directory (0750), the database or the artifact (both 0600);
  - run bootstrap against `state.db`;
  - race the artifact write, because `O_EXCL` makes a pre-created file fail the run closed.
- **Planted artifacts.**
  - *Today:* a manual run with its output file in a shared directory can be planted (1.5).
  - *After C1:*
    - a file the attacker owns is refused by owner, whatever its mode does;
    - a file that exists before its account is refused outright;
    - neither refusal writes anything, except that a file planted between the fresh-account
      `Lstat` and the `O_EXCL` create fails the run after `CreateUser` has written the row. That
      row has no factor and cannot sign in, and the next run refuses the file by owner.

  In the installer's state directory, nobody but root and the service account can create a file
  at all.
- **The owner check trusts what the filesystem reports.** Where `user_allow_other` is set in
  `/etc/fuse.conf` (not the default), a FUSE mount can report any owner. The help-text rule (keep
  the file in a directory only the service account can write) is what covers that case.
- **Members of the service account's group** can list the state directory but not read its 0600
  files. Keep people out of that group.

### 3.9 A network attacker before or during bootstrap
- **No route creates an account, sets a role or enrolls a first factor** (2.1). A factorless account
  cannot sign in (3.5). So nobody can claim a half-made admin. P-ADM-NO-HTTP pins this.
- **The UI never runs with an empty roster.** It will not start unless the machine client is a
  bootstrapped operator (`main.go:905-925`).
- **Guessing an admin's code** meets the same limits as for operators, and these are weak for
  admins (3.10).

### 3.10 What an admin, or whoever gets its session, can do
- **Can:** read the same redacted pending, detail and audit views as operators, including policy
  reviews. Cancel pending v1 rows and v2 records one at a time (`human_cancel.go`). A cancel denies;
  it never signs.
- **Cannot:**
  - vote (`human_handlers.go:1059`, `:1136`; `approvals_v2_engine.go:467`;
    `policy_lifecycle.go:732-751`);
  - count toward N (`main.go:919`; `deploy.sh:106-110`; the policy freeze);
  - add a factor without a current TOTP;
  - create an account.
- **A session can be guessed, not only stolen (pre-existing).** The steps:
  - Login is a username plus one TOTP code (`human_handlers.go:255-278`).
  - Three steps are accepted (`auth.go:294`).
  - The per-principal limit is 12 a minute with no lockout (`human_handlers.go:1421-1425`,
    `:1513-1522`).

  That allows 17,280 guesses a day, at 3 in 10^6 each: about 5% a day and about 79% over 30 days
  for one known username.
- **Cancel then needs no step-up**, even with `--require-step-up` (`human_cancel.go:54-56`,
  `:101-103`). With step-up on (the installer default), a guessed operator session can only read.
  A guessed admin session can read and cancel everything pending. The cost is availability, not
  signing.

  The fix lives in hosted auth, outside this lane's files. It is a §9 follow-up before the
  release gate, and a fact the owner should know (§8).

### 3.11 Residuals (accepted)
- **R1 Stale artifact.** Narrowed by P-ADM-ARTIFACT (3.4): refused while the account does not
  exist. Once the row exists with no factor, a stale artifact that names the account and role is
  resumed; §9 has the secret-hash follow-up.
- **R2 No removal or reset.** The store has no path to delete a user or reset a factor
  (`store/store.go:207-265`). Recover a lost admin factor by bootstrapping a new name. A stolen
  factor needs manual database work. Operators work the same way.
- **R3 Root or the service account can create admins and operators at will.** That is the hosted
  host's trust boundary. THREAT-MODEL says so after this change.
- **R4 Concurrent bootstraps of one name with different artifact paths** can each succeed, and the
  later factor wins (3.2). Only root or the service account can do this, and it fails visibly. §9
  has the follow-up.
- **R5 Online guessing of an admin's TOTP, and cancel without step-up** (3.10). This is
  pre-existing. §9 has the follow-up. *Closed by ADM-L (2026-12-06,
  [hosted-totp-lockout.md](hosted-totp-lockout.md)): per-account TOTP buckets, and step-up on
  cancel with a 5-minute grace.*

## 4. Design

### 4.1 Shape
- Keep `bootstrapAccount`'s flow and remove the two refusals.
- Fix the artifact reader's owner check (pre-existing, 1.5). Refuse an artifact that exists before
  its account.
- Add tests that pin each property in §3.
- Add two log lines.
- Hide vote buttons from non-operators.
- Restore aa0918c's installer block. Its checks move above preflight, and the old service is
  stopped before any bootstrap.

The changes add no schema, no wire field, no audit event and no HTTP route.

### 4.2 Protections
Each rule is testable. Each ID matches the srcmut ID grammar `^P-[A-Z0-9-]+$`
(`scripts/srcmut/main.go:124`).

- **P-ADM-ENABLE.** `--bootstrap-admin <name>` with `--bootstrap-output-file`, `--db`, `--rp-id`
  and `--rp-origin` creates or confirms one admin with a TOTP factor and exits 0. *New:* remove
  `main.go:171-174` and restore the help text at `:119`. The missing-artifact error at `:709` names
  the flag actually used.
- **P-ADM-BLANK.** A bootstrap flag that is set but blank after trimming (`--bootstrap-admin " "`,
  `--bootstrap-operator ""`) exits 1, naming the flag, before the store is opened. It never falls
  through to serving. *New:* `fs.Visit` after `Parse`. This keeps the `" "` case that today's
  refusal test covers (`approvals_v2_startup_test.go:84`). It is a named change for
  `--bootstrap-operator ""`, which today falls through.
- **P-ADM-EXCLUSIVE.** Account bootstrap exits 1 before any write when combined with:
  - the other bootstrap flag;
  - `--init-signing-key`;
  - `--compact-policy-before`;
  - `--clear-policy-recovery-lease`.

  *Existing:* `:175-178` (dead code today, live again) and `:183-186`. *New:* the two maintenance
  flags, which today return 0 at `:203-213` before the bootstrap branch at `:214`, so the run
  silently creates nothing.
- **P-ADM-ROLE-FIXED.** Bootstrap never changes an existing account's role, in either direction. It
  refuses with "different role" and leaves the role, factor and artifact unchanged. *Existing:*
  `:727-729`.
- **P-ADM-SECRET-GEN.** The secret is generated in the process from crypto randomness, and no input
  carries it. Two fresh bootstraps with identical arguments get different secrets. *Existing:*
  `:765`.
- **P-ADM-SECRET-OUT.** The secret and its `otpauth://` URI are written only to the artifact and the
  store. They never appear on stdout or stderr, or in any error, the store-failure error included.
  *Existing, now pinned.*
- **P-ADM-ARTIFACT.** The artifact is created with `O_EXCL`, mode 0600, and synced with its
  directory before the factor is stored. The resume path accepts only a regular non-symlink artifact
  with no group or world bits, naming the same account and role (first line `operator=<name>` or
  `admin=<name>`); an artifact naming the other role is refused.
  - *New:* if the account does not exist yet, any entry at the artifact path is refused. The check
    is an `Lstat` inside the not-found branch at `:718-719`, before `CreateUser`. The error names
    the file to remove, and nothing is written. A fresh account never has a legitimate artifact,
    so such a file is either a plant or a stale file from a recreated database.
  - Any `Lstat` result other than not-found refuses before `CreateUser`; a permission error names
    the path.
  - *Existing:* `:735-739`, `:788-850`, `:868-903`.
- **P-ADM-ARTIFACT-OWNER** (pre-existing flaw, 1.5; serves both roles and the API key file). The
  owner check is fixed in four parts:
  - `readOwnerFile` opens with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, so a planted FIFO cannot block
    the open; the descriptor check then refuses it as not regular.
  - It refuses a file whose owner, read by `fstat` of that same descriptor, is not the effective
    uid. So the owner and mode checks see the file that is read.
  - *As built:* one function. `readOwnerFile` compares the owner with `expectedOwnerUID()`, a
    package variable that defaults to `os.Geteuid` and that tests replace. There is no separate
    `ForUID` variant whose use by the production readers would itself need proof.
  - The API key file is unaffected in practice. The process is never root (`main.go:199`), so a
    0600 file it can open is already its own, unless a capability such as
    `CAP_DAC_READ_SEARCH` lets it read another user's.

  `O_NOFOLLOW` and taking the owner from the descriptor are review-only. A static symlink is
  already refused by the first `Lstat`, and a swap is caught by the second `Lstat` and `SameFile`,
  so no test can isolate them without an injectable `lstat` (§9).
- **P-ADM-CRASH.** From every state in 3.5, a sequential rerun either converges to exactly one
  stored factor equal to the artifact's secret, or refuses and writes nothing.
  - A factorless account cannot sign in.
  - An enrolled account is never issued a new secret.
  - A mismatched or partial artifact is refused, naming its path.
  - A store failure leaves the artifact in place.

  *Existing logic, now pinned.*
- **P-ADM-NO-HTTP.** Two checks, over the whole in-module dependency closure of the signer-server
  binary (the existing walker, `diagnostic_closure_test.go:18-76`, with a wider scope than
  `hostedDiagnosticPackage` at `:82-85`).
  - *Calls:* `CreateUser`, `SetTOTP`, `AddCredential` and `UpdateCredential` are called only from
    the sites in 2.1. Callers are named by package, receiver and function. `FinishLogin`'s
    sign-count update is in `updateCredential` (`auth.go:489`), called only from `FinishLogin`, so
    the allowlist names that. The two enrollment flows are pinned to one handler each:
    `EnrollTOTP` from `HumanAPI.handleTOTPEnroll`, `FinishRegistration` from
    `HumanAPI.handleWebAuthnRegisterFinish`.
  - *SQL:* no string literal writes `users`, `totp_secrets` or `webauthn_credentials` outside the
    four store functions in 2.1. The match is case-insensitive and covers `INSERT [OR …] INTO`,
    `REPLACE INTO`, `UPDATE [OR …]`, `DELETE FROM` and schema-qualified tables. Migration DDL is
    allowed if the pattern meets it.

  A future store method that writes `users`, called from a handler, turns the test red. The test
  also fails if any allowlisted call or SQL site is not reached, so it cannot pass by scanning
  nothing.
- **P-ADM-VOTE-NEVER.** An admin made by the real bootstrap path can sign in, list, and cancel a
  pending v1 request. Its approve gets 403 with the body "operator role required". *New
  end-to-end test.* It guards A11's barrier at `human_handlers.go:1059`.
  - Once P-ADM-VIEW is in, the admin's challenge carries no actions, and `allowed_actions` is
    inside the challenge MAC (`vote_challenge.go:34-56`). So without `:1059` the mutant answers
    409, not a recorded vote, and the red signal is the exact status and body.
  - The in-package admin vote tests mint full challenges directly
    (`human_cancel_test.go:131` shows the pattern). They still prove that no vote row is written.
- **P-ADM-VIEW.** A viewer whose `users` row is missing, or whose role is not `operator`, gets a
  vote challenge with no allowed actions in both detail views. The reference UI then disables
  Approve and Deny (`refapp/assets/request.js:23-24`).
  - A role lookup error other than not-found keeps today's actions, so contention never hides an
    operator's buttons.
  - `viewer_can_cancel` stays "role is admin".
  - *New, display only:* one role lookup per request, `viewerRole` (may vote, is admin), replaces
    `viewerIsAdmin` at `:790` and `:899`. It empties `AllowedActions` the way decided rows already
    are (`:889-891`). It runs before the challenge is issued, because `allowed_actions` is inside
    the challenge MAC; on the v2 view it runs only for an undecided record.
  - Enforcement stays at `:1059`.
- **P-ADM-LOG.** Each bootstrap run writes exactly one line through the process transport:
  `bootstrap <role> <name>: created|resumed|unchanged`. *New:* `bootstrapAccount` returns the
  outcome, and the caller logs it.
- **P-ADM-ROSTER-LOG.** Each `--ui` start writes one line after roster validation (`main.go:320`).
  - The line gives operator and admin counts, with at most 32 sorted IDs per role, each printed
    `%q`, and "+K more" past that.
  - Each ID longer than `policystore.MaxIdentityBytes` (128) is printed as its first 128 bytes,
    quoted, then `...(<n> bytes)`. The worst line (64 cut IDs, every byte escaped) stays under
    journald's 48 KiB line limit and the transport's 64 KiB drop limit
    (`approvals_v2_audit.go:126-146`).
  - A failed roster read fails the start, like `validateApprovalRoster` does (`:320-322`).
  - *New:* the sqlitestore method `ListUserIDsByRole`, a sibling of `CountEligiblePolicyVoters`.
    Like that method, it is deployment introspection outside the portable Store interface.
- **P-ADM-INSTALL-NAME.** `deploy.sh` checks `SIGNER_SERVER_BOOTSTRAP_ADMIN` before `need_sudo` and
  before any external command. The name must match the operator grammar unstripped and must not be
  in the operator roster. The script sets `LC_ALL=C` before the checks, because bash's bracket
  ranges follow the locale's collation.
  - *New:* move the pure configuration checks (`deploy.sh:83-110`, builtins only) to where the
    refusal is (`:70`), add the two admin checks, then call `need_sudo` at once.
  - The path-discovery lines (`:73-75`) come after that. Under `bash -s`, `BASH_SOURCE[0]` is unset;
    `set -u` (`:35`) stops bash 5.3 there, while bash 5.2 lets `cd ""` pass. With this order the
    test's positive case is the same on both.
- **P-ADM-INSTALL-RUN.** The installer side has four parts:
  - When the unit file exists, `deploy.sh` stops the service at the start of step 5 (`:159`).
  - When the variable is set, it runs `--bootstrap-admin` as the service account. This happens
    after the operator loop and before the unit is written, with `refuse_symlink` on the artifact.
  - Only the artifact path is printed.
  - If the run exits after stopping a unit that was active, an `EXIT` trap starts it again; the
    flag is cleared after step 6's restart.

  *Restored from aa0918c, plus the stop and the trap.*

**Existing guards this design relies on, unchanged:**
- the A11 role barrier, proved by `TestHumanVoteV2BusyAndRole`, `TestHumanVoteV1RefusalAndRaces/admin`,
  `TestHumanVoteExpiryDuringStepUp/role` and `TestHumanVoteV1BusyAndResolvedAdmin`;
- D2's admin checks, proved by `TestHumanCancelRefusesNonAdmin` and `TestHumanCancelBusyRoleRead`;
- the startup roster rules, proved by `TestValidateApprovalRosterPreventsUnreachableFreshPolicy`
  (`main_test.go:335`, with an admin as "wrong-role");
- factor changes after enrollment need a current TOTP, proved by
  `TestHuman_FactorEnrollmentRequiresCurrentTOTP`;
- the Migration 7 role triggers.

### 4.3 Code changes by file
- `src/signer-server/cmd/sshgate-signer-server/main.go`:
  - drop `:171-174`, restore the help text at `:119`, and add the location clause at `:121`;
  - add the blank-flag check right after `fs.Parse` and `--version` (`:158-164`);
  - widen the exclusion checks (`:175-186`) to the maintenance flags;
  - make the error at `:709` name the flag in use;
  - add the fresh-account artifact refusal before `CreateUser` (`:718-720`);
  - as its own hunk, add `O_NOFOLLOW|O_NONBLOCK` and the owner check against `expectedOwnerUID`
    to `readOwnerFile` (`:868-903`);
  - `bootstrapAccount` returns its outcome, and `run` logs it (`:225-236`);
  - in `buildServer`, after `:320`, log the account roster when `--ui` is on (C2).
- `pkg/signerkit/sqlitestore/operators.go`: add
  `ListUserIDsByRole(ctx, role, limit) ([]string, int, error)`: up to `limit` IDs ordered by
  `id`, and the total.
- `pkg/signerkit/hosted/human_handlers.go`: one role lookup (`viewerRole`) in `handleUIRequest`
  (`:758-791`) and in `handleUIV2Request` (`:878-901`). An empty action list goes to
  non-operators. `viewerIsAdmin` is deleted from `human_cancel.go`.
- `src/signer-server/install/deploy.sh`:
  - set `LC_ALL=C`; move the checks, add the admin checks, and call `need_sudo` straight after
    them;
  - stop an existing unit at the start of step 5, with an `EXIT` trap that starts it again if it
    was active;
  - add the admin block after `:212`;
  - add the artifact to the summary (`:265-269`);
  - update the header (`:13-19`).

## 5. Tests and mutation proofs

**Conventions.**
- Every new test fails with `t.Fatalf("MUTATION-EFFECT <marker>")` on the property it guards. This
  is the form `scripts/srcmut` judges (`scripts/srcmut/main.go:425-437`; the examples are
  `src/mcp/tools/run_network_test.go:330` and `src/signer/daemon_net_test.go:245`).
- **In the lane,** every mutation is proved by a recorded `go test -overlay` run, the A10/A11
  convention. Each commit message lists `KILLED <marker>` per mutation. The lane may not write
  `scripts/**` (`wave3-lanes.md:114-117`), so it hands the srcmut entries over as text.
- **At merge,** the orchestrator commits them as `scripts/srcmut/sets/adm.json` and runs
  `make test-srcmut SRCMUT=<IDs>` (`Makefile:580-582`). This is the precedent at
  `wave3-lanes.md:254`.
- **srcmut patches only `.go` files that are in the test binary** (`scripts/srcmut/main.go:241-242`,
  `:261-281`). So three rules stay overlay-only:
  - NO-HTTP reads source at run time;
  - INSTALL-NAME and INSTALL-RUN patch `deploy.sh`, which the tests embed (`deploy_test.go:11-12`).

  `go test -overlay` does replace a `//go:embed` file; both the design lane and the review checked
  this with the local toolchain. Do not widen srcmut's target check in this work.
- **The overlay commands.** For NO-HTTP (`diagnostic_closure_test.go:23-32`):

  ```
  SSHGATE_TEST_SOURCE_OVERLAY=$O go test -overlay $O -run TestHostedAccountWriterClosure \
    ./src/signer-server/cmd/sshgate-signer-server
  ```

  For the installer, `$O` maps the absolute path of `src/signer-server/install/deploy.sh` to a
  mutated copy:

  ```
  go test -count=1 -overlay $O -run 'TestDeploy' ./src/signer-server/install/
  ```

  Each run must fail with its `MUTATION-EFFECT` marker. The same command without `-overlay` must
  pass.
- The builder takes each `old` anchor from the code as written. srcmut needs it to occur exactly
  once at HEAD (`scripts/srcmut/README.md`). The anchors quoted below exist today. The rest are
  taken from the new code.
- Removed tests: `TestBootstrapAdminRefusedUntilRoleBarrier` (`approvals_v2_startup_test.go:83-96`)
  and `TestDeployRefusesAdminBeforePreflight` (`deploy_test.go:14-25`). They pinned the refusal.

**New test files.**
- C1 adds `admin_bootstrap_test.go`, and `owner_file_test.go` for the three reader tests. That
  file uses only functions that exist on `main`, so the reader hunk and it can be cherry-picked
  for a patch release (the artifact struct's field changed in the review fixes, so the pick needs
  a one-line edit).
- C2 adds `admin_e2e_test.go`.
- Both live in `src/signer-server/cmd/sshgate-signer-server/`.

**Mutations, by rule.** Each row gives the test, the mutation (old → new) and the marker. The
last column says whether srcmut can run it or it stays an overlay run.

| Rule | Test | Mutation (old → new) | Marker | srcmut |
|---|---|---|---|---|
| ENABLE | `TestBootstrapAdminCreatesAccount`: `run()` with real flags exits 0, role is `admin`, factor set, artifact 0600 names the account | put the refusal back at the start of the bootstrap branch | `admin-enable` | yes |
| BLANK | `TestBootstrapBlankNameRefused`: `" "` for each flag exits 1, the message names the flag, the temp dir stays empty | drop the `fs.Visit` check | `bootstrap-blank` | yes |
| EXCLUSIVE | `TestBootstrapAdminFlagExclusions`: with the other bootstrap flag, `--init-signing-key`, and each maintenance flag; exit 1, nothing written | (a) `if strings.TrimSpace(*bootstrapAdminName) != "" && strings.TrimSpace(*bootstrapOperatorName) != "" {` → `if false {`; (b) `if *initSigningKey && bootstrapName != "" {` → `if false {`; (c) the new maintenance-flag check → `if false {` | `bootstrap-exclusive`, `bootstrap-signing-key`, `bootstrap-maintenance` | yes |
| ROLE-FIXED | `TestBootstrapRoleNeverChanges`: operator→admin and admin→operator are refused, and role, factor and artifact are unchanged | `if user.Role != role {` → `if false {` | `role-change` | yes |
| SECRET-GEN | `TestBootstrapSecretIsFresh`: two fresh databases, same argv, different secrets | `totp.GenerateOpts{Issuer: issuer, AccountName: user.Username}` → `...AccountName: user.Username, Secret: []byte(user.Username)}` | `secret-derived` | yes |
| SECRET-OUT | `TestBootstrapSecretNeverPrinted`: captures stdout and stderr over create, rerun and the store-failure case; neither the secret nor `otpauth://` appears | add the URI to the outcome line | `secret-printed` | yes |
| ARTIFACT | `TestBootstrapPlantedArtifactRefused`: a factorless admin row, then (a) a 0644 artifact and (b) a symlink to a 0600 artifact, each holding a known secret; error, no factor stored | `raw, err := readOwnerFile(path, "bootstrap artifact")` → `raw, err := os.ReadFile(path)` | `planted-artifact` | yes |
| ARTIFACT | `TestBootstrapArtifactBeforeAccountRefused`: a fresh database and a valid 0600 artifact owned by the test user, with a known secret. Error names the file; no `users` row, no factor; a rerun gives the same error; after removing the file, a run creates a secret different from the known one | the new fresh-account check → `if false {` | `fresh-artifact` | yes |
| ARTIFACT-OWNER | `TestReadOwnerFileRefusesForeignOwner`: `readOwnerFile` on a 0600 regular file with `expectedOwnerUID` set to the test uid + 1 is refused, naming the owner; with the real uid it reads the file. `TestBootstrapResumeRefusesForeignOwnedArtifact` reaches the same check through bootstrap's resume path | the new owner comparison → `if false {` | `artifact-owner` | yes |
| CRASH | `TestBootstrapCrashStates`: the rows of 3.5, plus a mismatched artifact; a factorless admin fails `VerifyTOTP` and `BeginLogin` | (a) remove the resume `SetTOTP` block (`:746-748`, anchored on "resume stored bootstrap factor"); (b) `if factorErr == nil {\n\t\t// Idempotent deploy` → `if false {…`; (c) same anchor → `if true {…` | `crash-resume`, `crash-rotate`, `crash-regenerate` | yes |
| CRASH | `TestBootstrapStoreFailureKeepsArtifact`: a test-only trigger makes `totp_secrets` inserts fail; the error names the kept artifact, there is no factor, and after dropping the trigger a rerun stores exactly that secret | `if err := writeBootstrapArtifact(outputPath, artifact); err != nil {` → `if err := db.SetTOTP(ctx, user.ID, artifact.Secret); err != nil {` | `store-first` | yes |
| LOG | inside `TestBootstrapAdminCreatesAccount`: "created", then "unchanged", then "resumed" from the row-and-artifact state (no factor) | drop the outcome log call | `outcome-line` | yes |
| NO-HTTP | `TestHostedAccountWriterClosure` in `diagnostic_closure_test.go`, plus a parsed-fixture self-test like `TestDiagnosticClosureRejectsRawWriters` | overlays: (a) a `CreateUser` call inside `handleLogin`; (b) a new `sqlitestore` method with `UPDATE users SET role` | `writer-call`, `writer-sql` | no (overlay) |
| VOTE-NEVER | `TestBootstrappedAdminCancelsButNeverVotes` (C2), detailed below | `human_handlers.go`: `if user == nil \|\| user.Role != "operator" {` → `if user == nil {` | `admin-vote-v1` | yes |
| VIEW | the same test asserts the admin's detail challenge has no actions and `viewer_can_cancel` is true. `TestUIViewerCanCancelHint` (`human_execution_view_test.go:69`) gains an operator control with both actions and a missing-row viewer with none | drop the non-operator override | `admin-view-actions` | yes |
| ROSTER-LOG | `TestStartupLogsAccountRoster` (C2), detailed below | (a) drop the log call; (b) `%q` → `%s` | `account-roster`, `roster-quote` | yes |
| INSTALL-NAME | `TestDeployValidatesBeforePreflight` (`bash -s`, empty `PATH`, as today), detailed below | (a) drop the grammar check; (b) drop the roster check | `install-admin-grammar`, `install-admin-roster` | no (overlay) |
| INSTALL-RUN | `TestDeployBootstrapsAdminAsServiceAccount`, detailed below | (a) delete the admin block; (b) `-u "${SERVICE_USER}"` → `-u root` in it; (c) delete the stop | `install-admin-run`, `install-admin-user`, `install-stop-first` | no (overlay) |

Details for the longer tests:
- **`TestBootstrappedAdminCancelsButNeverVotes`.**
  - It bootstraps through `run()`, then builds the server the way `buildServer` does: `hosted.New`
    with Auth and Human, and `SecureCookie: false` for plain-HTTP `httptest`, as in
    `human_handlers_test.go:84-85`. The v1 routes need no v2 engine.
  - It signs in with a TOTP code from the artifact.
  - The pending list returns 200. Approve returns exactly 403 "operator role required", and
    `ListVotes` is empty. Cancel returns 200 `canceled`.
- **`TestStartupLogsAccountRoster`.**
  - An operator and an admin are bootstrapped, plus a direct row whose ID holds a newline.
  - `run()` gets `--ui`, valid keys, `--allow-self-approve` and an unparsable `--addr`, so it
    returns right after `buildServer`.
  - Stderr holds one roster line with every ID quoted. A store test covers `ListUserIDsByRole`.
- **`TestDeployValidatesBeforePreflight`.**
  - `" "` and `"bad name"` are invalid.
  - `alice`, with the roster `alice,bob`, is not separate.
  - A valid admin reaches "run as root". Under root, this case only asserts that no validation
    error is printed.
- **`TestDeployBootstrapsAdminAsServiceAccount`.** It checks these exact lines in the embedded
  script:
  - `runuser -u "${SERVICE_USER}" -- … --bootstrap-admin "${BOOTSTRAP_ADMIN}"`, with no `|| true`,
    inside `if [[ -n "${BOOTSTRAP_ADMIN}" ]]`;
  - `refuse_symlink "${artifact}"`;
  - the order: stop the unit, then the operator loop, then the admin block, then
    `# ----- 6. systemd unit`.

INSTALL-RUN is a textual proof, like `main_test.go:438-480`. It catches the mutations listed, not
every wrong edit. A stubbed run of the script is a §9 follow-up.

The build added mutations to some rows; §12 lists them. The `adm.json` set has 25 entries.

## 6. Docs to change

**In the lane (C3):**
- **`src/signer-server/README.md`:**
  - replace `:230-237` with a short "Roles" note: operators vote; admins cancel one request at a
    time and never vote or count toward N (built as `## Roles` at the end of the README, §12);
  - add an "Add an admin" section after "Add an operator" (`:49-63`), covering:
    - upgrade and restart the service first;
    - the command, with the output file in the state directory;
    - artifact handling: read it as root, enroll, delete;
    - that there is no removal yet;
  - show `SIGNER_SERVER_BOOTSTRAP_ADMIN` in "Add an admin", with a name of the reader's own and a
    prompt for it in the manual command; the main install example does not set it;
  - add the admin artifact to the file list (`:45`), with two lines:
    - a partial artifact from a crash is refused until removed;
    - an artifact left over from an older database is refused while its account does not exist;
      remove it before bootstrapping again.
- **`pkg/signerkit/hosted/refapp/README.md`** (`:15-16`), in C2: Approve and Deny stay disabled
  for non-operators.

**By the orchestrator (step O, §7).** These files are reserved: `docs/**` and root docs are
forbidden to lanes (`wave3-lanes.md:114-117`), BUILD-PLAN status edits are orchestrator-only
(`:417`), and THREAT-MODEL and CHANGELOG are D3's (`:401`).
- **`docs/THREAT-MODEL.md`**, Tier 3 bullet (`:91-100`), two sentences: hosted accounts are made
  only offline by whoever controls the service account, with no HTTP sign-up or first-factor
  enrollment; admins can cancel but never approve.
- **`docs/BUILD-PLAN.md`:**
  - remove the owner question (`:161-167`);
  - add the lane to the merged list (near `:80-81` and `:92-93`) only at merge;
  - extend the release note at `:945-946` with how admins are created;
  - add the §9 follow-ups.
- **`docs/plans/v0.2/README.md`:** an index row for this page.
- **`CHANGELOG.md`**, under Unreleased:
  - a Security line for the pre-existing artifact flaw (1.5), with the rotate advice;
  - an Added line for `--bootstrap-admin`.

## 7. Commit plan

**ACC** below is the bar from `wave3-lanes.md:119`, with the commit's own packages for the race
run. Its last part is the owns check (`git diff --name-only <base>...HEAD | grep -vE '<OWNS>'`
empty). FROZEN-HOSTED is `approval-lifecycle-spec.md:166`. `$LOCK` is the lane test lock.
"Overlay proofs" means every mutation of that commit's rules is run as in §5 and recorded as
`KILLED <marker>` in the commit message, with its srcmut entry text in the handoff.

**C1. `signer-server: re-enable --bootstrap-admin; refuse foreign-owned and pre-account artifacts`**
- **Owns:**
  - `main.go` (bootstrap hunks, and the `readOwnerFile` hunk kept separate and named in the
    message as the pre-existing fix);
  - `approvals_v2_startup_test.go` (delete the refusal test);
  - new `admin_bootstrap_test.go`.
- **Rules:** ENABLE, BLANK, EXCLUSIVE, ROLE-FIXED, SECRET-GEN, SECRET-OUT, ARTIFACT,
  ARTIFACT-OWNER, CRASH, LOG.
- **Accept:**
  - ACC with `./src/signer-server/...`;
  - `flock $LOCK go test -race -count=1 ./src/signer-server/...`, including the existing
    `TestBootstrapOperator*` and `TestLoadAPIKey*` tests unchanged;
  - FROZEN-HOSTED;
  - overlay proofs for all 16 C1 mutations;
  - `git diff --check`.
- **Size:** production +51/−11; tests +415/−15. About +466/−26.

**C2. `hosted: account roster at startup, admin end-to-end proof, account-writer closure, no vote
actions for non-operators`**
- **Owns:**
  - the `main.go` `buildServer` hunk;
  - `sqlitestore/operators.go` and `operators_test.go`;
  - `hosted/human_handlers.go` (the two detail handlers);
  - `human_execution_view_test.go`;
  - `refapp/README.md`;
  - new `admin_e2e_test.go`;
  - `diagnostic_closure_test.go`.
- **Rules:** NO-HTTP, VOTE-NEVER, VIEW, ROSTER-LOG.
- **Accept:**
  - ACC with
    `./src/signer-server/... ./pkg/signerkit/hosted/... ./pkg/signerkit/sqlitestore/...`;
  - the race run on the same packages;
  - FROZEN-HOSTED;
  - `flock $LOCK make test-refapp-js`;
  - overlay proofs for all 7 C2 mutations (5 srcmut-able, VIEW's counted once, plus 2
    overlay-only), NO-HTTP with `SSHGATE_TEST_SOURCE_OVERLAY`;
  - `git diff --check`.
- **Size:** production +50/−4; tests +285. About +335/−4.

**C3. `install: SIGNER_SERVER_BOOTSTRAP_ADMIN, checks before root, stop before bootstrap`**
- **Owns:**
  - `install/deploy.sh` and `install/deploy_test.go`;
  - `src/signer-server/README.md`.
- **Rules:** INSTALL-NAME, INSTALL-RUN.
- **Accept:**
  - `bash -n src/signer-server/install/deploy.sh`;
  - `flock $LOCK go test -count=1 ./src/signer-server/...`, including
    `TestDeployScriptSyntaxAndRequiredUnitWiring`;
  - the five installer overlay proofs (§5), each recorded;
  - the owns check;
  - `git diff --check`;
  - a case-insensitive grep of the diff for person names, home paths and hostnames (public repo).
- **Size:** `deploy.sh` +32/−6, plus about 27 lines moved; tests +90/−12; README +38/−9. About
  +160/−27.

**O. Orchestrator, at merge** (not a lane commit).
- **Files:**
  - `scripts/srcmut/sets/adm.json` (25 entries for the 13 srcmut rules, as built);
  - `docs/THREAT-MODEL.md`, `docs/BUILD-PLAN.md`, `docs/plans/v0.2/README.md`;
  - `CHANGELOG.md`;
  - this page's corrections (§12).
- **Accept:**
  - `make test-srcmut` over the 13 srcmut rules: ENABLE, BLANK, EXCLUSIVE, ROLE-FIXED,
    SECRET-GEN, SECRET-OUT, ARTIFACT, ARTIFACT-OWNER, CRASH, LOG, VOTE-NEVER, VIEW and ROSTER-LOG
    (each as `P-ADM-<rule>`);
  - `flock $LOCK make test`;
  - FROZEN-HOSTED.
- **Release gate.** The cold install by an outside tester (`docs/BUILD-PLAN.md:156`) should also:
  1. set `SIGNER_SERVER_BOOTSTRAP_ADMIN`;
  2. sign in as the admin;
  3. cancel one request;
  4. see the roster line in `journalctl -u sshgate-signer-server`.
- **Size:** about +295/−7 (the set about +280, docs about +15/−7).

**Total:** about 1,250 lines. About 135 of them are production code; the rest are tests, proof data
and docs.

## 8. Decisions

- **ORCH-1. Re-enable the original offline command; add no web setup flow.**
  - *Basis:* spec E6 (`approval-lifecycle-spec.md:252`). The refusal's only stated reason
    (2289747) is closed by A11 (`human_handlers.go:1059`, `:1136`; gap ruling 9).
  - *Reversible:* the refusal is four lines.
- **ORCH-2. Any number of admins, idempotent per name, with no "first admin only" lock.**
  - *Basis:* E6 says it "mirrors" operator bootstrap, which takes a roster. A second admin crosses
    the same boundary as the first (3.1).
  - With no factor reset (R2), a lock would make a lost admin factor unrecoverable without manual
    database work.
- **ORCH-3. The secret is born in the process and leaves only through the 0600 artifact; no secret
  input exists.**
  - *Basis:* the shipped operator path (`main.go:758-779`; README `:35`, `:63`).
  - The brief's argv and environment concern is met by having nothing secret to pass.
- **ORCH-4. The audit record is the command's outcome line plus a startup roster line in the
  journal. No new audit event or outbox namespace.**
  - *Basis:* 3.6. The audit wire is keyed by request and frozen. A database record proves nothing
    against the only parties who can bootstrap. A journal entry, once written, is out of the
    service account's reach.
  - *Reversible:* two log lines.
- **ORCH-5. The installer takes one optional name, checked before root and kept separate from the
  roster. The pure checks move above preflight, and `need_sudo` follows them at once.**
  - *Basis:* aa0918c's installer block, and the refusal test's own before-preflight pattern
    (`deploy_test.go:14-25`).
- **ORCH-6. A blank bootstrap flag, or bootstrap combined with any other one-shot mode, is
  refused, not ignored.**
  - *Basis:* today's refusal deliberately covers `" "` (`approvals_v2_startup_test.go:84`). A
    silent fall-through or a silent no-op would look like success.
- **ORCH-7. Non-operators get no vote actions in their challenge (P-ADM-VIEW).**
  - *Basis:* decided rows already get empty actions (`human_handlers.go:889-891`), and the refapp
    already disables both buttons on an empty list (`request.js:23-24`). Enforcement is unchanged.
  - *Reversible:* a display change only.
- **ORCH-8. Lanes prove mutations by recorded overlay runs. The orchestrator adds the durable srcmut
  set at merge.**
  - *Basis:* the lane contract reserves `scripts/**` (`wave3-lanes.md:114-117`). New srcmut
    entries were an orchestrator edit before (`:254`). P4.0c (98b02f5) and the sets p43 and p44
    are the durable-set precedent.
  - Overlay proofs alone cannot be re-run after merge; `docs/BUILD-PLAN.md:215` still lists "the
    A11 mutation-script selector" as an open P3.
- **ORCH-9. Fix the artifact reader in this lane, as its own hunk and test, and refuse an artifact
  that exists before its account.** This replaces the earlier ruling that accepted R1.
  - *Basis:* 1.5. It is a pre-existing flaw on the code path this work re-enables. The fix follows
    the policy-key reader's precedent (`sshgate-signer-telegram/main.go:672-712`).
  - It changes behaviour for operators too: a stale artifact now stops a bootstrap instead of being
    re-enrolled. That is strictly safer.
- **ORCH-10. Leave out admin removal, factor reset and hosted deny-all.**
  - *Basis:* no account-removal path exists for any role (`store/store.go:207-265`). Deny-all
    moves to v0.3 (R-Q4).
  - Step-up for cancel and a login lockout are not dropped: they are §9 follow-ups.
- **ORCH-11. The installer stops an existing unit before step 5.**
  - *Basis:* this closes the old-binary window that 2289747 refused admin bootstrap for (3.7). It
    also ends bootstrap migrating a database under a running old binary.
  - *Cost:* a failed or interrupted install after the stop starts the service again from an exit
    trap, on the new binary step 4 installed, so ORCH-11's goal (no old binary serving while
    accounts are made) still holds; the service is down only for the length of the run.
  - *Reversible:* one block.

**OWNER: none.** The trust-boundary call was the owner's 2026-12-05 decision: hosted admins exist,
and whoever controls the service account creates them offline. Read with spec E6, that settles it.
Everything above follows precedent and can be reversed before release.

The owner should still know three facts:
- An admin, once made, cannot be removed without manual database work (R2).
- An admin session can be obtained by guessing codes. That is about 5% a day per known name at
  today's limits, and cancel then needs no step-up. This is pre-existing (3.10), and §9 has the
  follow-up.
- Since v0.1.5, a manual operator bootstrap into a shared directory could be planted (1.5). C1
  fixes it, and the CHANGELOG says how to recover.

## 9. Follow-ups (before the v0.2 release gate)
- **Login lockout and step-up on cancel** (review P2-4, residual R5).
  - *What:* a per-principal lockout after a few failed codes, and step-up on cancel when
    `--require-step-up` is on.
  - *Why not here:* both are in hosted auth and the cancel contract, outside this lane's files,
    and the weakness predates admins. Admins make it count, because they are the only class with
    an active power that needs no step-up.
  - *Evidence:* 3.10.
  - *Status:* a binding v0.2 release-gate line in `docs/BUILD-PLAN.md`; its own lane. Until it is
    in, the README's main install example creates no admin. *Done:* built by lane ADM-L
    ([hosted-totp-lockout.md](hosted-totp-lockout.md)) and merged into the integration branch on
    2026-12-06 (`007ccda`).
- **A stubbed run of the installer** (review P2-5).
  - *What:* run `deploy.sh` with `need_sudo` neutralised and stub commands on `PATH`. Record the
    `runuser` and `systemctl` argv, and assert the user, the flag, the artifact path and the order.
  - *Why not here:* the script calls more than a dozen external tools. Stubbing them is its own
    piece of work. C3's textual proof catches the listed mutations.
  - *Status:* the review-fix round ran it once by hand (stub tools in a user and mount namespace
    with a subordinate uid): a failure after the stop leaves the service running, a unit stopped
    beforehand stays stopped, SIGTERM leaves it running, and a non-ASCII name under a UTF-8
    locale is refused before any `systemctl` call. It is not a committed test.
- **Insert-if-absent for the bootstrap factor** (review P3-4, residual R4).
  - *What:* a store call that stores a secret only if none exists, so that concurrent bootstraps
    cannot replace a factor.
  - *Why not here:* only root or the service account can race, the failure is visible at login,
    and it fails closed.
- **A hash of the secret for the resume path** (recheck N5, residual R1).
  - *What:* store a hash of the secret with the account before writing the artifact, and resume
    only on a match. That closes the stale-artifact case once the row exists, and a filesystem
    that misreports the owner.
  - *Why not here:* it needs a schema change.
- **An injectable `lstat`** (recheck N3), if wanted, to prove `O_NOFOLLOW` and the
  descriptor-owner check by test. The precedent is the policy-key reader in
  `src/signer/cmd/sshgate-signer-telegram`. It is a second production seam for two P3 properties.

## 10. Out of scope (v0.3)
- An account removal and factor-reset command that works offline, like bootstrap (R2).
- Hosted deny-all (R-Q4).

## 11. Review fold-in (2026-12-06)

| Finding | Change |
|---|---|
| P1-1 planted artifact | 1.5, 3.4, 3.8; P-ADM-ARTIFACT-OWNER; the fresh-account rule in P-ADM-ARTIFACT; ORCH-9; R1 closed |
| P1-2 srcmut refuses `deploy.sh` | Installer proofs by recorded overlay runs; 13 srcmut rules, 3 overlay-only; `need_sudo` moved before path discovery |
| P2-1 store layer not scanned | P-ADM-NO-HTTP covers the whole in-module closure, with SQL allowlist and `REPLACE`/`DELETE` |
| P2-2 raw IDs in the roster line | `%q`, a mutation for it, and a failed read fails the start |
| P2-3 old binary during upgrade | Installer stops the unit before step 5 (ORCH-11); README says restart first |
| P2-4 guessable admin session | 3.10, R5, the owner facts, §9 |
| P2-5 textual installer proof | Exact-line checks, two more mutations, stated as textual; stubbed run in §9 |
| P2-6 reserved files | Docs, CHANGELOG and `adm.json` moved to orchestrator step O |
| P3-1 maintenance flags | Added to P-ADM-EXCLUSIVE |
| P3-2 partial artifact | Row in 3.5, README line |
| P3-3 one mutation, two guards | Separate mutations per exclusion |
| P3-4 concurrent runs | Claim corrected (3.2), R4, §9 |
| P3-5 roster line scope | Logs operators and admins; limits stated in 3.6 |
| P3-6 VOTE-NEVER red by status | Red signal is the exact 403 body; "non-operator" defined in P-ADM-VIEW |

## 12. Build record (2026-12-06)

The text above is corrected in place. This section says what departed from the design, and why.

**C1 (ba573f8).**
- **One reader, no `readOwnerFileForUID`** (4.2 ARTIFACT-OWNER). With a separate `ForUID`
  function, nothing could prove that the production readers delegate to it. With one function and
  a replaceable `expectedOwnerUID`, there is no delegation to skip. The mutation `owner-unchecked`
  is killed by the direct test and by `TestBootstrapResumeRefusesForeignOwnedArtifact`, where only
  the owner check stops the file.
- **`owner_file_test.go`** holds the three reader tests (§5), so the reader hunk can be
  cherry-picked for a patch release.
- **`O_NONBLOCK`.** A planted FIFO at the artifact path blocked the open; it is now refused as
  not regular. Pinned by `TestBootstrapArtifactFIFORefusedWithoutBlocking` (`fifo-blocks`), one
  more P-ADM-ARTIFACT entry.
- **Role-aware errors.** The name-grammar, create and look-up errors name the role, as well as the
  missing-artifact error.

**C2 (4100cf8).**
- **`viewerRole`** returns "may vote" and "is admin" in one lookup. It runs before the challenge
  is issued, because `allowed_actions` is inside the challenge MAC (`vote_challenge.go:34-55`); the
  old `viewerIsAdmin` ran after issuance and is deleted. P-ADM-VIEW's mutation makes `viewerRole`
  answer "may vote" for any found user, one site that covers both views.
- **`vote_challenge_test.go`.** Its stub store now answers `GetUser` with not-found: the earlier
  lookup reached the stub's nil embedded store and panicked. No assertion changed.
- **NO-HTTP** names `hosted.updateCredential` for the sign-count update, and fails when an
  allowlisted site is not reached. It shares the `go list` walk with the diagnostic check.
- **ROSTER-LOG** cuts IDs over 128 bytes (4.2), pinned by `TestAccountRosterLineStaysBounded` and
  a 70,000-byte case in `TestStartupLogsAccountRoster` (`roster-bounded`).
- **refapp README.** The sentence sits with the allowed-actions paragraph (`:10-13`), next to the
  challenge it explains.

**C3 (cf9b11e).**
- **README `## Roles`** went to the end of the README. In place it would have taken the
  following migration paragraph from "Durable ordinary approvals". It also says how to read the
  startup roster line.
- **`TestDeployValidatesBeforePreflight`** also checks that, with no settings, the script stops at
  `SIGNER_SERVER_RP_ID` rather than at the root check. A plain assertion, not a mutation proof.
- **The summary** lists the admin artifact in the existing "Bootstrap artifacts" list, marked
  `(admin)`. The invalid-admin message does not echo the name, which may hold control characters.

**Review fixes (a20b9c4)**, after both implementation reviews returned GO.
- The exit trap and `LC_ALL=C` (3.7, INSTALL-NAME, INSTALL-RUN, ORCH-11).
- Artifacts name their role, and the refusals say what to do: "remove the artifact if the factor
  was rotated, then rerun"; "chmod 600 it"; for an entry found before the account exists, "if it
  is a leftover bootstrap artifact for this database, remove it and rerun".
- NO-HTTP matches callers by package, receiver and function, pins the two enrollment flows, and
  covers `UPDATE OR` and schema-qualified tables.
- The README's main example creates no admin until login lockout and step-up on cancel are in (§9).
- The stale-artifact claim narrowed (3.4, R1).

**Mutations added in the build.** srcmut entries: `artifact-open-blocks` (`fifo-blocks`),
`roster-id-uncut` (`roster-bounded`), `artifact-names-operator` (`admin-enable`) and
`artifact-role-ignored` (`artifact-role`). Overlay-only: one mutation for `install-name-locale`,
three for `install-restart-on-failure` (no trap; the stop not remembered; the flag kept after the
restart), and three more for NO-HTTP (an enrollment call from login, `UPDATE OR REPLACE users`, a
schema-qualified table).
