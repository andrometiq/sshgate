# SSHGate v0.3.0 — Tier 3 (`sshgate-signer-server`) Release-Readiness Plan

**Status:** Built and shipped in v0.4.0 (no separate `v0.3.0` tag was cut; hardened after independent pre-code security critique on 2026-12-21 — all 6 BLOCKERs, 8 MAJORs, and 6 MINORs folded below)
**Target release:** `v0.3.0` (caveat-free release of Tier 3 `sshgate-signer-server`)
**Branch:** `feat/v0.3-tier3-release`

---

## 1. Outcome & Architectural Boundary

`v0.3.0` graduates **`sshgate-signer-server` (Tier 3)** from an engineering/pre-release foundation to a release-ready hosted approval boundary and removes the Tier-3 release caveat from `.github/workflows/release.yml` and all project documentation.

### Architectural invariants (locked; zero drift)
1. **Pure hosted signer — ZERO SSH keys, ZERO outbound SSH:** `sshgate-signer-server` holds only the Ed25519 signing key, SQLite approval/policy ledger, and embedded human web UI. Target SSH keys stay with the operator's agentic client (`sshgate-mcp` + local `sshgate-signer-telegram` hosted proxy). Any future remote SSH relay / hosted HTTP MCP service for key-less web chats (Claude.ai, ChatGPT, Gemini Chat) lives in a **separate service/process boundary** that calls `sshgate-signer-server` over its normal HTTPS API (Work Item 4).
2. **Unit-3 hosted policy authority is already implemented and audited** (`src/policy*`, `pkg/signerkit/sqlitestore/policy_*`, `pkg/signerkit/hosted/policy_*`, migrations 1–9). `v0.3.0` does **not** weaken or rewrite frozen Migration 6 policy triggers or checks.
3. **Zero `FROZEN-LOCAL`, `FROZEN-HOSTED`, or `FROZEN-MCP` regressions:**
   - The sole permitted frozen-test edit in this entire plan is the named future-version bump `10 → 11` in `TestMigrationLedgerRejectsNameAndFutureVersionDrift` (`pkg/signerkit/sqlitestore/policy_migration_test.go:171`), matching Migration 9's precedent (`docs/plans/v0.2/hosted-totp-lockout.md:214`).
   - All existing `/v1/*`, `/v2/*`, `/v2/policy/*`, `/ui/policy/*`, and existing `/auth/*` + `/ui/request/*` JSON response shapes remain byte-for-byte compatible when new optional fields are omitted.
4. **Honest scope boundary (documented clearly, NOT release caveats):**
   - Single-node SQLite, operator-managed HTTPS reverse proxy/DNS/backups, shared machine bearer token (per-client tokens deferred), hosted fail-closed refusal of standing grants / reveal / signed network reads / box-to-box transfer, and TOTP-only step-up on the frozen Migration 6 policy plane remain accurately documented in `src/signer-server/README.md` and `docs/THREAT-MODEL.md`.
   - `#80` multi-mode gate enforcement + Unit-4 CLI remain scheduled separately and do not block Tier-3 hosted command-signing graduation.

---

## 2. Milestones & Hardened Contracts

### Milestone V3-1: SQLite Migration 10, Policy Binding Cursor Fix & Pre-Existing Hygiene

**Deliverables:**
1. **SQLite Migration 10 (`approvals_v2_pending_index`):**
   - In `pkg/signerkit/sqlitestore/migrations.go`, append version `10`, name `"approvals_v2_pending_index"`:
     ```sql
     CREATE INDEX IF NOT EXISTS idx_approvals_v2_pending
       ON approvals_v2(created_at, client_id, sub_principal, request_id)
       WHERE decision_status IS NULL;
     ```
   - Eliminates the full table scan and temp B-tree sort in `ListPendingV2` (`pkg/signerkit/sqlitestore/approvals_v2_pending.go:16-25`).
   - Named `10 → 11` future-version bump across ALL three test sites:
     - `pkg/signerkit/sqlitestore/policy_migration_test.go:171` (`TestMigrationLedgerRejectsNameAndFutureVersionDrift` — `FROZEN-HOSTED`, named bump per Migration 9 precedent)
     - `pkg/signerkit/sqlitestore/totp_lockout_test.go:655,663` (`TestClearTOTPLockoutRefusesNewerSchema`)
     - `src/signer-server/cmd/sshgate-signer-server/clear_totp_lock_test.go:213` (`TestClearTOTPLockNewerSchema`)
   - Regression test `TestMigration10PendingIndexAndClearLockout`: populates pending and settled rows, runs `EXPLAIN QUERY PLAN` for `ListPendingV2` **both without and with `V2PendingCursor`** proving `idx_approvals_v2_pending` is used (no `SCAN approvals_v2`, no `USE TEMP B-TREE`), and proves `ClearTOTPLockout` succeeds on schema v10.
2. **Fix single-connection cursor deadlocks in `scanPolicyLedgerMode`:**
   - In `pkg/signerkit/sqlitestore/policy_binding.go`:
     - Close `rows` (`:525-586`) before looping over collected requests to call `verifyRequestPolicyKeys(ctx, queryer, request, meta.AuthorityID)` (previously `:544`).
     - Collect `(head.SignerKeyID, head.SignerPublicKey)` in the `headRows` loop (`:647-672`), close `headRows`, then run `requireBoundPolicyKey` (previously `:662`).
   - Regression test calling `VerifyAuthorityBinding` on a `:memory:` DB (`SetMaxOpenConns(1)`) containing active policy requests and heads.
3. **Fix stale `srcmut` entry (`scripts/srcmut/sets/p44.json`):**
   - Update `net-reason-omitted` (`P-M-NET-REASON`) to match `src/mcp/tools/netroute.go:29-32` (`approvalplan.ValidateRationale`):
     - `old`: `"reason, err := approvalplan.ValidateRationale(in.Reason)\n\tif err != nil {\n\t\treturn networkRefusal(VerdictNetworkNeedsReason)\n\t}"`
     - `new`: `"reason, _ := approvalplan.ValidateRationale(in.Reason)\n\tif false {\n\t\treturn networkRefusal(VerdictNetworkNeedsReason)\n\t}"`
   - Proof: `make test-srcmut SRCMUT_WORKERS=4` passes **131/131** (every declared mutant in `scripts/srcmut/sets/*.json`).
4. **Harden `readOwnerSecretFile` (`src/signer/cmd/sshgate-signer-telegram/main.go:877-904`):**
   - Add `var expectedOwnerUID = os.Geteuid` (matching `sshgate-signer-server/main.go:929`), open with `os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)`, verify `syscall.Stat_t.Uid == uint32(expectedOwnerUID())`, and retain `SameFile`, `IsRegular`, and `mode&0o077 == 0`. Add unit tests for symlink refusal, FIFO non-blocking refusal, and wrong-owner UID refusal.
5. **Fix `TestTelegram_NotificationBurstBoundedWhileAcknowledgementsBlocked` (`src/signer/backend/telegram_concurrency_test.go:112`):**
   - Remove `t.Parallel()` (measures process-wide `runtime.NumGoroutine()`; confirm line 34 does not measure `runtime.NumGoroutine()`).

**Acceptance:**
- `make vet`, `go test -race -count=1 ./pkg/signerkit/sqlitestore/... ./src/signer/... ./src/signer-server/...`, `FROZEN-HOSTED`, `FROZEN-LOCAL`, `make test-srcmut SRCMUT_WORKERS=4` (131/131), `make verify-no-sqlite-local verify-no-humanauth-local`.

---

### Milestone V3-2: Hosted `deny-all` (Admin Bulk Cancel Pending — v2, Snapshot-Bound)

Implements the deferred v0.2 ruling `R-Q4` (`docs/plans/v0.2/wave3-gap-rulings.md:677-686`, `approval-lifecycle-spec.md:465,752`).

**Security & semantics:**
- **Role:** Admin-only (`role == "admin"`), enforced via `requireAdmin` before snapshot/confirm AND re-verified inside each per-item `engine.transact` (`SELECT role FROM users WHERE id = ?`). Operators receive `403 {"error":"admin role required"}`.
- **Plane scope:** v2 `approvals_v2` only (matching Telegram `/deny_all` and `R-Q4`). Snapshot responses include `v1_pending_count` counted via plain SQLite `SELECT COUNT(*) FROM requests WHERE status = 'pending'` (optional SQLite helper on `*sqlitestore.DB`, fallback to `ListPending` for minimal `Store`; busy → `503 {"error":"busy — retry"}`) so the UI warns if legacy v1 items remain for individual cancel. Policy plane (`/ui/policy/*`) has no cancel or deny-all.
- **Paginated, fail-closed, no silent truncation (`limitV2` cap safe):**
  - Paginates `ListPendingV2` using `V2PendingCursor` in batches of `<= 256` (plain WAL reads, zero `BEGIN IMMEDIATE` write locks; busy → `503 {"error":"busy — retry"}`), applying `ap.Clock` / `ap.View` in memory so expired rows are skipped and cannot hide live rows behind them.
  - Enforces a hard scanned-row bound (`maxHostedDenyAllScanRows = 4096`) to prevent expired-row CPU DoS (`503 {"error":"busy — retry"}` if exceeded).
  - Stops as soon as `len(live) > maxHostedDenyAllItems` (`256`):
    - If `len(live) == 0`: returns `409 {"error":"nothing pending","v1_pending_count":<n>}` without storing a snapshot.
    - If `len(live) > 256`: returns `409 {"error":"too many pending approvals; cancel individually","v1_pending_count":<n>}` without truncating or storing a snapshot.
    - If any live pending v2 row cannot be summarized/rendered: fails closed (`500`) without storing a partial snapshot.
- **In-memory snapshot store (`hostedDenyAllStore`, fail-closed — no cross-admin eviction):**
  - Bounded (`maxSnapshots = 64` total, `maxPerSession = 8`), `TTL = 5 * time.Minute` monotonic (`time.Now()`), cleared on restart/close.
  - Sweeps **expired entries only**; if still at capacity, fails closed (`429 {"error":"too many pending snapshots; try again later"}`) — NEVER evicts another admin's live armed snapshot!
  - Each snapshot stores: `id` (128-bit random hex), `sessionID`, `userID`, `engine *ApprovalV2Engine`, `chalHash [32]byte` (`sha256` of 128-bit random challenge), `createdAt` (monotonic), `expiresAt`, and `items []denyAllSnapshotItem{Key, Handle, RequestID, PlanHash}`.
- **Fresh step-up required on `deny-all/confirm` (NO `cancelGrace` bypass!):**
  - Unlike single-item cancel (which uses 5-minute `cancelGrace`), bulk-canceling up to 256 pending requests ALWAYS requires **fresh step-up** (`step_up_totp` or `step_up_webauthn`) when `h.Cfg.RequireStepUp` is true (never bypassed by `cancelGrace`, and does not silently expand a stolen-session blast radius).
- **HTTP routes (both under `h.withSessionMutation` — session cookie only, strict `Origin`, `application/json`, `decodeStrictJSON`, 64 KiB cap):**
  1. `POST /ui/v2/deny-all/snapshot` (body `{}` or empty `ContentLength == 0`):
     - Checks `requireAdmin`, `ordinaryEngine != nil` (`503 "approvals unavailable"`), `allowSignedIn(w, userID, "deny_all_snapshot")` (dedicated bucket so snapshot refreshes cannot starve `"session"` / `"vote"` step-up!).
     - Performs paginated plain WAL read, creates snapshot, returns `200`:
       ```json
       {
         "snapshot_id": "...",
         "challenge": "...",
         "expires_at": "2026-12-21T02:00:00Z",
         "items": [
           {
             "handle": "...",
             "request_id": "...",
             "plan_hash": "...",
             "kind": "...",
             "requester": "...",
             "created_at": "...",
             "expires_at": "...",
             "commands": ["..."]
           }
         ],
         "v1_pending_count": 0
       }
       ```
     - Zero DB mutations (classified `guardChallenge` in `stepup_closure_test.go`, verified by `dbSnapshot`).
  2. `POST /ui/v2/deny-all/confirm` (body `{snapshot_id, challenge, step_up_totp?, step_up_webauthn?}`):
     - Exact check ordering **before** consuming step-up or snapshot:
       1. `requireAdmin` (403)
       2. `ordinaryEngine != nil` (503)
       3. Validate `snapshot_id != ""` and `challenge != ""` (400)
       4. Peek snapshot under mutex: exists, not expired, `snap.sessionID == session.ID`, `snap.userID == userID`, `snap.engine == h.ordinaryEngine`, `subtle.ConstantTimeCompare(sha256(challenge), snap.chalHash) == 1`. On mismatch/expiry: `409 {"error":"snapshot expired or invalid — reload and try again"}` (zero step-up spent!).
       5. When `h.Cfg.RequireStepUp` is true, require **fresh** step-up (`step_up_webauthn` or `step_up_totp` under `allowSignedIn(w, userID, "vote")`). On `401`/`429`/`503`, snapshot stays intact so the admin can supply their code/passkey and retry without re-snapshotting. (Note: two concurrent confirm calls racing past peek → step-up → atomic pop let the loser spend a proof before receiving `409`, matching single-item cancel.)
       6. Atomically remove snapshot under mutex (if already removed by a concurrent confirm → `409`).
     - Iterate `snap.items` in snapshot order (checking `r.Context().Err() != nil` before each item so deadline/cancellation marks remaining items `not_attempted / unavailable` and STILL returns `200` with accurate per-item results — never a `500` hiding already-canceled items!):
       - Run `engine.transact` with in-tx `SELECT role FROM users WHERE id = ?` (`errCancelAdminRole` if revoked) and `ap.AdminCancel{PlanHash: item.PlanHash, Admin: userID}`:
         - `err == nil && answer.Reason == "" && after.Header.Decision != nil && after.Header.Decision.Status == ap.ApprovalCanceled` → `Outcome: "canceled"`
         - `err == nil` (`answer.Reason == "already_resolved"` or non-canceled decision) OR `isCode(err, ap.CodeNotFound)` → `Outcome: "not_attempted", Reason: "already_resolved"`
         - `isCode(err, ap.CodeConflict)` → `Outcome: "not_attempted", Reason: "plan_changed"`
         - `isCode(err, ap.CodeBusy)` or `isSQLiteBusy(err)` → `Outcome: "not_attempted", Reason: "busy"`
         - `errors.Is(err, errCancelAdminRole)` or `isCode(err, ap.CodeLifecycleUnavailable)` → mark current AND all remaining items `Outcome: "not_attempted", Reason: "unavailable"` and **break immediately** (do not run remaining txns after role revocation!)
         - `isCode(err, ap.CodeStorageUncertain)` or unexpected storage error → `Outcome: "unknown", Reason: "storage_uncertain"`
       - Already-canceled items stay canceled even if a later item hits `busy`/`storage_uncertain`.
     - Nudge audit flusher once after the loop (`h.nudgeAuditFlush()`).
     - Return `200`:
       ```json
       {
         "canceled": 2,
         "not_attempted": 1,
         "unknown": 0,
         "results": [
           {"handle": "...", "request_id": "...", "outcome": "canceled"},
           {"handle": "...", "request_id": "...", "outcome": "not_attempted", "reason": "already_resolved"}
         ]
       }
       ```
     - Classified `guardStepUp` in `stepup_closure_test.go` (401 + 0 DB writes without step-up).
- **Refapp UI (`pending.html`, `pending.js`):**
  - `GET /ui/pending` adds additive `"viewer_can_cancel"` (`role == "admin"`) and `"viewer_has_passkey"` booleans without altering error handling in `authorizeUIList`.
  - When `viewer_can_cancel` is true and v2 pending items exist, show `"Deny all pending…"` control.
  - Clicking loads `/ui/v2/deny-all/snapshot`, renders every item in the snapshot (handle, kind, requester, redacted commands — text nodes only, neutralized, zero `innerHTML`) plus any `v1_pending_count` warning, and reveals `"Confirm deny all"` + `#deny-all-step-up` (TOTP box + Passkey step-up button).
  - 401 `"step-up required"` reveals `#deny-all-step-up` while keeping the snapshot armed; TOTP box clears on every answer except 503 `"busy — retry"`.

---

### Milestone V3-3: Passkey (WebAuthn) Enrollment UI, Credential Management & Passkey Step-Up (`R-L3`)

Implements `R-L3` (`docs/plans/v0.2/hosted-totp-lockout.md:343`) and closes the UI passkey-enrollment gap (`src/signer-server/README.md:94`, `docs/FUTURE.md:101`).

**Security & ceremony design:**
1. **Enforce WebAuthn User Verification (`UV=true`) & `CloneWarning` (`pkg/signerkit/hosted/auth.go`):**
   - Set `AuthenticatorSelection.UserVerification = protocol.VerificationRequired` in `webauthn.New` (and explicitly pass `webauthn.WithUserVerification(protocol.VerificationRequired)` on `BeginLogin` and `BeginStepUp`), so UP-only taps without PIN/biometric (`UserNotVerified: true`) are rejected with `ErrAuthFailed` on login, registration, and step-up.
   - Share a single `finishAssertion` helper between `FinishLogin` and `FinishStepUp` that:
     - Rejects `cred.Authenticator.CloneWarning == true` with `ErrAuthFailed`.
     - Serializes/monotonic-checks `SignCount` updates (`UpdateCredential` under a dedicated per-`AuthManager` credential mutex + checking stored `SignCount` before writing so concurrent assertions cannot regress `SignCount` and trigger false `CloneWarning`).
2. **Strict ceremony & session separation (`pkg/signerkit/hosted/auth.go`):**
   - Separate `ceremonyRegister`, `ceremonyLogin`, and `ceremonyStepUp` on `pendingChallenge`.
   - Bind `sessionID string` onto `ceremonyRegister` and `ceremonyStepUp` challenges (`BeginRegistration(ctx, userID, sessionID)` / `FinishRegistration(ctx, userID, sessionID, challengeID, body)` and `BeginStepUp(ctx, userID, sessionID)` / `FinishStepUp(ctx, userID, sessionID, challengeID, body)` — update all test call sites in `auth_test.go`, `totp_lockout_test.go`, `human_handlers.go`, and fixture text `diagnostic_closure_test.go:342`).
   - Separate sub-cap for `ceremonyStepUp` inside `challengeStore` so `stepup/begin` cannot exhaust `login/begin` or `register/begin` slots.
   - `FinishLogin` strictly rejects `ceremonyStepUp` challenges; `FinishStepUp` strictly rejects `ceremonyLogin` and `ceremonyRegister` challenges; cross-session `sessionID` mismatch is rejected; challenge is atomically popped on verification attempt (single-use, 2m TTL).
   - `FinishStepUp` NEVER reads, increments, or gets blocked by `totp_lockout` (`R-L3`).
3. **Inline step-up wire shape (additive, 100% backward-compatible):**
   - `POST /auth/webauthn/stepup/begin` (`withSessionAuthLimit`, `{}` or empty body): returns `400 {"error":"no passkeys registered"}` if user has 0 credentials; else `200 {"challenge_id":"...", "options":...}`. Classified `guardChallenge` in `stepup_closure_test.go` (0 DB writes, CSRF Origin + `application/json` + rate limit enforced).
   - Shared payload:
     ```go
     type webAuthnStepUpPayload struct {
         ChallengeID string          `json:"challenge_id"`
         Response    json.RawMessage `json:"response"`
     }
     ```
   - Additive optional `StepUpWebAuthn *webAuthnStepUpPayload \`json:"step_up_webauthn,omitempty"\`` on:
     - `voteRequest` (`POST /ui/request/{id}/{approve|deny}`, `POST /ui/v2/request/{handle}/{approve|deny}`) — records `authn = "webauthn"`. On **`/ui/policy/requests/{review_id}/{approve|deny}`**, reject `voteBody.StepUpWebAuthn != nil` with `400 {"error":"policy votes require TOTP step-up"}` immediately after `decodeStrictJSON` (before `VoteStepUpRequired` check!), preserving frozen Migration 6 policy invariants.
     - `cancelV1Request`, `cancelV2Request` (verified passkey opens 5m `cancelGrace` just like TOTP), `denyAllConfirmRequest` (fresh step-up, no `cancelGrace`).
     - `enrollmentAuthRequest` (`POST /auth/totp/enroll`, `POST /auth/webauthn/register/begin` — keeps existing `current_totp` alongside additive `step_up_webauthn`; never covered by `cancelGrace`!).
     - `deleteCredentialRequest` (`POST /auth/webauthn/credentials/{id}/delete` — accepts `step_up_totp` or `step_up_webauthn`; never covered by `cancelGrace`!).
   - Mutual exclusivity: supplying BOTH TOTP and `step_up_webauthn` returns `400 {"error":"supply only one step-up method"}`.
   - Exact error contract:
     - Failed/missing `step_up_webauthn` on vote/cancel/deny-all returns `401 {"error":"step-up required"}` (and `401 {"error":"factor step-up required"}` on enroll/register/delete) — NEVER `"unauthorized"`, which triggers `gotoLogin()` in `app.js:24`!
     - Busy on v2 vote after passkey step-up consumed returns `503 {"error":"busy — retry with a fresh passkey check"}` (distinct from TOTP's `"busy — retry with a fresh code"`).
   - Pre-check ordering preserved 100%: ALL role/existence/pending/challenge/`plan_hash`/snapshot checks execute BEFORE consuming `step_up_webauthn`.
   - **Update `scripts/srcmut/sets/adml.json` in the SAME commit** for any literal `old` line changed in `human_handlers.go` / `human_cancel.go` / `auth.go`, verifying `make test-srcmut SRCMUT_WORKERS=4` stays 100% green (`adml-grace-covers-enroll` MUST still prove cancel grace never covers enrollment or credential deletion!).
4. **Passkey listing & atomic last-factor-safe deletion:**
   - Add `store.ErrLastFactor = errors.New("store: cannot remove last authentication factor")` and `DeleteCredential(ctx context.Context, userID string, id int64) error` to `store.Store`.
   - `sqlitestore.DB.DeleteCredential` runs inside a single `BEGIN IMMEDIATE` transaction:
     1. Checks `SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ?` → `store.ErrNotFound` if absent.
     2. Checks `EXISTS (SELECT 1 FROM totp_secrets WHERE user_id = ?) OR (SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?) > 1` → `store.ErrLastFactor` if false (eliminates TOCTOU race!).
     3. Executes `DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`.
   - Update `src/signer-server/cmd/sshgate-signer-server/diagnostic_closure_test.go` (`accountWriteSQLFuncs` += `storePkg + "DB.DeleteCredential"`, `accountWriterCallers["DeleteCredential"]` allowlisted strictly to the delete handler / `AuthManager.DeleteCredential`).
   - `GET /auth/webauthn/credentials` (`withSession`, read-only): returns `{"username":..., "role":..., "has_totp":..., "credentials":[{"id":1,"credential_id_prefix":"<first 4 bytes hex>","created_at":"RFC3339"}]}` (never returns raw credential blob).
   - `POST /auth/webauthn/credentials/{id}/delete` (`withSessionAuthLimit`): parses positive int64 `{id}` (400), pre-checks existence (404) & factor count (409) before spending step-up, verifies step-up (TOTP or passkey — always required regardless of `RequireStepUp`), calls `DeleteCredential` (re-enforcing atomic last-factor check → 409 / 404), returns `200 {"deleted":true,"id":<id>}`. Classified `guardStepUp` in `stepup_closure_test.go`.
   - Additive `"viewer_has_passkey"` boolean on `GET /ui/request/{id}` (set in `handleUIRequest` wrapper, NEVER inside frozen `summarizeWithSalt`), `GET /ui/v2/request/{handle}`, and `GET /ui/pending`.
5. **Refapp UI (`account.html`, `account.js`, `app.js`, `request.html`, `request.js`, `pending.html`, `pending.js`, `audit.html`, `policy-*.html`, `refapp_test.go`):**
   - Add `webauthnRegister(stepUpPayload)` and `webauthnStepUp()` to `app.js` (strict base64url conversion, no `innerHTML`, strict CSP).
   - Add `account.html` + `account.js` ("Passkeys"), linked in `<header><nav>` across ordinary and policy HTML pages (keeping `policy-*.js` completely untouched for `TestPolicyAssetsHaveOnlyTextNodeDataSinks`).
   - Update `request.html` / `request.js` and `pending.html` / `pending.js` (deny-all): inside `#step-up` / `#deny-all-step-up`, add a `"Verify with passkey"` button when `viewer_has_passkey` is true, keeping `#step-up-code` TOTP flow 100% compatible with every existing `approvals.test.js` test!
   - Update `wantAssets` and `TestHTMLHasNoInlineScript` in `pkg/signerkit/hosted/refapp/refapp_test.go`, and add Node tests in `refapp/test/` for passkey enrollment, deletion, and passkey step-up.

---

### Milestone V3-4: Full-Process Tier-3 E2E Test in CI (`tests/integration/hosted_e2e_test.go`)

- Compiles the real binaries (`sshgate-signer-server`, `sshgate-signer-telegram`, `sshgate-mcp`, without `-race` on child binaries to stay well within `strictint`'s 300s timeout!) and boots the real Docker `sshd` target provisioned with `sshgate-signer-server`'s `signing-key.ed25519.pub`.
- Generates an in-test TLS certificate with `DNSNames: ["localhost"]` AND `IPAddresses: [127.0.0.1]` for `httptest.NewUnstartedServer`, trusting it via `SSL_CERT_FILE` in `sshgate-signer-telegram`'s environment (`RPID: "localhost"`, `RPOrigins: ["https://localhost:<port>"]`).
- Covers all 8 end-to-end Tier-3 journeys (offline init/bootstrap, plane separation, TOTP login + passkey register/list/login via `virtualwebauthn`, approve write via passkey step-up -> real `gate` execution, `session` TOTP lockout bypassed by passkey step-up `R-L3`, deny write, admin `403` vote + single cancel + hosted `deny-all` across 2 concurrent pending writes, hosted fail-closed refusals + policy-authority bootstrap over `sshgate-signer-telegram` Unix socket verified via `policy.VerifyBaseManifest`).
- Registered in `scripts/strictint/main.go` `defaultIntegrationManifest` (`TestHostedTier3EndToEnd`), verified locally with `make test-integration-strict INTEGRATION_FIXTURE=tests/integration/fixtures/ci-ubuntu-24.04-absent.json` and `make selftest-integration-strict`.

---

### Milestone V3-5: Cross-Model Audit, Live HTTPS Tier-3 Smoke, Caveat Removal & `v0.3.0` Cut

1. Full verification: `make preflight`, `make test-integration-strict`, `make test-srcmut SRCMUT_WORKERS=4` (131/131), `make test-refapp-js`, all `FROZEN-*` selectors, all 6 TCB closures, `make verify-darwin-build`, fresh full `pii-audit`.
2. Independent multi-model security & code review on trust-boundary code (`auth.go`, `human_cancel.go`, `human_handlers.go`, `deny_all`, `sqlitestore` Migration 10 + `DeleteCredential` + `policy_binding.go`, `readOwnerSecretFile`). Fix all P0/P1 findings and re-audit to `GO`.
3. Owner-operated live Tier-3 HTTPS smoke (`docs/E2E-TEST-STRATEGY.md` row 5): the operator deploys `sshgate-signer-server` on an HTTPS host, enrolls a passkey in the browser, approves + denies 1 harmless write from their laptop (`backend.hosted`), and confirms audit evidence.
4. Release cut commit (after live smoke passes): bump `VERSION` (`v0.3.0`) + manifests, remove Tier-3 release caveat from `.github/workflows/release.yml:109` and all 14 inventory docs truthfully, update `CHANGELOG.md` `[0.3.0]` & `docs/BUILD-PLAN.md`, verify live CI 24/24 green + final release audit `GO`, then tag `v0.3.0` on owner explicit word.
