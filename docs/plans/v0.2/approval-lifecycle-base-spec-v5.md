# SSHGate #76 + #65 — rationale, approval assist, and asynchronous lifecycle

> **What this is:** the v0.2 approval-lifecycle design, v5 of 2026-07-19, which the owner ratified on 2026-10-02 with K1–K20 unchanged. The text is as ratified, with private references removed and the Status line set by erratum E1.
> **Amended by:** [approval-lifecycle-spec.md](approval-lifecycle-spec.md), the binding build plan. Its §1.1 errata and §1.5 state architecture override this text where they differ, and nothing in it changes a K-ruling.

- Status: **v5 ratified 2026-10-02 (K1–K20 unchanged)**
- Date: 2026-07-19
- Canonical scope: `docs/ROADMAP.md:174-185,466-504`

## 1. Outcome

Treat #76 and #65 as one approval-job product:

> An agent submits an immutable request with a human-readable reason and receives a
> request ID promptly. The operator reviews every bounded display-redacted command, its
> original-byte hash, plus clearly labelled advisory analysis. A human approval causes
> short-lived signatures to be minted and a singleton user executor to execute immediately.
> The agent later waits for or collects stored
> execution results; collection never triggers execution.

This preserves all four filed constraints:

1. the agent can dispatch several approvals and keep working;
2. no executable signature exists while a request is pending;
3. signature lifetimes remain short because execution starts at approval;
4. the human tap remains the only authority, regardless of the LLM output.

The design deliberately does **not** build #76's deterministic risk annotations. Those
must reuse #22's command plan/parser and remain last with the safeguard-sensitive work.

## 2. Code-grounded starting point

### 2.1 Already present

- The local signer accepts concurrent socket connections and the Telegram backend keeps
  concurrent pending requests keyed by request ID with first-result-wins resolution:
  `pkg/signerkit/socket.go:139-167`, `src/signer/backend/telegram.go:34-41,94-113,520-597`.
- The hosted machine plane already accepts a request, persists it, returns HTTP 202 plus
  `request_id`, and exposes a durable long-poll result:
  `pkg/signerkit/hosted/handlers.go:187-315`.
- The hosted approval engine signs the exact stored commands only after an authenticated
  vote reaches the threshold: `pkg/signerkit/hosted/approval_engine.go:140-280`.
- Hosted storage already provides bounded intake, pending-state CAS, votes, sessions,
  pending-list and audit primitives: `pkg/signerkit/store/store.go`,
  `pkg/signerkit/sqlitestore/sqlite.go`.
- Telegram and hosted web already render every command in a request. Hosted also shows
  server, fingerprint, TTL, SHA-256 and vote tally:
  `src/signer/backend/telegram.go:1031-1099`,
  `pkg/signerkit/hosted/human_handlers.go:490-590`.
- Telegram has an optional LLM precursor that produces per-command summaries and falls
  back without blocking approval: `src/signer/backend/explainer.go`,
  `src/signer/backend/telegram.go:847-912`.

### 2.2 Partial or misleading seams

- `run.reason` is reveal-only and ignored for ordinary writes; `run_batch` has no input
  reason: `src/mcp/tools/run.go:31-43`, `src/mcp/tools/run_batch.go:28-38`.
- `CommandReq.Reason` reaches the local daemon, but is overloaded for reveal justification
  and trusted gate-update build metadata rather than request-level intent:
  `src/mcp/sign/client.go:96-105`, `pkg/signerkit/backend.go:81-107`.
- `request_grant.reason` exists in the MCP schema but is dropped before the signer call:
  `src/mcp/tools/request_grant.go:15-30,86-96`.
- The current LLM explainer receives raw commands. Display redaction happens only after
  the explainer call, so configuring a third-party endpoint can disclose a command-line
  secret: `src/signer/backend/telegram.go:529-530,858-882,914-927`.
- Hosted HTTP is asynchronous internally, but `HostedServerBackend`, the daemon socket,
  and `run`/`run_batch` immediately wait through verdict and SSH execution:
  `pkg/signerkit/hosted.go:114-215`, `pkg/signerkit/daemon.go:561-578`,
  `src/mcp/sign/client.go:148-279`.
- Local Telegram pending/verdict state is memory-only and deleted on resolution; it cannot
  be collected after disconnect/restart: `src/signer/backend/telegram.go:747-768`.
- Hosted pending rows have no terminal request expiry. A long-poll timeout leaves the row
  pending, even though the wire spelling `timeout` can look terminal:
  `pkg/signerkit/store/store.go:45-68`, `pkg/signerkit/hosted/handlers.go:298-315`.
- The hosted v1 machine wire is frozen. A rationale must not be smuggled into the unused
  free-form `context` map: `pkg/signerkit/hosted/server.go:120-149`,
  `pkg/signerkit/hosted/wire_frozen_test.go`.
- The signerkit carve contract explicitly forbids linking SQLite into the local signer
  (no SQLite in the local signer binary; `make verify-no-sqlite-local` enforces it). The
  carve design document itself is not in the repository.

## 3. Non-negotiable invariants

1. **Human authority:** LLM state or output never approves, denies, signs, changes scope,
   changes command bytes, or changes the required human quorum.
2. **Immutable plan:** command bytes, target binding, requested execution semantics and
   reason are immutable after submit. Any change creates a new request ID and tap.
3. **Exact execution:** the executor executes only the stored plan and only the signatures
   returned for that plan. The agent never receives or edits signature material.
4. **No sign while pending:** pending, denied, canceled, expired and error requests have no
   executable signatures.
5. **Sign at approval:** signature timestamp begins at the terminal human approval, never
   at request submission and never at result collection.
6. **Short TTL:** the existing `sigwire.MaxSigValidity` five-minute ceiling remains.
7. **No uncertain retry:** once SSH dispatch may have begun, crash/lost response becomes
   `indeterminate`; no code automatically retries under the old approval.
8. **Every batch item visible:** approve-all applies only to the immutable command list the
   operator was shown, never to newly arrived requests or hidden siblings.
9. **Channel authority unchanged:** local approvals stay in the signer-owned Telegram
   poller. Shared-messaging-layer integration remains rejected (`docs/ROADMAP.md`,
   "Decided directions").
10. **#22 seam:** store a versioned opaque execution identity now; do not add a temporary
    shell parser, risk taxonomy, or gate nonce ledger before #22.

## 4. Recommended owner rulings

These are the concrete choices this design asks the owner to ratify.

### K1 — v0.2 scope

Use the later canonical roadmap: full reason + LLM assist + async lifecycle are v0.2.
The older split table that put LLM/async in v0.3 is superseded.

### K2 — one request-level public `reason`

- Public MCP field: `reason` (the wording already filed in the roadmap).
- Internal typed name: `Rationale`, to avoid collision with classifier/denial reasons.
- One reason covers the immutable command list. The model reports per-command mismatches.
- Trim surrounding whitespace; require 1..500 UTF-8 bytes; single line; reject C0/C1
  controls, bidi overrides and invalid UTF-8 before any prompt is sent.

### K3 — reason required for every agent-triggered human approval

Require it for ordinary writes, write-containing batches, reveal, request-grant, revoke,
update, transfer, and future agent-exposed approval kinds. Pure reads do not require it.
Human-only CLI operations may use a trusted, program-generated reason.

This requirement applies to the new v2 lifecycle and every in-tree MCP path. The already
frozen v1 hosted and local socket wires cannot carry a reason, so their compatibility path is
the sole narrow exception: the signer stores `Legacy v1 request (reason unavailable)` with
`rationale_origin=synthesized_legacy_v1`, surfaces it as **Protocol-generated legacy intent
(unverified; client supplied no reason)**, and does not claim it came from the agent. It also
skips LLM rationale-alignment assessment because there is no agent rationale to assess. New
or migrated callers must use v2 and cannot request this exception.

### K4 — reason is explicitly unverified

Every v2 surface labels it **Agent-stated reason (unverified)**. It is evidence for the
operator, not a trusted fact and not part of the gate authorization decision. The frozen v1
exception uses K3's distinct protocol-generated legacy label, never this agent-stated label.

### K5 — structured assist, no false precision

Persist a bounded result with:

- `alignment`: `aligned | partial | mismatch | uncertain`;
- a batch-level plain-language `summary`;
- zero or more `concerns` with `info | caution | high` advisory severity;
- a short effect line for each command;
- model ID, prompt version, input digest and generation time.

Do not expose a numeric confidence score. Model output is labelled **AI advisory**.

### K6 — assist failure never removes the human path

For v2, post the immutable reason + command review immediately and generate assist
asynchronously. While assist is `preparing`, allow Deny/Cancel but withhold Approve so a
fast tap cannot bypass the feature. A five-second watchdog must transition it to `ready`
or `unavailable` and enable Approve; malformed output and upstream failure therefore
delay approval only by the bounded assist window, never remove the manual path. A late
provider response after `unavailable` is discarded rather than changing a review card.

### K7 — external-model input is always display-redacted, fail-closed

The LLM integration is explicit opt-in. Only output successfully processed by the configured
redaction policy may leave the signer process. If the policy is absent or the redactor reports
an internal failure, skip the LLM call; never fall back to the original text. This is a
pattern-based privacy boundary, not a claim that unknown secrets can be detected: unmatched
command/reason text still reaches the configured provider and must be disclosed in setup docs.
The exact original remains only in the trusted plan used for signing/execution.

### K8 — persist the advisory snapshot, never recompute it at review time

Store the validated structured result with the immutable request and record its digest in
the decision audit. Surfaces render the same snapshot. v0.2 makes exactly one bounded assist
attempt: its terminal `ready` or `unavailable` snapshot is immutable. Regeneration requires a
new request ID rather than racing a displayed approval card.

### K9 — thirteen MCP tools, not an action-switch tool

Keep the existing eleven tools and add the two roadmap-named portable tools:

- `await_approvals(request_ids, timeout_seconds?)`
- `list_pending_approvals()`

Add `async: true` to existing `run` and `run_batch` rather than adding separate dispatch
tools. This is an additive, readable thirteen-tool surface. Existing blocking behavior
remains the default compatibility wrapper.

### K10 — approval immediately starts a singleton user executor service

`sshgate-mcp` is a session-bound stdio child, so it cannot own durable background work. Add a
singleton user-level `sshgate-executor` service with its own peer-authenticated Unix socket. It
owns the execution journal, registry/SSH-key access, signer waits and atomic job claims across
all MCP sessions. `async: true` asks this service to durably submit/notify and then returns.
Approval wakes the service, which receives the short-lived signatures and starts SSH
immediately. The MCP `await_approvals` tool is only a client that collects stored results; it
never causes signing or execution. Initial release is Linux/systemd-user; other supervisors
must provide the same singleton contract before advertising async support.

### K11 — explicit crash semantics

- Crash while pending: recover and reattach to the durable signer request.
- Crash after approval but before SSH dispatch: resume only while the exact stored
  signatures remain valid; otherwise `expired_unexecuted`, requiring a new request.
- Crash/lost response after durable `executing`: `indeterminate`, no automatic retry.
- Crash after result but before delivery: return the durable stored result idempotently.

### K12 — 24-hour pending validity, separate from wait windows

Default request validity is 24 hours; configurable 5 minutes..7 days. Poll/await timeout
means `wait_elapsed` and does not mutate the request. `expired` is a sweeper/CAS terminal
state. Signature TTL begins only at approval and remains at most five minutes. These semantics
belong to v2. Frozen local-socket v1 preserves its terminal `timeout` response and request
teardown at the legacy wait deadline; it cannot later become approved. Frozen hosted v1 keeps
its different current behavior: a `/v1/poll` `timeout` is a nonterminal long-poll window and
the old backend re-polls until its own total budget; if that caller budget ends, the server row
may remain pending until a server-configured legacy-v1 pending TTL expires. That TTL defaults
to 24 hours and is swept server-side because v1 carries no expiry field. An old hosted caller
cannot collect the result after abandoning the request through its blocking API, and the UI
labels the pending item as legacy. These are deliberate compatibility boundaries, not v2
records whose state is being mistranslated.

### K13 — new v2 approval protocol; preserve frozen v1 as wrapper

Add a typed `/v2/approvals` hosted resource and new local machine socket request kinds for
submit/get/list/report. Operator cancel/deny remains on the separately authenticated human
surface, not the machine client. Do not mutate the frozen `/v1/sign` fixture. Existing
synchronous in-tree MCP operations migrate to the v2 submit+wait path so they carry their
required reason. Frozen `/v1/sign` and legacy local `sign` request kinds remain compatibility
adapters with K3's explicitly labelled synthesized intent and the transport-specific K12
legacy timeout behavior; they do not gain v2 wait semantics by pretending every old
`timeout` means `wait_elapsed`.

### K14 — no SQLite in the local signer

Honor the carve contract. Persist the local queue in a signer-owned 0700 directory using
a 0600, versioned, bounded JSON snapshot/journal, process mutex, no-follow opens and
atomic fsync+rename. Hosted deployments continue using the existing SQLite store.

### K15 — “single-use” applies to verdict capabilities in v0.2

Each displayed decision gets a random one-time vote challenge bound to `{request_id,
plan_hash, operator_id, assist_digest, assist_revision}`. Consuming it appends at most one
immutable vote for that eligible operator. Hosted N-of-M keeps issuing distinct challenges;
only the computed threshold/veto result CAS-transitions pending to a terminal decision. Local
Telegram is the N=1 instance. Duplicate challenges/votes are inert and audited. The gate's
currently accepted within-TTL signature replay behavior is unchanged. True one-time remote
execution needs a gate-side nonce ledger and belongs with #22.

### K16 — long sequential batches fail safely; no silent re-sign

All command signatures are minted together at approval today. A slow early command can
let a later signature expire. For v0.2:

- the worker starts immediately and preserves every step's current requested TTL (60 seconds
  for ordinary/batch writes; existing explicit 300-second admin/transfer cases only); it never
  silently expands a 60-second request to the five-minute ceiling;
- an expired later item becomes `expired_unexecuted` and is never silently re-signed;
- the UI warns whenever a signed step is preceded by any executable step, including an
  unsigned read, because that earlier work can consume the later signature's lifetime;
- long-running writes should be dispatched as independent requests and may be approved
  together only through a snapshot that displays every request.

A future gate-side batch envelope can eliminate this limitation after #22 supplies the
execution plan. Do not build a `sh -c`/`nohup` workaround.

### K17 — initial hosted release remains explicit single-client

The hosted machine plane continues mapping its one configured bearer credential to one
client ID for the initial release. Get/list/await/report are always filtered to that
authenticated client. Cancellation remains a separately authenticated operator action under
K18. Multiple independent client credentials are a later additive feature, not a reason to
leak cross-client queue data now.

### K18 — operator cancellation, not agent cancellation, at launch

Ship per-request cancel and snapshot-confirmed deny-all in Telegram and hosted web as
**admin-only force-deny** controls. Enforce a closed role set in the store; ordinary approver
deny votes continue to obey the configured N-of-M/deny-veto policy. Snapshot deny-all checks
admin authorization on every item. Agent-side cancel is useful de-escalation but not required
for the filed portable core; it can be added later without changing the approval record.

### K19 — bounded multipart Telegram review

The v2 approval intake allows at most 32 execution steps, 4 KiB of exact command bytes per
step and 24 KiB across command bytes. Telegram pre-renders a bounded multipart review,
sends every numbered part without an Approve action, then sends one decision card bound to
the full plan hash only after all parts are accepted. Long commands use explicit numbered
continuation chunks. Any partial-send failure terminally errors the request and invalidates
all vote challenges. Hosted may render one page, but enforces the same common v2 bounds so
the exact same accepted request is reviewable on either surface.

### K20 — approval of a redacted display is explicit

Approval surfaces intentionally hide detector-matched secret substrings. They must say
**Display-redacted command — signature covers undisplayed original bytes**, mark each hidden
span and byte count, and show the original-byte SHA-256. Do not call this human verification of
every exact byte. The owner accepts approval of that bounded undisplayed content because
showing the secret in Telegram/LLM defeats redaction. A human-only signer-host inspection
command may reveal the exact pending bytes after local privilege/step-up; it is never an MCP
tool and never sends the literal to Telegram or the configured LLM provider.

## 5. Canonical data model

```text
ApprovalPlanV1
  version
  kind
  request_id
  requester_principal (derived from authenticated transport; never request JSON)
  submitted_at
  request_expires_at
  reason
  rationale_origin: agent | trusted_human_cli | synthesized_legacy_v1
  executor_claim_token_hash (v2 machine submissions only)
  payload (exactly one discriminated kind)
    command_job
      steps[]
        ordinal
        route: unsigned_read | signed_write | signed_reveal | signed_admin
        server_alias
        resolved_host
        resolved_port
        resolved_user
        trusted_host_fingerprint
        registry_entry_digest
        exact_command
        command_sha256
        signature_ttl_seconds (zero for unsigned_read)
      stop_on_error
      max_output_bytes
    standing_grant
      alias
      scope: all | commands
      exact_allowed_commands[]
      duration_seconds
    transfer
      signer_trusted_source_label / fingerprint / path
      signer_trusted_source_identity_pub / identity_pub_sha256 / registry_entry_digest
      signer_trusted_destination_label / fingerprint / path
      signer_trusted_destination_box_pub / box_pub_sha256 / registry_entry_digest
      mode
      signer_minted_transfer_id
      exact_send_command / send_command_sha256 / send_host_fingerprint
      exact_recv_command / recv_command_sha256 / recv_host_fingerprint
      signature_ttl_seconds
    register_transfer_key (human-only)
      signer_trusted host/key fields
  plan_hash

ApprovalRecord
  plan
  vote_challenges[] (operator/session-bound, one-time, hashed at rest)
  votes[]
  approval_status
  terminal_reason
  decided_at
  decided_by
  signatures[]
  signature_expires_at
  assist_state
  assist_revision
  assist_snapshot
  created_at / updated_at

ExecutionRecord
  request_id / plan_hash
  execution_applicable
  state
  claimed_at / started_at / finished_at
  report_sequence
  command_results[]
  failure_class
  result_digest
  delivery_count / last_delivered_at
```

`plan_hash` is SHA-256 over a versioned canonical encoding of all plan fields except
itself. It is for stale/mutation detection and approval-display binding, not a substitute
for the gate's signature verification. #22 may replace `exact_command` identity with an
argv/command-plan identity by introducing `ApprovalPlanV2`; v1 records remain readable.

The reason is part of the immutable approval plan so it cannot be swapped after assist
generation. It remains gate-invisible and does not alter the signed command payload.

`ApprovalPlanV1` is a discriminated union, not a generic command bag. A command job stores
the **full ordered batch**, including unsigned reads at their original positions, and marks
exactly which steps require signatures. The approval UI shows every step with its route;
only signed steps are described as being approved. The signer signs only those linked
ordinals. This preserves current mixed-batch behavior instead of dropping reads or signing
them accidentally.

Each command step freezes the resolved host/user/port, pinned fingerprint and digest of the
trusted registry entry used at dispatch. The executor uses that snapshot only after confirming
the current trusted registry entry has the same digest; drift becomes `stale_target` and needs a
new approval. It never silently re-resolves an alias to a different route after restart.

Grant creation is approval-only (`execution_applicable=false`); it produces a capability,
not an SSH execution result. Transfer/admin jobs use their kind-specific execution
coordinator. A submitter sends an `ApprovalDraft`; the signer resolves signer-owned trust
data and mints transfer IDs, constructs both injection-safe SEND/RECV command byte strings,
then freezes and returns the final `ApprovalPlanV1` **before** notification. The transfer plan
includes the exact two leg commands, their hashes and host bindings, plus the registry-sourced
source identity public key/digest and destination box public key/digest that produced them.
All are covered by `plan_hash`. On approval or recovery, the signer verifies the current
registry record digests still match the frozen values and signs the stored exact leg bytes; a
rotation becomes `stale_transfer_key` and requires a new request. It never rebuilds a leg from
current keys under an old approval. Agent-supplied generic fields can never replace
signer-trusted labels, keys, fingerprints, transfer IDs or exact leg bytes.

## 6. State machines

### 6.1 Signer approval state

```text
approval: pending -> approved | denied | canceled | expired | error
signature materialization (approved command jobs only):
  none -> minting -> ready | expired | error
```

Threshold crossing atomically CAS-commits `approval=approved`, the original human
`decided_at`, approver and a `minting` claim. Only that claimant mints. Every signature uses
the immutable `decided_at` as its timestamp and `decided_at + requested TTL` as its expiry.
Recovery may finish the same materialization only while that original validity window is
live; it must never use restart time to open a fresh window. If the window has ended, record
`signature=expired` and drive the execution job to `expired_unexecuted`. The approval fact
remains approved. No terminal approval state returns to pending.

Submission is idempotent on `{requester_principal, request_id, plan_hash}`. The requester
generates the ID before its first call. Repeating the same tuple returns the existing record;
the same principal/ID with a different hash is a conflict. After a lost Submit response, the
executor reconciles with Get and never blindly creates a second request.

For v2 execution-capable submissions, the singleton executor also generates a random 256-bit
claim token before Submit, stores the raw token only in its 0600 journal, and sends only
`SHA-256("sshgate-executor-claim-v1" || token)` in the draft. The signer freezes that hash in
`ApprovalPlanV1`; an idempotent repeat must present the same hash or conflicts. The signer never
returns, reconstructs or rotates the raw token. Thus a lost Submit response remains
reconcilable without issuing a second capability.

Notification has explicit `not_started | sending | sent | uncertain | error` state. The record
is durable before the external send. A crash after Telegram may have accepted a message but
before its message ID is fsynced becomes `uncertain`; recovery does not auto-send a duplicate.
An explicit admin re-notify invalidates all old vote challenges before sending a replacement.
Hosted v2 uses the caller-supplied idempotency tuple even though frozen v1 keeps its old ID flow.

Every Telegram/hosted vote is durably appended and any threshold/veto terminal CAS is fsynced
before answering the callback, editing the card or waking an executor. External UI success can
lag durable truth; it must never lead it.

### 6.2 Executor-service state

```text
submitted -> awaiting -> approved
approved -> executing -> succeeded | failed_not_started | indeterminate
approved -> expired_unexecuted
submitted/awaiting -> denied | canceled | expired | error | stale_target
```

The singleton executor durably writes `executing` immediately before invoking the phase-aware
SSH run operation. Dial/session/setup failures before that cutpoint are `failed_not_started`.
After invocation, only normal completion or an SSH ExitError is a known result; EOF, cancel,
timeout and other transport errors are `indeterminate`, even when no output arrived. On
startup, any record found in `executing` becomes `indeterminate`; it is never replayed. An
atomic executor-journal claim prevents two services/processes/awaiters from executing the
same approval; the separately authenticated claim token below prevents another machine client
from reporting against it.

The raw claim token is a per-request reporting capability, not a bearer authorization to mint
signatures or start a second execution. `ReportExecution` additionally requires the same
transport-derived principal, request ID and plan hash. The signer hashes the supplied token,
compares it in constant time with the frozen signer-owned hash, and accepts only a monotonic
`report_sequence`; an exact duplicate report is idempotent, while a conflicting, lower or
post-terminal mutation is rejected and audited. The token is non-rotatable. Executor restart
recovers it from the local journal; if the token is lost/corrupt, the executor records
`report_auth_lost` and cannot report or reacquire one under that approval. Before dispatch a
new request may be created; after dispatch the result remains locally `indeterminate` or
unreported rather than being retried. The executor deletes the raw token only after the signer
acknowledges a terminal report and local retention requirements are satisfied; the signer keeps
the hash for audit.

Approval and execution states stay separate. A request can be human-approved but fail to
execute, and the UI/audit must say both facts instead of flattening them to “approved.”

## 7. API and tool behavior

### 7.1 `run` / `run_batch`

- Add public `reason` and `async` inputs.
- Classify first. Pure reads ignore absent reason and run immediately even when
  `async=true`; outputs remain ordinary read results.
- Any approval-requiring operation validates reason before contacting the signer.
- Default `async=false`: internally submit, wait, execute and return today's output.
- `async=true`: RPC to the singleton executor, which freezes the registry-route snapshot,
  persists the execution record, idempotently submits the signer plan and reconciles a lost
  response with Get. Return only after the signer record is durably known. A notification
  `uncertain` state is returned explicitly and is never auto-resubmitted:

```json
{
  "request_id": "...",
  "approval_status": "pending",
  "execution_status": "awaiting",
  "notification_status": "sent"
}
```

For mixed batches, no command executes before approval; the executor preserves current
positional and `stop_on_error` semantics.

Async jobs have a non-disableable persistence quota: reject `max_output_bytes=0`, cap each
stdout/stderr stream at 1 MiB per step and cap the whole stored job result at 8 MiB including
metadata/truncation markers. Synchronous calls retain today's optional unlimited mode. The
executor rejects over-cap async input before prompting; it never relies on an agent-selected
unlimited value to bound its journal.

### 7.2 `await_approvals`

- Accept 1..100 request IDs and a bounded wait (default 0, max 55 seconds).
- Return one record per ID in input order.
- Terminal execution results are idempotently repeatable.
- `wait_elapsed` is nonterminal. The tool never signs, claims or executes a job.
- Unknown/not-owned IDs return per-item errors without leaking their existence.

### 7.3 `list_pending_approvals`

Return owned, nonterminal jobs only, bounded and oldest-first, with request ID, submitted
and expiry times, aliases, command count, command hashes, reason, assist state, approval
state and execution state. Never return signatures or raw secret-bearing outputs.

### 7.4 Signer lifecycle façade

Expose typed operations behind signerkit:

```text
Submit(authenticated_principal, draft_with_executor_claim_token_hash) -> accepted frozen record
Get(authenticated_principal, request_id)
ListPending(authenticated_principal, limit, cursor)
WaitMany(authenticated_principal, ids, wait)
AdminCancel(authenticated_operator, snapshot)
Vote(authenticated_operator, one_time_challenge, verdict)
ReportExecution(authenticated_principal, request_id, claim_token, plan_hash,
                report_sequence, result_digest, result)
```

The principal is transport-derived, never decoded from request JSON. Hosted derives it from
the configured bearer credential. Local Unix RPC obtains kernel peer credentials
(`SO_PEERCRED`/platform equivalent) and maps the configured executor UID to one machine
principal; the socket handler must carry that identity into signerkit instead of reducing the
connection to an unauthenticated `io.ReadWriter`. Socket group membership permits a dial, not
the right to claim another principal's request.

Execution reports are monotonic and claim-token-bound but remain explicitly
**client-reported**, because the executor runs in the agent-side identity and can lie if that
identity is compromised. Human decision/signature audit stays authoritative; authoritative
remote completion would require a signed gate receipt and is deferred. Surfaces never present
client-reported success as a security attestation.

The signer owns the claim-token hash inside the immutable approval record. It verifies the raw
executor-held token and monotonic sequence for every report as specified in §6.2; neither the
execution record nor requester-supplied result JSON is an authentication source.

The existing blocking `Backend.Request` remains the frozen legacy adapter described by
K3/K12/K13. In-tree MCP blocking operations migrate to a v2 Submit+Wait adapter so their public
reason reaches the plan; new integrations use the lifecycle façade directly.

## 8. Approval-assist contract

### 8.1 Shared interface

Move the Telegram-only explainer concept behind signerkit:

```text
Assess(ctx, AssistInput{PlanHash, RedactedReason, RedactedCommands})
  -> AssistResult{Alignment, Summary, Effects, Concerns, Model, PromptVersion}
```

The provider is optional and safe for concurrent calls. Input is a redacted display copy,
never the raw plan. Hosted and Telegram receive the same persisted `AssistResult`.

### 8.2 Output validation

- Require strict JSON; reject prose wrappers and unknown alignment values.
- Maximum upstream body 64 KiB.
- Summary <= 400 bytes; effect <= 240 bytes each; <= 8 concerns; concern text <= 240
  bytes; total persisted result <= 8 KiB.
- Reject controls/bidi overrides and normalize invalid output to `unavailable`.
- Treat commands/reason as hostile prompt content; use no tools, retrieval or follow-up
  actions. Model text is still untrusted even after schema validation.

### 8.3 Privacy and audit

- Apply command and reason redaction before serialization to the provider.
- Provider errors are sanitized; tokens, endpoints and raw response bodies never reach an
  approval card.
- Persist only the validated result and metadata, not the raw provider response.
- Audit the plan hash, redacted reason, assist status/revision/digest, decision, approver,
  execution transition and final result class.

## 9. Approval surfaces

### 9.1 Bounded review contract

Both surfaces show, within the common K19 intake bounds:

- request ID, requester, submitted time and terminal expiry;
- **Agent-stated reason (unverified)**;
- every command separately with resolved route, trusted host fingerprint, TTL,
  original-byte SHA-256 and a safely rendered/redacted command copy that marks hidden spans;
- **AI advisory** status, summary, alignment and concerns;
- an unambiguous “Approve all displayed commands” gesture or Deny.

Frozen v1 cards retain the same bounded command rendering but substitute K3's explicit
protocol-generated legacy-intent label and no rationale-alignment assessment.

Neutralize control characters, visibly mark non-ASCII/bidi, and refuse the request if a
faithful safe display cannot be produced. The original-byte SHA-256 remains visible even where
a secret substring is redacted, but is not described as proof that a human saw hidden bytes.

### 9.2 Telegram

- Send reason + the complete bounded redacted command review promptly with Deny/Cancel while
  assist prepares.
- Edit once when assist becomes ready/unavailable to add Approve, without replacing the
  immutable request identity. If the edit fails, send a replacement decision card bound to
  the same plan and invalidate all old vote challenges.
- Pre-render all numbered review parts before the first send. Each part carries request ID,
  `part i/N` and a plan-hash prefix; none carries Approve. The final decision card carries
  the full plan hash and one-time vote challenge. A command continuation is labelled
  `command i, chunk j/M` and repeats the command SHA-256 so content cannot be visually
  reassigned to a sibling command.
- A partial send/edit failure terminally errors the request, invalidates every decision
  challenges and best-effort edits already-sent parts to `INCOMPLETE — NOT APPROVABLE`.
- Terminal edits distinguish denied, expired, approved/executing, completed, failed and
  indeterminate.
- Add `/pending` and `/deny_all`. `/deny_all` first renders an immutable snapshot of
  `{request_id, plan_hash}` entries and requires a confirmation callback bound to that
  snapshot. Newly arrived requests are not swept in.

### 9.3 Hosted reference app

- Extend existing pending/detail cards rather than create a second approval UI.
- Add reason, assist, request expiry, approval state and execution state.
- Keep the existing machine/human authentication separation and N-of-M tally.
- Add admin-only per-request cancel and snapshot-confirmed deny-all; ordinary Deny remains a
  policy-counted/veto-aware vote.
- Approval POST consumes an operator/session-bound challenge covering request ID, plan hash,
  assist revision and assist digest; stale/mutated views and replayed challenges fail closed.

## 10. Persistence and recovery

### 10.1 Hosted

Extend the existing store/migrations with typed plan, expiry, assist and execution fields.
All terminal transitions remain store-side CAS operations. A sweeper expires only pending
records. Queue quotas count pending/signing records and are released on terminal state.

### 10.2 Local signer

Keep SQLite out of the binary. The signer-owned journal must:

- live below a 0700 directory and be 0600 regular files only;
- reject symlinks and insecure modes;
- cap records/bytes before allocation;
- serialize writes through a process mutex;
- write a new versioned snapshot, fsync file, rename atomically, fsync directory;
- preserve pending, decision, signature and callback metadata across restart;
- prune terminal records by a documented retention policy, never before their audit write.

Raw commands must persist because post-restart signing/execution needs exact bytes. This
does not weaken the local threat boundary: the journal is owned by the isolated signer uid,
the same identity that already owns the master key and raw approval request.

### 10.3 Executor journal

Persist under the agent user's existing SSHGate state directory with 0600/no-follow/atomic
write hygiene. It may contain raw commands and command outputs because that user/agent
already originated and receives them. A singleton lock plus peer-authenticated service socket
makes this one journal across all stdio MCP sessions. Enforce the K10/K7.1 async-specific
1-MiB-per-stream and 8-MiB-per-job ceilings even when synchronous output capture is unlimited.

## 11. Failure behavior

| Event | Durable result | Retry rule |
|---|---|---|
| Notify/send is known to fail | `error` | caller may submit a new request |
| Notify may have succeeded but persistence/response was lost | `notification_uncertain` | Get/reconcile; admin re-notify only, never auto-send |
| LLM unavailable | request stays `pending`, assist `unavailable` | manual review continues |
| Await/poll budget ends | `wait_elapsed` | safe to wait again |
| Human denies | `denied` | no automatic resubmit |
| Admin cancels | `canceled` | no automatic resubmit |
| Pending validity ends | `expired` | new request/tap required |
| Signature expires before first SSH | `expired_unexecuted` | new request/tap required |
| Frozen transfer registry/key digest changed before signing | `stale_transfer_key` | new request/tap required; never rebuild old legs |
| SSH setup fails before invocation | `failed_not_started` | no auto-resubmit; caller may create a new request |
| SSH returns normal/ExitError result | `succeeded` or `failed` | repeat collection only |
| Connection lost after SSH may start | `indeterminate` | reconcile manually; never retry |
| Executor claim token is lost/corrupt | local `report_auth_lost` | no token rotation/reissue; never retry executed work |
| Result delivery lost | stored terminal result | repeat collection is safe |

No path converts a denial, cancellation, expiry, unknown verdict or indeterminate execution
into a fresh approval/signature automatically.

## 12. Build phases

### Phase A — contract + #76 synchronous behavior

1. Add typed plan/rationale/assist structures and validators.
2. Fix `request_grant.reason` propagation.
3. Require/propagate reason across all agent-triggered approval kinds.
4. Move the explainer to shared signerkit assessment and close the raw-input privacy gap.
5. Persist/render the same advisory in Telegram and hosted refapp.
6. Add audit fields and explicit hosted v2 wire fixtures.
7. Keep `run`/`run_batch` synchronous; full tests and review.

### Phase B — signer lifecycle

1. Add peer-principal-aware Submit/Get/List/Wait/Vote/AdminCancel/Report façade with
   idempotency keys, signer-owned executor-claim hashes and per-operator vote challenges.
2. Extend hosted store/state machine, expiry sweeper and signing claim.
3. Add local secure journal and restart recovery.
4. Adapt Telegram callbacks and hosted votes to the common immutable record.
5. Preserve v1/blocking adapters; full tests and review.

### Phase C — singleton executor + MCP clients

1. Add the peer-authenticated singleton executor service, execution journal and one-job claim.
2. Add `async` MCP clients to run/run_batch and register await/list tools.
3. Execute immediately on approval; add the phase-aware SSH cutpoint, bounded result storage,
   executor-issued claim-token-bound monotonic client reports and explicit client-reported UI
   labels.
4. Implement startup/submission reconciliation and indeterminate semantics.
5. Full unit, race and integration tests.

### Phase D — operator queue reliability

1. Telegram pending/snapshot deny-all and terminal edits.
2. Hosted expiry/cancel/snapshot deny-all.
3. Queue metrics, retention/pruning and bounded pagination.
4. Full triple-lens review and documentation.

### Phase E — only after #22

1. Version the plan to the canonical argv/command identity.
2. Add payload-hash stale detection at the final gate plan.
3. Add deterministic risk annotations, visually distinct from AI advisory.
4. Consider true gate-side one-time execution and a native batch envelope.

## 13. Acceptance ledger

### Rationale and assist

- [ ] Missing/blank/oversized/control-bearing reason on a write fails before prompting.
- [ ] Pure reads remain reason-free and prompt-free.
- [ ] All approval kinds show the unverified reason.
- [ ] Frozen v1 fixtures remain byte-compatible; legacy requests show synthesized intent and
  their local-socket versus hosted timeout behavior remains explicit and regression-tested.
- [ ] Hosted and Telegram render the same persisted assist snapshot.
- [ ] Assist checks alignment, flags scope concerns and summarizes the full batch.
- [ ] Model outage/malformed output/prompt injection cannot block or approve.
- [ ] Only successful output of the configured redaction policy reaches an external model;
  absent policy/redaction error skips the call, and docs disclose unmatched-text exposure.
- [ ] Assist output cannot change plan bytes, quorum or signing.

### Async lifecycle

- [ ] N async writes return IDs promptly and resolve out of order without cross-mixup.
- [ ] Pending/denied/canceled/expired/error requests mint no executable signature.
- [ ] Approval timestamp governs signature timestamp; execution starts immediately.
- [ ] Poll timeout is distinguishable from terminal request expiry.
- [ ] Duplicate callbacks/votes/polls/awaits are idempotent.
- [ ] Hosted N-of-M consumes one operator-bound challenge per vote; threshold approval is a
  separate terminal CAS and assist digest/revision match what that operator saw.
- [ ] Request/client A cannot inspect or collect request/client B.
- [ ] Local requester identity comes from kernel peer credentials, never request JSON.
- [ ] Lost Submit responses reconcile by idempotent Get; same ID/different plan conflicts.
- [ ] Blocking run/run_batch remain compatible and green.
- [ ] Repeated await returns stored result and never re-executes.
- [ ] Multiple stdio MCP sessions share one singleton executor and one atomic job claim.
- [ ] Async unlimited output is rejected; per-stream/per-job durable quotas hold under attack.

### Display and batch integrity

- [ ] Every step's redacted display, hidden-span counts, resolved route, fingerprint, TTL,
  original-byte hash and reason is visible before tap; UI never claims hidden bytes were seen.
- [ ] Approve-all is bound to the immutable displayed list.
- [ ] Control, bidi, non-ASCII and redaction cases cannot forge/misalign the card.
- [ ] Plan mutation/stale view creates a new request or fails closed.
- [ ] Queue deny-all is snapshot-bound and excludes later arrivals.
- [ ] Admin-only cancel/deny-all is role-enforced per item; ordinary deny obeys veto policy.
- [ ] Oversized v2 requests fail before notification; bounded multipart Telegram review
  exposes Approve only after every part is delivered and bound to one plan hash.

### Crash and security matrix

- [ ] Pending restart recovers a sent card; uncertain send never auto-duplicates, and admin
  re-notify invalidates all older challenges.
- [ ] Approval/signing race produces one durable terminal signature set.
- [ ] Pre-SSH expired signature becomes `expired_unexecuted`, never re-signed.
- [ ] Mid-SSH restart becomes `indeterminate`, never auto-retried.
- [ ] Pre-invocation SSH setup failures are distinguishable from any post-invocation transport
  error; the latter is always `indeterminate` unless normal/ExitError completion arrived.
- [ ] Post-result/pre-delivery restart returns the stored result.
- [ ] Registry host/user/port/fingerprint drift becomes `stale_target`; restart never
  re-resolves an approved alias to new target coordinates.
- [ ] Transfer plans freeze both exact leg commands and registry-sourced key identities;
  restart signs those bytes only, while key rotation becomes `stale_transfer_key`.
- [ ] Existing per-step 60/300-second TTLs are preserved; any signed step preceded by work is
  warning/test-covered and expiry never triggers silent re-sign.
- [ ] Execution reports are monotonic, claim-token/result-digest bound and labelled
  client-reported; they are not treated as authoritative gate audit.
- [ ] Claim tokens are executor-generated, signer-hash-bound to principal/request/plan,
  non-rotatable, restart-recoverable and unusable for conflicting or post-terminal reports.
- [ ] Queue limits, expiry and pruning prevent abandoned-row exhaustion.
- [ ] No harness/shared-messaging/yolo path can manufacture an authenticated human verdict.
- [ ] Local signer binary still passes the no-SQLite import/build gate.

## 14. Owner ratification request

Reply **“ratify #76/#65 K1–K20”** to accept the recommendations as a unit, or name
changes by key. The highest-impact choices are K9 (13-tool surface), K10/K11 (new singleton
executor + crash semantics), K12 (24-hour pending default), K13 (new v2 protocol), K15
(vote-single-use, not gate replay), K16 (safe long-batch limitation), and K20 (approval over
explicitly redacted/undisplayed bytes).

Until ratified, implementation must not alter the agent tool surface, frozen hosted wire,
signature timing, local persistence contract or release scope.
