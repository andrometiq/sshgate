package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"sync"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/livelog"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// isCleanShutdown reports whether err is one of the expected
// transport-closing signals: stdin EOF, ctx cancellation, or the
// SDK's ErrConnectionClosed sentinel. Any of these is a clean
// shutdown of the MCP session, not a runtime failure.
func isCleanShutdown(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	if errors.Is(err, mcpsdk.ErrConnectionClosed) {
		return true
	}
	// The SDK wraps EOF into "server is closing: EOF" via the
	// jsonrpc2 error chain — we accept the textual form as a
	// last-resort match because the wrapper does not always
	// preserve io.EOF.
	if msg := err.Error(); strings.Contains(msg, "server is closing") || strings.Contains(msg, "EOF") {
		return true
	}
	return false
}

// Version is the SSHGate MCP server's reported version string. It
// flows into the JSON-RPC initialize response and from there into
// Claude Code's session log.
//
// It is a var, not a const, so the build stamps it from the single
// VERSION file at link time via -ldflags
// "-X github.com/karthikeyan5/sshgate/src/mcp.Version=<VERSION>"
// (Makefile MCP_VERSION_FLAGS). Unstamped builds — `go test`, a plain
// `go build` — keep the "dev" default; a wrong -X symbol path is
// silently ignored by the linker, so `make verify-versions` builds and
// runs the binary to prove the stamp actually landed. This keeps the
// handshake version in lockstep with VERSION and forbids the old drift
// (a hardcoded 0.2.0 while VERSION said 0.1.4). TestVersionDefault guards
// that the source default stays "dev".
var Version = "dev"

// ServerName MUST equal the .mcp.json key. Claude Code routes tool
// names by "mcp__<ServerName>__<tool>" — a mismatch causes silent
// drops (plugin.md §3.1).
const ServerName = "sshgate"

// ToolName is the un-namespaced tool name registered with the SDK.
// Claude Code's surface name is "mcp__sshgate__run".
const ToolName = "run"

// ToolNameRunBatch is the un-namespaced batch tool name. Claude Code's
// surface name is "mcp__sshgate__run_batch".
const ToolNameRunBatch = "run_batch"

// ToolNameListServers lists registered server aliases with their
// connection details. Claude Code's surface name is
// "mcp__sshgate__list_servers".
const ToolNameListServers = "list_servers"

// ToolNameStatus reports signer-socket and per-server reachability.
// Claude Code's surface name is "mcp__sshgate__status".
const ToolNameStatus = "status"

// ToolNamePing probes reachability of ONE named server (READ-class, no
// approval, no signer) — a targeted alternative to status's fan-out.
// Claude Code's surface name is "mcp__sshgate__ping".
const ToolNamePing = "ping"

// ToolNameRevokeServer tears down a registered server: signs and ships
// SSHGATE_REVOKE, lets gate strip itself from authorized_keys and
// remove ~/.sshgate-gate/, then removes the alias from the registry. Claude
// Code's surface name is "mcp__sshgate__revoke_server".
const ToolNameRevokeServer = "revoke_server"

// ToolNameRequestGrant requests a STANDING GRANT on a server: ONE human
// Telegram approval lets the signer auto-sign matching writes for the
// window without further taps. Claude Code's surface name is
// "mcp__sshgate__request_grant".
const ToolNameRequestGrant = "request_grant"

// ToolNameRevokeGrant drops a server's standing grant (de-escalation; no
// approval). Claude Code's surface name is "mcp__sshgate__revoke_grant".
const ToolNameRevokeGrant = "revoke_grant"

// ToolNameListGrants reports the signer's in-memory LIVE standing grants
// (read-only; no approval). It lets the agent reconcile true grant state
// after a request_grant whose verdict-write was lost (the phantom-live
// grant). Claude Code's surface name is "mcp__sshgate__list_grants".
const ToolNameListGrants = "list_grants"

// ToolNameUpdateGate requests a SIGNED, in-place update of the gate binary on
// an already-registered server: the MCP hashes the operator's locally-staged
// gate binary and asks for a signature bound to that exact SHA-256, which the
// operator must approve via a distinct, scary "GATE BINARY UPDATE" Telegram
// banner. The agent supplies only the alias — never bytes or a hash — and
// provisioning stays human-only, so this does not expand the agent's reach.
// Claude Code's surface name is "mcp__sshgate__update_gate".
const ToolNameUpdateGate = "update_gate"

// ToolNameTransfer moves a secret file host→host, end-to-end encrypted through
// the gate: the source gate seals the value, the MCP relays only ciphertext,
// the destination gate opens it — the plaintext never reaches the agent. It
// takes ONE human Telegram approval of a distinct "SECRET TRANSFER" banner.
// Claude Code's surface name is "mcp__sshgate__transfer".
const ToolNameTransfer = "transfer"

// ToolNameAwaitApprovals collects status and stored execution results for 1..100
// approval request IDs without signing, claiming, or executing any job (K9, §7.2).
// Claude Code's surface name is "mcp__sshgate__await_approvals".
const ToolNameAwaitApprovals = "await_approvals"

// ToolNameListPendingApprovals lists owned, non-terminal approval requests joined
// with executor job states, oldest-first (K9, §7.3).
// Claude Code's surface name is "mcp__sshgate__list_pending_approvals".
const ToolNameListPendingApprovals = "list_pending_approvals"

// serverInstructions is the MCP server-level prompt surfaced to the agent
// at initialize. It teaches the agent how the gate's read/write split
// behaves so it doesn't accidentally turn cheap inventory reads into
// approval-gated writes.
var serverInstructions = `SSHGate runs commands on registered servers through a security gate.

READ commands run immediately, no approval. WRITE commands require a human Telegram approval tap.

The gate FAILS CLOSED: a command is treated as a read ONLY when every part of it is a recognized read. Anything it cannot confirm — an uncommon/unknown utility, a redirect (>), or any segment that writes — makes the WHOLE command count as a write and routes it to approval. Guidance:
- Prefer ONE simple command per call, using common read tools (ls, cat, stat, df, du, free, uptime, ps, ss, ip, journalctl, systemctl list-units / status). A simple pipe between read tools (e.g. "ps aux | grep x") is fine.
- For inventory/diagnostics, send SEPARATE read calls instead of chaining with &&, ||, ';', or wrapping in test/sh -c — a compound that includes any non-read or unknown segment will be classified a write and need a tap.
- If a command you intended as a read is refused as a write, simplify it (drop the redirect/compound/uncommon tool) rather than retrying.
- For genuine writes, batch them into run_batch so all writes in a task share ONE approval tap, and always show the user the planned writes first.
- Writes to a read-only (Tier-1) server are refused locally before any tap. Write tier (read_only) is independent of host read-jail capability.
- Host read-jail capability vs per-command enforcement:
  - status and ping refresh host_capability (with probed_at age) via SSHGATE_JAIL and preserve any prior stored observation without restamping when a refresh fails (surfacing capability_error separately). list_servers returns stored observations only.
  - A host_capability observation (even a recent one, or a label prefix alone) does NOT establish networking or how a specific command ran. Read results always report per-command enforcement="unknown" alongside the stored host_capability; await_approvals step rows omit enforcement (unknown).
- Kernel read-jail contract (` + confine.LabelReadOnlyKernel + ` on a pinned net=deny host with no unmet clauses):
  - Files: cannot change file contents, metadata or directories on any reachable filesystem except its private /dev/shm; cannot open device nodes other than the six re-bound ones or write any except /dev/null; cannot write or resize an existing host FIFO; unreviewed filesystem types are hidden unless the pin's accept_fs opts network filesystems or autofs in.
  - Local daemons: cannot contact them over sockets of any family or through delegating filesystems; host System V/POSIX IPC and kernel keyrings are inaccessible.
  - Other processes: cannot signal, trace or retune a process outside the jail, or read its memory, file descriptors or environment.
  - Kernel settings: cannot change mounts, namespaces or sysctls, or use any capability in the initial user namespace.
  - Network: cannot open an IPv4/IPv6 socket unless approved, and an approval removes the label for that run (or for the host when pinned net=allow, labelled ` + confine.LabelNetworkOpen + `).
  - Not covered: kernel bugs; module autoload; crash dumps to a socket core_pattern handler (or to a pipe core_pattern handler when the gate inherits a hard RLIMIT_CORE limit of 0); page cache and shared machine resources (including CPU-timer accounting on other processes); shared file locks; FIFO drain by reading; filesystem housekeeping a read can trigger; exposure of a hidden mount by something outside the read; root-registered fixed binfmt_misc interpreters; abstract socket name squatting; remote-server or network-storage I/O and server-side effects on mounts admitted via accept_fs=network; automount with accept_fs=autofs; driver-specific proc and sysfs side effects; notification events and kernel log lines; data the SSH user can already read; declared fidelity losses; best-effort cleanup of descendants; audit and output stalls on a stalled filesystem; the daemon-read verbs (own label); classifier-only and unpinned hosts; signed writes, which run unconfined by design.
- Read networking policy:
  - Ordinary jailed reads have no network by default; they obtain network only via a host allow pin (net=allow) or an approved run(network:true, reason:"...") grant. Permitted unconfined classifier-only fallback retains networking.
  - Jailed daemon reads (the fixed systemctl/docker read verbs) NEVER have network, even on a host pinned net=allow (permitted unconfined fallback retains network). Explicit run(network:true) requests for daemon reads or writes are refused.
  - run(network:true) without reveal on a capable host pinned net=allow uses the pin-authorized confined-network envelope without signing; reveal+network always remains signed and approved. Signed network routes require supported local signing, never auto-sign under standing grants, and never silently retry or fall back to an ordinary read.
- Every request that needs approval takes an INPUT "reason": your stated intent for the whole request, one line, 1–500 bytes. It is required for a write (run or run_batch), a reveal, a network:true read (including allow-pinned envelope requests), revoke_server, update_gate, request_grant and transfer; one reason covers the whole request. The approver sees it marked as unverified, so state plainly what you are doing and why. A plain read needs none.
- The OUTPUT "reason" is a different field: on a write result it names the segment/rule that made the command a write, or why it was denied. If a command you meant as a read shows a write reason, rephrase per that reason — this covers sed scripts, uncommon tools, redirects and substitutions, not just the cases listed above.
- Partial batch failures and read-jail refusals (exit 77): read_jail_unavailable on an unsigned read means nothing ran UNLESS the diagnostic says the read may have started (on a signed route, exit 77 still counts as executed). Do not retry read_jail_unavailable or daemon-read refusals; ask a human to run gate doctor on the host.
- Async writes (run / run_batch with async:true) run through the Linux sshgate-executor service and return a request_id immediately; collect results with await_approvals. After an MCP restart, or when an async call's reply was lost, call list_pending_approvals before resubmitting; under a live standing grant a resubmitted write runs again without a tap.
- A standing grant can carry instructions. An AI then checks each write under it, and one that it doesn't clear goes to the user as a normal approval request (ai_check in the result). While they decide, don't resend, reword or split it. If nobody decides in time, ask the user before you ask again.`

// Server is the MCP front-end. It owns a single tool implementation
// (the Runner) and is configured by main. Logger is the operator-side
// log target; it MUST write to stderr (stdout is the JSON-RPC
// channel).
//
// LiveLog is the Tier-6b MCP-side rolling live log (the convenience /
// `tail -f` view). It is OPTIONAL — a nil LiveLog is a valid no-op (Log
// does nothing), so tests and a "disabled" config both leave it nil. It
// is NOT the system of record; that is the gate-side authoritative log.
type Server struct {
	Runner  *tools.Runner
	Logger  *log.Logger
	LiveLog *livelog.Log

	// RedactSalt + RedactRules scrub a secret embedded in the COMMAND
	// STRING before it is written to the Tier-6b live log (F5). The salt is
	// a per-process random 32 bytes generated ONCE at startup; the ruleset
	// is rules.Combined() compiled ONCE at startup (the MCP is a
	// long-running daemon — never compile per-command). Both are wired by
	// main. A zero salt + nil rules is a valid no-op: RedactString
	// fast-paths nil rules and logs the command verbatim, so a Server built
	// without them (older tests) still works.
	RedactSalt  [32]byte
	RedactRules []redact.Rule

	asyncLogMu     sync.Mutex
	asyncMeta      map[string]asyncJobMeta
	asyncMetaOrder []string
	loggedAsync    map[string]bool
	loggedOrder    []string
}

type asyncJobMeta struct {
	server   string
	commands []string
	revealed bool
}

// redactCommand scrubs a command string about to be written to the live
// log, reusing the server's per-process salt + compiled ruleset. FAIL-OPEN:
// if RedactString reports an internal error, the raw command is logged
// rather than the audit line being dropped. A benign command (no secret
// pattern) and a server with no ruleset wired both return the input
// unchanged.
func (s *Server) redactCommand(cmd string) string {
	red, ok := redact.RedactString(cmd, s.RedactSalt, s.RedactRules)
	if !ok {
		return cmd
	}
	return red
}

// Serve runs the MCP server over the provided stdio pipes. It
// returns nil on clean shutdown (ctx cancelled or stdin EOF) and a
// non-nil error otherwise.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if s.Runner == nil {
		return errors.New("mcp: Runner is nil")
	}
	if s.Logger == nil {
		return errors.New("mcp: Logger is nil")
	}

	server := mcpsdk.NewServer(&mcpsdk.Implementation{
		Name:    ServerName,
		Version: Version,
	}, &mcpsdk.ServerOptions{Instructions: serverInstructions})

	// Register the run tool using the generic AddTool helper so the
	// SDK derives the input schema from RunInput automatically.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolName,
		Description: "Run a shell command on a registered server. Plain read commands run directly (ordinary jailed reads have no network unless host-pinned net=allow; use network:true + reason for one ordinary read needing network — allow-pinned hosts use a pin-authorized envelope without signing, otherwise a signed local approval is required; daemon reads never get network and reject network:true). Read results always report command enforcement:\"unknown\" separately from stored host_capability. Write commands and reveals request human approval (a Telegram tap) before running.",
	}, s.runHandler)

	// run_batch — same approval engine, but one Telegram tap covers
	// the whole batch of writes (reads stay direct).
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNameRunBatch,
		Description: "Run a sequence of shell commands on a registered server. Plain reads run directly (network:true is refused on run_batch); all writes are bundled into a single approval (one Telegram tap). Read rows report command enforcement:\"unknown\" alongside stored host_capability; partial failures preserve prior row results, transport errors, trailing skipped rows, and the earliest batch-level denial. stop_on_error defaults to true for a batch containing any write and to continue-on-error for an all-read batch; set stop_on_error explicitly to override.",
	}, s.runBatchHandler)

	// Provisioning is intentionally NOT exposed to the agent: server
	// registration + gate install is a human-only action, performed via
	// the standalone `sshgate` CLI (`sshgate pubkey` + `sshgate add`). The
	// install logic lives in tools.Provision, driven by that CLI.

	// list_servers — returns every registered alias with its host/port/user.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNameListServers,
		Description: "List every registered SSHGate server (alias, host, port, user, added_at, read_only write tier, and stored host_capability observation without probing the host). Output is sorted alphabetically by alias.",
	}, s.listServersHandler)

	// status — health probe of signer and every registered server.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNameStatus,
		Description: "Report signer-socket reachability, optional executor health, and per-server SSH reachability (SSHGATE_OK) plus refreshed host_capability (SSHGATE_JAIL, retaining prior stored observation and timestamp on capability_error) and each server's read_only write tier. Server probes run in parallel with a short timeout.",
	}, s.statusHandler)

	// ping — reachability of ONE named server. READ-class by construction
	// (empty SSHGATE_OK probe, no signer, no approval, no tap); use it to
	// check a single box without status's fan-out across every server.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNamePing,
		Description: "Check whether ONE registered server is reachable (single SSH dial + SSHGATE_OK + SSHGATE_JAIL capability refresh, short 5s timeout). Read-only: runs immediately, never requests approval and never involves the signer. Unlike status, it probes only the alias you name. Returns reachability, round-trip ms, read_only write tier, refreshed host_capability (or retained prior observation plus capability_error on refresh failure).",
	}, s.pingHandler)

	// revoke_server — signs SSHGATE_REVOKE, ships it, removes the alias
	// from the registry once gate confirms the on-host teardown.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNameRevokeServer,
		Description: "Revoke a registered server. Signs SSHGATE_REVOKE (one approval), gate strips its authorized_keys line and removes ~/.sshgate-gate/, MCP removes the alias. Backup kept at ~/.ssh/authorized_keys.sshgate-revoke-backup.",
	}, s.revokeServerHandler)

	// request_grant — REQUESTS a standing grant. It needs a human Telegram
	// approval of a distinct "STANDING GRANT" message; the agent cannot
	// self-grant. Once approved, matching writes auto-sign for the window.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name: ToolNameRequestGrant,
		Description: "Request a STANDING GRANT on a server so matching writes auto-sign for a window (1-24h) without a tap each. " +
			"This REQUIRES a human to approve a distinct \"STANDING GRANT\" Telegram message — you CANNOT create a grant yourself; you only request one. " +
			"scope=\"commands\" auto-signs ONLY the exact command strings you list (exact match, no patterns) — prefer this. " +
			"scope=\"all\" auto-signs EVERY write on the alias — use it ONLY for a throwaway/dedicated target, never a server holding anything that matters. " +
			"Give instructions with every grant, in the user's own words if there are any: before each write under the grant is signed, an AI checks it against them. It can only stop a write, which then goes to the user as a normal approval request; several stops end the grant. " +
			"This needs an AI provider at the signer. If the request is refused with ai_check_unavailable, there is none: ask the user whether they want a grant without that check, and leave the instructions out only if they say yes. " +
			"The grant dies on signer restart and can be revoked with revoke_grant. Always show the user the exact scope, commands and instructions before requesting.",
	}, s.requestGrantHandler)

	// revoke_grant — drops a standing grant. Pure de-escalation: it only
	// shrinks capability, so it needs no approval and is always safe.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNameRevokeGrant,
		Description: "Revoke (drop) a server's standing grant so writes prompt for approval again. De-escalation only — always safe, needs no approval, and is a no-op if no grant exists.",
	}, s.revokeGrantHandler)

	// list_grants — reports the signer's in-memory LIVE standing grants.
	// READ-ONLY: no approval, no capability granted, no key material — it
	// only reports state. Use it to reconcile after a request_grant timeout:
	// if the verdict-write was lost the grant can be live while the agent saw
	// only an error, and this is the way to re-learn its id / scope / expiry.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name:        ToolNameListGrants,
		Description: "List live standing grants the signer currently holds (optionally filtered to one alias). Read-only, no approval, always safe. Use it to reconcile after a request_grant timeout — a grant can be live even though you saw an error, and this re-learns its grant_id, scope, instructions and expiry. Keep to a grant's instructions: an AI checks each write under it against them. Expired grants are never listed; grants die on signer restart.",
	}, s.listGrantsHandler)

	// update_gate — REQUESTS a SIGNED, in-place update of the gate binary on an
	// already-registered server. The MCP hashes the operator's locally-staged
	// gate binary; the operator must approve a distinct, alarming "GATE BINARY
	// UPDATE" Telegram banner bound to that exact SHA-256. The agent supplies
	// ONLY the alias — never binary bytes or a hash. It does not expand the
	// agent's reach: no new server is onboarded (provisioning stays human-only),
	// and a standing grant can never auto-sign it, so the agent can never cause
	// arbitrary code to run.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name: ToolNameUpdateGate,
		Description: "Request a SIGNED, in-place update of the gate binary on an already-registered server. " +
			"You supply ONLY the alias and reason — never binary bytes or a hash: the MCP reads the operator's locally-staged gate binary, computes its SHA-256, and requests a signature bound to that exact hash. " +
			"A human MUST approve a distinct, scary \"GATE BINARY UPDATE\" Telegram banner showing that hash + build revision; a standing grant can NEVER auto-sign it. " +
			"Refuses before any tap if provisioning or rotation is in progress on the host (do not retry automatically). " +
			"The gate re-hashes the bytes it receives and refuses on mismatch, so an approval authorizes exactly that one binary. " +
			"On success, may return a conditional network_transition_hint if the previous gate may have predated deny-by-default jailed networking (separate from measured host_capability). " +
			"This does not expand your reach — no new server is onboarded (provisioning stays the human-only sshgate CLI). Read-only (Tier-1) servers are refused before any tap.",
	}, s.updateGateHandler)

	// transfer — moves a secret file host→host, END-TO-END ENCRYPTED through the
	// gate. The source gate seals the value to the destination's registered key,
	// the MCP relays ONLY the ciphertext (SEND stdout → RECV stdin), and the
	// destination gate opens it — the plaintext NEVER reaches the agent. One
	// human Telegram approval of a distinct "SECRET TRANSFER" banner covers both
	// signed, host-bound legs; a standing grant can never auto-sign it.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name: ToolNameTransfer,
		Description: "Move a secret file from one registered server to another, END-TO-END ENCRYPTED through the gate. " +
			"You supply ONLY the source/destination aliases + absolute paths (and an optional octal mode, default 0600) — never keys, fingerprints, or an id. " +
			"The source gate encrypts the value to the destination's registered key; this tool relays ONLY the ciphertext; the destination gate decrypts and writes it. The secret value NEVER reaches you or any log — you get metadata only (xfer id, byte count). " +
			"A human MUST approve a distinct \"SECRET TRANSFER\" Telegram banner (both source and destination must be registered for transfer); a standing grant can NEVER auto-sign it. Read-only (Tier-1) servers are refused before any tap.",
	}, s.transferHandler)

	// await_approvals — collect status and stored execution results for 1..100
	// request IDs (async jobs and abandoned sync requests). Read-only: never
	// signs, claims, or executes.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name: ToolNameAwaitApprovals,
		Description: "Inspect or wait (0..55s) for 1..100 approval request IDs and collect stored execution results. " +
			"Returns one item per ID in input order; terminal results are idempotently repeatable. Step rows omit per-command read-jail enforcement (unknown). " +
			"Read-only collector: never signs, claims, or executes a job.",
	}, s.awaitApprovalsHandler)

	// list_pending_approvals — list owned, non-terminal approval requests joined
	// with sshgate-executor job state, oldest-first.
	mcpsdk.AddTool(server, &mcpsdk.Tool{
		Name: ToolNameListPendingApprovals,
		Description: "List owned, non-terminal approval requests (sync and async) joined with sshgate-executor job states, oldest-first. " +
			"Read-only: never returns signatures or raw secret output. Call before resubmitting after an MCP restart or lost async reply.",
	}, s.listPendingApprovalsHandler)

	t := &mcpsdk.IOTransport{
		Reader: readerCloser{in},
		Writer: writerCloser{out},
	}
	if err := server.Run(ctx, t); err != nil {
		if isCleanShutdown(err) {
			return nil
		}
		return err
	}
	return nil
}

// runHandler is the typed tool handler bound to ToolName. It
// delegates to the Runner and surfaces any error as an MCP tool
// error (which the SDK packs into IsError=true on the result).
func (s *Server) runHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.RunInput) (*mcpsdk.CallToolResult, tools.RunOutput, error) {
	out, err := s.Runner.Run(ctx, in)
	if err != nil {
		// Log to stderr so an operator running the binary by hand sees
		// the failure; the model gets the structured tool error from
		// the SDK.
		s.Logger.Printf("run alias=%s err=%v", in.Alias, err)
		// #26-core: a RECOGNISED verdict/refusal carries a structured Denial.
		// Preserve it AND the IsError semantics + prose text: return err=nil so
		// the SDK does not discard `out` (server.go SetError path drops the 2nd
		// return on err!=nil); set IsError + the error text on the result
		// ourselves, and let the SDK marshal `out` (Denial included) into
		// StructuredContent. True infra errors (out.Denial==nil) keep the
		// current text-only IsError path.
		if out.Async && out.RequestID != "" {
			s.rememberAsyncJob(out.RequestID, in.Alias, []string{in.Command}, in.Reveal)
		}
		if out.Denial != nil || out.RequestID != "" || out.Enforcement != "" {
			text := withNote(err.Error(), out.Note)
			if out.Enforcement != "" {
				text = text + "\n" + formatRunSummary(out)
			}
			res := &mcpsdk.CallToolResult{
				IsError: true,
				Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: text}},
			}
			return res, out, nil
		}
		return nil, tools.RunOutput{}, err
	}
	if out.Async {
		s.rememberAsyncJob(out.RequestID, in.Alias, []string{in.Command}, in.Reveal)
		s.Logger.Printf("run async alias=%s request_id=%s status=%s", in.Alias, out.RequestID, out.ExecutionStatus)
		return &mcpsdk.CallToolResult{
			Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatRunSummary(out)}},
		}, out, nil
	}
	s.Logger.Printf("run alias=%s kind=%s approved=%v exit=%d", in.Alias, out.Kind, out.Approved, out.ExitCode)
	// Tier 6b — append the full command + full output to the MCP-side
	// rolling live log (the convenience surface). nil LiveLog is a no-op.
	//
	// EXCEPTION: a SECRET-REVEAL bypasses the gate's redactor, so out.Stdout/
	// Stderr carry the RAW secret. The live log's job is accountability — to
	// record THAT a reveal ran (command, classification, exit, revealed:true)
	// — NOT to be a secret store. So for a revealed command we blank the raw
	// output here and never persist it. Reveal's accepted exposure is the
	// agent + transcript + approval chat, not this on-disk log.
	stdout, stderr := out.Stdout, out.Stderr
	if out.Revealed {
		stdout, stderr = "", ""
	}
	s.LiveLog.Log(livelog.Entry{
		Server: in.Alias,
		// Redact a secret embedded in the command STRING before it lands in
		// the at-rest live log (F5). Fail-open; benign commands pass through.
		Command:        s.redactCommand(in.Command),
		Classification: out.Kind,
		ExitCode:       out.ExitCode,
		Approved:       out.Approved,
		// AuthMode (F4) is the single human-vs-grant surface: "human" for a
		// real-time tap, "grant:<id>" for a standing-grant auto-sign, "" for a
		// read. It is metadata, NOT secret output, so it is KEPT even for a
		// revealed write (whose stdout/stderr were blanked above).
		AuthMode: out.AuthMode,
		Revealed: out.Revealed,
		Stdout:   stdout,
		Stderr:   stderr,
	})
	// Also pack a TextContent block so older MCP clients (without
	// structured content support) see a human-readable result.
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatRunSummary(out)}},
	}, out, nil
}

// runBatchHandler is the typed tool handler for run_batch. The Runner
// returns a structured RunBatchOutput either way (approved, denied,
// timed-out, or unreachable) — only a true infrastructure error (nil
// runner, unknown alias, etc.) is surfaced as a Go error.
func (s *Server) runBatchHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.RunBatchInput) (*mcpsdk.CallToolResult, tools.RunBatchOutput, error) {
	out, err := s.Runner.RunBatch(ctx, in)
	if err != nil {
		// NOTE: a batch that hit an SSH TRANSPORT error returns here, BEFORE
		// the live-log loop below, so its partial results are not live-logged.
		// This is intentional: the live log is a convenience surface, and the
		// gate-side Tier-6a log on the host is the authoritative record of
		// whatever actually executed. We do not restructure to live-log
		// partials — keeping the error path simple is worth more than the
		// transient convenience view of an aborted batch.
		s.Logger.Printf("run_batch alias=%s err=%v", in.Alias, err)
		// #26-core: mirror runHandler — a recognised refusal (read-only host,
		// missing signer) carries a structured Denial on the Go-error path.
		// Preserve it while keeping IsError + prose text (see runHandler). A
		// v2 batch (RequestID set) keeps its output too, so the results of
		// the steps that ran are never dropped (F10).
		if out.Async && out.RequestID != "" {
			s.rememberAsyncJob(out.RequestID, in.Alias, in.Commands, false)
		}
		if out.Denial != nil || out.RequestID != "" || len(out.Results) > 0 {
			text := err.Error()
			if len(out.Results) > 0 { // the summary has the note
				text = text + "\n" + formatRunBatchSummary(out)
			}
			res := &mcpsdk.CallToolResult{
				IsError: true,
				Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: text}},
			}
			return res, out, nil
		}
		return nil, tools.RunBatchOutput{}, err
	}
	if out.Async {
		s.rememberAsyncJob(out.RequestID, in.Alias, in.Commands, false)
		s.Logger.Printf("run_batch async alias=%s request_id=%s status=%s", in.Alias, out.RequestID, out.ExecutionStatus)
		return &mcpsdk.CallToolResult{
			Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatRunBatchSummary(out)}},
		}, out, nil
	}
	s.Logger.Printf("run_batch alias=%s n=%d approved=%v denied=%v reason=%s", in.Alias, len(out.Results), out.Approved, out.Denied, out.Reason)
	// Tier 6b — append one live-log entry per command result (full output).
	// Skipped commands (stop_on_error) and a wholly-denied batch (empty
	// Results) simply produce fewer/no entries. nil LiveLog is a no-op.
	for _, r := range out.Results {
		if r.Skipped {
			continue
		}
		// run_batch NEVER reveals (bulk reveal is forbidden), so r.Revealed is
		// always false today; we still honour it so a revealed result would
		// blank its raw output, mirroring the single-command hook above.
		stdout, stderr := r.Stdout, r.Stderr
		if r.Revealed {
			stdout, stderr = "", ""
		}
		// AuthMode (F4) applies only to a WRITE: the one batch sign request
		// authorised the writes, so each write carries the batch-level
		// auth_mode ("human" / "grant:<id>"); the reads ran direct, never
		// part of the approval, so they carry no auth mode — mirroring the
		// Approved logic on the line below.
		authMode := ""
		if r.Kind == "write" {
			authMode = out.AuthMode
		}
		s.LiveLog.Log(livelog.Entry{
			Server: out.Server,
			// Redact a secret embedded in the command STRING (F5). Fail-open.
			Command:        s.redactCommand(r.Command),
			Classification: r.Kind,
			ExitCode:       r.ExitCode,
			// A read inside an approved batch is correctly Approved:false — the
			// single bulk approval only authorised the batch's WRITES; the reads
			// ran direct and were never part of the human tap.
			Approved: out.Approved && r.Kind == "write",
			AuthMode: authMode,
			Revealed: r.Revealed,
			Stdout:   stdout,
			Stderr:   stderr,
		})
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatRunBatchSummary(out)}},
	}, out, nil
}

// formatHostCapabilityLine renders a host_capability observation (plus any
// separate refresh error) for human-readable fallback TextContent. The wire
// label is copied verbatim without reconstruction, and complete observations
// always show enforcement, net, and observation timestamp ("as of").
func formatHostCapabilityLine(view capability.View, capErr string) string {
	if view.IsComplete() {
		base := fmt.Sprintf("host read capability: %s (enforcement=%s net=%t as of %s)",
			view.Label, view.Enforcement, *view.Net, view.ProbedAt)
		if capErr != "" {
			return base + fmt.Sprintf("; refresh failed: %s", capErr)
		}
		return base
	}
	if capErr != "" {
		return fmt.Sprintf("host read capability: unknown (refresh failed: %s)", capErr)
	}
	return "host read capability: unknown"
}

// formatCommandEnforcementLine renders per-command enforcement separately from
// the stored host read-jail capability observation. Until deferred P5.3, a
// host capability snapshot never establishes how a particular command ran.
func formatCommandEnforcementLine(commandEnforcement string, hostCap *capability.View) string {
	enf := commandEnforcement
	if enf == "" {
		enf = capability.EnforcementUnknown
	}
	if hostCap == nil {
		return fmt.Sprintf("command enforcement=%s; %s", enf, formatHostCapabilityLine(capability.UnknownView(), ""))
	}
	return fmt.Sprintf("command enforcement=%s; %s", enf, formatHostCapabilityLine(*hostCap, ""))
}

// formatRunSummary returns a short human-readable summary of out for
// fallback TextContent. Stdout/stderr are truncated to keep the
// chat-side log compact; structured content carries the full output.
func formatRunSummary(out tools.RunOutput) string {
	if out.Async {
		var b strings.Builder
		fmt.Fprintf(&b, "NOT EXECUTED YET — collect with await_approvals (request_id=%s execution_status=%s", out.RequestID, out.ExecutionStatus)
		if out.NotificationStatus != "" {
			fmt.Fprintf(&b, " notification_status=%s", out.NotificationStatus)
		}
		b.WriteByte(')')
		return b.String()
	}
	var b strings.Builder
	if out.Error != "" {
		fmt.Fprintf(&b, "%s attempted; transport failed: %s (exit=%d)", out.Kind, out.Error, out.ExitCode)
	} else if out.Denial != nil && out.ExitCode == 0 && out.Stdout == "" && out.Stderr == "" {
		if out.Kind != "" {
			fmt.Fprintf(&b, "%s denied (not executed)", out.Kind)
		} else {
			b.WriteString("denied (not executed)")
		}
	} else {
		fmt.Fprintf(&b, "%s exit=%d", out.Kind, out.ExitCode)
	}
	if out.Kind == "write" {
		fmt.Fprintf(&b, " approved=%v", out.Approved)
		if out.Reason != "" {
			fmt.Fprintf(&b, "\nreason: %s", out.Reason)
		}
	}
	if out.Note != "" {
		fmt.Fprintf(&b, "\nnote: %s", out.Note)
	}
	if out.Enforcement != "" {
		fmt.Fprintf(&b, "\n%s", formatCommandEnforcementLine(out.Enforcement, out.HostCapability))
	}
	if out.Stdout != "" {
		fmt.Fprintf(&b, "\n--- stdout ---\n%s", truncate(out.Stdout, 2000))
	}
	if out.Stderr != "" {
		fmt.Fprintf(&b, "\n--- stderr ---\n%s", truncate(out.Stderr, 2000))
	}
	// #26-core: echo the one-line denial summary for text-only clients.
	// Strictly appended; structured content carries the full Denial object.
	if out.Denial != nil {
		fmt.Fprintf(&b, "\ndenial: %s", out.Denial.Summary)
		if out.Denial.Diagnostic != "" {
			fmt.Fprintf(&b, "\ndiagnostic: %s", out.Denial.Diagnostic)
		}
	}
	return b.String()
}

// formatRunBatchSummary renders a short human summary of a batch
// outcome for the fallback TextContent block. Structured content
// carries the full per-command stdout/stderr/exit.
func formatRunBatchSummary(out tools.RunBatchOutput) string {
	if out.Async {
		var b strings.Builder
		fmt.Fprintf(&b, "NOT EXECUTED YET — collect with await_approvals (batch on %s request_id=%s execution_status=%s", out.Server, out.RequestID, out.ExecutionStatus)
		if out.NotificationStatus != "" {
			fmt.Fprintf(&b, " notification_status=%s", out.NotificationStatus)
		}
		b.WriteByte(')')
		return b.String()
	}
	var b strings.Builder
	if out.Denied {
		fmt.Fprintf(&b, "batch denied (%s) on %s", out.Reason, out.Server)
		// #26-core: echo the one-line denial summary (strictly appended).
		if out.Denial != nil {
			fmt.Fprintf(&b, "\ndenial: %s", out.Denial.Summary)
		}
		return withNote(b.String(), out.Note)
	}
	fmt.Fprintf(&b, "batch on %s: %d command(s), approved=%v", out.Server, len(out.Results), out.Approved)
	if out.Note != "" {
		fmt.Fprintf(&b, "\nnote: %s", out.Note)
	}
	for i, r := range out.Results {
		switch {
		case r.Skipped:
			fmt.Fprintf(&b, "\n[%d] %s (skipped, not run)", i, r.Kind)
		case r.Error != "":
			fmt.Fprintf(&b, "\n[%d] %s attempted; transport failed: %s (exit=%d)", i, r.Kind, r.Error, r.ExitCode)
		default:
			fmt.Fprintf(&b, "\n[%d] %s exit=%d", i, r.Kind, r.ExitCode)
		}
		if r.Enforcement != "" {
			fmt.Fprintf(&b, "\n     %s", formatCommandEnforcementLine(r.Enforcement, r.HostCapability))
		}
		// #26: name why a write classified as a write, so a misclassified
		// read is easy to spot and rephrase.
		if r.Kind == "write" && r.Reason != "" {
			fmt.Fprintf(&b, "\n     reason: %s", r.Reason)
		}
		// A gate deny (exit 77/65) on a write annotates the result's
		// Stderr with remediation; echo it into the fallback summary so
		// the model sees it even without structured-content support.
		if note := gateDenyNoteFor(r, slices.ContainsFunc(out.ExecutedOrdinals, func(k int) bool { return k != i+1 })); note != "" {
			fmt.Fprintf(&b, "\n     %s", note)
		}
	}
	// #26-core: a per-command gate deny sets a batch-level Denial while the
	// batch otherwise ran (Denied=false, Results populated). Echo its summary.
	if out.Denial != nil {
		fmt.Fprintf(&b, "\ndenial: %s", out.Denial.Summary)
		if out.Denial.Diagnostic != "" {
			fmt.Fprintf(&b, "\ndiagnostic: %s", out.Denial.Diagnostic)
		}
	}
	return b.String()
}

// withNote appends the note about an AI check, if there is one.
func withNote(text, note string) string {
	if note == "" {
		return text
	}
	return text + "\nnote: " + note
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n[...truncated]"
}

// gateDenyNoteFor returns a short remediation line for a write command
// result whose exit code is a well-known gate deny (77 = missing sig /
// read-only, 65 = bad/expired sig), or "" otherwise. A read can exit 77 only
// when the host's read jail is unavailable, and the gate's own stderr says so,
// so the annotation is write-only. The run_batch layer already folds the full
// note into the result's Stderr; this keeps the fallback TextContent summary
// actionable too. On a signed step the read-jail line selects only the
// remediation, and retry advice is given only when no other step of the
// batch ran (E10; ORCH ruling on F2). A refused signature reuse comes first:
// its step may have run, so no retry text may reach the agent. An exit 65 that
// the gate did not name as its own gets no note.
func gateDenyNoteFor(r tools.CommandResult, othersExecuted bool) string {
	if r.Kind != "write" {
		return ""
	}
	if note := jobplan.SignatureReuseNote(r.ExitCode, r.Stderr); note != "" {
		return note
	}
	if _, note := jobplan.V2Refusal(r.ExitCode, r.Stderr); note != "" {
		return note
	}
	if r.ExitCode == 77 && strings.Contains(r.Stderr, "gate: read jail unavailable") {
		return "gate reported its read jail unavailable (exit 77): the command may have run; do not retry it. Ask a human to run `~/.sshgate-gate/gate doctor` on the host."
	}
	if r.ExitCode == 65 && !r.SignatureRefused {
		return "" // the command's own exit status, as far as anyone can tell
	}
	if r.ExitCode == 65 && othersExecuted {
		return "gate refused (signature) (exit 65); other steps of this batch ran: check sshgate.status and the host's signature configuration. " + jobplan.RepeatedRefusalAdvice + " Do not resubmit the batch: that would run those steps again."
	}
	switch r.ExitCode {
	case 77:
		return "gate denied (exit 77): no signer pubkey (read-only / Tier-1) or missing signature — check sshgate.status. Re-tiering a read-only server is a manual human step (there is no in-place flip, #17, and no signed remote revoke works on a Tier-1 gate): on the host, swap SSHGate's forced command=\"...\" line back to the plain `sshgate pubkey` line and remove ~/.sshgate-gate, drop the alias from the registry (~/.config/sshgate/servers.json), then re-run `sshgate add <alias> <user@host>` at the desired tier (run /sshgate:setup first if no signer is configured yet)."
	case 65:
		return "gate rejected the signature (exit 65): expired or invalid — usually clock skew or a stale approval; retry once. " + jobplan.RepeatedRefusalAdvice
	default:
		return ""
	}
}

// revokeServerHandler is the typed handler for sshgate.revoke_server.
// Sign denials/timeouts and SSH/registry errors surface as MCP tool
// errors (IsError=true) so Claude can see exactly why the revoke
// failed; on success the structured RevokeServerOutput carries the
// confirmation message printed by gate.
func (s *Server) revokeServerHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.RevokeServerInput) (*mcpsdk.CallToolResult, tools.RevokeServerOutput, error) {
	out, err := s.Runner.RevokeServer(ctx, in)
	if err != nil {
		s.Logger.Printf("revoke_server alias=%s err=%v", in.Alias, err)
		res, err := adminError(err, out.AdminExecution)
		return res, out, err
	}
	s.Logger.Printf("revoke_server alias=%s remote_cleaned=%v registry_removed=%v",
		out.Alias, out.RemoteCleaned, out.RegistryRemoved)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatRevokeServerSummary(out)}},
	}, out, nil
}

// adminError is an admin tool's error result that keeps its structured
// output (A13b c5): IsError with the error text. The output is kept only when
// it says what the request did or carries a Denial; otherwise the error stays
// a plain tool error (nil result).
func adminError(err error, ex tools.AdminExecution) (*mcpsdk.CallToolResult, error) {
	if ex.Denial == nil && ex.RequestID == "" {
		return nil, err
	}
	return &mcpsdk.CallToolResult{IsError: true, Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: err.Error()}}}, nil
}

// formatRevokeServerSummary renders a short human summary for the
// fallback TextContent block. Structured output carries the full
// RevokeServerOutput.
func formatRevokeServerSummary(out tools.RevokeServerOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "revoked %s: remote_cleaned=%v registry_removed=%v",
		out.Alias, out.RemoteCleaned, out.RegistryRemoved)
	if out.Message != "" {
		fmt.Fprintf(&b, "\ngate: %s", out.Message)
	}
	return b.String()
}

// updateGateHandler is the typed handler for sshgate.update_gate. Sign
// denials/timeouts (a human refused the update, or the signer was
// unreachable), a missing staged binary, a read-only alias, an SSH failure,
// and a marker/hash mismatch all surface as MCP tool errors (IsError=true) so
// Claude sees exactly why the update did not happen; on success the structured
// UpdateGateOutput carries the installed hash + size + revision.
func (s *Server) updateGateHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.UpdateGateInput) (*mcpsdk.CallToolResult, tools.UpdateGateOutput, error) {
	out, err := s.Runner.UpdateGate(ctx, in)
	if err != nil {
		s.Logger.Printf("update_gate alias=%s err=%v", in.Alias, err)
		res, err := adminError(err, out.AdminExecution)
		return res, out, err
	}
	s.Logger.Printf("update_gate alias=%s new_hash=%s size=%d rev=%s verified_alive=%v",
		out.Alias, out.NewHash, out.Size, out.Revision, out.VerifiedAlive)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatUpdateGateSummary(out)}},
	}, out, nil
}

// formatUpdateGateSummary renders a short human summary for the fallback
// TextContent block. Structured output carries the full UpdateGateOutput.
func formatUpdateGateSummary(out tools.UpdateGateOutput) string {
	base := fmt.Sprintf("updated gate on %s: sha256=%s size=%d rev=%s verified_alive=%v",
		out.Alias, out.NewHash, out.Size, out.Revision, out.VerifiedAlive)
	if out.NetworkTransitionHint != "" {
		return base + "\n" + out.NetworkTransitionHint
	}
	return base
}

// transferHandler is the typed handler for sshgate.transfer. A denial or
// timeout, an unregistered/read-only alias, a leg that did not run and a
// missing or wrong receipt all surface as MCP tool errors (IsError=true) so
// Claude sees exactly why the transfer did not happen; once the call made a
// request (or carries a Denial) the error keeps the structured TransferOutput
// (execution_status, executed_ordinals; A13b c6). On success it carries
// METADATA ONLY (xfer id, byte count, mode, auth mode).
//
// CONFIDENTIALITY. This handler NEVER calls s.LiveLog.Log (exactly like
// updateGateHandler — only runHandler/runBatchHandler feed the live log), so
// neither the envelope (ciphertext) nor any plaintext ever reaches the Tier-6b
// live log. s.Logger records METADATA ONLY. The guarantee is NOT redaction (an
// opaque blob has no pattern to scrub) — it is NOT surfacing the envelope or
// plaintext at all: not in the result, not in RunOutput, not in the live log,
// not in s.Logger.
func (s *Server) transferHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.TransferInput) (*mcpsdk.CallToolResult, tools.TransferOutput, error) {
	out, err := s.Runner.Transfer(ctx, in)
	if err != nil {
		// Metadata only — the aliases are non-secret; the error string never
		// carries the envelope or plaintext (the tool guarantees it).
		s.Logger.Printf("transfer src=%s dest=%s err=%v", in.SrcAlias, in.DestAlias, err)
		res, err := adminError(err, out.AdminExecution)
		return res, out, err
	}
	// METADATA ONLY — never the envelope, never the secret. Mirrors update_gate.
	s.Logger.Printf("transfer src=%s dest=%s xfer=%s bytes=%d auth=%s", out.SrcAlias, out.DestAlias, out.XferID, out.Bytes, out.AuthMode)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatTransferSummary(out)}},
	}, out, nil
}

// formatTransferSummary renders a short human summary for the fallback
// TextContent block. METADATA ONLY — no stdout, no envelope, no plaintext.
func formatTransferSummary(out tools.TransferOutput) string {
	return fmt.Sprintf("transferred %s:%s → %s:%s (xfer=%s bytes=%d mode=%s auth=%s)",
		out.SrcAlias, out.SrcPath, out.DestAlias, out.DestPath, out.XferID, out.Bytes, out.Mode, out.AuthMode)
}

// requestGrantHandler is the typed handler for sshgate.request_grant. A
// denial/timeout from the human (or a validation error) surfaces as an
// MCP tool error so Claude sees exactly why the grant was not minted, with
// the structured output once it names a request or a Denial (A13b c6); on
// approval the structured RequestGrantOutput carries the grant id +
// expiry.
func (s *Server) requestGrantHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.RequestGrantInput) (*mcpsdk.CallToolResult, tools.RequestGrantOutput, error) {
	out, err := s.Runner.RequestGrant(ctx, in)
	if err != nil {
		s.Logger.Printf("request_grant alias=%s scope=%s err=%v", in.Alias, in.Scope, err)
		res, err := adminError(err, tools.AdminExecution{RequestID: out.RequestID, Denial: out.Denial})
		return res, out, err
	}
	s.Logger.Printf("request_grant alias=%s scope=%s grant_id=%s expiry=%d",
		out.Alias, out.Scope, out.GrantID, out.ExpiryUnix)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatRequestGrantSummary(out)}},
	}, out, nil
}

// formatRequestGrantSummary renders a short human summary for the
// fallback TextContent block.
func formatRequestGrantSummary(out tools.RequestGrantOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "standing grant minted on %s: scope=%s grant_id=%s", out.Alias, out.Scope, out.GrantID)
	if out.Scope == "commands" {
		for _, c := range out.Commands {
			fmt.Fprintf(&b, "\n  - %s", c)
		}
	}
	if out.Instructions == "" {
		fmt.Fprintf(&b, "\nexpires_unix=%d (auto-signs matching writes until then; dies on signer restart)", out.ExpiryUnix)
		return b.String()
	}
	fmt.Fprintf(&b, "\ninstructions: %s", out.Instructions)
	fmt.Fprintf(&b, "\nexpires_unix=%d (until then an AI checks each matching write against the instructions; what it clears is signed without a tap, all else goes to the user; dies on signer restart)", out.ExpiryUnix)
	return b.String()
}

// revokeGrantHandler is the typed handler for sshgate.revoke_grant. Only
// a true infrastructure error (nil dependency, transport failure)
// surfaces as a Go error; a successful revoke carries Revoked=true.
func (s *Server) revokeGrantHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.RevokeGrantInput) (*mcpsdk.CallToolResult, tools.RevokeGrantOutput, error) {
	out, err := s.Runner.RevokeGrant(ctx, in)
	if err != nil {
		s.Logger.Printf("revoke_grant alias=%s err=%v", in.Alias, err)
		return nil, tools.RevokeGrantOutput{}, err
	}
	s.Logger.Printf("revoke_grant alias=%s revoked=%v", out.Alias, out.Revoked)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("standing grant on %s revoked (writes will prompt again)", out.Alias)}},
	}, out, nil
}

// listGrantsHandler is the typed handler for sshgate.list_grants. It is
// read-only — only a true infrastructure error (nil dependency, transport
// failure, or a too-old daemon) surfaces as a Go error; a successful read
// carries the live grants in the structured ListGrantsOutput.
func (s *Server) listGrantsHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.ListGrantsInput) (*mcpsdk.CallToolResult, tools.ListGrantsOutput, error) {
	out, err := s.Runner.ListGrants(ctx, in)
	if err != nil {
		s.Logger.Printf("list_grants alias=%s err=%v", in.Alias, err)
		return nil, tools.ListGrantsOutput{}, err
	}
	s.Logger.Printf("list_grants alias=%s grants=%d", in.Alias, len(out.Grants))
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatListGrantsSummary(out)}},
	}, out, nil
}

// formatListGrantsSummary renders a short human summary for the fallback
// TextContent block. Structured content carries the full ListGrantsOutput.
func formatListGrantsSummary(out tools.ListGrantsOutput) string {
	if len(out.Grants) == 0 {
		return "no live standing grants"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d live grant(s):", len(out.Grants))
	for _, g := range out.Grants {
		fmt.Fprintf(&b, "\n  %s  scope=%s grant_id=%s expires_unix=%d", g.Alias, g.Scope, g.GrantID, g.ExpiryUnix)
		if g.Scope == "commands" {
			for _, c := range g.Commands {
				fmt.Fprintf(&b, "\n    - %s", c)
			}
		}
		if g.Instructions != "" {
			fmt.Fprintf(&b, "\n    instructions: %s", g.Instructions)
		}
	}
	return b.String()
}

// listServersHandler is the typed handler for sshgate.list_servers.
// The structured ListServersOutput carries the alphabetically-sorted
// registry contents; the TextContent fallback is a one-line summary.
func (s *Server) listServersHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.ListServersInput) (*mcpsdk.CallToolResult, tools.ListServersOutput, error) {
	out, err := s.Runner.ListServers(ctx, in)
	if err != nil {
		s.Logger.Printf("list_servers err=%v", err)
		return nil, tools.ListServersOutput{}, err
	}
	s.Logger.Printf("list_servers total=%d", out.Total)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatListServersSummary(out)}},
	}, out, nil
}

// statusHandler is the typed handler for sshgate.status. Per-target
// failures are returned as part of the structured output; only a true
// configuration error (nil dependency) surfaces as an MCP tool error.
func (s *Server) statusHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.StatusInput) (*mcpsdk.CallToolResult, tools.StatusOutput, error) {
	out, err := s.Runner.Status(ctx, in)
	if err != nil {
		s.Logger.Printf("status err=%v", err)
		return nil, tools.StatusOutput{}, err
	}
	s.Logger.Printf("status signer_reachable=%v servers=%d", out.SignerSocket.Reachable, len(out.Servers))
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatStatusSummary(out)}},
	}, out, nil
}

// pingHandler is the typed handler for sshgate.ping. Only a true
// configuration error (nil dependency) or an unknown alias surfaces as an
// MCP tool error; a reachable/unreachable verdict for a known alias is
// carried in the structured PingOutput. It is READ-class: the handler never
// engages the signer and never solicits an approval.
func (s *Server) pingHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.PingInput) (*mcpsdk.CallToolResult, tools.PingOutput, error) {
	out, err := s.Runner.Ping(ctx, in)
	if err != nil {
		s.Logger.Printf("ping alias=%s err=%v", in.Alias, err)
		return nil, tools.PingOutput{}, err
	}
	s.Logger.Printf("ping alias=%s reachable=%v ping_ms=%d", in.Alias, out.Reachable, out.PingMS)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatPingSummary(out)}},
	}, out, nil
}

// formatPingSummary renders a human summary for the fallback TextContent
// block. Structured content carries the full PingOutput.
func formatPingSummary(out tools.PingOutput) string {
	capLine := formatHostCapabilityLine(out.HostCapability, out.CapabilityError)
	if out.Reachable {
		return fmt.Sprintf("%s: ok %dms%s; %s", out.Alias, out.PingMS, tierTag(out.ReadOnly), capLine)
	}
	return fmt.Sprintf("%s: DOWN %s%s; %s", out.Alias, out.Error, tierTag(out.ReadOnly), capLine)
}

// formatListServersSummary returns a compact human listing for the
// fallback TextContent block. Structured content carries the full
// ListServersOutput.
func formatListServersSummary(out tools.ListServersOutput) string {
	if out.Total == 0 {
		return "no registered servers"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d server(s):", out.Total)
	for _, s := range out.Servers {
		fmt.Fprintf(&b, "\n  %s  %s@%s:%d%s — %s", s.Alias, s.User, s.Host, s.Port, tierTag(s.ReadOnly), formatHostCapabilityLine(s.HostCapability, ""))
	}
	return b.String()
}

// formatStatusSummary renders a short health summary for the fallback
// TextContent block. Structured content carries the full StatusOutput.
func formatStatusSummary(out tools.StatusOutput) string {
	var b strings.Builder
	switch {
	case out.SignerSocket.Reachable:
		fmt.Fprintf(&b, "signer: reachable (%s)", out.SignerSocket.Path)
	case !out.SignerSocket.Configured:
		// Tier 1: no signer daemon installed. This is the expected
		// read-only state, not a failure to debug (audit M4).
		fmt.Fprintf(&b, "signer: not configured (%s) — read-only / Tier 1; writes are denied at the gate. Run /sshgate:setup to add a Telegram signer.", out.SignerSocket.Path)
	case out.SignerSocket.Permission:
		// Socket present but the dial was permission-denied: the MCP
		// process is not in the sshgatesigner group. NOT a dead daemon —
		// the fix is a fresh login + Claude Code relaunch, not systemctl.
		fmt.Fprintf(&b, "signer: socket present but NOT ACCESSIBLE (%s) — permission denied; your shell/session is not in the sshgatesigner group. Log out and back in, relaunch Claude Code (a side-terminal newgrp is not enough), then run /mcp to confirm. This is NOT a dead daemon.", out.SignerSocket.Path)
	default:
		// Configured (socket file present) but the dial failed — a real
		// Tier-2 daemon problem worth surfacing.
		fmt.Fprintf(&b, "signer: UNREACHABLE (%s): %s", out.SignerSocket.Path, out.SignerSocket.Error)
	}
	if aq := out.ApprovalQueue; aq != nil {
		if aq.ProbeError != "" {
			fmt.Fprintf(&b, "\napprovals queue: unavailable (%s)", aq.ProbeError)
		} else {
			oldest := ""
			if aq.OldestPendingSeconds != nil {
				oldest = fmt.Sprintf(" (oldest %ds)", *aq.OldestPendingSeconds)
			}
			fmt.Fprintf(&b, "\napprovals queue: pending=%d%s awaiting_report=%d approved=%d denied=%d canceled=%d expired=%d error=%d total=%d",
				aq.Pending, oldest, aq.AwaitingReport, aq.Approved, aq.Denied, aq.Canceled, aq.Expired, aq.Error, aq.Total)
			if aq.Truncated {
				b.WriteString(" (truncated)")
			}
		}
	}
	if ex := out.ExecutorSocket; ex != nil {
		switch {
		case ex.Reachable:
			fmt.Fprintf(&b, "\nexecutor: reachable (%s)", ex.Path)
		case !ex.Configured:
			if ex.Path == "" {
				b.WriteString("\nexecutor: not configured — async disabled; synchronous tools work normally")
			} else {
				fmt.Fprintf(&b, "\nexecutor: not configured (%s) — async disabled; synchronous tools work normally", ex.Path)
			}
		default:
			fmt.Fprintf(&b, "\nexecutor: UNREACHABLE (%s): %s", ex.Path, ex.Error)
		}
	}
	if eq := out.ExecutorQueue; eq != nil {
		if eq.ProbeError != "" {
			fmt.Fprintf(&b, "\nexecutor queue: unavailable (%s)", eq.ProbeError)
		} else {
			fmt.Fprintf(&b, "\nexecutor queue: submitted=%d acknowledged=%d approved=%d executing=%d final=%d total=%d",
				eq.Submitted, eq.Acknowledged, eq.Approved, eq.Executing, eq.Final, eq.Total)
			if eq.Truncated {
				b.WriteString(" (truncated)")
			}
		}
	}
	for _, sv := range out.Servers {
		capLine := formatHostCapabilityLine(sv.HostCapability, sv.CapabilityError)
		if sv.Reachable {
			fmt.Fprintf(&b, "\n  %s: ok %dms%s; %s", sv.Alias, sv.PingMS, tierTag(sv.ReadOnly), capLine)
		} else {
			fmt.Fprintf(&b, "\n  %s: DOWN %s%s; %s", sv.Alias, sv.Error, tierTag(sv.ReadOnly), capLine)
		}
	}
	return b.String()
}

// tierTag renders the server's write tier separately from its read-jail
// capability so Tier-1 write denial is never conflated with kernel read
// confinement.
func tierTag(readOnly bool) string {
	if readOnly {
		return " [writes: denied (Tier-1)]"
	}
	return " [writes: signed (Tier-2)]"
}

func (s *Server) rememberAsyncJob(id, server string, cmds []string, revealed bool) {
	if id == "" {
		return
	}
	s.asyncLogMu.Lock()
	defer s.asyncLogMu.Unlock()
	if s.asyncMeta == nil {
		s.asyncMeta = make(map[string]asyncJobMeta)
	}
	if _, exists := s.asyncMeta[id]; !exists {
		if len(s.asyncMetaOrder) >= 1024 {
			evict := s.asyncMetaOrder[0]
			s.asyncMetaOrder = s.asyncMetaOrder[1:]
			delete(s.asyncMeta, evict)
		}
		s.asyncMetaOrder = append(s.asyncMetaOrder, id)
	}
	s.asyncMeta[id] = asyncJobMeta{
		server:   server,
		commands: append([]string(nil), cmds...),
		revealed: revealed,
	}
}

func (s *Server) logTerminalAsyncOnce(item tools.AwaitApprovalItem) {
	if s.LiveLog == nil || item.RequestID == "" || item.ExecutionStatus != "final" || len(item.Results) == 0 {
		return
	}
	s.asyncLogMu.Lock()
	if s.loggedAsync == nil {
		s.loggedAsync = make(map[string]bool)
	}
	if s.loggedAsync[item.RequestID] {
		s.asyncLogMu.Unlock()
		return
	}
	if len(s.loggedOrder) >= 4096 {
		evict := s.loggedOrder[0]
		s.loggedOrder = s.loggedOrder[1:]
		delete(s.loggedAsync, evict)
	}
	s.loggedOrder = append(s.loggedOrder, item.RequestID)
	s.loggedAsync[item.RequestID] = true
	meta := s.asyncMeta[item.RequestID]
	s.asyncLogMu.Unlock()

	srv := meta.server
	if srv == "" {
		srv = "(async)"
	}
	for i, res := range item.Results {
		cmd := fmt.Sprintf("async:%s[%d]", item.RequestID, i+1)
		if i < len(meta.commands) {
			cmd = s.redactCommand(meta.commands[i])
		}
		exit := -1
		if res.ExitCode != nil {
			exit = *res.ExitCode
		}
		stdout, stderr := res.Stdout, res.Stderr
		if meta.revealed {
			stdout, stderr = "", ""
		}
		s.LiveLog.Log(livelog.Entry{
			Server:         srv,
			Command:        cmd,
			Classification: "write",
			ExitCode:       exit,
			Approved:       true,
			AuthMode:       item.AuthMode,
			Revealed:       meta.revealed,
			Stdout:         stdout,
			Stderr:         stderr,
		})
	}
}

func (s *Server) awaitApprovalsHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.AwaitApprovalsInput) (*mcpsdk.CallToolResult, tools.AwaitApprovalsOutput, error) {
	out, err := s.Runner.AwaitApprovals(ctx, in)
	if err != nil {
		s.Logger.Printf("await_approvals n=%d err=%v", len(in.RequestIDs), err)
		return nil, tools.AwaitApprovalsOutput{}, err
	}
	for _, item := range out.Items {
		s.logTerminalAsyncOnce(item)
	}
	s.Logger.Printf("await_approvals n=%d wait_elapsed=%v", len(out.Items), out.WaitElapsed)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatAwaitApprovalsSummary(out)}},
	}, out, nil
}

func (s *Server) listPendingApprovalsHandler(ctx context.Context, _ *mcpsdk.CallToolRequest, in tools.ListPendingApprovalsInput) (*mcpsdk.CallToolResult, tools.ListPendingApprovalsOutput, error) {
	out, err := s.Runner.ListPendingApprovals(ctx, in)
	if err != nil {
		s.Logger.Printf("list_pending_approvals err=%v", err)
		return nil, tools.ListPendingApprovalsOutput{}, err
	}
	s.Logger.Printf("list_pending_approvals items=%d exec_unavail=%v signer_busy=%v", len(out.Items), out.ExecutorUnavailable, out.SignerBusy)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: formatListPendingApprovalsSummary(out)}},
	}, out, nil
}

func formatAwaitApprovalsSummary(out tools.AwaitApprovalsOutput) string {
	var b strings.Builder
	if out.Note != "" {
		fmt.Fprintf(&b, "note: %s\n", out.Note)
	}
	fmt.Fprintf(&b, "%d approval item(s)", len(out.Items))
	if out.WaitElapsed {
		b.WriteString(" (wait_elapsed)")
	}
	for _, item := range out.Items {
		fmt.Fprintf(&b, "\n- %s:", item.RequestID)
		if item.Error != "" {
			fmt.Fprintf(&b, " error=%s", item.Error)
			continue
		}
		if item.ApprovalStatus != "" {
			fmt.Fprintf(&b, " approval=%s", item.ApprovalStatus)
		}
		if item.ExecutionStatus != "" {
			fmt.Fprintf(&b, " execution=%s", item.ExecutionStatus)
		}
		if item.Class != "" {
			fmt.Fprintf(&b, " class=%s", item.Class)
		}
		if len(item.Steps) > 0 {
			fmt.Fprintf(&b, " steps=[%s]", strings.Join(item.Steps, ","))
		}
		if item.ResultStatus != "" {
			fmt.Fprintf(&b, " result_status=%s", item.ResultStatus)
		}
		if item.Hint != "" {
			fmt.Fprintf(&b, " (%s)", item.Hint)
		}
		for i, res := range item.Results {
			fmt.Fprintf(&b, "\n    [%d] %s", i+1, res.Status)
			if res.ExitCode != nil {
				fmt.Fprintf(&b, " exit=%d", *res.ExitCode)
			}
			if res.Annotation != "" {
				fmt.Fprintf(&b, " — %s", res.Annotation)
			}
			if res.Remediation != "" {
				fmt.Fprintf(&b, "\n        remediation: %s", res.Remediation)
			}
			if res.Stdout != "" {
				fmt.Fprintf(&b, "\n        stdout: %s", truncate(res.Stdout, 1000))
			}
			if res.Stderr != "" {
				fmt.Fprintf(&b, "\n        stderr: %s", truncate(res.Stderr, 1000))
			}
		}
		if item.Denial != nil {
			fmt.Fprintf(&b, "\n    denial (%s): %s", item.Denial.VerdictClass, item.Denial.Summary)
		}
		if item.AICheck != "" {
			fmt.Fprintf(&b, "\n    ai_check=%s", item.AICheck)
		}
		if item.Note != "" {
			fmt.Fprintf(&b, "\n    note: %s", item.Note)
		}
	}
	return b.String()
}

func formatListPendingApprovalsSummary(out tools.ListPendingApprovalsOutput) string {
	var b strings.Builder
	if out.Note != "" {
		fmt.Fprintf(&b, "note: %s\n", out.Note)
	}
	if len(out.Items) == 0 {
		b.WriteString("no pending approvals")
		return b.String()
	}
	fmt.Fprintf(&b, "%d pending approval(s):", len(out.Items))
	for _, it := range out.Items {
		fmt.Fprintf(&b, "\n- %s", it.RequestID)
		if it.RecordHandle != "" {
			fmt.Fprintf(&b, " (%s)", it.RecordHandle)
		}
		if it.Kind != "" {
			fmt.Fprintf(&b, " kind=%s", it.Kind)
		}
		fmt.Fprintf(&b, " approval=%s execution=%s", it.ApprovalStatus, it.ExecutionStatus)
		if it.AssistState != "" {
			fmt.Fprintf(&b, " assist=%s", it.AssistState)
		}
	}
	return b.String()
}

// readerCloser / writerCloser adapt plain io.Reader / io.Writer to
// the io.ReadCloser / io.WriteCloser expected by mcpsdk.IOTransport.
// Close is a no-op — the caller (typically main) owns the stdio
// pipes and is responsible for closing them on shutdown.
type readerCloser struct{ io.Reader }

func (readerCloser) Close() error { return nil }

type writerCloser struct{ io.Writer }

func (writerCloser) Close() error { return nil }
