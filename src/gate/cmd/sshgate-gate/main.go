// Command gate is the remote-side gate of SSHGate. OpenSSH invokes
// it through a forced `command="~/.sshgate-gate/gate"` entry on the
// SSHGate dedicated key; the forwarded command from the client arrives
// in $SSH_ORIGINAL_COMMAND.
//
// Exit codes (BSD sysexits where applicable), forced-command path:
//
//	0  — success (also: empty SSH_ORIGINAL_COMMAND, the post-install
//	     verification probe, prints SSHGATE_OK; the unsigned SSHGATE_VERSION
//	     probe, prints the running gate's build revision; the unsigned
//	     SSHGATE_JAIL and SSHGATE_KEYSET_STATUS verbs, print exactly one
//	     JSON line; a completed SSHGATE_UPDATE, prints SSHGATE_UPDATED; and a
//	     completed SSHGATE_KEYSET, prints SSHGATE_KEYSET_OK)
//	1  — generic runtime failure or non-zero from /bin/sh -c on the
//	     non-pass-through paths
//	65 — EX_DATAERR: bad signature, bad signed-envelope format, expired sig,
//	     not yet valid, validity window too long, unknown signing key id, a
//	     signing context that does not fit the command, a signature for
//	     another account of this host, an old-style (v1) signature on a command
//	     or transfer, or a signed network grant this build
//	     cannot honour; a signature the nonce ledger refuses
//	     (already used, or older than a ledger floor), which may have run
//	     before; also a SSHGATE_UPDATE refusal (malformed hash,
//	     empty/oversized/undersized stdin, hash mismatch, a
//	     non-ELF/wrong-arch binary, or one that cannot read this host's key
//	     set or check the read leases that it demands — nothing is written),
//	     and a SSHGATE_KEYSET update that is malformed, unauthorised or stale,
//	     or the first one beside a gate that cannot read it (gate.pub is
//	     unchanged)
//	70 — EX_SOFTWARE: key set file unreadable, invalid, or has insecure
//	     mode (SSHGATE_KEYSET_STATUS then prints {"error":…}); the nonce ledger
//	     is full or unavailable, so a signed command did not run; also a
//	     SSHGATE_UPDATE or SSHGATE_KEYSET filesystem/replace failure (old file
//	     left intact), and SSHGATE_JAIL or SSHGATE_KEYSET_STATUS could not open
//	     or write its output
//	75 — EX_TEMPFAIL: SSHGATE_VERSION refused because ~/.sshgate-provision.lock
//	     is present or ambiguous (provisioning in progress or incomplete)
//	77 — EX_NOPERM: write command without a verified SSHGATE_SIG prefix;
//	     also a SSHGATE_KEYSET update on a read-only install (no gate.pub);
//	     also a read refused by the read jail, with "gate: read jail
//	     unavailable" on stderr: the jail pin is damaged (or a jail-floor
//	     from an earlier release is left with no jail pin), the read must run
//	     confined and cannot, the jail failed to set up (or failed after the
//	     read may have started), or the host has no usable jail and is pinned;
//	     also a bad read envelope, a signed envelope, a non-read in an
//	     envelope or network grant, a network request on a daemon-read verb,
//	     or an envelope net flag on a host not pinned net=allow; also, where
//	     lease.pub exists, an unsigned read without a valid read lease, and one
//	     that ran until its lease ended
//	143 — a signed admin verb, SSHGATE_KEYSET, a read whose jail never
//	     started, or SSHGATE_JAIL, cancelled before it ran
//
// Exit codes of the argv subcommands, reached only from a plain shell:
//
//	genkeys        — 0, 65 usage, 70 failure
//	doctor         — 0 report (with --pin: written or unchanged), 65 usage,
//	                 70 internal error or a gate binary that is not the running
//	                 one, 75 another doctor --pin holds the lock, 77 --pin
//	                 refused (rehearsal skipped or failed, wrong user, unsafe
//	                 gate directory)
//	__jailselftest — 0 inside the jail, 65 bad arguments, 77 anywhere else
//	shim, worker   — the jail's own sentinels; 70 when setup fails
//
// Exit codes from the executed inner command are passed through
// directly (so /bin/sh -c 'exit 42' makes gate exit 42).
//
// Stdio discipline: gate's own log lines go to stderr only,
// prefixed with "gate: ". Stdout is reserved for the executed
// inner command's stdout. The post-install probe is the one
// exception — it prints exactly "SSHGATE_OK" to stdout because the
// installer reads that line over SSH to confirm the gate is alive.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/redact"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// sessionSalt is the per-process 32 random bytes the redactor uses to
// derive HMAC marker keys. Populated by run() at startup, never
// persisted, never transmitted. Per-process equals per-session because
// OpenSSH spawns a fresh gate for every SSH_ORIGINAL_COMMAND
// invocation. Stored at package scope so execChild can read it without
// threading it through every call site.
var sessionSalt [32]byte

// redactRules, when non-nil, is a test-injected redaction ruleset.
// Production leaves it nil and compiles the real v1.2 ruleset
// (redactrules.Combined() — sshgate-native + gitleaks-vendored)
// LAZILY in execChild: only the execute path needs it, so a per-command
// gate spawn that denies a write, fails signature verification, or
// answers the install probe never pays the ~1 MB regex-compile cost.
// Kept out of init() (daemon guideline 1.6) so test imports don't pay
// it either.
var redactRules []redact.Rule

// Exit codes (BSD sysexits subset).
const (
	exitOK        = 0
	exitGeneric   = 1
	exitDataErr   = 65  // EX_DATAERR
	exitSoftware  = 70  // EX_SOFTWARE
	exitTempFail  = 75  // EX_TEMPFAIL: doctor --pin lock or provisioning VERSION busy
	exitNoPermVal = 77  // EX_NOPERM
	exitCancelled = 143 // 128+SIGTERM: cancelled before an admin verb ran
)

func main() {
	// Local admin ARGV subcommands (e.g. `gate genkeys`), dispatched BEFORE
	// run() ever reads SSH_ORIGINAL_COMMAND. Reachable ONLY when the binary is
	// exec'd directly with arguments — i.e. over a PLAIN shell during
	// provisioning, never through the forced-command path (OpenSSH's forced
	// command passes NO arguments and puts the client's command in the env var,
	// so a gated/agent invocation always has len(os.Args)==1). This is the
	// human-only key-generation entry point; see genkeys.go. run() stays
	// byte-for-byte the SSH_ORIGINAL_COMMAND path and is left unchanged.
	if len(os.Args) > 1 {
		// Internal re-exec sentinels for the kernel jail (confine). These are
		// dispatched BEFORE runLocalSubcommand and run(): they are the gate
		// re-execing ITSELF to establish the jail, not an operator subcommand and
		// not an SSH command. They only ever ADD restrictions, so a local caller
		// gains nothing, and the forced-command path never reaches them (it passes
		// no argv; the client's command lands in SSH_ORIGINAL_COMMAND).
		switch os.Args[1] {
		case confine.SentinelShim:
			os.Exit(confine.RunShim(os.Args[2:]))
		case confine.SentinelWorker:
			os.Exit(confine.RunWorker(os.Args[2:]))
		case sentinelSelftest:
			// The rehearsal's probe menu, run by doctor inside the jail. It
			// refuses (77) anywhere but there; see selftest.go.
			os.Exit(runJailSelftest(os.Args[2:]))
		}
		os.Exit(runLocalSubcommand(os.Args[1:]))
	}
	os.Exit(run())
}

// run is the testable entry point; main exits on its return value.
func run() (code int) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	stopPipe := gate.CatchSIGPIPE()
	defer stopPipe()
	// Deferred before the client sink's Finish, so it runs after the output is
	// flushed. A revoke has removed the gate dir.
	isRevoke := false
	defer func() {
		if code == exitOK && !isRevoke {
			ensureHomeLedger()
		}
	}()
	sessionContext = ctx
	sessionDestination, sessionDeliveryError = "", ""
	var destinationErr error
	sessionDestination, destinationErr = gate.ClientOutputDestination(os.Stdout, os.Stderr)
	if destinationErr != nil {
		sessionDeliveryError = destinationErr.Error()
	}
	defer func() {
		if sessionSink != nil {
			sessionSink.Finish()
			_ = sessionSink.Close()
		}
		sessionSink, sessionContext, sessionDestination, sessionDeliveryError = nil, nil, "", ""
	}()

	// Per-process redactor state: fresh 32-byte salt + compiled-in
	// ruleset. Failures here are fatal — we cannot serve traffic
	// without a fresh salt for HMAC marker keys.
	if _, err := rand.Read(sessionSalt[:]); err != nil {
		logf("crypto/rand: %v", err)
		return exitSoftware
	}

	account := accountFn() // before runJailVerb clears the environment
	lease, raw := sigwire.CutLease(os.Getenv("SSH_ORIGINAL_COMMAND"))
	if lease != "" {
		_ = os.Setenv("SSH_ORIGINAL_COMMAND", raw) // the child inherits it
	}
	unsigned := readFlags{lease: readLease{line: raw, lease: lease}}
	if raw == "" {
		// Post-install probe. Stdout only (the installer reads this).
		// The probe is gate machinery, not a command the operator ran, so
		// it is intentionally NOT audited.
		fmt.Println("SSHGATE_OK")
		return exitOK
	}

	if raw == "SSHGATE_VERSION" {
		// Unsigned build-identity probe: report THIS running gate's build
		// revision so the MCP can tell which gate is on a box and confirm a
		// prior SSHGATE_UPDATE took effect. While ~/.sshgate-provision.lock
		// exists or is ambiguous, runVersionProbe fails closed with exit 75
		// so a concurrent recovery cannot adopt a provisional install.
		// Recognised BEFORE the pubkey load so a Tier-1 gate answers it too.
		return runVersionProbe()
	}

	if command, ok := jailVerbProbe(raw); ok {
		// Unsigned host-capability probe: one jail attempt of a constant
		// command, one JSON line. Like SSHGATE_VERSION it is not audited and
		// is recognised before the pubkey load, so a Tier-1 gate answers it.
		return runJailVerb(command, account)
	}

	if raw == keyset.StatusVerb {
		// Unsigned probe of the key set and the nonce ledger. Not audited, and
		// recognised before the pubkey load, so a Tier-1 gate answers it too.
		return runKeysetStatus(account)
	}

	// Tier 6a — resolve the gate-side authoritative audit logger from the
	// gate dir. The level/path config files live there (owner/admin-edited
	// only; the agent cannot reach them), and resolution NEVER fails the
	// gate: a missing/unreadable config falls to the default (all+meta /
	// gateDir/audit.log). When the gate dir cannot be resolved at all
	// (os.Executable failure), we degrade to a nil logger — auditing is a
	// side effect, never a gate, so the command still runs.
	audit := newAuditLogger()

	// Locate gate.pub alongside the binary.
	pubPath, err := pubKeyPath()
	if err != nil {
		logf("locate pubkey: %v", err)
		return exitSoftware
	}
	keys, _, err := keyset.Load(pubPath)
	if err != nil {
		logf("load pubkey: %v", err)
		return exitSoftware
	}

	if strings.HasPrefix(raw, sigwire.EnvelopePrefix) {
		return runEnvelope(audit, raw, lease)
	}

	if strings.HasPrefix(raw, keyset.UpdateVerbPrefix) {
		// Carries its own signatures, not a SSHGATE_SIG envelope. It reloads
		// gate.pub under its lock and never uses the keys loaded above.
		if restoreDefaultTermination(ctx) {
			return exitCancelled
		}
		return handleKeysetUpdate(audit, pubPath, raw, account)
	}

	// Decide whether the inbound line is signed.
	signed := sigwire.IsSigned(raw)

	// Tier-1 read-only mode: keys is nil when gate.pub is absent.
	// Reads still execute (no signature check required); writes and
	// signed commands are denied — there is no anchor to verify them
	// against, and silently exec'ing them would be a privilege
	// escalation against the operator's expectation that "no signer
	// means no writes."
	if keys == nil {
		if signed {
			logf("no signing key configured; signed commands cannot be verified")
			logf("%s", sigwire.GateReadOnlyHelp)
			// A signed command on a read-only host is a denial: classify it
			// as a write (it was elevated) so it is logged from `writes` up.
			auditNoExec(audit, raw, "write", "denied", exitNoPermVal)
			return exitNoPermVal
		}
		kind := classify.Classify(raw)
		if kind == classify.KindRead {
			// Tier-1 read-only: unsigned read, never revealed.
			return execRead(audit, raw, "unsigned", false, unsigned)
		}
		// KindWrite or KindUnknown (empty/whitespace already handled
		// upstream — anything else unknown falls through as write).
		logf("no signing key configured (read-only install — re-run /sshgate:setup to add a signer)")
		logf("%s", sigwire.GateReadOnlyHelp)
		auditNoExec(audit, raw, "write", "denied", exitNoPermVal)
		return exitNoPermVal
	}

	innerCmd := raw
	// reveal is the verified SECRET-REVEAL capability. It can ONLY become true
	// on the signed path below, from the authenticated payload — the unsigned
	// read path leaves it false, so a read is never revealed (it is redacted
	// like any other output). The agent cannot set this; only a human approval
	// turned into a signature can.
	reveal := false
	netGrant := false
	if signed {
		// Self-derive THIS gate's host-key fingerprints so VerifyKeyset can
		// enforce the per-server binding: a signature approved for server X
		// must name X's pinned host key, so it cannot be replayed on server Y.
		// Reading the world-readable static /etc/ssh/ssh_host_*.pub files at
		// process start is identity, not decision state. An empty set fails
		// closed inside VerifyKeyset (ErrHostMismatch), which is the correct
		// outcome when the gate cannot identify itself; we surface a clearer
		// error here when the glob itself errored.
		selfHostFPs, herr := hostKeyFPsFn()
		if herr != nil {
			logf("derive host-key fingerprints: %v", herr)
			return exitSoftware
		}
		verified, err := gate.VerifyKeyset(raw, keys, time.Now(), selfHostFPs, account)
		if err != nil {
			logf("%v", err)
			// A signature that failed to verify (bad/expired/wrong-host) is a
			// denial. We log the OUTER raw line (the verified inner command is
			// not trustworthy here) and classify it as a write — it carried a
			// SIG prefix, so it was an elevation attempt — so it is recorded
			// from `writes` up.
			auditNoExec(audit, raw, "write", "denied", exitDataErr)
			return exitDataErr
		}
		innerCmd, reveal, netGrant = verified.Cmd, verified.Reveal, verified.Net
		if strings.HasPrefix(innerCmd, sigwire.EnvelopePrefix) {
			logf(sigwire.GateDenySignedEnvelope)
			auditNoExecReason(audit, innerCmd, "write", "denied", exitNoPermVal, "envelope:signed", readFlags{netGrant: netGrant})
			return exitNoPermVal
		}
		if netGrant && (strings.HasPrefix(innerCmd, "SSHGATE_") || classify.Classify(innerCmd) != classify.KindRead) {
			logf(sigwire.GateDenyNetReadsOnly)
			auditNoExecReason(audit, innerCmd, "write", "denied", exitNoPermVal, "net:not-a-read", readFlags{netGrant: true})
			return exitNoPermVal
		}
		// The refusals above depend only on the command, so they burn no
		// signature. Every signed command that can run is admitted here first.
		if refusal := admitSigned(filepath.Dir(pubPath), raw); refusal != exitOK {
			auditNoExec(audit, raw, "write", "denied", refusal)
			return refusal
		}
	}

	// Administrative commands. Only valid when signed.
	if signed {
		if innerCmd == "SSHGATE_REVOKE" {
			isRevoke = true
			if restoreDefaultTermination(ctx) {
				return exitCancelled
			}
			// A verified admin verb runs no /bin/sh child, so there is no
			// output metadata — record it as a signed write with the actual
			// exit code. doRevoke owns the teardown + its own exit code.
			rc := doRevoke()
			auditNoExec(audit, innerCmd, "write", "signed", rc)
			return rc
		}
		if strings.HasPrefix(innerCmd, "SSHGATE_UPDATE ") {
			// Signed in-place gate self-update. The verified inner cmd commits
			// to the SHA-256 of the new binary; handleUpdate reads the bytes
			// from the gate's OWN stdin, refuses on any hash mismatch, and
			// atomically replaces this binary. It ALWAYS returns — never falls
			// through to classify/exec.
			if restoreDefaultTermination(ctx) {
				return exitCancelled
			}
			return handleUpdate(audit, innerCmd)
		}
		if strings.HasPrefix(innerCmd, xferwire.VerbPrefix) {
			// Signed box→box transfer leg. Dispatched here, BEFORE classify/exec,
			// so a SSHGATE_XFER_* line is NEVER handed to /bin/sh. handleXfer
			// ALWAYS returns — like handleUpdate it never falls through.
			if restoreDefaultTermination(ctx) {
				return exitCancelled
			}
			return handleXfer(audit, innerCmd)
		}
	}

	kind := classify.Classify(innerCmd)
	switch kind {
	case classify.KindRead:
		// A signed READ may carry reveal=true (e.g. `cat secret.env`
		// approved as a reveal): the verified flag flows through. An
		// UNSIGNED read can never reach here (reveal stays false above).
		if !signed {
			return execRead(audit, raw, "unsigned", false, unsigned)
		}
		return execRead(audit, innerCmd, "signed", reveal, readFlags{netGrant: netGrant})
	case classify.KindWrite, classify.KindUnknown:
		// Fail-safe: unknown is treated as write (classify.Classify
		// already returns KindWrite for the truly-unknown cases; an
		// empty/whitespace cmd is the only KindUnknown that can reach
		// here, and we treat that as denied too).
		if !signed {
			logf("write commands require a SSHGATE_SIG prefix") // older clients look for this line
			logf("nothing ran.%s", writeReason(innerCmd))
			logf("%s", sigwire.GateWriteHelp)
			auditNoExec(audit, innerCmd, "write", "denied", exitNoPermVal)
			return exitNoPermVal
		}
		rc, _, _ := execAndAudit(audit, innerCmd, "write", "signed", reveal, execPlan{})
		return rc
	default:
		logf("unexpected classification: %v", kind)
		auditNoExec(audit, innerCmd, "write", "denied", exitGeneric)
		return exitGeneric
	}
}

// writeReason says why command counts as a change, on one line.
func writeReason(command string) string {
	_, why := classify.Explain(command)
	short := func(s string) string {
		s = strings.Map(func(r rune) rune {
			if !strconv.IsPrint(r) {
				return '?'
			}
			return r
		}, s)
		if runes := []rune(s); len(runes) > 120 {
			return string(runes[:120]) + "..."
		}
		return s
	}
	why.SegText, why.Head = short(why.SegText), short(why.Head)
	if text := why.String(); text != "" {
		return " It counts as a change because: " + text
	}
	return ""
}

// restoreDefaultTermination gives the signed admin verbs back the default
// SIGTERM/SIGINT disposition: they block on the client's stdin or a source file
// and never consume the session context, so a caught signal would not end them.
// Reset, unlike stop, leaves the context live for the client sink and logf. A
// signal that arrived before the reset has already cancelled the context; it
// is re-raised as SIGTERM and true is returned so the verb does not run.
func restoreDefaultTermination(ctx context.Context) bool {
	signal.Reset(syscall.SIGTERM, syscall.SIGINT)
	if ctx.Err() == nil {
		return false
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	return true
}

// admitSigned records the verified envelope raw in the nonce ledger, once per
// signed message, and returns exitOK. On any other result it has logged the
// refusal and nothing may run.
func admitSigned(gateDir, raw string) int {
	_, payload, err := sigwire.DecodeSigned(raw)
	if err == nil {
		err = newLedger(gateDir).Admit(payload)
	}
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, gate.ErrLedgerUnavailable):
		// The error also carries its cause, which names paths on this host.
		logf("%v", gate.ErrLedgerUnavailable)
		return exitSoftware
	case errors.Is(err, gate.ErrLedgerFull):
		logf("%v", err)
		return exitSoftware
	default:
		logf("%v", err)
		return exitDataErr
	}
}

// Test seams for the nonce ledger; the first two are nil in production, which
// keeps gate.NewLedger's own values. Like gateDirFn they are never driven by
// the environment: a movable ledger would let a signature run twice.
var (
	fallbackRootFn   func() string
	ledgerBootTimeFn func() (time.Time, error)
	createHomeLedger = (*gate.Ledger).EnsureHome
)

func newLedger(gateDir string) *gate.Ledger {
	ledger := gate.NewLedger(gateDir)
	if fallbackRootFn != nil {
		ledger.FallbackRoot = fallbackRootFn()
	}
	if ledgerBootTimeFn != nil {
		ledger.BootTime = ledgerBootTimeFn
	}
	return ledger
}

// ensureHomeLedger creates an absent home ledger after a successful run, so
// that it is allocated before the disk can fill. A failure is ignored: the
// first signed command tries again. Another user's gate dir is left alone:
// a ledger made by `sudo gate doctor` would shut out the gate's own user.
func ensureHomeLedger() {
	gateDir, _, err := gateDirFn()
	if err != nil {
		return
	}
	var dir syscall.Stat_t
	if syscall.Stat(gateDir, &dir) != nil || dir.Uid != uint32(pinUIDFn()) {
		return
	}
	_ = createHomeLedger(newLedger(gateDir))
}

var executeCommand = gate.ExecWithRedaction

// execChild runs cmd under a signal-aware context. SIGTERM/SIGINT
// received by gate are propagated to the child process group via
// the context cancellation wired through Exec. The child's
// stdout/stderr are wrapped in redact.Writer instances so every byte
// the child emits passes Layer-1 redaction (v1.2 R1) — UNLESS reveal is
// true, the signed SECRET-REVEAL path, where the verified payload
// authorised raw (un-redacted) output. reveal can only be true on the
// signed path (see run()); it is never set for an unsigned read.
//
// plan selects how the child runs: Lane-2 argv (shell-free), the read jail,
// or the zero plan's plain /bin/sh -c (signed writes, classifier-only reads).
//
// It returns the gate exit code AND the ExecResult (output metadata) so
// the caller can feed the Tier-6a audit log. captureLimit (>0 only at the
// audit all+full level) makes the executor tee a capped copy of the
// output into the result. On an exec start-failure (exit<0) the gate exit
// code is normalised to exitGeneric (1) — except for a jailed read, where
// exit<0 means the jail never reached the command: setupErr is then set (see
// setupErrorOf) and the read router decides what happens, so it can never
// pass for a command that ran and exited 1.
func execChild(cmd string, reveal bool, captureLimit int, plan execPlan) (rc int, res gate.ExecResult, setupErr error) {
	ctx := sessionContext
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
	}
	if !plan.lease.end.IsZero() {
		// Not on the session's context: 500 ms after that ends, the client gets
		// no more output.
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, plan.lease.end)
		defer cancel()
	}
	if plan.confine != nil && sessionContext != nil {
		if err := ensureClientSink(); err != nil {
			return exitNoPermVal, gate.ExecResult{ExitCode: -1, Transport: gate.TransportMetadata{DeliveryError: err.Error(), OutputDestination: sessionDestination}}, &confine.SetupError{Stage: "sink"}
		}
	}
	// Resolve the redaction ruleset lazily via auditRules() — only this
	// execute path (and the command-string audit redaction) needs it; a
	// deny/verify-fail/probe path that never reaches here pays nothing.
	rules := auditRules()
	opts := gate.ExecOpts{
		SessionSalt:  sessionSalt,
		Rules:        rules,
		Reveal:       reveal,
		CaptureLimit: captureLimit,
	}
	if plan.confine != nil || plan.read != nil {
		// Every read holds the client sink: an unconfined fallback runs after
		// the jail attempt made the client fds non-blocking. Signed writes
		// keep it nil.
		opts.ClientSink = sessionSink
	}
	var err error
	switch {
	case plan.argv != nil:
		res, err = gate.ExecArgvWithRedaction(ctx, plan.execPath, plan.argv, confine.Lane2Env(), opts)
	default:
		opts.Confine = plan.confine
		command := cmd
		if plan.confine != nil {
			opts.Seal = sealRead
			if plan.confine.Lane2 != nil {
				command = confine.EncodeArgv(plan.lane2)
			}
		}
		res, err = executeCommand(ctx, command, opts)
	}
	if plan.confine != nil && res.ExitCode < 0 {
		// The read router logs the outcome: a deny line, or nothing for a
		// classifier-only fallback.
		return exitNoPermVal, res, setupErrorOf(err)
	}
	if err != nil {
		logf("%v", err)
	}
	if res.ExitCode < 0 {
		return exitGeneric, res, nil
	}
	return res.ExitCode, res, nil
}

// auditRulesOnce + cachedAuditRules MEMOIZE the production ruleset compile so
// redactrules.Combined() (the ~1 MB regex compile) runs at most ONCE per gate
// process. This is distinct from the redactRules test-injection seam: when
// that seam is nil (production) the two consumers of auditRules() within one
// gate invocation — output redaction (execChild) and command-string redaction
// (redactAuditCommand) — would otherwise each trigger a fresh Combined(),
// paying the compile twice per executed write. The cache collapses them to one.
var (
	auditRulesOnce   sync.Once
	cachedAuditRules []redact.Rule
)

// auditRules resolves the redaction ruleset the gate scrubs with. It is the
// single compile point shared by output redaction (execChild) and
// command-string redaction (redactAuditCommand): a test may inject the
// redactRules package-var seam (the explicit override — returned verbatim,
// uncached), otherwise the real v1.2 ruleset (redactrules.Combined() —
// sshgate-native + gitleaks-vendored) is compiled ONCE via auditRulesOnce and
// cached for the rest of the process. Compiling lazily keeps the
// deny/verify-fail/probe paths free of the ~1 MB regex-compile cost, and the
// once-cache guarantees the two consumers within a single executed write share
// ONE compile rather than triggering it twice.
func auditRules() []redact.Rule {
	if redactRules != nil {
		return redactRules
	}
	auditRulesOnce.Do(func() {
		cachedAuditRules = redactrules.Combined()
	})
	return cachedAuditRules
}

// redactAuditCommand scrubs a command string about to be persisted to the
// Tier-6a audit log, reusing the gate's per-process sessionSalt + the same
// ruleset used for output redaction. It is FAIL-OPEN: if RedactString
// reports an internal error, the raw command is logged rather than the audit
// line being dropped — observability of "what ran" must never be blocked by
// the redactor. A benign command (no secret pattern) is returned unchanged.
func redactAuditCommand(cmd string) string {
	red, ok := redact.RedactString(cmd, sessionSalt, auditRules())
	if !ok {
		return cmd
	}
	return red
}

// auditFullCaptureLimit bounds the per-stream bytes the gate buffers for
// the all+full audit level. 256 KiB is generous for a captured command
// transcript while keeping a runaway command from ballooning gate memory;
// beyond it the record carries a truncation marker.
const auditFullCaptureLimit = 256 * 1024

// newAuditLogger builds the Tier-6a gate-side authoritative logger from
// the gate dir. Level + path come from the gate-dir config files
// (audit-level / audit-path), each failing to a safe default. If the
// gate dir itself cannot be resolved (os.Executable failure), it returns
// nil — auditing is a side effect, never a gate, so a nil logger simply
// means "no audit this invocation" and the command still runs. A nil
// *gate.AuditLogger.Record is a documented no-op.
func newAuditLogger() *gate.AuditLogger {
	gateDir, _, err := gateDirFn()
	if err != nil {
		// Cannot locate the gate dir → no audit, but never block the gate.
		return nil
	}
	return gate.NewAuditLogger(gate.LoadAuditLevel(gateDir), gate.AuditPath(gateDir))
}

// execAndAudit runs cmd, records ONE Tier-6a audit line with output
// metadata (and raw output only at all+full), and returns the gate exit
// code. It is the single exec+audit chokepoint for reads and signed
// writes. The audit write is fail-open inside Record — a logging failure
// never affects the returned exit code.
//
// A jailed read that never reached its command returns setupErr and the
// attempt's result, and writes no record: the read router records the deny
// (with the attempt's transport) or runs the classifier-only fallback.
func execAndAudit(audit *gate.AuditLogger, cmd, classification, approval string, reveal bool, plan execPlan) (int, gate.ExecResult, error) {
	// Only buffer output when the audit level actually wants raw output
	// (all+full). At every other level captureLimit stays 0 and the
	// executor streams without buffering — zero added cost on the hot path.
	//
	// REVEAL EXCLUSION: a SECRET-REVEAL bypasses the redactor, so the child's
	// output is the RAW secret. The audit log is accountability, not a secret
	// store, and reveal's threat model never accepted persisting the secret to
	// disk. So we DON'T EVEN CAPTURE it: captureLimit stays 0 for a revealed
	// command regardless of level, meaning the raw secret is never buffered in
	// the gate in the first place (defence in depth — there is nothing to
	// accidentally serialise). The record still gets full metadata + revealed:true.
	captureLimit := 0
	if audit != nil && audit.Level() >= gate.AuditAllFull && !reveal {
		captureLimit = auditFullCaptureLimit
	}
	rc, res, setupErr := execChild(cmd, reveal, captureLimit, plan)
	if setupErr != nil {
		return rc, res, setupErr
	}
	if plan.read != nil && res.Jail != nil {
		plan.read.LandlockABI, plan.read.Net, plan.read.CwdReset = res.Jail.ABI, res.Jail.Net, res.Jail.CwdReset
		if !plan.read.Pinned && !plan.read.RequiresConfinement {
			plan.read.LabelClauseUnmet = res.Jail.Unmet
		}
	}
	// Every gate line on a read path is written before finishTransport ends
	// delivery to the client.
	denyReason := ""
	if plan.lease.ended(res) {
		rc, denyReason = exitNoPermVal, "lease:ended"
		logf(sigwire.GateLeaseEnded)
	} else {
		networkHint(cmd, rc, res.Jail)
	}
	record := gate.AuditRecord{
		TS: time.Now().UTC().Unix(),
		// Redact a secret embedded in the command STRING before persisting it
		// to the system-of-record. The redactor already scrubs output; the
		// command string is the symmetric at-rest sink (F5). Fail-open.
		Command:        redactAuditCommand(cmd),
		Classification: classification,
		ApprovalStatus: approval,
		ExitCode:       rc,
		CleanupError:   res.CleanupError,
		Meta: &gate.AuditMeta{
			StdoutBytes: res.StdoutBytes,
			StderrBytes: res.StderrBytes,
			Lines:       res.Lines,
			DurationMS:  res.Duration.Milliseconds(),
		},
		// Revealed marks a SECRET-REVEAL so the record shows revealed:true with
		// metadata but no output — accountability without storing the secret.
		Revealed: reveal,
		// res.Stdout/Stderr are populated ONLY when captureLimit>0, i.e. at
		// all+full AND not a reveal. For a reveal captureLimit is 0 (above), so
		// these are empty — the raw secret is never even buffered, let alone
		// persisted. AuditLogger.Record additionally blanks them below all+full,
		// so all+meta provably cannot leak raw output either.
		Stdout:    res.Stdout,
		Stderr:    res.Stderr,
		ReadAudit: plan.read,
		Envelope:  plan.envelope,
		NetGrant:  plan.netGrant,

		LeaseBy:    plan.lease.by,
		DenyReason: denyReason,
	}
	if res.Transport.CleanupError == "" {
		res.Transport.CleanupError = res.CleanupError
	}
	if plan.confine == nil && !res.Transport.WorkerStatus.Known && res.Transport.WorkerStatus.Unavailable == "" {
		res.Transport.WorkerStatus.Unavailable = "not confined"
	}
	record.SetTransport(finishTransport(res.Transport))
	audit.Record(record)
	return rc, res, nil
}

// execPlan says how execChild runs a command. The zero value is the plain
// /bin/sh -c of a signed write. A read sets read (its audit block) and at most
// one of confine (the jail; for a daemon read, with lane2, its canonical argv)
// or argv (a daemon read's unconfined fallback, shell-free); a read with
// neither is a classifier-only run. execPath is a daemon read's admitted
// client.
type execPlan struct {
	readFlags

	execPath string
	argv     []string
	lane2    []string
	confine  *confine.Spec
	read     *gate.ReadAudit
}

// auditReadDenied records a read the read jail refused, with its deny
// reason. The deny line must already be written: this finishes delivery.
func auditReadDenied(audit *gate.AuditLogger, cmd, reason string, exit int, flags readFlags, outcome ...gate.TransportMetadata) {
	auditNoExecReason(audit, cmd, "read", "denied", exit, reason, flags, outcome...)
}

// auditNoExec records a Tier-6a line for a command that ran NO /bin/sh
// child: a rejection (approval="denied", exit is the deny code) or a
// signed admin verb handled internally (approval="signed"). Meta is nil
// because there is no output metadata. The write is fail-open.
func auditNoExec(audit *gate.AuditLogger, cmd, classification, approval string, exit int, outcome ...gate.TransportMetadata) {
	auditNoExecReason(audit, cmd, classification, approval, exit, "", readFlags{}, outcome...)
}

func auditNoExecReason(audit *gate.AuditLogger, cmd, classification, approval string, exit int, denyReason string, flags readFlags, outcome ...gate.TransportMetadata) {
	record := gate.AuditRecord{
		DenyReason: denyReason,
		Envelope:   flags.envelope,
		NetGrant:   flags.netGrant,
		LeaseBy:    flags.lease.by,
		TS:         time.Now().UTC().Unix(),
		// Redact a secret embedded in the command string even on the no-exec
		// (denial / admin-verb) path — a denied command can still carry a
		// secret in its text (F5). Fail-open.
		Command:        redactAuditCommand(cmd),
		Classification: classification,
		ApprovalStatus: approval,
		ExitCode:       exit,
		Meta:           nil,
	}
	transport := gate.TransportMetadata{WorkerStatus: confine.WorkerStatus{Unavailable: "not executed"}}
	if len(outcome) != 0 {
		transport = outcome[0]
	}
	if !transport.WorkerStatus.Known && transport.WorkerStatus.Unavailable == "" {
		transport.WorkerStatus.Unavailable = "not executed"
	}
	record.SetTransport(finishTransport(transport))
	audit.Record(record)
}

// gateDirFn resolves the gate install directory and the absolute path
// to the running gate binary inside it. It is a package-level var so
// in-package tests can point the resolution at a t.TempDir without
// re-exec'ing the test binary; production code always uses
// defaultGateDir, which derives both from os.Executable(). This is NOT
// driven by any environment variable on purpose — letting the
// environment redirect where gate.pub is read would be a signature
// forgery surface, since gate.pub is the trust anchor for every
// verified command.
var gateDirFn = defaultGateDir

// homeDirFn resolves the operator's home directory. Same test-seam
// rationale as gateDirFn; defaults to os.UserHomeDir.
var homeDirFn = os.UserHomeDir

// hostKeyFPsFn returns THIS gate's own SSH host-key fingerprints, used to
// enforce the per-server host-key binding on the signed-write path. It is a
// package-level var so in-package tests can inject a controlled set without an
// /etc/ssh on the test box; production reads the real host keys from
// hostkey.DefaultHostKeyGlob (/etc/ssh/ssh_host_*.pub). Like gateDirFn this is
// deliberately NOT driven by any environment variable: letting the environment
// redirect which host keys the gate trusts would be a binding-forgery surface.
var hostKeyFPsFn = hostkey.LoadHostFingerprints

// accountFn returns the account this gate runs as: LOGNAME, which sshd sets to
// the login name. It can only refuse, never allow: it must equal the account
// inside a signature a human approved, and whoever can set it for an account
// already controls that account or its SSH server. So the rule at gateDirFn
// stands: the environment never picks the trust anchor.
var accountFn = func() string { return os.Getenv("LOGNAME") }

// defaultGateDir returns the directory holding the gate binary and the
// binary's own absolute path, both derived from os.Executable().
func defaultGateDir() (gateDir, binaryPath string, err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", fmt.Errorf("os.Executable: %w", err)
	}
	return filepath.Dir(exe), exe, nil
}

// pubKeyPath returns the path to gate.pub, expected to live in the
// same directory as the gate binary itself.
func pubKeyPath() (string, error) {
	dir, _, err := gateDirFn()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "gate.pub"), nil
}

// doRevoke performs the on-host teardown half of a revoke. It locates
// the gate install directory relative to os.Executable() (so the
// SSHGate dedicated key, which is the only one routed here, controls
// exactly its own line in authorized_keys), runs gate.Revoke, and
// prints a single SSHGATE_REVOKED status line to stdout on success.
// The MCP side detects that prefix as confirmation.
//
// Exit codes:
//
//	0  — revoke succeeded (lines may or may not have matched; both are
//	     legitimate, the dir is gone either way)
//	1  — could not resolve paths or rewrite authorized_keys
func doRevoke() int {
	gateDir, binaryPath, err := gateDirFn()
	if err != nil {
		logf("revoke: %v", err)
		return exitGeneric
	}

	home, err := homeDirFn()
	if err != nil {
		logf("revoke: home dir: %v", err)
		return exitGeneric
	}

	res, err := gate.Revoke(home, gateDir, binaryPath)
	if err != nil {
		logf("revoke: %v", err)
		return exitGeneric
	}
	fmt.Println(gate.FormatRevokeStdout(res))
	return exitOK
}

// logf writes a single line to stderr with the "gate: " prefix.
// Errors from the write are intentionally ignored — there is no
// recovery path for "could not write to stderr."
func logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	// Unwrap-friendly sentinels render through %v as expected. Keep
	// only one final newline.
	msg = strings.TrimRight(msg, "\n")
	var destination io.Writer = os.Stderr
	if sessionContext != nil {
		if err := ensureClientSink(); err != nil {
			return
		}
		destination = sessionSink.Stderr()
	}
	fmt.Fprintf(destination, "gate: %s\n", msg)
}

// These are invocation-scoped, like sessionSalt; run is not called concurrently.
var sessionContext context.Context
var sessionSink *gate.ClientSink
var sessionDestination string
var sessionDeliveryError string

func ensureClientSink() error {
	if sessionSink != nil {
		return nil
	}
	sink, err := gate.NewClientSink(sessionContext, os.Stdout, os.Stderr)
	if err != nil {
		sessionDeliveryError = err.Error()
		return err
	}
	sessionSink = sink
	return nil
}

// finishTransport ends delivery to the client and merges its outcome. After it,
// gate lines no longer reach the client (logf drops them), so every line on a
// read path — a deny, the network hint — is written before it.
func finishTransport(process gate.TransportMetadata) gate.TransportMetadata {
	if sessionSink != nil {
		delivery := sessionSink.Finish()
		process.Abandoned, process.DroppedBytes = delivery.Abandoned, delivery.DroppedBytes
		if delivery.DeliveryError != "" && process.DeliveryError != delivery.DeliveryError {
			if process.DeliveryError != "" {
				process.DeliveryError += ";"
			}
			process.DeliveryError += delivery.DeliveryError
		}
		process.OutputDestination = delivery.OutputDestination
	} else if process.OutputDestination == "" {
		process.OutputDestination = sessionDestination
	}
	if sessionDeliveryError != "" && process.DeliveryError != sessionDeliveryError {
		if process.DeliveryError != "" {
			process.DeliveryError += ";"
		}
		process.DeliveryError += sessionDeliveryError
	}
	return process
}
