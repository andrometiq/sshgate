package tools

import (
	"cmp"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// Denial is the structured, agent-parseable "why the command did not run and
// what to do about it". It carries the verdict CLASS, remedy and gate diagnostic —
// never classifier internals or parse reasoning (that is #22 territory). Nil on
// success (or on a non-verdict infra error); non-nil = a verdict/refusal the
// agent must act on. Purely additive and migration-neutral: it is built from
// string inputs (alias, exit code, error sentinel, tier bool), so the #22
// string→argv classifier migration leaves this object and its call sites
// untouched.
type Denial struct {
	Diagnostic     string   `json:"diagnostic,omitempty"` // gate refusal text, independent of command output caps, or why the signer gave no read lease
	VerdictClass   string   `json:"verdict_class"`        // stable enum, verdict_class* consts
	Summary        string   `json:"summary"`              // one-line, CLASS-level "what happened" (never per-segment reasoning)
	RequiredAction string   `json:"required_action"`      // stable enum, action* consts
	Retryable      bool     `json:"retryable"`            // explicit; true only for approval_timeout / bad_signature
	HowTo          []string `json:"how_to"`               // ordered concrete steps referencing only real surfaces
}

// verdict_class values (closed, stable enum). Each maps 1:1 from a refusal
// branch in run.go / run_batch.go.
const (
	VerdictNetworkNeedsReason         = "network_needs_reason"
	VerdictNetworkNotPermitted        = "network_not_permitted"
	VerdictNetworkUnsupportedSigner   = "network_unsupported_signer"
	VerdictNetworkUnsupportedGate     = "network_unsupported_gate"
	VerdictNetworkGrantReadOnly       = "network_grant_read_only"
	VerdictNetworkRequiresConfinement = "network_requires_confinement"

	VerdictReadOnlyServer      = "read_only_server"
	VerdictNoSignerConfigured  = "no_signer_configured"
	VerdictApprovalDenied      = "approval_denied"
	VerdictApprovalTimeout     = "approval_timeout"
	VerdictSignerUnreachable   = "signer_unreachable"
	VerdictSignerPermission    = "signer_permission"
	VerdictUnknown             = "verdict_unknown"
	VerdictBadSignature        = "bad_signature"
	VerdictMissingSignature    = "missing_signature"
	VerdictRevealNeedsReason   = "reveal_needs_reason"
	VerdictReadJailUnavailable = "read_jail_unavailable"

	// The v2 approval path's classes (spec E11, A13b).
	VerdictReasonRequired         = "reason_required"
	VerdictRequestTooLarge        = "request_too_large"
	VerdictRequestUnrenderable    = "request_unrenderable"
	VerdictExpiredUnexecuted      = "expired_unexecuted"
	VerdictApprovalCanceled       = "approval_canceled"
	VerdictStaleTarget            = "stale_target"
	VerdictExecutionIndeterminate = "execution_indeterminate"
	VerdictSignerIncompatible     = "signer_incompatible"
	VerdictApprovalPending        = "approval_pending"

	// C3 async executor refusal (spec E11, E75): covers absent/untrusted
	// executor and executor_full.
	VerdictExecutorUnavailable = "executor_unavailable"

	// v0.4's single-use signatures (GNK-6).
	VerdictGateUpdateRequired   = "gate_update_required"
	VerdictSignatureAlreadyUsed = "signature_already_used"

	// v0.4's signing key and account checks.
	VerdictSignerKeyNotAccepted = jobplan.ClassKeyNotAccepted
	VerdictAccountMismatch      = jobplan.ClassAccountMismatch

	// v0.4's list of servers that a signer keeps.
	VerdictServerNotEnrolled  = approvalplan.RefusalNotEnrolled
	VerdictServerNameMismatch = approvalplan.RefusalNameMismatch

	// v0.4's AI check of a standing grant with instructions.
	VerdictNoAICheck     = approvalplan.RefusalNoAICheck
	VerdictRequestSecret = approvalplan.RefusalRequestSecret

	// v0.4's read lease.
	VerdictReadLeaseUnavailable = jobplan.ClassReadLease
)

// required_action values (closed enum). A Denial carries exactly one.
const (
	ActionRephraseAsRead  = "rephrase_as_read"
	ActionEscalateToHuman = "escalate_to_human"
	ActionStopDoNotRetry  = "stop_do_not_retry"
	ActionRetry           = "retry"
	ActionProvideReason   = "provide_reason"
)

// newDenial returns the fully-populated Denial for a verdict class. The Summary
// and HowTo are CLASS-level static text — they name real tools/surfaces
// (sshgate.status, /sshgate:setup, run/run_batch resubmit) and never echo the
// classifier's per-segment reasoning, so the object stays #22-migration-stable.
// An unrecognised class returns nil (callers treat that as "no structured
// denial", falling back to the prose error only).
func newDenial(class string) *Denial {
	switch class {
	case VerdictNetworkNeedsReason:
		return &Denial{VerdictClass: class, Summary: "Network access requires a non-empty reason.", RequiredAction: ActionProvideReason, Retryable: false, HowTo: []string{"Use run with network=true and a reason explaining the required access."}}
	case VerdictNetworkNotPermitted:
		return &Denial{VerdictClass: class, Summary: "Host policy does not permit this network read.", RequiredAction: ActionEscalateToHuman, Retryable: false, HowTo: []string{"A human can use gate doctor --pin --net=allow on the host, or provision Tier-2 for the signed network route."}}
	case VerdictNetworkUnsupportedSigner:
		return &Denial{VerdictClass: class, Summary: "The signer does not support signed network reads.", RequiredAction: ActionEscalateToHuman, Retryable: false, HowTo: []string{"Upgrade the local Telegram signer; the hosted signer does not support network grants."}}
	case VerdictNetworkUnsupportedGate:
		return &Denial{VerdictClass: class, Summary: "The gate does not support this network read.", RequiredAction: ActionEscalateToHuman, Retryable: false, HowTo: []string{"A human must upgrade the gate before requesting network access."}}
	case VerdictNetworkGrantReadOnly:
		return &Denial{VerdictClass: class, Summary: "Network grants cover only reads and exclude daemon-read verbs.", RequiredAction: ActionRephraseAsRead, Retryable: false, HowTo: []string{"Use a plain read without systemctl or docker; network cannot authorise a write."}}
	case VerdictNetworkRequiresConfinement:
		return &Denial{VerdictClass: class, Summary: "This network read requires a working kernel read jail.", RequiredAction: ActionEscalateToHuman, Retryable: false, HowTo: []string{"A human runs ~/.sshgate-gate/gate doctor on the host and restores confinement before another request."}}

	case VerdictReadOnlyServer:
		return &Denial{
			VerdictClass:   VerdictReadOnlyServer,
			Summary:        "This is a write to a read-only (Tier-1) server; writes are refused at the gate before any approval.",
			RequiredAction: ActionRephraseAsRead,
			Retryable:      false,
			HowTo: []string{
				"If you meant this as a READ, simplify it (drop any redirect, compound, or uncommon tool) and resubmit run/run_batch.",
				"If it is genuinely a write, a human must re-provision the server as signed-write (Tier-2) — there is no agent path.",
			},
		}
	case VerdictNoSignerConfigured:
		return &Denial{
			VerdictClass:   VerdictNoSignerConfigured,
			Summary:        "No Telegram signer is configured (Tier-1 / pre-setup), so this write cannot be approved.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"A human runs /sshgate:setup to install a signer.",
				"Check sshgate.status to confirm the signer is configured, then retry.",
			},
		}
	case VerdictApprovalDenied:
		return &Denial{
			VerdictClass:   VerdictApprovalDenied,
			Summary:        "The write was not approved — a human may have denied it.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Do NOT resubmit this write.",
				"Ask the human why it was denied and propose an alternative.",
			},
		}
	case VerdictApprovalTimeout:
		return &Denial{
			VerdictClass:   VerdictApprovalTimeout,
			Summary:        "The approval request timed out before a human responded.",
			RequiredAction: ActionRetry,
			Retryable:      true,
			HowTo: []string{
				"Resubmit the same run/run_batch call ONCE so a fresh approval prompt is sent.",
				"If it times out again, confirm with the human before retrying further.",
			},
		}
	case VerdictSignerUnreachable:
		// Covers a local daemon that is down, a hosted signer, a corrupt record
		// and a v2 Submit phase that ended with nothing submitted (E26).
		return &Denial{
			VerdictClass:   VerdictSignerUnreachable,
			Summary:        "The signer could not be reached or could not serve this request; nothing ran.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"A human checks the signer (`sshgate.status`, then its service or hosted server logs); retry once it is serving.",
			},
		}
	case VerdictSignerPermission:
		return &Denial{
			VerdictClass:   VerdictSignerPermission,
			Summary:        "The signer socket exists but this session lacks permission to reach it (not yet in the sshgatesigner group).",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Log out and back in, then relaunch Claude Code so the session picks up sshgatesigner group membership.",
				"Run /mcp to confirm the sshgate server is live, then retry.",
			},
		}
	case VerdictUnknown:
		return &Denial{
			VerdictClass:   VerdictUnknown,
			Summary:        "The signer's answer did not arrive: the request may be pending, approved or denied; nothing ran from this call.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Do NOT auto-retry: a resubmitted request can put a second card in front of the human, who may have denied the first.",
				"Check sshgate.status and the Telegram approval thread for this request before resubmitting.",
			},
		}
	case VerdictBadSignature:
		return &Denial{
			VerdictClass:   VerdictBadSignature,
			Summary:        "The gate rejected the signature as expired or invalid — usually clock skew or a stale approval.",
			RequiredAction: ActionRetry,
			Retryable:      true,
			HowTo: []string{
				"Resubmit the run/run_batch call ONCE to obtain a fresh signature.",
				"If it fails again, check the host clock and sshgate.status.",
				jobplan.RepeatedRefusalAdvice,
				"If the gate's stderr says `unknown field \"v\"`, the gate is older than v0.4: ask the user to approve `sshgate.update_gate(alias, reason)` first.",
			},
		}
	case VerdictMissingSignature:
		return &Denial{
			VerdictClass:   VerdictMissingSignature,
			Summary:        "The gate refused the write: the server has no signer pubkey (read-only / Tier-1) or the signature was stripped.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Check sshgate.status to see whether the server is Tier-1 or has a signer.",
				"Re-tiering a read-only server to signed-write is a manual human step (there is no in-place flip); do NOT auto-retry.",
			},
		}
	case VerdictRevealNeedsReason:
		return &Denial{
			VerdictClass:   VerdictRevealNeedsReason,
			Summary:        "A SECRET-REVEAL requires a non-empty reason for the human approver.",
			RequiredAction: ActionProvideReason,
			Retryable:      false,
			HowTo: []string{
				"Resubmit run with reveal=true and a non-empty reason explaining why the raw secret must be exposed.",
			},
		}
	case VerdictReadJailUnavailable:
		// True on every route: on a signed step the gate's line is not evidence
		// that nothing ran (E10, C-64).
		return &Denial{
			VerdictClass:   VerdictReadJailUnavailable,
			Summary:        "The gate reported that it could not confirm or set up the host's kernel read jail. An unsigned read refused this way normally did not run; if the gate's line says the read may have started, it may have run and its result is not trusted. On an approved (signed) command the line cannot prove the command did not run, so it is counted as possibly run (see executed_ordinals).",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Ask a human to run `~/.sshgate-gate/gate doctor` on the host; it reports the jail state and the pin, and why reads are refused.",
				"Do NOT auto-retry: the gate refuses every read the same way until the host is fixed.",
			},
		}

	// The v2 approval path (E11). Each Summary and HowTo is class-level and
	// true of every case the class covers; the per-instance sentence (request
	// ID, ordinals) is the tool's error text (E26).
	case VerdictReasonRequired:
		return &Denial{
			VerdictClass:   VerdictReasonRequired,
			Summary:        "This request needs a non-empty reason: every write, reveal, grant, server revoke, gate update and transfer shows the human approver why it is needed.",
			RequiredAction: ActionProvideReason,
			Retryable:      false,
			HowTo:          []string{"Resubmit the same call with a reason that explains why it is needed."},
		}
	case VerdictRequestTooLarge:
		return &Denial{
			VerdictClass:   VerdictRequestTooLarge,
			Summary:        "The request is larger than one approval may carry (too many commands, or a command or the whole request over its byte limit); nothing was submitted and nothing ran.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo:          []string{"Split the work into smaller requests and submit them one at a time."},
		}
	case VerdictRequestUnrenderable:
		return &Denial{
			VerdictClass:   VerdictRequestUnrenderable,
			Summary:        "The display hides secrets, and in this command it would hide something that the approver must see, or that can't be shown safely. The signer refused it before any prompt; nothing ran.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Ask the user to put the secret into a file on the server, and load it in the command: read -r APP_TOKEN </path/file; export APP_TOKEN; ... Use a transfer for key material. Then submit the new command.",
				"If there is no secret in it, try a blank in place of the = (--secret name), or ask the user to run the command.",
				`Only a command of one program may hold a secret: API_TOKEN=value ./program (its other words without blanks or signs like ( | ;, so not sh -c '...'), --password=value (no / in it, and not --token= or --api-key=), docker --env API_TOKEN=value, curl -H "X-Api-Token: value", https://user:value@host, or cat >.env <<EOF with only NAME=value lines and nothing behind it. The name must say token, password or api_key, not only secret or key. "cd dir &&" may stand in front, and a pipe into cat, grep, gzip, head, jq, tail, tee, wc or zstd behind. No $ or \ in it. The value must look random: 10 or more letters and digits (both), also _-/+=, but no . : or %.`,
				"In the path of a transfer, no name like token= or password= may stand before a slash.",
			},
		}
	case VerdictExpiredUnexecuted:
		// Covers a K16 refusal after earlier steps ran and an approved Claim
		// that answered expired with nothing run (E10, E26).
		return &Denial{
			VerdictClass:   VerdictExpiredUnexecuted,
			Summary:        "A signature window closed before a signed step could run, so that step and every later step did not run; executed_ordinals lists the steps that did run.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Do NOT resubmit automatically: check with the user what ran (executed_ordinals) and why the window closed (the signer, the host clock).",
				"A fresh request needs a new approval.",
			},
		}
	case VerdictApprovalCanceled:
		return &Denial{
			VerdictClass:   VerdictApprovalCanceled,
			Summary:        "A person canceled or revoked this approval request, or changed the signer's server list, before it ran; nothing ran.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Do NOT resubmit this request.",
				"Ask the user why it ended and what to do next.",
			},
		}
	case VerdictStaleTarget:
		return &Denial{
			VerdictClass:   VerdictStaleTarget,
			Summary:        "The server's registry entry changed, or could not be read, after the request was built, so the step it reached did not run and neither did any later step; executed_ordinals lists any earlier steps that did run.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Check sshgate.list_servers: if the server was changed on purpose, submit a fresh request (it needs a new approval).",
				"If the change was not expected, or the registry cannot be read, ask a human to check servers.json before anything else runs.",
			},
		}
	case VerdictExecutionIndeterminate:
		// Covers a dispatch lost after it started and an exit 0 without a
		// confirmed receipt (E29, E29a, Q3-O2).
		return &Denial{
			VerdictClass:   VerdictExecutionIndeterminate,
			Summary:        "The command may have run, but its outcome could not be confirmed (the connection was lost after it started, or it ended without the expected confirmation).",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Do NOT re-run it.",
				"Ask a human to check the host to see whether the change was applied.",
			},
		}
	case VerdictSignerIncompatible:
		// Covers version skew (E69), the proxy's signer_incompatible frame and
		// signed legs that disagree with the request (Q3-O16).
		return &Denial{
			VerdictClass:   VerdictSignerIncompatible,
			Summary:        "The signer did not answer in a form this MCP can use (an older signer or signer-server without v2 approvals, or signed legs that disagree with the request); the request stopped before anything ran.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Do NOT retry: the same request gets the same answer.",
				"Ask a human to check the signer and the servers involved (sshgate.status); a signer or signer-server older than this MCP must be upgraded first.",
			},
		}
	case VerdictApprovalPending:
		// Covers a request still pending when the wait ended and an approved
		// one the signer did not release in time (E26).
		return &Denial{
			VerdictClass:   VerdictApprovalPending,
			Summary:        "The approval was not ready to run before this call's wait ended (still pending, or approved but not yet released by the signer); nothing ran, and this call will not run it later.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"Do NOT resubmit automatically: a resubmitted request puts a second card in front of the human.",
				"Ask the user what to do: deny the pending request, check the signer if it was already approved, or approve a fresh request while you wait.",
			},
		}
	case VerdictExecutorUnavailable:
		// Covers an absent, unreachable, unsupported-OS or untrusted
		// sshgate-executor socket (spec E11, C3).
		return &Denial{
			VerdictClass:   VerdictExecutorUnavailable,
			Summary:        "The local sshgate-executor service is unavailable or untrusted, so this async request was not submitted.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Run the operation synchronously (omit async) if you can wait for approval.",
				"On Linux, ask a human to check sshgate.status and install or start the sshgate-executor user service (scripts/install-executor.sh).",
			},
		}
	case VerdictGateUpdateRequired:
		return &Denial{
			VerdictClass:   VerdictGateUpdateRequired,
			Summary:        "The server's gate is too old for this signed request; nothing was submitted for approval and nothing ran.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"This server's gate is older than v0.4 and cannot run this signed request. Ask the user to approve `sshgate.update_gate(alias, reason)`, then retry.",
			},
		}
	case VerdictSignatureAlreadyUsed:
		// Covers a replay and every ledger floor: a floor refusal can hide an
		// earlier admission just as a replay does (plan §9 R16).
		return &Denial{
			VerdictClass:   VerdictSignatureAlreadyUsed,
			Summary:        "The gate refused the signature as already used, or as older than a reset of its record of used signatures; what it signed may already have run.",
			RequiredAction: ActionStopDoNotRetry,
			Retryable:      false,
			HowTo: []string{
				"The gate refused a signature it had already seen; the command may already have run. Check the host state with a read and ask the user before submitting again.",
			},
		}
	// Neither says that nothing ran: the gate's line on a signed step is no
	// evidence for that.
	case VerdictSignerKeyNotAccepted:
		return &Denial{
			VerdictClass:   VerdictSignerKeyNotAccepted,
			Summary:        "The gate says it does not accept the signer's current key.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo:          []string{`Do NOT retry: ask the user to run "sshgate keyset init".`},
		}
	case VerdictAccountMismatch:
		return &Denial{
			VerdictClass:   VerdictAccountMismatch,
			Summary:        "The server calls this account by another name than SSHGate has registered, so its gate does not accept signed commands for it.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				`Do NOT retry: ask the user to remove the server from servers.json and run "sshgate add" again with the server's own name for the account ("id -un" shows it). The gate on the server stays as it is.`,
			},
		}
	case VerdictServerNotEnrolled:
		return &Denial{
			VerdictClass:   VerdictServerNotEnrolled,
			Summary:        "The signer only signs for servers on its own list, and a server in this request is not on it. Nothing was signed.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Ask the user to run `sshgate servers enroll <alias>` in their own terminal and to compare the host keys on the card with the server's console. Do not run it yourself, also not from a shell.",
				"Do not try another alias or another way to this server. Plain reads still work, unless the server wants a read lease.",
				"When the user says that it is done, send the request again.",
			},
		}
	case VerdictServerNameMismatch:
		return &Denial{
			VerdictClass:   VerdictServerNameMismatch,
			Summary:        "On the signer's list this name belongs to another server or account. Nothing was signed.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Stop and tell the user: servers.json may be out of date, the server may be reinstalled, or this may be an attack.",
				"Ask them to compare servers.json with /servers in Telegram, or with the servers page. Only they can put it right.",
				"Do not rename, add or enroll anything, and do not try other names.",
			},
		}
	case VerdictNoAICheck:
		return &Denial{
			VerdictClass:   VerdictNoAICheck,
			Summary:        "The signer has no AI provider, so it can't check the standing instructions of this grant. No grant is live from this request.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Ask the user how to go on. Only they can set up an AI provider at the signer.",
				"Do NOT send another grant request before they answer. Until then `run` and `run_batch` ask them for each write.",
			},
		}
	case VerdictRequestSecret:
		return &Denial{
			VerdictClass:   VerdictRequestSecret,
			Summary:        "The signer refused this request, because a part of its text looks like a secret. Nothing was signed.",
			RequiredAction: ActionEscalateToHuman,
			Retryable:      false,
			HowTo: []string{
				"Ask the user to put the secret into a file on the server, and let the command use that file.",
				"Then send the request with no secret in its reason, commands or instructions.",
				"If there is no secret in it, a value like the one in `--key=backups-blue` was taken for one: write that part another way. Do NOT leave out a grant's instructions to get past this.",
			},
		}
	case VerdictReadLeaseUnavailable:
		return &Denial{VerdictClass: class, Summary: "The read did not run: this server wants a lease from the signer for each read, and this read had none that counts.", RequiredAction: ActionEscalateToHuman, HowTo: []string{
			"If the server's gate refused it (the diagnostic then starts with `gate:`), run the read once more: it gets a new lease.", gatessh.ReadLeaseAdvice}}
	default:
		return nil
	}
}

// unsignedLeaseDenial is readLeaseDenial for the error of an unsigned read.
func unsignedLeaseDenial(err error, stderr []byte) *Denial {
	return readLeaseDenial(jobplan.StepOutcome(jobplan.UnsignedRead, false, jobplan.PhasedResult{Err: err}), stderr)
}

// readLeaseDenial is the Denial of a read that did not run for want of a lease,
// or nil for any other outcome.
func readLeaseDenial(o jobplan.Outcome, stderr []byte) *Denial {
	d := newDenial(VerdictReadLeaseUnavailable)
	if o.VerdictClass != d.VerdictClass {
		return nil
	}
	d.Diagnostic = cmp.Or(gateLines(string(stderr)), o.Annotation)
	return d
}

// refusalDenial is the Denial of a signer's refusal about its server list, or
// nil if message is no such refusal. Nobody but a person's own command gets a
// refusal of an enrollment, so that one has no class.
func refusalDenial(message string) *Denial {
	name, ok := approvalplan.ParseRefusal(message)
	if !ok {
		return nil
	}
	switch name {
	case approvalplan.RefusalNotEnrolled, approvalplan.RefusalNameMismatch:
		return newDenial(name)
	case approvalplan.RefusalNoAICheck, approvalplan.RefusalRequestSecret:
		return newDenial(name)
	case approvalplan.RefusalListChanged:
		return newDenial(VerdictApprovalCanceled)
	case approvalplan.RefusalListUnusable:
		return newDenial(VerdictSignerUnreachable)
	case approvalplan.RefusalClientTooOld:
		return newDenial(VerdictSignerIncompatible)
	}
	return nil
}

// What the agent is told about the AI check of a standing grant with
// instructions. All of it is fixed text with the check's state: the AI's own
// words would teach a misled agent how to word a request better.
const (
	aiCheckWaiting   = "The AI check of your standing grant did not clear this request (%s). Nothing ran. A person has been asked and decides now. Don't resend, reword or split it."
	aiCheckStopped   = "The AI check had stopped this; a person approved it."
	aiCheckNoVerdict = "The AI check had not cleared this; a person approved it."
	aiCheckUndecided = "The AI check did not clear this, and nobody decided in time. Nothing ran, and this call won't run it. " + askUserFirst
	askUserFirst     = "Ask the user before you ask again."
)

// uncleared reports whether an AI check sent the request to a person.
func uncleared(s approvalplan.Summary) bool {
	c := s.GrantCheck
	return c.Stop() || c == approvalplan.GrantCheckUnavailable || c == approvalplan.GrantCheckEnded
}

// aiCheckState is the state of a check that is open or did not clear the
// request, "" for any other request: after a clear one the grant approved it,
// which auth_mode says.
func aiCheckState(s approvalplan.Summary) string {
	if s.GrantCheck == approvalplan.GrantCheckOpen || uncleared(s) {
		return string(s.GrantCheck)
	}
	return ""
}

// aiCheckApproved is the note of a call whose request a person approved after
// the check, or "". It says nothing about what ran.
func aiCheckApproved(s approvalplan.Summary) string {
	switch {
	case s.ApprovalStatus != approvalplan.ApprovalApproved || !uncleared(s):
		return ""
	case s.GrantCheck.Stop():
		return aiCheckStopped
	}
	return aiCheckNoVerdict
}

// askFirstDenial is an approval that timed out, without the advice to resubmit:
// after an AI check, asking again by itself is what the agent must not do.
func askFirstDenial(summary string) *Denial {
	d := newDenial(VerdictApprovalTimeout)
	d.Summary, d.RequiredAction, d.Retryable, d.HowTo = summary, ActionStopDoNotRetry, false, []string{askUserFirst}
	return d
}

// refusalSentence is the part of a refusal that a person reads, without the
// name before it.
func refusalSentence(message string) string {
	if name, ok := approvalplan.ParseRefusal(message); ok {
		return strings.TrimPrefix(message, name+": ")
	}
	return message
}

// refusedError shows text in place of its cause, and keeps the cause for
// callers that ask what it was.
type refusedError struct {
	text  string
	cause error
}

func (e *refusedError) Error() string { return e.text }
func (e *refusedError) Unwrap() error { return e.cause }

// v2RefusalDenial is the Denial of a step whose v2 signature the gate refused
// for its key or its account, or nil for any other outcome.
func v2RefusalDenial(o jobplan.Outcome) *Denial {
	switch o.VerdictClass {
	case VerdictSignerKeyNotAccepted, VerdictAccountMismatch:
		return newDenial(o.VerdictClass)
	}
	return nil
}

// reusedSignatureDenial is the signature_already_used Denial for a refusal
// with jobplan's SignatureReuseNote note; a refusal by the boot floor also
// says when a resubmission can work.
func reusedSignatureDenial(note string) *Denial {
	d := newDenial(VerdictSignatureAlreadyUsed)
	if strings.Contains(note, jobplan.RebootWaitAdvice) {
		d.HowTo = append(d.HowTo, jobplan.RebootWaitAdvice)
	}
	return d
}

// newExecutorFullDenial returns the executor_unavailable Denial tailored for
// the executor's capacity refusal (spec E11, E75, C3).
func newExecutorFullDenial() *Denial {
	return &Denial{
		VerdictClass:   VerdictExecutorUnavailable,
		Summary:        "The local sshgate-executor service is full (capacity reached), so this async request was not admitted.",
		RequiredAction: ActionEscalateToHuman,
		Retryable:      false,
		HowTo: []string{
			"Collect finished results with await_approvals to free executor capacity, then retry.",
			"Or run the operation synchronously (omit async).",
		},
	}
}
