package tools

import (
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The class-level texts A13b adds or rewords (E11, E26, S:1984-1985, §5 Q4,
// P3-9; verdict_unknown in fix round 1, F6) are pinned once: each must stay true of every case its class covers,
// so any later rewording is a visible, named change.
func TestNewDenial_A13bTextsPinned(t *testing.T) {
	t.Parallel()
	pins := map[string]struct {
		summary string
		howTo   []string
	}{
		VerdictServerNotEnrolled: {
			"The signer only signs for servers on its own list, and a server in this request is not on it. Nothing was signed.",
			[]string{
				"Ask the user to run `sshgate servers enroll <alias>` in their own terminal and to compare the host keys on the card with the server's console. Do not run it yourself, also not from a shell.",
				"Do not try another alias or another way to this server. Plain reads still work, unless the server wants a read lease.",
				"When the user says that it is done, send the request again.",
			}},
		VerdictServerNameMismatch: {
			"On the signer's list this name belongs to another server or account. Nothing was signed.",
			[]string{
				"Stop and tell the user: servers.json may be out of date, the server may be reinstalled, or this may be an attack.",
				"Ask them to compare servers.json with /servers in Telegram, or with the servers page. Only they can put it right.",
				"Do not rename, add or enroll anything, and do not try other names.",
			}},
		VerdictReadLeaseUnavailable: {
			"The read did not run: this server wants a lease from the signer for each read, and this read had none that counts.",
			[]string{
				"If the server's gate refused it (the diagnostic then starts with `gate:`), run the read once more: it gets a new lease.",
				"Tell the user. Do not try to get around it, and do not turn the lease off.",
			}},
		VerdictSignerUnreachable: {
			"The signer could not be reached or could not serve this request; nothing ran.",
			[]string{"A human checks the signer (`sshgate.status`, then its service or hosted server logs); retry once it is serving."}},
		VerdictReadJailUnavailable: {
			"The gate reported that it could not confirm or set up the host's kernel read jail. An unsigned read refused this way normally did not run; if the gate's line says the read may have started, it may have run and its result is not trusted. On an approved (signed) command the line cannot prove the command did not run, so it is counted as possibly run (see executed_ordinals).",
			[]string{
				"Ask a human to run `~/.sshgate-gate/gate doctor` on the host; it reports the jail state and the pin, and why reads are refused.",
				"Do NOT auto-retry: the gate refuses every read the same way until the host is fixed.",
			}},
		VerdictReasonRequired: {
			"This request needs a non-empty reason: every write, reveal, grant, server revoke, gate update and transfer shows the human approver why it is needed.",
			[]string{"Resubmit the same call with a reason that explains why it is needed."}},
		VerdictRequestTooLarge: {
			"The request is larger than one approval may carry (too many commands, or a command or the whole request over its byte limit); nothing was submitted and nothing ran.",
			[]string{"Split the work into smaller requests and submit them one at a time."}},
		VerdictRequestUnrenderable: {
			"The display hides secrets, and in this command it would hide something that the approver must see, or that can't be shown safely. The signer refused it before any prompt; nothing ran.",
			[]string{
				"Ask the user to put the secret into a file on the server, and load it in the command: read -r APP_TOKEN </path/file; export APP_TOKEN; ... Use a transfer for key material. Then submit the new command.",
				"If there is no secret in it, try a blank in place of the = (--secret name), or ask the user to run the command.",
				`Only a command of one program may hold a secret: API_TOKEN=value ./program (its other words without blanks or signs like ( | ;, so not sh -c '...'), --password=value (no / in it, and not --token= or --api-key=), docker --env API_TOKEN=value, curl -H "X-Api-Token: value", https://user:value@host, or cat >.env <<EOF with only NAME=value lines and nothing behind it. The name must say token, password or api_key, not only secret or key. "cd dir &&" may stand in front, and a pipe into cat, grep, gzip, head, jq, tail, tee, wc or zstd behind. No $ or \ in it. The value must look random: 10 or more letters and digits (both), also _-/+=, but no . : or %.`,
				"In the path of a transfer, no name like token= or password= may stand before a slash.",
			}},
		VerdictExpiredUnexecuted: {
			"A signature window closed before a signed step could run, so that step and every later step did not run; executed_ordinals lists the steps that did run.",
			[]string{
				"Do NOT resubmit automatically: check with the user what ran (executed_ordinals) and why the window closed (the signer, the host clock).",
				"A fresh request needs a new approval.",
			}},
		VerdictApprovalCanceled: {
			"A person canceled or revoked this approval request, or changed the signer's server list, before it ran; nothing ran.",
			[]string{"Do NOT resubmit this request.", "Ask the user why it ended and what to do next."}},
		VerdictStaleTarget: {
			"The server's registry entry changed, or could not be read, after the request was built, so the step it reached did not run and neither did any later step; executed_ordinals lists any earlier steps that did run.",
			[]string{
				"Check sshgate.list_servers: if the server was changed on purpose, submit a fresh request (it needs a new approval).",
				"If the change was not expected, or the registry cannot be read, ask a human to check servers.json before anything else runs.",
			}},
		VerdictExecutionIndeterminate: {
			"The command may have run, but its outcome could not be confirmed (the connection was lost after it started, or it ended without the expected confirmation).",
			[]string{"Do NOT re-run it.", "Ask a human to check the host to see whether the change was applied."}},
		VerdictSignerIncompatible: {
			"The signer did not answer in a form this MCP can use (an older signer or signer-server without v2 approvals, or signed legs that disagree with the request); the request stopped before anything ran.",
			[]string{
				"Do NOT retry: the same request gets the same answer.",
				"Ask a human to check the signer and the servers involved (sshgate.status); a signer or signer-server older than this MCP must be upgraded first.",
			}},
		VerdictUnknown: {
			"The signer's answer did not arrive: the request may be pending, approved or denied; nothing ran from this call.",
			[]string{
				"Do NOT auto-retry: a resubmitted request can put a second card in front of the human, who may have denied the first.",
				"Check sshgate.status and the Telegram approval thread for this request before resubmitting.",
			}},
		VerdictApprovalPending: {
			"The approval was not ready to run before this call's wait ended (still pending, or approved but not yet released by the signer); nothing ran, and this call will not run it later.",
			[]string{
				"Do NOT resubmit automatically: a resubmitted request puts a second card in front of the human.",
				"Ask the user what to do: deny the pending request, check the signer if it was already approved, or approve a fresh request while you wait.",
			}},
		// v0.4 (GNK-6).
		VerdictGateUpdateRequired: {
			"The server's gate is too old for this signed request; nothing was submitted for approval and nothing ran.",
			[]string{"This server's gate is older than v0.4 and cannot run this signed request. Ask the user to approve `sshgate.update_gate(alias, reason)`, then retry."}},
		VerdictSignatureAlreadyUsed: {
			"The gate refused the signature as already used, or as older than a reset of its record of used signatures; what it signed may already have run.",
			[]string{"The gate refused a signature it had already seen; the command may already have run. Check the host state with a read and ask the user before submitting again."}},
		VerdictSignerKeyNotAccepted: {
			"The gate says it does not accept the signer's current key.",
			[]string{`Do NOT retry: ask the user to run "sshgate keyset init".`}},
		VerdictAccountMismatch: {
			"The server calls this account by another name than SSHGate has registered, so its gate does not accept signed commands for it.",
			[]string{`Do NOT retry: ask the user to remove the server from servers.json and run "sshgate add" again with the server's own name for the account ("id -un" shows it). The gate on the server stays as it is.`}},
	}
	for class, want := range pins {
		d := newDenial(class)
		if d == nil {
			t.Errorf("newDenial(%q) = nil", class)
			continue
		}
		if d.Summary != want.summary || !slices.Equal(d.HowTo, want.howTo) {
			t.Errorf("%s text drifted:\n summary %q\n how_to  %q", class, d.Summary, d.HowTo)
		}
	}
}

// A class that can follow executed steps never tells the agent that nothing
// ran (E10, E26, C-64); the may-have-run class says so and forbids a re-run
// (P3-9).
func TestNewDenial_ExecutedClassesNeverClaimNothingRan(t *testing.T) {
	t.Parallel()
	for _, class := range []string{VerdictExpiredUnexecuted, VerdictStaleTarget, VerdictExecutionIndeterminate, VerdictReadJailUnavailable} {
		if d := newDenial(class); d == nil || strings.Contains(d.Summary, "nothing ran") {
			t.Errorf("%s summary claims nothing ran: %+v", class, d)
		}
	}
	d := newDenial(VerdictExecutionIndeterminate)
	if !strings.Contains(d.Summary, "may have run") || !slices.Contains(d.HowTo, "Do NOT re-run it.") {
		t.Errorf("execution_indeterminate must say the command may have run and forbid a re-run: %+v", d)
	}
}

// A signed step's stderr is no evidence that it did not run, so no text about a
// refused key, account or signature says so.
func TestRefusalNeverSaysNothingRan(t *testing.T) {
	t.Parallel()
	var texts []string
	for _, class := range []string{VerdictSignerKeyNotAccepted, VerdictAccountMismatch, VerdictBadSignature} {
		d := newDenial(class)
		texts = append(append(texts, d.Summary), d.HowTo...)
	}
	texts = append(texts, gateDenyNote(65))
	for _, line := range []string{sigwire.GateDenyUnknownKid, sigwire.GateDenyAccount} {
		refused := jobplan.PhasedResult{ExitCode: 65, Stderr: []byte("gate: " + line + "\n")}
		for _, kind := range []jobplan.StepKind{jobplan.SignedWrite, jobplan.SignedReveal} {
			o := jobplan.StepOutcome(kind, false, refused)
			texts = append(texts, o.Annotation, o.Message)
		}
		send, _ := jobplan.TransferStepOutcome(refused, false, jobplan.PhasedResult{}, jobplan.Evidence{}, "")
		recv, _ := jobplan.TransferStepOutcome(jobplan.PhasedResult{}, true, refused, jobplan.Evidence{}, "")
		texts = append(texts, send.Annotation, send.Message, recv.Annotation, recv.Message)
	}
	for _, text := range texts {
		if text == "" {
			t.Error("a text is empty")
		}
		for _, claim := range []string{"nothing ran", "nothing was", "did not run", "not executed", "never ran"} {
			if strings.Contains(strings.ToLower(text), claim) {
				t.Errorf("%q says %q", text, claim)
			}
		}
	}
}
