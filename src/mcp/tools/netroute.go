package tools

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

func (r *Runner) runNetwork(ctx context.Context, in RunInput, entry registry.Entry, outputCap int) (out RunOutput, err error) {
	defer func() {
		if in.Reveal {
			annotateRevealRead(&out, in.Command, entry)
		} else {
			annotateSingleRead(&out, in.Command, entry)
		}
		if out.Denial != nil && strings.HasPrefix(out.Denial.VerdictClass, "network_") {
			r.invalidateCap(in.Alias)
		}
	}()
	reason, err := approvalplan.ValidateRationale(in.Reason)
	if err != nil {
		return networkRefusal(VerdictNetworkNeedsReason)
	}
	in.Reason = reason
	if classify.Classify(in.Command) != classify.KindRead || networkDaemonRead(in.Command) {
		return networkRefusal(VerdictNetworkGrantReadOnly)
	}
	if in.Reveal && entry.ReadOnly {
		return RunOutput{Kind: "write", Denial: newDenial(VerdictReadOnlyServer)}, readOnlyWriteErr(in.Alias, "")
	}
	if err := r.checkKeyReady(); err != nil {
		return RunOutput{Kind: "read", Denial: newDenial(VerdictNoSignerConfigured)}, err
	}
	capability := r.fetchCap(ctx, in.Alias, entry)
	if !in.Reveal && capability != nil && capability.Enforcement == "kernel" && capability.Pinned && capability.Net {
		return r.execNetwork(ctx, entry, sigwire.EnvelopeConfinedNet+in.Command, outputCap, RunOutput{Kind: "read"})
	}
	if entry.ReadOnly {
		return networkRefusal(VerdictNetworkNotPermitted)
	}
	if capability == nil || !capability.NetGrants {
		return networkRefusal(VerdictNetworkUnsupportedGate)
	}
	if capability.Enforcement != "kernel" {
		return networkRefusal(VerdictNetworkRequiresConfinement)
	}
	if r.Sign == nil {
		return networkRefusal(VerdictNetworkUnsupportedSigner)
	}
	ttl := r.WriteTTLSec
	if ttl <= 0 {
		ttl = DefaultWriteTTLSec
	}
	requestID, err := newRequestID()
	if err != nil {
		return RunOutput{}, fmt.Errorf("tools: request id: %w", err)
	}
	result, err := r.Sign.Sign(ctx, requestID, []signpkg.CmdReq{{Server: in.Alias, Host: entry.Fingerprint, Cmd: in.Command, TTLSec: ttl, Reveal: in.Reveal, Net: true, Reason: in.Reason}})
	if err != nil {
		if strings.Contains(err.Error(), sigwire.SignerNetUnsupported) || strings.Contains(err.Error(), sigwire.OldStrictDecodeNet) {
			out, _ := networkRefusal(VerdictNetworkUnsupportedSigner)
			return out, fmt.Errorf("tools: %s: %w", out.Denial.Summary, err)
		}
		return RunOutput{Kind: "write", Denial: r.denialForSignErr(err)}, r.remediateSignErr(err)
	}
	if len(result.Signed) != 1 {
		return RunOutput{}, fmt.Errorf("tools: expected 1 signature; got %d", len(result.Signed))
	}
	return r.execNetwork(ctx, entry, result.Signed[0].Sig+" "+in.Command, outputCap,
		RunOutput{Kind: "write", Approved: true, Revealed: in.Reveal, AuthMode: result.AuthMode})
}

func networkRefusal(class string) (RunOutput, error) {
	denial := newDenial(class)
	return RunOutput{Kind: "read", Denial: denial}, errors.New("tools: " + denial.Summary)
}

func (r *Runner) execNetwork(ctx context.Context, entry registry.Entry, command string, outputCap int, out RunOutput) (RunOutput, error) {
	stdout, stderr, exit, err := r.SSH.Run(ctx, entry.Host, entry.User, entry.Port, command)
	if err != nil && out.Approved {
		// The signed envelope must not reach the error, the Denial or any log
		// (review-1 #1): x/crypto puts the whole command in an exec-request
		// rejection, so only a command-free class goes on.
		err = commandFreeSSHError(err, command)
	}
	out.Stdout, _ = capOutput(string(stdout), outputCap)
	out.Stderr, _ = capOutput(string(stderr), outputCap)
	out.ExitCode = exit
	if err != nil {
		out.ExitCode = -1
		out.Error = err.Error()
	}
	// Inspect the complete diagnostic before applying the output cap.
	out.Denial = cmp.Or(networkGateDenial(exit, string(stderr)), unsignedLeaseDenial(err, stderr))
	if out.Denial != nil {
		out.Denial.Diagnostic = cmp.Or(gateLines(string(stderr)), out.Denial.Diagnostic)
		if err != nil {
			return out, fmt.Errorf("tools: %s: %w", out.Denial.Summary, err)
		}
		return out, errors.New("tools: " + out.Denial.Summary)
	}
	if err != nil {
		return out, fmt.Errorf("ssh exec: %w", err)
	}
	if out.Approved {
		if note := jobplan.SignatureReuseNote(exit, string(stderr)); note != "" {
			out.Denial = reusedSignatureDenial(note)
			return out, errors.New("tools: " + note)
		}
		if exit != 65 || jobplan.SignatureRefused(exit, string(stdout), string(stderr)) {
			out.Denial = denialForGateExit(exit)
		}
		if out.Denial != nil {
			if exit == 65 && strings.Contains(string(stderr), "signature not yet valid") {
				out.Denial.HowTo = append(out.Denial.HowTo, "A human checks clock skew between signer and host; signatures allow at most 30 seconds ahead.")
			}
			return out, fmt.Errorf("tools: %s", gateDenyNote(exit))
		}
	}
	return out, nil
}

// commandFreeSSHError reduces a raw SSH.Run error to E28's command-free shape
// (the PhasedError RunPhased returns): a class, the phase and a fixed detail.
// wire is what was sent; nothing of err's own text survives. An error it does
// not recognise is indeterminate: the command may have run.
func commandFreeSSHError(err error, wire string) error {
	msg := err.Error()
	phased := func(class, phase, detail string) error {
		return &sshpkg.PhasedError{Class: class, Phase: phase, Detail: detail}
	}
	switch {
	case strings.HasPrefix(msg, "ssh: dial "):
		return phased("failed_not_started", "dial", "dial failed")
	case errors.Is(err, sshpkg.ErrHostKeyChanged):
		return phased("failed_not_started", "handshake", sshpkg.HostKeyChangedDetail(err))
	case strings.HasPrefix(msg, "ssh: handshake: "):
		return phased("failed_not_started", "handshake", "handshake failed")
	case strings.HasPrefix(msg, "ssh: new session: "):
		return phased("failed_not_started", "new_session", "new session failed")
	case strings.HasPrefix(msg, "ssh: load key: "), strings.HasSuffix(msg, " is empty"):
		return phased("failed_not_started", "pre_dial", "invalid configuration")
	case strings.Contains(msg, "ssh: command "+wire+" failed"):
		// x/crypto exposes exec rejection only as this exact string.
		return phased("failed_not_started", "start", "exec request rejected")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return phased("indeterminate", "wait", "context canceled")
	}
	return phased("indeterminate", "wait", "transport error after start")
}

// gateLines preserves recognized refusal text even after unterminated command stderr.
func gateLines(stderr string) string {
	var lines []string
	for _, line := range strings.Split(stderr, "\n") {
		if start := strings.Index(line, "gate: "); start >= 0 {
			lines = append(lines, line[start:])
		}
	}
	return strings.Join(lines, "\n")
}

func networkGateDenial(exit int, stderr string) *Denial {
	if exit == 77 {
		switch {
		case strings.Contains(stderr, "gate: "+sigwire.GateDenyNetNotPermitted):
			return newDenial(VerdictNetworkNotPermitted)
		case strings.Contains(stderr, "gate: "+sigwire.GateDenyNetReadsOnly), strings.Contains(stderr, "gate: "+sigwire.GateDenyNetDaemonRead), strings.Contains(stderr, "gate: "+sigwire.GateDenyEnvelopeNotRead):
			return newDenial(VerdictNetworkGrantReadOnly)
		case strings.Contains(stderr, gateReadJailMarker):
			return newDenial(VerdictNetworkRequiresConfinement)
		case strings.Contains(stderr, "gate: "+sigwire.GateDenyBadEnvelope), strings.Contains(stderr, "write commands require a SSHGATE_SIG prefix"), strings.Contains(stderr, "no signing key configured"):
			return newDenial(VerdictNetworkUnsupportedGate)
		}
	}
	if exit == 65 && (strings.Contains(stderr, sigwire.OldStrictDecodeNet) || strings.Contains(stderr, sigwire.GateNetUnsupported)) {
		return newDenial(VerdictNetworkUnsupportedGate)
	}
	return nil
}

// Deliberately over-refuses: cat docker.log passes, ls /usr/bin/docker does not;
// the gate enforces the real rule.
func networkDaemonRead(command string) bool {
	command = strings.NewReplacer("'", "", "\"", "", "\\", "").Replace(command)
	tokens := strings.FieldsFunc(command, func(c rune) bool {
		return !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("._/+-", c))
	})
	for _, token := range tokens {
		if base := path.Base(token); base == "docker" || base == "systemctl" {
			return true
		}
	}
	return false
}
