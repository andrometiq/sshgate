package tools

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/gatever"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// UpdateGateInput is the JSON input to sshgate.update_gate. The agent supplies
// ONLY the alias and its reason — never the binary bytes, never a hash (R5).
// The MCP reads the operator's locally-staged gate binary, hashes it, and
// requests an approval that commits to that exact hash; the operator approves
// a distinct, scary Telegram banner bound to it.
type UpdateGateInput struct {
	Alias string `json:"alias" jsonschema:"alias of an already-registered server whose gate binary to update in place (must already be registered; read-only/Tier-1 servers are refused)"`
	// Reason is the request-level intent the approval needs (E12).
	Reason string `json:"reason,omitempty" jsonschema:"Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."`
}

// UpdateGateOutput is the structured result. NewHash, Size and Revision come
// from the gate's confirmed receipt (set only when the step succeeded);
// VerifiedAlive reports whether a post-update liveness re-probe saw the new
// gate answer (best-effort — the receipt already confirmed the update).
// NetworkTransitionHint carries conditional read-networking migration advice
// when the update may have crossed into deny-by-default jailed networking
// (v0.1.6+).
type UpdateGateOutput struct {
	Alias                 string `json:"alias"`
	NewHash               string `json:"new_hash"`
	Size                  int64  `json:"size"`
	Revision              string `json:"revision"`
	VerifiedAlive         bool   `json:"verified_alive"`
	NetworkTransitionHint string `json:"network_transition_hint,omitempty"`
	AdminExecution
}

// UpdateGate requests a SIGNED, in-place update of the gate binary on an
// already-registered server, as a one-step signed_admin job through the v2
// synchronous coordinator (spec A13b c5). The staged binary is read ONCE (R5 /
// Finding 5): its hash goes into the approved command bytes
// ("SSHGATE_UPDATE <sha256>", E33) and the same buffer is streamed after Claim,
// with StreamedLen = len(body). The step is succeeded only with a receipt that
// confirms the approved hash and the streamed size (E29a, rows U1a-U6). The
// capability cache is invalidated after any executed status; the liveness
// probe runs only after succeeded.
func (r *Runner) UpdateGate(ctx context.Context, in UpdateGateInput) (UpdateGateOutput, error) {
	if r.Servers == nil {
		return UpdateGateOutput{}, errors.New("tools: Servers is nil")
	}
	if r.SSH == nil {
		return UpdateGateOutput{}, errors.New("tools: SSH is nil")
	}
	if in.Alias == "" {
		return UpdateGateOutput{}, errors.New("tools: alias is empty")
	}

	entry, ok := r.Servers.Get(in.Alias)
	if !ok {
		return UpdateGateOutput{}, fmt.Errorf("tools: unknown server alias %q (check sshgate.list_servers)", in.Alias)
	}
	out := UpdateGateOutput{Alias: in.Alias, AdminExecution: noneExecuted()}

	// A read-only (Tier-1) box has no signer pubkey, so it denies every signed
	// command locally (exit 77). Short-circuit BEFORE any Telegram tap so a
	// guaranteed no-op never wastes a human approval — mirrors runWrite.
	if entry.ReadOnly {
		out.Denial = newDenial(VerdictReadOnlyServer)
		return out, readOnlyWriteErr(in.Alias, "")
	}
	// A write before /sshgate:setup cannot succeed (no key, no signer): surface
	// the same actionable guidance the read/write paths use.
	if err := r.checkKeyReady(); err != nil {
		out.Denial = newDenial(VerdictNoSignerConfigured)
		return out, err
	}
	if denial, err := reasonDenial(in.Reason); err != nil {
		out.Denial = denial
		return out, err
	}

	if r.StagedGatePath == "" {
		return out, errors.New(
			"tools: no staged gate binary configured — run `make install-local` first (it stages the gate binary the MCP hashes and pushes)")
	}
	// READ ONCE: hash THIS buffer and stream THIS buffer. Re-opening the path
	// would open a window in which a concurrent overwrite could send bytes the
	// operator never approved. Bound the read to regular files <= 64 MiB
	// (matching src/executor/draft_linux.go).
	body, err := readStagedGateFile(r.StagedGatePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return out, fmt.Errorf(
				"tools: staged gate binary %s does not exist — run `make install-local` first: %w", r.StagedGatePath, err)
		}
		return out, fmt.Errorf("tools: read staged gate binary %s: %w", r.StagedGatePath, err)
	}
	if len(body) == 0 {
		return out, fmt.Errorf(
			"tools: staged gate binary %s is empty — run `make install-local` first", r.StagedGatePath)
	}
	sum := sha256.Sum256(body)
	hexHash := hex.EncodeToString(sum[:])

	// The approval card shows the staged and running versions side by side
	// (downgrade visibility, Finding 4), each "unknown" when it cannot be read,
	// so a marker-stripped staged binary can never hide the running version.
	// The staged version is scanned from the SAME buffer (gatever.Scan, the
	// gate's own marker rule); the running one is probed via SSHGATE_VERSION.
	// If the host reports exit 75 ("gate: provisioning in progress or
	// incomplete"), refuse BEFORE any approval tap without retrying.
	runningRev, busy, busyDetail := probeRunningRevTyped(ctx, r.SSH, entry.Host, entry.User, entry.Port)
	if busy {
		return out, fmt.Errorf("tools: gate update refused for %q: %s (provisioning or rotation is in progress or incomplete on the host — do not retry automatically; wait for it to finish or inspect ~/.sshgate-provision.lock on the host)", in.Alias, busyDetail)
	}
	display := approvalplan.TrustedDisplay{StagedBasename: filepath.Base(r.StagedGatePath),
		StagedVersion:  cmp.Or(gatever.Scan(body), gatever.Unknown),
		RunningVersion: cmp.Or(runningRev, gatever.Unknown),
		Size:           int64(len(body))}

	ex, step, err := r.adminJob(ctx, in.Reason, body, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildUpdate(o, registry.Snapshot(in.Alias, entry), hexHash, display)
	})
	out.AdminExecution = ex
	if len(ex.ExecutedOrdinals) > 0 {
		r.invalidateCap(in.Alias) // the gate may have changed (E29a)
	}
	if err != nil {
		return out, err
	}
	if step.Receipt == nil { // jobplan sets it on every succeeded update
		return out, fmt.Errorf("tools: approval request %s: the update succeeded without its receipt; check the server", ex.RequestID)
	}
	out.NewHash, out.Size, out.Revision = step.Receipt.SHA256, step.Receipt.Size, step.Receipt.Rev
	if shouldEmitNetworkTransitionHint(display.RunningVersion, out.Revision) {
		out.NetworkTransitionHint = networkTransitionHintText
	}

	// Best-effort liveness re-probe: an empty command makes the gate print
	// SSHGATE_OK. The receipt already confirmed the update, so a failed probe
	// only reports VerifiedAlive=false.
	out.VerifiedAlive = probeAlive(ctx, r.SSH, entry.Host, entry.User, entry.Port)
	return out, nil
}

const networkTransitionHintText = "If the previous gate predated v0.1.6, unsigned jailed reads on a host not pinned net=allow no longer have network (unconfined classifier-only reads retain network). For a single read needing network, use sshgate.run with network:true and a reason; changing a host's jail pin is a human operator decision."

// shouldEmitNetworkTransitionHint reports whether a successful gate update may
// have moved the server across the v0.1.6 deny-by-default jailed networking
// boundary. Emits iff the new revision is dev or semver >= v0.1.6 AND the
// pre-update revision was neither dev nor semver >= v0.1.6 (covering "unknown",
// legacy pre-semver git SHAs, and releases < v0.1.6).
func shouldEmitNetworkTransitionHint(preRev, newRev string) bool {
	if !isDenyByDefaultOrNewerRev(newRev) {
		return false
	}
	return !isDenyByDefaultOrNewerRev(preRev)
}

func isDenyByDefaultOrNewerRev(rev string) bool {
	rev = strings.TrimSpace(rev)
	if rev == "dev" {
		return true
	}
	major, minor, patch, preRelease, ok := parseGateSemver(rev)
	if !ok {
		return false
	}
	if major != 0 {
		return major > 0
	}
	if minor != 1 {
		return minor > 1
	}
	if patch > 6 {
		return true
	}
	return patch == 6 && !preRelease
}

func parseGateSemver(rev string) (major, minor, patch int, preRelease bool, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(rev), "v")
	if s == "" {
		return 0, 0, 0, false, false
	}
	if core, _, hasBuild := strings.Cut(s, "+"); hasBuild {
		s = core
	}
	if core, _, hasPre := strings.Cut(s, "-"); hasPre {
		s = core
		preRelease = true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false, false
	}
	var err error
	if major, err = strconv.Atoi(parts[0]); err != nil || major < 0 {
		return 0, 0, 0, false, false
	}
	if minor, err = strconv.Atoi(parts[1]); err != nil || minor < 0 {
		return 0, 0, 0, false, false
	}
	if patch, err = strconv.Atoi(parts[2]); err != nil || patch < 0 {
		return 0, 0, 0, false, false
	}
	return major, minor, patch, preRelease, true
}

// probeRunningRevTyped reads the running gate's build revision via the
// unsigned SSHGATE_VERSION verb while preserving the terminal exit-75
// provisioning busy signal. Any other probe failure (e.g. an older gate
// exiting 77 or a transport hiccup) falls back to "unknown" rather than
// blocking the update.
func probeRunningRevTyped(ctx context.Context, sshRunner SSHRunner, host, user string, port int) (rev string, busy bool, busyDetail string) {
	stdout, stderr, exit, err := sshRunner.Run(ctx, host, user, port, "SSHGATE_VERSION")
	errText := strings.TrimSpace(string(stderr))
	if exit == 75 && strings.Contains(errText, remoteProvisionBusyMsg) {
		return "", true, errText
	}
	if err != nil {
		var re *RemoteExitError
		if errors.As(err, &re) && re.Code == 75 && strings.Contains(re.Stderr, remoteProvisionBusyMsg) {
			return "", true, re.Stderr
		}
		return "unknown", false, ""
	}
	if exit != 0 {
		return "unknown", false, ""
	}
	s := string(stdout)
	i := strings.Index(s, "rev=")
	if i < 0 {
		return "unknown", false, ""
	}
	tok := strings.TrimSpace(s[i+len("rev="):])
	if tok == "" {
		return "unknown", false, ""
	}
	if fields := strings.Fields(tok); len(fields) > 0 {
		return fields[0], false, ""
	}
	return "unknown", false, ""
}

// probeRunningRev returns the best-effort running revision string, preserving
// compatibility for internal callers and tests that do not need the busy signal.
func probeRunningRev(ctx context.Context, sshRunner SSHRunner, host, user string, port int) string {
	rev, busy, _ := probeRunningRevTyped(ctx, sshRunner, host, user, port)
	if busy || rev == "" {
		return "unknown"
	}
	return rev
}

// probeAlive best-effort re-probes the server with an empty command (the gate
// prints SSHGATE_OK) to confirm the NEW gate answers after an update. Any
// error or a missing marker reports false — the update already succeeded and
// was confirmed by its receipt (jobplan), so this is informational only.
func probeAlive(ctx context.Context, sshRunner SSHRunner, host, user string, port int) bool {
	stdout, _, _, err := sshRunner.Run(ctx, host, user, port, "")
	if err != nil {
		return false
	}
	return strings.Contains(string(stdout), "SSHGATE_OK")
}

const maxStagedGateBytes = 64 << 20 // matches src/executor/draft_linux.go

func readStagedGateFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", info.Mode())
	}
	if info.Size() > maxStagedGateBytes {
		return nil, fmt.Errorf("exceeds %d-byte limit (%d bytes)", maxStagedGateBytes, info.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (mode %s)", fi.Mode())
	}
	body, err := io.ReadAll(io.LimitReader(f, maxStagedGateBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxStagedGateBytes {
		return nil, fmt.Errorf("exceeds %d-byte limit", maxStagedGateBytes)
	}
	return body, nil
}
