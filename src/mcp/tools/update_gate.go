package tools

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
type UpdateGateOutput struct {
	Alias         string `json:"alias"`
	NewHash       string `json:"new_hash"`
	Size          int64  `json:"size"`
	Revision      string `json:"revision"`
	VerifiedAlive bool   `json:"verified_alive"`
	AdminExecution
}

// updatedMarkerPrefix is the token the gate prints on a successful update.
const updatedMarkerPrefix = "SSHGATE_UPDATED"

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
	// operator never approved.
	body, err := os.ReadFile(r.StagedGatePath)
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
	// gate's own marker rule); the running one is a best-effort probe. The
	// arch-bearing basename names the right .sha256 to check (LOW-5).
	display := approvalplan.TrustedDisplay{StagedBasename: filepath.Base(r.StagedGatePath),
		StagedVersion:  cmp.Or(gatever.Scan(body), gatever.Unknown),
		RunningVersion: cmp.Or(probeRunningRev(ctx, r.SSH, entry.Host, entry.User, entry.Port), gatever.Unknown),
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

	// Best-effort liveness re-probe: an empty command makes the gate print
	// SSHGATE_OK. The receipt already confirmed the update, so a failed probe
	// only reports VerifiedAlive=false.
	out.VerifiedAlive = probeAlive(ctx, r.SSH, entry.Host, entry.User, entry.Port)
	return out, nil
}

// probeRunningRev best-effort reads the running gate's build revision via the
// unsigned SSHGATE_VERSION verb. An old gate that predates the verb classifies
// it as an unknown write (exit 77) and never prints "rev=", so this returns
// "unknown" rather than failing — the caller must NEVER fail on a probe error.
func probeRunningRev(ctx context.Context, sshRunner SSHRunner, host, user string, port int) string {
	stdout, _, exit, err := sshRunner.Run(ctx, host, user, port, "SSHGATE_VERSION")
	if err != nil || exit != 0 {
		return "unknown"
	}
	s := string(stdout)
	i := strings.Index(s, "rev=")
	if i < 0 {
		return "unknown"
	}
	tok := strings.TrimSpace(s[i+len("rev="):])
	if tok == "" {
		return "unknown"
	}
	// Take the first whitespace-delimited token after rev=.
	if fields := strings.Fields(tok); len(fields) > 0 {
		return fields[0]
	}
	return "unknown"
}

// probeAlive best-effort re-probes the server with an empty command (the gate
// prints SSHGATE_OK) to confirm the NEW gate answers after an update. Any
// error or a missing marker reports false — the update already succeeded and
// was confirmed by the SSHGATE_UPDATED marker, so this is informational only.
func probeAlive(ctx context.Context, sshRunner SSHRunner, host, user string, port int) bool {
	stdout, _, _, err := sshRunner.Run(ctx, host, user, port, "")
	if err != nil {
		return false
	}
	return strings.Contains(string(stdout), "SSHGATE_OK")
}

// parseUpdatedMarker extracts the sha256, size, and rev from the gate's success
// marker "SSHGATE_UPDATED sha256=<hex> size=<n> rev=<version-or-unknown>". The
// rev= KEY is frozen (spec §11.2 HIGH-2); only its value changed from a git sha
// to the injected version. ok is false when the marker is absent or the required
// sha256/size tokens cannot be parsed. rev defaults to "unknown" when absent.
func parseUpdatedMarker(stdout string) (hash string, size int64, rev string, ok bool) {
	if !strings.Contains(stdout, updatedMarkerPrefix) {
		return "", 0, "", false
	}
	rev = "unknown"
	haveHash, haveSize := false, false
	for _, f := range strings.Fields(stdout) {
		switch {
		case strings.HasPrefix(f, "sha256="):
			hash = strings.TrimPrefix(f, "sha256=")
			haveHash = true
		case strings.HasPrefix(f, "size="):
			n, err := strconv.ParseInt(strings.TrimPrefix(f, "size="), 10, 64)
			if err == nil {
				size = n
				haveSize = true
			}
		case strings.HasPrefix(f, "rev="):
			rev = strings.TrimPrefix(f, "rev=")
		}
	}
	if !haveHash || !haveSize {
		return "", 0, "", false
	}
	return hash, size, rev, true
}
