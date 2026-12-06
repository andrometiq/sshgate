package tools

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// TransferInput is the JSON input to sshgate.transfer. The agent supplies ONLY
// display aliases + paths (+ optional mode) and its reason. It NEVER supplies
// pubkeys, host fingerprints, or an xferID: the MCP sources the fingerprints
// from its TRUSTED registry and the signer sources the pubkeys + mints the
// xferID from ITS registry — the whole anti-MITM guarantee.
type TransferInput struct {
	SrcAlias  string `json:"src_alias" jsonschema:"registered alias of the SOURCE server (holds the secret file)"`
	SrcPath   string `json:"src_path" jsonschema:"absolute path of the secret file on the source server to read"`
	DestAlias string `json:"dest_alias" jsonschema:"registered alias of the DESTINATION server (receives the secret file)"`
	DestPath  string `json:"dest_path" jsonschema:"absolute path on the destination server to write the secret file"`
	Mode      string `json:"mode,omitempty" jsonschema:"octal file mode for the written file (default 0600; only 0600 is accepted today)"`
	// Reason is the request-level intent the approval needs (E12).
	Reason string `json:"reason,omitempty" jsonschema:"Agent-stated intent for the whole request (required for any approval; 1–500 bytes, one line). Shown to the approver as unverified."`
}

// TransferOutput is METADATA ONLY. It carries NO stdout, NO envelope, NO
// plaintext — the transferred secret value never appears in the tool result.
// XferID and Bytes are set only when the destination confirmed the approved
// transfer (row T16).
type TransferOutput struct {
	SrcAlias  string `json:"src_alias"`
	SrcPath   string `json:"src_path"`
	DestAlias string `json:"dest_alias"`
	DestPath  string `json:"dest_path"`
	Mode      string `json:"mode"`
	XferID    string `json:"xfer_id"`
	Bytes     int64  `json:"bytes"`     // length only (from the RECV receipt); never the value
	AuthMode  string `json:"auth_mode"` // the approved request's auth_mode (A1a-auth)
	AdminExecution
}

// xferReceivedMarkerPrefix is the token the destination gate prints on a
// successful RECV.
const xferReceivedMarkerPrefix = "SSHGATE_XFER_RECEIVED"

// Transfer moves a secret file from one registered server to another,
// end-to-end encrypted through the gate, as one v2 transfer job step with two
// signed legs (spec A13b c6; design §1.2). The agent supplies only aliases,
// paths and its reason; the target routes and host fingerprints come from the
// TRUSTED registry, and the signer freezes the legs (keys, xferID) from ITS
// registry. The synchronous coordinator submits, waits, claims, checks both
// legs against the draft, runs SEND then RECV (SEND stdout, the sealed
// envelope, relayed on RECV stdin) and reports. The value NEVER reaches the
// agent, the tool result, or any log.
func (r *Runner) Transfer(ctx context.Context, in TransferInput) (TransferOutput, error) {
	if r.Servers == nil {
		return TransferOutput{}, errors.New("tools: Servers is nil")
	}
	if in.SrcAlias == "" {
		return TransferOutput{}, errors.New("tools: src_alias is empty")
	}
	if strings.TrimSpace(in.SrcPath) == "" {
		return TransferOutput{}, errors.New("tools: src_path is empty")
	}
	if in.DestAlias == "" {
		return TransferOutput{}, errors.New("tools: dest_alias is empty")
	}
	if strings.TrimSpace(in.DestPath) == "" {
		return TransferOutput{}, errors.New("tools: dest_path is empty")
	}

	srcEntry, ok := r.Servers.Get(in.SrcAlias)
	if !ok {
		return TransferOutput{}, fmt.Errorf("tools: unknown source server alias %q (check sshgate.list_servers)", in.SrcAlias)
	}
	destEntry, ok := r.Servers.Get(in.DestAlias)
	if !ok {
		return TransferOutput{}, fmt.Errorf("tools: unknown destination server alias %q (check sshgate.list_servers)", in.DestAlias)
	}
	mode := in.Mode
	if mode == "" {
		mode = approvalplan.TransferMode
	}
	out := TransferOutput{SrcAlias: in.SrcAlias, SrcPath: in.SrcPath, DestAlias: in.DestAlias, DestPath: in.DestPath, Mode: mode,
		AdminExecution: noneExecuted()}

	// A read-only (Tier-1) box has no signer pubkey, so it denies every signed
	// leg (exit 77): refuse before any approval. SEND lands on the source,
	// RECV on the destination.
	for _, side := range []struct {
		alias    string
		readOnly bool
	}{{in.SrcAlias, srcEntry.ReadOnly}, {in.DestAlias, destEntry.ReadOnly}} {
		if side.readOnly {
			out.Denial = newDenial(VerdictReadOnlyServer)
			return out, readOnlyWriteErr(side.alias, "")
		}
	}
	if denial, err := reasonDenial(in.Reason); err != nil {
		out.Denial = denial
		return out, err
	}
	// A transfer before /sshgate:setup cannot succeed (no key, no signer).
	if err := r.checkKeyReady(); err != nil {
		return out, err
	}

	ex, step, err := r.adminJob(ctx, in.Reason, nil, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildTransfer(o, registry.Snapshot(in.SrcAlias, srcEntry), in.SrcPath, registry.Snapshot(in.DestAlias, destEntry), in.DestPath, mode)
	})
	out.AdminExecution = ex
	if err != nil {
		if step != nil && step.Outcome.Message != "" {
			// A gate exit's text: SEND (T6) or RECV (T12) (design §1.6).
			err = fmt.Errorf("tools: approval request %s: %s", ex.RequestID, step.Outcome.Message)
		}
		return out, err
	}
	out.XferID, out.Bytes, out.AuthMode = step.Receipt.XferID, step.Receipt.Bytes, ex.authMode
	return out, nil
}

// parseXferReceivedMarker extracts the xferID + byte length from the dest
// gate's success marker "SSHGATE_XFER_RECEIVED xfer=<id> bytes=<n>". It mirrors
// parseUpdatedMarker. ok is false when the marker is absent or the xfer/bytes
// tokens cannot be parsed. bytes is a LENGTH, never the secret value.
func parseXferReceivedMarker(stdout string) (xferID string, nbytes int64, ok bool) {
	if !strings.Contains(stdout, xferReceivedMarkerPrefix) {
		return "", 0, false
	}
	haveXfer, haveBytes := false, false
	for _, f := range strings.Fields(stdout) {
		switch {
		case strings.HasPrefix(f, "xfer="):
			xferID = strings.TrimPrefix(f, "xfer=")
			haveXfer = true
		case strings.HasPrefix(f, "bytes="):
			n, err := strconv.ParseInt(strings.TrimPrefix(f, "bytes="), 10, 64)
			if err == nil {
				nbytes = n
				haveBytes = true
			}
		}
	}
	if !haveXfer || !haveBytes {
		return "", 0, false
	}
	return xferID, nbytes, true
}
