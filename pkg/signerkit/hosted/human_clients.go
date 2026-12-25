package hosted

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// The clients page: which machines may ask, and shutting one out. Making or
// replacing a key is not here, because its token would have to pass a browser;
// the signer's program has commands for it.

// uiClient is one machine as the page gets it. The page neutralizes the names.
type uiClient struct {
	ID           string     `json:"id"`
	Owner        string     `json:"owner"` // the one to show; empty for none
	CreatedAt    time.Time  `json:"created_at"`
	TokenAt      time.Time  `json:"token_at"`
	OpenRequests int        `json:"open_requests"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    string     `json:"revoked_by,omitempty"`
	// PolicyRequester: only this client can make policy requests, so revoking it
	// ends them for good.
	PolicyRequester bool   `json:"policy_requester,omitempty"`
	Notice          string `json:"notice,omitempty"`
	ForAgent        bool   `json:"for_agent,omitempty"`
}

type revokeClientRequest struct {
	StepUpTOTP     string                 `json:"step_up_totp,omitempty"`
	StepUpWebAuthn *webAuthnStepUpPayload `json:"step_up_webauthn,omitempty"`
}

// machineClients returns the database of the machine clients. Without one it
// answers 404, and the caller stops.
func (h *HumanAPI) machineClients(w http.ResponseWriter) *sqlitestore.DB {
	if h.Engine == nil || h.Engine.MachineClients == nil {
		writeJSONError(w, http.StatusNotFound, "this signer has no machine clients")
		return nil
	}
	return h.Engine.MachineClients
}

// handleUIClients is GET /ui/clients: every machine, revoked ones too.
func (h *HumanAPI) handleUIClients(w http.ResponseWriter, r *http.Request, userID string) {
	if err := h.authorizeUIList(r.Context(), userID); err != nil {
		writeUIListError(w, err)
		return
	}
	db := h.machineClients(w)
	if db == nil {
		return
	}
	clients, err := db.ListMachineClients(r.Context())
	if err != nil {
		writeClientError(w, err, "busy — retry")
		return
	}
	policyRequester := ""
	if h.policyRequester != nil {
		policyRequester = h.policyRequester()
	}
	out := make([]uiClient, 0, len(clients))
	for _, client := range clients {
		out = append(out, uiClient{
			ID: client.ID, Owner: client.Owner, CreatedAt: client.CreatedAt, TokenAt: client.TokenAt, OpenRequests: client.Open,
			RevokedAt: client.RevokedAt, RevokedBy: client.RevokedBy,
			PolicyRequester: client.ID == policyRequester && client.RevokedAt == nil, Notice: FirstKeyNotice(client), ForAgent: client.ForAgent,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out, "viewer_has_passkey": h.viewerHasPasskey(r.Context(), userID)})
}

// handleUIClientRevoke is POST /ui/clients/{id}/revoke: shuts one machine out
// for good. Any operator or admin may, as the owner may be the one who is
// locked out. It always takes a fresh code or passkey, whatever RequireStepUp
// says, and a cancel's grace doesn't cover it: a stolen session could else lock
// out every machine. The worker then ends the machine's open requests.
func (h *HumanAPI) handleUIClientRevoke(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	db := h.machineClients(w)
	if db == nil {
		return
	}
	var req revokeClientRequest
	if r.ContentLength != 0 && !decodeJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	// Before the step-up, so a revoke that would change nothing spends no code.
	if err := checkClientRevocable(ctx, db, id, userID); err != nil {
		writeClientError(w, err, "busy — retry")
		return
	}
	if !h.requireFactorStepUp(w, r, userID, req.StepUpTOTP, req.StepUpWebAuthn) {
		return
	}
	err := db.RevokeMachineClient(ctx, id, userID, h.Auth.now().UTC(), func(tx *sql.Tx) error {
		return checkRevokeRoleTx(ctx, tx, userID)
	})
	if err != nil {
		retry := "busy — retry with a fresh code"
		if req.StepUpWebAuthn != nil {
			retry = "busy — retry with a fresh passkey check"
		}
		writeClientError(w, err, retry)
		return
	}
	h.nudgeAuditFlush()
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": true})
}

// checkClientRevocable makes the checks of a revoke in its order: the person's
// role, then the client's state.
func checkClientRevocable(ctx context.Context, db *sqlitestore.DB, id, userID string) error {
	tx, err := db.BeginV2(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkRevokeRoleTx(ctx, tx, userID); err != nil {
		return err
	}
	var revoked bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM machine_clients WHERE id = ?`, id).Scan(&revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return store.ErrNotFound
	case err == nil && revoked:
		return store.ErrClientRevoked
	}
	return err
}

// writeClientError answers a failed list or revoke; busy is the text for a
// database that is in use.
func writeClientError(w http.ResponseWriter, err error, busy string) {
	var coded *ap.CodeError
	switch {
	case errors.Is(err, errRevokeRole):
		writeJSONError(w, http.StatusForbidden, "operator or admin role required")
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "unknown client")
	case errors.Is(err, store.ErrClientRevoked):
		writeJSONError(w, http.StatusConflict, "already_revoked")
	case IsApprovalBusy(err) || errors.As(err, &coded) && coded.Code == ap.CodeBusy:
		writeJSONError(w, http.StatusServiceUnavailable, busy)
	default:
		writeJSONError(w, http.StatusInternalServerError, "machine clients")
	}
}
