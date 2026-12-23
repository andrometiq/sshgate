package hosted

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// The servers page: the signer's own list, and taking a server off it. A server
// gets onto the list only by an approved enrollment.

// uiServer is one entry as the page gets it.
type uiServer struct {
	ap.ServerEntry
	EnrolledBy string    `json:"enrolled_by"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

type uiServers struct {
	Checks   bool       `json:"checks"` // server names are checked
	Revision int64      `json:"revision"`
	Servers  []uiServer `json:"servers"`
	// StepUp: a removal takes a fresh code or passkey.
	StepUp           bool `json:"step_up"`
	ViewerHasPasskey bool `json:"viewer_has_passkey"`
}

type removeServerRequest struct {
	// Revision is the one of the list that the person sees.
	Revision       *int64                 `json:"revision"`
	StepUpTOTP     string                 `json:"step_up_totp,omitempty"`
	StepUpWebAuthn *webAuthnStepUpPayload `json:"step_up_webauthn,omitempty"`
}

// serverStore returns the database of the server list. Without one it answers
// 404, and the caller stops.
func (h *HumanAPI) serverStore(w http.ResponseWriter) *sqlitestore.DB {
	db, ok := h.Store.(*sqlitestore.DB)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "this signer has no server list")
		return nil
	}
	return db
}

// handleUIServers is GET /ui/servers.
func (h *HumanAPI) handleUIServers(w http.ResponseWriter, r *http.Request, userID string) {
	if err := h.authorizeUIList(r.Context(), userID); err != nil {
		writeUIListError(w, err)
		return
	}
	db := h.serverStore(w)
	if db == nil {
		return
	}
	list, state, err := db.ServerList(r.Context(), nil)
	if err != nil {
		h.writeServerError(w, err, "busy — retry")
		return
	}
	out := uiServers{Checks: list.On, Revision: state.Revision, Servers: make([]uiServer, len(list.Entries)),
		StepUp: h.Cfg.RequireStepUp, ViewerHasPasskey: h.viewerHasPasskey(r.Context(), userID)}
	for i, entry := range list.Entries {
		out.Servers[i] = uiServer{entry, state.Enrolled[i].By, state.Enrolled[i].At}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleUIServerRemove is POST /ui/servers/{name}/remove. Any operator or admin
// may, as for a revoke. Under RequireStepUp it takes a fresh proof each time: a
// cancel's grace doesn't cover it, because a removal stops a server for good
// and takes away the warning that another host key has its name. The worker then
// ends the open requests for it.
func (h *HumanAPI) handleUIServerRemove(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	db := h.serverStore(w)
	if db == nil {
		return
	}
	var req removeServerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Revision == nil {
		writeJSONError(w, http.StatusBadRequest, "revision is required")
		return
	}
	name := r.PathValue("name")
	// Before the step-up, so that a stale page spends no code.
	if err := checkServerRemovable(ctx, db, name, *req.Revision, userID); err != nil {
		h.writeServerError(w, err, "busy — retry")
		return
	}
	busy := "busy — retry"
	if h.Cfg.RequireStepUp {
		if !h.allowSignedIn(w, userID, "vote") || !h.requireFactorStepUp(w, r, userID, req.StepUpTOTP, req.StepUpWebAuthn) {
			return
		}
		busy = "busy — retry with a fresh code"
		if req.StepUpWebAuthn != nil {
			busy = "busy — retry with a fresh passkey check"
		}
	}
	removed, err := db.RemoveServer(ctx, name, *req.Revision, userID, h.Auth.now().UTC(), func(tx *sql.Tx) error {
		return checkRevokeRoleTx(ctx, tx, userID)
	})
	if err != nil {
		h.writeServerError(w, err, busy)
		return
	}
	h.nudgeAuditFlush()
	writeJSON(w, http.StatusOK, map[string]any{"name": removed.Name, "removed": true})
}

// checkServerRemovable makes the checks of a removal in its order: the person's
// role, whether the page is current, and whether the server is listed.
func checkServerRemovable(ctx context.Context, db *sqlitestore.DB, name string, revision int64, userID string) error {
	tx, err := db.BeginV2(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkRevokeRoleTx(ctx, tx, userID); err != nil {
		return err
	}
	list, state, err := db.ServerList(ctx, tx)
	if err != nil {
		return err
	}
	if state.Revision != revision {
		return store.ErrListChanged
	}
	if _, found := serverlist.Remove(list, name); !found {
		return store.ErrNotFound
	}
	return nil
}

// writeServerError answers a failed list or removal; busy is the text for a
// database that is in use.
func (h *HumanAPI) writeServerError(w http.ResponseWriter, err error, busy string) {
	var coded *ap.CodeError
	var refusal *ap.Refusal
	switch {
	case errors.Is(err, errRevokeRole):
		writeJSONError(w, http.StatusForbidden, "operator or admin role required")
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "unknown server")
	case errors.Is(err, store.ErrListChanged):
		writeJSONError(w, http.StatusConflict, "view changed")
	case errors.As(err, &refusal):
		writeJSONError(w, http.StatusServiceUnavailable, refusal.Error())
	case IsApprovalBusy(err) || errors.As(err, &coded) && coded.Code == ap.CodeBusy:
		writeJSONError(w, http.StatusServiceUnavailable, busy)
	default:
		logger := h.logger
		if logger == nil {
			logger = log.Default()
		}
		logger.Printf("server list: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "server list")
	}
}
