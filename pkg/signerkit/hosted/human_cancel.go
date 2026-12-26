package hosted

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Admin cancel (spec D2, Q4). Admins cancel one pending request at a time;
// they never vote. For all pending requests at once see human_deny_all.go.
//
// With RequireStepUp a cancel takes the vote's session-class step-up, after
// every check that could refuse it, so a cancel that would change nothing
// spends no code. A verified code opens a cancel grace for its session.

var errCancelAdminRole = errors.New("hosted: admin role required")

// cancelGraceFor is how long one verified step-up code covers its session's
// cancels (owner decision D2, option A). A stolen session inside the grace
// can cancel without a code: it can only end requests, never approve one.
const cancelGraceFor = 5 * time.Minute

// cancelGrace holds, per session ID, when that session's cancel grace ends.
// It covers cancels only and lives only in memory, so a restart drops every
// grace. Deadlines come from time.Now and keep its monotonic reading, so a
// step of the wall clock neither stretches nor ends a grace.
type cancelGrace struct {
	mu    sync.Mutex
	until map[string]time.Time
	now   func() time.Time // nil means time.Now; tests set it
}

func (g *cancelGrace) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// live reports whether session holds a grace that has not ended.
func (g *cancelGrace) live(session string) bool {
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.until[session]
	return ok && session != "" && now.Before(until)
}

// open starts a grace for session and drops every ended one, so the map holds
// only sessions that verified a code in the last cancelGraceFor.
func (g *cancelGrace) open(session string) {
	if session == "" {
		return
	}
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.until == nil {
		g.until = make(map[string]time.Time)
	}
	for id, until := range g.until {
		if !now.Before(until) {
			delete(g.until, id)
		}
	}
	g.until[session] = now.Add(cancelGraceFor)
}

// cancelV1Request is the body of a v1 cancel; an empty body is allowed.
type cancelV1Request struct {
	StepUpTOTP     string                 `json:"step_up_totp,omitempty"`
	StepUpWebAuthn *webAuthnStepUpPayload `json:"step_up_webauthn,omitempty"`
}

// cancelV2Request binds a v2 cancel to the plan the admin reviewed.
type cancelV2Request struct {
	PlanHash       string                 `json:"plan_hash"`
	StepUpTOTP     string                 `json:"step_up_totp,omitempty"`
	StepUpWebAuthn *webAuthnStepUpPayload `json:"step_up_webauthn,omitempty"`
}

// requireAdmin answers 403 unless userID holds the admin role. busyIs503
// selects the v2 contention answer for a busy read; v1 keeps its 500.
func (h *HumanAPI) requireAdmin(w http.ResponseWriter, ctx context.Context, userID string, busyIs503 bool) bool {
	user, err := h.Store.GetUser(ctx, userID)
	switch {
	case errors.Is(err, store.ErrNotFound) || err == nil && (user == nil || user.Role != "admin"):
		writeJSONError(w, http.StatusForbidden, "admin role required")
		return false
	case err != nil && busyIs503 && IsApprovalBusy(err):
		writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
		return false
	case err != nil:
		writeJSONError(w, http.StatusInternalServerError, "get operator")
		return false
	}
	return true
}

// cancelStepUp is a cancel's step-up under RequireStepUp. A live grace for
// this session stands in for the proof; otherwise the vote's signed-in limit
// and a fresh TOTP or passkey proof apply, and a verified proof opens the
// grace. A busy TOTP attempt spent no step (v2 answers 503 "busy — retry");
// a busy passkey attempt already popped its single-use challenge (v2 answers
// 503 "busy — retry with a fresh passkey check"). v1 answers 401 as its votes
// do. It reports whether the cancel may go on.
func (h *HumanAPI) cancelStepUp(w http.ResponseWriter, r *http.Request, userID, code string, webauthn *webAuthnStepUpPayload, busyIs503 bool) bool {
	session, _ := r.Context().Value(voteSessionContextKey{}).(voteSession)
	if h.cancelGrace.live(session.ID) {
		return true
	}
	if !h.allowSignedIn(w, userID, "vote") {
		return false
	}
	if webauthn != nil {
		if err := h.verifyWebAuthnStepUp(r.Context(), userID, webauthn); err != nil {
			if busyIs503 && IsApprovalBusy(err) {
				writeJSONError(w, http.StatusServiceUnavailable, "busy — retry with a fresh passkey check")
			} else {
				writeJSONError(w, http.StatusUnauthorized, "step-up required")
			}
			return false
		}
	} else {
		if _, err := h.Auth.StepUp(r.Context(), userID, StepUpTOTP, code); err != nil {
			if h.totpRefused(w, r, userID, err) {
				return false
			}
			// A busy code survives only from before COMMIT, so no step was spent.
			if busyIs503 && IsApprovalBusy(err) {
				writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
			} else {
				writeJSONError(w, http.StatusUnauthorized, "step-up required")
			}
			return false
		}
	}
	h.cancelGrace.open(session.ID)
	return true
}

// handleUICancel is POST /ui/request/{id}/cancel: a v1 row becomes denied with
// terminal_reason=canceled through CancelLegacy, whose transaction also
// writes the admin-attributed audit evidence (ruling 31). It does not wait
// for an unaudited vote (E4c). Only a pending row takes the step-up.
func (h *HumanAPI) handleUICancel(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	if !h.requireAdmin(w, ctx, userID, false) {
		return
	}
	var body cancelV1Request
	if r.ContentLength != 0 && !decodeJSON(w, r, &body) {
		return
	}
	if body.StepUpTOTP != "" && body.StepUpWebAuthn != nil {
		writeJSONError(w, http.StatusBadRequest, "supply only one step-up method")
		return
	}
	resolver, ok := h.Store.(store.LegacyResolver)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "cancel request")
		return
	}
	id := r.PathValue("id")
	row, err := h.Store.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "unknown request_id")
		} else {
			writeJSONError(w, http.StatusInternalServerError, "get request")
		}
		return
	}
	now := h.Auth.now()
	changed := false
	if row.Status == store.StatusPending && !now.Before(legacyVoteExpiry(row)) {
		// An overdue row is expired, not canceled, as on the vote route.
		_, _, err = resolver.ExpireLegacy(ctx, id, now)
	} else if row.Status == store.StatusPending {
		if h.Cfg.RequireStepUp && !h.cancelStepUp(w, r, userID, body.StepUpTOTP, body.StepUpWebAuthn, false) {
			return
		}
		changed, _, err = resolver.CancelLegacy(ctx, id, now, userID)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cancel request")
		return
	}
	h.nudgeAuditFlush()
	if !changed {
		writeJSONError(w, http.StatusConflict, "request already resolved")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"request_id": id, "status": string(store.StatusDenied), "terminal_reason": "canceled"})
}

// handleUIV2Cancel is POST /ui/v2/request/{handle}/cancel: one AdminCancel
// in its own transaction, keyed on the record's full (client_id,
// sub_principal, request_id). A busy BEGIN answers 503 and changes nothing.
func (h *HumanAPI) handleUIV2Cancel(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	if !h.requireAdmin(w, ctx, userID, true) {
		return
	}
	var req cancelV2Request
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.StepUpTOTP != "" && req.StepUpWebAuthn != nil {
		writeJSONError(w, http.StatusBadRequest, "supply only one step-up method")
		return
	}
	if req.PlanHash == "" {
		writeJSONError(w, http.StatusBadRequest, "plan_hash is required")
		return
	}
	row := h.resolveUIV2(w, r)
	if row == nil {
		return
	}
	var engine *ApprovalV2Engine
	if h.ordinaryEngine != nil {
		engine = h.ordinaryEngine()
	}
	if engine == nil {
		// No running generation: the same answer as an absent approvals plane.
		writeJSONError(w, http.StatusServiceUnavailable, "approvals unavailable")
		return
	}
	if h.Cfg.RequireStepUp {
		if !h.cancelV2Pending(w, ctx, engine, row, req.PlanHash) || !h.cancelStepUp(w, r, userID, req.StepUpTOTP, req.StepUpWebAuthn, true) {
			return
		}
	}
	after, answer, err := engine.transact(ctx, row.Key, func(tx *sql.Tx, before *ap.R1, _ ap.Now) (ap.Command, ap.Inputs, error) {
		if before == nil {
			return nil, ap.Inputs{}, &ap.CodeError{Code: ap.CodeNotFound}
		}
		var role string
		err := tx.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ?", userID).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) || err == nil && role != "admin" {
			return nil, ap.Inputs{}, errCancelAdminRole
		}
		if err != nil {
			return nil, ap.Inputs{}, approvalTransactionError(err)
		}
		return ap.AdminCancel{PlanHash: req.PlanHash, Admin: userID}, ap.Inputs{}, nil
	})
	switch {
	case cancelV2Error(w, err):
	case answer.Reason == "already_resolved" || after.Header.Decision == nil || after.Header.Decision.Status != ap.ApprovalCanceled:
		writeJSONError(w, http.StatusConflict, "request already resolved")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"record_handle": row.RecordHandle, "approval_status": string(ap.ApprovalCanceled)})
	}
}

// cancelV2Pending runs Clock on the record in its own transaction (the vote's
// step 3) and answers 409 when the record is then decided, or was reviewed
// under another plan, so a cancel that would change nothing spends no code.
// The plan hash is in the immutable header, so this check holds for
// AdminCancel, which makes the same two checks in the same order.
func (h *HumanAPI) cancelV2Pending(w http.ResponseWriter, ctx context.Context, engine *ApprovalV2Engine, row *sqlitestore.V2Row, planHash string) bool {
	current, _, err := engine.transact(ctx, row.Key, func(_ *sql.Tx, before *ap.R1, _ ap.Now) (ap.Command, ap.Inputs, error) {
		if before == nil {
			return nil, ap.Inputs{}, &ap.CodeError{Code: ap.CodeNotFound}
		}
		return ap.Tick{}, ap.Inputs{}, nil
	})
	switch {
	case cancelV2Error(w, err):
		return false
	case current.Header.Decision != nil:
		writeJSONError(w, http.StatusConflict, "request already resolved")
		return false
	case current.Header.PlanHash != planHash:
		writeJSONError(w, http.StatusConflict, "view changed")
		return false
	}
	return true
}

// cancelV2Error answers a v2 cancel transaction's error and reports whether
// there was one. Every busy answer is "busy — retry": a step spent before it
// opened the grace, which covers the retry.
func cancelV2Error(w http.ResponseWriter, err error) bool {
	var coded *ap.CodeError
	switch {
	case err == nil:
		return false
	case errors.Is(err, errCancelAdminRole):
		writeJSONError(w, http.StatusForbidden, "admin role required")
	case errors.As(err, &coded) && coded.Code == ap.CodeBusy:
		writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
	case errors.As(err, &coded) && coded.Code == ap.CodeStorageUncertain:
		writeJSONError(w, http.StatusServiceUnavailable, "storage uncertain — retry")
	case errors.As(err, &coded) && coded.Code == ap.CodeNotFound:
		writeJSONError(w, http.StatusNotFound, "unknown handle")
	case errors.As(err, &coded) && coded.Code == ap.CodeConflict:
		writeJSONError(w, http.StatusConflict, "view changed")
	default:
		writeJSONError(w, http.StatusInternalServerError, "cancel request")
	}
	return true
}

// nudgeAuditFlush wakes the flusher so a cancel's audit line is not left to
// the next tick.
func (h *HumanAPI) nudgeAuditFlush() {
	if h.ordinaryEngine == nil {
		return
	}
	if engine := h.ordinaryEngine(); engine != nil {
		select {
		case engine.flushNudge <- struct{}{}:
		default:
		}
	}
}
