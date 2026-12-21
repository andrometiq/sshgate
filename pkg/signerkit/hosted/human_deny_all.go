package hosted

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Hosted deny-all (v0.3, ruling R-Q4): an admin takes a bounded, snapshot-bound
// preview of all currently live pending v2 approvals (POST /ui/v2/deny-all/snapshot)
// and then confirms bulk cancellation of that exact set with fresh step-up
// verification (POST /ui/v2/deny-all/confirm). Legacy v1 requests are counted
// and surfaced as a warning for individual cancel; policy requests are untouched.

const (
	maxHostedDenyAllItems      = 256
	maxHostedDenyAllScanRows   = 4096
	hostedDenyAllPageSize      = 256
	hostedDenyAllTTL           = 5 * time.Minute
	hostedDenyAllLoopBudget    = 60 * time.Second
	hostedDenyAllMaxSnapshots  = 64
	hostedDenyAllMaxPerSession = 8
)

type denyAllSnapshotItem struct {
	Key       sqlitestore.V2Key
	Handle    string
	RequestID string
	PlanHash  string
}

type denyAllSnapshot struct {
	id        string
	sessionID string
	userID    string
	engine    *ApprovalV2Engine
	chalHash  [32]byte
	createdAt time.Time
	expiresAt time.Time
	items     []denyAllSnapshotItem
}

// hostedDenyAllStore holds in-memory armed deny-all snapshots. Entries carry a
// monotonic deadline, are bound to session + user + engine + challenge hash,
// and fail closed when full (expired entries are swept; another admin's live
// snapshot is never evicted).
type hostedDenyAllStore struct {
	mu         sync.Mutex
	snaps      map[string]*denyAllSnapshot
	now        func() time.Time
	randRead   func([]byte) (int, error)
	loopBudget time.Duration
}

func (s *hostedDenyAllStore) budget() time.Duration {
	if s.loopBudget > 0 {
		return s.loopBudget
	}
	return hostedDenyAllLoopBudget
}

func (s *hostedDenyAllStore) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *hostedDenyAllStore) randomHex128() (string, error) {
	var b [16]byte
	read := s.randRead
	if read == nil {
		read = rand.Read
	}
	if _, err := read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *hostedDenyAllStore) sweepLocked(now time.Time) {
	for id, snap := range s.snaps {
		if !now.Before(snap.expiresAt) {
			delete(s.snaps, id)
		}
	}
}

func (s *hostedDenyAllStore) put(sessionID, userID string, engine *ApprovalV2Engine, items []denyAllSnapshotItem) (id, challenge string, expiresAt time.Time, ok bool, err error) {
	id, err = s.randomHex128()
	if err != nil {
		return "", "", time.Time{}, false, err
	}
	challenge, err = s.randomHex128()
	if err != nil {
		return "", "", time.Time{}, false, err
	}
	now := s.clock()
	exp := now.Add(hostedDenyAllTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snaps == nil {
		s.snaps = make(map[string]*denyAllSnapshot)
	}
	s.sweepLocked(now)
	if len(s.snaps) >= hostedDenyAllMaxSnapshots {
		return "", "", time.Time{}, false, nil
	}
	perSession := 0
	for _, snap := range s.snaps {
		if snap.sessionID == sessionID {
			perSession++
		}
	}
	if perSession >= hostedDenyAllMaxPerSession {
		return "", "", time.Time{}, false, nil
	}
	copied := make([]denyAllSnapshotItem, len(items))
	copy(copied, items)
	s.snaps[id] = &denyAllSnapshot{
		id:        id,
		sessionID: sessionID,
		userID:    userID,
		engine:    engine,
		chalHash:  sha256.Sum256([]byte(challenge)),
		createdAt: now,
		expiresAt: exp,
		items:     copied,
	}
	return id, challenge, exp.UTC(), true, nil
}

func (s *hostedDenyAllStore) matchLocked(id, sessionID, userID string, engine *ApprovalV2Engine, challenge string, now time.Time) (*denyAllSnapshot, bool) {
	if id == "" || sessionID == "" || userID == "" || engine == nil || challenge == "" {
		return nil, false
	}
	snap, ok := s.snaps[id]
	if !ok {
		return nil, false
	}
	if !now.Before(snap.expiresAt) {
		delete(s.snaps, id)
		return nil, false
	}
	if snap.sessionID != sessionID || snap.userID != userID || snap.engine != engine {
		return nil, false
	}
	sum := sha256.Sum256([]byte(challenge))
	if subtle.ConstantTimeCompare(sum[:], snap.chalHash[:]) != 1 {
		return nil, false
	}
	return snap, true
}

func (s *hostedDenyAllStore) peek(id, sessionID, userID string, engine *ApprovalV2Engine, challenge string) (*denyAllSnapshot, bool) {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.matchLocked(id, sessionID, userID, engine, challenge, now)
}

func (s *hostedDenyAllStore) pop(id, sessionID, userID string, engine *ApprovalV2Engine, challenge string) (*denyAllSnapshot, bool) {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.matchLocked(id, sessionID, userID, engine, challenge, now)
	if !ok {
		return nil, false
	}
	delete(s.snaps, id)
	return snap, true
}

type denyAllPreviewItem struct {
	Handle    string    `json:"handle"`
	RequestID string    `json:"request_id"`
	PlanHash  string    `json:"plan_hash"`
	Kind      string    `json:"kind"`
	Requester string    `json:"requester"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Commands  []string  `json:"commands"`
}

type denyAllSnapshotResponse struct {
	SnapshotID     string               `json:"snapshot_id"`
	Challenge      string               `json:"challenge"`
	ExpiresAt      time.Time            `json:"expires_at"`
	Items          []denyAllPreviewItem `json:"items"`
	V1PendingCount int                  `json:"v1_pending_count"`
}

type denyAllConfirmRequest struct {
	SnapshotID     string                 `json:"snapshot_id"`
	Challenge      string                 `json:"challenge"`
	StepUpTOTP     string                 `json:"step_up_totp,omitempty"`
	StepUpWebAuthn *webAuthnStepUpPayload `json:"step_up_webauthn,omitempty"`
}

type denyAllItemResult struct {
	Handle    string `json:"handle"`
	RequestID string `json:"request_id"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
}

type denyAllConfirmResponse struct {
	Canceled     int                 `json:"canceled"`
	NotAttempted int                 `json:"not_attempted"`
	Unknown      int                 `json:"unknown"`
	Results      []denyAllItemResult `json:"results"`
}

func (h *HumanAPI) countPendingV1(ctx context.Context) (int, error) {
	if counter, ok := h.Store.(interface {
		CountPendingV1(context.Context) (int, error)
	}); ok {
		return counter.CountPendingV1(ctx)
	}
	rows, err := h.Store.ListPending(ctx)
	if err != nil {
		return 0, err
	}
	return len(rows), nil
}

// handleUIDenyAllSnapshot is POST /ui/v2/deny-all/snapshot: plain WAL reads
// across pending v2 rows, filtered in memory with Clock so expired rows never
// hide live ones, returning a snapshot bound to the admin's session and engine.
func (h *HumanAPI) handleUIDenyAllSnapshot(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	if !h.requireAdmin(w, ctx, userID, true) {
		return
	}
	var body struct{}
	if r.ContentLength != 0 && !decodeJSON(w, r, &body) {
		return
	}
	var engine *ApprovalV2Engine
	if h.ordinaryEngine != nil {
		engine = h.ordinaryEngine()
	}
	if engine == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "approvals unavailable")
		return
	}
	reader, ok := h.Store.(interface {
		ListPendingV2(context.Context, *sqlitestore.V2PendingCursor, int) ([]*sqlitestore.V2Row, error)
	})
	if !ok {
		writeJSONError(w, http.StatusServiceUnavailable, "approvals unavailable")
		return
	}
	if !h.allowSignedIn(w, userID, "deny_all_snapshot") {
		return
	}
	now := engine.now()
	inputs := ap.Inputs{Epoch: engine.epoch, Settings: engine.config.Settings}
	var (
		cursor  *sqlitestore.V2PendingCursor
		live    []*sqlitestore.V2Row
		scanned int
	)
	for {
		batch, err := reader.ListPendingV2(ctx, cursor, hostedDenyAllPageSize)
		if err != nil {
			if IsApprovalBusy(err) {
				writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
			} else {
				writeJSONError(w, http.StatusInternalServerError, "list pending approvals")
			}
			return
		}
		if len(batch) == 0 {
			break
		}
		for _, row := range batch {
			scanned++
			if scanned > maxHostedDenyAllScanRows {
				writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
				return
			}
			cursor = &sqlitestore.V2PendingCursor{
				CreatedAt: row.Record.Header.CreatedAt,
				Key:       row.Key,
			}
			clocked, _ := ap.Apply(&row.Record, ap.Tick{}, now, inputs)
			if clocked.Header.Decision != nil {
				continue
			}
			live = append(live, row)
			if len(live) > maxHostedDenyAllItems {
				break
			}
		}
		if len(live) > maxHostedDenyAllItems || len(batch) < hostedDenyAllPageSize {
			break
		}
	}
	v1Count, err := h.countPendingV1(ctx)
	if err != nil {
		if IsApprovalBusy(err) {
			writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
		} else {
			writeJSONError(w, http.StatusInternalServerError, "count pending v1")
		}
		return
	}
	if len(live) == 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":            "nothing pending",
			"v1_pending_count": v1Count,
		})
		return
	}
	if len(live) > maxHostedDenyAllItems {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":            "too many pending approvals; cancel individually",
			"v1_pending_count": v1Count,
		})
		return
	}
	preview := make([]denyAllPreviewItem, 0, len(live))
	items := make([]denyAllSnapshotItem, 0, len(live))
	for _, row := range live {
		rendered, err := renderUIV2(row)
		if err != nil || rendered.Review == nil {
			writeJSONError(w, http.StatusInternalServerError, "render pending approvals")
			return
		}
		commands := make([]string, 0, len(rendered.Review.Items))
		for _, item := range rendered.Review.Items {
			commands = append(commands, item.Text)
		}
		preview = append(preview, denyAllPreviewItem{
			Handle:    row.RecordHandle,
			RequestID: row.Record.Header.RequestID,
			PlanHash:  row.Record.Header.PlanHash,
			Kind:      string(row.Record.Header.Kind),
			Requester: rendered.Review.Requester,
			CreatedAt: row.Record.Header.CreatedAt,
			ExpiresAt: row.Record.Header.RequestExpiresAt,
			Commands:  commands,
		})
		items = append(items, denyAllSnapshotItem{
			Key:       row.Key,
			Handle:    row.RecordHandle,
			RequestID: row.Record.Header.RequestID,
			PlanHash:  row.Record.Header.PlanHash,
		})
	}
	session, _ := ctx.Value(voteSessionContextKey{}).(voteSession)
	snapID, challenge, expiresAt, stored, err := h.denyAll.put(session.ID, userID, engine, items)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create snapshot")
		return
	}
	if !stored {
		w.Header().Set("Retry-After", "60")
		writeJSONError(w, http.StatusTooManyRequests, "too many pending snapshots; try again later")
		return
	}
	writeJSON(w, http.StatusOK, denyAllSnapshotResponse{
		SnapshotID:     snapID,
		Challenge:      challenge,
		ExpiresAt:      expiresAt,
		Items:          preview,
		V1PendingCount: v1Count,
	})
}

func isApprovalCode(err error, code ap.Code) bool {
	var coded *ap.CodeError
	return errors.As(err, &coded) && coded.Code == code
}

// handleUIDenyAllConfirm is POST /ui/v2/deny-all/confirm: verifies snapshot
// binding BEFORE spending fresh step-up (never bypassed by cancelGrace), pops
// the snapshot atomically, and runs one AdminCancel transaction per snapshotted
// item, reporting exact per-item outcomes.
func (h *HumanAPI) handleUIDenyAllConfirm(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	if !h.requireAdmin(w, ctx, userID, true) {
		return
	}
	var engine *ApprovalV2Engine
	if h.ordinaryEngine != nil {
		engine = h.ordinaryEngine()
	}
	if engine == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "approvals unavailable")
		return
	}
	var req denyAllConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.StepUpTOTP != "" && req.StepUpWebAuthn != nil {
		writeJSONError(w, http.StatusBadRequest, "supply only one step-up method")
		return
	}
	if req.SnapshotID == "" || req.Challenge == "" {
		writeJSONError(w, http.StatusBadRequest, "snapshot_id and challenge are required")
		return
	}
	session, _ := ctx.Value(voteSessionContextKey{}).(voteSession)
	if _, ok := h.denyAll.peek(req.SnapshotID, session.ID, userID, engine, req.Challenge); !ok {
		writeJSONError(w, http.StatusConflict, "snapshot expired or invalid — reload and try again")
		return
	}
	if h.Cfg.RequireStepUp {
		if !h.allowSignedIn(w, userID, "vote") {
			return
		}
		if req.StepUpWebAuthn != nil {
			if err := h.verifyWebAuthnStepUp(ctx, userID, req.StepUpWebAuthn); err != nil {
				if IsApprovalBusy(err) {
					writeJSONError(w, http.StatusServiceUnavailable, "busy — retry with a fresh passkey check")
				} else {
					writeJSONError(w, http.StatusUnauthorized, "step-up required")
				}
				return
			}
		} else {
			if _, err := h.Auth.StepUp(ctx, userID, StepUpTOTP, req.StepUpTOTP); err != nil {
				if h.totpRefused(w, r, userID, err) {
					return
				}
				if IsApprovalBusy(err) {
					writeJSONError(w, http.StatusServiceUnavailable, "busy — retry")
				} else {
					writeJSONError(w, http.StatusUnauthorized, "step-up required")
				}
				return
			}
		}
	}
	snap, ok := h.denyAll.pop(req.SnapshotID, session.ID, userID, engine, req.Challenge)
	if !ok {
		writeJSONError(w, http.StatusConflict, "snapshot expired or invalid — reload and try again")
		return
	}
	results := make([]denyAllItemResult, 0, len(snap.items))
	var canceled, notAttempted, unknown int
	markRemainingUnavailable := func(start int) {
		for _, rem := range snap.items[start:] {
			results = append(results, denyAllItemResult{
				Handle:    rem.Handle,
				RequestID: rem.RequestID,
				Outcome:   "not_attempted",
				Reason:    "unavailable",
			})
			notAttempted++
		}
	}
	// Bound the confirm loop well below http.Server.WriteTimeout (90s) so the
	// handler always finishes writing the accurate per-item breakdown instead
	// of letting WriteTimeout drop the connection mid-batch.
	loopCtx, cancelLoop := context.WithTimeout(ctx, h.denyAll.budget())
	defer cancelLoop()
	for i, item := range snap.items {
		if loopCtx.Err() != nil {
			markRemainingUnavailable(i)
			break
		}
		after, answer, err := engine.transact(ctx, item.Key, func(tx *sql.Tx, before *ap.R1, _ ap.Now) (ap.Command, ap.Inputs, error) {
			if before == nil {
				return nil, ap.Inputs{}, &ap.CodeError{Code: ap.CodeNotFound}
			}
			var role string
			roleErr := tx.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ?", userID).Scan(&role)
			if errors.Is(roleErr, sql.ErrNoRows) || (roleErr == nil && role != "admin") {
				return nil, ap.Inputs{}, errCancelAdminRole
			}
			if roleErr != nil {
				return nil, ap.Inputs{}, approvalTransactionError(roleErr)
			}
			return ap.AdminCancel{PlanHash: item.PlanHash, Admin: userID}, ap.Inputs{}, nil
		})
		switch {
		case errors.Is(err, errCancelAdminRole) || isApprovalCode(err, ap.CodeLifecycleUnavailable):
			markRemainingUnavailable(i)
			goto done
		case err == nil && answer.Reason == "" && after.Header.Decision != nil && after.Header.Decision.Status == ap.ApprovalCanceled:
			canceled++
			results = append(results, denyAllItemResult{
				Handle:    item.Handle,
				RequestID: item.RequestID,
				Outcome:   "canceled",
			})
		case err == nil || isApprovalCode(err, ap.CodeNotFound):
			notAttempted++
			results = append(results, denyAllItemResult{
				Handle:    item.Handle,
				RequestID: item.RequestID,
				Outcome:   "not_attempted",
				Reason:    "already_resolved",
			})
		case isApprovalCode(err, ap.CodeConflict):
			notAttempted++
			results = append(results, denyAllItemResult{
				Handle:    item.Handle,
				RequestID: item.RequestID,
				Outcome:   "not_attempted",
				Reason:    "plan_changed",
			})
		case isApprovalCode(err, ap.CodeBusy) || IsApprovalBusy(err):
			notAttempted++
			results = append(results, denyAllItemResult{
				Handle:    item.Handle,
				RequestID: item.RequestID,
				Outcome:   "not_attempted",
				Reason:    "busy",
			})
		default:
			unknown++
			results = append(results, denyAllItemResult{
				Handle:    item.Handle,
				RequestID: item.RequestID,
				Outcome:   "unknown",
				Reason:    "storage_uncertain",
			})
		}
	}
done:
	h.nudgeAuditFlush()
	writeJSON(w, http.StatusOK, denyAllConfirmResponse{
		Canceled:     canceled,
		NotAttempted: notAttempted,
		Unknown:      unknown,
		Results:      results,
	})
}
