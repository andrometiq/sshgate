package hosted

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

type approvalGrantOwner struct{ principal, alias string }

// Marks advance in confirmed commit order, never on Revoke, Shed or Delete.
func (e *ApprovalV2Engine) updateGrant(before *ap.R1, after ap.R1, removed bool, now ap.Now) {
	e.grantsMu.Lock()
	defer e.grantsMu.Unlock()
	h := after.Header
	if removed && before != nil {
		h = before.Header
	}
	key := sqlitestore.V2Key{ClientID: h.Principal, SubPrincipal: h.SubPrincipal, RequestID: h.RequestID}
	for k, held := range e.grants {
		if held.Passed(now) {
			delete(e.grants, k)
		}
	}
	if removed || h.RevokedAt != nil {
		delete(e.grants, key)
		return
	}
	if h.Kind != ap.KindStandingGrant || h.Decision == nil || h.Decision.Status != ap.ApprovalApproved || h.Decision.Epoch != e.epoch || (before != nil && before.Header.Decision != nil) {
		return
	}
	owner := approvalGrantOwner{h.Principal, h.GrantAlias}
	delete(e.grants, e.newest[owner])
	e.newest[owner] = key
	held := ap.AcquireGrant(after, now)
	if !held.Passed(now) {
		e.grants[key] = held
	}
}

func (e *ApprovalV2Engine) expireGrants(now ap.Now) {
	e.grantsMu.Lock()
	defer e.grantsMu.Unlock()
	for key, held := range e.grants {
		if held.Passed(now) {
			delete(e.grants, key)
		}
	}
}

func (e *ApprovalV2Engine) grantLive(rec ap.R1) bool {
	e.grantsMu.Lock()
	defer e.grantsMu.Unlock()
	h := rec.Header
	key := sqlitestore.V2Key{ClientID: h.Principal, SubPrincipal: h.SubPrincipal, RequestID: h.RequestID}
	_, live := e.grants[key]
	return live && h.RevokedAt == nil && e.newest[approvalGrantOwner{h.Principal, h.GrantAlias}] == key
}

// Run owns exactly one flusher and one due-row loop. Cancellation joins both;
// Server's ordinary-worker owner can therefore join Run before closing SQLite.
func (e *ApprovalV2Engine) Run(ctx context.Context) error {
	e.runMu.Lock()
	if e.running {
		e.runMu.Unlock()
		return errors.New("hosted: approval worker already running")
	}
	e.running = true
	e.runMu.Unlock()
	defer func() { e.runMu.Lock(); e.running = false; e.runMu.Unlock() }()
	joined := make(chan struct{})
	go func() { defer close(joined); e.runFlusher(ctx) }()
	defer func() { <-joined }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	startup := true
	var previous ap.Now
	var warned time.Duration
	hasWarned := false
	var lastMetricsLog time.Duration
	hasLoggedMetrics := false
	for {
		now := e.now()
		if !previous.Wall.IsZero() {
			drift := now.Wall.Sub(previous.Wall) - (now.Elapsed - previous.Elapsed)
			if drift > 2*time.Second || drift < -2*time.Second {
				e.recordWallStep(drift, now.Wall)
				e.config.Logger.Printf("approval clock wall step: %s", drift)
			}
		}
		previous = now
		if startup {
			if err := e.reconcileStartup(ctx); err != nil {
				e.config.Logger.Printf("approval startup: %v", err)
			} else {
				startup = false
				e.logMetrics(ctx)
				lastMetricsLog = now.Elapsed
				hasLoggedMetrics = true
			}
		}
		if err := e.reconcile(ctx); err != nil && ctx.Err() == nil {
			e.config.Logger.Printf("approval worker: %v", err)
		}
		if !hasLoggedMetrics || now.Elapsed-lastMetricsLog >= e.config.MetricsLogInterval {
			e.logMetrics(ctx)
			lastMetricsLog = now.Elapsed
			hasLoggedMetrics = true
		}
		if e.config.Settings.MaxAge == 0 && (!hasWarned || now.Elapsed-warned >= time.Hour) {
			warning, err := e.rowCeilingWarning(ctx)
			if err != nil && ctx.Err() == nil {
				e.config.Logger.Printf("approval ceiling check: %v", err)
			}
			if err == nil && warning != "" {
				e.config.Logger.Print(warning)
				warned = now.Elapsed
				hasWarned = true
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// rowCeilingWarning is the warning that new requests are or will be refused
// because no rows are left, with the clients that have used up their share.
func (e *ApprovalV2Engine) rowCeilingWarning(ctx context.Context) (string, error) {
	tx, err := e.config.Store.BeginV2(ctx)
	if err != nil {
		return "", approvalReadError(err)
	}
	defer tx.Rollback()
	counts, err := e.config.Store.CountV2(ctx, tx)
	if err != nil {
		return "", approvalTransactionError(err)
	}
	clients, err := e.clientsAtShare(ctx, tx)
	if err != nil || counts.All < e.config.MaxRows && len(clients) == 0 {
		return "", err
	}
	warning := "approval row ceiling: raise --approval-max-rows or set --approval-max-age"
	if len(clients) > 0 {
		warning += "; no share left: " + strings.Join(clients, ", ")
	}
	return warning, nil
}

func (e *ApprovalV2Engine) reconcile(ctx context.Context) error {
	e.expireGrants(e.now())
	rows, err := e.config.Store.DueV2(ctx, e.now().Wall, ap.FlushBatch)
	if err != nil {
		return approvalReadError(err)
	}
	var result error
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.reconcileRow(ctx, row.Key, false, false); err != nil {
			result = errors.Join(result, err)
		}
	}
	if err := e.expireLegacy(ctx); err != nil {
		result = errors.Join(result, err)
	}
	// Last, so that an overdue request is expired and not canceled.
	if err := e.endRevokedClients(ctx); err != nil {
		result = errors.Join(result, err)
	}
	return result
}

func (e *ApprovalV2Engine) reconcileRow(ctx context.Context, key sqlitestore.V2Key, pressureFull, pressureRows bool) error {
	_, _, err := e.reconcileRowOutcome(ctx, key, pressureFull, pressureRows)
	return err
}

// reconcileRowOutcome runs reconcileRow and reports whether it freed a row of
// the requested kind (full details when pressureFull, whole row when
// pressureRows) and whether pressure checks observed that the limit is already
// met so makeRoom can stop early.
func (e *ApprovalV2Engine) reconcileRowOutcome(ctx context.Context, key sqlitestore.V2Key, pressureFull, pressureRows bool) (freed, done bool, err error) {
	// Tick also refreshes time-derived columns when no slot changes (report horizon).
	var wasFull, triedDelete, triedShed, stop bool
	rec, answer, err := e.transact(ctx, key, func(tx *sql.Tx, before *ap.R1, now ap.Now) (ap.Command, ap.Inputs, error) {
		if before != nil {
			wasFull = !before.Header.Shed
			work := ap.Next(*before, now, e.epoch, e.config.Settings, e.grantLive(*before))
			if !work.Clock {
				if work.Delete || pressureRows {
					triedDelete = true
					pressure := false
					if !work.Delete {
						var err error
						pressure, stop, err = e.checkPressure(ctx, tx, key.ClientID, true)
						if err != nil {
							return nil, ap.Inputs{}, err
						}
					}
					return ap.Delete{Pressure: pressure}, ap.Inputs{}, nil
				}
				if work.Shed || pressureFull {
					triedShed = true
					pressure := false
					if !work.Shed {
						var err error
						pressure, stop, err = e.checkPressure(ctx, tx, key.ClientID, false)
						if err != nil {
							return nil, ap.Inputs{}, err
						}
					}
					return ap.ShedRecord{Pressure: pressure}, ap.Inputs{}, nil
				}
			}
		}
		return ap.Tick{}, ap.Inputs{}, nil
	})
	if err != nil {
		return false, false, err
	}
	if answer.Removed {
		return pressureRows || (pressureFull && wasFull), false, nil
	}
	freed = pressureFull && wasFull && rec.Header.Shed
	if stop {
		return freed, true, nil
	}
	work := ap.Next(rec, e.now(), e.epoch, e.config.Settings, e.grantLive(rec))
	if !triedDelete && (work.Delete || pressureRows) {
		_, answer, stop, err := e.reclaimChecked(ctx, key, true, pressureRows)
		if err != nil {
			return freed, false, err
		}
		if answer.Removed {
			return pressureRows || (pressureFull && wasFull), false, nil
		}
		if stop {
			return freed, true, nil
		}
	}
	if !triedShed && (work.Shed || pressureFull) {
		after, answer, stop, err := e.reclaimChecked(ctx, key, false, pressureFull)
		if err != nil {
			return freed, false, err
		}
		if pressureFull && answer.Changed && after.Header.Shed {
			freed = true
		}
		if stop {
			return freed, true, nil
		}
	}
	return freed, false, nil
}

// A concurrent reclaimer may already have made room, or the shares may have
// grown. Judge pressure under the same writer lock as the deletion/shedding,
// rather than using the earlier count. The row's client must have no room left
// in its share; and either it asks for room itself, or the total is at the
// ceiling.
func (e *ApprovalV2Engine) checkPressure(ctx context.Context, tx *sql.Tx, clientID string, remove bool) (pressure, stop bool, err error) {
	caller, _ := machineCallerFromContext(ctx)
	if caller.TokenSHA256 != "" {
		if err := e.checkCaller(ctx, tx); err != nil {
			return false, false, err
		}
	}
	room, err := e.rowRoom(ctx, tx, clientID)
	if err != nil {
		return false, false, err
	}
	own := caller.Client == clientID
	pressure = room.ownFull && (own || room.full)
	if remove {
		pressure = room.ownRows && (own || room.rows)
	}
	if !pressure && (own || (!remove && !room.full) || (remove && !room.rows)) {
		stop = true
	}
	return pressure, stop, nil
}

func (e *ApprovalV2Engine) reclaim(ctx context.Context, key sqlitestore.V2Key, remove, pressure bool) (ap.R1, ap.Answer, error) {
	rec, answer, _, err := e.reclaimChecked(ctx, key, remove, pressure)
	return rec, answer, err
}

func (e *ApprovalV2Engine) reclaimChecked(ctx context.Context, key sqlitestore.V2Key, remove, pressure bool) (ap.R1, ap.Answer, bool, error) {
	stop := false
	rec, answer, err := e.transact(ctx, key, func(tx *sql.Tx, _ *ap.R1, _ ap.Now) (ap.Command, ap.Inputs, error) {
		if pressure {
			var err error
			pressure, stop, err = e.checkPressure(ctx, tx, key.ClientID, remove)
			if err != nil {
				return nil, ap.Inputs{}, err
			}
		}
		if remove {
			return ap.Delete{Pressure: pressure}, ap.Inputs{}, nil
		}
		return ap.ShedRecord{Pressure: pressure}, ap.Inputs{}, nil
	})
	return rec, answer, stop, err
}

// X5 applies due Clock facts before the final quota count. Pressure candidates
// are oldest first; every candidate is re-read and judged by Apply in its own tx.
func (e *ApprovalV2Engine) reclaimForSubmit(ctx context.Context, client string) error {
	due, err := e.approvalKeys(ctx, `SELECT client_id,sub_principal,request_id FROM approvals_v2 WHERE next_due_at<=? ORDER BY client_id,sub_principal,request_id`, e.now().Wall.Unix())
	if err != nil {
		return err
	}
	// Complete X5 before selecting history: Clock may create a new decision.
	for _, key := range due {
		if err := e.reconcileRow(ctx, key, false, false); err != nil && !isMissingApproval(err) {
			return err
		}
	}
	// Whole rows first, as each frees its details too.
	for _, wholeRows := range []bool{true, false} {
		if wholeRows && e.config.Settings.MaxAge == 0 {
			continue
		}
		for _, own := range []bool{true, false} {
			if err := e.makeRoom(ctx, client, wholeRows, own); err != nil {
				return err
			}
		}
	}
	return nil
}

func isMissingApproval(err error) bool {
	var coded *ap.CodeError
	return errors.As(err, &coded) && coded.Code == ap.CodeNotFound
}

func (e *ApprovalV2Engine) runFlusher(ctx context.Context) {
	for {
		if e.flushPass(ctx) {
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-e.flushNudge:
			timer.Stop()
		}
	}
}

func (e *ApprovalV2Engine) isFlushQuarantined(key sqlitestore.V2Key) bool {
	e.flushQuarantineMu.Lock()
	defer e.flushQuarantineMu.Unlock()
	_, ok := e.flushQuarantined[key]
	return ok
}

func (e *ApprovalV2Engine) quarantineFlushKey(key sqlitestore.V2Key) bool {
	e.flushQuarantineMu.Lock()
	defer e.flushQuarantineMu.Unlock()
	if e.flushQuarantined == nil {
		e.flushQuarantined = make(map[sqlitestore.V2Key]struct{})
	}
	if _, exists := e.flushQuarantined[key]; exists {
		return false
	}
	e.flushQuarantined[key] = struct{}{}
	return true
}

func (e *ApprovalV2Engine) flushQuarantineCount() int {
	e.flushQuarantineMu.Lock()
	defer e.flushQuarantineMu.Unlock()
	return len(e.flushQuarantined)
}

// Only runFlusher calls this in production. Sink I/O never holds a transaction.
// A failed pass waits a full second; nudges cannot shorten that backoff.
func (e *ApprovalV2Engine) flushPass(ctx context.Context) bool {
	if e.config.AuditSink == nil {
		return true
	}
	keys, err := e.config.Store.UnflushedKeysV2(ctx, ap.FlushBatch+e.flushQuarantineCount())
	if err != nil {
		e.config.Logger.Printf("approval flush list: %v", approvalReadError(err))
		return true
	}
	for _, key := range keys {
		if ctx.Err() != nil {
			return true
		}
		if e.isFlushQuarantined(key) {
			continue
		}
		row, err := e.config.Store.ReadV2(ctx, key)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || IsApprovalBusy(err) {
				e.config.Logger.Printf("approval flush read: %v", approvalReadError(err))
				return true
			}
			if e.quarantineFlushKey(key) {
				e.config.Logger.Printf("approval flush read (quarantined key=%s/%s): %v", key.ClientID, key.RequestID, approvalReadError(err))
			}
			continue
		}
		h := row.Record.Header
		for _, event := range h.Outbox {
			if ctx.Err() != nil {
				return true
			}
			metadata := hostedApprovalMetadata(key, h, event)
			if err := e.config.AuditSink.Call(ctx, signerkit.AuditCall{Time: e.now().Wall, Lifecycle: "approval-" + metadata.Transition, Approval: &metadata}); err != nil {
				e.config.Logger.Print("approval audit sink unavailable")
				return true
			}
		}
		if len(h.Outbox) == 0 {
			continue
		}
		if _, _, err := e.mutate(ctx, key, ap.Flush{Through: h.OutboxSeq}, ap.Inputs{}); err != nil {
			e.config.Logger.Printf("approval Flush: %v", err)
			return true
		}
	}
	if err := e.flushLegacyAudit(ctx); err != nil {
		e.config.Logger.Print("legacy audit delivery failed")
		return true
	}
	return false
}

func hostedApprovalMetadata(key sqlitestore.V2Key, h ap.R1Header, event ap.OutboxEvent) ap.AuditMetadata {
	transition := event.Kind
	if event.Detail != "" {
		transition += "{" + event.Detail + "}"
	}
	if event.Operator != "" {
		transition += "{operator:" + event.Operator + "}"
	}
	if event.NoiseDropped != 0 {
		transition += "{noise_dropped:" + strconv.FormatUint(event.NoiseDropped, 10) + "}"
	}
	recordKey := ap.HostedRecordKey(key.ClientID, key.SubPrincipal, key.RequestID)
	metadata := ap.AuditMetadata{
		Kind: h.Kind, RequestID: h.RequestID, Principal: h.Principal, PlanHash: h.PlanHash,
		RationaleRedacted: h.RationaleRedacted, RationaleOrigin: h.RationaleOrigin,
		Transition: transition, Decision: event.Decision, Assist: event.Assist,
		DecidedBy: event.DecidedBy, Replay: event.Replay, EventKey: ap.EventKey(recordKey, event.Seq),
	}
	if event.Kind == ap.EventDecision && h.Decision != nil {
		at := h.Decision.DecidedAt
		metadata.DecidedAt = &at
	}
	if event.Kind == ap.EventFinalReport && h.FinalReport != nil {
		metadata.Execution = &ap.AuditExecution{State: ap.ExecutionFinal, Class: h.FinalReport.Class, ClientReported: true}
	}
	return metadata
}

// Cached deadlines belong to the previous settings and cannot select startup work.
func (e *ApprovalV2Engine) reconcileStartup(ctx context.Context) error {
	var cursor *sqlitestore.V2Key
	var result error
	futureDated := 0
	for {
		rows, err := e.startupRows(ctx, cursor)
		if err != nil {
			return errors.Join(result, err)
		}
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			rec, err := ap.DecodeR1(row.RecordJSON)
			row.RecordJSON = nil
			if err != nil || row.Key != (sqlitestore.V2Key{ClientID: rec.Header.Principal, SubPrincipal: rec.Header.SubPrincipal, RequestID: rec.Header.RequestID}) {
				result = errors.Join(result, &ap.CodeError{Code: ap.CodeRecordCorrupt})
				continue
			}
			now := e.now()
			if hostedFutureDated(rec, now, e.config.Settings) {
				futureDated++
			}
			work := ap.Next(rec, now, e.epoch, e.config.Settings, e.grantLive(rec))
			if !work.Clock && !work.Shed && !work.Delete && !approvalProjectionChanged(row, e.view(rec, now), work.DueAt) {
				continue
			}
			if err := e.reconcileRow(ctx, row.Key, false, false); err != nil && !isMissingApproval(err) {
				result = errors.Join(result, err)
			}
		}
		if len(rows) < ap.FlushBatch {
			e.setFutureDatedStartup(futureDated)
			return result
		}
		next := rows[len(rows)-1].Key
		cursor = &next
	}
}

// Release the connection before decoding: startup must not monopolize the
// single-connection store while the flusher and ordinary readers make progress.
func (e *ApprovalV2Engine) startupRows(ctx context.Context, cursor *sqlitestore.V2Key) ([]*sqlitestore.V2Row, error) {
	tx, err := e.config.Store.BeginV2(ctx)
	if err != nil {
		return nil, approvalReadError(err)
	}
	defer tx.Rollback()
	query := `SELECT client_id,sub_principal,request_id,record_json,view_status,class,next_due_at FROM approvals_v2`
	var args []any
	if cursor != nil {
		query += ` WHERE (client_id,sub_principal,request_id)>(?,?,?)`
		args = append(args, cursor.ClientID, cursor.SubPrincipal, cursor.RequestID)
	}
	query += ` ORDER BY client_id,sub_principal,request_id LIMIT ?`
	args = append(args, ap.FlushBatch)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, approvalTransactionError(err)
	}
	defer rows.Close()
	var result []*sqlitestore.V2Row
	for rows.Next() {
		row := new(sqlitestore.V2Row)
		var due sql.NullInt64
		if err := rows.Scan(&row.Key.ClientID, &row.Key.SubPrincipal, &row.Key.RequestID, &row.RecordJSON, &row.ViewStatus, &row.Class, &due); err != nil {
			return nil, approvalTransactionError(err)
		}
		if due.Valid {
			at := time.Unix(due.Int64, 0).UTC()
			row.NextDueAt = &at
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, approvalTransactionError(err)
	}
	return result, nil
}

func (e *ApprovalV2Engine) approvalKeys(ctx context.Context, query string, args ...any) ([]sqlitestore.V2Key, error) {
	tx, err := e.config.Store.BeginV2(ctx)
	if err != nil {
		return nil, approvalReadError(err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, approvalTransactionError(err)
	}
	defer rows.Close()
	var keys []sqlitestore.V2Key
	for rows.Next() {
		var key sqlitestore.V2Key
		if err := rows.Scan(&key.ClientID, &key.SubPrincipal, &key.RequestID); err != nil {
			return nil, approvalTransactionError(err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, approvalTransactionError(err)
	}
	return keys, nil
}

// StartOrdinaryWorkers transfers ownership of engine and its assist pool to the
// server. Call before serving; Close joins them before the caller closes SQLite.
// Effects use an independent context so HTTP shutdown cannot look like failure.
func (s *Server) StartOrdinaryWorkers(engine *ApprovalV2Engine) error {
	s.ordinaryMu.Lock()
	defer s.ordinaryMu.Unlock()
	if engine == nil {
		return errors.New("hosted: approval engine is required")
	}
	if s.ordinaryClosed {
		return errors.New("hosted: ordinary workers are closed")
	}
	if s.ordinaryEngine != nil {
		return errors.New("hosted: ordinary workers already started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.ordinaryEngine, s.ordinaryCancel, s.ordinaryJoined = engine, cancel, make(chan struct{})
	go func() {
		defer close(s.ordinaryJoined)
		if err := engine.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			s.Logger.Printf("approval worker stopped: %v", err)
		}
	}()
	return nil
}

// currentOrdinaryEngine takes a snapshot without holding the server lock during I/O.
func (s *Server) currentOrdinaryEngine() *ApprovalV2Engine {
	s.ordinaryMu.Lock()
	defer s.ordinaryMu.Unlock()
	if s.ordinaryClosed || s.ordinaryEngine == nil {
		return nil
	}
	select {
	case <-s.ordinaryJoined:
		return nil
	default:
		return s.ordinaryEngine
	}
}

func (s *Server) closeOrdinaryWorkers() {
	s.ordinaryClose.Do(func() {
		s.ordinaryMu.Lock()
		s.ordinaryClosed = true
		engine, cancel, joined := s.ordinaryEngine, s.ordinaryCancel, s.ordinaryJoined
		s.ordinaryMu.Unlock()
		if engine == nil {
			return
		}
		// Cancel callbacks as well as providers: a callback may be retrying busy BEGIN.
		engine.assistMu.Lock()
		engine.assistCancel()
		engine.assistMu.Unlock()
		cancel()
		if engine.config.AssistPool != nil {
			engine.config.AssistPool.Close()
		}
		engine.assistJobs.Wait()
		<-joined
	})
}

func (e *ApprovalV2Engine) startAssist(key sqlitestore.V2Key, rec ap.R1) {
	if e.config.AssistPool == nil || rec.Header.Assist != nil || rec.Payload == nil {
		return
	}
	e.assistMu.Lock()
	if e.assistContext.Err() != nil {
		e.assistMu.Unlock()
		return
	}
	e.assistJobs.Add(1)
	e.assistMu.Unlock()
	defer e.assistJobs.Done()
	input, inputErr := e.config.AssistInputBuilder.BuildAssistInput(rec.Payload.Plan)
	assessor := e.config.Assessor
	if inputErr != nil {
		assessor = nil
		input = assist.Input{}
	}
	outcome := e.config.AssistPool.TrySubmit(e.assistContext, assessor, input, rec.Header.AssistDeadline, func(snapshot assist.Snapshot) {
		if inputErr != nil && snapshot.Reason == assist.ReasonFailed {
			snapshot.Reason = assist.ReasonRedaction
		}
		e.finishAssist(key, rec.Header.AssistDeadline, snapshot)
	})
	if outcome == assist.Full {
		e.finishAssist(key, rec.Header.AssistDeadline, assist.Snapshot{Reason: assist.ReasonBusy})
	}
}

// Retry only a definite busy BEGIN, retaining the single provider result.
func (e *ApprovalV2Engine) finishAssist(key sqlitestore.V2Key, deadline time.Time, snapshot assist.Snapshot) {
	for backoff := 250 * time.Millisecond; e.assistContext.Err() == nil && e.now().Wall.Before(deadline); backoff = min(backoff*2, 2*time.Second) {
		_, _, err := e.mutate(e.assistContext, key, ap.AssistDone{Result: snapshot.Result, Unavailable: snapshot.Reason}, ap.Inputs{})
		if err == nil || e.assistContext.Err() != nil {
			return
		}
		var coded *ap.CodeError
		if !errors.As(err, &coded) || coded.Code != ap.CodeBusy {
			e.config.Logger.Printf("approval assist commit: %v", err)
			return
		}
		timer := time.NewTimer(min(backoff, deadline.Sub(e.now().Wall)))
		select {
		case <-e.assistContext.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Drain waits for queued process diagnostics before exit, bounded by ctx.
// It never closes the process writer or interrupts a blocking write.
func (s *ProcessAuditSink) Drain(ctx context.Context) error {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		busy := s.busy
		s.mu.Unlock()
		if !busy {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
