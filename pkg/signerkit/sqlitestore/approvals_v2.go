package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// V2Key is the hosted approval identity. SubPrincipal may be empty.
type V2Key struct{ ClientID, SubPrincipal, RequestID string }

// V2Projection supplies the engine's already captured time and policy. PutV2
// derives all columns itself; callers cannot supply inconsistent slot facts.
type V2Projection struct {
	Now       ap.Now
	Epoch     string
	Settings  ap.Settings
	GrantLive bool
}

// V2Row contains committed state and its worker-maintained caches. Reads never
// advance the lifecycle, even if a deadline has passed.
type V2Row struct {
	Key          V2Key
	Record       ap.R1
	RecordJSON   []byte
	ViewStatus   string
	Class        ap.RecordClass
	NextDueAt    *time.Time
	RecordHandle string
}

// V2Cursor continues a client's listing, oldest first, with request ID breaking
// ties at the same created_at second. It is scoped by ListV2's client and sub.
type V2Cursor struct {
	CreatedAt time.Time
	RequestID string
}

// V2Counts is the admission snapshot under the caller's write lock.
type V2Counts struct{ Full, All int64 }

// V2MetricsSummary is the plain WAL read snapshot of approvals_v2 for E59
// hosted structured queue metrics (never takes a write transaction).
type V2MetricsSummary struct {
	Pending              int64
	Approved             int64
	Denied               int64
	Canceled             int64
	Expired              int64
	Error                int64
	OldestPendingAt      *time.Time
	Live                 int64
	AwaitingReport       int64
	Settled              int64
	Shed                 int64
	Full                 int64
	Total                int64
	ClockSkewMints       int64
	OutboxBacklog        int64
	OldestOutboxAnchorAt *time.Time
}

var ErrV2AmbiguousHandle = errors.New("sqlitestore: ambiguous approval handle")

// BeginV2 takes SQLite's BEGIN IMMEDIATE lock. The caller owns Commit/Rollback
// and must use only the in-transaction primitives until it releases the lock.
func (s *DB) BeginV2(ctx context.Context) (*sql.Tx, error) { return s.db.BeginTx(ctx, nil) }

func keyV2(rec ap.R1) V2Key {
	return V2Key{rec.Header.Principal, rec.Header.SubPrincipal, rec.Header.RequestID}
}

// PutV2 upserts a validated canonical record and its derived columns atomically.
// It does not apply Clock; the engine must do that before persisting a command.
func (s *DB) PutV2(ctx context.Context, tx *sql.Tx, key V2Key, rec ap.R1, projection V2Projection) error {
	if tx == nil {
		return errors.New("sqlitestore: PutV2 requires a transaction")
	}
	if key != keyV2(rec) {
		return errors.New("sqlitestore: approval key does not match record")
	}
	data, err := ap.EncodeR1(rec)
	if err != nil {
		return err
	}
	settings := projection.Settings
	settings.Hosted = true
	view := ap.View(rec, projection.Now, projection.Epoch, settings, projection.GrantLive)
	work := ap.Next(rec, projection.Now, projection.Epoch, settings, projection.GrantLive)
	h := rec.Header
	var decision, decidedAt, mintReason, lastEnd, final any
	if h.Decision != nil {
		decision, decidedAt = string(h.Decision.Status), h.Decision.DecidedAt.Unix()
	}
	mint := "none"
	if h.Mint != nil {
		mint, mintReason = "error", h.Mint.Reason
		if h.Mint.State == ap.MintSignatures {
			mint, mintReason = "erased", nil
			if rec.Payload != nil && len(rec.Payload.Signatures) > 0 {
				mint = "bytes"
			}
		}
	}
	if end, ok := ap.LastEnd(rec); ok {
		lastEnd = end.Unix()
	}
	if h.FinalReport != nil {
		final = string(h.FinalReport.Class)
	}
	payloadBytes := 0
	if rec.Payload != nil {
		payload, err := ap.Canonical(rec.Payload)
		if err != nil {
			return err
		}
		payloadBytes = len(payload)
	}
	status := string(view.ApprovalStatus)
	if view.ExecutionStatus != ap.ExecutionNone && view.ExecutionStatus != ap.ExecutionNotApplicable {
		status = string(view.ExecutionStatus)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO approvals_v2 (
 client_id, sub_principal, request_id, record_json, decision_status, decided_at,
 mint_state, mint_error_reason, last_window_end, claim_count, final_class,
 audited_complete, shed, payload_bytes, submit_not_after, created_at, request_expires_at,
 view_status, class, next_due_at, record_handle
 ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(client_id,sub_principal,request_id) DO UPDATE SET
 record_json=excluded.record_json, decision_status=excluded.decision_status, decided_at=excluded.decided_at,
 mint_state=excluded.mint_state, mint_error_reason=excluded.mint_error_reason, last_window_end=excluded.last_window_end,
 claim_count=excluded.claim_count, final_class=excluded.final_class, audited_complete=excluded.audited_complete,
 shed=excluded.shed, payload_bytes=excluded.payload_bytes, submit_not_after=excluded.submit_not_after,
 created_at=excluded.created_at, request_expires_at=excluded.request_expires_at, view_status=excluded.view_status,
 class=excluded.class, next_due_at=excluded.next_due_at, record_handle=excluded.record_handle`,
		key.ClientID, key.SubPrincipal, key.RequestID, data, decision, decidedAt, mint, mintReason, lastEnd,
		h.ClaimCount, final, !ap.Unflushed(rec), h.Shed, payloadBytes, h.SubmitNotAfter.Unix(), h.CreatedAt.Unix(),
		h.RequestExpiresAt.Unix(), status, string(view.Class), nullableV2Time(work.DueAt), view.RecordHandle)
	return err
}

func nullableV2Time(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return at.Unix()
}

const selectV2 = `SELECT client_id,sub_principal,request_id,record_json,view_status,class,next_due_at,record_handle FROM approvals_v2`
const keyWhereV2 = ` WHERE client_id=? AND sub_principal=? AND request_id=?`
const orderV2 = `client_id,sub_principal,request_id`

func scanV2(scanner interface{ Scan(...any) error }) (*V2Row, error) {
	row, err := readV2(scanner)
	if err != nil {
		return nil, err
	}
	return row, nil
}

// readV2 is scanV2, but for a damaged row it also returns the key, next to
// CodeRecordCorrupt.
func readV2(scanner interface{ Scan(...any) error }) (*V2Row, error) {
	row := new(V2Row)
	var due any // SQLite keeps a value of the wrong type
	if err := scanner.Scan(&row.Key.ClientID, &row.Key.SubPrincipal, &row.Key.RequestID, &row.RecordJSON,
		&row.ViewStatus, &row.Class, &due, &row.RecordHandle); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	rec, err := ap.DecodeR1(row.RecordJSON)
	if err != nil {
		return &V2Row{Key: row.Key}, err
	}
	if row.Key != keyV2(rec) {
		return &V2Row{Key: row.Key}, &ap.CodeError{Code: ap.CodeRecordCorrupt, Msg: "stored approval key does not match record"}
	}
	row.Record = rec
	switch due := due.(type) {
	case nil:
	case int64:
		at := time.Unix(due, 0).UTC()
		row.NextDueAt = &at
	default:
		return &V2Row{Key: row.Key}, &ap.CodeError{Code: ap.CodeRecordCorrupt, Msg: "stored approval deadline is not a time"}
	}
	return row, nil
}

// GetV2 reads through the caller's transaction, including its uncommitted writes.
func (s *DB) GetV2(ctx context.Context, tx *sql.Tx, key V2Key) (*V2Row, error) {
	if tx == nil {
		return nil, errors.New("sqlitestore: GetV2 requires a transaction")
	}
	return scanV2(tx.QueryRowContext(ctx, selectV2+keyWhereV2, key.ClientID, key.SubPrincipal, key.RequestID))
}

// DeleteV2 removes a row; deletion eligibility belongs to approvalplan and the engine.
func (s *DB) DeleteV2(ctx context.Context, tx *sql.Tx, key V2Key) error {
	if tx == nil {
		return errors.New("sqlitestore: DeleteV2 requires a transaction")
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM approvals_v2`+keyWhereV2, key.ClientID, key.SubPrincipal, key.RequestID)
	return err
}

// Count full rows through the partial index and all rows through a covering
// index so admission never scans record_json blobs.
const countV2SQL = `SELECT
	(SELECT count(*) FROM approvals_v2 INDEXED BY idx_approvals_v2_full WHERE shed = 0),
	(SELECT count(*) FROM approvals_v2)`

// CountV2 counts full and all rows in the same admission transaction as PutV2.
func (s *DB) CountV2(ctx context.Context, tx *sql.Tx) (V2Counts, error) {
	var counts V2Counts
	if tx == nil {
		return counts, errors.New("sqlitestore: CountV2 requires a transaction")
	}
	err := tx.QueryRowContext(ctx, countV2SQL).Scan(&counts.Full, &counts.All)
	return counts, err
}

func (s *DB) ReadV2(ctx context.Context, key V2Key) (*V2Row, error) {
	return scanV2(s.db.QueryRowContext(ctx, selectV2+keyWhereV2, key.ClientID, key.SubPrincipal, key.RequestID))
}

// ByHandleV2 refuses a collision rather than choosing an arbitrary record.
func (s *DB) ByHandleV2(ctx context.Context, handle string) (*V2Row, error) {
	rows, err := s.queryV2(ctx, selectV2+` WHERE record_handle=? LIMIT 2`, handle)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, store.ErrNotFound
	}
	if len(rows) != 1 {
		return nil, ErrV2AmbiguousHandle
	}
	return rows[0], nil
}

const recentDecidedV2SQL = selectV2 + ` WHERE decided_at IS NOT NULL ORDER BY decided_at DESC,` + orderV2 + ` LIMIT ?`

func (s *DB) RecentDecidedV2(ctx context.Context, limit int) ([]*V2Row, error) {
	return s.readableV2(ctx, recentDecidedV2SQL, limit)
}

// ListLiveV2 reads committed approved rows whose cached class is live, ordered
// by last_window_end ascending without advancing Clock (v0.4 SLC-9).
func (s *DB) ListLiveV2(ctx context.Context, limit int) ([]*V2Row, error) {
	return s.readableV2(ctx, selectV2+` WHERE decision_status='approved' AND class='live' ORDER BY last_window_end LIMIT ?`, limit)
}

func (s *DB) ListV2(ctx context.Context, client, sub string, cursor *V2Cursor, limit int) ([]*V2Row, error) {
	query := selectV2 + ` WHERE client_id=? AND sub_principal=?`
	args := []any{client, sub}
	if cursor != nil {
		query += ` AND (created_at,request_id) > (?,?)`
		args = append(args, cursor.CreatedAt.Unix(), cursor.RequestID)
	}
	query += ` ORDER BY created_at,request_id LIMIT ?`
	return s.readableV2(ctx, query, limit, args...)
}

// DueKeysV2 returns the keys of the rows whose deadline has come, longest due
// first, without decoding them: a damaged row must not hide the others. A
// negative limit returns all.
func (s *DB) DueKeysV2(ctx context.Context, now time.Time, limit int) ([]V2Key, error) {
	return s.queryKeysV2(ctx, `SELECT client_id,sub_principal,request_id FROM approvals_v2 WHERE next_due_at<=? ORDER BY next_due_at,`+orderV2+` LIMIT ?`, now.Unix(), limit)
}

const unflushedV2Query = selectV2 + ` WHERE audited_complete=0 ORDER BY next_due_at ASC NULLS LAST,` + orderV2 + ` LIMIT ?`
const unflushedKeysV2Query = `SELECT client_id,sub_principal,request_id FROM approvals_v2 WHERE audited_complete=0 ORDER BY next_due_at ASC NULLS LAST,` + orderV2 + ` LIMIT ?`

func (s *DB) UnflushedV2(ctx context.Context, limit int) ([]*V2Row, error) {
	return s.queryV2(ctx, unflushedV2Query, limitV2(limit))
}

// UnflushedKeysV2 returns the keys of rows with pending audit outbox entries
// without decoding record_json, so one corrupt row cannot stall flushing the
// remaining rows in the batch. Unlike full-row queries, it permits limits
// above 256 (up to 4096) so quarantined corrupt rows at the head of the order
// cannot starve valid unflushed rows behind them.
func (s *DB) UnflushedKeysV2(ctx context.Context, limit int) ([]V2Key, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 4096 {
		limit = 4096
	}
	return s.queryKeysV2(ctx, unflushedKeysV2Query, limit)
}

func (s *DB) queryKeysV2(ctx context.Context, query string, args ...any) ([]V2Key, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]V2Key, 0)
	for rows.Next() {
		var k V2Key
		if err := rows.Scan(&k.ClientID, &k.SubPrincipal, &k.RequestID); err != nil {
			return nil, fmt.Errorf("read approval key: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

func limitV2(limit int) int {
	if limit <= 0 {
		return 100
	}
	if limit > 256 {
		return 256
	}
	return limit
}

// OnDamagedV2 has met called for each damaged row that a list passes over, more
// than once if lists meet it again. met must not use the database.
func (s *DB) OnDamagedV2(met func(V2Key, error)) { s.damagedV2.Store(&met) }

// readableV2 returns the first limit rows of query that can be read; query ends
// in "LIMIT ?" and args are the ones before that. It passes over damaged rows,
// so one of them doesn't take a whole list away, and fewer than limit rows
// still mean that there are no more.
func (s *DB) readableV2(ctx context.Context, query string, limit int, args ...any) ([]*V2Row, error) {
	limit = limitV2(limit)
	rows, err := s.db.QueryContext(ctx, query, append(args, -1)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]*V2Row, 0)
	for len(result) < limit && rows.Next() {
		row, err := readV2(rows)
		var coded *ap.CodeError
		switch {
		case err == nil:
			result = append(result, row)
		case row != nil && errors.As(err, &coded) && coded.Code == ap.CodeRecordCorrupt:
			if met := s.damagedV2.Load(); met != nil {
				(*met)(row.Key, err)
			}
		default:
			return nil, fmt.Errorf("read approval: %w", err)
		}
	}
	return result, rows.Err()
}

func (s *DB) queryV2(ctx context.Context, query string, args ...any) ([]*V2Row, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]*V2Row, 0)
	for rows.Next() {
		row, err := scanV2(rows)
		if err != nil {
			return nil, fmt.Errorf("read approval: %w", err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// MetricsV2 computes E59's per-view, retention-class, cap, clock-skew mint,
// and outbox-backlog aggregates using plain read queries on approvals_v2
// (never BEGIN IMMEDIATE).
func (s *DB) MetricsV2(ctx context.Context) (V2MetricsSummary, error) {
	var m V2MetricsSummary
	var oldestPending sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
SELECT
  COALESCE(SUM(CASE WHEN decision_status IS NULL THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN decision_status = 'approved' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN decision_status = 'denied' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN decision_status = 'canceled' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN decision_status = 'expired' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN decision_status = 'error' THEN 1 ELSE 0 END), 0),
  MIN(CASE WHEN decision_status IS NULL THEN created_at END),
  COALESCE(SUM(CASE WHEN class = 'live' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN class = 'awaiting_report' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN class = 'settled' THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN shed = 1 THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN shed = 0 THEN 1 ELSE 0 END), 0),
  COUNT(*),
  COALESCE(SUM(CASE WHEN mint_state = 'error' AND mint_error_reason = 'clock_skew' THEN 1 ELSE 0 END), 0)
FROM approvals_v2`).Scan(
		&m.Pending, &m.Approved, &m.Denied, &m.Canceled, &m.Expired, &m.Error,
		&oldestPending,
		&m.Live, &m.AwaitingReport, &m.Settled,
		&m.Shed, &m.Full, &m.Total, &m.ClockSkewMints,
	)
	if err != nil {
		return V2MetricsSummary{}, err
	}
	if oldestPending.Valid {
		t := time.Unix(oldestPending.Int64, 0).UTC()
		m.OldestPendingAt = &t
	}

	rows, err := s.db.QueryContext(ctx, `SELECT record_json FROM approvals_v2 WHERE audited_complete = 0`)
	if err != nil {
		return V2MetricsSummary{}, err
	}
	defer rows.Close()
	var oldestOutbox time.Time
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return V2MetricsSummary{}, err
		}
		rec, err := ap.DecodeR1(raw)
		if err != nil || len(rec.Header.Outbox) == 0 {
			continue
		}
		m.OutboxBacklog += int64(len(rec.Header.Outbox))
		anchor := rec.Header.CreatedAt
		if rec.Header.Outbox[0].Seq > 1 && rec.Header.Decision != nil && !rec.Header.Decision.DecidedAt.IsZero() {
			anchor = rec.Header.Decision.DecidedAt
		}
		if !anchor.IsZero() && (oldestOutbox.IsZero() || anchor.Before(oldestOutbox)) {
			oldestOutbox = anchor
		}
	}
	if err := rows.Err(); err != nil {
		return V2MetricsSummary{}, err
	}
	if !oldestOutbox.IsZero() {
		t := oldestOutbox.UTC()
		m.OldestOutboxAnchorAt = &t
	}
	return m, nil
}
