package sqlitestore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"

	// Register the CGO-free SQLite driver under the name "sqlite".
	// modernc.org/sqlite is a pure-Go transpilation of upstream
	// SQLite — slower than the CGO build but cross-compile-friendly
	// (no host C toolchain required for `GOOS=linux GOARCH=amd64
	// go build`).
	moderncsqlite "modernc.org/sqlite"
)

// The schema lives in store/migrations.go as a versioned, append-only
// migration ledger applied by runMigrations on Open. v2.0 shipped one
// CREATE-TABLE-IF-NOT-EXISTS string with a "drop + recreate" story; v2
// (Tier 3) replaces that with a real migration runner so the
// multi-operator + auth-backend tables can land additively without
// losing the existing requests data.

// pollInterval is how often WaitForResolution re-reads the row. 100ms
// is a deliberate compromise: tight enough that approvals feel near-
// instant to the human, loose enough that 100 concurrent waiters
// generate only ~1000 reads/sec on a SQLite that handles tens of
// thousands. v2.1 should replace this with a per-row channel wakeup.
const pollInterval = 100 * time.Millisecond

const (
	maxPendingGlobal    = 1000
	maxPendingPerClient = 100
)

// liveV2Predicate reads authoritative slots. The cached class only leaves out
// what its approval has settled: an enrollment gets no mint and no report, so its
// slots would look open for good.
const liveV2Predicate = `(decision_status IS NULL OR (decision_status = 'approved' AND class <> 'settled' AND mint_state IN ('none','bytes') AND final_class IS NULL))`

// memoryDBSeq gives each Open(":memory:") call a private shared-cache URI.
// Shared cache keeps the schema visible if the driver ever uses another
// connection; the unique name prevents two independent stores in one process
// from accidentally sharing state.
var memoryDBSeq atomic.Uint64

func init() {
	// SQLite's built-in length functions can enforce the byte bound through a
	// BLOB cast, but SQLite deliberately accepts arbitrary byte strings as TEXT.
	// Policy identities are a trust-boundary value, so migration 6 adds this
	// deterministic CHECK helper to close valid-UTF-8 and NUL as schema
	// properties as well as Go validation properties.
	moderncsqlite.MustRegisterDeterministicScalarFunction("policy_valid_identity", 1, func(_ *moderncsqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		if len(args) != 1 {
			return int64(0), nil
		}
		var value string
		switch typed := args[0].(type) {
		case string:
			value = typed
		case []byte:
			value = string(typed)
		default:
			return int64(0), nil
		}
		if value == "" || len(value) > 128 || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
			return int64(0), nil
		}
		return int64(1), nil
	})
}

// DB is the SQLite-backed Store. It wraps *sql.DB; all methods are
// safe for concurrent use (sql.DB is, and our SQL is bounded queries
// only — no transactions that span calls).
type DB struct {
	// db is immutable after Open. database/sql permits Close concurrently with
	// queries; keeping the pointer stable avoids the data race/nil panic caused
	// by clearing it while another method was loading it.
	db *sql.DB
	// keepAlive holds one idle connection open on shared-cache :memory: stores
	// so database/sql dropping db's sole pooled connection after a canceled
	// query never drops SQLite's shared-cache refcount to zero and destroys the
	// in-memory database mid-test. Nil for file-backed stores.
	keepAlive *sql.DB
	closeOnce sync.Once
	closeErr  error
	damagedV2 atomic.Pointer[func(V2Key, error)]
}

// Open opens (or creates) a SQLite database at path and runs every
// pending schema migration (see store/migrations.go). Path may be ":memory:"
// for tests. File-backed stores use WAL so concurrent readers don't block the
// writer. SQLite cannot use WAL for a purely in-memory database, so that mode
// gets a private shared-cache URI and a single pooled connection instead; it is
// safe for concurrent callers but serializes their database work. busy_timeout
// is set to 5s in both modes to absorb transient lock contention without
// surfacing SQLITE_BUSY errors to handlers.
//
// Open is idempotent with respect to schema: re-opening an already-
// migrated database re-runs runMigrations, which finds every version
// already recorded in schema_migrations and applies nothing. Calling
// Open twice against the same path is a safe no-op on the second call.
func Open(path string) (*DB, error) {
	return openSQLite(path, true, true, true)
}

// OpenExisting opens an existing SQLite database without creating the file or
// applying migrations. It is the maintenance-mode entry point: callers first
// perform read-only schema and authority-binding verification, then may use the
// returned handle for explicitly authorized maintenance writes. In particular,
// this open path does not request a journal-mode transition, which itself can
// mutate an otherwise unverified database.
func OpenExisting(path string) (*DB, error) {
	if path == ":memory:" {
		return nil, errors.New("open existing sqlite: in-memory database is not an existing file")
	}
	return openSQLite(path, false, false, false)
}

func openSQLite(path string, create, migrate, setWAL bool) (*DB, error) {
	if path == "" {
		return nil, errors.New("open sqlite: empty path")
	}
	if path != ":memory:" {
		if strings.ContainsAny(path, "%?#\x00") {
			return nil, fmt.Errorf("open sqlite: path contains a reserved URI delimiter")
		}
		absPath, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve sqlite path %s: %w", path, err)
		}
		path = absPath
		before, lstatErr := os.Lstat(path)
		flags := os.O_RDWR
		switch {
		case lstatErr == nil:
			if before.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("sqlite path %s is a symbolic link", path)
			}
		case errors.Is(lstatErr, os.ErrNotExist):
			if !create {
				return nil, fmt.Errorf("open existing sqlite %s: %w", path, os.ErrNotExist)
			}
			flags |= os.O_CREATE | os.O_EXCL
		default:
			return nil, fmt.Errorf("inspect sqlite path %s: %w", path, lstatErr)
		}
		f, err := os.OpenFile(path, flags, 0o600)
		if err != nil && create && flags&os.O_EXCL != 0 && errors.Is(err, os.ErrExist) {
			// Another first opener won O_EXCL after our Lstat. Open the exact
			// path it published and let BEGIN IMMEDIATE serialize/recheck the
			// migration ledger below.
			f, err = os.OpenFile(path, os.O_RDWR, 0)
		}
		if err != nil {
			return nil, fmt.Errorf("open %s securely: %w", path, err)
		}
		info, statErr := f.Stat()
		after, afterErr := os.Lstat(path)
		closeErr := f.Close()
		if statErr != nil {
			return nil, fmt.Errorf("stat %s: %w", path, statErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close %s after permission check: %w", path, closeErr)
		}
		if afterErr != nil {
			return nil, fmt.Errorf("reinspect sqlite path %s: %w", path, afterErr)
		}
		if after.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, after) {
			return nil, fmt.Errorf("sqlite path %s changed or became a symbolic link during open", path)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("sqlite path %s is not a regular file", path)
		}
		if mode := info.Mode().Perm(); mode&0o077 != 0 {
			return nil, fmt.Errorf("sqlite file %s has insecure mode %#o (group/world bits must be off)", path, mode)
		}
	}
	// modernc.org/sqlite accepts a DSN with `_pragma` query params. The secure
	// preflight above closes its checked descriptor before database/sql opens
	// the same absolute path, so the containing directory remains part of the
	// trust boundary: deployments must keep it non-writable by other users. The
	// deploy script provisions a service-private state directory and refuses
	// symlinks before ownership/permission maintenance.
	// for one-shot startup configuration. We set:
	//   journal_mode=WAL      — concurrent readers + one writer.
	//   busy_timeout=5000     — wait up to 5s on a locked DB before
	//                            failing with SQLITE_BUSY.
	//   foreign_keys=on       — defensive; we don't use FKs yet but
	//                            future schema may.
	dsn := fmt.Sprintf("file:%s?mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)&_pragma=recursive_triggers(on)", path)
	if setWAL {
		dsn += "&_pragma=journal_mode(WAL)"
	}
	memory := path == ":memory:"
	if memory {
		name := memoryDBSeq.Add(1)
		dsn = fmt.Sprintf("file:sshgate-memory-%d?mode=memory&cache=shared&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)&_pragma=recursive_triggers(on)", name)
	}
	dsn += "&_pragma=synchronous(FULL)"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	var keepAlive *sql.DB
	if memory {
		// A single durable pooled connection makes :memory: semantics honest:
		// every method sees the same database for this DB's lifetime.
		d.SetMaxOpenConns(1)
		d.SetMaxIdleConns(1)
		// Pin one idle handle to the same shared-cache memory DB so a canceled
		// query discarding d's connection never destroys the database.
		keepAlive, err = sql.Open("sqlite", dsn)
		if err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("open %s keepalive: %w", path, err)
		}
		keepAlive.SetMaxOpenConns(1)
		keepAlive.SetMaxIdleConns(1)
		if err := pingSQLite(keepAlive); err != nil {
			_ = keepAlive.Close()
			_ = d.Close()
			return nil, fmt.Errorf("ping %s keepalive: %w", path, err)
		}
	}
	if err := pingSQLite(d); err != nil {
		if keepAlive != nil {
			_ = keepAlive.Close()
		}
		_ = d.Close()
		return nil, fmt.Errorf("ping %s: %w", path, err)
	}
	if migrate {
		if err := runMigrations(d); err != nil {
			if keepAlive != nil {
				_ = keepAlive.Close()
			}
			_ = d.Close()
			return nil, fmt.Errorf("apply migrations: %w", err)
		}
	}
	return &DB{db: d, keepAlive: keepAlive}, nil
}

func pingSQLite(database *sql.DB) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := database.Ping()
		if err == nil {
			return nil
		}
		var sqliteError *moderncsqlite.Error
		if !errors.As(err, &sqliteError) || (sqliteError.Code()&0xff != 5 && sqliteError.Code()&0xff != 6) || time.Now().After(deadline) {
			return err
		}
		// Connection initialization may need the journal-mode write lock before
		// busy_timeout has taken effect. A simultaneous first opener holds it only
		// briefly while publishing WAL/migrations, so retry that narrow SQLite
		// BUSY/LOCKED window on a fresh pooled connection.
		time.Sleep(10 * time.Millisecond)
	}
}

// Close closes the underlying *sql.DB. It is safe to race with database
// operations and with other Close calls. The first call performs the close;
// every caller receives that same result. Operations that start after closure
// return database/sql's closed-handle error rather than panicking.
func (s *DB) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		err := s.db.Close()
		if s.keepAlive != nil {
			err = errors.Join(err, s.keepAlive.Close())
		}
		s.closeErr = err
	})
	return s.closeErr
}

// insertRequestSQL checks the machine client and the queue in the statement that
// stores the row, so neither can change in between. The + keeps SQLite off
// idx_requests_client, where it would read the client's whole history to count
// its few pending rows.
const insertRequestSQL = `
		INSERT INTO requests (request_id, status, client_id, commands, signatures, created_at, resolved_at, approved_by, required_approvals, request_expires_at, terminal_reason)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL
		WHERE NOT EXISTS (` + callerRefusedSQL + `) AND (? <> ? OR (
			((SELECT COUNT(*) FROM requests WHERE status = ?) +
			 (SELECT COUNT(*) FROM approvals_v2 WHERE ` + liveV2Predicate + `)) < ?
			AND ((SELECT COUNT(*) FROM requests WHERE status = ? AND +client_id = ?) +
			 (SELECT COUNT(*) FROM approvals_v2 WHERE client_id = ? AND ` + liveV2Predicate + `)) < ?
		))
	`

// Insert implements Store.Insert. The UNIQUE constraint on request_id
// surfaces a duplicate insert as ErrDuplicateID; other errors wrap
// the underlying driver message.
func (s *DB) Insert(ctx context.Context, r *store.Request) error {
	if r == nil {
		return errors.New("store: Insert: nil request")
	}
	if r.RequestID == "" {
		return errors.New("store: Insert: empty request_id")
	}
	if !r.Status.IsValid() {
		return fmt.Errorf("store: Insert: invalid status %q", r.Status)
	}
	if len(r.Commands) == 0 {
		return errors.New("store: Insert: empty commands")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	expiresAt := r.ExpiresAt
	if (expiresAt == nil || expiresAt.IsZero()) && r.Status == store.StatusPending {
		deadline := r.CreatedAt.Add(24 * time.Hour)
		expiresAt = &deadline
	}
	// RequiredApprovals defaults to 1 at the column level; mirror that
	// here so a zero-valued Request (the common handler path, which
	// does not set the field) stores a sane non-zero N rather than 0,
	// which would mean "approved with no votes". This is a non-null
	// fallback, NOT a policy claim — callers that want a different N
	// set the field (or call SetRequiredApprovals) explicitly.
	reqApprovals := r.RequiredApprovals
	if reqApprovals <= 0 {
		reqApprovals = 1
	}
	res, err := s.db.ExecContext(ctx, insertRequestSQL,
		r.RequestID, string(r.Status), r.ClientID, string(r.Commands),
		nullableString(r.Signatures), r.CreatedAt.Unix(),
		nullableTime(r.ResolvedAt), nullableEmpty(r.ApprovedBy), reqApprovals, nullableTime(expiresAt),
		r.ClientID, r.ClientTokenSHA256,
		string(r.Status), string(store.StatusPending), string(store.StatusPending), maxPendingGlobal,
		string(store.StatusPending), r.ClientID, r.ClientID, maxPendingPerClient,
	)
	if err != nil {
		// modernc.org/sqlite surfaces unique-violation as a generic
		// error with "UNIQUE constraint failed" in the message. We
		// match on the substring rather than the driver-specific
		// error code so the check survives driver upgrades.
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("%w: %s", store.ErrDuplicateID, r.RequestID)
		}
		return fmt.Errorf("insert: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("insert rows affected: %w", err)
	}
	if rows == 0 {
		// First of all reasons: a client that is shut out learns nothing else.
		// The answer can't have changed since the statement, as a revocation is
		// final and a replaced token never comes back.
		var one int
		err := s.db.QueryRowContext(ctx, callerRefusedSQL, r.ClientID, r.ClientTokenSHA256).Scan(&one)
		if err == nil {
			return store.ErrClientRevoked
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check rejected insert: %w", err)
		}
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE request_id = ?`, r.RequestID).Scan(&exists); err != nil {
			return fmt.Errorf("check rejected insert: %w", err)
		}
		if exists != 0 {
			return fmt.Errorf("%w: %s", store.ErrDuplicateID, r.RequestID)
		}
		return fmt.Errorf("%w: global=%d per_client=%d", store.ErrQueueFull, maxPendingGlobal, maxPendingPerClient)
	}
	return nil
}

// GetByID implements Store.GetByID.
func (s *DB) GetByID(ctx context.Context, id string) (*store.Request, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT request_id, status, client_id, commands, signatures, created_at, resolved_at, approved_by, required_approvals, request_expires_at, terminal_reason
		FROM requests WHERE request_id = ?
	`, id)
	r, err := scanRequest(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("get %s: %w", id, err)
	}
	return r, nil
}

// UpdateStatus implements Store.UpdateStatus. Updates only fire when
// the current status is pending; subsequent calls are no-ops (the
// row simply isn't updated). This is the idempotency hook the
// timeout path relies on.
func (s *DB) UpdateStatus(ctx context.Context, id string, status store.Status, signatures []byte, approvedBy string) error {
	if !status.IsValid() {
		return fmt.Errorf("store: UpdateStatus: invalid status %q", status)
	}
	now := time.Now().UTC().Unix()
	res, err := s.db.ExecContext(ctx, `
		UPDATE requests
		SET status = ?, signatures = ?, resolved_at = ?, approved_by = ?
		WHERE request_id = ? AND status = ?
		  AND NOT EXISTS (
			SELECT 1 FROM approvals
			WHERE request_id = ? AND audited = 0
		  )
	`,
		string(status), nullableString(signatures), now,
		nullableEmpty(approvedBy), id, string(store.StatusPending), id,
	)
	if err != nil {
		return fmt.Errorf("update %s: %w", id, err)
	}
	// We don't surface "no rows affected" as an error: that's the
	// idempotent path. Callers that care can read with GetByID
	// after the update.
	_, _ = res.RowsAffected()
	return nil
}

// WaitForResolution implements Store.WaitForResolution. v2.0 uses a
// polling loop; v2.1 should swap in a per-id channel.
func (s *DB) WaitForResolution(ctx context.Context, id string, timeout time.Duration) (*store.Request, error) {
	deadline := time.Now().Add(timeout)
	// First read: cheap fast path. If the row is already non-pending
	// we return immediately without entering the sleep loop.
	r, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.Status != store.StatusPending {
		return r, nil
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			r, err := s.GetByID(ctx, id)
			if err != nil {
				return nil, err
			}
			if r.Status != store.StatusPending {
				return r, nil
			}
			if time.Now().After(deadline) {
				// Return the current (pending) row; the handler
				// decides whether to mark it as timed-out.
				return r, nil
			}
		}
	}
}

// ListPending implements Store.ListPending.
func (s *DB) ListPending(ctx context.Context) ([]*store.Request, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT request_id, status, client_id, commands, signatures, created_at, resolved_at, approved_by, required_approvals, request_expires_at, terminal_reason
		FROM requests WHERE status = ? ORDER BY created_at ASC, request_id ASC
	`, string(store.StatusPending))
	if err != nil {
		return nil, fmt.Errorf("list pending: %w", err)
	}
	defer rows.Close()
	return scanRequests(rows)
}

// ListPendingPage is an optional bounded extension used by the shipped human
// UI. It leaves Store.ListPending source-compatible for external stores while
// preventing the SQLite-backed HTTP response from materializing an unbounded
// queue. limit is capped at 101 so callers can fetch one look-ahead row.
func (s *DB) ListPendingPage(ctx context.Context, limit, offset int) ([]*store.Request, error) {
	if limit <= 0 || limit > 101 {
		limit = 101
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT request_id, status, client_id, commands, signatures, created_at, resolved_at, approved_by, required_approvals, request_expires_at, terminal_reason
		FROM requests WHERE status = ? ORDER BY created_at ASC, request_id ASC LIMIT ? OFFSET ?
	`, string(store.StatusPending), limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list pending page: %w", err)
	}
	defer rows.Close()
	return scanRequests(rows)
}

// CountPendingV1 returns the number of legacy v1 requests currently in pending
// status using a plain read. Hosted deny-all uses this to warn admins when
// legacy v1 items remain for individual cancel.
func (s *DB) CountPendingV1(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE status = ?`, string(store.StatusPending)).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count pending v1: %w", err)
	}
	return count, nil
}

// RecentAudit implements Store.RecentAudit.
func (s *DB) RecentAudit(ctx context.Context, limit int) ([]*store.Request, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT request_id, status, client_id, commands, signatures, created_at, resolved_at, approved_by, required_approvals, request_expires_at, terminal_reason
		FROM requests ORDER BY created_at DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent audit: %w", err)
	}
	defer rows.Close()
	return scanRequests(rows)
}

// scanRequest decodes one row from a *sql.Row or *sql.Rows.
// The two callers (GetByID, scanRequests) both want the same shape.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanRequest(s rowScanner) (*store.Request, error) {
	var (
		r              store.Request
		statusStr      string
		signatures     sql.NullString
		createdUnix    int64
		resolvedUnix   sql.NullInt64
		approvedBy     sql.NullString
		commands       string
		reqApprovals   int
		expiresUnix    sql.NullInt64
		terminalReason sql.NullString
	)
	if err := s.Scan(&r.RequestID, &statusStr, &r.ClientID, &commands, &signatures, &createdUnix, &resolvedUnix, &approvedBy, &reqApprovals, &expiresUnix, &terminalReason); err != nil {
		return nil, err
	}
	if expiresUnix.Valid {
		t := time.Unix(expiresUnix.Int64, 0).UTC()
		r.ExpiresAt = &t
	}
	r.TerminalReason = terminalReason.String
	r.RequiredApprovals = reqApprovals
	r.Status = store.Status(statusStr)
	r.Commands = []byte(commands)
	if signatures.Valid {
		r.Signatures = []byte(signatures.String)
	}
	r.CreatedAt = time.Unix(createdUnix, 0).UTC()
	if resolvedUnix.Valid {
		t := time.Unix(resolvedUnix.Int64, 0).UTC()
		r.ResolvedAt = &t
	}
	if approvedBy.Valid {
		r.ApprovedBy = approvedBy.String
	}
	return &r, nil
}

func scanRequests(rows *sql.Rows) ([]*store.Request, error) {
	var out []*store.Request
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// nullableString returns a sql.NullString that's invalid when b is
// empty. SQLite stores NULL rather than the empty string so absence
// can be distinguished from "explicitly empty" downstream.
func nullableString(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

func nullableEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullableTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC().Unix()
}

// nowUnix is the single clock source for store-internal writes
// (migration timestamps, vote timestamps when the caller leaves them
// zero). UTC seconds, matching every other stored time column.
func nowUnix() int64 {
	return time.Now().UTC().Unix()
}

// isUniqueConstraintErr matches the modernc.org/sqlite UNIQUE
// violation message. The driver doesn't export a typed error, so a
// substring match is the documented workaround.
func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	return containsCI(err.Error(), "UNIQUE constraint failed")
}

// containsCI is a tiny lowercase-substring check that avoids pulling
// in strings just for one substring test. It is case-insensitive only
// for ASCII (which is all SQLite's error messages contain).
func containsCI(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(haystack) < len(needle) {
		return false
	}
	// Case-insensitive ASCII scan.
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			a := haystack[i+j]
			b := needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// Compile-time interface check.
var _ store.Store = (*DB)(nil)
