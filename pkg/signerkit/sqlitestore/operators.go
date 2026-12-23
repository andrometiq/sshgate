package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	"time"
)

// operators.go implements the multi-operator + auth-backend half of the
// Store interface added for Tier 3: users, WebAuthn credentials, TOTP
// secrets, sessions, the append-only approvals vote ledger, and the
// per-request required_approvals threshold setter. The requests-table
// half lives in sqlite.go; both share the same *sql.DB and the same
// nullable/duplicate helpers.

// SetRequiredApprovals implements Store.SetRequiredApprovals. It only
// fires on a still-pending row (mirroring UpdateStatus's pending guard)
// so an N change cannot retroactively reopen a resolved request.
func (s *DB) SetRequiredApprovals(ctx context.Context, requestID string, n int) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE requests SET required_approvals = ?
		WHERE request_id = ? AND status = ?
	`, n, requestID, string(store.StatusPending))
	if err != nil {
		return fmt.Errorf("set required_approvals %s: %w", requestID, err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		// Either the row does not exist or it is already resolved. Probe
		// to give the caller the precise sentinel.
		if _, gerr := s.GetByID(ctx, requestID); gerr != nil {
			return gerr // ErrNotFound (or a wrapped infra error)
		}
		// Row exists but is non-pending: setting N on a resolved request
		// is a no-op, not an error (consistent with UpdateStatus's
		// idempotent no-op on resolved rows).
	}
	return nil
}

// CreateUser implements Store.CreateUser. It also refuses the name of a machine
// client, in any case, with ErrDuplicate: the approvals of that person would not
// count. The client from the key file is the exception, as it is meant to carry
// its operator's exact name.
func (s *DB) CreateUser(ctx context.Context, u *store.User) error {
	if u == nil {
		return errors.New("store: CreateUser: nil user")
	}
	if u.ID == "" {
		return errors.New("store: CreateUser: empty id")
	}
	if u.Username == "" {
		return errors.New("store: CreateUser: empty username")
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (id, username, role, created_at) SELECT ?1, ?2, ?3, ?4
		WHERE NOT EXISTS (SELECT 1 FROM machine_clients
			WHERE id = ?1 COLLATE NOCASE AND NOT (id = ?1 AND key_file_sha256 IS NOT NULL))
	`, u.ID, u.Username, string(u.Role), u.CreatedAt.Unix())
	if err != nil {
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("%w: user %s/%s", store.ErrDuplicate, u.ID, u.Username)
		}
		return fmt.Errorf("create user: %w", err)
	}
	created, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("create user: rows affected: %w", err)
	}
	if created == 0 {
		return fmt.Errorf("%w: %s is the name of a machine client", store.ErrDuplicate, u.ID)
	}
	return nil
}

// GetUser implements Store.GetUser.
func (s *DB) GetUser(ctx context.Context, id string) (*store.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, role, created_at FROM users WHERE id = ?
	`, id)
	return scanUser(row, id)
}

// GetUserByName implements Store.GetUserByName.
func (s *DB) GetUserByName(ctx context.Context, username string) (*store.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, role, created_at FROM users WHERE username = ?
	`, username)
	return scanUser(row, username)
}

// CountEligiblePolicyVoters mirrors the voter-freeze predicate used by policy
// admission. It is deployment introspection, not part of the portable Store
// mechanism interface.
func (s *DB) CountEligiblePolicyVoters(ctx context.Context, role, requesterID string, allowSelf, stepUp bool) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM users u
		WHERE u.role = ?
		  AND (? = 1 OR u.id <> ?)
		  AND (
			(? = 1 AND EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_id = u.id))
			OR (? = 0 AND (
				EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_id = u.id)
				OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)
			))
		  )
	`, role, boolInteger(allowSelf), requesterID, boolInteger(stepUp), boolInteger(stepUp)).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count eligible policy voters: %w", err)
	}
	return count, nil
}

// ListUserIDsByRole returns at most limit IDs of users holding role, ordered by
// ID, and how many such users exist. Like CountEligiblePolicyVoters it is
// deployment introspection outside the portable Store interface.
func (s *DB) ListUserIDsByRole(ctx context.Context, role string, limit int) ([]string, int, error) {
	if limit < 1 {
		return nil, 0, errors.New("store: ListUserIDsByRole: limit must be positive")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, COUNT(*) OVER () FROM users WHERE role = ? ORDER BY id LIMIT ?
	`, role, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("list users by role: %w", err)
	}
	defer rows.Close()
	var ids []string
	total := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id, &total); err != nil {
			return nil, 0, fmt.Errorf("list users by role: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list users by role: %w", err)
	}
	return ids, total, nil
}

func scanUser(row rowScanner, key string) (*store.User, error) {
	var (
		u           store.User
		role        string
		createdUnix int64
	)
	if err := row.Scan(&u.ID, &u.Username, &role, &createdUnix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("get user %s: %w", key, err)
	}
	u.Role = store.Role(role)
	u.CreatedAt = time.Unix(createdUnix, 0).UTC()
	return &u, nil
}

// AddCredential implements Store.AddCredential.
func (s *DB) AddCredential(ctx context.Context, c *store.Credential) error {
	if c == nil {
		return errors.New("store: AddCredential: nil credential")
	}
	if c.UserID == "" {
		return errors.New("store: AddCredential: empty user_id")
	}
	if len(c.CredentialID) == 0 {
		return errors.New("store: AddCredential: empty credential_id")
	}
	if len(c.Blob) == 0 {
		return errors.New("store: AddCredential: empty credential blob")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (user_id, credential_id, credential, created_at)
		VALUES (?, ?, ?, ?)
	`, c.UserID, c.CredentialID, c.Blob, c.CreatedAt.Unix())
	if err != nil {
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("%w: credential_id already registered", store.ErrDuplicate)
		}
		return fmt.Errorf("add credential: %w", err)
	}
	if id, err := res.LastInsertId(); err == nil {
		c.ID = id
	}
	return nil
}

// ListCredentials implements Store.ListCredentials.
func (s *DB) ListCredentials(ctx context.Context, userID string) ([]*store.Credential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, credential_id, credential, created_at
		FROM webauthn_credentials WHERE user_id = ? ORDER BY id ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	defer rows.Close()
	var out []*store.Credential
	for rows.Next() {
		var (
			c           store.Credential
			createdUnix int64
		)
		if err := rows.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.Blob, &createdUnix); err != nil {
			return nil, fmt.Errorf("scan credential: %w", err)
		}
		c.CreatedAt = time.Unix(createdUnix, 0).UTC()
		out = append(out, &c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate credentials: %w", err)
	}
	return out, nil
}

// UpdateCredential implements Store.UpdateCredential. It rewrites only
// the opaque blob (the advanced signature counter lives inside it); the
// credential_id is immutable and is not touched.
func (s *DB) UpdateCredential(ctx context.Context, id int64, blob []byte) error {
	if len(blob) == 0 {
		return errors.New("store: UpdateCredential: empty blob")
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE webauthn_credentials SET credential = ? WHERE id = ?
	`, blob, id)
	if err != nil {
		return fmt.Errorf("update credential %d: %w", id, err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteCredential implements Store.DeleteCredential. Existence, last-factor
// preservation, and deletion run in one IMMEDIATE transaction so concurrent
// deletes of a user's last two passkeys can never leave an account factorless.
func (s *DB) DeleteCredential(ctx context.Context, userID string, id int64) error {
	if userID == "" || id <= 0 {
		return store.ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("delete credential %d: begin: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	var exists int
	if err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ?
	`, id, userID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return fmt.Errorf("delete credential %d: lookup: %w", id, err)
	}
	var hasOther int
	if err := tx.QueryRowContext(ctx, `
		SELECT CASE
			WHEN EXISTS (SELECT 1 FROM totp_secrets WHERE user_id = ?)
			  OR (SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?) > 1
			THEN 1 ELSE 0
		END
	`, userID, userID).Scan(&hasOther); err != nil {
		return fmt.Errorf("delete credential %d: check factors: %w", id, err)
	}
	if hasOther == 0 {
		return store.ErrLastFactor
	}
	res, err := tx.ExecContext(ctx, `
		DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?
	`, id, userID)
	if err != nil {
		return fmt.Errorf("delete credential %d: %w", id, err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("delete credential %d: commit: %w", id, err)
	}
	return nil
}

// SetTOTP implements Store.SetTOTP. Replacing a factor and clearing its replay
// watermark happen in one transaction, so an old factor cannot race a reset.
func (s *DB) SetTOTP(ctx context.Context, userID, secret string) error {
	if userID == "" {
		return errors.New("store: SetTOTP: empty user_id")
	}
	if secret == "" {
		return errors.New("store: SetTOTP: empty secret")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("set totp: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO totp_secrets (user_id, secret, created_at) VALUES (?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, created_at = excluded.created_at
	`, userID, secret, nowUnix()); err != nil {
		return fmt.Errorf("set totp: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_replay WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("set totp: clear replay state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("set totp: commit: %w", err)
	}
	return nil
}

// GetTOTP implements Store.GetTOTP.
func (s *DB) GetTOTP(ctx context.Context, userID string) (string, error) {
	var secret string
	err := s.db.QueryRowContext(ctx, `
		SELECT secret FROM totp_secrets WHERE user_id = ?
	`, userID).Scan(&secret)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", store.ErrNotFound
		}
		return "", fmt.Errorf("get totp %s: %w", userID, err)
	}
	return secret, nil
}

// consumeTOTPStepSQL records a step as the user's latest used one, only while
// the secret is still the enrolled factor and the step is newer than the last.
// Binding to the secret VerifyTOTP loaded means a concurrent factor rotation
// yields a replay instead of accepting an old code against the new factor.
const consumeTOTPStepSQL = `
	INSERT INTO totp_replay (user_id, last_step)
	SELECT user_id, ? FROM totp_secrets
	WHERE user_id = ? AND secret = ?
	ON CONFLICT(user_id) DO UPDATE SET last_step = excluded.last_step
	WHERE excluded.last_step > totp_replay.last_step
`

// totpClockSlack is how far, in seconds, a bucket's seen_at may run ahead of
// an attempt's now without counting as a clock step back. An attempt reads its
// now before up to two busy-timeout waits of 5 s each (the plain read and
// BEGIN), so a later attempt can commit first; 15 s covers both waits plus
// scheduling. A wider gap is taken as a step back, and the excess comes back
// as refill: seconds against an 8,640 s interval.
const totpClockSlack = 15

// totpBucketView is one (account, class) bucket judged at now, in Unix
// seconds. A missing row is a full bucket.
type totpBucketView struct {
	fullAt, seenAt, now int64
	// shifted: a clock step back moved the row, and the move must be stored.
	shifted bool
}

func readTOTPBucket(row *sql.Row, now int64) (totpBucketView, error) {
	view := totpBucketView{fullAt: now, seenAt: now, now: now}
	if err := row.Scan(&view.fullAt, &view.seenAt); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return totpBucketView{}, err
	}
	switch gap := view.seenAt - now; {
	case gap > totpClockSlack:
		// The clock stepped back: move the row back with it, so the tries left
		// are those at its last write and a lock never outlasts one refill
		// interval from here.
		view.fullAt -= gap
		view.seenAt = now
		view.shifted = true
	case gap > 0:
		// A racing attempt committed a slightly later now first; judge at it.
		view.now = view.seenAt
	}
	return view, nil
}

// totpBudget applies a store.TOTPBucket in whole seconds.
type totpBudget struct{ size, refill int64 }

func (b totpBudget) empty(v totpBucketView) bool {
	return v.fullAt-v.now > (b.size-1)*b.refill
}

func (b totpBudget) locked(v totpBucketView, started bool) store.TOTPAttempt {
	return store.TOTPAttempt{
		Outcome: store.TOTPLocked,
		Until:   time.Unix(v.fullAt-(b.size-1)*b.refill, 0).UTC(),
		Started: started,
	}
}

const selectTOTPBucketSQL = `SELECT full_at, seen_at FROM totp_lockout WHERE user_id = ? AND class = ?`

// AttemptTOTP implements Store.AttemptTOTP.
func (s *DB) AttemptTOTP(ctx context.Context, userID string, class store.TOTPClass, secret string, matchedStep int64, now time.Time, bucket store.TOTPBucket) (store.TOTPAttempt, error) {
	if userID == "" || secret == "" || matchedStep < -1 ||
		(class != store.TOTPClassSignIn && class != store.TOTPClassSession) ||
		bucket.Size < 1 || bucket.Refill < time.Second || bucket.Refill%time.Second != 0 {
		return store.TOTPAttempt{}, errors.New("store: AttemptTOTP: invalid input")
	}
	budget := totpBudget{size: int64(bucket.Size), refill: int64(bucket.Refill / time.Second)}
	at := now.Unix()

	// A plain read first: a refusal takes no write lock, so hammering an empty
	// bucket cannot make the store busy for everyone else.
	view, err := readTOTPBucket(s.db.QueryRowContext(ctx, selectTOTPBucketSQL, userID, string(class)), at)
	if err != nil {
		return store.TOTPAttempt{}, fmt.Errorf("attempt totp: read bucket: %w", err)
	}
	if !view.shifted && budget.empty(view) {
		return budget.locked(view, false), nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return store.TOTPAttempt{}, fmt.Errorf("attempt totp: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	view, err = readTOTPBucket(tx.QueryRowContext(ctx, selectTOTPBucketSQL, userID, string(class)), at)
	if err != nil {
		return store.TOTPAttempt{}, fmt.Errorf("attempt totp: read bucket: %w", err)
	}
	write := view.shifted
	var result store.TOTPAttempt
	switch {
	case budget.empty(view):
		result = budget.locked(view, false)
	case matchedStep >= 0:
		res, err := tx.ExecContext(ctx, consumeTOTPStepSQL, matchedStep, userID, secret)
		if err != nil {
			return store.TOTPAttempt{}, fmt.Errorf("attempt totp: consume step: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return store.TOTPAttempt{}, fmt.Errorf("attempt totp: consume step: rows affected: %w", err)
		}
		result.Outcome = store.TOTPReplay
		if affected == 1 {
			result.Outcome = store.TOTPAccepted
		}
	default:
		view.fullAt = max(view.fullAt, view.now) + budget.refill
		view.seenAt = view.now
		write = true
		if budget.empty(view) {
			result = budget.locked(view, true)
		} else {
			spent := (view.fullAt - view.now + budget.refill - 1) / budget.refill
			result = store.TOTPAttempt{Outcome: store.TOTPCounted, TriesLeft: int(budget.size - spent)}
		}
	}
	if write {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO totp_lockout (user_id, class, full_at, seen_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(user_id, class) DO UPDATE SET full_at = excluded.full_at, seen_at = excluded.seen_at
		`, userID, string(class), view.fullAt, view.seenAt); err != nil {
			return store.TOTPAttempt{}, fmt.Errorf("attempt totp: write bucket: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		// A failed COMMIT may have landed; drop the driver code so no caller
		// reads it as a definite busy that spent nothing.
		return store.TOTPAttempt{}, fmt.Errorf("attempt totp: commit: %v", err)
	}
	return result, nil
}

// ClearTOTPLockout deletes both wrong-code buckets of the account named
// username and returns how many rows it removed. It is the offline recovery
// for a locked account and deliberately not on store.Store, so no request path
// holds it. An unknown name is an error wrapping store.ErrNotFound.
func (s *DB) ClearTOTPLockout(ctx context.Context, username string) (int64, error) {
	// A schema this binary does not know is not written to, as Open refuses
	// to serve it: a later migration may change what a lock row means.
	if err := validateMigrationLedger(ctx, s.db); err != nil {
		return 0, fmt.Errorf("clear totp lock: this binary does not know the database's schema, use the binary that serves it: %w", err)
	}
	var migrated int
	if err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM schema_migrations WHERE version = 9 AND name = 'totp_lockout'`,
	).Scan(&migrated); err != nil {
		return 0, fmt.Errorf("clear totp lock: read schema version: %w", err)
	}
	if migrated == 0 {
		return 0, errors.New("clear totp lock: this database predates TOTP lockout (schema version 9), so it holds no lock to clear")
	}
	user, err := s.GetUserByName(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return 0, fmt.Errorf("clear totp lock: no account named %q: %w", username, err)
	}
	if err != nil {
		return 0, fmt.Errorf("clear totp lock: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM totp_lockout WHERE user_id = ?`, user.ID)
	if err != nil {
		return 0, fmt.Errorf("clear totp lock: %w", err)
	}
	cleared, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("clear totp lock: rows affected: %w", err)
	}
	return cleared, nil
}

// CreateSession implements Store.CreateSession. Each issue opportunistically
// removes expired rows first so an attacker cannot grow the session table
// without bound by repeatedly authenticating.
func (s *DB) CreateSession(ctx context.Context, sess *store.Session) error {
	if sess == nil {
		return errors.New("store: CreateSession: nil session")
	}
	if sess.ID == "" {
		return errors.New("store: CreateSession: empty id")
	}
	if sess.UserID == "" {
		return errors.New("store: CreateSession: empty user_id")
	}
	if sess.ExpiresAt.IsZero() {
		return errors.New("store: CreateSession: zero expires_at")
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("create session: begin cleanup transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, time.Now().UTC().Unix()); err != nil {
		return fmt.Errorf("create session: remove expired sessions: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)
	`, sess.ID, sess.UserID, sess.CreatedAt.Unix(), sess.ExpiresAt.Unix())
	if err != nil {
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("%w: session %s", store.ErrDuplicate, sess.ID)
		}
		return fmt.Errorf("create session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("create session: commit: %w", err)
	}
	return nil
}

// GetSession implements Store.GetSession. An expired session reads back as
// ErrNotFound; CreateSession opportunistically removes expired rows.
func (s *DB) GetSession(ctx context.Context, id string) (*store.Session, error) {
	var (
		sess        store.Session
		createdUnix int64
		expiresUnix int64
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, created_at, expires_at FROM sessions WHERE id = ?
	`, id).Scan(&sess.ID, &sess.UserID, &createdUnix, &expiresUnix)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("get session %s: %w", id, err)
	}
	sess.CreatedAt = time.Unix(createdUnix, 0).UTC()
	sess.ExpiresAt = time.Unix(expiresUnix, 0).UTC()
	if !time.Now().UTC().Before(sess.ExpiresAt) {
		// now >= expires_at: expired.
		return nil, store.ErrNotFound
	}
	return &sess, nil
}

// RevokeSession implements Store.RevokeSession. Deleting a missing row
// is a no-op (no error) so revocation is idempotent.
func (s *DB) RevokeSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("revoke session %s: %w", id, err)
	}
	return nil
}

// PrepareVote implements the first phase of Store's vote/audit protocol.
// It atomically inserts an immutable unaudited vote only while the request is
// pending. On a duplicate it returns the canonical stored row: a same-decision
// retry resumes audit/finalization, while an opposite decision fails with
// ErrVoteConflict and can never reach the audit sink.
func (s *DB) PrepareVote(ctx context.Context, v *store.Vote) (*store.Vote, bool, error) {
	if v == nil {
		return nil, false, errors.New("store: PrepareVote: nil vote")
	}
	if v.RequestID == "" {
		return nil, false, errors.New("store: PrepareVote: empty request_id")
	}
	if v.Operator == "" {
		return nil, false, errors.New("store: PrepareVote: empty operator")
	}
	if !v.Decision.IsValid() {
		return nil, false, fmt.Errorf("store: PrepareVote: invalid decision %q", v.Decision)
	}
	ts := v.TS
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO approvals (request_id, operator, decision, authn_method, ts, audited)
		SELECT ?, ?, ?, ?, ?, 0
		WHERE EXISTS (
			SELECT 1 FROM requests WHERE request_id = ? AND status = 'pending'
		)
	`, v.RequestID, v.Operator, string(v.Decision), v.AuthnMethod, ts.UTC().Unix(), v.RequestID)
	if err != nil {
		if isUniqueConstraintErr(err) {
			existing, getErr := s.getVote(ctx, v.RequestID, v.Operator)
			if getErr != nil {
				return nil, false, getErr
			}
			if existing.Decision != v.Decision {
				return existing, false, fmt.Errorf("%w: %s already voted %s on %s", store.ErrVoteConflict, v.Operator, existing.Decision, v.RequestID)
			}
			return existing, !existing.Audited, nil
		}
		return nil, false, fmt.Errorf("prepare vote: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("prepare vote rows affected: %w", err)
	}
	if rows == 0 {
		var status string
		err := s.db.QueryRowContext(ctx, `SELECT status FROM requests WHERE request_id = ?`, v.RequestID).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, store.ErrNotFound
		}
		if err != nil {
			return nil, false, fmt.Errorf("prepare vote request state: %w", err)
		}
		return nil, false, store.ErrRequestResolved
	}
	canonical := *v
	canonical.TS = ts.UTC()
	canonical.Audited = false
	return &canonical, true, nil
}

func (s *DB) getVote(ctx context.Context, requestID, operator string) (*store.Vote, error) {
	var (
		v        store.Vote
		decision string
		tsUnix   int64
		audited  int
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT request_id, operator, decision, authn_method, ts, audited
		FROM approvals WHERE request_id = ? AND operator = ?
	`, requestID, operator).Scan(&v.RequestID, &v.Operator, &decision, &v.AuthnMethod, &tsUnix, &audited)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get vote: %w", err)
	}
	v.Decision = store.Decision(decision)
	v.TS = time.Unix(tsUnix, 0).UTC()
	v.Audited = audited == 1
	return &v, nil
}

// MarkVoteAudited publishes a prepared vote to ListVotes after the external
// sink succeeds. The update is idempotent so retries after an uncertain DB
// response are safe.
func (s *DB) MarkVoteAudited(ctx context.Context, requestID, operator string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE approvals SET audited = 1
		WHERE request_id = ? AND operator = ? AND audited = 0
	`, requestID, operator)
	if err != nil {
		return fmt.Errorf("mark vote audited: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark vote audited rows affected: %w", err)
	}
	if rows != 0 {
		return nil
	}
	existing, err := s.getVote(ctx, requestID, operator)
	if err != nil {
		return err
	}
	if existing.Audited {
		return nil
	}
	return errors.New("mark vote audited: vote remained unaudited")
}

// ListVotes implements Store.ListVotes, oldest first. State 2 is a migration-
// only marker for votes on immutable terminal requests whose pre-migration
// external-audit outcome is unknowable; it is visible for history but remains
// Vote.Audited=false. Pending requests can contain only states 0/1, so the
// approval engine never counts a legacy-unknown vote toward a transition.
func (s *DB) ListVotes(ctx context.Context, requestID string) ([]*store.Vote, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT request_id, operator, decision, authn_method, ts, audited
		FROM approvals WHERE request_id = ? AND audited IN (1, 2) ORDER BY ts ASC, operator ASC
	`, requestID)
	if err != nil {
		return nil, fmt.Errorf("list votes: %w", err)
	}
	defer rows.Close()
	var out []*store.Vote
	for rows.Next() {
		var (
			v        store.Vote
			decision string
			tsUnix   int64
			audited  int
		)
		if err := rows.Scan(&v.RequestID, &v.Operator, &decision, &v.AuthnMethod, &tsUnix, &audited); err != nil {
			return nil, fmt.Errorf("scan vote: %w", err)
		}
		v.Decision = store.Decision(decision)
		v.TS = time.Unix(tsUnix, 0).UTC()
		v.Audited = audited == 1
		out = append(out, &v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate votes: %w", err)
	}
	return out, nil
}
