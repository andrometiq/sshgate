package sqlitestore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/policystore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

// MachineClient is one machine that may ask the hosted signer.
type MachineClient struct {
	ID string
	// Owner is the one to show: the stored owner, else the operator with the
	// client's name, else empty.
	Owner     string
	RevokedBy string
	CreatedAt time.Time
	TokenAt   time.Time
	RevokedAt *time.Time
	// FromKeyFile: the client was taken from the signer's key file.
	FromKeyFile bool
	// FirstKey: its token is the key in that file.
	FirstKey bool
	// ForAgent: AddAgentClient added it.
	ForAgent bool
	// Open counts the requests that revoking the client would end.
	Open int
}

// MachineClientImport is what ImportMachineClient did.
type MachineClientImport struct {
	Added, KeyReplaced, Revoked bool
	Owner                       string // the one to show, as in MachineClient
}

// RevokedOpen is one open request of a revoked client, with the person who
// revoked it. One of V2 and LegacyID is set.
type RevokedOpen struct {
	V2           V2Key
	LegacyID, By string
}

// ClientUse is one client's part of the v2 rows: its rows with details, all its
// rows, how many clients aren't revoked, and whether this is one of them.
type ClientUse struct {
	Full, All, Clients int64
	Live               bool
}

// Events of a machine client, the second part of the outbox key.
const (
	MachineClientImported    = "imported"
	MachineClientAdded       = "added"
	MachineClientKeyReplaced = "key-replaced"
	MachineClientRotated     = "rotated"
	MachineClientRevoked     = "revoked"
)

// MachineClientEventPrefix starts the outbox key of every client event.
const MachineClientEventPrefix = "machine-client:"

// MachineClientEvidence is the outbox evidence of a client event. By is
// "key file", "command", or the person who revoked.
type MachineClientEvidence struct {
	Event  string `json:"event"`
	Client string `json:"client"`
	Owner  string `json:"owner"`
	By     string `json:"by"`
}

const (
	byKeyFile = "key file"
	byCommand = "command"
)

// shownOwnerSQL is the owner to show for row c of machine_clients.
const shownOwnerSQL = `coalesce(c.owner, (SELECT u.id FROM users u WHERE u.id = c.id AND u.role = 'operator'), '')`

// callerRefusedSQL finds the row that shuts a caller out: the client is
// revoked, or its token isn't the one the request came with. A name without a
// row passes, for programs that don't use machine clients.
const callerRefusedSQL = `SELECT 1 FROM machine_clients WHERE id = ? AND (revoked_at IS NOT NULL OR token_sha256 <> ?)`

// NewMachineToken returns a new token, 32 random bytes in base64url, and its
// hash. Only the hash is stored.
func NewMachineToken() (token, sum string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("machine token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw[:])
	return token, machineTokenSum(token), nil
}

// AgentTokenPrefix starts the token of a client for agents. The agent can read its
// token, so the signer lets it in only where agents ask.
const AgentTokenPrefix = "sgm_"

// NewAgentToken is NewMachineToken for a client for agents.
func NewAgentToken() (token, sum string, err error) {
	token, _, err = NewMachineToken()
	token = AgentTokenPrefix + token
	return token, machineTokenSum(token), err
}

// agentNote stands behind a client's name in machine_client_keys if its token is
// for agents.
const agentNote = " (for agents)"

func machineTokenSum(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TypedKeyWarning returns the start-up warning for a key that isn't 32 bytes in
// base64, else "". The database holds a plain SHA-256, which is enough for
// random bytes but lets a typed key be guessed from a copy.
func TypedKeyWarning(key string) string {
	encoding := base64.StdEncoding
	if len(key) == base64.RawURLEncoding.EncodedLen(32) {
		encoding = base64.RawURLEncoding
	}
	if raw, err := encoding.Strict().DecodeString(key); err == nil && len(raw) == 32 {
		return ""
	}
	return "the key in the key file isn't 32 random bytes in base64, so it might be guessed from a copy of the database. Put a new one there: openssl rand -base64 32"
}

// ImportMachineClient takes the key of the key file as client id's token. It
// runs at every start and changes nothing when the file's key is the one it
// took last, so a token made by RotateMachineClient stays. An error means that
// the signer must not start.
func (s *DB) ImportMachineClient(ctx context.Context, id, sum string, now time.Time) (MachineClientImport, error) {
	if id == "" {
		return MachineClientImport{}, errors.New("import machine client: empty name")
	}
	var result MachineClientImport
	err := s.machineClientTx(ctx, "import machine client", func(tx *sql.Tx) error {
		var other string
		err := tx.QueryRowContext(ctx, `SELECT id FROM machine_clients WHERE key_file_sha256 IS NOT NULL AND revoked_at IS NULL AND id <> ?`, id).Scan(&other)
		if err == nil {
			return fmt.Errorf("the key file was already taken as client %q. Keep --machine-client-id %s, or revoke it on the clients page and start with a new name and a new key. With the policy plane, keep the name and use --add-client.", other, other)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		var stored, token string
		var fileKey sql.NullString
		var revoked bool
		err = tx.QueryRowContext(ctx, `SELECT id, token_sha256, key_file_sha256, revoked_at IS NOT NULL FROM machine_clients WHERE id = ? COLLATE NOCASE`, id).
			Scan(&stored, &token, &fileKey, &revoked)
		known := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		switch {
		case known && stored != id:
			return fmt.Errorf("--machine-client-id %q differs from client %q only in upper and lower case. Use another name.", id, stored)
		case known && !fileKey.Valid:
			return fmt.Errorf("client %q was added by command and can't take the key of the key file. Use another --machine-client-id.", id)
		}
		if known {
			if err := tx.QueryRowContext(ctx, `SELECT `+shownOwnerSQL+` FROM machine_clients c WHERE c.id = ?`, id).Scan(&result.Owner); err != nil {
				return err
			}
		}
		switch {
		case known && revoked:
			result.Revoked = true
			return nil
		case known && fileKey.String == sum:
			return nil
		case known && token == sum:
			_, err := tx.ExecContext(ctx, `UPDATE machine_clients SET key_file_sha256 = ? WHERE id = ? AND revoked_at IS NULL`, sum, id)
			return err
		}
		if user, err := machineKeyUser(ctx, tx, sum); err != nil {
			return err
		} else if user != "" {
			return fmt.Errorf("the key in the key file was used before, by client %q. Put a new one there: openssl rand -base64 32.", user)
		}
		if err := rememberMachineKey(ctx, tx, sum, id); err != nil {
			return err
		}
		if known {
			result.KeyReplaced = true
			if _, err := tx.ExecContext(ctx, `UPDATE machine_clients SET token_sha256 = ?, key_file_sha256 = ?, token_at = ? WHERE id = ? AND revoked_at IS NULL`,
				sum, sum, now.Unix(), id); err != nil {
				return err
			}
			return putMachineClientEvent(ctx, tx, MachineClientKeyReplaced, id, byKeyFile, now)
		}
		result.Added = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO machine_clients (id, token_sha256, key_file_sha256, owner, created_at, token_at)
			VALUES (?1, ?2, ?2, (SELECT id FROM users WHERE id = ?1 AND role = 'operator'), ?3, ?3)`, id, sum, now.Unix()); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT `+shownOwnerSQL+` FROM machine_clients c WHERE c.id = ?`, id).Scan(&result.Owner); err != nil {
			return err
		}
		return putMachineClientEvent(ctx, tx, MachineClientImported, id, byKeyFile, now)
	})
	if err != nil {
		return MachineClientImport{}, err
	}
	return result, nil
}

// AddMachineClient adds a client with its owner, who must be an operator. The
// name must be free among clients, revoked ones too, and must not be a person's
// id: the approvals of that person would not count. Names are compared without
// case.
func (s *DB) AddMachineClient(ctx context.Context, id, sum, owner string, now time.Time) error {
	return s.addMachineClient(ctx, id, sum, owner, "", now)
}

// AddAgentClient is AddMachineClient for a client whose tokens are for agents.
func (s *DB) AddAgentClient(ctx context.Context, id, sum, owner string, now time.Time) error {
	return s.addMachineClient(ctx, id, sum, owner, agentNote, now)
}

func (s *DB) addMachineClient(ctx context.Context, id, sum, owner, note string, now time.Time) error {
	if err := policystore.ValidateIdentity(id); err != nil {
		return fmt.Errorf("add machine client: name: %w", err)
	}
	return s.machineClientTx(ctx, "add machine client", func(tx *sql.Tx) error {
		if err := requireMachineClientSchema(ctx, tx); err != nil {
			return err
		}
		var role string
		err := tx.QueryRowContext(ctx, `SELECT role FROM users WHERE id = ?`, owner).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no operator %q to own the client: %w", owner, store.ErrNotFound)
		}
		if err != nil {
			return err
		}
		if role != "operator" {
			return fmt.Errorf("the owner must be an operator, and %q has the role %s", owner, role)
		}
		var taken string
		err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ? COLLATE NOCASE LIMIT 1`, id).Scan(&taken)
		if err == nil {
			return fmt.Errorf("%w: %q is the account of a person, whose approvals would not count", store.ErrDuplicate, taken)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id FROM machine_clients WHERE id = ? COLLATE NOCASE`, id).Scan(&taken)
		if err == nil {
			return fmt.Errorf("%w: the name of client %q can't be used again", store.ErrDuplicate, taken)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := newMachineKey(ctx, tx, sum, id+note); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO machine_clients (id, token_sha256, owner, created_at, token_at) VALUES (?, ?, ?, ?, ?)`,
			id, sum, owner, now.Unix(), now.Unix()); err != nil {
			return err
		}
		return putMachineClientEvent(ctx, tx, MachineClientAdded, id, byCommand, now)
	})
}

// RotateMachineClient replaces the client's token. The old one stops at once;
// the client's requests stay, as they belong to its name.
func (s *DB) RotateMachineClient(ctx context.Context, id, sum string, now time.Time) error {
	asked := time.Now()
	return s.machineClientTx(ctx, "rotate machine client", func(tx *sql.Tx) error {
		now = now.Add(time.Since(asked)) // as in RevokeMachineClient
		if err := requireMachineClientSchema(ctx, tx); err != nil {
			return err
		}
		if err := requireLiveMachineClient(ctx, tx, id); err != nil {
			return err
		}
		var noted string // the name, with the note if there is one
		if err := tx.QueryRowContext(ctx, `SELECT client FROM machine_client_keys WHERE sha256 = (SELECT token_sha256 FROM machine_clients WHERE id = ?)`, id).Scan(&noted); err != nil {
			return err
		}
		if err := newMachineKey(ctx, tx, sum, noted); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE machine_clients SET token_sha256 = ?, token_at = ? WHERE id = ? AND revoked_at IS NULL`, sum, now.Unix(), id); err != nil {
			return err
		}
		return putMachineClientEvent(ctx, tx, MachineClientRotated, id, byCommand, now)
	})
}

// RevokeMachineClient shuts the client out for good, in the name of the person
// by. check runs first in the same transaction, and its error is wrapped. An
// unknown client is store.ErrNotFound, a revoked one
// store.ErrClientRevoked.
func (s *DB) RevokeMachineClient(ctx context.Context, id, by string, now time.Time, check func(*sql.Tx) error) error {
	asked := time.Now()
	return s.machineClientTx(ctx, "revoke machine client", func(tx *sql.Tx) error {
		// The wait for the write lock counts: a read lease that the client got
		// meanwhile must not be newer than the revoke.
		now = now.Add(time.Since(asked))
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		if err := requireLiveMachineClient(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE machine_clients SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL`, now.Unix(), by, id); err != nil {
			return err
		}
		// Its reports confirm nothing any more: nobody knows who held its key. But
		// they stay, as they show that a server holds signing keys.
		if _, err := tx.ExecContext(ctx, `UPDATE server_reports SET key_ids = '[]' WHERE reported_by = ?`, id); err != nil {
			return err
		}
		return putMachineClientEvent(ctx, tx, MachineClientRevoked, id, by, now)
	})
}

// MachineClientByToken returns the client whose token has the hash sum and that
// isn't revoked. store.ErrNotFound means that there is none; any other error is
// the database's.
func (s *DB) MachineClientByToken(ctx context.Context, sum string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM machine_clients WHERE token_sha256 = ? AND revoked_at IS NULL`, sum).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("machine client by token: %w", err)
	}
	return id, nil
}

// LastClientRevoke is when a client was last revoked or given a new key, in Unix
// seconds, or 0. A time that lies ahead of now, from before the clock was set
// back, doesn't count yet: no lease could be newer.
func (s *DB) LastClientRevoke(ctx context.Context, now time.Time) (at int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(max(at), 0) FROM (
		SELECT revoked_at AS at FROM machine_clients
		UNION ALL SELECT token_at FROM machine_clients WHERE token_at > created_at) WHERE at <= ?`, now.Unix()).Scan(&at)
	return at, err
}

// ListMachineClients returns every client, revoked ones too, oldest first.
func (s *DB) ListMachineClients(ctx context.Context) ([]MachineClient, error) {
	if err := requireMachineClientSchema(ctx, s.db); err != nil {
		return nil, fmt.Errorf("list machine clients: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `
		WITH open(client, n) AS (
			SELECT client_id, count(*) FROM (
				SELECT client_id FROM approvals_v2 WHERE decision_status IS NULL
				UNION ALL SELECT client_id FROM approvals_v2 WHERE decision_status='approved' AND class='live'
				UNION ALL SELECT client_id FROM requests WHERE status = 'pending')
			GROUP BY client_id)
		SELECT c.id, `+shownOwnerSQL+`, c.created_at, c.token_at, c.revoked_at, coalesce(c.revoked_by, ''),
			c.key_file_sha256 IS NOT NULL, coalesce(c.key_file_sha256 = c.token_sha256, 0), coalesce(open.n, 0),
			EXISTS (SELECT 1 FROM machine_client_keys k WHERE k.sha256 = c.token_sha256 AND k.client = c.id || ?)
		FROM machine_clients c LEFT JOIN open ON open.client = c.id ORDER BY c.created_at, c.id`, agentNote)
	if err != nil {
		return nil, fmt.Errorf("list machine clients: %w", err)
	}
	defer rows.Close()
	clients := make([]MachineClient, 0)
	for rows.Next() {
		var c MachineClient
		var created, token int64
		var revoked sql.NullInt64
		if err := rows.Scan(&c.ID, &c.Owner, &created, &token, &revoked, &c.RevokedBy, &c.FromKeyFile, &c.FirstKey, &c.Open, &c.ForAgent); err != nil {
			return nil, fmt.Errorf("list machine clients: %w", err)
		}
		c.CreatedAt, c.TokenAt = time.Unix(created, 0).UTC(), time.Unix(token, 0).UTC()
		if revoked.Valid {
			at := time.Unix(revoked.Int64, 0).UTC()
			c.RevokedAt = &at
		}
		clients = append(clients, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list machine clients: %w", err)
	}
	return clients, nil
}

// CheckMachineTokenTx returns store.ErrClientRevoked if the client was revoked
// or its token replaced since the request with the hash sum was let in.
func (s *DB) CheckMachineTokenTx(ctx context.Context, tx *sql.Tx, id, sum string) error {
	if tx == nil {
		return errors.New("sqlitestore: CheckMachineTokenTx requires a transaction")
	}
	var one int
	err := tx.QueryRowContext(ctx, callerRefusedSQL, id, sum).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check machine token: %w", err)
	}
	return store.ErrClientRevoked
}

// MachineClientOwner returns the stored owner, empty for a client without one
// and for a name without a row. tx may be nil.
func (s *DB) MachineClientOwner(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var queryer policyQueryer = s.db
	if tx != nil {
		queryer = tx
	}
	var owner string
	err := queryer.QueryRowContext(ctx, `SELECT coalesce(owner, '') FROM machine_clients WHERE id = ?`, id).Scan(&owner)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("machine client owner: %w", err)
	}
	return owner, nil
}

// RequireNotRevokedTx returns store.ErrClientRevoked if the client is revoked.
// A name without a row is no revoked client.
func (s *DB) RequireNotRevokedTx(ctx context.Context, tx *sql.Tx, id string) error {
	if tx == nil {
		return errors.New("sqlitestore: RequireNotRevokedTx requires a transaction")
	}
	revoked, err := machineClientRevoked(ctx, tx, id)
	if err != nil {
		return fmt.Errorf("machine client: %w", err)
	}
	if revoked {
		return store.ErrClientRevoked
	}
	return nil
}

// Count full rows through the partial index (bounded by the full-row ceiling)
// and all rows of the client through a covering index on client_id.
const clientUseSQL = `SELECT
	(SELECT count(*) FROM approvals_v2 INDEXED BY idx_approvals_v2_full WHERE shed = 0 AND client_id = ?1),
	(SELECT count(*) FROM approvals_v2 WHERE client_id = ?1),
	(SELECT count(*) FROM machine_clients WHERE revoked_at IS NULL),
	EXISTS (SELECT 1 FROM machine_clients WHERE id = ?1 AND revoked_at IS NULL)`

// ClientUseTx counts one client's v2 rows under the caller's write lock.
func (s *DB) ClientUseTx(ctx context.Context, tx *sql.Tx, id string) (ClientUse, error) {
	var use ClientUse
	if tx == nil {
		return use, errors.New("sqlitestore: ClientUseTx requires a transaction")
	}
	err := tx.QueryRowContext(ctx, clientUseSQL, id).
		Scan(&use.Full, &use.All, &use.Clients, &use.Live)
	if err != nil {
		return ClientUse{}, fmt.Errorf("machine client use: %w", err)
	}
	return use, nil
}

// The three kinds of open requests that end with their client. The indexes are
// named because the worker asks every second.
const (
	revokedPendingV2SQL = `SELECT a.client_id, a.sub_principal, a.request_id, '', c.revoked_by
		FROM approvals_v2 a INDEXED BY idx_approvals_v2_pending CROSS JOIN machine_clients c ON c.id = a.client_id
		WHERE a.decision_status IS NULL AND c.revoked_at IS NOT NULL LIMIT ?`
	revokedLiveV2SQL = `SELECT a.client_id, a.sub_principal, a.request_id, '', c.revoked_by
		FROM approvals_v2 a INDEXED BY idx_approvals_v2_live CROSS JOIN machine_clients c ON c.id = a.client_id
		WHERE a.decision_status='approved' AND a.class='live' AND c.revoked_at IS NOT NULL LIMIT ?`
	revokedPendingV1SQL = `SELECT '', '', '', r.request_id, c.revoked_by
		FROM requests r INDEXED BY idx_requests_status CROSS JOIN machine_clients c ON c.id = r.client_id
		WHERE r.status = 'pending' AND c.revoked_at IS NOT NULL LIMIT ?`
)

// OpenOfRevokedClients returns what is still open of revoked clients: v2
// pending, v2 approved with something left to revoke, and v1 pending. limit is
// for each kind, so that one that can't be ended doesn't hold up the others. The
// caller adds the damaged rows it knows, which stay in the answer.
func (s *DB) OpenOfRevokedClients(ctx context.Context, limit int) ([]RevokedOpen, error) {
	var open []RevokedOpen
	for _, query := range []string{revokedPendingV2SQL, revokedLiveV2SQL, revokedPendingV1SQL} {
		rows, err := s.db.QueryContext(ctx, query, limit)
		if err != nil {
			return nil, fmt.Errorf("open requests of revoked clients: %w", err)
		}
		for rows.Next() {
			var r RevokedOpen
			if err := rows.Scan(&r.V2.ClientID, &r.V2.SubPrincipal, &r.V2.RequestID, &r.LegacyID, &r.By); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("open requests of revoked clients: %w", err)
			}
			open = append(open, r)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("open requests of revoked clients: %w", err)
		}
	}
	return open, nil
}

// SheddableV2SQL and DeletableV2SQL leave out rows that approvalplan won't shed
// or delete, also under pressure. Trying each of them costs every new request a
// transaction. The rows are judged again when it is their turn. DeletableV2SQL
// takes the latest submit_not_after.
const (
	SheddableV2SQL = `shed=0 AND decided_at IS NOT NULL AND audited_complete=1 AND class<>'live'`
	DeletableV2SQL = `submit_not_after<=? AND decided_at IS NOT NULL AND audited_complete=1 AND class='settled'`
)

// OverShareV2 returns the decided rows that may make room, oldest decision
// first: those of clients at or over their share of ceiling, and of every
// client that has no share because it is revoked or has no row. full counts and
// returns rows with details, to shed them; else all rows, to delete those of
// which the last submission time is no later than deletable.
func (s *DB) OverShareV2(ctx context.Context, ceiling int64, full bool, deletable time.Time) ([]V2Key, error) {
	// Rows with details are few and have an index of their own, which SQLite
	// uses only for this literal condition.
	counted, from, outer, free := "1", "approvals_v2 a", "approvals_v2 INDEXED BY idx_approvals_v2_delete", DeletableV2SQL
	args := []any{ceiling, deletable.Unix()}
	if full {
		counted = "shed = 0"
		from = "approvals_v2 a INDEXED BY idx_approvals_v2_full"
		outer = "approvals_v2 INDEXED BY idx_approvals_v2_full"
		free, args = SheddableV2SQL, args[:1]
	}
	rows, err := s.db.QueryContext(ctx, `
		WITH live(n) AS (SELECT max(1, count(*)) FROM machine_clients WHERE revoked_at IS NULL),
		over(id) AS (
			SELECT a.client_id FROM `+from+`
			LEFT JOIN machine_clients c ON c.id = a.client_id AND c.revoked_at IS NULL
			WHERE `+counted+` GROUP BY a.client_id
			HAVING c.id IS NULL OR count(*) >= max(1, ? / (SELECT n FROM live)))
		SELECT client_id, sub_principal, request_id FROM `+outer+`
		WHERE `+free+` AND client_id IN (SELECT id FROM over)
		ORDER BY decided_at, client_id, sub_principal, request_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("approvals over a share: %w", err)
	}
	defer rows.Close()
	var keys []V2Key
	for rows.Next() {
		var key V2Key
		if err := rows.Scan(&key.ClientID, &key.SubPrincipal, &key.RequestID); err != nil {
			return nil, fmt.Errorf("approvals over a share: %w", err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approvals over a share: %w", err)
	}
	return keys, nil
}

const recentAuditByClientSQL = `
		SELECT request_id, status, client_id, commands, signatures, created_at, resolved_at, approved_by, required_approvals, request_expires_at, terminal_reason
		FROM requests WHERE client_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?`

// RecentAuditByClient is RecentAudit for one client's rows.
func (s *DB) RecentAuditByClient(ctx context.Context, client string, limit int) ([]*store.Request, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, recentAuditByClientSQL, client, limit)
	if err != nil {
		return nil, fmt.Errorf("recent audit by client: %w", err)
	}
	defer rows.Close()
	return scanRequests(rows)
}

func (s *DB) machineClientTx(ctx context.Context, what string, change func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: begin: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := change(tx); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: commit: %w", what, err)
	}
	return nil
}

// requireMachineClientSchema refuses a database without the tables, and one
// from a newer program, where a later migration may change what a row means.
// Maintenance commands open a database without migrating it.
func requireMachineClientSchema(ctx context.Context, connection migrationExecutor) error {
	if err := validateMigrationLedger(ctx, connection); err != nil {
		return fmt.Errorf("this binary does not know the database's schema, use the binary that serves it: %w", err)
	}
	var migrated int
	if err := connection.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version = 12 AND name = 'machine_clients'`).Scan(&migrated); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if migrated == 0 {
		return errors.New("this database predates machine clients (schema version 12): start the signer once, it upgrades the database")
	}
	return nil
}

func requireLiveMachineClient(ctx context.Context, tx *sql.Tx, id string) error {
	var revoked bool
	err := tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM machine_clients WHERE id = ?`, id).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("no client %q: %w", id, store.ErrNotFound)
	}
	if err != nil {
		return err
	}
	if revoked {
		return fmt.Errorf("client %q: %w", id, store.ErrClientRevoked)
	}
	return nil
}

// refuseRevokedRequester returns policystore.ErrRequesterRevoked if the machine
// client that made a policy request is revoked.
func refuseRevokedRequester(ctx context.Context, tx *sql.Tx, id string) error {
	revoked, err := machineClientRevoked(ctx, tx, id)
	if err != nil {
		return fmt.Errorf("policy requester: %w", err)
	}
	if revoked {
		return policystore.ErrRequesterRevoked
	}
	return nil
}

func machineClientRevoked(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var revoked bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM machine_clients WHERE id = ? AND revoked_at IS NOT NULL)`, id).Scan(&revoked)
	return revoked, err
}

// machineKeyUser returns the client that had the key with the hash sum, or "".
func machineKeyUser(ctx context.Context, tx *sql.Tx, sum string) (string, error) {
	var client string
	err := tx.QueryRowContext(ctx, `SELECT client FROM machine_client_keys WHERE sha256 = ?`, sum).Scan(&client)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return client, nil
}

func rememberMachineKey(ctx context.Context, tx *sql.Tx, sum, client string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO machine_client_keys (sha256, client) VALUES (?, ?)`, sum, client)
	return err
}

func newMachineKey(ctx context.Context, tx *sql.Tx, sum, client string) error {
	user, err := machineKeyUser(ctx, tx, sum)
	if err != nil {
		return err
	}
	if user != "" {
		return fmt.Errorf("%w: this key was used before, by client %q", store.ErrDuplicate, user)
	}
	return rememberMachineKey(ctx, tx, sum, client)
}

// putMachineClientEvent writes the event to the audit outbox of v1 expiry, in
// the transaction of the change. The random part keeps two events of one client
// in one second apart.
func putMachineClientEvent(ctx context.Context, tx *sql.Tx, event, id, by string, now time.Time) error {
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT `+shownOwnerSQL+` FROM machine_clients c WHERE c.id = ?`, id).Scan(&owner); err != nil {
		return fmt.Errorf("client event: %w", err)
	}
	evidence, err := json.Marshal(MachineClientEvidence{Event: event, Client: id, Owner: owner, By: by})
	if err != nil {
		return fmt.Errorf("client event: %w", err)
	}
	var unique [8]byte
	if _, err := rand.Read(unique[:]); err != nil {
		return fmt.Errorf("client event: %w", err)
	}
	key := fmt.Sprintf("%s%s:%x:%x", MachineClientEventPrefix, event, sha256.Sum256([]byte(id)), unique)
	if _, err := tx.ExecContext(ctx, `INSERT INTO legacy_expiry_outbox(event_key,request_id,resolved_at,evidence) VALUES (?,'',?,?)`, key, now.Unix(), evidence); err != nil {
		return fmt.Errorf("client event: %w", err)
	}
	return nil
}
