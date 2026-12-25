package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// ListState is what the database keeps about the server list besides the list.
type ListState struct {
	// Revision counts the changes, and SweptRevision is the last one whose
	// ended requests have all been ended.
	Revision, SweptRevision int64
	ChangedBy               string // empty before the first change
	ChangedAt               time.Time
	Enrolled                []Enrolled // of each entry, in the order of the list
}

// Enrolled says who approved an entry as it is, and when.
type Enrolled struct {
	By string
	At time.Time
}

// ServerRemovedEventPrefix starts the outbox key of a server's removal. The
// revision that the removal made follows.
const ServerRemovedEventPrefix = "server-removed:"

// ServerRemovedEvidence is the outbox evidence of a removal.
type ServerRemovedEvidence struct {
	Server ap.ServerEntry `json:"server"`
	By     string         `json:"by"`
}

// One statement, so that a plain read sees one state of the list too.
const serverListSQL = `
	SELECT s.enabled, s.revision, s.swept_revision, coalesce(s.changed_by, ''), coalesce(s.changed_at, 0),
		v.name, v.account, v.read_only, v.host, v.port, v.enrolled_by, v.enrolled_at, k.fingerprint
	FROM server_list_state s LEFT JOIN servers v ON 1
		LEFT JOIN server_host_keys k ON k.name_key = v.name_key AND k.account = v.account
	ORDER BY v.name_key, k.fingerprint`

// ServerList reads the server list. tx may be nil. A list that breaks its own
// rules is an *ap.Refusal, server_list_unusable, with the cause for the log. Any
// other error is the database's. Neither may be taken for an empty list: with an
// empty one the signer checks nothing.
func (s *DB) ServerList(ctx context.Context, tx *sql.Tx) (serverlist.List, ListState, error) {
	var queryer policyQueryer = s.db
	if tx != nil {
		queryer = tx
	}
	unusable := func(cause error) (serverlist.List, ListState, error) {
		return serverlist.List{}, ListState{}, fmt.Errorf("read the server list: %w: %w", ap.RefuseListUnusable(), cause)
	}
	failed := func(err error) (serverlist.List, ListState, error) {
		return serverlist.List{}, ListState{}, fmt.Errorf("read the server list: %w", err)
	}
	rows, err := queryer.QueryContext(ctx, serverListSQL)
	if err != nil {
		return failed(err)
	}
	defer rows.Close()
	var list serverlist.List
	var state ListState
	found := false
	for rows.Next() {
		var changedAt int64
		var name, account, host, enrolledBy, fingerprint sql.NullString
		var readOnly sql.NullBool
		var port, enrolledAt sql.NullInt64
		if err := rows.Scan(&list.On, &state.Revision, &state.SweptRevision, &state.ChangedBy, &changedAt,
			&name, &account, &readOnly, &host, &port, &enrolledBy, &enrolledAt, &fingerprint); err != nil {
			return unusable(err)
		}
		if found = true; state.ChangedBy != "" {
			state.ChangedAt = time.Unix(changedAt, 0).UTC()
		}
		if !name.Valid {
			continue // no servers
		}
		n := len(list.Entries)
		if n == 0 || list.Entries[n-1].Name != name.String {
			list.Entries = append(list.Entries, ap.ServerEntry{Name: name.String, Account: account.String, ReadOnly: readOnly.Bool, Host: host.String, Port: int(port.Int64)})
			state.Enrolled = append(state.Enrolled, Enrolled{enrolledBy.String, time.Unix(enrolledAt.Int64, 0).UTC()})
			n++
		}
		if fingerprint.Valid {
			list.Entries[n-1].Fingerprints = append(list.Entries[n-1].Fingerprints, fingerprint.String)
		}
	}
	if err := rows.Err(); err != nil {
		return failed(err)
	}
	if !found {
		return unusable(errors.New("server_list_state has no row"))
	}
	if err := list.Validate(); err != nil {
		return unusable(err)
	}
	return list, state, nil
}

// SaveServerList replaces old, the list as this transaction read it, by new, in
// the name of the person by. It writes only the entries that differ.
func (s *DB) SaveServerList(ctx context.Context, tx *sql.Tx, old, new serverlist.List, by string, at time.Time) error {
	if tx == nil {
		return errors.New("sqlitestore: SaveServerList requires a transaction")
	}
	// Requests end in this name later, and only an operator ID can end them.
	if !ap.ValidOperatorID(by) {
		return errors.New("save the server list: by is not an operator ID")
	}
	if err := new.Validate(); err != nil {
		return fmt.Errorf("save the server list: %w", err)
	}
	one := func(query string, args ...any) error {
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("save the server list: %w", err)
		}
		n, err := result.RowsAffected()
		if err == nil && n != 1 {
			err = errors.New("the list is not the one that was read")
		}
		if err != nil {
			return fmt.Errorf("save the server list: %w", err)
		}
		return nil
	}
	// First every delete: a host key or a name can move to another entry.
	for _, e := range missing(old, new) {
		if err := one(`DELETE FROM servers WHERE name_key = lower(?)`, e.Name); err != nil {
			return err
		}
	}
	for _, e := range missing(new, old) {
		if err := one(`INSERT INTO servers (name_key, name, account, read_only, host, port, enrolled_by, enrolled_at) VALUES (lower(?1), ?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
			e.Name, e.Account, e.ReadOnly, e.Host, e.Port, by, at.Unix()); err != nil {
			return err
		}
		for _, fp := range e.Fingerprints {
			if err := one(`INSERT INTO server_host_keys (fingerprint, account, name_key) VALUES (?, ?, lower(?))`, fp, e.Account, e.Name); err != nil {
				return err
			}
		}
	}
	return one(`UPDATE server_list_state SET enabled = ?, revision = revision + 1, changed_by = ?, changed_at = ? WHERE id = 1`, new.On, by, at.Unix())
}

// missing returns the entries of l that other doesn't have exactly like that.
func missing(l, other serverlist.List) []ap.ServerEntry {
	has := make(map[string]ap.ServerEntry, len(other.Entries))
	for _, e := range other.Entries {
		has[e.Name] = e
	}
	var out []ap.ServerEntry
	for _, e := range l.Entries {
		if !reflect.DeepEqual(has[e.Name], e) {
			out = append(out, e)
		}
	}
	return out
}

// RemoveServer takes the entry called name off the list, in the name of the
// person by. check runs first in the same transaction, and its error is
// returned as it is. An unknown name is store.ErrNotFound, a list that has
// changed since revision store.ErrListChanged.
func (s *DB) RemoveServer(ctx context.Context, name string, revision int64, by string, at time.Time, check func(*sql.Tx) error) (ap.ServerEntry, error) {
	fail := func(err error) (ap.ServerEntry, error) {
		return ap.ServerEntry{}, fmt.Errorf("remove a server: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tx.Rollback() }()
	if check != nil {
		if err := check(tx); err != nil {
			return ap.ServerEntry{}, err
		}
	}
	list, state, err := s.ServerList(ctx, tx)
	if err != nil {
		return fail(err)
	}
	if state.Revision != revision {
		return fail(store.ErrListChanged)
	}
	after, found := serverlist.Remove(list, name)
	if !found {
		return fail(store.ErrNotFound)
	}
	gone := missing(list, after)[0]
	if err := s.SaveServerList(ctx, tx, list, after, by, at); err != nil {
		return ap.ServerEntry{}, err
	}
	evidence, err := json.Marshal(ServerRemovedEvidence{Server: gone, By: by})
	if err != nil {
		return fail(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO legacy_expiry_outbox(event_key,request_id,resolved_at,evidence) VALUES (?,'',?,?)`,
		fmt.Sprintf("%s%d", ServerRemovedEventPrefix, revision+1), at.Unix(), evidence); err != nil {
		return fail(fmt.Errorf("audit row: %w", err))
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	return gone, nil
}

// MarkServerListSwept records that every request which the list no longer
// allows at revision has been ended.
func (s *DB) MarkServerListSwept(ctx context.Context, revision int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE server_list_state SET swept_revision = ?1 WHERE id = 1 AND swept_revision < ?1`, revision)
	if err != nil {
		return fmt.Errorf("server list swept: %w", err)
	}
	return nil
}

const (
	openPendingV2SQL = selectV2 + ` INDEXED BY idx_approvals_v2_pending WHERE decision_status IS NULL`
	openLiveV2SQL    = selectV2 + ` INDEXED BY idx_approvals_v2_live WHERE decision_status='approved' AND class='live'`
)

// EachOpenV2 calls each for every v2 row that a change of the server list can
// end: pending, or approved with something left to revoke. each must not use the
// database. A row that can't be decoded is only counted: nothing can be signed
// from it, and it must not hold up the others.
func (s *DB) EachOpenV2(ctx context.Context, each func(*V2Row)) (unreadable int, err error) {
	for _, query := range []string{openPendingV2SQL, openLiveV2SQL} {
		n, err := eachV2(ctx, s.db, query, each)
		if err != nil {
			return 0, fmt.Errorf("open approvals: %w", err)
		}
		unreadable += n
	}
	return unreadable, nil
}

// EachRecentDecidedV2 calls each for the newest decided v2 rows, newest first,
// under the same rules as EachOpenV2.
func (s *DB) EachRecentDecidedV2(ctx context.Context, limit int, each func(*V2Row)) (unreadable int, err error) {
	unreadable, err = eachV2(ctx, s.db, recentDecidedV2SQL, each, limitV2(limit))
	if err != nil {
		return 0, fmt.Errorf("recent approvals: %w", err)
	}
	return unreadable, nil
}

// agentV2SQL leaves out what isn't an agent's ask before a record is decoded: an
// ordinary job can be large. json_extract alone fails the query at a damaged one.
const agentV2SQL = ` AND CASE WHEN json_valid(CAST(record_json AS TEXT))
	THEN json_extract(CAST(record_json AS TEXT), '$.header.coordinator') = '` + string(ap.CoordinatorAgent) + `' END`

// OpenOrSinceV2 returns the asks of one login that are open, or were created
// since then, in no order and without those that can't be decoded.
func (s *DB) OpenOrSinceV2(ctx context.Context, tx *sql.Tx, client, sub string, since time.Time) ([]ap.R1, error) {
	if tx == nil {
		return nil, errors.New("sqlitestore: OpenOrSinceV2 requires a transaction")
	}
	var own []ap.R1
	for _, query := range []string{
		openPendingV2SQL + ` AND client_id=? AND sub_principal=? AND created_at<?`,
		openLiveV2SQL + ` AND client_id=? AND sub_principal=? AND created_at<?`,
		selectV2 + ` WHERE client_id=? AND sub_principal=? AND created_at>=?`,
	} {
		if _, err := eachV2(ctx, tx, query+agentV2SQL, func(row *V2Row) { own = append(own, row.Record) }, client, sub, since.Unix()); err != nil {
			return nil, fmt.Errorf("own asks: %w", err)
		}
	}
	return own, nil
}

func eachV2(ctx context.Context, from policyQueryer, query string, each func(*V2Row), args ...any) (unreadable int, err error) {
	rows, err := from.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		row, err := scanV2(rows)
		if err != nil {
			unreadable++
			continue
		}
		each(row)
	}
	return unreadable, rows.Err()
}
