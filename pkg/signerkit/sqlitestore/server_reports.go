package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// SaveServerReports keeps reported key ids, each in place of the last report
// under the same account and host key. It returns one value per report, in
// order: false for a server that isn't on the list, for which nothing is kept.
// A report goes when its server is removed or its entry changes, and loses its key
// ids when its client is revoked. A client revoked by now stores nothing:
// store.ErrClientRevoked.
func (s *DB) SaveServerReports(ctx context.Context, reports []serverlist.Report) ([]bool, error) {
	fail := func(err error) ([]bool, error) { return nil, fmt.Errorf("save server reports: %w", err) }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tx.Rollback() }()
	list, _, err := s.ServerList(ctx, tx)
	if err != nil {
		return fail(err)
	}
	stored := make([]bool, len(reports))
	for i, r := range reports {
		if err := s.RequireNotRevokedTx(ctx, tx, r.By); err != nil {
			return fail(err)
		}
		stored[i] = slices.ContainsFunc(list.Entries, func(e ap.ServerEntry) bool {
			return e.Account == r.Account && slices.Contains(e.Fingerprints, r.Fingerprint)
		})
		if !stored[i] {
			continue
		}
		ids, err := json.Marshal(r.KeyIDs)
		if err != nil {
			return fail(err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO server_reports (fingerprint, account, key_ids, reported_by, reported_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (fingerprint, account) DO UPDATE SET key_ids = excluded.key_ids, reported_by = excluded.reported_by, reported_at = excluded.reported_at`,
			r.Fingerprint, r.Account, string(ids), r.By, r.At.Unix()); err != nil {
			return fail(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	return stored, nil
}

// ReadServerReports reads the server list and the reported key ids from the
// database at path, for a person who is about to destroy a signing key. It may
// run as root and beside the service: it changes no file and makes none.
func ReadServerReports(ctx context.Context, path string) (list serverlist.List, reports []serverlist.Report, err error) {
	err = readUntouched(ctx, path, func(db *DB, tx *sql.Tx) error {
		if err := validateMigrationLedger(ctx, tx); err != nil {
			return fmt.Errorf("this binary does not know the database's schema, use the binary that serves it: %w", err)
		}
		var migrated int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version = 13`).Scan(&migrated); err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		if migrated == 0 {
			return errors.New("the database is older than the server list (schema version 13): start the service once with this version")
		}
		if list, _, err = db.ServerList(ctx, tx); err != nil {
			return err
		}
		reports, err = serverReports(ctx, tx)
		return err
	})
	if err != nil {
		return serverlist.List{}, nil, err
	}
	return list, reports, nil
}

func serverReports(ctx context.Context, tx *sql.Tx) ([]serverlist.Report, error) {
	rows, err := tx.QueryContext(ctx, `SELECT account, fingerprint, key_ids, reported_by, reported_at FROM server_reports ORDER BY account, fingerprint`)
	if err != nil {
		return nil, fmt.Errorf("read server reports: %w", err)
	}
	defer rows.Close()
	var reports []serverlist.Report
	for rows.Next() {
		var r serverlist.Report
		var ids string
		var at int64
		if err := rows.Scan(&r.Account, &r.Fingerprint, &ids, &r.By, &at); err != nil {
			return nil, fmt.Errorf("read server reports: %w", err)
		}
		if err := json.Unmarshal([]byte(ids), &r.KeyIDs); err != nil {
			return nil, fmt.Errorf("read server reports: key ids: %w", err)
		}
		r.At = time.Unix(at, 0).UTC()
		reports = append(reports, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read server reports: %w", err)
	}
	return reports, nil
}
