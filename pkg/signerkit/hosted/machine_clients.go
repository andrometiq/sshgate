package hosted

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Machine clients: which machine asks, what it may see, how much room it has,
// and what ends when it is revoked. Without Config.MachineClients every caller
// with the one configured key is the configured client.

// ErrMachineClientsStore is returned when Config.MachineClients isn't the
// database that holds the requests. The checks of a caller run inside the
// transactions of its requests, so they would look in the wrong place.
var ErrMachineClientsStore = errors.New("hosted: MachineClients must be the same database as Store")

// machineCaller is who sent a machine request: the client, and the hash of the
// token it came with, to check later that this token still is the client's.
type machineCaller struct{ Client, TokenSHA256 string }

type machineCallerContextKey struct{}

func machineCallerFromContext(ctx context.Context) (machineCaller, bool) {
	caller, ok := ctx.Value(machineCallerContextKey{}).(machineCaller)
	return caller, ok
}

func machinePrincipalFromContext(ctx context.Context) (string, bool) {
	caller, _ := machineCallerFromContext(ctx)
	return caller.Client, caller.Client != ""
}

func tokenSHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// callerByToken finds the client of a bearer token. store.ErrNotFound means
// that the token opens nothing; any other error is the database's.
func (s *Server) callerByToken(ctx context.Context, token string) (machineCaller, error) {
	caller := machineCaller{Client: s.MachineClientID, TokenSHA256: tokenSHA256(token)}
	if s.machineClients == nil {
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.APIKey)) != 1 {
			return machineCaller{}, store.ErrNotFound
		}
		return caller, nil
	}
	var err error
	caller.Client, err = s.machineClients.MachineClientByToken(ctx, caller.TokenSHA256)
	return caller, err
}

// recheckCaller looks the caller's token up again after a wait, in which the
// client may have been revoked or got another token: store.ErrClientRevoked.
func (s *Server) recheckCaller(ctx context.Context) error {
	if s.machineClients == nil {
		return nil
	}
	caller, ok := machineCallerFromContext(ctx)
	if !ok {
		return store.ErrClientRevoked
	}
	_, err := s.machineClients.MachineClientByToken(ctx, caller.TokenSHA256)
	if errors.Is(err, store.ErrNotFound) {
		return store.ErrClientRevoked
	}
	return err
}

// writeCallerError answers a caller that has no client (any more) with 401, and
// a failed lookup with 503: a 401 tells people to change the key.
func (s *Server) writeCallerError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrClientRevoked) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !errors.Is(err, context.Canceled) { // else the machine itself hung up
		s.Logger.Printf("machine client lookup: %v", err)
	}
	writeJSONError(w, http.StatusServiceUnavailable, "machine clients unavailable")
}

// configuredClientOnly answers every other client with the 404 of an unknown
// route. The policy authority fixes its requester for good, and its voter list
// leaves out that one name.
func (s *Server) configuredClientOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if caller, ok := machineCallerFromContext(r.Context()); !ok || caller.Client != s.MachineClientID {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientRateLimiter counts each client's requests in one-minute windows. It is
// asked only after the token check, so it holds no more names than there are
// clients.
type clientRateLimiter struct {
	mu      sync.Mutex
	windows map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	count int
}

func (l *clientRateLimiter) allow(client string, max int) bool {
	now := time.Now().UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	window := l.windows[client]
	if window == nil || now.Sub(window.start) >= time.Minute {
		if l.windows == nil {
			l.windows = make(map[string]*rateWindow)
		}
		l.windows[client] = &rateWindow{start: now, count: 1}
		return true
	}
	if window.count >= max {
		return false
	}
	window.count++
	return true
}

// allowMachine answers 429 when the caller is over its limit.
func allowMachine(w http.ResponseWriter, r *http.Request, limiter *clientRateLimiter, max int, message string) bool {
	caller, _ := machineCallerFromContext(r.Context())
	if limiter.allow(caller.Client, max) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	writeJSONError(w, http.StatusTooManyRequests, message)
	return false
}

// importMachineClient takes the configured key as the configured client's
// token, and writes the clients to the log. An error means: don't start.
func (s *Server) importMachineClient(ctx context.Context) error {
	imported, err := s.machineClients.ImportMachineClient(ctx, s.MachineClientID, tokenSHA256(s.APIKey), time.Now().UTC())
	if err != nil {
		return err
	}
	if warning := sqlitestore.TypedKeyWarning(s.APIKey); warning != "" {
		s.Logger.Print(warning)
	}
	if imported.Revoked {
		s.Logger.Printf("machine client %s is revoked for good, so the key file opens nothing: use a new --machine-client-id with a new key", s.MachineClientID)
	}
	clients, err := s.machineClients.ListMachineClients(ctx)
	if err != nil {
		return err
	}
	s.Logger.Print(machineClientsLine(clients))
	for _, client := range clients {
		if notice := FirstKeyNotice(client); notice != "" {
			s.Logger.Print(notice)
		}
	}
	return nil
}

// clientsShown caps the clients named in the start-up line, which the log
// transport drops whole when it is too long.
const clientsShown = 32

func machineClientsLine(clients []sqlitestore.MachineClient) string {
	var shown []string
	live := 0
	for _, client := range clients {
		if client.RevokedAt != nil {
			continue
		}
		if live++; live > clientsShown {
			continue
		}
		text := client.ID + " (no owner"
		if client.Owner != "" {
			text = client.ID + " (owner " + client.Owner
		}
		if client.FromKeyFile {
			text += ", from the key file"
		}
		shown = append(shown, text+")")
	}
	line := "machine clients: none"
	if live > 0 {
		line = "machine clients: " + strings.Join(shown, ", ")
	}
	if live > clientsShown {
		line += fmt.Sprintf(" and %d more", live-clientsShown)
	}
	return line
}

// FirstKeyNotice is the text for a client whose token still is the key from the
// key file, which every machine may hold, else "".
func FirstKeyNotice(client sqlitestore.MachineClient) string {
	if !client.FirstKey || client.RevokedAt != nil {
		return ""
	}
	return client.ID + " still uses the first key: everyone who holds it counts as this client, and other people can approve their own requests. Give each machine its own, then rotate this one."
}

// checkCaller returns store.ErrClientRevoked if the caller was revoked, or its
// token replaced, since the request was let in. It runs in the transaction of
// what the caller asks for, so nothing comes in between.
func (e *ApprovalV2Engine) checkCaller(ctx context.Context, tx *sql.Tx) error {
	if e.config.MachineClients == nil {
		return nil
	}
	caller, ok := machineCallerFromContext(ctx)
	if !ok {
		return store.ErrClientRevoked
	}
	err := e.config.MachineClients.CheckMachineTokenTx(ctx, tx, caller.Client, caller.TokenSHA256)
	if err != nil && !errors.Is(err, store.ErrClientRevoked) {
		return approvalTransactionError(err)
	}
	return err
}

// setOwner fills in the owner of the client that asked, whose approval must not
// count. A failed read refuses the vote.
func (e *ApprovalV2Engine) setOwner(ctx context.Context, tx *sql.Tx, client string, flags *ap.VoteFlags) error {
	if e.config.MachineClients == nil {
		return nil
	}
	owner, err := e.config.MachineClients.MachineClientOwner(ctx, tx, client)
	if err != nil {
		return approvalTransactionError(err)
	}
	flags.Owner = owner
	return nil
}

// rowRoom says which limits are reached: a client's shares of the rows with
// details and of all rows, and the two ceilings themselves.
type rowRoom struct{ ownFull, ownRows, full, rows bool }

// clientShare is one client's part of a ceiling.
func clientShare(ceiling, clients int64) int64 {
	return max(1, ceiling/max(1, clients))
}

// rowRoom judges client's rows under the caller's write lock. A revoked client,
// or a name without a row, has no share, so its limits are always reached.
// Without machine clients all rows count as one client's.
func (e *ApprovalV2Engine) rowRoom(ctx context.Context, tx *sql.Tx, client string) (rowRoom, error) {
	counts, err := e.config.Store.CountV2(ctx, tx)
	if err != nil {
		return rowRoom{}, approvalTransactionError(err)
	}
	use := sqlitestore.ClientUse{Full: counts.Full, All: counts.All, Clients: 1, Live: true}
	if e.config.MachineClients != nil {
		if use, err = e.config.MachineClients.ClientUseTx(ctx, tx, client); err != nil {
			return rowRoom{}, approvalTransactionError(err)
		}
	}
	return rowRoom{
		ownFull: !use.Live || use.Full >= clientShare(e.config.MaxFullRows, use.Clients),
		ownRows: !use.Live || use.All >= clientShare(e.config.MaxRows, use.Clients),
		full:    counts.Full >= e.config.MaxFullRows,
		rows:    counts.All >= e.config.MaxRows,
	}, nil
}

// roomSurplus returns how many rows makeRoom must free for client to have room
// for one new row, or 0 when no reclamation is needed. It checks the caller in
// the same transaction so a shut-out caller sheds nothing.
func (e *ApprovalV2Engine) roomSurplus(ctx context.Context, client string, wholeRows, own bool) (int64, error) {
	tx, err := e.config.Store.BeginV2(ctx)
	if err != nil {
		return 0, approvalReadError(err)
	}
	defer tx.Rollback()
	// One that is shut out by now must not cost others their details.
	if err := e.checkCaller(ctx, tx); err != nil {
		return 0, err
	}
	counts, err := e.config.Store.CountV2(ctx, tx)
	if err != nil {
		return 0, approvalTransactionError(err)
	}
	use := sqlitestore.ClientUse{Full: counts.Full, All: counts.All, Clients: 1, Live: true}
	if e.config.MachineClients != nil {
		if use, err = e.config.MachineClients.ClientUseTx(ctx, tx, client); err != nil {
			return 0, approvalTransactionError(err)
		}
	}
	ceiling, total, mine := e.config.MaxFullRows, counts.Full, use.Full
	if wholeRows {
		ceiling, total, mine = e.config.MaxRows, counts.All, use.All
	}
	share := clientShare(ceiling, use.Clients)
	atShare := !use.Live || mine >= share
	if own {
		if !use.Live {
			return mine, nil
		}
		if mine < share {
			return 0, nil
		}
		return mine - share + 1, nil
	}
	if atShare || total < ceiling {
		return 0, nil
	}
	return total - ceiling + 1, nil
}

// makeRoom frees rows for client, the oldest decisions first: details, or whole
// rows. With own the client is at its share and pays with its own rows. Else it
// is under its share and the total is at the ceiling, so those pay that are at
// or over theirs. It works out the surplus once and stops after freeing that
// many rows (or sooner if reclaim observes the limit is already met).
func (e *ApprovalV2Engine) makeRoom(ctx context.Context, client string, wholeRows, own bool) error {
	surplus, err := e.roomSurplus(ctx, client, wholeRows, own)
	if err != nil || surplus <= 0 {
		return err
	}
	var keys []sqlitestore.V2Key
	switch {
	case own:
		// Literal shed=0 lets SQLite use idx_approvals_v2_full rather than
		// scanning old shed rows.
		query, args := `SELECT client_id,sub_principal,request_id FROM approvals_v2 WHERE decided_at IS NOT NULL`, []any(nil)
		if !wholeRows {
			query = `SELECT client_id,sub_principal,request_id FROM approvals_v2 INDEXED BY idx_approvals_v2_full WHERE decided_at IS NOT NULL AND shed=0`
		}
		if e.config.MachineClients != nil {
			query, args = query+` AND client_id=?`, append(args, client)
		}
		keys, err = e.approvalKeys(ctx, query+` ORDER BY decided_at,client_id,sub_principal,request_id`, args...)
	case wholeRows:
		keys, err = e.config.MachineClients.OverShareV2(ctx, e.config.MaxRows, false)
	default:
		keys, err = e.config.MachineClients.OverShareV2(ctx, e.config.MaxFullRows, true)
	}
	if err != nil {
		return approvalReadError(err)
	}
	remaining := surplus
	for _, key := range keys {
		freed, done, err := e.reconcileRowOutcome(ctx, key, !wholeRows, wholeRows)
		if err != nil && !isMissingApproval(err) {
			return err
		}
		if done {
			return nil
		}
		if freed {
			remaining--
			if remaining <= 0 {
				return nil
			}
		}
	}
	return nil
}

// clientsAtShareSQL names the clients that have used up their share of all rows.
const clientsAtShareSQL = `SELECT c.id FROM machine_clients c WHERE c.revoked_at IS NULL
 AND (SELECT count(*) FROM approvals_v2 a WHERE a.client_id = c.id) >=
  max(1, ? / (SELECT count(*) FROM machine_clients WHERE revoked_at IS NULL)) ORDER BY c.id`

func (e *ApprovalV2Engine) clientsAtShare(ctx context.Context, tx *sql.Tx) ([]string, error) {
	if e.config.MachineClients == nil {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, clientsAtShareSQL, e.config.MaxRows)
	if err != nil {
		return nil, approvalTransactionError(err)
	}
	defer rows.Close()
	var clients []string
	for rows.Next() {
		var client string
		if err := rows.Scan(&client); err != nil {
			return nil, approvalTransactionError(err)
		}
		clients = append(clients, client)
	}
	if err := rows.Err(); err != nil {
		return nil, approvalTransactionError(err)
	}
	return clients, nil
}

// endRecord ends one open request in by's name: a pending one is canceled, an
// approved one revoked, which leaves alone what was already used.
func (e *ApprovalV2Engine) endRecord(ctx context.Context, key sqlitestore.V2Key, by string) error {
	_, _, err := e.transact(ctx, key, func(_ *sql.Tx, before *ap.R1, _ ap.Now) (ap.Command, ap.Inputs, error) {
		switch {
		case before == nil:
			return nil, ap.Inputs{}, &ap.CodeError{Code: ap.CodeNotFound}
		case before.Header.Decision == nil:
			return ap.AdminCancel{PlanHash: before.Header.PlanHash, Admin: by}, ap.Inputs{}, nil
		}
		return ap.Revoke{By: by}, ap.Inputs{}, nil
	})
	return err
}

// endRevokedClients ends what revoked clients left open, in the name of the
// person who revoked each. One request that can't be ended doesn't hold up the
// others.
func (e *ApprovalV2Engine) endRevokedClients(ctx context.Context) error {
	if e.config.MachineClients == nil {
		return nil
	}
	open, err := e.config.MachineClients.OpenOfRevokedClients(ctx, ap.FlushBatch)
	if err != nil {
		return err
	}
	var result error
	for _, request := range open {
		if err := ctx.Err(); err != nil {
			return err
		}
		if request.LegacyID != "" {
			_, _, err = e.config.MachineClients.CancelLegacy(ctx, request.LegacyID, e.now().Wall, request.By)
		} else {
			err = e.endRecord(ctx, request.V2, request.By)
		}
		if err != nil && !isMissingApproval(err) {
			result = errors.Join(result, err)
		}
	}
	return result
}
