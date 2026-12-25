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

// FirstKeyNotice is the text for a client whose token is the key in the key
// file, else "".
func FirstKeyNotice(client sqlitestore.MachineClient) string {
	if !client.FirstKey || client.RevokedAt != nil {
		return ""
	}
	return client.ID + " uses the key in the key file. Other machines that have that key count as this client, and other people can approve their own requests. If any do, give each its own key, then rotate this one."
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

// withCaller runs read in a transaction, after the check of the caller.
func (e *ApprovalV2Engine) withCaller(ctx context.Context, read func(*sql.Tx) error) error {
	tx, end, err := e.begin(ctx)
	if err != nil {
		return err
	}
	defer end()
	if err := e.checkCaller(ctx, tx); err != nil {
		return err
	}
	return read(tx)
}

// setOwner fills in the owner of the client that asked, whose approval must not
// count. A failed read refuses the vote. So does a revoked client: the worker
// cancels its requests a moment later, but an approved enrollment takes effect
// with the vote.
func (e *ApprovalV2Engine) setOwner(ctx context.Context, tx *sql.Tx, client string, flags *ap.VoteFlags) error {
	if e.config.MachineClients == nil {
		return nil
	}
	owner, err := e.config.MachineClients.MachineClientOwner(ctx, tx, client)
	if err != nil {
		return approvalTransactionError(err)
	}
	flags.Owner = owner
	if err := e.config.MachineClients.RequireNotRevokedTx(ctx, tx, client); errors.Is(err, store.ErrClientRevoked) {
		return err
	} else if err != nil {
		return approvalTransactionError(err)
	}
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

// makeRoom frees rows for client, the oldest decisions first: details, or whole
// rows. With own the client is at its share and pays with its own rows. Else it
// is under its share and the total is at the ceiling, so those pay that are at
// or over theirs.
func (e *ApprovalV2Engine) makeRoom(ctx context.Context, client string, wholeRows, own bool) error {
	needed := func() (bool, error) {
		var room rowRoom
		// One that is shut out by now must not cost others their details.
		err := e.withCaller(ctx, func(tx *sql.Tx) (err error) {
			room, err = e.rowRoom(ctx, tx, client)
			return err
		})
		atShare, atCeiling := room.ownFull, room.full
		if wholeRows {
			atShare, atCeiling = room.ownRows, room.rows
		}
		if own {
			return atShare, err
		}
		return atCeiling && !atShare, err
	}
	need, err := needed()
	if err != nil || !need {
		return err
	}
	var keys []sqlitestore.V2Key
	deletable := e.now().Wall.Add(-ap.DeleteFloor)
	switch {
	case own:
		query, args := ownDetailsSQL, []any(nil)
		if wholeRows {
			query, args = ownRowsSQL, append(args, deletable.Unix())
		}
		if e.config.MachineClients != nil {
			query, args = query+` AND client_id=?`, append(args, client)
		}
		keys, err = e.approvalKeys(ctx, query+` ORDER BY decided_at,client_id,sub_principal,request_id`, args...)
	case wholeRows:
		keys, err = e.config.MachineClients.OverShareV2(ctx, e.config.MaxRows, false, deletable)
	default:
		keys, err = e.config.MachineClients.OverShareV2(ctx, e.config.MaxFullRows, true, deletable)
	}
	if err != nil {
		return approvalReadError(err)
	}
	for _, key := range keys {
		if e.damaged.has(key) {
			continue
		}
		if err := e.reconcileRow(ctx, key, !wholeRows, wholeRows); err != nil && !isMissingApproval(err) && !e.isDamaged(key, err) {
			return err
		}
		if need, err := needed(); err != nil || !need {
			return err
		}
	}
	return nil
}

// ownDetailsSQL and ownRowsSQL pick rows that can lose their details, or go.
// Without the hints SQLite reads all old rows of a client.
const (
	ownDetailsSQL = `SELECT client_id,sub_principal,request_id FROM approvals_v2 INDEXED BY idx_approvals_v2_full
 WHERE ` + sqlitestore.SheddableV2SQL
	ownRowsSQL = `SELECT client_id,sub_principal,request_id FROM approvals_v2 INDEXED BY idx_approvals_v2_delete
 WHERE ` + sqlitestore.DeletableV2SQL
)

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

// endRecord ends one open request in by's name: a pending one is canceled, for
// reason if there is one, an approved one revoked, which leaves alone what was
// already used.
func (e *ApprovalV2Engine) endRecord(ctx context.Context, key sqlitestore.V2Key, by, reason string) error {
	_, _, err := e.transact(ctx, key, func(_ *sql.Tx, before *ap.R1, _ ap.Now) (ap.Command, ap.Inputs, error) {
		switch {
		case before == nil:
			return nil, ap.Inputs{}, &ap.CodeError{Code: ap.CodeNotFound}
		case before.Header.Decision == nil:
			return ap.AdminCancel{PlanHash: before.Header.PlanHash, Admin: by, Reason: reason}, ap.Inputs{}, nil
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
	open, err := e.config.MachineClients.OpenOfRevokedClients(ctx, ap.FlushBatch+e.damaged.len())
	if err != nil {
		return err
	}
	var result, damaged error
	for _, request := range open {
		if err := ctx.Err(); err != nil {
			return err
		}
		if request.LegacyID != "" {
			_, _, err = e.config.MachineClients.CancelLegacy(ctx, request.LegacyID, e.now().Wall, request.By)
		} else {
			if e.damaged.has(request.V2) {
				continue
			}
			err = e.endRecord(ctx, request.V2, request.By, "")
			if e.isDamaged(request.V2, err) {
				damaged = err
				continue
			}
		}
		if err != nil && !isMissingApproval(err) {
			result = errors.Join(result, err)
		}
	}
	return errors.Join(result, damaged)
}
