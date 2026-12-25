package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/redact"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// maxMachineBody bounds the bearer-gated submission envelope. One MiB is
// ample for a bulk command request while preventing an authenticated client
// from making the server buffer an unbounded JSON body.
const (
	maxMachineBody     = 256 << 10
	maxCommandsPerSign = 64
	maxCommandBytes    = 16 << 10
	maxServerBytes     = 256
	maxHostKeyFPBytes  = 512
)

// signRequest is the body shape of POST /v1/sign. It mirrors the
// design spec §"v2 vision → Wire protocol" exactly so the
// HostedServerBackend client (commit 3 of the scaffold series) can
// encode/decode the same struct on both ends.
//
// Context is intentionally a free-form map for v2.0; v2.1 will define
// a typed shape (claude_session_id, user_intent, etc.) once the LLM
// explainer is wired up on the server side.
type signRequest struct {
	ClientID string                 `json:"client_id"`
	Commands []signRequestCmd       `json:"commands"`
	Context  map[string]interface{} `json:"context,omitempty"`
}

// signRequestCmd is one queued command. Field names match the v1 Unix-
// socket wire format (server, cmd, ttl_seconds) so a future migration
// from signer's local socket to /v1/sign needs only a transport
// swap, not a payload rewrite.
type signRequestCmd struct {
	Server     string `json:"server"`
	Cmd        string `json:"cmd"`
	TTLSeconds int64  `json:"ttl_seconds"`
	// HostKeyFP is the target server's SSH host-key fingerprint
	// ("SHA256:..."), sourced by the MCP from its trusted registry. It is
	// persisted verbatim in the stored commands blob and threaded to the
	// signer at approval time, which stamps it into SigPayload.Host so the
	// gate can enforce the per-server binding (fail-closed on a mismatch).
	// omitempty keeps the v1 wire shape unchanged for a caller that omits it.
	HostKeyFP string `json:"host_key_fp,omitempty"`
}

// signAcceptedResponse is the 202 Accepted body returned from POST
// /v1/sign. Clients then poll poll_url until a resolution arrives.
type signAcceptedResponse struct {
	RequestID string `json:"request_id"`
	PollURL   string `json:"poll_url"`
}

// pollResponse is the body of GET /v1/poll/{id}. status is one of
// "pending" | "approved" | "denied" | "timeout" | "error".
// signatures is populated only on approved; approved_by/at are
// populated on approved or denied.
type pollResponse struct {
	RequestID  string      `json:"request_id"`
	Status     string      `json:"status"`
	Signatures []signedCmd `json:"signatures,omitempty"`
	ApprovedBy string      `json:"approved_by_user,omitempty"`
	ApprovedAt *time.Time  `json:"approved_at,omitempty"`
	Error      string      `json:"error,omitempty"`
}

// signedCmd is a single signed command in the poll response. The
// shape matches v1's signer socket response so the gate
// verification path needs no changes.
type signedCmd struct {
	Cmd string `json:"cmd"`
	Sig string `json:"sig"`
}

// auditResponse is the body of GET /v1/audit, backed by the Store's bounded
// RecentAudit query when persistence is configured.
type auditResponse struct {
	Entries []auditEntry `json:"entries"`
}

// auditEntry mirrors the v1 audit-log row shape: one decision per
// row, with the original commands and the approving user (if any).
type auditEntry struct {
	RequestID  string     `json:"request_id"`
	Status     string     `json:"status"`
	ClientID   string     `json:"client_id"`
	Commands   []string   `json:"commands"`
	ApprovedBy string     `json:"approved_by_user,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
}

// handleHealthz returns 200 with a one-line "ok" body. It is liveness only;
// dependency readiness remains future work.
func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

// handleSign accepts a /v1/sign request. Validates the body, inserts
// a pending row in the store, returns 202 with the poll URL. When
// Store is nil the handler skips persistence (commit-1 fallback).
//
// Human-plane composition resolves accepted rows through authenticated
// operator votes. Low-level machine-only composition may deliberately leave
// them pending for an external policy actor.
func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	if refusal := s.refuseOlder(r.Context(), ap.RefuseClientTooOld()); refusal != nil {
		caller, _ := machineCallerFromContext(r.Context())
		if s.Signer != nil {
			if err := auditRefusal(r.Context(), s.Signer.Call, time.Now().UTC(), caller.Client, "", "", refusal.Name); err != nil {
				s.Logger.Printf("audit of a refused request: %v", err)
			}
		}
		writeJSONError(w, olderStatus(refusal, http.StatusBadRequest), refusal.Error())
		return
	}
	var req signRequest
	body, err := readLimited(r.Body, maxMachineBody)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}
	if req.ClientID == "" {
		writeJSONError(w, http.StatusBadRequest, "client_id is required")
		return
	}
	// The token names the client. A machine sends the name from its own
	// configuration, which may be another one.
	caller, _ := machineCallerFromContext(r.Context())
	client := caller.Client
	if s.machineClients == nil {
		if s.MachineClientID != "" && req.ClientID != s.MachineClientID {
			writeJSONError(w, http.StatusForbidden, "client_id is not bound to this credential")
			return
		}
		client = req.ClientID
	}
	if len(req.Commands) == 0 {
		writeJSONError(w, http.StatusBadRequest, "commands must be non-empty")
		return
	}
	if len(req.Commands) > maxCommandsPerSign {
		writeJSONError(w, http.StatusBadRequest, "too many commands")
		return
	}
	for i, c := range req.Commands {
		if c.Cmd == "" {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].cmd is empty")
			return
		}
		if len([]byte(c.Cmd)) > maxCommandBytes {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].cmd is too large")
			return
		}
		if _, err := redact.RedactCommand(c.Cmd, [32]byte{}, cachedRedactRules()); err != nil {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].cmd: "+err.Error())
			return
		}
		if c.Server == "" || len([]byte(c.Server)) > maxServerBytes {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].server is required and must be at most 256 bytes")
			return
		}
		if len([]byte(c.HostKeyFP)) > maxHostKeyFPBytes {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].host_key_fp is too large")
			return
		}
		if c.TTLSeconds <= 0 {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].ttl_seconds must be > 0")
			return
		}
		if s.RequireHostKeyFP && strings.TrimSpace(c.HostKeyFP) == "" {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].host_key_fp is required")
			return
		}
		// Cap the requested TTL at the door. The mint-time path
		// (signerkit.signApproved) already refuses an over-cap TTL, but if
		// we accept it here the row is inserted as pending, an approver's
		// vote reaches sign-time, and the mint fails — leaving the row
		// approvable-but-unmintable, i.e. stuck pending forever. Rejecting
		// up front (mirroring the local daemon, daemon.go) keeps that
		// poisoned row from ever being created. The gate re-checks
		// authoritatively (verify.go); the mint-time cap stays as
		// defense-in-depth.
		if c.TTLSeconds > int64(sigwire.MaxSigValidity/time.Second) {
			writeJSONError(w, http.StatusBadRequest, "commands["+itoa(i)+"].ttl_seconds exceeds max "+itoa(int(sigwire.MaxSigValidity/time.Second)))
			return
		}
	}

	rid := generateRequestID()
	// Canonicalize once before both audit and persistence. The audit row is a
	// submission ATTEMPT: a later queue failure leaves one honest attempt event,
	// never a partial per-command trail.
	blob, err := json.Marshal(req.Commands)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal commands: "+err.Error())
		return
	}

	// The hosted audit contract is fail-closed: every accepted sign request
	// is anchored BEFORE it becomes visible in the approval queue. New()
	// always supplies Signer; the nil-store compatibility fixture has no queue
	// and therefore retains its historical synthetic behaviour.
	if s.Store != nil {
		if s.Signer == nil {
			writeJSONError(w, http.StatusInternalServerError, "audit unavailable")
			return
		}
		commandsHash := sha256.Sum256(blob)
		hostFPs := make([]string, len(req.Commands))
		for i, c := range req.Commands {
			hostFPs[i] = c.HostKeyFP
		}
		if err := s.Signer.Call(r.Context(), signerkit.AuditCall{
			Time:           time.Now().UTC(),
			RequestID:      rid,
			ClientID:       client,
			CommandsSHA256: hex.EncodeToString(commandsHash[:]),
			CommandCount:   len(req.Commands),
			HostKeyFPs:     hostFPs,
			Phase:          "submit_attempt",
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "audit call")
			return
		}
	}

	if s.Store != nil {
		// Re-encode the commands as canonical JSON so the stored
		// blob matches what /v1/audit will serve back. We use the
		// validated req.Commands rather than r.Body so any
		// pretty-printed/whitespace-laden inputs normalise.
		insertCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		ins := &store.Request{
			RequestID:         rid,
			Status:            store.StatusPending,
			ClientID:          client,
			ClientTokenSHA256: caller.TokenSHA256,
			Commands:          blob,
			CreatedAt:         time.Now().UTC(),
			RequiredApprovals: s.RequiredApprovals,
		}
		ttl := s.LegacyPendingTTL
		if ttl == 0 {
			ttl = 24 * time.Hour
		}
		expires := ins.CreatedAt.Add(ttl)
		ins.ExpiresAt = &expires
		if err := s.Store.Insert(insertCtx, ins); err != nil {
			if errors.Is(err, store.ErrClientRevoked) {
				s.writeCallerError(w, err)
				return
			}
			if errors.Is(err, store.ErrQueueFull) {
				w.Header().Set("Retry-After", "60")
				writeJSONError(w, http.StatusTooManyRequests, "pending request queue full")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "store insert: "+err.Error())
			return
		}
	}

	writeJSON(w, http.StatusAccepted, signAcceptedResponse{
		RequestID: rid,
		PollURL:   "/v1/poll/" + rid,
	})
}

// handlePoll long-polls for a resolution via Store.WaitForResolution.
// When Store is nil the handler returns {status: "timeout"} after a
// short synthetic wait (kept for commit-1 fallback test fixtures).
//
// The wait window is s.PollWait (default 30s). A future release may honour a
// shorter ?wait= query parameter.
func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	rid := r.PathValue("request_id")
	if rid == "" {
		writeJSONError(w, http.StatusBadRequest, "missing request_id in path")
		return
	}

	if s.Store == nil {
		// Commit-1 fallback path. The 100ms synthetic wait keeps
		// long-poll behaviour visible without slowing the suite.
		select {
		case <-time.After(100 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		writeJSON(w, http.StatusOK, pollResponse{
			RequestID: rid,
			Status:    "timeout",
		})
		return
	}

	if s.machineClients != nil {
		// Before the wait: a delay would show that another client's id exists.
		row, err := s.Store.GetByID(r.Context(), rid)
		if err != nil && !isNotFound(err) {
			writeJSONError(w, http.StatusInternalServerError, "get request")
			return
		}
		if caller, _ := machineCallerFromContext(r.Context()); err != nil || row.ClientID != caller.Client {
			writeJSONError(w, http.StatusNotFound, "unknown request_id")
			return
		}
	}
	res, err := s.Store.WaitForResolution(r.Context(), rid, s.PollWait)
	if err != nil {
		// Distinguish not-found (the only well-defined error in
		// the spec) from generic infrastructure failures.
		if isNotFound(err) {
			writeJSONError(w, http.StatusNotFound, "unknown request_id")
			return
		}
		// ctx cancellation surfaces as context.Canceled — the
		// client has gone, so writing a response is best-effort.
		writeJSONError(w, http.StatusInternalServerError, "wait: "+err.Error())
		return
	}

	if err := s.recheckCaller(r.Context()); err != nil {
		s.writeCallerError(w, err)
		return
	}

	// After the row was read, so that a rule which is on by now always wins. A
	// row that ended without a signature keeps its own answer: a denial must not
	// read as "ask again".
	if res.Status == store.StatusPending || res.Status == store.StatusApproved {
		if refusal := s.refuseOlder(r.Context(), ap.RefuseListChanged()); refusal != nil {
			writeJSON(w, http.StatusOK, pollResponse{RequestID: res.RequestID, Status: string(store.StatusError), Error: refusal.Error()})
			return
		}
	}

	resp := pollResponse{
		RequestID:  res.RequestID,
		Status:     string(res.Status),
		ApprovedBy: res.ApprovedBy,
		ApprovedAt: res.ResolvedAt,
	}
	if res.Status == store.StatusPending {
		// The poll window elapsed without a resolution. Report
		// "timeout" to the client; the row itself remains pending
		// in the store so a future poll can resume.
		resp.Status = string(store.StatusTimeout)
	} else if res.Status == store.StatusApproved && len(res.Signatures) > 0 {
		var sigs []signedCmd
		if err := json.Unmarshal(res.Signatures, &sigs); err == nil {
			resp.Signatures = sigs
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleAudit returns the recent audit list; with machine clients only the
// caller's own rows. When Store is nil the handler returns an empty list
// (commit-1 fallback).
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if s.Store == nil {
		writeJSON(w, http.StatusOK, auditResponse{Entries: []auditEntry{}})
		return
	}
	var rows []*store.Request
	var err error
	if s.machineClients == nil {
		rows, err = s.Store.RecentAudit(r.Context(), 100)
	} else {
		if !allowMachine(w, r, s.machineAuditLimit, 600, "too many machine requests") {
			return
		}
		caller, _ := machineCallerFromContext(r.Context())
		rows, err = s.machineClients.RecentAuditByClient(r.Context(), caller.Client, 100)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "audit: "+err.Error())
		return
	}
	out := auditResponse{Entries: make([]auditEntry, 0, len(rows))}
	for _, row := range rows {
		var cmdObjs []signRequestCmd
		_ = json.Unmarshal(row.Commands, &cmdObjs)
		cmds := make([]string, len(cmdObjs))
		for i, c := range cmdObjs {
			cmds[i] = c.Cmd
		}
		out.Entries = append(out.Entries, auditEntry{
			RequestID:  row.RequestID,
			Status:     string(row.Status),
			ClientID:   row.ClientID,
			Commands:   cmds,
			ApprovedBy: row.ApprovedBy,
			CreatedAt:  row.CreatedAt,
			ResolvedAt: row.ResolvedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// isNotFound is a thin alias for errors.Is against the store's
// not-found sentinel — kept inline so handlers.go expresses the
// transport-layer mapping ("404 if and only if the row was missing")
// in one spot.
func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

// writeJSON marshals v and writes it with Content-Type set. Errors
// from the underlying Write are intentionally swallowed: by the time
// we're encoding, the response status has been committed and there
// is no useful recovery.
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeJSONError is the common error-response renderer. We use a
// stable {error: "..."} shape so clients can pattern-match without
// regex'ing free-form bodies.
func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// itoa is a tiny strconv.Itoa alias kept inline so handlers.go has
// one std-lib import set. (encoding/json + net/http + time only.)
func itoa(i int) string {
	// Minimal positive-int formatter; the only callers pass small
	// indexes (commands[i]).
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}
