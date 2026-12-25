package hosted

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// AttachApprovals mounts the machine adapter before serving. Worker ownership is
// attached separately through StartOrdinaryWorkers.
func (s *Server) AttachApprovals(engine *ApprovalV2Engine) error {
	if s.MachineClientID == "" || engine == nil {
		return errors.New("hosted: approvals require a machine client and engine")
	}
	if s.approvalsMachine != nil {
		return errors.New("hosted: approvals already attached")
	}
	if s.machineClients != nil && engine.config.MachineClients != s.machineClients {
		return ErrMachineClientsStore
	}
	s.serverList = engine.config.Store
	limiter := &clientRateLimiter{}
	s.approvalsMachine = s.withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, id := approvalRoute(r)
		if kind == "" {
			writeApprovalResponse(w, aw.KindGet, aw.ErrorResponse(ap.CodeNotFound, ""))
			return
		}
		if client, _ := machinePrincipalFromContext(r.Context()); !limiter.allow(client, 600) {
			writeApprovalResponse(w, kind, aw.ErrorResponse(ap.CodeBusy, ""))
			return
		}
		response, err := s.dispatchApprovalHTTP(r, engine, kind, id)
		if errors.Is(err, store.ErrClientRevoked) {
			s.writeCallerError(w, err)
			return
		}
		if err != nil {
			response = refusedResponse(err)
		}
		writeApprovalResponse(w, kind, response)
	}))
	s.mux.Handle("POST /mcp", s.agentTools(engine))
	return nil
}

func approvalRoute(r *http.Request) (string, string) {
	path := r.URL.Path
	if r.URL.EscapedPath() != path {
		return "", ""
	}
	if path == aw.HostedRoot {
		switch r.Method {
		case http.MethodGet:
			return aw.KindList, ""
		case http.MethodPost:
			return aw.KindSubmit, ""
		}
	}
	if !strings.HasPrefix(path, aw.HostedRoot+"/") {
		return "", ""
	}
	parts := strings.Split(strings.TrimPrefix(path, aw.HostedRoot+"/"), "/")
	if len(parts) == 1 && parts[0] == "wait" && r.Method == http.MethodPost {
		return aw.KindWait, ""
	}
	if len(parts) == 1 && parts[0] == "signing-keys" && r.Method == http.MethodGet {
		return aw.KindSigningKeys, ""
	}
	if len(parts) == 1 && parts[0] == "server-lookup" && r.Method == http.MethodPost {
		return aw.KindServerLookup, ""
	}
	if len(parts) == 1 && parts[0] == "server-report" && r.Method == http.MethodPost {
		return aw.KindServerReport, ""
	}
	if len(parts) == 1 && parts[0] == "read-lease" && r.Method == http.MethodPost {
		return aw.KindReadLease, ""
	}
	if len(parts) == 1 && parts[0] == "ask" && r.Method == http.MethodPost {
		return aw.KindAsk, ""
	}
	if !ap.ValidRequestID(parts[0]) {
		return "", ""
	}
	if len(parts) == 1 && r.Method == http.MethodGet {
		return aw.KindGet, parts[0]
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "claim":
			return aw.KindClaim, parts[0]
		case "report":
			return aw.KindReport, parts[0]
		case "cancel":
			return aw.KindCancelAsk, parts[0]
		}
	}
	return "", ""
}

func refusedResponse(err error) aw.Response {
	code := ap.CodeStorageUncertain
	var coded *ap.CodeError
	if errors.As(err, &coded) {
		code = coded.Code
	}
	return aw.ErrorResponse(code, signerkit.RefusalMessage(code, err))
}

func writeApprovalResponse(w http.ResponseWriter, kind string, response aw.Response) {
	status, body, err := aw.MarshalHostedResponse(kind, response)
	if err != nil {
		status, body, _ = aw.MarshalHostedResponse(kind, aw.ErrorResponse(ap.CodeLifecycleUnavailable, "lifecycle unavailable"))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if response.Error != nil && response.Error.Code == ap.CodeBusy {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) dispatchApprovalHTTP(r *http.Request, engine *ApprovalV2Engine, kind, id string) (aw.Response, error) {
	response := aw.Response{ApprovalProto: aw.Proto, OK: true}
	client, ok := machinePrincipalFromContext(r.Context())
	if !ok {
		return response, &ap.CodeError{Code: ap.CodeNotFound}
	}
	key := sqlitestore.V2Key{ClientID: client, RequestID: id}
	var err error
	if r.Method == http.MethodGet {
		if kind == aw.KindGet {
			var q aw.HostedGetQuery
			q, err = aw.DecodeHostedGetQuery(r.URL.RawQuery)
			if err != nil {
				return response, err
			}
			key.SubPrincipal = q.RequesterSub
			summary, getErr := engine.Get(r.Context(), key)
			response.Summary = &summary
			return response, getErr
		}
		if kind == aw.KindSigningKeys {
			if _, err := aw.DecodeHostedGetQuery(r.URL.RawQuery); err != nil {
				return response, err
			}
			if s.signingKeys == nil { // as a core without key files answers
				return response, &ap.CodeError{Code: ap.CodeInvalidRequest}
			}
			keys, keysErr := s.signingKeys()
			response.SigningKeys = &keys
			return response, keysErr
		}
		q, decodeErr := aw.DecodeHostedListQuery(r.URL.RawQuery)
		if decodeErr != nil {
			return response, decodeErr
		}
		response.Summaries, response.NextCursor, err = approvalHTTPPage(r, engine, client, q)
		return response, err
	}
	if r.URL.RawQuery != "" {
		return response, &ap.CodeError{Code: ap.CodeInvalidRequest}
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, aw.MaxFrameBytes+1))
	if err != nil {
		return response, &ap.CodeError{Code: ap.CodeInvalidRequest}
	}
	body, err := aw.DecodeHostedBody(kind, data)
	if err != nil {
		return response, err
	}
	switch body := body.(type) {
	case aw.HostedSubmitBody:
		if err := signerkit.CheckHostedDraft(body.Draft); err != nil {
			return response, err
		}
		summary, submitErr := engine.Submit(r.Context(), client, body.RequesterSub, body.Draft)
		response.Summary, err = &summary, submitErr
		engine.auditRefused(r.Context(), client, body.Draft.RequestID, body.Draft.Kind, submitErr)
	case aw.HostedServerLookupBody:
		list, _, listErr := engine.config.Store.ServerList(r.Context(), nil)
		if listErr != nil {
			return response, approvalReadError(listErr)
		}
		// This signer keeps no transfer keys.
		answer := signerkit.AnswerServerLookup(list, nil, body.Servers)
		response.ServerLookup = &answer
	case aw.HostedServerReportBody:
		// The body can take a while to arrive.
		if err := s.recheckCaller(r.Context()); err != nil {
			return response, err
		}
		reports := make([]serverlist.Report, len(body.Reports))
		for i, r := range body.Reports {
			reports[i] = serverlist.Report{Account: r.Account, Fingerprint: r.Fingerprint, KeyIDs: r.KeyIDs, By: client, At: engine.now().Wall}
		}
		stored, storeErr := engine.config.Store.SaveServerReports(r.Context(), reports)
		if errors.Is(storeErr, store.ErrClientRevoked) {
			return response, storeErr
		} else if storeErr != nil {
			return response, approvalReadError(storeErr)
		}
		response.ServerReport = &aw.ServerReportAnswer{Stored: stored}
	case aw.HostedReadLeaseBody:
		response.ReadLease, err = s.answerReadLease(r.Context(), engine, client, body)
	case aw.HostedAskBody:
		ask, askErr := engine.Ask(r.Context(), client, body.RequesterSub, serverlist.Ask(body.Ask))
		response.Ask, err = &ask, askErr
	case aw.HostedCancelAskBody:
		key.SubPrincipal = body.RequesterSub
		token, _ := hex.DecodeString(body.ClaimToken)
		ask, cancelErr := engine.CancelAsk(r.Context(), key, [32]byte(token))
		response.Ask, err = &ask, cancelErr
	case aw.HostedWaitBody:
		result, waitErr := engine.WaitMany(r.Context(), client, body.RequesterSub, body.RequestIDs, time.Duration(body.WaitSeconds)*time.Second)
		response.Summaries, err = result.Summaries, waitErr
		if callerErr := s.recheckCaller(r.Context()); callerErr != nil {
			return response, callerErr
		}
	case aw.HostedClaimBody:
		key.SubPrincipal = body.RequesterSub
		token, _ := hex.DecodeString(body.ClaimToken) // The wire decoder validated the token.
		answer, claimErr := engine.Claim(r.Context(), key, ap.Claim{Token: [32]byte(token), PlanHash: body.PlanHash})
		response.Claim = &aw.ClaimAnswer{Status: answer.Claim, Reason: answer.Reason, Class: answer.Class, Signatures: answer.Signatures}
		if answer.Claim == ap.ClaimSignatures {
			response.Claim.DecidedAt = &answer.DecidedAt
			if !answer.SignedAt.IsZero() {
				signedAt := answer.SignedAt
				response.Claim.SignedAt = &signedAt
			}
			if answer.ValidityCap > 0 {
				response.Claim.ValidityCapSeconds = answer.ValidityCap
			}
		}
		err = claimErr
	case aw.HostedReportBody:
		key.SubPrincipal = body.RequesterSub
		token, _ := hex.DecodeString(body.ClaimToken)
		report := body.Report
		_, err = engine.Report(r.Context(), key, ap.Report{Token: [32]byte(token), PlanHash: body.PlanHash, Body: ap.FinalReport{Class: report.Class, Steps: report.Steps, ExecutedOrdinals: report.ExecutedOrdinals, Partial: report.Partial, ResultDigest: report.ResultDigest}})
	}
	return response, err
}

// auditRefused writes the audit row of a request if err is a refusal.
func (e *ApprovalV2Engine) auditRefused(ctx context.Context, client, requestID string, kind ap.Kind, err error) {
	var refusal *ap.Refusal
	if errors.As(err, &refusal) && e.config.AuditSink != nil {
		if err := auditRefusal(ctx, e.config.AuditSink.Call, e.now().Wall, client, requestID, kind, refusal.Name); err != nil {
			e.config.Logger.Printf("audit of a refused request: %v", err)
		}
	}
}

// answerReadLease never answers not_found: to the client that is a signer from
// before this kind.
func (s *Server) answerReadLease(ctx context.Context, engine *ApprovalV2Engine, client string, body aw.HostedReadLeaseBody) (*aw.ReadLease, error) {
	if s.readLease == nil { // as a core without a lease key answers
		return nil, &ap.CodeError{Code: ap.CodeInvalidRequest}
	}
	// The time and the last revoke come before the check, see
	// signerkit.Service.ReadLease. The body can take a while to arrive.
	now := engine.now().Wall
	var lastRevoke int64
	if s.machineClients != nil {
		var err error
		if lastRevoke, err = s.machineClients.LastClientRevoke(ctx, now); err != nil {
			return nil, approvalReadError(err)
		}
	}
	if err := s.recheckCaller(ctx); err != nil {
		return nil, err
	}
	list, _, err := engine.config.Store.ServerList(ctx, nil)
	var lease *aw.ReadLease
	if err == nil {
		lease, err = s.readLease(ctx, client, aw.ReadLeaseRequest{Account: body.Account, Fingerprint: body.Fingerprint, Pub: body.Pub}, list, now, lastRevoke)
	}
	engine.auditRefused(ctx, client, "", aw.KindReadLease, err)
	return lease, approvalReadError(err)
}

type approvalHTTPCursor struct {
	Created int64  `json:"c"`
	ID      string `json:"r"`
}

func approvalHTTPPage(r *http.Request, engine *ApprovalV2Engine, client string, q aw.HostedListQuery) ([]ap.Summary, string, error) {
	var cursor *sqlitestore.V2Cursor
	if q.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(q.Cursor)
		var value approvalHTTPCursor
		if err != nil || json.Unmarshal(raw, &value) != nil || !ap.ValidRequestID(value.ID) {
			return nil, "", &ap.CodeError{Code: ap.CodeInvalidRequest}
		}
		canonical, _ := json.Marshal(value)
		if !bytes.Equal(raw, canonical) || base64.RawURLEncoding.EncodeToString(raw) != q.Cursor {
			return nil, "", &ap.CodeError{Code: ap.CodeInvalidRequest}
		}
		cursor = &sqlitestore.V2Cursor{CreatedAt: time.Unix(value.Created, 0).UTC(), RequestID: value.ID}
	}
	var summaries []ap.Summary
	for {
		batch, err := engine.List(r.Context(), client, q.RequesterSub, cursor, q.Limit+1)
		if err != nil {
			return nil, "", err
		}
		for _, s := range batch {
			// An older client refuses a whole page that holds a kind or a
			// coordinator it doesn't know.
			if s.Kind != ap.KindEnrollServers && s.Coordinator != ap.CoordinatorAgent {
				summaries = append(summaries, s)
			}
		}
		if len(batch) <= q.Limit || len(summaries) > q.Limit {
			break
		}
		last := batch[len(batch)-1]
		cursor = &sqlitestore.V2Cursor{CreatedAt: last.CreatedAt, RequestID: last.RequestID}
	}
	next := ""
	if len(summaries) > q.Limit {
		summaries = summaries[:q.Limit]
		last := summaries[len(summaries)-1]
		raw, _ := json.Marshal(approvalHTTPCursor{Created: last.CreatedAt.Unix(), ID: last.RequestID})
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return summaries, next, nil
}
