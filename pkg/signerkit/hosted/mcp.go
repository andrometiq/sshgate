package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/signask/askmcp"
)

const (
	agentCallsPerMinute = 600
	agentBodyBytes      = 64 << 10
	agentBodyDepth      = 32
	agentBodyTokens     = 256 // a call of the SDK's client has about 30
)

// agentTools is /mcp, the tools for agents. It keeps no session: the ticket says all.
func (s *Server) agentTools(engine *ApprovalV2Engine) http.Handler {
	tools := mcpsdk.NewStreamableHTTPHandler(func(r *http.Request) *mcpsdk.Server {
		return askmcp.NewServer(r.Context(), agentSigner{s, engine}, ap.AwaitMaxWait)
	}, &mcpsdk.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true,
		// The check refuses a foreign Host name at a loopback address, which is how
		// the TLS proxy calls. It protects servers without a login from web pages, and
		// here every call needs a key.
		DisableLocalhostProtection: true,
	})
	return s.withKey(true, s.withMachineLimit(&clientRateLimiter{}, agentCallsPerMinute, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, agentBodyBytes))
		if err != nil {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		if bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("[")) { // many calls that the limit counts as one
			writeJSONError(w, http.StatusBadRequest, "one call per request")
			return
		}
		if !smallJSON(body) {
			writeJSONError(w, http.StatusBadRequest, "not JSON, or too many values")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		tools.ServeHTTP(w, r)
	})))
}

// smallJSON reports whether body is JSON of few values and a small depth. The SDK's
// decoder has no limit of its own: it needs most of a minute for 64 KiB of "[", and
// with Go 1.26 a second for 64 KiB of numbers like 1e-320.
func smallJSON(body []byte) bool {
	decoder, depth := json.NewDecoder(bytes.NewReader(body)), 0
	decoder.UseNumber()
	for range agentBodyTokens + 1 { // and the end
		token, err := decoder.Token()
		switch {
		case err != nil:
			return errors.Is(err, io.EOF)
		case token == json.Delim('['), token == json.Delim('{'):
			depth++
		case token == json.Delim(']'), token == json.Delim('}'):
			depth--
		}
		if depth > agentBodyDepth {
			return false
		}
	}
	return false
}

// agentSigner is the engine as a signask.Signer for the caller in the context. An
// agent's key is one requester, without the logins of a machine.
type agentSigner struct {
	server *Server
	engine *ApprovalV2Engine
}

func agentRequest(ctx context.Context, requestID string) sqlitestore.V2Key {
	client, _ := machinePrincipalFromContext(ctx)
	return sqlitestore.V2Key{ClientID: client, RequestID: requestID}
}

func (a agentSigner) Ask(ctx context.Context, ask aw.Ask) (ap.AskState, error) {
	// The check of the wire, which says what is wrong with an input.
	if _, err := aw.MarshalLocalRequest(aw.AskRequest{ApprovalProto: aw.Proto, Kind: aw.KindAsk, Ask: ask}); err != nil {
		return ap.AskState{}, err
	}
	key := agentRequest(ctx, ask.RequestID)
	state, err := a.engine.Ask(ctx, key.ClientID, key.SubPrincipal, serverlist.Ask(ask))
	return state, agentError(err)
}

func (a agentSigner) Wait(ctx context.Context, ids []string, wait time.Duration) ([]ap.Summary, error) {
	key := agentRequest(ctx, "")
	result, err := a.engine.WaitMany(ctx, key.ClientID, key.SubPrincipal, ids, wait)
	if callerErr := a.server.recheckCaller(ctx); callerErr != nil {
		err = callerErr
	}
	return result.Summaries, agentError(err)
}

func (a agentSigner) Claim(ctx context.Context, requestID, planHash string, token [32]byte) (aw.ClaimAnswer, error) {
	answer, err := a.engine.Claim(ctx, agentRequest(ctx, requestID), ap.Claim{Token: token, PlanHash: planHash})
	return aw.ClaimAnswer{Status: answer.Claim, Reason: answer.Reason, Signatures: answer.Signatures}, agentError(err)
}

func (a agentSigner) CancelAsk(ctx context.Context, requestID string, token [32]byte) (ap.AskState, error) {
	state, err := a.engine.CancelAsk(ctx, agentRequest(ctx, requestID), token)
	return state, agentError(err)
}

// agentError is err as the wire would bring it. A client that was shut out gets
// not_found, or a pick-up would go on as if the signer were down.
func agentError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrClientRevoked) {
		err = &ap.CodeError{Code: ap.CodeNotFound}
	}
	return refusedResponse(err).Error
}
