package approvalwire

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Ask is an agent's request for one signature, a whole serverlist.Ask. Server is a
// name on the signer's list, and the signer takes the rest from there.
type Ask struct {
	RequestID      string    `json:"request_id"`
	ClaimTokenHash string    `json:"claim_token_hash"`
	Server         string    `json:"server"`
	Command        string    `json:"command"`
	Reason         string    `json:"reason"`
	SubmitNotAfter time.Time `json:"submit_not_after"`
}

// AskRequest is approval_ask_v2. Waiting and picking up are approval_wait_v2 and
// approval_claim_v2, as for a submit.
type AskRequest struct {
	ApprovalProto int    `json:"approval_proto"`
	Kind          string `json:"kind"`
	Ask
}

// CancelAskRequest is approval_cancel_v2: whoever holds the claim token of an ask
// takes it back.
type CancelAskRequest struct {
	ApprovalProto int    `json:"approval_proto"`
	Kind          string `json:"kind"`
	RequestID     string `json:"request_id"`
	ClaimToken    string `json:"claim_token"`
}

// HostedAskBody is POST /v2/approvals/ask.
type HostedAskBody struct {
	ApprovalProto int    `json:"approval_proto"`
	RequesterSub  string `json:"requester_sub,omitempty"`
	Ask
}

// HostedCancelAskBody is POST /v2/approvals/{id}/cancel.
type HostedCancelAskBody struct {
	ApprovalProto int    `json:"approval_proto"`
	RequesterSub  string `json:"requester_sub,omitempty"`
	ClaimToken    string `json:"claim_token"`
}

func (r AskRequest) check() error {
	if err := checkHeader(r.ApprovalProto, r.Kind, KindAsk); err != nil {
		return err
	}
	return validateAsk(r.Ask)
}

func (r CancelAskRequest) check() error {
	if err := checkHeader(r.ApprovalProto, r.Kind, KindCancelAsk); err != nil {
		return err
	}
	if err := validateRequestID("request_id", r.RequestID); err != nil {
		return err
	}
	return validateClaimToken(r.ClaimToken)
}

func (b HostedAskBody) check() error {
	if err := checkHostedHeader(b.ApprovalProto, b.RequesterSub); err != nil {
		return err
	}
	return validateAsk(b.Ask)
}

func (b HostedCancelAskBody) check() error {
	if err := checkHostedHeader(b.ApprovalProto, b.RequesterSub); err != nil {
		return err
	}
	return validateClaimToken(b.ClaimToken)
}

// validateAsk lets a server through that can't be a name on the list, a host name
// for one: the signer's refusal says what to do then.
func validateAsk(a Ask) error {
	if err := validateRequestID("request_id", a.RequestID); err != nil {
		return err
	}
	if !approvalplan.ValidSHA256Hex(a.ClaimTokenHash) {
		return invalid("claim_token_hash", "must be 64 lowercase hex")
	}
	if !validText(a.Server, approvalplan.MaxHostBytes, false) {
		return invalid("server", "must be 1..%d bytes of printable UTF-8 on one line", approvalplan.MaxHostBytes)
	}
	if n := len(a.Command); n > approvalplan.MaxStepBytes {
		return &approvalplan.CodeError{Code: approvalplan.CodeRequestTooLarge, Field: "command", Msg: fmt.Sprintf("is %d bytes; maximum is %d", n, approvalplan.MaxStepBytes)}
	}
	if a.Command == "" || !utf8.ValidString(a.Command) { // JSON would replace the bad bytes
		return invalid("command", "must be valid UTF-8 and not empty")
	}
	if _, err := approvalplan.ValidateRationale(a.Reason); err != nil {
		return err
	}
	if !validStamp(a.SubmitNotAfter) {
		return invalid("submit_not_after", "must be a non-zero UTC time")
	}
	return nil
}

func validateAskState(s approvalplan.AskState) error {
	if !approvalplan.ValidRequestID(s.RequestID) {
		return errors.New("ask.request_id is invalid")
	}
	if (s.Server != "" || s.Account != "") && (!approvalplan.ValidServerName(s.Server) || !approvalplan.ValidServerAccount(s.Account)) {
		return errors.New("ask.server and ask.account must be those of a listed server, or both absent")
	}
	switch s.State {
	case approvalplan.AskWaiting, approvalplan.AskApproved, approvalplan.AskPickedUp:
		if s.Until == nil || !validStamp(*s.Until) {
			return fmt.Errorf("ask.until must be a non-zero UTC time for %s", s.State)
		}
	case approvalplan.AskDenied, approvalplan.AskExpired, approvalplan.AskLapsed, approvalplan.AskCanceled, approvalplan.AskRevoked, approvalplan.AskFailed:
		if s.Until != nil {
			return fmt.Errorf("ask.until is not for %s", s.State)
		}
	default:
		return fmt.Errorf("ask.state %q is unknown", s.State)
	}
	return nil
}
