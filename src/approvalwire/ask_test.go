package approvalwire_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

var askStates = []approvalplan.AskStatus{
	approvalplan.AskWaiting, approvalplan.AskApproved, approvalplan.AskPickedUp, approvalplan.AskDenied, approvalplan.AskExpired,
	approvalplan.AskLapsed, approvalplan.AskCanceled, approvalplan.AskRevoked, approvalplan.AskFailed,
}

func askRequest() approvalwire.AskRequest {
	return approvalwire.AskRequest{ApprovalProto: 1, Kind: approvalwire.KindAsk, Ask: approvalwire.Ask{
		RequestID: idOne, ClaimTokenHash: hex64("token"), Server: "web-1",
		Command: "systemctl restart nginx && echo \"<done>\"", Reason: "load new config", SubmitNotAfter: t0.Add(time.Minute),
	}}
}

func askBody(r approvalwire.AskRequest) approvalwire.HostedAskBody {
	return approvalwire.HostedAskBody{ApprovalProto: r.ApprovalProto, RequesterSub: sub, Ask: r.Ask}
}

func cancelAskRequest() approvalwire.CancelAskRequest {
	return approvalwire.CancelAskRequest{ApprovalProto: 1, Kind: approvalwire.KindCancelAsk, RequestID: idOne, ClaimToken: tokenAHex}
}

func cancelAskBody(r approvalwire.CancelAskRequest) approvalwire.HostedCancelAskBody {
	return approvalwire.HostedCancelAskBody{ApprovalProto: r.ApprovalProto, RequesterSub: sub, ClaimToken: r.ClaimToken}
}

func askIn(state approvalplan.AskStatus) approvalplan.AskState {
	s := approvalplan.AskState{RequestID: idOne, Server: "web-1", Account: "deploy", State: state}
	if state == approvalplan.AskWaiting || state == approvalplan.AskApproved || state == approvalplan.AskPickedUp {
		until := t0.Add(15 * time.Minute)
		s.Until = &until
	}
	return s
}

func waitingAsk() approvalplan.AskState { return askIn(approvalplan.AskWaiting) }

func askAnswer(s approvalplan.AskState) approvalwire.Response {
	r := ok()
	r.Ask = &s
	return r
}

// The signers hand the ask on by this conversion.
var _ = serverlist.Ask(approvalwire.Ask{})

func TestAskBounds(t *testing.T) {
	longest := strings.Repeat("a", approvalplan.MaxStepBytes)
	for _, c := range []struct {
		name   string
		change func(*approvalwire.Ask)
		field  string // "" if the ask stays valid
	}{
		{"as is", func(*approvalwire.Ask) {}, ""},
		{"longest command", func(a *approvalwire.Ask) { a.Command = longest }, ""},
		{"two lines", func(a *approvalwire.Ask) { a.Command = "cat > x <<'E'\na\nE" }, ""},
		{"no command", func(a *approvalwire.Ask) { a.Command = "" }, "command"},
		{"command that JSON changes", func(a *approvalwire.Ask) { a.Command = "echo \xff" }, "command"},
		{"name in another case", func(a *approvalwire.Ask) { a.Server = "WEB-1" }, ""},
		{"no name of a list", func(a *approvalwire.Ask) { a.Server = "deploy@web 1" }, ""},
		{"longest server", func(a *approvalwire.Ask) { a.Server = strings.Repeat("a", approvalplan.MaxHostBytes) }, ""},
		{"server too long", func(a *approvalwire.Ask) { a.Server = strings.Repeat("a", approvalplan.MaxHostBytes+1) }, "server"},
		{"no server", func(a *approvalwire.Ask) { a.Server = "" }, "server"},
		{"server on two lines", func(a *approvalwire.Ask) { a.Server = "web-1\nweb-2" }, "server"},
		{"longest reason", func(a *approvalwire.Ask) { a.Reason = strings.Repeat("a", approvalplan.MaxRationaleBytes) }, ""},
		{"reason too long", func(a *approvalwire.Ask) { a.Reason = strings.Repeat("a", approvalplan.MaxRationaleBytes+1) }, "reason"},
		{"no reason", func(a *approvalwire.Ask) { a.Reason = " " }, "reason"},
		{"bad id", func(a *approvalwire.Ask) { a.RequestID = "r_1" }, "request_id"},
		{"no hash", func(a *approvalwire.Ask) { a.ClaimTokenHash = "" }, "claim_token_hash"},
		{"hash in upper case", func(a *approvalwire.Ask) { a.ClaimTokenHash = strings.Repeat("A", 64) }, "claim_token_hash"},
		{"no time", func(a *approvalwire.Ask) { a.SubmitNotAfter = time.Time{} }, "submit_not_after"},
		{"local time", func(a *approvalwire.Ask) { a.SubmitNotAfter = t0.In(time.FixedZone("", 19800)) }, "submit_not_after"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := askRequest()
			c.change(&r.Ask)
			errs := both(t, r, askBody(r), approvalwire.KindAsk)
			if c.field != "" && (errs[0] == nil || errs[1] == nil) {
				t.Fatalf("MUTATION-EFFECT ask-not-refused\n%v", errs)
			}
			checkBoth(t, c.name, c.field, errs)
		})
	}
	t.Run("command too long", func(t *testing.T) {
		r := askRequest()
		r.Command = longest + "a"
		// As a client without the check would send it.
		_, localErr := approvalwire.DecodeLocalRequest(mustJSON(t, r))
		_, hostedErr := approvalwire.DecodeHostedBody(approvalwire.KindAsk, mustJSON(t, askBody(r)))
		for _, err := range []error{localErr, hostedErr} {
			var ce *approvalplan.CodeError
			if !errors.As(err, &ce) || ce.Code != approvalplan.CodeRequestTooLarge || ce.Field != "command" {
				t.Errorf("MUTATION-EFFECT ask-not-refused\n%v; want request_too_large", err)
			}
		}
	})
}

func TestCancelAskBounds(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*approvalwire.CancelAskRequest)
		field  string
	}{
		{"as is", func(*approvalwire.CancelAskRequest) {}, ""},
		{"no token", func(r *approvalwire.CancelAskRequest) { r.ClaimToken = "" }, "claim_token"},
		{"short token", func(r *approvalwire.CancelAskRequest) { r.ClaimToken = r.ClaimToken[1:] }, "claim_token"},
		{"token in upper case", func(r *approvalwire.CancelAskRequest) { r.ClaimToken = strings.Repeat("A", 64) }, "claim_token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := cancelAskRequest()
			c.change(&r)
			errs := both(t, r, cancelAskBody(r), approvalwire.KindCancelAsk)
			if c.field != "" && (errs[0] == nil || errs[1] == nil) {
				t.Fatalf("MUTATION-EFFECT cancel-not-refused\n%v", errs)
			}
			checkBoth(t, c.name, c.field, errs)
		})
	}
	r := cancelAskRequest()
	r.RequestID = "a2_../../../../policy/x"
	if _, err := approvalwire.MarshalLocalRequest(r); err == nil {
		t.Error("a bad request id was sent")
	}
}

// A hosted body names its sender in requester_sub and nowhere else.
func TestHostedAskHeader(t *testing.T) {
	for field, change := range map[string]func(proto *int, sub *string){
		"approval_proto": func(proto *int, _ *string) { *proto = 2 },
		"requester_sub":  func(_ *int, sub *string) { *sub = "root" },
	} {
		ask, cancel := askBody(askRequest()), cancelAskBody(cancelAskRequest())
		change(&ask.ApprovalProto, &ask.RequesterSub)
		change(&cancel.ApprovalProto, &cancel.RequesterSub)
		for kind, body := range map[string]any{approvalwire.KindAsk: ask, approvalwire.KindCancelAsk: cancel} {
			var ce *approvalplan.CodeError
			if _, err := approvalwire.DecodeHostedBody(kind, mustJSON(t, body)); !errors.As(err, &ce) || ce.Field != field {
				t.Errorf("%s with a bad %s: %v", kind, field, err)
			}
		}
	}
}

// Neither side sends or accepts a state that its reader couldn't act on.
func TestAskAnswerBounds(t *testing.T) {
	for _, state := range askStates {
		shed := askIn(state)
		shed.Server, shed.Account = "", ""
		for _, s := range []approvalplan.AskState{askIn(state), shed} {
			for _, kind := range []string{approvalwire.KindAsk, approvalwire.KindCancelAsk} {
				line, err := approvalwire.MarshalLocalResponse(kind, askAnswer(s))
				if err != nil {
					t.Fatalf("%s: %v", state, err)
				}
				if got, err := approvalwire.DecodeLocalResponse(kind, line); err != nil || got.Ask.State != state {
					t.Errorf("%s: %+v, %v", state, got.Ask, err)
				}
			}
		}
	}

	with := func(state approvalplan.AskStatus, change func(*approvalplan.AskState)) approvalwire.Response {
		s := askIn(state)
		change(&s)
		return askAnswer(s)
	}
	summary, mixed := pendingSummary(idOne), askAnswer(waitingAsk())
	mixed.Summary = &summary
	refused := refusal(approvalplan.CodeBusy)
	refused.Ask = mixed.Ask
	local := t0.In(time.FixedZone("", 19800))
	for name, c := range map[string]answer{
		"no answer":          {approvalwire.KindAsk, ok()},
		"another answer":     {approvalwire.KindCancelAsk, reportAnswer(true)},
		"with a summary":     {approvalwire.KindAsk, mixed},
		"refusal with state": {approvalwire.KindAsk, refused},
		"another kind":       {approvalwire.KindReport, askAnswer(waitingAsk())},
		"no id":              {approvalwire.KindAsk, with(approvalplan.AskWaiting, func(s *approvalplan.AskState) { s.RequestID = "" })},
		"unknown state":      {approvalwire.KindAsk, with("signed", func(*approvalplan.AskState) {})},
		"no state":           {approvalwire.KindAsk, with("", func(*approvalplan.AskState) {})},
		"waiting, no end":    {approvalwire.KindAsk, with(approvalplan.AskWaiting, func(s *approvalplan.AskState) { s.Until = nil })},
		"picked up, no end":  {approvalwire.KindCancelAsk, with(approvalplan.AskPickedUp, func(s *approvalplan.AskState) { s.Until = nil })},
		"local time":         {approvalwire.KindAsk, with(approvalplan.AskWaiting, func(s *approvalplan.AskState) { s.Until = &local })},
		"canceled, with end": {approvalwire.KindCancelAsk, with(approvalplan.AskCanceled, func(s *approvalplan.AskState) { s.Until = &t0 })},
		"server alone":       {approvalwire.KindAsk, with(approvalplan.AskWaiting, func(s *approvalplan.AskState) { s.Account = "" })},
		"account alone":      {approvalwire.KindAsk, with(approvalplan.AskWaiting, func(s *approvalplan.AskState) { s.Server = "" })},
		"text as a server":   {approvalwire.KindAsk, with(approvalplan.AskWaiting, func(s *approvalplan.AskState) { s.Server = "all is well" })},
	} {
		t.Run(name, func(t *testing.T) {
			if line, err := approvalwire.MarshalLocalResponse(c.kind, c.resp); err == nil {
				t.Errorf("MUTATION-EFFECT ask-answer-not-refused\nsent %s", line)
			}
			if _, body, err := approvalwire.MarshalHostedResponse(c.kind, c.resp); err == nil {
				t.Errorf("sent %s", body)
			}
			body, err := json.Marshal(c.resp)
			if err != nil {
				t.Fatal(err)
			}
			var wire *approvalwire.WireError
			if got, err := approvalwire.DecodeLocalResponse(c.kind, body); err == nil || errors.As(err, &wire) || got.Ask != nil {
				t.Errorf("accepted %s: %v", body, err)
			}
			if got, err := approvalwire.ClassifyHostedResponse(c.kind, hostedStatus(c.resp), "application/json", body); err == nil || errors.As(err, &wire) || got.Ask != nil {
				t.Errorf("accepted from a hosted signer %s: %v", body, err)
			}
		})
	}

	good := string(mustJSON(t, askAnswer(waitingAsk())))
	for name, body := range map[string]string{
		"extra field": strings.Replace(good, `"state":`, `"line":"x","state":`, 1),
		"field twice": strings.Replace(good, `"state":`, `"state":"waiting","state":`, 1),
	} {
		if body == good {
			t.Fatal("the test shows nothing")
		}
		if _, err := approvalwire.DecodeLocalResponse(approvalwire.KindAsk, []byte(body)); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if _, err := approvalwire.ClassifyHostedResponse(approvalwire.KindAsk, 200, "application/json", []byte(body)); err == nil {
			t.Errorf("%s was accepted from a hosted signer", name)
		}
	}
}

func hostedStatus(r approvalwire.Response) int {
	if r.OK {
		return 200
	}
	return approvalwire.HTTPStatus(r.Error.Code)
}
