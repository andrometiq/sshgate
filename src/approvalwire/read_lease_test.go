package approvalwire_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
)

const leaseText = "eyJ2IjoxfQ.c2lnbmF0dXJl-_"

func leaseRequest() approvalwire.ReadLeaseRequest {
	return approvalwire.ReadLeaseRequest{ApprovalProto: 1, Kind: approvalwire.KindReadLease, Account: "deploy", Fingerprint: fingerprint("A"), Pub: hex64("holder")}
}

func leaseBody(r approvalwire.ReadLeaseRequest) approvalwire.HostedReadLeaseBody {
	return approvalwire.HostedReadLeaseBody{ApprovalProto: 1, RequesterSub: sub, Account: r.Account, Fingerprint: r.Fingerprint, Pub: r.Pub}
}

func leaseAnswer(lease, key string) approvalwire.Response {
	r := ok()
	r.ReadLease = &approvalwire.ReadLease{Lease: lease, Key: key}
	return r
}

func TestReadLeaseBounds(t *testing.T) {
	type request = approvalwire.ReadLeaseRequest
	for _, c := range []struct {
		name   string
		change func(*request)
		field  string // "" if the request stays valid
	}{
		{"as is", func(*request) {}, ""},
		{"longest account", func(r *request) { r.Account = strings.Repeat("a", approvalplan.MaxUserBytes) }, ""},
		{"account too long", func(r *request) { r.Account = strings.Repeat("a", approvalplan.MaxUserBytes+1) }, "account"},
		{"no account", func(r *request) { r.Account = "" }, "account"},
		{"account with a space", func(r *request) { r.Account = "a b" }, "account"},
		{"no fingerprint", func(r *request) { r.Fingerprint = "" }, "fingerprint"},
		{"loose fingerprint", func(r *request) { r.Fingerprint = "SHA256:abc" }, "fingerprint"},
		{"no key", func(r *request) { r.Pub = "" }, "pub"},
		{"short key", func(r *request) { r.Pub = r.Pub[1:] }, "pub"},
		{"long key", func(r *request) { r.Pub += "0" }, "pub"},
		{"key in upper case", func(r *request) { r.Pub = strings.Repeat("A", 64) }, "pub"},
	} {
		r := leaseRequest()
		c.change(&r)
		checkBoth(t, c.name, c.field, both(t, r, leaseBody(r), approvalwire.KindReadLease))
	}
	for field, change := range map[string]func(*approvalwire.HostedReadLeaseBody){
		"approval_proto": func(b *approvalwire.HostedReadLeaseBody) { b.ApprovalProto = 2 },
		"requester_sub":  func(b *approvalwire.HostedReadLeaseBody) { b.RequesterSub = "root" },
	} {
		b := leaseBody(leaseRequest())
		change(&b)
		body, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		var ce *approvalplan.CodeError
		if _, err := approvalwire.DecodeHostedBody(approvalwire.KindReadLease, body); !errors.As(err, &ce) || ce.Field != field {
			t.Errorf("hosted body with a bad %s: %v", field, err)
		}
	}
}

// TestReadLeaseAnswerBounds: neither side sends or accepts a lease that is too
// long or that a shell would read as anything but one word, nor another answer.
func TestReadLeaseAnswerBounds(t *testing.T) {
	key, longest := hex64("lease key"), strings.Repeat("a", 1024) // clients in use count on it
	line, err := approvalwire.MarshalLocalResponse(approvalwire.KindReadLease, leaseAnswer(longest, key))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := approvalwire.DecodeLocalResponse(approvalwire.KindReadLease, line); err != nil || got.ReadLease.Lease != longest {
		t.Fatalf("the longest lease: %v", err)
	}

	two := leaseAnswer(leaseText, key)
	two.ServerReport = reportAnswer(true).ServerReport
	summary, mixed := pendingSummary(idOne), leaseAnswer(leaseText, key)
	mixed.Summary = &summary
	busy := refusal(approvalplan.CodeBusy)
	busy.ReadLease = mixed.ReadLease
	for name, c := range map[string]answer{
		"no answer":          {approvalwire.KindReadLease, ok()},
		"another answer":     {approvalwire.KindReadLease, reportAnswer(true)},
		"two answers":        {approvalwire.KindReadLease, two},
		"with a summary":     {approvalwire.KindReadLease, mixed},
		"refusal with lease": {approvalwire.KindReadLease, busy},
		"another kind":       {approvalwire.KindReport, leaseAnswer(leaseText, key)},
		"no lease":           {approvalwire.KindReadLease, leaseAnswer("", key)},
		"lease too long":     {approvalwire.KindReadLease, leaseAnswer(longest+"a", key)},
		"lease with a space": {approvalwire.KindReadLease, leaseAnswer("a b", key)},
		"lease with a shell": {approvalwire.KindReadLease, leaseAnswer("a;b", key)},
		"no key":             {approvalwire.KindReadLease, leaseAnswer(leaseText, "")},
		"key not hex":        {approvalwire.KindReadLease, leaseAnswer(leaseText, strings.Repeat("g", 64))},
	} {
		if line, err := approvalwire.MarshalLocalResponse(c.kind, c.resp); err == nil {
			t.Errorf("%s: sent %s", name, line)
		}
		if _, body, err := approvalwire.MarshalHostedResponse(c.kind, c.resp); err == nil {
			t.Errorf("%s: sent %s", name, body)
		}
	}

	answer := func(fields string) string { return `{"approval_proto":1,"ok":true,"read_lease":{` + fields + `}}` }
	good := `"lease":"` + leaseText + `","key":"` + key + `"`
	if _, err := approvalwire.DecodeLocalResponse(approvalwire.KindReadLease, []byte(answer(good))); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"extra field": answer(good + `,"expires_at":1`),
		"no key":      answer(`"lease":"` + leaseText + `"`),
		"field twice": answer(good + `,"key":"` + key + `"`),
		"space":       answer(strings.Replace(good, leaseText, "a b", 1)),
		"too long":    answer(strings.Replace(good, leaseText, longest+"a", 1)),
	} {
		var refused *approvalwire.WireError
		if resp, err := approvalwire.DecodeLocalResponse(approvalwire.KindReadLease, []byte(body)); err == nil || errors.As(err, &refused) || resp.ReadLease != nil {
			t.Errorf("%s: %+v, %v; want a malformed answer", name, resp, err)
		}
		if resp, err := approvalwire.ClassifyHostedResponse(approvalwire.KindReadLease, 200, "application/json", []byte(body)); err == nil || resp.ReadLease != nil {
			t.Errorf("%s, hosted: %+v, %v; want a malformed answer", name, resp, err)
		}
	}
}
