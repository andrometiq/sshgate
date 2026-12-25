package approvalwire_test

import (
	"bytes"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
)

func fingerprint(letter string) string { return "SHA256:" + strings.Repeat(letter, 43) }

func enrollDraft() approvalplan.ApprovalDraft {
	return approvalplan.ApprovalDraft{
		Version: approvalplan.DraftVersion, Kind: approvalplan.KindEnrollServers, RequestID: idOne,
		Rationale: approvalplan.EnrollRationaleText, SubmitNotAfter: t0.Add(time.Hour),
		EnrollServers: &approvalplan.EnrollServers{TurnOn: true, Servers: []approvalplan.EnrollServer{
			{ServerEntry: approvalplan.ServerEntry(serverQueries()[0])},
		}},
	}
}

func serverQueries() []approvalwire.ServerQuery {
	return []approvalwire.ServerQuery{
		{Name: "web-1", Account: "deploy", Host: "203.0.113.7", Port: 22, Fingerprints: []string{fingerprint("A"), fingerprint("B")}},
		{Name: "db-1", Account: "root", ReadOnly: true, Host: "db.example.net", Port: 2222, Fingerprints: []string{fingerprint("C")}},
	}
}

func serverReports() []approvalwire.ServerReport {
	return []approvalwire.ServerReport{
		{Account: "deploy", Fingerprint: fingerprint("A"), KeyIDs: []string{"0123456789abcdef", "fedcba9876543210"}},
		{Account: "root", Fingerprint: fingerprint("C"), KeyIDs: []string{"0123456789abcdef"}},
	}
}

// serverStates has every field of a state at least once.
func serverStates() []approvalwire.ServerState {
	return []approvalwire.ServerState{
		{Listed: true, ListedAs: "production", NameTaken: true, Differs: true, Details: true}, {},
	}
}

func lookupAnswer(states ...approvalwire.ServerState) approvalwire.Response {
	r := ok()
	r.ServerLookup = &approvalwire.ServerLookup{Checks: true, TransferKeys: true, Servers: states}
	return r
}

func reportAnswer(stored ...bool) approvalwire.Response {
	r := ok()
	r.ServerReport = &approvalwire.ServerReportAnswer{Stored: stored}
	return r
}

func enrolledSummary(id string, outcome approvalplan.EnrollOutcome) approvalplan.Summary {
	s := pendingSummary(id)
	decided := outcome.At
	s.Kind, s.Coordinator, s.ExecutionStatus = approvalplan.KindEnrollServers, "", approvalplan.ExecutionNotApplicable
	s.ApprovalStatus, s.DecidedAt, s.AuthMode, s.AssistState, s.AssistRevision = approvalplan.ApprovalApproved, &decided, "human", approvalplan.AssistUnavailable, 1
	s.NotificationStatus, s.Class, s.Enrollment = approvalplan.NotificationSent, approvalplan.ClassSettled, &outcome
	return s
}

// TestServerLookupAnswerText pins the answer that a signer and a client built
// at different times agree on.
func TestServerLookupAnswerText(t *testing.T) {
	const want = `{"approval_proto":1,"ok":true,"server_lookup":{"checks":true,"transfer_keys":true,"servers":[{"listed":true,"listed_as":"production"},{"listed":false}]}}` + "\n"
	line, err := approvalwire.MarshalLocalResponse(approvalwire.KindServerLookup, lookupAnswer(approvalwire.ServerState{Listed: true, ListedAs: "production"}, approvalwire.ServerState{}))
	if err != nil || string(line) != want {
		t.Fatalf("%s, %v", line, err)
	}
	off := ok()
	off.ServerLookup = &approvalwire.ServerLookup{Servers: []approvalwire.ServerState{{}}}
	line, err = approvalwire.MarshalLocalResponse(approvalwire.KindServerLookup, off)
	if err != nil || !bytes.Contains(line, []byte(`{"checks":false,"transfer_keys":false,`)) {
		t.Fatalf("%s, %v", line, err)
	}
}

// both sends a request over each plane and returns both refusals.
func both(t *testing.T, local, hosted any, kind string) [2]error {
	t.Helper()
	var errs [2]error
	_, errs[0] = approvalwire.MarshalLocalRequest(local)
	_, errs[1] = approvalwire.MarshalHostedBody(hosted)
	if errs[0] == nil && errs[1] == nil {
		line := mustLocalRequest(t, local)
		if got, err := approvalwire.DecodeLocalRequest(line); err != nil || !reflect.DeepEqual(got, local) {
			t.Errorf("local round trip %+v, %v", got, err)
		}
		body, _ := approvalwire.MarshalHostedBody(hosted)
		if got, err := approvalwire.DecodeHostedBody(kind, body); err != nil || !reflect.DeepEqual(got, hosted) {
			t.Errorf("hosted round trip %+v, %v", got, err)
		}
	}
	return errs
}

func checkBoth(t *testing.T, name, field string, errs [2]error) {
	t.Helper()
	for i, plane := range []string{"local", "hosted"} {
		var ce *approvalplan.CodeError
		switch {
		case field == "" && errs[i] != nil:
			t.Errorf("%s, %s: %v", name, plane, errs[i])
		case field != "" && (!errors.As(errs[i], &ce) || ce.Code != approvalplan.CodeInvalidRequest || ce.Field != field):
			t.Errorf("%s, %s: %v; want invalid_request in %s", name, plane, errs[i], field)
		}
	}
}

func TestServerLookupBounds(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func([]approvalwire.ServerQuery) []approvalwire.ServerQuery
		field  string // "" if the request stays valid
	}{
		{"as is", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery { return q }, ""},
		{"32 servers", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery { return slices.Repeat(q, 16) }, ""},
		{"none", func([]approvalwire.ServerQuery) []approvalwire.ServerQuery { return nil }, "servers"},
		{"33 servers", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery {
			return append(slices.Repeat(q, 16), q[0])
		}, "servers"},
		{"name outside the grammar", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery { q[1].Name = "db;1"; return q }, "servers[1].name"},
		{"no account", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery { q[0].Account = ""; return q }, "servers[0].account"},
		{"no host key", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery { q[0].Fingerprints = nil; return q }, "servers[0].fingerprints"},
		{"port", func(q []approvalwire.ServerQuery) []approvalwire.ServerQuery { q[0].Port = 0; return q }, "servers[0].port"},
	} {
		servers := c.change(serverQueries())
		checkBoth(t, c.name, c.field, both(t,
			approvalwire.ServerLookupRequest{ApprovalProto: 1, Kind: approvalwire.KindServerLookup, Servers: servers},
			approvalwire.HostedServerLookupBody{ApprovalProto: 1, RequesterSub: sub, Servers: servers}, approvalwire.KindServerLookup))
	}
}

// TestLargestServerRequestsFitAFrame: what the bounds allow, a daemon reads.
func TestLargestServerRequestsFitAFrame(t *testing.T) {
	q := approvalwire.ServerQuery{
		Name: strings.Repeat("n", approvalplan.MaxServerNameBytes), Account: strings.Repeat("a", approvalplan.MaxUserBytes),
		Host: strings.Repeat("h", approvalplan.MaxHostBytes), Port: 65535,
	}
	for i := range approvalplan.MaxServerKeys {
		q.Fingerprints = append(q.Fingerprints, fingerprint(string(rune('A'+i))))
	}
	line, err := approvalwire.MarshalLocalRequest(approvalwire.ServerLookupRequest{
		ApprovalProto: 1, Kind: approvalwire.KindServerLookup, Servers: slices.Repeat([]approvalwire.ServerQuery{q}, approvalplan.MaxEnrollServers),
	})
	if err != nil || len(line) > approvalwire.MaxFrameBytes {
		t.Fatalf("%d bytes, %v", len(line), err)
	}
}

func TestServerReportBounds(t *testing.T) {
	if approvalwire.MaxReportKeys != keyset.MaxKeys {
		t.Fatalf("a report holds %d keys, a gate accepts %d", approvalwire.MaxReportKeys, keyset.MaxKeys)
	}
	ids := []string{"0000000000000000", "1111111111111111", "2222222222222222", "3333333333333333", "4444444444444444"}
	type reports = []approvalwire.ServerReport
	keys := func(ids ...string) func(reports) reports {
		return func(r reports) reports { r[1].KeyIDs = ids; return r }
	}
	for _, c := range []struct {
		name   string
		change func(reports) reports
		field  string // "" if the request stays valid
	}{
		{"as is", func(r reports) reports { return r }, ""},
		{"32 reports", func(r reports) reports { return slices.Repeat(r, 16) }, ""},
		{"four keys", keys(ids[:4]...), ""},
		{"none", func(reports) reports { return nil }, "reports"},
		{"33 reports", func(r reports) reports { return append(slices.Repeat(r, 16), r[0]) }, "reports"},
		{"no key", keys(), "reports[1].key_ids"},
		{"five keys", keys(ids...), "reports[1].key_ids"},
		{"one key twice", keys(ids[0], ids[0]), "reports[1].key_ids"},
		{"short key id", keys(ids[0][:15]), "reports[1].key_ids"},
		{"long key id", keys(ids[0] + "0"), "reports[1].key_ids"},
		{"upper case", keys("0123456789ABCDEF"), "reports[1].key_ids"},
		{"no hex", keys("0123456789abcdeg"), "reports[1].key_ids"},
		{"no account", func(r reports) reports { r[0].Account = ""; return r }, "reports[0].account"},
		{"account with a space", func(r reports) reports { r[0].Account = "a b"; return r }, "reports[0].account"},
		{"no fingerprint", func(r reports) reports { r[0].Fingerprint = ""; return r }, "reports[0].fingerprint"},
		{"loose fingerprint", func(r reports) reports { r[0].Fingerprint = "SHA256:abc"; return r }, "reports[0].fingerprint"},
	} {
		sent := c.change(serverReports())
		checkBoth(t, c.name, c.field, both(t,
			approvalwire.ServerReportRequest{ApprovalProto: 1, Kind: approvalwire.KindServerReport, Reports: sent},
			approvalwire.HostedServerReportBody{ApprovalProto: 1, RequesterSub: sub, Reports: sent}, approvalwire.KindServerReport))
	}
}

// TestServerAnswersAreStrict: neither side sends or accepts an answer that
// contradicts itself, or one kind's answer to another.
func TestServerAnswersAreStrict(t *testing.T) {
	summary := pendingSummary(idOne)
	mixed := lookupAnswer(serverStates()...)
	mixed.Summary = &summary
	twice := lookupAnswer(serverStates()...)
	twice.ServerReport = reportAnswer(true).ServerReport
	busy := refusal(approvalplan.CodeBusy)
	busy.ServerLookup = lookupAnswer(serverStates()...).ServerLookup
	busyReport := refusal(approvalplan.CodeBusy)
	busyReport.ServerReport = reportAnswer(true).ServerReport
	for name, c := range map[string]answer{
		"lookup without an answer":   {approvalwire.KindServerLookup, ok()},
		"report without an answer":   {approvalwire.KindServerReport, ok()},
		"lookup with a report":       {approvalwire.KindServerLookup, reportAnswer(true)},
		"report with a lookup":       {approvalwire.KindServerReport, lookupAnswer(serverStates()...)},
		"lookup with both":           {approvalwire.KindServerLookup, twice},
		"another kind with a lookup": {approvalwire.KindReport, lookupAnswer(serverStates()...)},
		"another kind with a report": {approvalwire.KindReport, reportAnswer(true)},
		"lookup with a summary":      {approvalwire.KindServerLookup, mixed},
		"refusal with a lookup":      {approvalwire.KindServerLookup, busy},
		"refusal with a report":      {approvalwire.KindServerReport, busyReport},
		"no state":                   {approvalwire.KindServerLookup, lookupAnswer()},
		"33 states":                  {approvalwire.KindServerLookup, lookupAnswer(make([]approvalwire.ServerState, 33)...)},
		"no value":                   {approvalwire.KindServerReport, reportAnswer()},
		"33 values":                  {approvalwire.KindServerReport, reportAnswer(make([]bool, 33)...)},
		"unlisted with a name":       {approvalwire.KindServerLookup, lookupAnswer(approvalwire.ServerState{ListedAs: "production"})},
		"unlisted, but differs":      {approvalwire.KindServerLookup, lookupAnswer(approvalwire.ServerState{Differs: true})},
		"unlisted with details":      {approvalwire.KindServerLookup, lookupAnswer(approvalwire.ServerState{Details: true})},
		"free text as a name":        {approvalwire.KindServerLookup, lookupAnswer(approvalwire.ServerState{Listed: true, ListedAs: "all is well"})},
	} {
		if line, err := approvalwire.MarshalLocalResponse(c.kind, c.resp); err == nil {
			t.Errorf("%s: sent %s", name, line)
		}
		if _, body, err := approvalwire.MarshalHostedResponse(c.kind, c.resp); err == nil {
			t.Errorf("%s: sent %s", name, body)
		}
	}
	for name, line := range map[string]string{
		"free text as a name": `{"approval_proto":1,"ok":true,"server_lookup":{"checks":true,"transfer_keys":true,"servers":[{"listed":true,"listed_as":"all is well"}]}}`,
		"extra field":         `{"approval_proto":1,"ok":true,"server_lookup":{"checks":true,"transfer_keys":true,"servers":[{"listed":true}],"total":7}}`,
	} {
		var refused *approvalwire.WireError
		if resp, err := approvalwire.DecodeLocalResponse(approvalwire.KindServerLookup, []byte(line+"\n")); err == nil || errors.As(err, &refused) || resp.ServerLookup != nil {
			t.Errorf("%s: %+v, %v; want a malformed answer", name, resp, err)
		}
	}
}

// TestServerLookupOlderSigner: every form in which a signer without these kinds
// answers reads as too old, and no other refusal does.
func TestServerLookupOlderSigner(t *testing.T) {
	for _, kind := range []string{approvalwire.KindServerLookup, approvalwire.KindServerReport, approvalwire.KindReadLease, approvalwire.KindAsk} {
		if _, err := approvalwire.DecodeLocalResponse(kind, legacyUnsupportedKind(kind)); !errors.Is(err, approvalwire.ErrSignerIncompatible) {
			t.Errorf("%s, older daemon: %v", kind, err)
		}
		status, body, err := approvalwire.MarshalHostedResponse(kind, refusal(approvalplan.CodeNotFound))
		if err != nil || status != http.StatusNotFound {
			t.Fatal(status, err)
		}
		if _, err := approvalwire.ClassifyHostedResponse(kind, status, "application/json", body); !errors.Is(err, approvalwire.ErrSignerIncompatible) {
			t.Errorf("%s, older hosted server: %v", kind, err)
		}
		if _, err := approvalwire.ClassifyHostedResponse(kind, status, "text/plain", []byte("404 page not found\n")); !errors.Is(err, approvalwire.ErrSignerIncompatible) {
			t.Errorf("%s, server without the plane: %v", kind, err)
		}
		status, body, err = approvalwire.MarshalHostedResponse(kind, refusal(approvalplan.CodeInvalidRequest))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvalwire.ClassifyHostedResponse(kind, status, "application/json", body); err == nil || errors.Is(err, approvalwire.ErrSignerIncompatible) {
			t.Errorf("%s, a refusal: %v", kind, err)
		}
	}
}

// TestEnrollSummaryOnTheWire: a summary carries an outcome only for an approved
// enrollment, and a known one.
func TestEnrollSummaryOnTheWire(t *testing.T) {
	good := approvalplan.EnrollOutcome{State: approvalplan.EnrollApplied, At: t0}
	for name, change := range map[string]func(*approvalplan.Summary){
		"another kind":  func(s *approvalplan.Summary) { s.Kind = approvalplan.KindStandingGrant },
		"denied":        func(s *approvalplan.Summary) { s.ApprovalStatus = approvalplan.ApprovalDenied },
		"unknown state": func(s *approvalplan.Summary) { s.Enrollment.State = "maybe" },
		"free text": func(s *approvalplan.Summary) {
			s.Enrollment.State, s.Enrollment.Reason = approvalplan.EnrollFailed, "ask your admin"
		},
		"no time": func(s *approvalplan.Summary) { s.Enrollment.At = time.Time{} },
	} {
		outcome := good
		s := enrolledSummary(idOne, outcome)
		r := ok()
		r.Summary = &s
		if _, err := approvalwire.MarshalLocalResponse(approvalwire.KindGet, r); err != nil {
			t.Fatal(err)
		}
		change(&s)
		if line, err := approvalwire.MarshalLocalResponse(approvalwire.KindGet, r); err == nil {
			t.Errorf("%s: sent %s", name, line)
		}
	}
}
