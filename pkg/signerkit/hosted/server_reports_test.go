package hosted

import (
	"bytes"
	"io"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

// report sends the key id on the server called name, as laptop.
func (f machineFixture) report(t *testing.T, keyID string, names ...string) *httptest.ResponseRecorder {
	t.Helper()
	body := aw.HostedServerReportBody{ApprovalProto: 1}
	for _, name := range names {
		entry := listEntry(name)
		body.Reports = append(body.Reports, aw.ServerReport{Account: entry.Account, Fingerprint: entry.Fingerprints[0], KeyIDs: []string{keyID}})
	}
	return f.do(laptopKey, "POST", aw.HostedRoot+"/server-report", approvalHTTPBody(t, body))
}

// reports is what the table holds, one text per row.
func (f machineFixture) reports(t *testing.T) (all []string) {
	t.Helper()
	tx, err := f.db.BeginV2(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT fingerprint, account, key_ids, reported_by, reported_at FROM server_reports ORDER BY fingerprint`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var fingerprint, account, ids, by string
		var at int64
		if err := rows.Scan(&fingerprint, &account, &ids, &by, &at); err != nil {
			t.Fatal(err)
		}
		all = append(all, strings.Join([]string{fingerprint, account, ids, by, time.Unix(at, 0).UTC().Format(time.RFC3339)}, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return all
}

// A report touches neither the list nor what was checked against it.
func TestServerReportStoredApart(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, true, "web-1", "web-2")
	list, state := readServerList(t, f.db)
	f.mustSend(t, f.jobFor(1, "web-1"))
	plan := f.read(t, "laptop", 1).Record.Header.PlanHash

	answer := approvalHTTPResponse(t, aw.KindServerReport, f.report(t, "00000000000000aa", "web-1")).ServerReport
	if !reflect.DeepEqual(answer.Stored, []bool{true}) {
		t.Fatalf("%+v", answer)
	}
	entry := listEntry("web-1")
	want := []string{entry.Fingerprints[0] + " " + entry.Account + ` ["00000000000000aa"] laptop ` + f.clock.Wall().UTC().Format(time.RFC3339)}
	if got := f.reports(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("stored %q, want %q", got, want)
	}
	if after, afterState := readServerList(t, f.db); !reflect.DeepEqual(after, list) || !reflect.DeepEqual(afterState, state) {
		t.Fatalf("the list went from %+v %+v to %+v %+v", list, state, after, afterState)
	}
	if got := f.read(t, "laptop", 1).Record.Header.PlanHash; got != plan {
		t.Fatal("a waiting request has another digest")
	}
	claim := f.decide(t, "laptop", 1, ap.VoteApprove)
	if got := approvalHTTPResponse(t, aw.KindClaim, f.sendClaim(t, 1, claim)); got.Claim == nil || len(got.Claim.Signatures) != 1 {
		t.Fatalf("%+v", got)
	}

	f.removeServer(t, "web-1")
	if got := f.reports(t); len(got) != 0 {
		t.Fatalf("a removed server keeps %q", got)
	}
}

// lateBody runs arrives when it is first read.
type lateBody struct {
	io.Reader
	arrives func()
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.arrives != nil {
		b.arrives()
		b.arrives = nil
	}
	return b.Reader.Read(p)
}

func TestServerReportUnlisted(t *testing.T) {
	t.Parallel()
	f := newListFixture(t)
	f.setList(t, false, "web-2")
	answer := approvalHTTPResponse(t, aw.KindServerReport, f.report(t, "00000000000000aa", "web-1", "web-2")).ServerReport
	if !reflect.DeepEqual(answer.Stored, []bool{false, true}) || len(f.reports(t)) != 1 {
		t.Fatalf("%+v, stored %q", answer, f.reports(t))
	}

	f.exec(t, breakList)
	w := f.report(t, "00000000000000bb", "web-2")
	got, _ := aw.ClassifyHostedResponse(aw.KindServerReport, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
	if got.Error == nil || got.Error.Message != ap.RefuseListUnusable().Error() || got.ServerReport != nil {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	f.exec(t, repairList)

	// Its key replaced or the client revoked while a request arrives, and before.
	late := func(key string, arrives func()) {
		t.Helper()
		entry := listEntry("web-2")
		body := approvalHTTPBody(t, aw.HostedServerReportBody{ApprovalProto: 1, Reports: []aw.ServerReport{{Account: entry.Account, Fingerprint: entry.Fingerprints[0], KeyIDs: []string{"00000000000000bb"}}}})
		r := httptest.NewRequest("POST", aw.HostedRoot+"/server-report", &lateBody{Reader: bytes.NewReader(body), arrives: arrives})
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	const nextKey = "the-next-key-of-laptop-0123456789abcdef"
	before := f.reports(t)
	late(laptopKey, func() { f.rotate(t, "laptop", nextKey) })
	requirePlain401(t, f.report(t, "00000000000000bb", "web-2"))
	if after := f.reports(t); !reflect.DeepEqual(after, before) {
		t.Errorf("MUTATION-EFFECT report-client-not-signed-in\na replaced key stored %q", after)
	}
	late(nextKey, func() { f.revoke(t, "laptop") })
	// The revoke takes the key ids out of the report, and nothing puts any back.
	if after := f.reports(t); len(after) != 1 || strings.Contains(after[0], "00000000000000") {
		t.Errorf("a revoked client stored %q", after)
	}
}
