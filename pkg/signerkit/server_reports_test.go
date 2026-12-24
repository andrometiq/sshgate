package signerkit

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

const (
	oneKeyID   = "00000000000000aa"
	otherKeyID = "00000000000000bb"
)

func reportOn(e ap.ServerEntry, ids ...string) aw.ServerReport {
	return aw.ServerReport{Account: e.Account, Fingerprint: e.Fingerprints[0], KeyIDs: ids}
}

func reportFrame(reports ...aw.ServerReport) aw.ServerReportRequest {
	return aw.ServerReportRequest{ApprovalProto: aw.Proto, Kind: aw.KindServerReport, Reports: reports}
}

// keep sends the reports on the socket.
func (h *listHarness) keep(want []bool, reports ...aw.ServerReport) {
	h.t.Helper()
	answer := approvalResponse(h.t, aw.KindServerReport, []byte(h.answered(reportFrame(reports...))), "").ServerReport
	if !reflect.DeepEqual(answer.Stored, want) {
		h.t.Fatalf("stored %v, want %v", answer.Stored, want)
	}
}

// reported is what counts of the files at this moment.
func (h *listHarness) reported() []serverlist.Report {
	h.t.Helper()
	_, reports, err := ReadServerReports(h.list.path)
	h.must(err)
	return reports
}

func (h *listHarness) reportsPath() string { return serverReportsPath(h.list.path) }

// A report touches neither the list nor what was checked against it: what waits
// for a person keeps its digest and is signed, whatever keys a server is said to
// accept.
func TestServerReportStoredApart(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.job(1, "web-1"))
		plan := h.record(1).Header.PlanHash
		list, err := os.ReadFile(h.list.path)
		h.must(err)
		h.keep([]bool{true, true}, reportOn(webServer, oneKeyID), reportOn(dbServer, oneKeyID, otherKeyID))
		if after, err := os.ReadFile(h.list.path); err != nil || !bytes.Equal(list, after) {
			t.Fatalf("the list changed to %s, %v", after, err)
		}
		if info, err := os.Stat(h.reportsPath()); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%v, %v", info, err)
		}
		at := h.clock.Wall()
		want := []serverlist.Report{
			{Account: "deploy", Fingerprint: webServer.Fingerprints[0], KeyIDs: []string{oneKeyID}, By: "local-uid:1000", At: at},
			{Account: "deploy", Fingerprint: dbServer.Fingerprints[0], KeyIDs: []string{oneKeyID, otherKeyID}, By: "local-uid:1000", At: at}}
		if got := h.reported(); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if h.record(1).Header.PlanHash != plan {
			t.Fatal("a waiting request has another digest")
		}
		h.approve(1)
		h.wantClaim(1, ap.ClaimSignatures, "")
		h.submit(h.job(2, "db-1"))
		h.approve(2)
		h.wantClaim(2, ap.ClaimSignatures, "")
	})
}

func TestServerReportUnlisted(t *testing.T) {
	withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
		h.keep([]bool{false, false}, reportOn(newServer("app-1"), oneKeyID), reportOn(moved(webServer, "root"), oneKeyID))
		if _, err := os.Lstat(h.reportsPath()); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a file for nothing: %v", err)
		}
		h.keep([]bool{false, true}, reportOn(newServer("app-1"), oneKeyID), reportOn(webServer, oneKeyID))
		if got := h.reported(); len(got) != 1 || got[0].Fingerprint != webServer.Fingerprints[0] {
			t.Fatalf("%+v", got)
		}
		h.keep([]bool{true}, reportOn(webServer, otherKeyID))
		if got := h.reported(); len(got) != 1 || !reflect.DeepEqual(got[0].KeyIDs, []string{otherKeyID}) {
			t.Fatalf("a new report doesn't replace the old one: %+v", got)
		}

		h.breakList()
		h.list.Reload()
		if got := h.answered(reportFrame(reportOn(webServer, oneKeyID))); !strings.Contains(got, ap.RefusalListUnusable) {
			t.Fatal(got)
		}
	})
}

// A report belongs to the entry it was made for. The same server, removed and
// enrolled again, or with a changed entry, starts without one.
func TestServerReportEndsWithItsEntry(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server-list.json")
	l := LoadServerList(path, nil)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	hash := strings.Repeat("a", 64)
	mustEnroll(t, l, hash, "telegram:1", at, enrollCard(t, l, true, webServer, dbServer))
	want := func(step string, servers ...ap.ServerEntry) {
		t.Helper()
		_, reports, err := ReadServerReports(path)
		if err != nil || len(reports) != len(servers) {
			if err == nil && len(reports) > len(servers) {
				t.Fatalf("MUTATION-EFFECT report-survives-removal\n%s: %+v", step, reports)
			}
			t.Fatalf("%s: %+v, %v", step, reports, err)
		}
		for i, s := range servers {
			if reports[i].Fingerprint != s.Fingerprints[0] {
				t.Fatalf("%s: %+v", step, reports)
			}
		}
	}
	store := func(at time.Time, servers ...ap.ServerEntry) {
		t.Helper()
		for _, s := range servers {
			if stored, err := l.StoreReports([]aw.ServerReport{reportOn(s, oneKeyID)}, "local-uid:7", at); err != nil || !stored[0] {
				t.Fatalf("%v, %v", stored, err)
			}
		}
	}
	// The clock of the reports is far ahead, and still they end with the entry.
	store(at.AddDate(1, 0, 0), webServer, dbServer)
	want("reported", webServer, dbServer)
	if err := l.Remove(webServer, "telegram:1", at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	want("removed", dbServer)
	mustEnroll(t, l, hash, "telegram:1", at.Add(2*time.Hour), enrollCard(t, l, false, webServer))
	want("enrolled again", dbServer)
	store(at.Add(3*time.Hour), webServer)
	want("reported again", dbServer, webServer)
	changed := dbServer
	changed.Host = "203.0.113.8"
	mustEnroll(t, l, hash, "telegram:1", at.Add(4*time.Hour), enrollCard(t, l, false, changed))
	want("changed", webServer)
	if data, err := os.ReadFile(serverReportsPath(path)); err != nil || !strings.Contains(string(data), dbServer.Fingerprints[0]) {
		t.Fatalf("the check has nothing to skip: %s, %v", data, err)
	}
	store(at.Add(5*time.Hour), webServer)
	if data, err := os.ReadFile(serverReportsPath(path)); err != nil || strings.Contains(string(data), dbServer.Fingerprints[0]) {
		t.Fatalf("what ended stays in the file: %s, %v", data, err)
	}
}

// The file is believed only as this signer writes it. A bad one stops the check
// before a key is destroyed, and the next report starts it anew.
func TestServerReportsFileRules(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	good := `{"version":1,"reports":[{"account":"deploy","fingerprint":"` + webServer.Fingerprints[0] + `","key_ids":["` + oneKeyID + `"],"reported_by":"local-uid:7","reported_at":"2026-01-02T03:04:06Z","enrolled_at":"2026-01-02T03:04:05Z"}]}`
	replaced := func(old, new string) func(path string) error {
		return func(path string) error {
			data := strings.Replace(good, old, new, 1)
			if data == good {
				t.Errorf("%q isn't in the file", old)
			}
			return os.WriteFile(path, []byte(data), 0o600)
		}
	}
	for name, put := range map[string]func(path string) error{
		"cut short":       replaced(`}]}`, `}`),
		"another version": replaced(`"version":1`, `"version":2`),
		"unknown field":   replaced(`"version":1`, `"version":1,"on":true`),
		"something after": replaced(`}]}`, `}]} {}`),
		"no key ids":      replaced(`["`+oneKeyID+`"]`, `[]`),
		"no reporter":     replaced("local-uid:7", ""),
		"no time":         replaced(`"reported_at":"2026-01-02T03:04:06Z",`, ""),
		"no enrollment":   replaced(`,"enrolled_at":"2026-01-02T03:04:05Z"`, ""),
		"bad account":     replaced("deploy", "a b"),
		"bad host key":    replaced("SHA256:", "MD5:"),
		"others may read": func(path string) error {
			return errors.Join(os.WriteFile(path, []byte(good), 0o600), os.Chmod(path, 0o640))
		},
		"a link": func(path string) error {
			return errors.Join(os.WriteFile(path+".real", []byte(good), 0o600), os.Symlink(path+".real", path))
		},
		"a directory": func(path string) error { return os.Mkdir(path, 0o700) },
	} {
		path := filepath.Join(t.TempDir(), "server-list.json")
		l := LoadServerList(path, nil)
		mustEnroll(t, l, strings.Repeat("a", 64), "telegram:1", at, enrollCard(t, l, true, webServer))
		if err := os.WriteFile(serverReportsPath(path), []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, reports, err := ReadServerReports(path); err != nil || len(reports) != 1 {
			t.Fatalf("the good file: %+v, %v", reports, err)
		}
		if err := errors.Join(os.Remove(serverReportsPath(path)), put(serverReportsPath(path))); err != nil {
			t.Fatal(err)
		}
		if list, reports, err := ReadServerReports(path); err == nil || !strings.Contains(err.Error(), "server-reports.json") || list.Entries != nil || reports != nil {
			t.Errorf("%s: %+v, %v", name, reports, err)
		}
		stored, err := l.StoreReports([]aw.ServerReport{reportOn(webServer, otherKeyID)}, "local-uid:7", at)
		if name == "a directory" {
			if err == nil {
				t.Error("a report that can't be written counts as stored")
			}
			continue
		}
		if err != nil || !stored[0] {
			t.Fatalf("%s: %v, %v", name, stored, err)
		}
		if _, reports, err := ReadServerReports(path); err != nil || len(reports) != 1 || reports[0].KeyIDs[0] != otherKeyID {
			t.Errorf("%s: after the next report %+v, %v", name, reports, err)
		}
	}
	if _, _, err := ReadServerReports(filepath.Join(t.TempDir(), "server-list.json")); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "the signer has no server list") {
		t.Errorf("without a list: %v", err)
	}
}
