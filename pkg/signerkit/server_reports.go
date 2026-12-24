package signerkit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

const serverReportsVersion = 1

// serverReportsFile holds the reported key ids. It is not part of the list's
// file: clients cause these writes, and no client may touch the list.
type serverReportsFile struct {
	Version int              `json:"version"`
	Reports []reportedServer `json:"reports"`
}

// reportedServer is a report, bound by EnrolledAt to the entry it was made for:
// a server that is removed and enrolled again, or whose entry changes, starts
// without one.
type reportedServer struct {
	aw.ServerReport
	ReportedBy string    `json:"reported_by"`
	ReportedAt time.Time `json:"reported_at"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

func (f *serverReportsFile) decode(data []byte) error {
	if err := decodeState(data, f); err != nil {
		return err
	}
	if f.Version != serverReportsVersion {
		return fmt.Errorf("version %d; this signer reads version %d", f.Version, serverReportsVersion)
	}
	for i, r := range f.Reports {
		if !ap.ValidServerAccount(r.Account) || !ap.ValidListFingerprint(r.Fingerprint) || len(r.KeyIDs) == 0 ||
			!ap.ValidOperatorID(r.ReportedBy) || r.ReportedAt.IsZero() || r.EnrolledAt.IsZero() {
			return fmt.Errorf("reports[%d] is not a report that a signer writes", i)
		}
	}
	return nil
}

func readServerReports(path string) ([]reportedServer, error) {
	var f serverReportsFile
	if err := readStateFile(path, &f); err != nil {
		return nil, err
	}
	return f.Reports, nil
}

// isFor reports whether r was made for the entry s as it is.
func (r reportedServer) isFor(s listedServer) bool {
	return r.Account == s.Account && slices.Contains(s.Fingerprints, r.Fingerprint) && r.EnrolledAt.Equal(s.EnrolledAt)
}

func serverReportsPath(listPath string) string {
	return filepath.Join(filepath.Dir(listPath), "server-reports.json")
}

// StoreReports keeps reported key ids, in the name of the client by. It returns
// one value per report, in order: false for a server that isn't on the list, for
// which nothing is kept. Nothing here changes the list or what it allows.
func (l *ServerList) StoreReports(reports []aw.ServerReport, by string, at time.Time) ([]bool, error) {
	l.reports.Lock()
	defer l.reports.Unlock()
	l.mu.RLock()
	_, err := l.listLocked()
	listed := l.listed // replaced as a whole, never changed in place
	l.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	path := serverReportsPath(l.path)
	kept, err := readServerReports(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Nothing is lost for good: until the servers are reported again, the
		// check before a key is destroyed names them.
		slog.Warn("signer: the reported key ids can't be read, so they start anew", "path", path, "err", err)
		kept = nil
	}
	kept = slices.DeleteFunc(kept, func(r reportedServer) bool {
		return !slices.ContainsFunc(listed, r.isFor)
	})
	stored := make([]bool, len(reports))
	for i, r := range reports {
		for _, s := range listed {
			report := reportedServer{r, by, at.UTC(), s.EnrolledAt}
			if !report.isFor(s) {
				continue
			}
			kept = slices.DeleteFunc(kept, func(old reportedServer) bool { return old.Account == r.Account && old.Fingerprint == r.Fingerprint })
			kept, stored[i] = append(kept, report), true
		}
	}
	if !slices.Contains(stored, true) {
		return stored, nil
	}
	data, err := json.Marshal(serverReportsFile{Version: serverReportsVersion, Reports: kept})
	if err != nil {
		return nil, fmt.Errorf("server reports: %w", err)
	}
	if err := l.write(path, data, 0o600); err != nil {
		slog.Error("signer: reported key ids can't be saved", "path", path, "err", err)
		return nil, fmt.Errorf("write server reports: %w", err)
	}
	return stored, nil
}

// ReadServerReports reads the server list at listPath and the reports that count
// for its entries, in the process of a person who is about to destroy a signing
// key. The daemon may be running: each of its writes replaces a whole file, and
// a report counts only for the entry that it was made for, so an old and a new
// file together give at most too few reports. Without a list the error is
// fs.ErrNotExist.
func ReadServerReports(listPath string) (serverlist.List, []serverlist.Report, error) {
	none := func(what string, err error) (serverlist.List, []serverlist.Report, error) {
		return serverlist.List{}, nil, fmt.Errorf("%s: %w", what, err)
	}
	f, err := readServerList(listPath)
	if errors.Is(err, fs.ErrNotExist) {
		return none("the signer has no server list", err)
	} else if err != nil {
		return none(listPath, err)
	}
	list := serverlist.List{On: *f.On}
	for _, s := range f.Servers {
		list.Entries = append(list.Entries, s.ServerEntry)
	}
	path := serverReportsPath(listPath)
	kept, err := readServerReports(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return none(path, err)
	}
	var reports []serverlist.Report
	for _, r := range kept {
		if slices.ContainsFunc(f.Servers, r.isFor) {
			reports = append(reports, serverlist.Report{Account: r.Account, Fingerprint: r.Fingerprint, KeyIDs: r.KeyIDs, By: r.ReportedBy, At: r.ReportedAt})
		}
	}
	return list, reports, nil
}
