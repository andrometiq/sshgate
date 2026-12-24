package approvalwire

import (
	"errors"
	"fmt"
	"slices"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Bounds of a reported gate: keyset.MaxKeys keys, each named by a sigwire.KeyID.
const (
	MaxReportKeys = 4
	KeyIDLen      = 16
)

// ServerLookupRequest is server_lookup_v2: what does the signer's list say about
// these servers? The CLI asks before it enrolls any.
type ServerLookupRequest struct {
	ApprovalProto int           `json:"approval_proto"`
	Kind          string        `json:"kind"`
	Servers       []ServerQuery `json:"servers"`
}

// ServerQuery is one server as the client knows it, a whole entry of a list.
type ServerQuery struct {
	Name         string   `json:"name"`
	Account      string   `json:"account"`
	ReadOnly     bool     `json:"read_only"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	Fingerprints []string `json:"fingerprints"`
}

// ServerLookup is the answer: one state per server asked for, in that order. It
// never says how many servers the list has.
type ServerLookup struct {
	Checks       bool          `json:"checks"`        // the signer checks server names
	TransferKeys bool          `json:"transfer_keys"` // it keeps transfer keys, so an enrollment may bring them
	Servers      []ServerState `json:"servers"`
}

// ServerState is what the list says about one server.
type ServerState struct {
	Listed    bool   `json:"listed"`               // an entry has the account and one of the host keys
	ListedAs  string `json:"listed_as,omitempty"`  // its name, if that differs
	NameTaken bool   `json:"name_taken,omitempty"` // the name belongs to another entry
	Differs   bool   `json:"differs,omitempty"`    // enrolling the server would change what is signed or sent
	Details   bool   `json:"details,omitempty"`    // it has another address or read-only setting, which allows nothing
}

// ServerReportRequest is server_report_v2: these gates accept these keys. The
// signer keeps it for a person who is about to destroy an old key.
type ServerReportRequest struct {
	ApprovalProto int            `json:"approval_proto"`
	Kind          string         `json:"kind"`
	Reports       []ServerReport `json:"reports"`
}

// ServerReport names a server by its account and one host key.
type ServerReport struct {
	Account     string   `json:"account"`
	Fingerprint string   `json:"fingerprint"`
	KeyIDs      []string `json:"key_ids"`
}

// ServerReportAnswer has one value per report, in order: false for a server that
// isn't on the list, for which nothing is kept.
type ServerReportAnswer struct {
	Stored []bool `json:"stored"`
}

// HostedServerLookupBody is POST /v2/approvals/server-lookup.
type HostedServerLookupBody struct {
	ApprovalProto int           `json:"approval_proto"`
	RequesterSub  string        `json:"requester_sub,omitempty"`
	Servers       []ServerQuery `json:"servers"`
}

// HostedServerReportBody is POST /v2/approvals/server-report.
type HostedServerReportBody struct {
	ApprovalProto int            `json:"approval_proto"`
	RequesterSub  string         `json:"requester_sub,omitempty"`
	Reports       []ServerReport `json:"reports"`
}

func (r ServerLookupRequest) check() error {
	if err := checkHeader(r.ApprovalProto, r.Kind, KindServerLookup); err != nil {
		return err
	}
	return validateServerQueries(r.Servers)
}

func (r ServerReportRequest) check() error {
	if err := checkHeader(r.ApprovalProto, r.Kind, KindServerReport); err != nil {
		return err
	}
	return validateServerReports(r.Reports)
}

func (b HostedServerLookupBody) check() error {
	if err := checkHostedHeader(b.ApprovalProto, b.RequesterSub); err != nil {
		return err
	}
	return validateServerQueries(b.Servers)
}

func (b HostedServerReportBody) check() error {
	if err := checkHostedHeader(b.ApprovalProto, b.RequesterSub); err != nil {
		return err
	}
	return validateServerReports(b.Reports)
}

func validateServerCount(field string, n int) error {
	if n < 1 || n > approvalplan.MaxEnrollServers {
		return invalid(field, "must hold 1..%d servers", approvalplan.MaxEnrollServers)
	}
	return nil
}

func validateServerQueries(servers []ServerQuery) error {
	if err := validateServerCount("servers", len(servers)); err != nil {
		return err
	}
	for i, s := range servers {
		if err := approvalplan.ServerEntry(s).Validate(); err != nil {
			field, message := fmt.Sprintf("servers[%d]", i), err.Error()
			if ce := (*approvalplan.CodeError)(nil); errors.As(err, &ce) {
				field, message = field+"."+ce.Field, ce.Msg
			}
			return invalid(field, "%s", message)
		}
	}
	return nil
}

func validateServerReports(reports []ServerReport) error {
	if err := validateServerCount("reports", len(reports)); err != nil {
		return err
	}
	for i, r := range reports {
		field := fmt.Sprintf("reports[%d]", i)
		if err := validateServerAccount(field+".", r.Account, r.Fingerprint); err != nil {
			return err
		}
		if len(r.KeyIDs) < 1 || len(r.KeyIDs) > MaxReportKeys {
			return invalid(field+".key_ids", "must hold 1..%d key ids", MaxReportKeys)
		}
		for j, id := range r.KeyIDs {
			if !validKeyID(id) || slices.Contains(r.KeyIDs[:j], id) {
				return invalid(field+".key_ids", "must each be %d lowercase hex digits, without repeats", KeyIDLen)
			}
		}
	}
	return nil
}

// validateServerAccount checks an account and one host key; prefix is the path of
// the object that holds them.
func validateServerAccount(prefix, account, fingerprint string) error {
	if !approvalplan.ValidServerAccount(account) {
		return invalid(prefix+"account", "must be 1..%d plain ASCII bytes", approvalplan.MaxUserBytes)
	}
	if !approvalplan.ValidListFingerprint(fingerprint) {
		return invalid(prefix+"fingerprint", "must be SHA256: and 43 base64 characters")
	}
	return nil
}

func validKeyID(s string) bool {
	if len(s) != KeyIDLen {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validateServerLookup(l ServerLookup) error {
	if err := validateServerCount("server_lookup.servers", len(l.Servers)); err != nil {
		return err
	}
	for i, s := range l.Servers {
		if !s.Listed && (s.ListedAs != "" || s.Differs || s.Details) {
			return fmt.Errorf("server_lookup.servers[%d]: listed_as, differs and details are about a listed server", i)
		}
		if s.ListedAs != "" && !approvalplan.ValidServerName(s.ListedAs) {
			return fmt.Errorf("server_lookup.servers[%d].listed_as is no name of a list", i)
		}
	}
	return nil
}
