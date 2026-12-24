package approvalwire

import (
	"errors"
	"fmt"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// MaxLeaseBytes bounds a lease. The wire doesn't look inside one: src/sigwire
// makes and checks it, and its longest is about half of this.
const MaxLeaseBytes = 1024

// ReadLeaseRequest is read_lease_v2: may the holder of Pub read as Account on the
// server with this host key? No person is asked.
type ReadLeaseRequest struct {
	ApprovalProto int    `json:"approval_proto"`
	Kind          string `json:"kind"`
	Account       string `json:"account"`
	Fingerprint   string `json:"fingerprint"`
	Pub           string `json:"pub"` // the holder's public key, 64 lowercase hex
}

// ReadLease is the answer.
type ReadLease struct {
	Lease string `json:"lease"`
	Key   string `json:"key"` // the signer's public lease key, as a line of lease.pub: 64 lowercase hex
}

// HostedReadLeaseBody is POST /v2/approvals/read-lease.
type HostedReadLeaseBody struct {
	ApprovalProto int    `json:"approval_proto"`
	RequesterSub  string `json:"requester_sub,omitempty"`
	Account       string `json:"account"`
	Fingerprint   string `json:"fingerprint"`
	Pub           string `json:"pub"`
}

func (r ReadLeaseRequest) check() error {
	if err := checkHeader(r.ApprovalProto, r.Kind, KindReadLease); err != nil {
		return err
	}
	return validateLeaseHolder(r.Account, r.Fingerprint, r.Pub)
}

func (b HostedReadLeaseBody) check() error {
	if err := checkHostedHeader(b.ApprovalProto, b.RequesterSub); err != nil {
		return err
	}
	return validateLeaseHolder(b.Account, b.Fingerprint, b.Pub)
}

func validateLeaseHolder(account, fingerprint, pub string) error {
	if err := validateServerAccount("", account, fingerprint); err != nil {
		return err
	}
	if !approvalplan.ValidSHA256Hex(pub) {
		return invalid("pub", "must be 64 lowercase hex")
	}
	return nil
}

// validateReadLease lets only characters through that no shell changes: the
// client puts the lease in front of a command.
func validateReadLease(l ReadLease) error {
	if len(l.Lease) < 1 || len(l.Lease) > MaxLeaseBytes || !isBase64URL(strings.ReplaceAll(l.Lease, ".", "")) {
		return fmt.Errorf("read_lease.lease must be 1..%d base64url bytes and dots", MaxLeaseBytes)
	}
	if !approvalplan.ValidSHA256Hex(l.Key) {
		return errors.New("read_lease.key must be 64 lowercase hex")
	}
	return nil
}
