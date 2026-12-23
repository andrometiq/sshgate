package signerkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/policy"
	"github.com/karthikeyan5/sshgate/src/policyauthority"
	"github.com/karthikeyan5/sshgate/src/policywire"
)

// AuditSink is the integrator-facing audit seam for the hosted (Tier-3) plane
// (C5). The local daemon's ordinary sign/grant/transfer rows stay on its
// concrete *AuditLog; only additive custody lifecycle events are also routed
// through this seam. AuditSink is what an embedding web
// app supplies so EVERY incoming sign request or custody lifecycle transition
// (Call) and EVERY vote/verdict (Verdict) is recorded. Both methods return error
// on purpose: a sink that
// cannot even report a write failure makes the required-non-nil-audit property
// hollow. The hosted vote path (phase 5) emits Verdict BEFORE flipping request
// state and fails CLOSED on a sink error — a compromised host app cannot
// silently suppress its own trail. Implementations MUST be safe for concurrent
// calls.
//
// The library ships two implementations: NewAppendOnlySink (an external,
// append-only anchor over any io.Writer) and *AuditLog (the local JSON-Lines
// file adapts to this interface via its Call/Verdict methods below).
type AuditSink interface {
	// Call records either an incoming Submit / POST /v1/sign (the zero-value
	// Lifecycle field) or a custody or approval lifecycle transition. See AuditCall for the
	// discriminated-union contract. Neither variant carries a signature.
	Call(ctx context.Context, e AuditCall) error
	// Verdict records a single operator's resolution of a request: who, over
	// which command (by SHA-256, never the raw bytes on this ledger), how they
	// authenticated (Operator.AuthnMethod), and whether they approved.
	// Approval.Replay marks an inert attempt, not a resolution. Hosted v2
	// events use Call with an approval- lifecycle instead.
	Verdict(ctx context.Context, e AuditVerdict) error
}

const DurableAuditContract = "sshgate-policy-durable-audit-v2"

// DurableAuditSink is the policy-only audit contract. A successful policy
// call means the complete record crossed the sink's crash boundary; readiness
// also proves that any prior torn tail was recovered and durably audited.
type DurableAuditSink interface {
	AuditSink
	PolicyAuditReady(context.Context) error
}

// AuditCall is a backwards-compatible discriminated union. Lifecycle == "" is
// an incoming hosted sign request on the machine plane, before any human has
// voted; RequestID, ClientID, HostKeyFP, and Command carry that request. A non-empty
// Lifecycle starting with "approval-" is an approval lifecycle event;
// "legacy-expired" and "legacy-canceled" carry terminal vote evidence in LegacyExpiry;
// one starting with "client-" is a change of the machine client in MachineClient. Other
// non-empty values are custody transitions ("lock", "unlock", or "rotate"); Reason and
// Operator carry the authorization context and the request fields are empty.
// Existing AuditSink implementations that only understand hosted calls remain
// source-compatible and see zero values for the additive lifecycle fields.
type AuditCall struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id,omitempty"`
	// ClientID is the machine that asked, as the signer stored it.
	ClientID  string `json:"client_id,omitempty"`
	HostKeyFP string `json:"host_key_fp,omitempty"`
	Command   string `json:"command,omitempty"`
	// CommandSHA256 is the hosted submission fingerprint. Production callers
	// use it instead of Command so command-embedded secrets never reach the
	// append-only system journal.
	CommandSHA256 string `json:"command_sha256,omitempty"`
	// CommandsSHA256 fingerprints the canonical JSON command array for one
	// submission attempt. Production emits one atomic attempt event rather than
	// partially auditing a multi-command request command-by-command.
	CommandsSHA256 string    `json:"commands_sha256,omitempty"`
	CommandCount   int       `json:"command_count,omitempty"`
	HostKeyFPs     []string  `json:"host_key_fps,omitempty"`
	Phase          string    `json:"phase,omitempty"`
	Lifecycle      string    `json:"lifecycle,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	Operator       *Operator `json:"operator,omitempty"`
	// Policy carries the dedicated policy-authority event metadata. It is nil
	// for every ordinary/custody event, preserving their frozen encodings.
	Policy *PolicyAuditMetadata `json:"policy,omitempty"`
	// Recovery is non-nil only for the durable sink's audit_log_recovered
	// lifecycle record. Its position and omitempty tag preserve every existing
	// ordinary, custody, and policy encoding.
	Recovery     *AuditRecoveryMetadata      `json:"recovery,omitempty"`
	Approval     *approvalplan.AuditMetadata `json:"approval,omitempty"`
	LegacyExpiry *LegacyExpiryAuditMetadata  `json:"legacy_expiry,omitempty"`
	// MachineClient is non-nil only for the "client-" lifecycle events.
	MachineClient *MachineClientAudit `json:"machine_client,omitempty"`
}

// MachineClientAudit names the machine client that an event is about, and its
// owner, empty for none.
type MachineClientAudit struct {
	EventKey string `json:"event_key"`
	ID       string `json:"id"`
	Owner    string `json:"owner"`
}

// LegacyExpiryAuditMetadata snapshots terminal evidence, including unaudited votes.
type LegacyExpiryAuditMetadata struct {
	EventKey   string                  `json:"event_key"`
	ResolvedAt time.Time               `json:"resolved_at"`
	Votes      []LegacyExpiryAuditVote `json:"votes"`
}

type LegacyExpiryAuditVote struct {
	Operator    string    `json:"operator"`
	Decision    string    `json:"decision"`
	AuthnMethod string    `json:"authn_method"`
	Time        time.Time `json:"time"`
	Audited     bool      `json:"audited"`
}

// AuditVerdict is the event recorded for every vote on the hosted human plane.
// Command is identified by SHA-256 so the ledger can be shared/anchored without
// leaking the raw command; Operator carries the actor's identity and
// AuthnMethod (webauthn/totp). Approval.Replay marks an inert attempt, not
// a resolution, regardless of Approved or the transition name.
type AuditVerdict struct {
	Time          time.Time `json:"time"`
	RequestID     string    `json:"request_id"`
	Operator      Operator  `json:"operator"`
	CommandSHA256 string    `json:"command_sha256"`
	Approved      bool      `json:"approved"`
	// Policy is non-nil only for the dedicated base-manifest human-verdict
	// phase. Ordinary hosted verdict encodings remain byte-identical.
	Policy   *PolicyAuditMetadata        `json:"policy,omitempty"`
	Approval *approvalplan.AuditMetadata `json:"approval,omitempty"`
}

// PolicyAuditMetadata is the payload-free, additive policy-authority audit
// shape. Digests are lowercase hexadecimal; it never carries manifest bytes,
// command literals, signatures, or envelopes.
type PolicyAuditMetadata struct {
	EventID            string               `json:"event_id"`
	AuthorityID        string               `json:"authority_id,omitempty"`
	Purpose            string               `json:"purpose"`
	Principal          string               `json:"principal"`
	TupleDigest        string               `json:"tuple_digest"`
	Phase              string               `json:"phase"`
	StateVersion       uint64               `json:"state_version"`
	RequestID          string               `json:"request_id"`
	HostKeyFP          string               `json:"host_key_fp"`
	PayloadSHA256      string               `json:"payload_sha256"`
	CandidateDigest    string               `json:"candidate_digest"`
	HeadDigest         string               `json:"head_digest,omitempty"`
	Epoch              uint64               `json:"epoch"`
	Revision           uint64               `json:"revision"`
	MissAction         string               `json:"miss_action"`
	Growth             string               `json:"growth"`
	EntryCount         int                  `json:"entry_count"`
	RevocationCount    int                  `json:"revocation_count"`
	SignerKeyID        string               `json:"signer_key_id"`
	ResultSHA256       string               `json:"result_sha256,omitempty"`
	Outcome            string               `json:"outcome,omitempty"`
	ErrorCode          string               `json:"error_code,omitempty"`
	NoOp               bool                 `json:"no_op,omitempty"`
	VerifiedOperator   string               `json:"verified_operator,omitempty"`
	OperatorAuthMethod string               `json:"operator_auth_method,omitempty"`
	Evidence           *PolicyAuditEvidence `json:"evidence,omitempty"`
}

// PolicyAuditEvidence keeps caller expectation, custody, and predecessor
// snapshots distinct in the durable audit record. The declaration order is a
// wire contract.
type PolicyAuditEvidence struct {
	ExpectedSignerKeyID      string `json:"expected_signer_key_id,omitempty"`
	FrozenSignerKeyID        string `json:"frozen_signer_key_id,omitempty"`
	FrozenSignerPublicKeyB64 string `json:"frozen_signer_public_key_b64,omitempty"`
	TrustedEpoch             string `json:"trusted_epoch,omitempty"`
	TrustedRevision          string `json:"trusted_revision,omitempty"`
	ClaimedEpoch             string `json:"claimed_epoch,omitempty"`
	ClaimedRevision          string `json:"claimed_revision,omitempty"`
}

type policyAuditMetadataWire PolicyAuditMetadata

func (metadata PolicyAuditMetadata) MarshalJSON() ([]byte, error) {
	if err := validatePolicyAuditAuthority(metadata); err != nil {
		return nil, err
	}
	return json.Marshal(policyAuditMetadataWire(metadata))
}

func (metadata *PolicyAuditMetadata) UnmarshalJSON(body []byte) error {
	if metadata == nil {
		return errors.New("policy audit metadata: nil destination")
	}
	var decoded policyAuditMetadataWire
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return fmt.Errorf("policy audit metadata: decode: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("policy audit metadata: trailing JSON value")
		}
		return fmt.Errorf("policy audit metadata: trailing JSON: %w", err)
	}
	if err := validatePolicyAuditAuthority(PolicyAuditMetadata(decoded)); err != nil {
		return err
	}
	canonical, err := json.Marshal(decoded)
	if err != nil {
		return fmt.Errorf("policy audit metadata: re-marshal: %w", err)
	}
	if !bytes.Equal(body, canonical) {
		return errors.New("policy audit metadata: JSON is not the canonical typed encoding")
	}
	*metadata = PolicyAuditMetadata(decoded)
	return nil
}

func validatePolicyAuditAuthority(metadata PolicyAuditMetadata) error {
	if metadata.ErrorCode == string(policywire.ErrorPolicyNotSupported) {
		if metadata.AuthorityID != "" {
			return errors.New("policy audit metadata: policy_not_supported must omit authority_id")
		}
		if metadata.Evidence != nil {
			return errors.New("policy audit metadata: policy_not_supported must omit evidence")
		}
		return nil
	}
	if !policyauthority.ValidAuthorityID(metadata.AuthorityID) {
		return errors.New("policy audit metadata: authority_id must be pauth_ plus 32 lowercase hexadecimal characters")
	}
	if err := validatePolicyAuditEvidence(metadata.Evidence); err != nil {
		return err
	}
	return nil
}

func validatePolicyAuditEvidence(evidence *PolicyAuditEvidence) error {
	if evidence == nil {
		return nil
	}
	if !validAuditHex(evidence.ExpectedSignerKeyID, 64) {
		return errors.New("policy audit evidence: expected signer key ID is invalid")
	}
	frozenID := evidence.FrozenSignerKeyID != ""
	frozenKey := evidence.FrozenSignerPublicKeyB64 != ""
	if frozenID != frozenKey || (frozenID && !validAuditHex(evidence.FrozenSignerKeyID, 64)) {
		return errors.New("policy audit evidence: frozen signer pair is incomplete or invalid")
	}
	if frozenKey {
		decoded, err := base64.StdEncoding.DecodeString(evidence.FrozenSignerPublicKeyB64)
		if err != nil || len(decoded) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(decoded) != evidence.FrozenSignerPublicKeyB64 {
			return errors.New("policy audit evidence: frozen signer public key is invalid")
		}
		derived, err := policy.SignerKeyID(ed25519.PublicKey(decoded))
		if err != nil || derived != evidence.FrozenSignerKeyID {
			return errors.New("policy audit evidence: frozen signer key ID does not match public key")
		}
	}
	if err := validatePolicyAuditEvidencePair("trusted predecessor", evidence.TrustedEpoch, evidence.TrustedRevision); err != nil {
		return err
	}
	return validatePolicyAuditEvidencePair("claimed predecessor", evidence.ClaimedEpoch, evidence.ClaimedRevision)
}

func validatePolicyAuditEvidencePair(name, epoch, revision string) error {
	if (epoch == "") != (revision == "") {
		return fmt.Errorf("policy audit evidence: %s is incomplete", name)
	}
	if epoch == "" {
		return nil
	}
	if !canonicalAuditUint64(epoch) || !canonicalAuditUint64(revision) {
		return fmt.Errorf("policy audit evidence: %s is invalid", name)
	}
	return nil
}

func canonicalAuditUint64(value string) bool {
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && strconv.FormatUint(parsed, 10) == value
}

func validAuditHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for index := range value {
		if (value[index] < '0' || value[index] > '9') && (value[index] < 'a' || value[index] > 'f') {
			return false
		}
	}
	return true
}

// AuditRecoveryMetadata is the exact additive payload of the durable sink's
// audit_log_recovered lifecycle event. Lengths are canonical decimal uint64
// strings so recovery never passes them through JSON number precision.
type AuditRecoveryMetadata struct {
	RecoveryID   string `json:"recovery_id"`
	BeforeLength string `json:"before_length"`
	AfterLength  string `json:"after_length"`
}

// NewAppendOnlySink returns an AuditSink that appends one JSON line per event to
// w. It is the external/append-only anchor the TCB statement recommends: point
// it at a file the host app cannot rewrite, an append-only object store, or a
// remote log shipper, so a compromised host app cannot silently erase its own
// audit trail (J1 §4-Q4(iv)). Writes are serialized by an internal mutex; w is
// used verbatim (durability/fsync, if wanted, is w's responsibility).
func NewAppendOnlySink(w io.Writer) AuditSink {
	return &appendOnlySink{w: w}
}

type appendOnlySink struct {
	mu sync.Mutex
	w  io.Writer
}

// auditLine is the on-the-wire envelope for an append-only record: a discriminant
// plus the event, so a single stream can carry both kinds and still be parsed.
type auditLine struct {
	Kind  string `json:"kind"`
	Event any    `json:"event"`
}

func (s *appendOnlySink) Call(_ context.Context, e AuditCall) error {
	kind := "call"
	if e.Lifecycle != "" {
		kind = "lifecycle"
	}
	return s.write(auditLine{Kind: kind, Event: e})
}

func (s *appendOnlySink) Verdict(_ context.Context, e AuditVerdict) error {
	kind := "verdict"
	if e.Approval != nil && e.Approval.Replay {
		kind = "verdict_inert"
	}
	return s.write(auditLine{Kind: kind, Event: e})
}

func (s *appendOnlySink) write(v auditLine) error {
	b, err := marshalAuditLine(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func marshalAuditLine(line auditLine) ([]byte, error) {
	body, err := json.Marshal(line)
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

// Call adapts the local append-only *AuditLog to AuditSink (C5): the shapes
// differ (AuditLog speaks AuditEvent, the sink speaks Call/Verdict), so this is
// a thin adapter, not a coincidental match. It lets an integrator pass the
// local JSON-Lines log as Config.Audit and get one unified trail. A lifecycle
// variant preserves the legacy lock/unlock/rotate AuditEvent status while a
// normal call keeps the hosted-plane shape below.
func (a *AuditLog) Call(_ context.Context, e AuditCall) error {
	if strings.HasPrefix(e.Lifecycle, "approval-") {
		return a.Write(AuditEvent{
			TS:        e.Time.UTC(),
			RequestID: e.RequestID,
			Status:    e.Lifecycle,
			Commands:  []string{},
			Approval:  e.Approval,
		})
	}
	if e.Policy != nil {
		return a.Write(AuditEvent{
			TS:        e.Time.UTC(),
			RequestID: e.Policy.RequestID,
			Status:    "policy-" + e.Policy.Phase,
			Commands:  []string{},
			Servers:   []string{e.Policy.HostKeyFP},
			Policy:    e.Policy,
		})
	}
	if e.Lifecycle != "" {
		op := Operator{}
		if e.Operator != nil {
			op = *e.Operator
		}
		who := op.DisplayName
		if who == "" {
			who = op.ID
		}
		desc := "custody: " + e.Lifecycle
		if e.Reason != "" {
			desc += " (" + e.Reason + ")"
		}
		return a.Write(AuditEvent{
			TS:         e.Time.UTC(),
			Status:     e.Lifecycle,
			Commands:   []string{desc},
			ApprovedBy: who,
			AuthMode:   op.AuthnMethod,
		})
	}
	servers := e.HostKeyFPs
	if len(servers) == 0 && e.HostKeyFP != "" {
		servers = []string{e.HostKeyFP}
	}
	return a.Write(AuditEvent{
		TS:        e.Time.UTC(),
		RequestID: e.RequestID,
		Status:    "call",
		Commands:  []string{auditCallCommand(e)},
		Servers:   servers,
	})
}

func auditCallCommand(e AuditCall) string {
	if e.CommandsSHA256 != "" {
		return "sha256:" + e.CommandsSHA256
	}
	if e.CommandSHA256 != "" {
		return "sha256:" + e.CommandSHA256
	}
	return e.Command
}

// Verdict adapts *AuditLog to AuditSink.Verdict (C5). The approver's display
// name lands in ApprovedBy and the authn method in AuthMode, mirroring the
// local sign-row schema so a grep over one file surfaces both planes.
func (a *AuditLog) Verdict(_ context.Context, e AuditVerdict) error {
	if e.Policy != nil {
		status := "policy-denied"
		if e.Approved {
			status = "policy-approved"
		}
		return a.Write(AuditEvent{
			TS:         e.Time.UTC(),
			RequestID:  e.Policy.RequestID,
			Status:     status,
			Commands:   []string{},
			Servers:    []string{e.Policy.HostKeyFP},
			ApprovedBy: e.Operator.DisplayName,
			AuthMode:   e.Operator.AuthnMethod,
			Policy:     e.Policy,
		})
	}
	status := "denied"
	if e.Approved {
		status = "approved"
	}
	if e.Approval != nil && e.Approval.Replay {
		status = "approval-" + e.Approval.Transition
	}
	return a.Write(AuditEvent{
		TS:         e.Time.UTC(),
		RequestID:  e.RequestID,
		Status:     status,
		Commands:   []string{e.CommandSHA256},
		ApprovedBy: e.Operator.DisplayName,
		AuthMode:   e.Operator.AuthnMethod,
		Approval:   e.Approval,
	})
}

// Compile-time proof the two shipped sinks satisfy the interface.
var (
	_ AuditSink = (*appendOnlySink)(nil)
	_ AuditSink = (*AuditLog)(nil)
)
