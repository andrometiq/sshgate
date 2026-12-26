package lifecycle

import (
	"context"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// AuditWriter confirms an audit event reached the sink. Repeated event keys
// after a crash are permitted; an error must not advance audited_through.
type AuditWriter interface {
	WriteApproval(context.Context, approvalplan.AuditMetadata) error
}

// Minter signs in plan order according to the core's MintSpec (at decided_at
// for legacy records and at the first Claim's truncated wall reading for
// pickup records, using each leg's effective TTL). The adapter must revalidate
// the plan (including reserved verbs) before signing anything.
type Minter interface {
	Mint(context.Context, approvalplan.ApprovalPlanV1, approvalplan.MintSpec) ([]string, error)
}

// ServerView is what a freeze sees of the signer's own server list. The engine
// reads it under the lock or in the transaction that commits the request, so
// that the card and the record rest on one list. Recent and Open only feed the
// hints on an enrollment's card.
type ServerView struct {
	List   serverlist.List
	Recent []serverlist.Target     // of approved requests, newest first
	Open   []serverlist.OpenRecord // what a change of the list can end
}

// ErrNoServerList refuses an enrollment at a signer that keeps no server list:
// a person must not be asked to approve what can't be saved.
var ErrNoServerList error = &approvalplan.CodeError{Code: approvalplan.CodeInvalidRequest, Field: "kind", Msg: "this signer keeps no server list"}

// Freezer supplies authoritative identity and registry facts. now is the same
// wall reading passed to Apply, never a fresh reading inside the adapter.
type Freezer interface {
	Freeze(ctx context.Context, draft approvalplan.ApprovalDraft, principal, sub string, now time.Time, servers ServerView) (approvalplan.ApprovalPlanV1, error)
}

// SnapshotBuilder returns encoded review bytes and the display-redacted reason.
// Its adapter owns rendering bounds and per-request redaction salt.
type SnapshotBuilder interface {
	BuildSnapshot(context.Context, approvalplan.ApprovalPlanV1) ([]byte, string, error)
}

// XferDigests reads both authoritative transfer key-entry digests inside the
// first Claim's critical section. Which keys a transfer uses depends on its
// whole plan.
type XferDigests interface {
	Current(context.Context, approvalplan.ApprovalPlanV1) (approvalplan.XferDigests, error)
}

// Notification contains only display inputs, never the plan or signatures. Check
// quotes the instructions of a grant, for the person who approved them.
// Challenge is raw, memory-only callback material; only its hash is persisted.
type Notification struct {
	Snapshot       []byte
	Assist         *approvalplan.AssistResult
	AssistState    approvalplan.AssistState
	AssistReason   string // Why the advice is unavailable.
	Revision       int
	Handle         string
	PartsHandle    string // First card handle printed on this generation's review parts.
	Challenge      string
	PartMessageIDs []int64
	PickupSeconds  int
	MinEffTTL      int
	Check          *approvalreview.Check // Set on a request that the AI check of a grant sent to a person.
	// ReplacesChecked: the grant on this card would replace a live one with instructions.
	ReplacesChecked bool
	PickupText      string // Of an agent's request (approvalreview.AskPickup); shown in place of the backend's own pickup line.
}

// EditOutcome distinguishes an uncertain edit (retry the same challenge) from
// a known failure (retire it). An unchanged message counts as EditConfirmed.
type EditOutcome uint8

const (
	EditFailed EditOutcome = iota
	EditConfirmed
	EditPossible
)

// BurstSession is usable only inside Notifier.Burst's callback. SendParts
// returns confirmed message IDs even on failure so they can be marked incomplete.
type BurstSession interface {
	SendParts(context.Context, Notification) ([]int64, error)
	SendCard(context.Context, Notification) (int64, error)
}

// StatusDisplay carries transient rendering details; only State is recorded in R1.
// Label is E49's source label: LabelClientReported for a state derived from the
// executor's claim or report, LabelSignerDerived for the signer's own inference,
// and empty for an approval terminal. Text, if there is one, is shown in place of
// all three (approvalreview.AskOutcome).
type StatusDisplay struct {
	State  string
	Reason string
	Label  string
	Text   string
}

// E49's two source labels, as the hosted execution view also uses them.
const (
	LabelClientReported = "client-reported"
	LabelSignerDerived  = "signer-derived"
)

// Notifier holds its transport's burst lock until fn returns, including the
// engine's intervening commits. Other methods perform only the requested I/O.
type Notifier interface {
	Burst(context.Context, func(BurstSession) error) error
	EditCard(context.Context, int64, Notification) (EditOutcome, error)
	EditStatus(context.Context, int64, StatusDisplay) error
	MarkIncomplete(context.Context, int64) error
}

// LegacyNotifier reports its frozen artifact before any I/O. Deliver sends only
// that artifact, in order, and reports AllDelivered only after the last card.
// The adapter binds callbacks to the destination and delivered decision message.
// Destination and Prepared are in-memory reads. I/O methods honor cancellation.
// No method may call Engine.Close.
type LegacyNotifier interface {
	Destination() LegacyDestination
	Prepared(instance string) (*PreparedLegacyApproval, error)
	Deliver(context.Context, *PreparedLegacyApproval) (LegacyDelivery, error)
	EditStatus(context.Context, *PreparedLegacyApproval, string) error
}

type LegacyDelivery struct{ AllDelivered bool }

// AssistInputBuilder builds the input for the advice on a card. It uses assist.RedactForProvider with the adapter's redaction
// policy and salt. An error skips the provider; raw plans must never be sent.
type AssistInputBuilder interface {
	BuildAssistInput(approvalplan.ApprovalPlanV1) (assist.Input, error)
}
