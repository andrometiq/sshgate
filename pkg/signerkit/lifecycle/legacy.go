package lifecycle

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const LegacyTapRefused = "expired or already resolved"

// LegacyListChanged is the status of a request whose card the server list has
// overtaken.
const LegacyListChanged = "list_changed"

// TapListUnusable answers an approval while the server list can't be read.
const TapListUnusable = "not recorded: the signer can't read its server list, see /servers"

// LegacyResult is the single v1 resolution. Signing and the ordinary v1 audit
// remain the caller's responsibility, at response time.
type LegacyResult struct {
	Status     string
	ResolvedBy string
}

// LegacyRequest is memory-only. All mutable fields belong to LegacyService.mu.
// The prepared artifact is the sole owner of display and delivery material.
type LegacyRequest struct {
	owner                  legacyOwner
	instance               string
	delivering             bool
	deliveryDone, editDone chan struct{}
	handle, challengeHash  string
	artifact               *PreparedLegacyApproval
	holds                  func() error
	live                   bool
	ctx                    context.Context
	cancel                 context.CancelFunc
	deadline               time.Duration
	done                   chan struct{}
	ready                  chan struct{}
	result                 LegacyResult
	noise                  int
}

type legacyOwner struct {
	uid       uint32
	requestID string
}
type legacyTombstone struct {
	destination   LegacyDestination
	owner         legacyOwner
	challengeHash string
	result        LegacyResult
	noise         int
}

// LegacyService owns v1 work independently of replaceable v2 engines.
// The runtime must close it separately at process shutdown.
type LegacyService struct {
	mu           sync.Mutex
	config       LegacyConfig
	ctx          context.Context
	cancel       context.CancelFunc
	closed       bool
	joined       sync.WaitGroup
	assistPool   *assist.Pool
	audit        *legacyAuditWorker
	unknownEnd   time.Duration
	unknownCount int
	requests     map[string]*LegacyRequest
	owners       map[legacyOwner]*LegacyRequest
	tombstones   map[string]*legacyTombstone
	order        []string
}

// LegacyConfig supplies dependencies that survive v2 storage recovery.
type LegacyConfig struct {
	Clock          elapsed.Clock
	LegacyNotifier LegacyNotifier
	AuditWriter    AuditWriter
	Assessor       assist.Assessor
	AssistTimeout  time.Duration
}

func NewLegacyService(c LegacyConfig) (*LegacyService, error) {
	if c.Clock == nil {
		return nil, errors.New("lifecycle: legacy clock is required")
	}
	if c.AssistTimeout < 0 {
		return nil, errors.New("lifecycle: negative assist timeout")
	}
	if c.AssistTimeout == 0 || c.AssistTimeout > 5*time.Second {
		c.AssistTimeout = 5 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &LegacyService{config: c, ctx: ctx, cancel: cancel, assistPool: assist.NewPool(1, assist.Timers{Now: c.Clock.Wall})}, nil
}

func (e *LegacyService) now() ap.Now {
	return ap.Now{Wall: e.config.Clock.Wall().UTC().Round(0), Elapsed: e.config.Clock.Elapsed()}
}

// Close cancels and joins preparation, delivery, deadlines and audit work.
// It must not be called by a legacy adapter.
func (e *LegacyService) Close() error {
	e.mu.Lock()
	e.closed = true
	e.cancel()
	for _, r := range e.requests {
		e.resolveLegacyLocked(r, LegacyResult{Status: "timeout"})
	}
	e.mu.Unlock()
	e.assistPool.Close()
	e.joined.Wait()
	return nil
}

// LegacyPending is one undecided v1 request whose card is out, as /pending
// lists it. A v1 request is never a deny-all or cancel item (R-Q4): it is
// decided on its own card or expires with its 5 min window. Its detail comes
// only from what the card stores for display: the redacted review snapshot,
// the sign digest and the adapter metadata. It never carries a signing input's
// raw command or reason, or the card's challenge.
type LegacyPending struct {
	Handle    string // its card's handle
	RequestID string
	Principal string // local-uid:<uid>
	Remaining time.Duration
	Kind      ap.Kind
	// Steps is a sign request's commands, in order; other kinds have none.
	Steps      []LegacyPendingStep
	SignDigest string
	Metadata   []byte // adapter-encoded, as on the card
}

// LegacyPendingStep is one command of a v1 sign request, from its card's
// stored review snapshot.
type LegacyPendingStep struct {
	CommandSHA256 string                  // of the exact command bytes
	Reason        *approvalreview.Display // redacted, when the card shows one (E8c)
}

// Pending lists the undecided v1 requests with a delivered card, oldest first,
// at most limit of them, and how many there are in all. It only reads: a
// request past its window is left out, not resolved. Only the rows' delivered
// artifacts are taken under the lock; they are immutable, so the detail is
// decoded after it. A snapshot that does not decode yields a row without
// steps.
func (e *LegacyService) Pending(limit int) ([]LegacyPending, int, error) {
	type live struct {
		row      LegacyPending
		artifact *PreparedLegacyApproval
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, 0, unavailable()
	}
	now := e.now()
	all := make([]live, 0, len(e.requests))
	for handle, r := range e.requests {
		if r.live && r.ctx.Err() == nil && now.Elapsed < r.deadline {
			all = append(all, live{LegacyPending{Handle: handle, RequestID: r.owner.requestID, Principal: "local-uid:" + strconv.FormatUint(uint64(r.owner.uid), 10), Remaining: r.deadline - now.Elapsed}, r.artifact})
		}
	}
	e.mu.Unlock()
	slices.SortFunc(all, func(a, b live) int {
		return cmp.Or(cmp.Compare(a.row.Remaining, b.row.Remaining), strings.Compare(a.row.Handle, b.row.Handle))
	})
	shown := all[:min(max(limit, 0), len(all))]
	out := make([]LegacyPending, 0, len(shown))
	for _, l := range shown {
		if a := l.artifact; a != nil {
			l.row.SignDigest, l.row.Metadata = a.data.SignDigest, bytes.Clone(a.data.Context.Metadata)
			if snap, err := approvalreview.DecodeSnapshot(a.data.Snapshot); err == nil {
				l.row.Kind = snap.Kind
				for _, step := range snap.Steps {
					l.row.Steps = append(l.row.Steps, LegacyPendingStep{CommandSHA256: step.Command.SHA256, Reason: step.LegacyReason})
				}
			}
		}
		out = append(out, l.row)
	}
	return out, len(all), nil
}

// HasHandle includes tombstones so a resolved legacy card retains its owner.
func (e *LegacyService) HasHandle(handle string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.requests[handle] != nil || e.tombstones[handle] != nil
}

// reserveLegacyLocked is the admission primitive for prepared legacy delivery.
// The preparation layer supplies freshly minted callback material; no public
// entry point can mark an undelivered request live.
func (e *LegacyService) reserveLegacyLocked(ctx context.Context, uid uint32, requestID, handle, challenge string) (*LegacyRequest, error) {
	if e.closed {
		return nil, unavailable()
	}
	if requestID == "" || !ap.ValidCardHandle(handle) || !ap.ValidChallenge(challenge) {
		return nil, errors.New("lifecycle: invalid legacy reservation")
	}
	if e.requests == nil {
		e.requests = make(map[string]*LegacyRequest)
		e.owners = make(map[legacyOwner]*LegacyRequest)
		e.tombstones = make(map[string]*legacyTombstone)
	}
	owner := legacyOwner{uid, requestID}
	if e.owners[owner] != nil {
		return nil, errors.New("telegram: request_id already pending — refusing duplicate")
	}
	if e.requests[handle] != nil || e.tombstones[handle] != nil {
		return nil, errors.New("lifecycle: legacy handle collision")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := e.now()
	requestCtx, cancel := context.WithCancel(ctx)
	r := &LegacyRequest{owner: owner, handle: handle, challengeHash: ap.ChallengeHash(challenge), ctx: requestCtx, cancel: cancel, deadline: now.Elapsed + sigwire.ApprovalWindow, done: make(chan struct{}), ready: make(chan struct{})}
	e.requests[handle], e.owners[owner] = r, r
	e.joined.Add(1)
	go func() {
		defer e.joined.Done()
		ticker := newReconcileTicker()
		defer ticker.Stop()
		for {
			select {
			case <-r.done:
				e.releaseLegacyRequest(r)
				return
			case <-ctx.Done():
			case <-ticker.C:
			}
			e.mu.Lock()
			if ctx.Err() != nil || e.config.Clock.Elapsed() >= r.deadline {
				e.resolveLegacyLocked(r, LegacyResult{Status: "timeout"})
			}
			e.mu.Unlock()
		}
	}()
	return r, nil
}

// Wait returns the one resolution; the request watches its deadline independently
// of v2 recovery. Close and caller disconnect resolve outstanding requests as timeout.
func (r *LegacyRequest) Wait() LegacyResult {
	<-r.done
	return r.result // Published before done is closed; never changed afterward.
}

func (e *LegacyService) resolveLegacyLocked(r *LegacyRequest, result LegacyResult) {
	if r.result.Status != "" {
		return
	}
	r.result = result
	if r.ready != nil {
		close(r.ready)
		r.ready = nil
	}
	if r.live && r.artifact != nil && e.config.LegacyNotifier != nil {
		artifact := &PreparedLegacyApproval{data: r.artifact.Data()}
		status := result.Status
		if status == "timeout" {
			status = "expired"
		}
		r.editDone = make(chan struct{})
		e.joined.Add(1)
		go func() {
			defer e.joined.Done()
			defer close(r.editDone)
			if err := e.config.LegacyNotifier.EditStatus(e.ctx, artifact, status); err != nil {
				slog.Warn("lifecycle: legacy status edit failed")
			}
		}()
	}
	r.cancel()
	delete(e.requests, r.handle)
	delete(e.owners, r.owner)
	e.tombstones[r.handle] = &legacyTombstone{owner: r.owner, challengeHash: r.challengeHash, result: result, noise: r.noise}
	if r.artifact != nil {
		e.tombstones[r.handle].destination = r.artifact.data.Context.Destination
	}
	e.order = append(e.order, r.handle)
	if len(e.order) > 256 {
		delete(e.tombstones, e.order[0])
		e.order = e.order[1:]
	}
	close(r.done)
}

// EndStale ends every request whose card is out and whose server the list no
// longer has as the card said, and returns how many. Else a tap would answer
// "approved" to a request that then signs nothing.
func (e *LegacyService) EndStale() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	ended := 0
	for _, r := range e.requests {
		if r.live && e.endIfStaleLocked(r) {
			ended++
		}
	}
	return ended
}

// endIfStaleLocked ends nothing while the list can't be read: it may come back.
func (e *LegacyService) endIfStaleLocked(r *LegacyRequest) bool {
	if refusal := r.stillHolds(); refusal == nil || refusal.Name == ap.RefusalListUnusable {
		return false
	}
	e.resolveLegacyLocked(r, LegacyResult{Status: LegacyListChanged})
	return true
}

func (r *LegacyRequest) stillHolds() *ap.Refusal {
	if r.holds == nil {
		return nil
	}
	err := r.holds()
	if err == nil {
		return nil
	}
	var refusal *ap.Refusal
	if !errors.As(err, &refusal) {
		return ap.RefuseListUnusable()
	}
	return refusal
}

func (e *LegacyService) expireLegacyLocked(now ap.Now) {
	for _, r := range e.requests {
		if r.ctx.Err() != nil || now.Elapsed >= r.deadline {
			e.resolveLegacyLocked(r, LegacyResult{Status: "timeout"})
		}
	}
}

// LegacyTapResult lets the adapter edit only for the winning tap. Handled=false
// routes a known v2 card to Vote without a legacy answer or audit.
type LegacyTapResult struct {
	Handled  bool
	Resolved bool
	Answer   string
}

// VoteLegacy accepts an authenticated operator's tap. answer must acknowledge
// the callback (best effort); only afterward is its inert audit written. The
// runtime routes v2 handles and refuses cross-service collisions before calling. The
// adapter must not call Close from answer. Audit failures never change a result.
func (e *LegacyService) VoteLegacy(vote ap.CastVote, answer func(LegacyTapResult)) (LegacyTapResult, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return LegacyTapResult{}, unavailable()
	}
	if vote.Card == nil || vote.Hosted != nil || !ap.ValidOperatorID(vote.Operator) || (vote.Decision != ap.VoteApprove && vote.Decision != ap.VoteDeny) || answer == nil {
		e.mu.Unlock()
		return LegacyTapResult{}, &ap.CodeError{Code: ap.CodeInvalidRequest}
	}
	e.startLegacyAuditLocked()
	now := e.now()
	e.expireLegacyLocked(now)
	result, metadata := e.legacyVoteLocked(vote, now)
	e.joined.Add(1)
	e.mu.Unlock()
	defer e.joined.Done()
	answer(result)
	if metadata != nil {
		e.writeLegacyAudit(*metadata)
	}
	return result, nil
}

func (e *LegacyService) legacyVoteLocked(vote ap.CastVote, now ap.Now) (LegacyTapResult, *ap.AuditMetadata) {
	result := LegacyTapResult{Handled: true, Answer: LegacyTapRefused}
	handle := vote.Card.Handle
	r, tomb := e.requests[handle], e.tombstones[handle]
	transition := "legacy_vote_refused{unknown_card}"
	var owner legacyOwner
	var noise *int
	hash := ap.ChallengeHash(vote.Card.Challenge)
	if r != nil {
		owner, noise = r.owner, &r.noise
		if !r.live || subtle.ConstantTimeCompare([]byte(hash), []byte(r.challengeHash)) != 1 {
			transition = "legacy_vote_refused{stale_challenge}"
		} else if err := r.stillHolds(); vote.Decision == ap.VoteApprove && err != nil {
			if !e.endIfStaleLocked(r) {
				result.Answer = TapListUnusable
			}
			transition = "legacy_vote_refused{" + err.Name + "}"
		} else {
			status := "approved"
			if vote.Decision == ap.VoteDeny {
				status = "denied"
			}
			e.resolveLegacyLocked(r, LegacyResult{Status: status, ResolvedBy: vote.Operator})
			return LegacyTapResult{Handled: true, Resolved: true, Answer: status}, nil
		}
	} else if tomb != nil {
		owner, noise = tomb.owner, &tomb.noise
		switch {
		case subtle.ConstantTimeCompare([]byte(hash), []byte(tomb.challengeHash)) != 1:
			transition = "legacy_vote_refused{stale_challenge}"
		case tomb.result.Status == "timeout":
			transition = "legacy_vote_refused{expired}"
		default:
			transition = "legacy_vote_replay"
		}
	}
	if noise == nil {
		if now.Elapsed >= e.unknownEnd {
			e.unknownCount = 0
			e.unknownEnd = now.Elapsed + legacyAuditInterval
		}
		noise = &e.unknownCount
	}
	if *noise >= 32 {
		e.audit.dropped++
		return result, nil
	}
	*noise++
	metadata := &ap.AuditMetadata{Transition: transition, Decision: vote.Decision, Replay: true}
	if r != nil || tomb != nil {
		metadata.RequestID = owner.requestID
		metadata.Principal = "local-uid:" + strconv.FormatUint(uint64(owner.uid), 10)
	}
	return result, metadata
}

// CallbackReadiness describes a transient delivery barrier, never permission to vote.
// Re-query after Changed, and refuse if Closed fires before voting.
type CallbackReadiness struct {
	MessageID   int64
	Decision    string
	Kind        ap.Kind
	Pending     bool
	Changed     <-chan struct{}
	Closed      <-chan struct{}
	Destination LegacyDestination
}

// CallbackElapsed reads the persistent owner's monotonic clock across v2 recovery.
func (e *LegacyService) CallbackElapsed() time.Duration { return e.config.Clock.Elapsed() }

// CallbackReadiness observes only a matching challenge on a delivering request.
func (e *LegacyService) CallbackReadiness(handle, challenge string) (CallbackReadiness, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return CallbackReadiness{}, unavailable()
	}
	e.expireLegacyLocked(e.now())
	state := CallbackReadiness{Closed: e.ctx.Done()}
	r := e.requests[handle]
	if r != nil && r.artifact != nil {
		state.Destination = r.artifact.data.Context.Destination
	} else if tomb := e.tombstones[handle]; tomb != nil {
		state.Destination = tomb.destination
	}
	if r != nil && r.delivering && !r.live && r.artifact != nil &&
		subtle.ConstantTimeCompare([]byte(ap.ChallengeHash(challenge)), []byte(r.challengeHash)) == 1 {
		state.Pending, state.Changed = true, r.ready
	}
	return state, nil
}

// The existing request watcher releases outside the owner lock after all I/O.
func (e *LegacyService) releaseLegacyRequest(r *LegacyRequest) {
	e.mu.Lock()
	deliveryDone, editDone, instance := r.deliveryDone, r.editDone, r.instance
	e.mu.Unlock()
	if deliveryDone != nil {
		<-deliveryDone
	}
	if editDone != nil {
		<-editDone
	}
	e.releaseLegacyInstance(instance)
}

// A8 owner-release ruling (2026-10-23): optional cleanup must be idempotent;
// abandonment may release again after preparation finishes late.
func (e *LegacyService) releaseLegacyInstance(instance string) {
	if notifier, ok := e.config.LegacyNotifier.(interface{ Release(string) }); ok {
		notifier.Release(instance)
	}
}
