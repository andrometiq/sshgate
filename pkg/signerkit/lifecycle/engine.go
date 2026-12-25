package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// Config supplies the local engine's authoritative adapters and clock.
type Config struct {
	Store              Store
	Clock              elapsed.Clock
	Freezer            Freezer
	SnapshotBuilder    SnapshotBuilder
	Minter             Minter
	Notifier           Notifier
	LegacyService      *LegacyService // Shared owner; never closed by Engine.
	Servers            Servers        // nil: no server list, so no name is checked and nothing can be enrolled
	AuditWriter        AuditWriter    // nil leaves the outbox unflushed and Claim gated.
	XferDigests        XferDigests
	Caps               Caps // Zero fields use the local defaults.
	Settings           ap.Settings
	AssistTimeout      time.Duration
	AssistPool         *assist.Pool // Owned by Engine; nil leaves the slot for Clock.
	Assessor           assist.Assessor
	AssistInputBuilder AssistInputBuilder
	// CheckInput builds what the Assessor sees in the AI check of a request that a
	// grant with instructions covers, by assist.RedactForCheck. nil means that this
	// signer has no provider: then it takes no grant with instructions.
	CheckInput func(plan ap.ApprovalPlanV1, instructions string) (assist.Input, error)
	// CheckPool has CheckPlaces places of its own for these checks, so that none
	// takes the advice from a card. Owned by Engine.
	CheckPool *assist.Pool
}

// CheckPlaces is how many AI checks run at once. With all of them taken, a Submit
// that needs one is refused as busy, and the client sends it again.
const CheckPlaces = 3

// Engine serializes all record mutations. Its Store must not have another writer.
// Run drives effects; Close cancels and joins them before the store may be closed.
type Engine struct {
	mu            sync.Mutex
	running       bool
	published     publishedState
	effectContext context.Context
	cancelEffects context.CancelFunc
	runDone       chan struct{}
	waitJoined    sync.WaitGroup
	notifyContext context.Context
	notifyActors  map[string]*notifyActor
	notifyJoined  sync.WaitGroup
	effectErrors  chan error
	flushNudge    chan struct{}
	flushWaiters  map[string]*flushWaiter
	config        Config
	epoch         string
	projections   projections

	futureDatedAtStartup int // E59; set once by startup
	epochStart           time.Time
	lastTick             ap.Now
	wallStepCount        int
	largestWallStep      time.Duration
	lastWallStepAt       time.Time

	legacy *LegacyService
}

// New recovers the store before exposing the engine. The caller owns running Run.
func New(c Config) (*Engine, error) {
	if c.Store == nil || c.Clock == nil || c.Freezer == nil || c.SnapshotBuilder == nil {
		return nil, errors.New("lifecycle: store, clock, freezer and snapshot builder are required")
	}
	if c.AssistPool != nil && c.AssistInputBuilder == nil {
		return nil, errors.New("lifecycle: assist input builder is required with pool")
	}
	if c.CheckInput != nil && (c.CheckPool == nil || c.Assessor == nil) {
		return nil, errors.New("lifecycle: AI checks need a pool and an assessor")
	}
	if c.Settings.Hosted {
		return nil, errors.New("lifecycle: hosted settings are not supported")
	}
	if c.Settings == (ap.Settings{}) {
		c.Settings = ap.LocalSettings
	}
	if c.Settings.ReportHorizon < 0 || c.Settings.Retention < 0 || c.Settings.MaxAge < 0 || c.AssistTimeout < 0 {
		return nil, errors.New("lifecycle: negative duration")
	}
	if c.AssistTimeout == 0 || c.AssistTimeout > 5*time.Second {
		c.AssistTimeout = 5 * time.Second
	}
	if err := c.Caps.defaults(); err != nil {
		return nil, err
	}
	e := &Engine{config: c, effectErrors: make(chan error, 1), projections: newProjections(), flushNudge: make(chan struct{}, 1), flushWaiters: make(map[string]*flushWaiter)}
	e.effectContext, e.cancelEffects = context.WithCancel(context.Background())
	e.published.records = make(map[string]*ap.R1)
	e.published.grants = make(map[string]bool)
	e.published.grantHeld = make(map[string]ap.Held)
	e.published.quarantined = make(map[string]bool)
	e.published.epoch, e.published.settings = "", c.Settings
	e.published.cancel = e.cancelEffects
	if store, ok := c.Store.(interface{ bindPublication(*publishedState) }); ok {
		store.bindPublication(&e.published)
	}
	e.mu.Lock()
	err := e.startup()
	e.mu.Unlock()
	if err != nil {
		e.cancelEffects()
		return nil, err
	}
	e.legacy = c.LegacyService
	return e, nil
}

func (e *Engine) now() ap.Now {
	return ap.Now{Wall: e.config.Clock.Wall().UTC().Round(0), Elapsed: e.config.Clock.Elapsed()}
}

func (e *Engine) load(key string) (*ap.R1, error) {
	if err := e.availabilityLocked(); err != nil {
		return nil, err
	}
	rec, err := e.config.Store.Load(key)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, e.storageErrorLocked(err)
	}
	if ap.RecordKey(rec.Header.Principal, rec.Header.RequestID) != key {
		return nil, keyError()
	}
	return &rec, nil
}

// commitLocked is the only record writer. Callers hold mu from the owner-scoped
// load through impure input resolution and this confirmed projection update.
// It sets the tally of a request under an AI check itself, because Clock can close
// the check in front of any command, and it ends a grant at its limit.
func (e *Engine) commitLocked(key string, before *ap.R1, cmd ap.Command, now ap.Now, in ap.Inputs) (ap.R1, ap.Answer, error) {
	if err := e.availabilityLocked(); err != nil {
		return ap.R1{}, ap.Answer{}, err
	}
	// Apply's Delete checks the stored record without Clock. Persist any due
	// slots first so deletion cannot bypass their outbox's flush gate.
	if _, deleting := cmd.(ap.Delete); deleting && before != nil {
		after, answer, err := e.commitLocked(key, before, ap.Tick{}, now, in)
		if err != nil {
			return ap.R1{}, ap.Answer{}, err
		}
		if err := answerError(answer); err != nil {
			return ap.R1{}, ap.Answer{}, err
		}
		before = &after
	}
	in.Epoch, in.Settings = e.epoch, e.config.Settings
	in.GrantLive = e.projections.grants[key] != nil
	in.Tally = e.projections.tallyOf(before)
	after, answer := ap.Apply(before, cmd, now, in)
	if answer.Removed {
		if err := e.config.Store.Remove(key); err != nil {
			return ap.R1{}, ap.Answer{}, e.storageErrorLocked(err)
		}
		e.projections.remove(key)
		e.publishLocked(key, nil)
	} else if answer.Changed {
		owned, err := copyPublishedRecord(after)
		if err != nil {
			return ap.R1{}, ap.Answer{}, err
		}
		if err := e.config.Store.Commit(key, after); err != nil {
			return ap.R1{}, ap.Answer{}, e.storageErrorLocked(err)
		}
		e.projections.update(key, before, after, now, e.epoch, e.config.Settings)
		e.publishLocked(key, owned)
		e.nudgeNotifyLocked(key)
		if before == nil || after.Header.OutboxSeq > before.Header.OutboxSeq {
			e.nudgeFlush()
		}
		if before != nil && after.Header.AuditedThrough > before.Header.AuditedThrough &&
			!slices.ContainsFunc(after.Header.Outbox, func(event ap.OutboxEvent) bool { return event.Kind == ap.EventDecision }) {
			if waiter := e.flushWaiters[key]; waiter != nil {
				close(waiter.ready)
				delete(e.flushWaiters, key)
			}
		}
		if err := e.countCheckLocked(before, after, now); err != nil {
			return ap.R1{}, ap.Answer{}, err
		}
	}
	return after, answer, nil
}

func answerError(answer ap.Answer) error {
	if answer.Code == "" {
		return nil
	}
	return &ap.CodeError{Code: answer.Code, Msg: answer.Reason}
}

// Submit freezes only a new owner-scoped ID. Replays use their original record
// even when the registry or submit window has since changed.
func (e *Engine) Submit(ctx context.Context, principal string, draft ap.ApprovalDraft) (ap.Summary, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.submitLocked(ctx, principal, draft)
}

func (e *Engine) submitLocked(ctx context.Context, principal string, draft ap.ApprovalDraft) (ap.Summary, error) {
	if err := e.availabilityLocked(); err != nil {
		return ap.Summary{}, err
	}
	key := ap.RecordKey(principal, draft.RequestID)
	before, err := e.load(key)
	if err != nil {
		return ap.Summary{}, err
	}
	now := e.now()
	command := ap.Submit{Draft: draft, Allowance: ap.LocalSkew}
	in := ap.Inputs{}
	if before == nil {
		if err := draft.Validate(); err != nil {
			return ap.Summary{}, err
		}
		if err := ap.CheckSubmitWindow(now.Wall, draft.SubmitNotAfter, ap.LocalSkew); err != nil {
			return ap.Summary{}, err
		}
		if g := draft.StandingGrant; g != nil && g.Instructions != "" && e.config.CheckInput == nil {
			return ap.Summary{}, ap.RefuseNoAICheck()
		}
		servers, err := e.serverViewLocked(draft.Kind)
		if err != nil {
			return ap.Summary{}, err
		}
		plan, err := e.config.Freezer.Freeze(ctx, draft, principal, "", now.Wall, servers)
		if err != nil {
			return ap.Summary{}, err
		}
		if plan.RequesterPrincipal != principal || plan.RequesterSub != "" {
			return ap.Summary{}, fmt.Errorf("lifecycle: freezer changed owner")
		}
		snapshot, reason, err := e.config.SnapshotBuilder.BuildSnapshot(ctx, plan)
		if err != nil {
			return ap.Summary{}, err
		}
		command.Plan, command.ReviewSnapshot, command.RationaleRedacted = plan, snapshot, reason
		command.RequiredApprovals, command.AssistDeadline = 1, now.Wall.Add(e.config.AssistTimeout)
		e.expireGrantsLocked(now)
		in.Grant, err = e.matchGrant(plan)
		if err != nil {
			return ap.Summary{}, err
		}
		if instructionsOf(in.Grant) != "" && e.config.CheckPool != nil && e.config.CheckPool.Full() {
			// Nothing else fills a place while the lock is held, so the check that this
			// request opens gets one. Without this it would lose its check.
			return ap.Summary{}, &ap.CodeError{Code: ap.CodeBusy}
		}
		previewInputs := in
		previewInputs.Epoch, previewInputs.Settings = e.epoch, e.config.Settings
		candidate, answer := ap.Apply(nil, command, now, previewInputs)
		if err := answerError(answer); err != nil {
			return ap.Summary{}, err
		}
		if err := e.admitLocked(candidate, now); err != nil {
			return ap.Summary{}, err
		}
	}
	after, answer, err := e.commitLocked(key, before, command, now, in)
	if err != nil {
		return ap.Summary{}, err
	}
	if err := answerError(answer); err != nil {
		return ap.Summary{}, err
	}
	if before == nil && answer.Changed {
		after, err = e.startAssistLocked(key, after)
		if err != nil {
			return ap.Summary{}, err
		}
	}
	return e.view(key, after, now), nil
}

// Ask submits an agent's request and returns its state. The signer writes the
// draft here, under the lock, so that the card and the record rest on one server
// list. A resend gets the state of its request, whatever the list says by now.
func (e *Engine) Ask(ctx context.Context, principal string, ask serverlist.Ask) (ap.AskState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := ap.RecordKey(principal, ask.RequestID)
	rec, err := e.load(key)
	if err != nil {
		return ap.AskState{}, err
	}
	if rec == nil {
		servers, err := e.serverViewLocked(ap.KindCommandJob)
		if err != nil {
			return ap.AskState{}, err
		}
		draft, err := serverlist.AskDraft(servers.List, ask)
		if err != nil {
			return ap.AskState{}, err
		}
		if _, err := e.submitLocked(ctx, principal, draft); err != nil {
			return ap.AskState{}, err
		}
		if rec, err = e.load(key); err != nil {
			return ap.AskState{}, err
		}
	} else if !SameAsk(*rec, ask) {
		return ap.AskState{}, &ap.CodeError{Code: ap.CodeConflict, Field: "request_id", Msg: "already used with another request"}
	}
	return ap.AskStateOf(*rec, e.now()), nil
}

// SameAsk reports whether ask is the one that rec was stored for. The list can
// have changed since then, so the draft is written again from rec's own target.
// A shed record has only the hash of the ticket left to compare.
func SameAsk(rec ap.R1, ask serverlist.Ask) bool {
	h := rec.Header
	if h.Coordinator != ap.CoordinatorAgent || h.ClaimTokenHash != ask.ClaimTokenHash {
		return false
	}
	if rec.Payload == nil {
		return true
	}
	target := rec.Payload.Plan.CommandJob.Steps[0].Target
	draft, err := serverlist.AskDraft(serverlist.List{On: true, Entries: []ap.ServerEntry{{
		Name: target.ServerAlias, Account: target.ResolvedUser, Host: target.ResolvedHost, Port: target.ResolvedPort,
		Fingerprints: []string{target.TrustedHostFingerprint},
	}}}, ask)
	if err != nil {
		return false
	}
	hash, err := ap.DraftHash(draft)
	return err == nil && hash == h.DraftHash
}

func (e *Engine) matchGrant(plan ap.ApprovalPlanV1) (*ap.GrantRef, error) {
	// Sorting makes unsigned-only plans covered by several grants deterministic.
	keys := make([]string, 0, len(e.projections.grants))
	for key := range e.projections.grants {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	candidate := ap.R1{Header: ap.R1Header{Kind: plan.Kind, Principal: plan.RequesterPrincipal, SubPrincipal: plan.RequesterSub}, Payload: &ap.R1Payload{Plan: plan}}
	for _, key := range keys {
		grant, err := e.load(key)
		if err != nil {
			return nil, err
		}
		if grant == nil {
			return nil, keyError()
		}
		if ap.GrantCovers(*grant, candidate) {
			return &ap.GrantRef{Record: *grant, Live: true}, nil
		}
	}
	return nil, nil
}

func (e *Engine) view(key string, rec ap.R1, now ap.Now) ap.Summary {
	return ap.View(rec, now, e.epoch, e.config.Settings, e.projections.grants[key] != nil)
}
